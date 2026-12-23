"""Hardening tests for ASGI slot cleanup, XFF/CDN gating, FastAPI telemetry, batcher, and Valkey."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from starlette.applications import Starlette
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from underhook import (
    BucketSpec,
    ClientKind,
    CloudEventBatcher,
    Conclusion,
    Decision,
    DualBucketSpec,
    Mode,
    Preset,
    Underhook,
    UnderhookMiddleware,
    ValkeyDualBucketStore,
    get_underhook_decision,
    underhook_dependency,
)

MODERN_BROWSER_HEADERS = {
    "user-agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ),
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "none",
}


@pytest.mark.asyncio
async def test_asgi_fastapi_cloud_and_valkey_hardening() -> None:
    ua = MODERN_BROWSER_HEADERS["user-agent"]

    # 1. CancelledError during Valkey await releases held admission slot (no 503 DoS leak).
    class _CancellingValkeyStore:
        async def check_many(
            self, _items: Any, *, cost: float = 1.0, now_ms: int | None = None
        ) -> list[Any]:
            raise asyncio.CancelledError

    eng_cancel = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        admission={
            "total_slots": 1,
            "retry_after_seconds": 10,
            "pool_limits": {"unverified_browser": 1},
        },
    )

    async def ok_app(_scope: Any, _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    mw_cancel = UnderhookMiddleware(
        ok_app,
        engine=eng_cancel,
        valkey_store=_CancellingValkeyStore(),  # type: ignore[arg-type]
        acquire_slot=True,
    )

    async def noop_send(_msg: dict[str, Any]) -> None:
        return None

    with pytest.raises(asyncio.CancelledError):
        await mw_cancel(
            {
                "type": "http",
                "method": "GET",
                "path": "/cancel",
                "client": ("198.51.100.40", 443),
                "headers": [
                    (b"user-agent", ua.encode("latin-1")),
                    (b"sec-fetch-mode", b"navigate"),
                    (b"sec-fetch-site", b"none"),
                ],
            },
            noop_receive,
            noop_send,
        )
    # Slot must be free after cancellation (verified via gateway handle_request + slot_token).
    probe = eng_cancel.fork(acquire_slot=True).handle_request(
        {
            "method": "GET",
            "raw_path_and_query": "/probe",
            "peer_ip": "198.51.100.41",
            "headers": [
                ["user-agent", ua],
                ["sec-fetch-mode", "navigate"],
                ["sec-fetch-site", "none"],
            ],
            "now_ms": 1_760_000_000_000,
            "entropy_hex": "22" * 16,
        }
    )
    assert probe["action"] == "forward" and probe["slot_token"] is not None
    eng_cancel.release_slot(int(probe["slot_token"]))

    # 2. Right-to-left XFF skipping internal proxy hops, CF-Connecting-IP ignored under X-Vercel-Id,
    #    spoofed x-vercel-ip-country without x-vercel-id ignored, and debug response cache headers.
    captured: list[dict[str, Any]] = []

    async def capture_sender(_url: str, _hdrs: dict[str, str], body: bytes, _t: float) -> int:
        captured.extend(json.loads(body.decode("utf-8"))["events"])
        return 202

    batcher = CloudEventBatcher(
        "uhk_ing_py_hardening",
        batch_size=10,
        flush_interval_seconds=0.0,
        sender=capture_sender,
    )
    seen_buckets: list[str | None] = []

    async def inspect_endpoint(request: Request) -> JSONResponse:
        dec = get_underhook_decision(request)
        seen_buckets.append(dec.network_bucket if dec else None)
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/inspect", inspect_endpoint)])
    wrapped_shadow = UnderhookMiddleware(
        app,
        engine=Underhook(preset=Preset.PUBLISHER, mode=Mode.SHADOW),
        cloud_batcher=batcher,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped_shadow),
        base_url="https://example.com",
    ) as client:
        r1 = await client.get(
            "/inspect",
            headers={
                **MODERN_BROWSER_HEADERS,
                "x-forwarded-for": "1.1.1.1, 198.51.100.77, 10.0.0.5",
                "cf-connecting-ip": "203.0.113.99",
                "x-vercel-id": "iad1::1",
                "x-vercel-ip-country": "GB",
            },
        )
        assert r1.status_code == 200
        r2 = await client.get(
            "/inspect",
            headers={
                **MODERN_BROWSER_HEADERS,
                "x-forwarded-for": "198.51.100.78",
                "x-vercel-ip-country": "FR",
            },
        )
        assert r2.status_code == 200

    assert seen_buckets == ["198.51.100.0/24", "198.51.100.0/24"]
    await wrapped_shadow.flush_telemetry()
    assert captured[0].get("country") == "GB"
    assert "country" not in captured[1]
    await wrapped_shadow.close()

    wrapped_dbg = UnderhookMiddleware(
        app,
        engine=Underhook(preset=Preset.ECOMMERCE, mode=Mode.LIVE),
        debug_key="py-dbg-secret",
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped_dbg),
        base_url="https://example.com",
    ) as client:
        r_dbg = await client.get(
            "/inspect",
            headers={
                "user-agent": "Mozilla/5.0 HeadlessChrome/155.0.0.0 Safari/537.36",
                "x-underhook-debug-key": "py-dbg-secret",
            },
        )
        assert r_dbg.status_code == 403
        assert r_dbg.headers.get("cache-control") == "private, no-store"
        assert r_dbg.headers.get("vary") == "X-Underhook-Debug-Key"

    # 3. FastAPI dependency with mode=Mode.LIVE syncs enforced_conclusion & status in telemetry.
    dep_captured: list[dict[str, Any]] = []

    async def dep_sender(_url: str, _hdrs: dict[str, str], body: bytes, _t: float) -> int:
        dep_captured.extend(json.loads(body.decode("utf-8"))["events"])
        return 202

    dep_batcher = CloudEventBatcher(
        "uhk_ing_py_dep_hardening",
        batch_size=10,
        flush_interval_seconds=0.0,
        sender=dep_sender,
    )
    dep_mw = UnderhookMiddleware(
        ok_app,
        engine=Underhook(preset=Preset.ECOMMERCE, mode=Mode.SHADOW),
        cloud_batcher=dep_batcher,
    )
    dep = underhook_dependency(dep_mw, mode=Mode.LIVE)
    fake_req = SimpleNamespace(
        method="GET",
        url=SimpleNamespace(path="/checkout", scheme="https", hostname="shop.example.com"),
        headers={"user-agent": "Mozilla/5.0 HeadlessChrome/155.0.0.0 Safari/537.36"},
        client=SimpleNamespace(host="198.51.100.55"),
        state=SimpleNamespace(),
    )
    with pytest.raises(StarletteHTTPException) as exc_info:
        await dep(fake_req)  # type: ignore[arg-type]
    assert exc_info.value.status_code == 403
    await dep_batcher.flush()
    assert len(dep_captured) == 1
    assert dep_captured[0]["status"] == 403
    assert dep_captured[0]["enforced_conclusion"] in {"deny", "challenge"}
    await dep_batcher.close()

    # 4. CloudEventBatcher.flush requeues on HTTP 503 and succeeds on subsequent retry.
    attempts = 0

    async def flaky_sender(_url: str, _hdrs: dict[str, str], _body: bytes, _t: float) -> int:
        nonlocal attempts
        attempts += 1
        return 503 if attempts == 1 else 202

    flaky_batcher = CloudEventBatcher(
        "uhk_ing_py_flaky",
        batch_size=10,
        flush_interval_seconds=0.0,
        sender=flaky_sender,
    )
    flaky_batcher.record(
        Decision(
            allowed=True,
            conclusion=Conclusion.ALLOW,
            enforced_conclusion=Conclusion.ALLOW,
            mode=Mode.LIVE,
            risk_score=0,
            client_kind=ClientKind.BROWSER_UNVERIFIED,
        ),
        method="GET",
        path="/retry",
        status=200,
    )
    r_fail = await flaky_batcher.flush()
    assert r_fail.ok is False and r_fail.error and "503" in r_fail.error
    assert flaky_batcher.pending_count == 1
    r_ok = await flaky_batcher.flush()
    assert r_ok.ok is True and r_ok.sent == 1
    assert flaky_batcher.pending_count == 0
    await flaky_batcher.close()

    # 5. ValkeyDualBucketStore.check_many recovers NOSCRIPT -> CROSSSLOT without cooldown.
    class _CrossslotRedis:
        def __init__(self) -> None:
            self.eval_calls = 0

        async def evalsha(self, _sha: str, numkeys: int, *_args: Any) -> Any:
            if numkeys > 1:
                raise RuntimeError("NOSCRIPT No matching script")
            return [1, 9, 0]

        async def eval(self, _script: str, numkeys: int, *_args: Any) -> Any:
            self.eval_calls += 1
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT Keys in request don't hash to the same slot")
            return [1, 9, 0]

    cs_redis = _CrossslotRedis()
    cs_store = ValkeyDualBucketStore(cs_redis, daily_secret="test-secret")
    spec = DualBucketSpec(
        long=BucketSpec(burst=10, refill_per_sec=1.0),
        short=BucketSpec(burst=5, refill_per_sec=5.0),
    )
    res = await cs_store.check_many(
        [("ip", "198.51.100.1", "page", spec), ("net", "198.51.100.0/24", "page", spec)],
        now_ms=1_700_000_000_000,
    )
    assert res is not None and res[0].allowed is True and res[1] == -1
    assert cs_store.is_in_cooldown is False


@pytest.mark.asyncio
async def test_token_edge_provider_proxies_raw_path_and_dedup() -> None:
    from underhook import (
        CloudEventBatcher,
        Mode,
        Preset,
        Underhook,
        UnderhookMiddleware,
        underhook_dependency,
    )

    ua = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    )
    now_unix = 1_797_516_800

    eng = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE)
    eng.load_intelligence({"hosting_asns": [14061]})
    d_dc = eng.protect(
        headers={"user-agent": ua, "sec-fetch-mode": "navigate", "sec-fetch-site": "none"},
        client_ip="203.0.113.10",
        asn=14061,
        cloud_cidr_source="digitalocean",
        now_ms=now_unix * 1000,
    )
    assert d_dc.asn == 14061
    assert d_dc.client_kind.value == "hosting_scraper"
    d_anon = eng.protect(
        headers={"user-agent": ua, "sec-fetch-mode": "navigate", "sec-fetch-site": "none"},
        client_ip="203.0.113.10",
        asn=14061,
        is_anonymizer=True,
        now_ms=now_unix * 1000,
    )
    assert d_anon.client_kind.value == "browser_unverified"

    # 2. trusted_proxies=[""] fails closed (ignores spoofed CF-Connecting-IP / XFF)
    seen_buckets: list[str | None] = []

    async def capture_app(scope: dict[str, Any], _receive: Any, send: Any) -> None:
        seen_buckets.append(scope["underhook.decision"].network_bucket)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw_fail_closed = UnderhookMiddleware(capture_app, trusted_proxies=["  "])
    scope_fc: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/page",
        "client": ("198.51.100.77", 443),
        "headers": [
            (b"user-agent", ua.encode()),
            (b"sec-fetch-mode", b"navigate"),
            (b"sec-fetch-site", b"none"),
            (b"cf-connecting-ip", b"66.249.66.1"),
            (b"x-forwarded-for", b"66.249.66.1"),
        ],
    }

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b""}

    async def noop_send(_msg: dict[str, Any]) -> None:
        return None

    await mw_fail_closed(scope_fc, noop_receive, noop_send)
    assert seen_buckets[-1] == "198.51.100.0/24"

    # 3. edge_provider="cloudflare" ignores rival markers + raw_path preserves traversal
    seen_paths: list[str] = []
    batcher = CloudEventBatcher("uhk_py_r35", endpoint="http://mock", flush_interval_seconds=0)

    async def dep_app(scope: dict[str, Any], _receive: Any, send: Any) -> None:
        class _Req:
            def __init__(self, s: dict[str, Any]) -> None:
                self.scope = s
                self.method = s["method"]
                self.headers = {k.decode(): v.decode() for k, v in s["headers"]}

        dep = underhook_dependency(mw_cf, tier="expensive", cost=2.0)
        dec = await dep(_Req(scope))
        seen_paths.append(dec.network_bucket or "")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw_cf = UnderhookMiddleware(
        dep_app,
        edge_provider="cloudflare",
        cloud_batcher=batcher,
    )
    scope_cf: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/admin",
        "raw_path": b"/mcp/%2e%2e/admin",
        "client": ("10.0.0.5", 443),
        "headers": [
            (b"user-agent", ua.encode()),
            (b"sec-fetch-mode", b"navigate"),
            (b"sec-fetch-site", b"none"),
            (b"cf-ray", b"9abc-FRA"),
            (b"cf-connecting-ip", b"203.0.113.55"),
            (b"x-amz-cf-id", b"rival-dist"),
            (b"x-vercel-id", b"rival-vercel"),
        ],
    }
    await mw_cf(scope_cf, noop_receive, noop_send)
    assert seen_paths == ["203.0.113.0/24"]
    # Dependency re-evaluated and recorded telemetry; middleware must NOT emit a duplicate event!
    assert batcher.pending_count == 1
    await batcher.close()


@pytest.mark.asyncio
async def test_cookie_shadow_fastapi_signal_valkey_failopen_and_anti_spoof() -> None:
    # 1. TrustedProxies behind Nginx ignores CF-Connecting-IP / True-Client-IP even with trust_edge.
    seen_buckets: list[str | None] = []

    async def capture_app(scope: dict[str, Any], _receive: Any, send: Any) -> None:
        seen_buckets.append(scope["underhook.decision"].network_bucket)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b""}

    async def noop_send(_msg: dict[str, Any]) -> None:
        return None

    mw_nginx = UnderhookMiddleware(
        capture_app,
        engine=Underhook(preset=Preset.PUBLISHER, mode=Mode.SHADOW, trust_edge_headers=True),
        trusted_proxies=["10.0.0.0/8"],
    )
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36"
    await mw_nginx(
        {
            "type": "http",
            "method": "GET",
            "path": "/page",
            "client": ("10.0.0.2", 443),
            "headers": [
                (b"user-agent", ua.encode()),
                (b"cf-connecting-ip", b"66.249.66.1"),
                (b"true-client-ip", b"66.249.66.2"),
                (b"x-forwarded-for", b"198.51.100.61, 10.0.0.2"),
            ],
        },
        noop_receive,
        noop_send,
    )
    assert seen_buckets[-1] == "198.51.100.0/24"

    # 3. Pinned Cloudflare (default require_edge_ray=True) without trusted_proxies fails closed to
    # peer IP when CF-Ray is absent (rejecting both CF-Connecting-IP and X-Forwarded-For).
    mw_cf = UnderhookMiddleware(
        capture_app,
        engine=Underhook(
            preset=Preset.PUBLISHER,
            mode=Mode.SHADOW,
            edge_provider="cloudflare",
            trust_edge_headers=True,
        ),
    )
    await mw_cf(
        {
            "type": "http",
            "method": "GET",
            "path": "/page",
            "client": ("10.0.0.3", 443),
            "headers": [
                (b"user-agent", ua.encode()),
                (b"cf-connecting-ip", b"66.249.66.1"),
                (b"x-forwarded-for", b"198.51.100.62"),
            ],
        },
        noop_receive,
        noop_send,
    )
    assert seen_buckets[-1] == "10.0.0.0/24"

    # 3b. With explicit trusted_proxies, missing CF-Ray ignores CF-Connecting-IP and resolves XFF.
    mw_cf_proxy = UnderhookMiddleware(
        capture_app,
        engine=Underhook(
            preset=Preset.PUBLISHER,
            mode=Mode.SHADOW,
            edge_provider="cloudflare",
            trust_edge_headers=True,
        ),
        trusted_proxies=("10.0.0.0/8",),
    )
    await mw_cf_proxy(
        {
            "type": "http",
            "method": "GET",
            "path": "/page",
            "client": ("10.0.0.3", 443),
            "headers": [
                (b"user-agent", ua.encode()),
                (b"cf-connecting-ip", b"66.249.66.1"),
                (b"x-forwarded-for", b"198.51.100.62, 10.0.0.3"),
            ],
        },
        noop_receive,
        noop_send,
    )
    assert seen_buckets[-1] == "198.51.100.0/24"

    # 4. underhook_dependency resolves overridden signal_secret/cookie BEFORE extracting parts.
    import hashlib
    import hmac
    from datetime import UTC, datetime

    secret = "middleware-fastapi-signal-secret-012345"
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    mac = hmac.new(
        secret.encode("utf-8"),
        f"underhook:browser-signal:v1\n{today}\n198.51.100.0/24\n{ua}".encode(),
        hashlib.sha256,
    )
    tok = f"uhs1.{today}.{mac.hexdigest()[:32]}"
    mw_dep = UnderhookMiddleware(capture_app, preset=Preset.PUBLISHER, mode=Mode.SHADOW)
    dep = underhook_dependency(mw_dep, signal_secret=secret, signal_cookie_name="custom_sig")

    class _FakeReq:
        def __init__(self) -> None:
            self.scope: dict[str, Any] = {
                "type": "http",
                "method": "GET",
                "path": "/dep",
                "client": ("198.51.100.63", 443),
                "headers": [
                    (b"user-agent", ua.encode()),
                    (b"sec-fetch-mode", b"navigate"),
                    (b"sec-fetch-site", b"none"),
                    (b"cookie", f"custom_sig={tok}".encode()),
                ],
            }
            self.method = "GET"
            self.headers = {k.decode(): v.decode() for k, v in self.scope["headers"]}

    dep_dec = await dep(_FakeReq())
    assert dep_dec.client_kind == ClientKind.BROWSER_VERIFIED

    # 5. ValkeyDualBucketStore fails open gracefully on malformed non-integer Lua reply.
    class _MalformedRedis:
        async def evalsha(self, *_args: Any, **_kwargs: Any) -> Any:
            return [None, "not-an-int", 0]

        async def eval(self, *_args: Any, **_kwargs: Any) -> Any:
            return [None, "not-an-int", 0]

    store = ValkeyDualBucketStore(_MalformedRedis(), daily_secret="test-secret")
    res = await store.check(
        namespace="ip",
        subject="198.51.100.64",
        tier="page",
        spec=DualBucketSpec(
            long=BucketSpec(burst=10, refill_per_sec=1.0),
            short=BucketSpec(burst=5, refill_per_sec=1.0),
        ),
    )
    assert res is None
    assert store.is_in_cooldown is True

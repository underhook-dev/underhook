"""hardening tests for Valkey stateless eval, admission, signal, and IPv6."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from underhook import (
    Mode,
    Preset,
    Underhook,
    UnderhookMiddleware,
    underhook_dependency,
)


@pytest.mark.asyncio
async def test_valkey_stateless_edge_headers_cf_gate_debug_cache_fastapi_and_nan() -> None:
    """Regression suite for Python SDK & Lua hardening."""

    from underhook import (
        ClientKind,
        ValkeyDualBucketStore,
    )
    from underhook.valkey import (
        BucketOutcome,
        BucketSpec,
        DualBucketSpec,
        load_dual_token_bucket_lua,
    )

    # 1. Valkey runs BEFORE stateful 1/N local LRU failover so process_share=4 does NOT
    #    prematurely throttle at 1/4 while Valkey is healthy.
    class _FakeValkeyClient:
        def __init__(self) -> None:
            self.calls: list[tuple[Any, ...]] = []
            self.fail = False

        async def evalsha(self, _sha: str, _numkeys: int, *args: Any) -> list[int]:
            if self.fail:
                raise ConnectionError("valkey down")
            self.calls.append(args)
            return [1, 10, 0]

        async def eval(self, _script: str, _numkeys: int, *args: Any) -> list[int]:
            return await self.evalsha("", _numkeys, *args)

    fake_client = _FakeValkeyClient()
    vk_store = ValkeyDualBucketStore(fake_client, daily_secret="test-secret")
    # Local burst=4 with process_share=4 -> local per-replica burst is 1!
    shared_engine = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        config={
            "process_share": 4,
            "tiers": {
                "page": {
                    "per_ip": {
                        "long": {"burst": 4.0, "refill_per_sec": 0.001},
                        "short": {"burst": 4.0, "refill_per_sec": 0.001},
                    },
                    "per_network": {
                        "long": {"burst": 8.0, "refill_per_sec": 0.001},
                        "short": {"burst": 8.0, "refill_per_sec": 0.001},
                    },
                }
            },
        },
    )

    async def ok_app(_scope: Any, _receive: Any, send: Any) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"cache-control", b"public, max-age=3600"),
                    (b"vary", b"Accept-Encoding"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"ok"})

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    mw_vk = UnderhookMiddleware(ok_app, engine=shared_engine, valkey_store=vk_store)
    ua_bytes = (
        b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        b"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
    )
    for _ in range(3):
        statuses: list[int] = []

        async def _send(msg: dict[str, Any], out: list[int] = statuses) -> None:
            if msg["type"] == "http.response.start":
                out.append(msg["status"])

        await mw_vk(
            {
                "type": "http",
                "method": "GET",
                "path": "/docs",
                "client": ("198.51.100.33", 443),
                "headers": [
                    (b"user-agent", ua_bytes),
                    (b"sec-fetch-mode", b"navigate"),
                    (b"sec-fetch-site", b"none"),
                    (b"sec-fetch-dest", b"document"),
                ],
            },
            noop_receive,
            _send,
        )
        assert statuses == [200], "Valkey healthy must not prematurely throttle at 1/N local share"
    assert len(fake_client.calls) >= 3

    # 2. ValkeyDualBucketStore clamps NaN cost to 1.0 and Lua script contains is_finite guard.
    fake_client.calls.clear()
    out = await vk_store.check(
        namespace="ip",
        subject="198.51.100.33",
        tier="page",
        spec=DualBucketSpec(
            long=BucketSpec(burst=10.0, refill_per_sec=1.0),
            short=BucketSpec(burst=5.0, refill_per_sec=1.0),
        ),
        cost=float("nan"),
        now_ms=1_797_000_000_000,
    )
    assert isinstance(out, BucketOutcome)
    assert fake_client.calls[0][2] == 1.0
    assert "is_finite" in load_dual_token_bucket_lua()

    # 3. trusted_edge_headers auto-enables trust_edge_headers on default engine;
    #    non-Cloudflare trusted_proxies ignores spoofed CF-Connecting-IP;
    #    debug_authorized forces Cache-Control: private, no-store + Vary: X-Underhook-Debug-Key;
    #    untrusted peer CF-JA4 is scrubbed.
    captured_edge: list[Any] = []

    async def capture_edge_app(scope: Any, _receive: Any, send: Any) -> None:
        captured_edge.append(scope["underhook.decision"])
        await ok_app(scope, _receive, send)

    mw_edge = UnderhookMiddleware(
        capture_edge_app,
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        trusted_edge_headers=("x-underhook-verified-bot",),
        debug_key="py-debug-secret-1",
    )
    resp_hdrs: list[tuple[bytes, bytes]] = []

    async def _send_hdrs(msg: dict[str, Any]) -> None:
        if msg["type"] == "http.response.start":
            resp_hdrs.extend(msg["headers"])

    await mw_edge(
        {
            "type": "http",
            "method": "GET",
            "path": "/sitemap.xml",
            "client": ("66.249.66.1", 443),
            "headers": [
                (
                    b"user-agent",
                    b"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                ),
                (b"cf-ray", b"9abc1234-fra"),
                (b"x-underhook-verified-bot", b"Search Engine Crawler"),
                (b"x-underhook-debug-key", b"py-debug-secret-1"),
            ],
        },
        noop_receive,
        _send_hdrs,
    )
    assert captured_edge[-1].client_kind is ClientKind.VERIFIED_SEARCH_PRIMARY
    hdr_map = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in resp_hdrs}
    assert hdr_map["cache-control"] == "private, no-store"
    assert "X-Underhook-Debug-Key" in hdr_map["vary"]
    assert "Accept-Encoding" in hdr_map["vary"]

    # Non-Cloudflare trusted_proxies ignores spoofed CF-Connecting-IP in favor of XFF.
    mw_proxy = UnderhookMiddleware(
        capture_edge_app,
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        trusted_proxies=("10.0.0.0/8",),
    )
    await mw_proxy(
        {
            "type": "http",
            "method": "GET",
            "path": "/pricing",
            "client": ("10.0.0.5", 443),
            "headers": [
                (b"cf-connecting-ip", b"66.249.66.1"),
                (b"x-forwarded-for", b"198.51.100.77, 10.0.0.5"),
                (b"user-agent", ua_bytes),
            ],
        },
        noop_receive,
        lambda _m: asyncio.sleep(0),
    )
    assert captured_edge[-1].network_bucket == "198.51.100.0/24"

    # 4. underhook_dependency inherits trust_client_ip_headers=False from UnderhookMiddleware AND
    #    re-evaluates when route requests a stricter tier or higher cost instead of blindly reusing.
    mw_strict = UnderhookMiddleware(
        ok_app,
        engine=Underhook(
            preset=Preset.PUBLISHER,
            mode=Mode.LIVE,
            config={
                "tiers": {
                    "page": {
                        "per_ip": {
                            "long": {"burst": 20.0, "refill_per_sec": 1.0},
                            "short": {"burst": 20.0, "refill_per_sec": 1.0},
                        },
                        "per_network": {
                            "long": {"burst": 40.0, "refill_per_sec": 1.0},
                            "short": {"burst": 40.0, "refill_per_sec": 1.0},
                        },
                    },
                    "expensive": {
                        "per_ip": {
                            "long": {"burst": 1.0, "refill_per_sec": 0.001},
                            "short": {"burst": 1.0, "refill_per_sec": 0.001},
                        },
                        "per_network": {
                            "long": {"burst": 2.0, "refill_per_sec": 0.001},
                            "short": {"burst": 2.0, "refill_per_sec": 0.001},
                        },
                    },
                }
            },
        ),
        trust_client_ip_headers=False,
    )
    dep_direct = underhook_dependency(mw_strict, tier="page", reuse_middleware_decision=False)
    spoof_req = SimpleNamespace(
        method="GET",
        url=SimpleNamespace(path="/direct"),
        client=SimpleNamespace(host="203.0.113.55"),
        headers={
            "cf-connecting-ip": "66.249.66.1",
            "x-forwarded-for": "66.249.66.1",
            "user-agent": ua_bytes.decode("latin-1"),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-dest": "document",
        },
        state=SimpleNamespace(),
        scope={"state": {}},
    )
    direct_dec = await dep_direct(spoof_req)
    assert direct_dec.network_bucket == "203.0.113.0/24", (
        "underhook_dependency must inherit trust_client_ip_headers=False from middleware"
    )

    # Middleware ran on tier='page', cost=1.0 -> route dependency for tier='expensive', cost=5.0
    # MUST re-evaluate (and raise 429) instead of reusing the middleware 'page' allow decision!
    dep_expensive = underhook_dependency(mw_strict, tier="expensive", cost=5.0)
    page_dec = mw_strict.engine.protect(
        headers={
            "user-agent": ua_bytes.decode("latin-1"),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
        },
        path="/search",
        tier="page",
        cost=1.0,
        client_ip="203.0.113.56",
    )
    assert page_dec.allowed is True
    stricter_req = SimpleNamespace(
        method="GET",
        url=SimpleNamespace(path="/search"),
        client=SimpleNamespace(host="203.0.113.56"),
        headers={
            "user-agent": ua_bytes.decode("latin-1"),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
        },
        state=SimpleNamespace(
            underhook=page_dec,
            underhook_ref_id="uh_ref_testpage",
            underhook_tier="page",
            underhook_cost=1.0,
        ),
        scope={"state": {}},
    )
    with pytest.raises(Exception) as exc_info:
        await dep_expensive(stricter_req)
    assert getattr(exc_info.value, "status_code", None) == 429


@pytest.mark.asyncio
async def test_valkey_admission_fastapi_signal_amz_scrub_and_mapped_ipv6() -> None:
    import hashlib
    import hmac
    from datetime import UTC, datetime

    from underhook import (
        ClientKind,
        ValkeyDualBucketStore,
    )

    def _mint_signal(secret: bytes | str, day: str, net: str, user_agent: str) -> str:
        key = secret.encode("utf-8") if isinstance(secret, str) else secret
        mac = hmac.new(
            key, f"underhook:browser-signal:v1\n{day}\n{net}\n{user_agent}".encode(), hashlib.sha256
        )
        return f"uhs1.{day}.{mac.hexdigest()[:32]}"

    ua = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
    )

    async def ok_app(scope: Any, _receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    # 1. IPv4-mapped IPv6 trusted_proxies CIDR normalization through Rust gateway.
    mw_mapped = UnderhookMiddleware(
        ok_app,
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        trusted_proxies=["::ffff:10.0.0.0/104"],
    )
    mapped_act = mw_mapped.engine.handle_request(
        {
            "method": "GET",
            "raw_path_and_query": "/mapped",
            "peer_ip": "10.1.2.3",
            "headers": [
                ["user-agent", ua],
                ["sec-fetch-mode", "navigate"],
                ["sec-fetch-site", "none"],
                ["x-forwarded-for", "0:0:0:0:0:ffff:203.0.113.5"],
            ],
            "now_ms": 1_760_000_000_000,
            "entropy_hex": "aa" * 16,
        }
    )
    assert mapped_act["decision"]["network_bucket"] == "203.0.113.0/24"

    # 2. FastAPI underhook_dependency(middleware) captures X-Underhook-Signal BEFORE stripping.
    fixed_dt = datetime(2026, 12, 18, 1, 0, 0, tzinfo=UTC)
    secret = "test-signal-secret-middleware-32bytes!"
    mw_sig = UnderhookMiddleware(
        ok_app,
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        signal_secret=secret,
        now_fn=lambda: fixed_dt,
    )
    sig_tok = _mint_signal(secret, "2026-12-18", "203.0.113.0/24", ua)
    dep_sig = underhook_dependency(mw_sig)
    req_sig = SimpleNamespace(
        method="GET",
        url=SimpleNamespace(path="/article"),
        client=SimpleNamespace(host="203.0.113.42"),
        headers={
            "user-agent": ua,
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "x-underhook-signal": sig_tok,
            "x-amz-cf-id": "forged-dist",
            "cloudfront-viewer-asn": "36183",
        },
        state=SimpleNamespace(),
        scope={"state": {}},
    )
    dec_sig = await dep_sig(req_sig)
    assert dec_sig.client_kind is ClientKind.BROWSER_VERIFIED
    assert dec_sig.asn is None

    # 3. ASGI with valkey_store + acquire_slot:
    #    - authenticated users are NEVER shed even when pool is saturated
    #    - unauthenticated shed returns Retry-After from admission.retry_after_seconds (17)
    #    - multi-key Valkey check uses atomic check_many (1 call, zero leaked tokens when shed)
    #    - Shadow mode never mutates live slots
    class MultiKeyFakeRedis:
        def __init__(self) -> None:
            self.calls: list[tuple[int, tuple[Any, ...]]] = []

        async def evalsha(self, _sha: str, numkeys: int, *args: Any) -> list[int]:
            self.calls.append((numkeys, args))
            return [1, 10, 0, 0]

        async def eval(self, _script: str, numkeys: int, *args: Any) -> list[int]:
            self.calls.append((numkeys, args))
            return [1, 10, 0, 0]

    vk_redis = MultiKeyFakeRedis()
    vk_store = ValkeyDualBucketStore(vk_redis, daily_secret="test-valkey-secret-r23")
    eng_live = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        admission={
            "total_slots": 1,
            "retry_after_seconds": 17,
            "pool_limits": {
                "verified_browser": 1,
                "unverified_browser": 1,
            },
        },
    )
    # Saturate the single slot so next unauthenticated request sheds.
    slot_holder = eng_live.fork(acquire_slot=True).handle_request(
        {
            "method": "GET",
            "raw_path_and_query": "/hold",
            "peer_ip": "198.51.100.1",
            "headers": [
                ["user-agent", ua],
                ["sec-fetch-mode", "navigate"],
                ["sec-fetch-site", "none"],
            ],
            "now_ms": 1_760_000_000_000,
            "entropy_hex": "bb" * 16,
        }
    )
    held_tok = int(slot_holder["slot_token"])
    try:
        mw_vk_auth = UnderhookMiddleware(
            ok_app,
            engine=eng_live,
            valkey_store=vk_store,
            acquire_slot=True,
            auth_resolver=lambda scope: (scope.get("path") == "/authed", "u1"),
        )

        # Authenticated request MUST NOT be shed (200 OK).
        auth_statuses: list[int] = []

        async def _send_auth(msg: dict[str, Any]) -> None:
            if msg["type"] == "http.response.start":
                auth_statuses.append(msg["status"])

        await mw_vk_auth(
            {
                "type": "http",
                "method": "GET",
                "path": "/authed",
                "client": ("198.51.100.10", 443),
                "headers": [
                    (b"user-agent", ua.encode("latin-1")),
                    (b"sec-fetch-mode", b"navigate"),
                    (b"sec-fetch-site", b"none"),
                ],
            },
            noop_receive,
            _send_auth,
        )
        assert auth_statuses == [200]

        # Unauthenticated request MUST shed with 503 + Retry-After: 17 and zero Valkey calls.
        vk_redis.calls.clear()
        shed_status: list[int] = []
        shed_hdrs: dict[str, str] = {}

        async def _send_shed(msg: dict[str, Any]) -> None:
            if msg["type"] == "http.response.start":
                shed_status.append(msg["status"])
                for k, v in msg["headers"]:
                    shed_hdrs[k.decode("latin-1").lower()] = v.decode("latin-1")

        await mw_vk_auth(
            {
                "type": "http",
                "method": "GET",
                "path": "/public",
                "client": ("198.51.100.11", 443),
                "headers": [
                    (b"user-agent", ua.encode("latin-1")),
                    (b"sec-fetch-mode", b"navigate"),
                    (b"sec-fetch-site", b"none"),
                ],
            },
            noop_receive,
            _send_shed,
        )
        assert shed_status == [503]
        assert shed_hdrs.get("retry-after") == "17"
        assert len(vk_redis.calls) == 0, "shed request must NOT debit Valkey buckets"
    finally:
        eng_live.release_slot(held_tok)

    # Normal non-shed request hits atomic multi-key check_many in one Redis call (numkeys >= 2).
    vk_redis.calls.clear()
    ok_statuses: list[int] = []

    async def _send_ok(msg: dict[str, Any]) -> None:
        if msg["type"] == "http.response.start":
            ok_statuses.append(msg["status"])

    await mw_vk_auth(
        {
            "type": "http",
            "method": "GET",
            "path": "/public",
            "client": ("198.51.100.12", 443),
            "headers": [
                (b"user-agent", ua.encode("latin-1")),
                (b"sec-fetch-mode", b"navigate"),
                (b"sec-fetch-site", b"none"),
            ],
        },
        noop_receive,
        _send_ok,
    )
    assert ok_statuses == [200]
    assert len(vk_redis.calls) == 1 and vk_redis.calls[0][0] >= 2

    # Shadow mode with valkey_store + acquire_slot MUST NOT mutate live admission slots.
    eng_shadow = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        admission={
            "total_slots": 1,
            "retry_after_seconds": 17,
            "pool_limits": {"unverified_browser": 1},
        },
    )
    in_handler_slot_free = False

    async def check_slot_app(scope: Any, _receive: Any, send: Any) -> None:
        nonlocal in_handler_slot_free
        # If Shadow mode didn't hold the live slot, a live fork can acquire the 1 available slot.
        probe = eng_shadow.fork(mode=Mode.LIVE, acquire_slot=True).handle_request(
            {
                "method": "GET",
                "raw_path_and_query": "/probe-slot",
                "peer_ip": "198.51.100.2",
                "headers": [
                    ["user-agent", ua],
                    ["sec-fetch-mode", "navigate"],
                    ["sec-fetch-site", "none"],
                ],
                "now_ms": 1_760_000_000_000,
                "entropy_hex": "cc" * 16,
            }
        )
        in_handler_slot_free = probe["action"] == "forward" and probe["slot_token"] is not None
        if probe.get("slot_token") is not None:
            eng_shadow.release_slot(int(probe["slot_token"]))
        await ok_app(scope, _receive, send)

    mw_shadow = UnderhookMiddleware(
        check_slot_app,
        engine=eng_shadow,
        valkey_store=vk_store,
        acquire_slot=True,
    )
    await mw_shadow(
        {
            "type": "http",
            "method": "GET",
            "path": "/shadow-slot",
            "client": ("198.51.100.13", 443),
            "headers": [
                (b"user-agent", ua.encode("latin-1")),
                (b"sec-fetch-mode", b"navigate"),
                (b"sec-fetch-site", b"none"),
            ],
        },
        noop_receive,
        _send_ok,
    )
    assert in_handler_slot_free is True, "Shadow mode must never hold/mutate live admission slots"

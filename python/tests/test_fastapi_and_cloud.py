"""Tests for FastAPI Depends() helpers and async CloudEventBatcher telemetry sink."""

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
    ClientKind,
    CloudEventBatcher,
    Conclusion,
    Mode,
    Preset,
    Underhook,
    UnderhookMiddleware,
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

STALE_BROWSER_HEADERS = {
    "user-agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36"
    ),
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "none",
}

SPOOFED_BROWSER_HEADERS = {
    "user-agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ),
}


@pytest.mark.asyncio
async def test_cloud_event_batcher_raw_ip_and_prefix_only_contracts() -> None:
    sent_requests: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    async def fake_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        sent_requests.append((url, headers, json.loads(body.decode("utf-8"))))
        return 202

    uh = Underhook(preset=Preset.PUBLISHER, mode=Mode.SHADOW)
    dec = uh.protect(
        headers={
            **STALE_BROWSER_HEADERS,
            "host": "example.com",
            "cf-ipcountry": "DE",
            "cf-ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
            "cookie": "session=top-secret-cookie",
            "authorization": "Bearer top-secret-token",
        },
        method="GET",
        path="/guides/python",
        tier="page",
        client_ip="203.0.113.42",
        now_ms=1_700_000_000_000,
    )

    # 1. raw_ip mode emits exact client_ip and never leaks cookies/auth headers.
    raw_batcher = CloudEventBatcher(
        "uhk_ing_py_raw",
        endpoint="http://mock",
        site="example.com",
        privacy_mode="raw_ip",
        batch_size=10,
        flush_interval_seconds=0.0,
        sender=fake_sender,
        now_ms_fn=lambda: 1_700_000_000_123,
    )
    raw_batcher.record(
        dec,
        host="example.com",
        method="GET",
        path="/guides/python",
        status=200,
        client_ip="203.0.113.42",
        country="DE",
        ja4="t13d1516h2_8daaf6152771_e5627efa2ab1",
        tier="page",
    )
    assert raw_batcher.pending_count == 1
    res = await raw_batcher.flush()
    assert res.ok is True
    assert res.skipped is False
    assert res.sent == 1
    assert raw_batcher.pending_count == 0

    url, headers, payload = sent_requests[0]
    assert url == "http://mock/v1/events"
    assert headers["Authorization"] == "Bearer uhk_ing_py_raw"
    serialized = json.dumps(payload)
    assert "203.0.113.42" in serialized
    assert "top-secret-cookie" not in serialized
    assert "top-secret-token" not in serialized

    event = payload["events"][0]
    assert event["ts_ms"] == 1_700_000_000_123
    assert event["source"] == "sdk"
    assert event["privacy_mode"] == "raw_ip"
    assert event["client_ip"] == "203.0.113.42"
    assert event["network_bucket"] == "203.0.113.0/24"
    assert event["client_kind"] == "stale_browser"
    assert event["country"] == "DE"
    assert event["status"] == 200
    await raw_batcher.close()

    # 2. prefix_only mode omits client_ip while keeping network_bucket.
    prefix_batcher = CloudEventBatcher(
        "uhk_ing_py_prefix",
        endpoint="http://mock",
        site="example.com",
        privacy_mode="prefix_only",
        batch_size=10,
        flush_interval_seconds=0.0,
        sender=fake_sender,
        now_ms_fn=lambda: 1_700_000_000_456,
    )
    prefix_batcher.record(
        dec,
        host="example.com",
        method="GET",
        path="/privacy",
        client_ip="203.0.113.99",
    )
    res2 = await prefix_batcher.flush()
    assert res2.ok is True
    assert res2.sent == 1
    prefix_event = sent_requests[1][2]["events"][0]
    assert "client_ip" not in prefix_event
    assert prefix_event["privacy_mode"] == "prefix_only"
    assert prefix_event["network_bucket"] == "203.0.113.0/24"
    assert "203.0.113.99" not in json.dumps(prefix_event)
    await prefix_batcher.close()


@pytest.mark.asyncio
async def test_cloud_event_batcher_fail_open_timeout_overflow_and_auto_batch() -> None:
    uh = Underhook(preset=Preset.PUBLISHER, mode=Mode.SHADOW)
    dec = uh.protect(headers=MODERN_BROWSER_HEADERS, client_ip="198.51.100.10")

    # 1. Timeout fails open cleanly without raising.
    async def slow_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        await asyncio.sleep(0.3)
        return 202

    timeout_batcher = CloudEventBatcher(
        "uhk_ing_timeout",
        endpoint="http://mock",
        timeout_seconds=0.03,
        flush_interval_seconds=0.0,
        sender=slow_sender,
    )
    timeout_batcher.record(dec, method="GET", path="/slow")
    timeout_res = await timeout_batcher.flush()
    assert timeout_res.ok is False
    assert timeout_res.error == "telemetry_flush_timeout"
    await timeout_batcher.close()

    # 2. HTTP 500 and network errors fail open cleanly.
    async def err_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        return 500

    err_batcher = CloudEventBatcher(
        "uhk_ing_500",
        endpoint="http://mock",
        flush_interval_seconds=0.0,
        sender=err_sender,
    )
    err_batcher.record(dec, method="GET", path="/err")
    err_res = await err_batcher.flush()
    assert err_res.ok is False
    assert err_res.error == "http_500"
    await err_batcher.close()

    # 3. Overflow drops oldest events and auto-flush triggers on batch_size.
    seen_paths: list[str] = []

    async def capture_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        data = json.loads(body.decode("utf-8"))
        for ev in data["events"]:
            seen_paths.append(ev["path"])
        return 202

    overflow_batcher = CloudEventBatcher(
        "uhk_ing_overflow",
        endpoint="http://mock",
        batch_size=10,
        max_queue_size=2,
        flush_interval_seconds=0.0,
        sender=capture_sender,
    )
    # Record 3 events with max_queue_size=2 -> oldest (/a) dropped, /b and /c kept.
    overflow_batcher.record(dec, path="/a")
    overflow_batcher.record(dec, path="/b")
    overflow_batcher.record(dec, path="/c")
    assert overflow_batcher.pending_count == 2
    await overflow_batcher.close()
    assert seen_paths == ["/b", "/c"]

    # Auto-batch flush triggers automatically when batch_size is reached.
    auto_paths: list[str] = []

    async def auto_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        for ev in json.loads(body.decode("utf-8"))["events"]:
            auto_paths.append(ev["path"])
        return 202

    auto_batcher = CloudEventBatcher(
        "uhk_ing_auto",
        endpoint="http://mock",
        batch_size=2,
        flush_interval_seconds=0.0,
        sender=auto_sender,
    )
    auto_batcher.record(dec, path="/auto1")
    auto_batcher.record(dec, path="/auto2")
    await auto_batcher.close()
    assert auto_paths == ["/auto1", "/auto2"]

    # 4. Disabled batcher (no api_key) makes zero network calls.
    called = 0

    async def never_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        nonlocal called
        called += 1
        return 202

    disabled = CloudEventBatcher(None, sender=never_sender)
    disabled.record(dec, path="/noop")
    assert disabled.is_enabled is False
    assert disabled.pending_count == 0
    res = await disabled.flush()
    assert res.skipped is True
    assert called == 0


@pytest.mark.asyncio
async def test_asgi_middleware_wires_cloud_telemetry_and_get_underhook_decision() -> None:
    captured: list[dict[str, Any]] = []

    async def fake_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        captured.extend(json.loads(body.decode("utf-8"))["events"])
        return 202

    seen_decision_kind: list[str] = []

    async def handler(request: Request) -> JSONResponse:
        dec = get_underhook_decision(request)
        assert dec is not None
        seen_decision_kind.append(dec.client_kind.value)
        return JSONResponse({"kind": dec.client_kind.value})

    app = Starlette(routes=[Route("/items", handler)])
    batcher = CloudEventBatcher(
        "uhk_ing_asgi",
        endpoint="http://mock",
        site="shop.example.com",
        privacy_mode="prefix_only",
        batch_size=50,
        flush_interval_seconds=0.0,
        sender=fake_sender,
    )
    engine = Underhook(preset=Preset.ECOMMERCE, mode=Mode.SHADOW)
    wrapped = UnderhookMiddleware(
        app,
        engine=engine,
        cloud_batcher=batcher,
    )

    transport = httpx.ASGITransport(app=wrapped)
    async with httpx.AsyncClient(
        transport=transport, base_url="https://shop.example.com"
    ) as client:
        resp = await client.get(
            "/items",
            headers={
                **SPOOFED_BROWSER_HEADERS,
                "x-forwarded-for": "203.0.113.55",
                "x-vercel-id": "iad1::12345",
                "x-vercel-ip-country": "US",
            },
        )
        assert resp.status_code == 200
        assert resp.json() == {"kind": "spoofed_browser"}

    assert seen_decision_kind == ["spoofed_browser"]
    flush_res = await wrapped.flush_telemetry()
    assert flush_res.ok is True
    assert flush_res.sent == 1
    assert captured[0]["client_kind"] == "spoofed_browser"
    assert captured[0]["country"] == "US"
    assert captured[0]["status"] == 200
    assert "client_ip" not in captured[0]
    assert str(captured[0].get("ref_id", "")).startswith("uh_ref_")
    await wrapped.close()


@pytest.mark.asyncio
async def test_asgi_disclosure_boundary_debug_key_and_telemetry_ref_correlation() -> None:
    captured: list[dict[str, Any]] = []
    seen_downstream_headers: dict[str, str] = {}

    async def fake_sender(_url: str, _hdrs: dict[str, str], body: bytes, _t: float) -> int:
        payload = json.loads(body.decode("utf-8"))
        captured.extend(payload["events"])
        return 202

    async def ok_endpoint(request: Request) -> JSONResponse:
        seen_downstream_headers.clear()
        seen_downstream_headers.update(dict(request.headers))
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/checkout", ok_endpoint)])
    batcher = CloudEventBatcher(
        "uhk_ing_test_py_ref_1234",
        batch_size=10,
        flush_interval_seconds=0,
        sender=fake_sender,
    )
    wrapped = UnderhookMiddleware(
        app,
        engine=Underhook(preset=Preset.ECOMMERCE, mode=Mode.LIVE),
        cloud_batcher=batcher,
        expose_headers=True,
        debug_key="py-debug-secret-800",
    )

    transport = httpx.ASGITransport(app=wrapped)
    async with httpx.AsyncClient(transport=transport, base_url="https://example.test") as client:
        # 1. Blocked request with wrong debug key: opaque ref only,
        # zero risk/client-kind/rule/action headers.
        blocked = await client.get(
            "/checkout",
            headers={
                **SPOOFED_BROWSER_HEADERS,
                "accept": "application/json",
                "cf-connecting-ip": "198.51.100.71",
                "x-underhook-debug-key": "wrong-secret",
            },
        )
        assert blocked.status_code == 403
        blocked_ref = blocked.headers["x-underhook-ref"]
        assert blocked_ref.startswith("uh_ref_")
        assert blocked.json()["ref"] == blocked_ref
        for leaked in (
            "x-underhook-risk",
            "x-underhook-client-kind",
            "x-underhook-action",
            "x-underhook-rule",
        ):
            assert leaked not in blocked.headers

        # 2. Blocked request with matching debug key: unlocks verbose headers + opaque ref.
        debug_blocked = await client.get(
            "/checkout",
            headers={
                **SPOOFED_BROWSER_HEADERS,
                "accept": "application/json",
                "cf-connecting-ip": "198.51.100.72",
                "x-underhook-debug-key": "py-debug-secret-800",
            },
        )
        assert debug_blocked.status_code == 403
        assert debug_blocked.headers["x-underhook-ref"].startswith("uh_ref_")
        assert "x-underhook-risk" in debug_blocked.headers
        assert "x-underhook-client-kind" in debug_blocked.headers

        # 3. Allowed request scrubs x-underhook-debug-key before origin handler.
        allowed = await client.get(
            "/checkout",
            headers={
                **MODERN_BROWSER_HEADERS,
                "cf-connecting-ip": "198.51.100.73",
                "x-underhook-debug-key": "py-debug-secret-800",
            },
        )
        assert allowed.status_code == 200
        assert "x-underhook-debug-key" not in seen_downstream_headers
        assert seen_downstream_headers["x-underhook-ref"].startswith("uh_ref_")

    await batcher.flush()
    assert any(ev.get("ref_id") == blocked_ref for ev in captured)
    await wrapped.close()


@pytest.mark.asyncio
async def test_fastapi_underhook_dependency_duck_typed_and_starlette_integration() -> None:
    engine = Underhook(preset=Preset.ECOMMERCE, mode=Mode.LIVE)

    # 1. Dependency annotates request as starlette.requests.Request so FastAPI Depends() injects it.
    dep_enforce = underhook_dependency(engine, tier="api", mode="enforce")
    assert dep_enforce.__annotations__["request"] is Request

    # 2. Pure duck-typed request object (works without FastAPI installed).
    good_req = SimpleNamespace(
        method="GET",
        url=SimpleNamespace(path="/api/profile"),
        headers={
            **MODERN_BROWSER_HEADERS,
            "cf-connecting-ip": "198.51.100.21",
            "x-underhook-action": "forged",
        },
        client=SimpleNamespace(host="10.0.0.1"),
        state=SimpleNamespace(),
        scope={},
    )
    decision = await dep_enforce(good_req)
    assert decision.allowed is True
    assert decision.client_kind is ClientKind.BROWSER_UNVERIFIED
    assert get_underhook_decision(good_req) is decision

    # 3. Spoofed browser raises HTTPException(403) in enforce mode without leaking internals.
    bad_req = SimpleNamespace(
        method="POST",
        url=SimpleNamespace(path="/api/checkout"),
        headers={
            **SPOOFED_BROWSER_HEADERS,
            "cf-connecting-ip": "198.51.100.22",
        },
        client=SimpleNamespace(host="10.0.0.2"),
        state=SimpleNamespace(),
        scope={},
    )
    with pytest.raises(StarletteHTTPException) as exc_info:
        await dep_enforce(bad_req)
    assert exc_info.value.status_code == 403
    assert exc_info.value.headers is not None
    assert exc_info.value.headers["Cache-Control"] == "no-store"
    assert exc_info.value.headers["X-Underhook-Ref"].startswith("uh_ref_")
    assert isinstance(exc_info.value.detail, dict)
    assert exc_info.value.detail["ref"] == exc_info.value.headers["X-Underhook-Ref"]
    assert "policy_spoofed_browser" not in str(exc_info.value.detail)

    # 4. Same request passes in shadow mode and stores decision for get_underhook_decision().
    dep_shadow = underhook_dependency(engine, mode="shadow", reuse_middleware_decision=False)
    shadow_req = SimpleNamespace(
        method="POST",
        url=SimpleNamespace(path="/api/checkout"),
        headers={
            **SPOOFED_BROWSER_HEADERS,
            "cf-connecting-ip": "198.51.100.23",
        },
        client=SimpleNamespace(host="10.0.0.3"),
        state=SimpleNamespace(),
        scope={},
    )
    shadow_dec = await dep_shadow(shadow_req)
    assert shadow_dec.conclusion is Conclusion.CHALLENGE
    assert get_underhook_decision(shadow_req) is shadow_dec

    # 5. Reuses middleware-attached decision when present.
    called_guard = 0

    def counting_guard(_req: Any) -> Any:
        nonlocal called_guard
        called_guard += 1
        return decision

    dep_reuse = underhook_dependency(counting_guard, reuse_middleware_decision=True)
    reused = await dep_reuse(good_req)
    assert reused is decision
    assert called_guard == 0

    # 6. Fails open cleanly when guard raises an internal error.
    def broken_guard(_req: Any) -> Any:
        raise RuntimeError("engine crashed")

    dep_fail_open = underhook_dependency(broken_guard, fail_open=True)
    fallback_req = SimpleNamespace(
        method="GET",
        url=SimpleNamespace(path="/open"),
        headers={},
        client=None,
        state=SimpleNamespace(),
        scope={},
    )
    fallback = await dep_fail_open(fallback_req)
    assert fallback.allowed is True
    assert fallback.conclusion is Conclusion.ALLOW


@pytest.mark.asyncio
async def test_middleware_shadow_and_dependency_correlate_ref_and_strip_debug_key() -> None:
    captured: list[dict[str, Any]] = []

    def sender(_url: str, _headers: dict[str, str], body: bytes, _timeout: float) -> int:
        payload = json.loads(body.decode("utf-8"))
        captured.extend(payload["events"])
        return 202

    batcher = CloudEventBatcher(
        "uhk_ing_py_ref_corr",
        endpoint="https://cloud.example.test",
        batch_size=50,
        flush_interval_seconds=0.0,
        sender=sender,
    )
    engine = Underhook(preset=Preset.ECOMMERCE, mode=Mode.SHADOW)
    seen_route_headers: dict[str, str] = {}

    mw_ref: list[UnderhookMiddleware] = []

    async def route_endpoint(request: Request) -> JSONResponse:
        seen_route_headers.clear()
        seen_route_headers.update({k.lower(): v for k, v in request.headers.items()})
        dep = underhook_dependency(mw_ref[0], mode="enforce")
        await dep(request)
        return JSONResponse({"ok": True})

    async def http_exc_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            {"detail": exc.detail},
            status_code=exc.status_code,
            headers=exc.headers,
        )

    starlette_app = Starlette(
        routes=[Route("/checkout", route_endpoint, methods=["GET"])],
        exception_handlers={StarletteHTTPException: http_exc_handler},  # type: ignore[dict-item]
    )
    wrapped = UnderhookMiddleware(
        starlette_app,
        engine=engine,
        mode=Mode.SHADOW,
        debug_key="py-corr-debug-secret",
        trusted_edge_headers=("x-underhook-debug-key", "x-underhook-asn"),
        cloud_batcher=batcher,
    )
    mw_ref.append(wrapped)

    transport = httpx.ASGITransport(app=wrapped)  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=transport, base_url="https://example.test") as client:
        # 1. Middleware runs in shadow, dependency enforces -> exact same uh_ref_ in response
        #    and telemetry.
        denied = await client.get(
            "/checkout",
            headers={
                **SPOOFED_BROWSER_HEADERS,
                "cf-connecting-ip": "198.51.100.81",
                "x-underhook-debug-key": "wrong-secret",
            },
        )
        assert denied.status_code == 403
        resp_ref = denied.headers["x-underhook-ref"]
        assert resp_ref.startswith("uh_ref_")
        assert denied.json()["detail"]["ref"] == resp_ref
        assert "x-underhook-risk" not in denied.headers
        assert "x-underhook-debug-key" not in seen_route_headers

        # 2. Matching debug key unlocks debug headers on dependency denial while scrubbing key
        #    from the route handler.
        debug_denied = await client.get(
            "/checkout",
            headers={
                **SPOOFED_BROWSER_HEADERS,
                "cf-connecting-ip": "198.51.100.82",
                "x-underhook-debug-key": "py-corr-debug-secret",
            },
        )
        assert debug_denied.status_code == 403
        debug_ref = debug_denied.headers["x-underhook-ref"]
        assert debug_ref.startswith("uh_ref_")
        assert "x-underhook-risk" in debug_denied.headers
        assert "x-underhook-debug-key" not in seen_route_headers

    await batcher.flush()
    ref_ids = [ev.get("ref_id") for ev in captured]
    assert resp_ref in ref_ids, f"response ref {resp_ref} missing from telemetry {ref_ids}"
    assert debug_ref in ref_ids, f"debug response ref {debug_ref} missing from telemetry {ref_ids}"
    assert all(isinstance(ev.get("ua_hash"), str) and len(ev["ua_hash"]) == 16 for ev in captured)
    await wrapped.close()


@pytest.mark.asyncio
async def test_python_sdk_hardening_proxy_xff_split_cookies_fail_open_head_valkey_and_flush() -> (
    None
):
    from collections.abc import MutableMapping
    from pathlib import Path
    from types import SimpleNamespace
    from typing import ClassVar

    from underhook._engine import ClientKind, Preset, Underhook
    from underhook.cloud import CloudEventBatcher
    from underhook.valkey import _EMBEDDED_LUA_SCRIPT, load_dual_token_bucket_lua

    # 1. Embedded Lua fallback matches canonical lua/dual_token_bucket.lua byte-for-byte
    repo_lua = (Path(__file__).resolve().parents[2] / "lua" / "dual_token_bucket.lua").read_text(
        encoding="utf-8"
    )
    assert repo_lua == _EMBEDDED_LUA_SCRIPT
    assert load_dual_token_bucket_lua() == repo_lua

    # 2. trusted_proxies walks XFF right-to-left & scrubs untrusted edge/ASN/verified-bot headers
    captured_decisions: list[Any] = []

    async def capture_app(scope: Any, _receive: Any, send: Any) -> None:
        captured_decisions.append(scope["underhook.decision"])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    engine = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        config={"trust_edge_headers": True, "extra_verified_bot_headers": ["x-custom-bot"]},
    )
    engine.load_intelligence(
        {
            "bot_cidrs": [
                {
                    "cidr": "66.249.64.0/19",
                    "bot_name": "Googlebot",
                    "bot_category": "Search Engine Crawler",
                }
            ],
            "hosting_asns": [24940],
        }
    )
    mw = UnderhookMiddleware(
        capture_app,
        engine=engine,
        trusted_proxies=("10.0.0.0/8",),
        trusted_edge_headers=("x-underhook-verified-bot", "x-underhook-asn"),
    )

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    sent_msgs: list[MutableMapping[str, Any]] = []

    async def collect_send(msg: MutableMapping[str, Any]) -> None:
        sent_msgs.append(msg)

    # Trusted proxy peer with spoofed leftmost Googlebot IP -> resolves real rightmost 198.51.100.77
    await mw(
        {
            "type": "http",
            "method": "GET",
            "path": "/article",
            "client": ("10.1.2.3", 8080),
            "headers": [
                (b"user-agent", b"Mozilla/5.0 (compatible; Googlebot/2.1)"),
                (b"x-forwarded-for", b"66.249.66.1, 198.51.100.77, 10.2.3.4"),
            ],
        },
        noop_receive,
        collect_send,
    )
    d_xff = captured_decisions[-1]
    assert d_xff.network_bucket == "198.51.100.0/24"
    assert d_xff.client_kind is not ClientKind.VERIFIED_SEARCH_PRIMARY

    # Untrusted peer cannot spoof x-underhook-verified-bot, cf-ipasn, or extra_verified_bot_headers
    await mw(
        {
            "type": "http",
            "method": "GET",
            "path": "/article",
            "client": ("203.0.113.9", 55123),
            "headers": [
                (b"user-agent", b"Mozilla/5.0 (compatible; Googlebot/2.1)"),
                (b"cf-ray", b"8a1b2c3d4e5f-ZRH"),
                (b"cf-ipasn", b"24940"),
                (b"x-underhook-verified-bot", b"Search Engine Crawler"),
                (b"x-underhook-asn", b"24940"),
                (b"x-custom-bot", b"Search Engine Crawler"),
            ],
        },
        noop_receive,
        collect_send,
    )
    d_untrusted = captured_decisions[-1]
    assert d_untrusted.network_bucket == "203.0.113.0/24"
    assert d_untrusted.asn is None
    assert d_untrusted.client_kind is not ClientKind.VERIFIED_SEARCH_PRIMARY

    # 3. HTTP/2 split Cookie headers join with '; ' so signal cookie in second header verifies
    import hashlib
    import hmac
    from datetime import UTC, datetime

    def _mint_signal(secret: bytes | str, day: str, net: str, user_agent: str) -> str:
        key = secret.encode("utf-8") if isinstance(secret, str) else secret
        mac = hmac.new(
            key, f"underhook:browser-signal:v1\n{day}\n{net}\n{user_agent}".encode(), hashlib.sha256
        )
        return f"uhs1.{day}.{mac.hexdigest()[:32]}"

    fixed_dt = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
    sig_secret = "py-split-cookie-signal-secret-32b!"
    ua = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 Chrome/159.0.0.0 Safari/537.36"
    )
    sig_token = _mint_signal(sig_secret, "2026-12-17", "198.51.100.0/24", ua)
    mw_sig = UnderhookMiddleware(
        capture_app,
        engine=Underhook(preset=Preset.PUBLISHER, mode=Mode.SHADOW),
        signal_secret=sig_secret,
        now_fn=lambda: fixed_dt,
    )
    await mw_sig(
        {
            "type": "http",
            "method": "GET",
            "path": "/article",
            "client": ("198.51.100.44", 443),
            "headers": [
                (b"user-agent", ua.encode()),
                (b"sec-fetch-mode", b"navigate"),
                (b"sec-fetch-site", b"none"),
                (b"cookie", b"theme=dark"),
                (b"cookie", f"uh_signal={sig_token}".encode()),
            ],
        },
        noop_receive,
        collect_send,
    )
    assert captured_decisions[-1].client_kind is ClientKind.BROWSER_VERIFIED

    # 4. HEAD blocked response sends empty body bytes (b"")
    sent_msgs.clear()
    mw_head = UnderhookMiddleware(
        capture_app,
        engine=Underhook(preset=Preset.ECOMMERCE, mode=Mode.LIVE),
    )
    await mw_head(
        {
            "type": "http",
            "method": "HEAD",
            "path": "/checkout",
            "client": ("198.51.100.55", 443),
            "headers": [
                (
                    b"user-agent",
                    b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0 Safari/537.36",
                ),
            ],
        },
        noop_receive,
        collect_send,
    )
    assert sent_msgs[0]["status"] == 403
    assert sent_msgs[1]["body"] == b""

    # 5. ASGI middleware fails open (never 500) if gateway handle_request raises
    class _BrokenEngine:
        mode = Mode.LIVE
        config: ClassVar[dict[str, Any]] = {}

        def fork(self, **_kwargs: Any) -> _BrokenEngine:
            return self

        def handle_request(self, _req: Any) -> Any:
            raise RuntimeError("boom")

        def release_slot(self, _tok: Any) -> None:
            pass

    sent_msgs.clear()
    mw_broken = UnderhookMiddleware(capture_app, engine=_BrokenEngine())  # type: ignore[arg-type]
    await mw_broken(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "client": ("198.51.100.5", 1234),
            "headers": [],
        },
        noop_receive,
        collect_send,
    )
    assert sent_msgs[0]["status"] == 200
    assert captured_decisions[-1].allowed is True

    # 6. FastAPI dependency preserves multi-value headers & resolves right-to-left XFF via gateway
    class _MultiHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [
                ("user-agent", ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("cookie", "a=1"),
                ("cookie", f"uh_signal={sig_token}"),
                ("x-underhook-forged", "evil"),
                ("x-forwarded-for", "66.249.66.1, 198.51.100.77, 10.2.3.4"),
            ]

    fake_req = SimpleNamespace(
        method="GET",
        url=SimpleNamespace(path="/api"),
        client=SimpleNamespace(host="10.0.0.5"),
        headers=_MultiHeaders(),
        scope={},
    )
    dep_multi = underhook_dependency(
        Underhook(preset=Preset.PUBLISHER, mode=Mode.SHADOW),
        trusted_proxies=("10.0.0.0/8",),
        signal_secret=sig_secret,
        now_fn=lambda: fixed_dt,
    )
    multi_dec = await dep_multi(fake_req)
    assert multi_dec.network_bucket == "198.51.100.0/24"
    assert multi_dec.client_kind is ClientKind.BROWSER_VERIFIED

    # 7. Rust evaluate_stateless honors unverified_browser, assistant, & fanout fleet specs
    fanout_engine = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        config={
            "fanout_multiplier": 3.0,
            "unverified_browser_allowance": {
                "long": {"burst": 10.0, "refill_per_sec": 0.2},
                "short": {"burst": 3.0, "refill_per_sec": 3.0},
            },
            "assistant_allowance": {
                "per_ip": {
                    "long": {"burst": 25.0, "refill_per_sec": 0.5},
                    "short": {"burst": 5.0, "refill_per_sec": 5.0},
                },
                "per_network": {
                    "long": {"burst": 50.0, "refill_per_sec": 1.0},
                    "short": {"burst": 10.0, "refill_per_sec": 10.0},
                },
            },
        },
    )
    unv_eval = fanout_engine.evaluate_stateless(
        {
            "method": "GET",
            "raw_path_and_query": "/page",
            "peer_ip": "198.51.100.9",
            "headers": [
                ["user-agent", ua],
                ["sec-fetch-mode", "navigate"],
                ["sec-fetch-site", "none"],
            ],
            "now_ms": 1_760_000_000_000,
            "entropy_hex": "11" * 16,
        }
    )
    unv_entry = next(
        s for s in unv_eval["bucket_specs"] if s["key"]["namespace"] == "unverified_net"
    )
    assert unv_entry["reason"] == "rate_limit_unverified_browser_network"
    assert unv_entry["spec"]["long"]["burst"] == pytest.approx(10.0)

    asst_eval = fanout_engine.evaluate_stateless(
        {
            "method": "GET",
            "raw_path_and_query": "/page",
            "peer_ip": "198.51.100.9",
            "headers": [["user-agent", "ChatGPT-User/1.0"]],
            "now_ms": 1_760_000_000_000,
            "entropy_hex": "22" * 16,
        }
    )
    asst_ip = next(s for s in asst_eval["bucket_specs"] if s["key"]["namespace"] == "ip")
    assert asst_ip["spec"]["long"]["burst"] == pytest.approx(25.0)

    human_eval = fanout_engine.evaluate_stateless(
        {
            "method": "GET",
            "raw_path_and_query": "/page",
            "peer_ip": "198.51.100.9",
            "headers": [
                ["user-agent", ua],
                ["sec-fetch-mode", "navigate"],
                ["sec-fetch-site", "none"],
            ],
            "now_ms": 1_760_000_000_000,
            "entropy_hex": "33" * 16,
            "runtime": {"browser_signal_verified": True},
        }
    )
    human_ip = next(s for s in human_eval["bucket_specs"] if s["key"]["namespace"] == "ip")
    assert human_ip["spec"]["long"]["burst"] == pytest.approx(120.0)

    # 8. CloudEventBatcher._schedule_flush does not spawn unbounded concurrent tasks under burst
    active_sends = 0
    max_concurrent_sends = 0
    send_started, release_send = asyncio.Event(), asyncio.Event()

    async def slow_sender(_url: str, _hdrs: dict[str, str], _body: bytes, _timeout: float) -> int:
        nonlocal active_sends, max_concurrent_sends
        active_sends += 1
        max_concurrent_sends = max(max_concurrent_sends, active_sends)
        send_started.set()
        await release_send.wait()
        active_sends -= 1
        return 202

    burst_batcher = CloudEventBatcher(
        "uhk_ing_burst_test_1234567890",
        batch_size=2,
        flush_interval_seconds=0,
        sender=slow_sender,
    )
    sample_dec = engine.protect(headers={"user-agent": ua}, client_ip="198.51.100.1")
    for _ in range(20):
        burst_batcher.record(sample_dec, path="/burst")
    await asyncio.wait_for(send_started.wait(), timeout=5)
    assert len(burst_batcher._tasks) <= 1, (
        f"expected at most 1 flush task, got {len(burst_batcher._tasks)}"
    )
    assert max_concurrent_sends == 1
    release_send.set()
    await burst_batcher.close()
    assert max_concurrent_sends == 1


@pytest.mark.asyncio
async def test_python_cloud_feed_etag_304_intel_epoch_and_shadow_overlay_on_live_fastapi() -> None:
    import base64
    import gzip
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from underhook import UnderhookCloudClient, UnderhookCloudConfig

    sk = Ed25519PrivateKey.generate()
    pub_raw = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    tenant_tag = "fedcba9876543210fedcba9876543210"
    now_ms = int(time.time() * 1000)

    def sign_bundle(version: int, revision: int, mode: str, policies: dict[str, str]) -> bytes:
        payload_json = json.dumps(
            {
                "policy_overlay": {
                    "schema_version": 1,
                    "revision": revision,
                    "tenant_tag": tenant_tag,
                    "mode": mode,
                    "bot_policies": policies,
                }
            }
        )
        issued = now_ms - 5_000 + version * 100
        expires = now_ms + 3_600_000
        msg = f"uh-feed:v{version}\n{issued}\n{expires}\n{payload_json}".encode()
        sig_b64 = base64.b64encode(sk.sign(msg)).decode("ascii")
        return json.dumps(
            {
                "version": version,
                "issued_at_ms": issued,
                "expires_at_ms": expires,
                "payload_json": payload_json,
                "signature_b64": sig_b64,
            }
        ).encode("utf-8")

    bundle_shadow = sign_bundle(20, 1, "shadow", {"gptbot": "block"})
    bundle_enforce = sign_bundle(21, 2, "enforce", {"gptbot": "block"})
    state: dict[str, Any] = {
        "mode": "cold_304",
        "seen_inm": [],
        "seen_accept_enc": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            state["seen_inm"].append(self.headers.get("If-None-Match"))
            state["seen_accept_enc"].append(self.headers.get("Accept-Encoding"))
            m = state["mode"]
            if m == "cold_304":
                self.send_response(304)
                self.end_headers()
                return
            if m == "rev1_gzip":
                gz = gzip.compress(bundle_shadow)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("ETag", '"py-etag-1"')
                self.end_headers()
                self.wfile.write(gz)
                return
            if m == "rev1_304":
                self.send_response(304)
                self.send_header("ETag", '"py-etag-1"')
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("ETag", '"py-etag-2"')
            self.end_headers()
            self.wfile.write(bundle_enforce)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        client = UnderhookCloudClient(
            UnderhookCloudConfig(
                api_key="uhk_ing_py_policy_sync",
                feed_url=f"http://127.0.0.1:{port}/v1/feeds/bundle",
                public_key_b64=pub_b64,
                refresh_interval_seconds=300.0,
            )
        )
        engine = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE)

        # 1. Cold-start unexpected 304 must fail closed (False).
        assert await client.refresh(engine) is False

        # 2. Gzipped Shadow overlay loads cleanly on a Live engine.
        state["mode"] = "rev1_gzip"
        assert await client.refresh(engine) is True
        assert state["seen_inm"][-1] is None
        assert "gzip" in (state["seen_accept_enc"][-1] or "")

        # FastAPI middleware + protect_route must NOT 403 on Shadow-on-Live!
        async def protected_endpoint(request: Request) -> JSONResponse:
            dep = underhook_dependency(engine, mode=Mode.LIVE)
            dec = await dep(request)
            return JSONResponse(
                {
                    "allowed": dec.allowed,
                    "shadow": dec.shadow_policy_conclusion.value
                    if dec.shadow_policy_conclusion is not None
                    else None,
                }
            )

        app = Starlette(routes=[Route("/articles", protected_endpoint)])
        app.add_middleware(UnderhookMiddleware, engine=engine)
        gpt_ua = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as hc:
            r_shadow = await hc.get("/articles", headers={"user-agent": gpt_ua})
            assert r_shadow.status_code == 200
            assert r_shadow.json() == {"allowed": True, "shadow": "deny"}

        # Shadow middleware + live route dependency must ALSO re-evaluate instead of promoting
        # a Shadow-mode remote policy overlay into a false HTTP 403!
        shadow_engine = engine.fork(mode=Mode.SHADOW)

        async def live_dep_on_shadow_mw(request: Request) -> JSONResponse:
            dep = underhook_dependency(shadow_engine, mode=Mode.LIVE)
            dec = await dep(request)
            return JSONResponse(
                {
                    "allowed": dec.allowed,
                    "shadow": dec.shadow_policy_conclusion.value
                    if dec.shadow_policy_conclusion is not None
                    else None,
                }
            )

        shadow_app = Starlette(routes=[Route("/articles", live_dep_on_shadow_mw)])
        shadow_app.add_middleware(UnderhookMiddleware, engine=shadow_engine)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=shadow_app), base_url="http://test"
        ) as hc:
            r_shadow_mw = await hc.get("/articles", headers={"user-agent": gpt_ua})
            assert r_shadow_mw.status_code == 200
            assert r_shadow_mw.json() == {"allowed": True, "shadow": "deny"}

        # 3. Subsequent sync sends If-None-Match and accepts 304 Not Modified.
        state["mode"] = "rev1_304"
        assert await client.refresh(engine) is True
        assert state["seen_inm"][-1] == '"py-etag-1"'

        # 4. Mutating intelligence through a forked child bumps shared _intel_epoch and
        # invalidates parent ETag so refresh fetches fresh bundle instead of sending stale ETag.
        shadow_engine.load_intelligence({})
        state["mode"] = "rev2_enforce"
        assert await client.refresh(engine) is True
        assert state["seen_inm"][-1] is None

        # Now Enforce overlay is live -> FastAPI middleware blocks GPTBot with 403.
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as hc:
            r_live = await hc.get("/articles", headers={"user-agent": gpt_ua})
            assert r_live.status_code == 403
    finally:
        server.shutdown()
        server.server_close()

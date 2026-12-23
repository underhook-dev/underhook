from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from underhook import (
    ClientKind,
    CloudEventBatcher,
    Decision,
    Mode,
    Preset,
    Underhook,
    UnderhookMiddleware,
    get_underhook_decision,
    underhook_dependency,
)

MODERN_CHROME_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)


@pytest.mark.asyncio
async def test_public_peer_and_missing_cf_ray_ignore_spoofed_ip() -> None:
    seen_buckets: list[str | None] = []

    async def capture_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        dec = scope.get("underhook.decision")
        seen_buckets.append(dec.network_bucket if isinstance(dec, Decision) else None)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = UnderhookMiddleware(capture_app, mode=Mode.LIVE, preset=Preset.PUBLISHER)

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def noop_send(_msg: dict[str, Any]) -> None:
        return None

    # 1. Direct public internet peer cannot spoof XFF or CF-Connecting-IP by default.
    await mw(
        {
            "type": "http",
            "scheme": "https",
            "method": "GET",
            "path": "/docs",
            "client": ("198.51.100.77", 443),
            "headers": [
                (b"user-agent", MODERN_CHROME_UA.encode("latin-1")),
                (b"sec-fetch-mode", b"navigate"),
                (b"sec-fetch-site", b"none"),
                (b"cf-connecting-ip", b"66.249.66.1"),
                (b"x-forwarded-for", b"203.0.113.9"),
            ],
        },
        noop_receive,
        noop_send,
    )
    assert seen_buckets[-1] == "198.51.100.0/24"

    # 2. Trusted non-CF proxy with trusted_edge_headers ignores spoofed CF-Connecting-IP.
    mw_proxy = UnderhookMiddleware(
        capture_app,
        mode=Mode.LIVE,
        preset=Preset.PUBLISHER,
        trusted_proxies=("10.0.0.0/8",),
        trusted_edge_headers=("x-underhook-asn",),
    )
    await mw_proxy(
        {
            "type": "http",
            "scheme": "https",
            "method": "GET",
            "path": "/docs",
            "client": ("10.0.0.5", 443),
            "headers": [
                (b"user-agent", MODERN_CHROME_UA.encode("latin-1")),
                (b"sec-fetch-mode", b"navigate"),
                (b"sec-fetch-site", b"none"),
                (b"cf-connecting-ip", b"66.249.66.1"),
                (b"x-forwarded-for", b"203.0.113.55"),
            ],
        },
        noop_receive,
        noop_send,
    )
    assert seen_buckets[-1] == "203.0.113.0/24"


@pytest.mark.asyncio
async def test_exempt_route_exception_does_not_double_execute_app() -> None:
    calls = 0

    async def failing_webhook(scope: dict[str, Any], receive: Any, send: Any) -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("webhook handler boom")

    mw = UnderhookMiddleware(
        failing_webhook,
        tier_resolver=lambda p: None if p == "/webhook" else "page",
    )

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def noop_send(_msg: dict[str, Any]) -> None:
        return None

    with pytest.raises(RuntimeError, match="webhook handler boom"):
        await mw(
            {
                "type": "http",
                "scheme": "https",
                "method": "POST",
                "path": "/webhook",
                "client": ("127.0.0.1", 12345),
                "headers": [],
            },
            noop_receive,
            noop_send,
        )
    assert calls == 1, f"exempt route handler must execute once, not {calls} times"


@pytest.mark.asyncio
async def test_dependency_reeval_preserves_verified_bot_and_status() -> None:
    captured: list[dict[str, Any]] = []

    async def capture_sender(_url: str, _hdrs: dict[str, str], body: bytes, _t: float) -> int:
        captured.extend(json.loads(body.decode("utf-8"))["events"])
        return 202

    batcher = CloudEventBatcher(
        "uhk_ing_hardening_py",
        batch_size=10,
        flush_interval_seconds=0.0,
        sender=capture_sender,
    )
    dep_holder: list[Any] = []

    async def expensive_missing(request: Request) -> JSONResponse:
        decision = await dep_holder[0](request)
        return JSONResponse(
            {"client_kind": decision.client_kind.value},
            status_code=404,
        )

    app = Starlette(routes=[Route("/expensive-missing", expensive_missing)])
    mw = UnderhookMiddleware(
        app,
        engine=Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE),
        edge_provider="cloudflare",
        trusted_edge_headers=("x-underhook-verified-bot",),
        debug_key="hardening-debug-secret",
        cloud_batcher=batcher,
    )
    dep_holder.append(underhook_dependency(mw, tier="expensive"))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw),
        base_url="https://example.com",
    ) as client:
        resp = await client.get(
            "/expensive-missing",
            headers={
                "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                "cf-ray": "8abc123-fra",
                "cf-connecting-ip": "66.249.66.1",
                "x-underhook-verified-bot": "Search Engine Crawler",
                "x-underhook-debug-key": "hardening-debug-secret",
            },
        )
        assert resp.status_code == 404
        assert resp.json()["client_kind"] == ClientKind.VERIFIED_SEARCH_PRIMARY.value
        assert "x-underhook-client-kind" in resp.headers

    await mw.flush_telemetry()
    assert len(captured) == 1
    assert captured[0]["status"] == 404
    assert captured[0]["tier"] == "expensive"


@pytest.mark.asyncio
async def test_plain_http_non_localhost_browser_has_zero_false_positive() -> None:
    seen: list[Decision] = []

    async def page(request: Request) -> JSONResponse:
        dec = get_underhook_decision(request)
        assert dec is not None
        seen.append(dec)
        return JSONResponse({"ok": True})

    app = Starlette(routes=[Route("/items", page)])
    mw = UnderhookMiddleware(app, preset=Preset.PUBLISHER, mode=Mode.LIVE)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw),
        base_url="http://staging.internal:8000",
    ) as client:
        resp = await client.get("/items", headers={"user-agent": MODERN_CHROME_UA})
        assert resp.status_code == 200
        assert len(seen) == 1
        assert seen[0].client_kind is ClientKind.BROWSER_UNVERIFIED
        assert "missing_fetch_metadata" not in seen[0].reasons

"""Tests for Python SDK sitemap protection config, fork, ASGI, and FastAPI dependency."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest
from starlette.applications import Starlette
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from underhook import (
    Mode,
    Preset,
    SitemapProtectionConfig,
    SitemapProtectionMode,
    Underhook,
    UnderhookMiddleware,
    underhook_dependency,
)

MODERN_CHROME_HEADERS = {
    "user-agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ),
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "none",
    "sec-fetch-dest": "document",
}


def test_python_sitemap_config_dataclass_fork_and_decision_http_status() -> None:
    parent = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        sitemap_protection=SitemapProtectionConfig(
            mode=SitemapProtectionMode.SEARCH_ENGINES_ONLY,
            status=404,
            allow_authenticated=True,
        ),
    )
    dec_anon = parent.protect(
        headers=MODERN_CHROME_HEADERS,
        method="GET",
        path="/sitemap.xml",
        client_ip="198.51.100.12",
        now_ms=1_760_000_000_000,
    )
    assert not dec_anon.allowed
    assert dec_anon.status_override == 404
    assert dec_anon.effective_http_status() == 404
    assert dec_anon.http_status() == 404

    dec_auth = parent.protect(
        headers=MODERN_CHROME_HEADERS,
        method="GET",
        path="/sitemap.xml",
        client_ip="198.51.100.12",
        authenticated=True,
        now_ms=1_760_000_000_000,
    )
    assert dec_auth.allowed
    assert dec_auth.http_status() == 200

    # Partial dict override shallow-merges onto parent sitemap_protection.
    child_403 = parent.fork(sitemap_protection={"status": 403})
    dec_403 = child_403.protect(
        headers=MODERN_CHROME_HEADERS,
        method="GET",
        path="/sitemap.xml",
        client_ip="198.51.100.12",
        now_ms=1_760_000_000_000,
    )
    assert not dec_403.allowed
    assert dec_403.status_override is None
    assert dec_403.http_status() == 403
    # Preserved allow_authenticated=True from parent!
    dec_403_auth = child_403.protect(
        headers=MODERN_CHROME_HEADERS,
        method="GET",
        path="/sitemap.xml",
        client_ip="198.51.100.12",
        authenticated=True,
        now_ms=1_760_000_000_000,
    )
    assert dec_403_auth.allowed

    # Dataclass passed inside config dict also normalizes cleanly.
    from_dict = Underhook(
        config={
            "mode": "shadow",
            "sitemap_protection": SitemapProtectionConfig(
                mode=SitemapProtectionMode.SEARCH_ENGINES_ONLY,
                status=404,
            ),
        }
    )
    dec_shadow = from_dict.protect(
        headers=MODERN_CHROME_HEADERS,
        method="GET",
        path="/sitemap.xml",
        client_ip="198.51.100.12",
        now_ms=1_760_000_000_000,
    )
    assert dec_shadow.allowed
    assert dec_shadow.status_override == 404
    assert dec_shadow.http_status() == 200


@pytest.mark.asyncio
async def test_asgi_exempt_auth_resolver_gated_by_sitemap_allow_auth() -> None:
    fixed_dt = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)

    async def ok(request: Request) -> JSONResponse:
        dec = request.scope.get("underhook.decision")
        return JSONResponse(
            {
                "ok": True,
                "has_decision": dec is not None,
                "reasons": list(dec.reasons) if dec is not None else [],
            }
        )

    # Case 1: mode == off, allow_authenticated=True -> auth_resolver MUST NOT run.
    calls_off = 0

    def auth_off(_scope: dict) -> tuple[bool, str | None]:
        nonlocal calls_off
        calls_off += 1
        return (True, "user-1")

    mw_off = UnderhookMiddleware(
        Starlette(routes=[Route("/sitemap.xml", ok)]),
        mode=Mode.LIVE,
        now_fn=lambda: fixed_dt,
        tier_resolver=lambda _s: None,
        auth_resolver=auth_off,
        sitemap_protection=SitemapProtectionConfig(
            mode=SitemapProtectionMode.OFF,
            allow_authenticated=True,
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw_off), base_url="https://example.com"
    ) as client:
        r = await client.get("/sitemap.xml", headers=MODERN_CHROME_HEADERS)
        assert r.status_code == 200
        assert calls_off == 0

    # Case 2: mode == search_engines_only, allow_authenticated=False -> skipped, blocked 404.
    calls_false = 0

    def auth_false(_scope: dict) -> tuple[bool, str | None]:
        nonlocal calls_false
        calls_false += 1
        return (True, "user-1")

    mw_false = UnderhookMiddleware(
        Starlette(routes=[Route("/sitemap.xml", ok)]),
        mode=Mode.LIVE,
        now_fn=lambda: fixed_dt,
        tier_resolver=lambda _s: None,
        auth_resolver=auth_false,
        sitemap_protection=SitemapProtectionConfig(
            mode=SitemapProtectionMode.SEARCH_ENGINES_ONLY,
            status=404,
            allow_authenticated=False,
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw_false), base_url="https://example.com"
    ) as client:
        r = await client.get("/sitemap.xml", headers=MODERN_CHROME_HEADERS)
        assert r.status_code == 404
        assert calls_false == 0

    # Case 3: mode == search_engines_only, allow_authenticated=True -> called and allows!
    calls_true = 0

    def auth_true(_scope: dict) -> tuple[bool, str | None]:
        nonlocal calls_true
        calls_true += 1
        return (True, "user-1")

    mw_true = UnderhookMiddleware(
        Starlette(routes=[Route("/sitemap.xml", ok)]),
        mode=Mode.LIVE,
        now_fn=lambda: fixed_dt,
        tier_resolver=lambda _s: None,
        auth_resolver=auth_true,
        sitemap_protection=SitemapProtectionConfig(
            mode=SitemapProtectionMode.SEARCH_ENGINES_ONLY,
            status=404,
            allow_authenticated=True,
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw_true), base_url="https://example.com"
    ) as client:
        r = await client.get("/sitemap.xml", headers=MODERN_CHROME_HEADERS)
        assert r.status_code == 200
        assert calls_true == 1
        payload = r.json()
        assert payload["has_decision"] is True
        assert "authenticated_exempt" in payload["reasons"]

    # Case 4: mode == search_engines_only, allow_authenticated=True, unauthenticated -> 404.
    calls_unauth = 0

    def auth_unauth(_scope: dict) -> tuple[bool, str | None]:
        nonlocal calls_unauth
        calls_unauth += 1
        return (False, None)

    mw_unauth = UnderhookMiddleware(
        Starlette(routes=[Route("/sitemap.xml", ok)]),
        mode=Mode.LIVE,
        now_fn=lambda: fixed_dt,
        tier_resolver=lambda _s: None,
        auth_resolver=auth_unauth,
        sitemap_protection=SitemapProtectionConfig(
            mode=SitemapProtectionMode.SEARCH_ENGINES_ONLY,
            status=404,
            allow_authenticated=True,
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw_unauth), base_url="https://example.com"
    ) as client:
        r = await client.get("/sitemap.xml", headers=MODERN_CHROME_HEADERS)
        assert r.status_code == 404
        assert calls_unauth == 1


@pytest.mark.asyncio
async def test_fastapi_dependency_sitemap_reuse_guard_and_callable_shadow_promotion() -> None:
    fixed_dt = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    shadow_uh = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        sitemap_protection=SitemapProtectionConfig(
            mode=SitemapProtectionMode.SEARCH_ENGINES_ONLY,
            status=404,
        ),
    )

    mw_ref: list[UnderhookMiddleware] = []

    async def route_mw_kwarg(request: Request) -> JSONResponse:
        dep = underhook_dependency(
            mw_ref[0],
            mode=Mode.LIVE,
            sitemap_protection=SitemapProtectionConfig(
                mode=SitemapProtectionMode.SEARCH_ENGINES_ONLY,
                status=404,
            ),
        )
        await dep(request)
        return JSONResponse({"ok": True})

    async def route_mw_config_dict(request: Request) -> JSONResponse:
        dep = underhook_dependency(
            mw_ref[0],
            mode=Mode.LIVE,
            config={
                "sitemap_protection": {
                    "mode": "search_engines_only",
                    "status": 404,
                }
            },
        )
        await dep(request)
        return JSONResponse({"ok": True})

    async def route_callable_shadow_promote(request: Request) -> JSONResponse:
        dep = underhook_dependency(
            lambda req: shadow_uh.protect(
                headers=dict(req.headers),
                method=req.method,
                path=req.url.path,
                client_ip="198.51.100.12",
                now_ms=1_760_000_000_000,
            ),
            mode=Mode.LIVE,
            reuse_middleware_decision=False,
        )
        await dep(request)
        return JSONResponse({"ok": True})

    async def http_exc_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            {"detail": exc.detail},
            status_code=exc.status_code,
            headers=exc.headers,
        )

    app = Starlette(
        routes=[
            Route("/sitemap.xml", route_mw_kwarg),
            Route("/sitemap-config.xml", route_mw_config_dict),
            Route("/sitemap-callable.xml", route_callable_shadow_promote),
        ],
        exception_handlers={StarletteHTTPException: http_exc_handler},  # type: ignore[dict-item]
    )
    # Middleware has sitemap_protection OFF, so middleware attaches Allow decision.
    mw = UnderhookMiddleware(
        app,
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        now_fn=lambda: fixed_dt,
    )
    mw_ref.append(mw)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw), base_url="https://example.com"
    ) as client:
        # 1. Middleware Allow decision must NOT be reused when kwarg enables sitemap_protection.
        r1 = await client.get("/sitemap.xml", headers=MODERN_CHROME_HEADERS)
        assert r1.status_code == 404
        assert r1.json() == {"detail": {"error": "not_found", "message": "Not found."}}
        assert r1.headers.get("cache-control") == "no-store"
        assert r1.headers.get("x-robots-tag") == "noindex, nofollow"
        assert (r1.headers.get("x-underhook-ref") or "").startswith("uh_ref_")

        # 2. Middleware Allow decision must NOT be reused when config dict enables it.
        r2 = await client.get("/sitemap-config.xml", headers=MODERN_CHROME_HEADERS)
        assert r2.status_code == 404
        assert r2.json() == {"detail": {"error": "not_found", "message": "Not found."}}

        # 3. Callable guard returning Shadow promoted to mode=Mode.LIVE must raise 404.
        r3 = await client.get("/sitemap-callable.xml", headers=MODERN_CHROME_HEADERS)
        assert r3.status_code == 404
        assert r3.json() == {"detail": {"error": "not_found", "message": "Not found."}}
        assert (r3.headers.get("x-underhook-ref") or "").startswith("uh_ref_")

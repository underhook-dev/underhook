from __future__ import annotations

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from underhook import Mode, Preset, Underhook
from underhook.asgi import UnderhookMiddleware
from underhook.fastapi import underhook_dependency

_CHROME_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
)


@pytest.mark.asyncio
async def test_asgi_edge_provider_enables_trust_edge_headers() -> None:
    async def endpoint(request: Request) -> JSONResponse:
        dec = request.scope.get("underhook.decision")
        assert dec is not None
        return JSONResponse({"asn": dec.asn, "client_kind": dec.client_kind.value})

    app = Starlette(routes=[Route("/article", endpoint)])
    wrapped = UnderhookMiddleware(
        app,
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        edge_provider="cloudflare",
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped), base_url="https://example.test"
    ) as client:
        r_asn = await client.get(
            "/article",
            headers={
                "cf-ray": "9abc-FRA",
                "cf-connecting-ip": "104.248.10.22",
                "cf-ipasn": "14061",
                "user-agent": _CHROME_UA,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
            },
        )
        assert r_asn.status_code == 200
        assert r_asn.json()["asn"] == 14061

        r_http = await client.get(
            "/article",
            headers={
                "cf-ray": "9abc-FRA",
                "cf-connecting-ip": "73.60.1.50",
                "cf-visitor": '{"scheme":"http"}',
                "user-agent": _CHROME_UA,
            },
        )
        assert r_http.status_code == 200
        assert r_http.json()["client_kind"] != "spoofed_browser"


@pytest.mark.asyncio
async def test_fastapi_dependency_applies_and_restores_edge_provider() -> None:
    shared_engine = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE)
    assert not shared_engine.config["proxy"]["trust_edge_headers"]
    assert shared_engine.config["proxy"]["edge_provider"] is None

    dep = underhook_dependency(
        shared_engine,
        edge_provider="cloudflare",
        trusted_edge_headers=("x-underhook-verified-bot",),
    )

    async def article(request: Request) -> JSONResponse:
        dec = await dep(request)
        return JSONResponse({"asn": dec.asn, "client_kind": dec.client_kind.value})

    app = Starlette(routes=[Route("/article", article)])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://example.test"
    ) as client:
        resp = await client.get(
            "/article",
            headers={
                "cf-ray": "9abc-FRA",
                "cf-connecting-ip": "104.248.10.22",
                "cf-ipasn": "14061",
                "user-agent": _CHROME_UA,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
            },
        )
        assert resp.status_code == 200
        assert resp.json()["asn"] == 14061

    # Shared engine config must be untouched by the forked dependency.
    assert not shared_engine.config["proxy"]["trust_edge_headers"]
    assert shared_engine.config["proxy"]["edge_provider"] is None

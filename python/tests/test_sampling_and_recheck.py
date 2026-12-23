"""Routine-allow sampling, FastAPI RecheckContext chaining, and CloudEventBatcher tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from underhook import ClientKind, Conclusion, Decision, Mode, Preset, Underhook
from underhook.asgi import UnderhookMiddleware
from underhook.cloud import CloudEventBatcher
from underhook.fastapi import underhook_dependency

HUMAN_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)


def _human_headers() -> dict[str, str]:
    return {
        "user-agent": HUMAN_UA,
        "accept": "text/html",
        "accept-language": "en-US,en;q=0.9",
        "accept-encoding": "gzip, deflate, br, zstd",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "none",
        "sec-fetch-dest": "document",
        "x-forwarded-for": "73.15.20.30",
    }


def test_cloud_batcher_normalizes_and_rejects_bool_sample_rate() -> None:
    captured: list[dict[str, object]] = []

    def sender(
        _url: str, _headers: dict[str, str], body: bytes, _timeout: float
    ) -> tuple[int, str | None, bytes]:
        payload = json.loads(body.decode("utf-8"))
        captured.extend(payload["events"])
        return 202, None, b'{"accepted": 1}'

    batcher = CloudEventBatcher("uhk_ing_test", sender=sender)

    dec = Decision(
        True, Conclusion.ALLOW, Conclusion.ALLOW, Mode.SHADOW, 10, ClientKind.BROWSER_UNVERIFIED
    )
    batcher.record_event({"ts_ms": 1, "sample_rate": True, "conclusion": "allow"})
    batcher.record_event({"ts_ms": 2, "sample_rate": 250, "conclusion": "allow"})
    batcher.record_event({"ts_ms": 3, "sample_rate": 10, "conclusion": "allow"})
    batcher.record(dec, sample_rate=True)
    batcher.record(dec, sample_rate=-5)
    batcher.record(dec, sample_rate=15)

    import asyncio

    asyncio.run(batcher.flush())

    assert [e["sample_rate"] for e in captured] == [1, 100, 10, 1, 1, 15]
    assert all(not isinstance(e["sample_rate"], bool) for e in captured)


@pytest.mark.asyncio
async def test_asgi_sampling_and_fastapi_recheck_preserves_non_allow_event() -> None:
    captured: list[dict[str, object]] = []

    def sender(
        _url: str, _headers: dict[str, str], body: bytes, _timeout: float
    ) -> tuple[int, str | None, bytes]:
        payload = json.loads(body.decode("utf-8"))
        captured.extend(payload["events"])
        return 202, None, b'{"accepted": 1}'

    batcher = CloudEventBatcher("uhk_ing_test", sender=sender, batch_size=100)

    engine = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        routine_allow_sample_rate=10,
        trust_proxy_headers=True,
    )
    engine.load_intelligence({"datacenter_cidrs": ["104.248.0.0/16"]})

    dep_expensive = underhook_dependency(
        engine,
        tier="expensive",
        cost=1000.0,
        reuse_middleware_decision=False,
    )
    dep_page = underhook_dependency(
        engine,
        tier="page",
        cost=1.0,
        reuse_middleware_decision=False,
    )

    async def multi_dep_endpoint(request: Request) -> JSONResponse:
        # Dependency 1 escalates to throttle in shadow mode; Dependency 2 rechecks as routine allow.
        d1 = await dep_expensive(request)
        d2 = await dep_page(request)
        return JSONResponse({"d1": d1.conclusion.value, "d2": d2.conclusion.value})

    async def clean_endpoint(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    app = Starlette(
        routes=[
            Route("/clean", clean_endpoint),
            Route("/multi", multi_dep_endpoint),
        ]
    )
    mw = UnderhookMiddleware(
        app,
        engine=engine,
        routine_allow_sample_rate=10,
        trust_proxy_headers=True,
        cloud_batcher=batcher,
        now_fn=lambda: datetime(2026, 12, 20, 6, 0, 0, tzinfo=UTC),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=mw), base_url="https://example.com"
    ) as client:
        # Multi-dependency route: Dep 1 throttles (shadow); Dep 2 must NOT overwrite it.
        resp = await client.get("/multi", headers=_human_headers())
        assert resp.status_code == 200
        assert resp.json()["d1"] == "throttle"
        assert resp.json()["d2"] == "allow"

        await mw.flush_telemetry()
        assert len(captured) == 1
        assert captured[0]["conclusion"] == "throttle"
        assert captured[0]["sample_rate"] == 1
        captured.clear()

        # 120 clean requests at 1-in-10 should emit far fewer rows, each with sample_rate=10.
        for i in range(120):
            hdrs = _human_headers()
            hdrs["x-forwarded-for"] = f"73.{i // 200 + 1}.{i % 200 + 1}.10"
            r = await client.get("/clean", headers=hdrs)
            assert r.status_code == 200
        await mw.flush_telemetry()

    await mw.close()
    assert 0 < len(captured) < 50
    assert all(ev["sample_rate"] == 10 for ev in captured)

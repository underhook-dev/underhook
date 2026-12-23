"""Regression tests for Python SDK / ASGI / FastAPI hardening."""

from __future__ import annotations

import math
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
async def test_engine_overrides_x_robots_tag_and_nonfinite_cost() -> None:
    # 1. Non-finite cost (NaN / +Inf / -Inf) coerces to 1.0 instead of failing JSON serialization.
    eng = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE)
    for bad_cost in (math.nan, math.inf, -math.inf):
        d1 = eng.protect(
            headers={"user-agent": "Mozilla/5.0 HeadlessChrome/120.0.0.0 Safari/537.36"},
            client_ip="198.51.100.81",
            cost=bad_cost,
        )
        assert not d1.allowed
        d2_res = eng.evaluate_stateless(
            {
                "method": "GET",
                "raw_path_and_query": "/",
                "peer_ip": "198.51.100.81",
                "headers": [["user-agent", "Mozilla/5.0 HeadlessChrome/120.0.0.0 Safari/537.36"]],
                "now_ms": 1_760_000_000_000,
                "entropy_hex": "11" * 16,
                "overrides": {"cost": 1.0 if not math.isfinite(bad_cost) else bad_cost},
            }
        )
        assert d2_res["action"]["action"] == "respond"

    # 2. Passing edge_provider / trusted_edge_headers with a caller-supplied engine forks cleanly.
    prebuilt = Underhook(preset=Preset.PUBLISHER, mode=Mode.SHADOW)
    assert not prebuilt.config["proxy"]["trust_edge_headers"]
    assert prebuilt.config["proxy"]["edge_provider"] is None

    async def ok_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok", "more_body": False})

    mw = UnderhookMiddleware(
        ok_app,
        engine=prebuilt,
        edge_provider="cloudfront",
        trusted_edge_headers=("x-underhook-asn",),
    )
    # Overrides stay scoped to the forked middleware without mutating shared config.
    assert not prebuilt.config["proxy"]["trust_edge_headers"]
    assert prebuilt.config["proxy"]["edge_provider"] is None
    assert mw.engine.config["proxy"]["trust_edge_headers"] is True
    assert mw.engine.config["proxy"]["edge_provider"] == "cloudfront"

    # 3. ASGI blocked responses include X-Robots-Tag: noindex, nofollow.
    sent: list[dict[str, Any]] = []

    async def capture_send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    async def noop_receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    mw_live = UnderhookMiddleware(ok_app, preset=Preset.PUBLISHER, mode=Mode.LIVE)
    await mw_live(
        {
            "type": "http",
            "method": "GET",
            "path": "/blocked",
            "client": ("198.51.100.82", 443),
            "headers": [
                (b"user-agent", b"Mozilla/5.0 HeadlessChrome/120.0.0.0 Safari/537.36"),
            ],
        },
        noop_receive,
        capture_send,
    )
    start_msg = next(m for m in sent if m["type"] == "http.response.start")
    assert start_msg["status"] == 403
    resp_headers = {k.lower(): v for k, v in start_msg["headers"]}
    assert resp_headers.get(b"x-robots-tag") == b"noindex, nofollow"

    # 4. FastAPI dependency blocked exception also includes X-Robots-Tag: noindex, nofollow.
    dep = underhook_dependency(mw_live, mode=Mode.LIVE)

    class _FakeReq:
        def __init__(self) -> None:
            self.method = "GET"
            self.url = type("U", (), {"path": "/blocked"})()
            self.headers = {
                "user-agent": "Mozilla/5.0 HeadlessChrome/120.0.0.0 Safari/537.36",
            }
            self.client = type("C", (), {"host": "198.51.100.83"})()
            self.scope: dict[str, Any] = {"type": "http", "path": "/blocked", "headers": []}
            self.state = type("S", (), {})()

    with pytest.raises(Exception) as exc_info:
        await dep(_FakeReq())
    exc_headers = getattr(exc_info.value, "headers", {})
    assert exc_headers.get("X-Robots-Tag") == "noindex, nofollow"

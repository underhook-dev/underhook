"""regression tests for Python SDK mode='enforce', lifespan shutdown, and telemetry."""

from __future__ import annotations

import pytest

from underhook import Mode, Preset, Underhook
from underhook.asgi import UnderhookMiddleware
from underhook.cloud import CloudEventBatcher


def test_enforce_mode_alias_accepted_in_engine_and_middleware() -> None:
    uh = Underhook(preset=Preset.PUBLISHER, mode="enforce")
    assert uh.mode is Mode.LIVE

    async def dummy_app(scope, receive, send):
        return None

    mw = UnderhookMiddleware(dummy_app, preset="publisher", mode="enforce")
    assert mw.engine.mode is Mode.LIVE


@pytest.mark.asyncio
async def test_middleware_closes_cloud_batcher_on_lifespan_shutdown() -> None:
    async def lifespan_app(scope, receive, send):
        assert scope["type"] == "lifespan"
        await send({"type": "lifespan.startup.complete"})
        await send({"type": "lifespan.shutdown.complete"})

    batcher = CloudEventBatcher("uh_live_test_key", flush_interval_seconds=60.0)
    mw = UnderhookMiddleware(lifespan_app, cloud_batcher=batcher)
    assert batcher._closed is False

    events = []

    async def fake_receive():
        return {"type": "lifespan.startup"}

    async def fake_send(msg):
        events.append(msg["type"])

    await mw({"type": "lifespan"}, fake_receive, fake_send)
    assert events == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
    assert batcher._closed is True


def test_cloud_batcher_emits_traffic_category_user_agent_and_wba_verified() -> None:
    uh = Underhook(preset=Preset.PUBLISHER, mode="shadow")
    decision = uh.protect(
        method="GET",
        path="/articles",
        headers={"user-agent": "GPTBot/1.0"},
        client_ip="198.51.100.10",
    )
    batcher = CloudEventBatcher("uh_live_test_key", flush_interval_seconds=0.0)
    long_ua = "GPTBot/1.0 " + ("x" * 600)
    batcher.record(
        decision,
        host="example.com",
        method="GET",
        path="/articles",
        status=200,
        user_agent=long_ua,
        wba_verified=True,
    )
    assert len(batcher._queue) == 1
    ev = batcher._queue[0]
    assert ev["traffic_category"] == decision.traffic_category.value
    assert ev["user_agent"] == long_ua[:512]
    assert ev["wba_verified"] is True

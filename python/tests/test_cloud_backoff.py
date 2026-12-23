from __future__ import annotations

import asyncio

from underhook import CloudEventBatcher, Underhook


def test_python_cloud_batcher_honors_retry_after_and_401_backoff() -> None:
    now_ms = 1_797_500_000_000
    calls: list[int] = []
    next_response: list[tuple[int, str | None]] = [(429, "30"), (403, None)]

    def fake_sender(_url: str, _headers: dict[str, str], _body: bytes, _timeout: float):
        calls.append(1)
        return next_response.pop(0)

    engine = Underhook(preset="publisher", mode="shadow")
    ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
    )
    decision = engine.protect(
        headers={
            "user-agent": ua,
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
        },
        path="/",
        client_ip="198.51.100.42",
    )

    async def _run() -> None:
        nonlocal now_ms
        batcher = CloudEventBatcher(
            "uhk_ing_test_py_backoff",
            batch_size=1,
            flush_interval_seconds=0.0,
            max_queue_size=10,
            sender=fake_sender,
            now_ms_fn=lambda: now_ms,
        )
        batcher.record(decision, host="example.com", path="/")
        # Wait for scheduled automatic flush to hit 429 + Retry-After: 30
        await asyncio.sleep(0.02)
        assert len(calls) == 1
        assert batcher.pending_count == 1  # requeued on 429

        # Additional records during the 30s Retry-After window must NOT storm Cloud
        batcher.record(decision, host="example.com", path="/2")
        skipped = await batcher.flush(automatic=True)
        assert skipped.skipped is True
        assert len(calls) == 1

        # Advance past 30s Retry-After -> next flush hits 403, drops batch, engages backoff
        now_ms += 31_000
        res_403 = await batcher.flush(automatic=True)
        assert res_403.ok is False
        assert res_403.error == "http_403"
        assert len(calls) == 2

        batcher.record(decision, host="example.com", path="/3")
        skipped_403 = await batcher.flush(automatic=True)
        assert skipped_403.skipped is True
        assert len(calls) == 2

    asyncio.run(_run())


def test_asgi_middleware_fails_open_when_resolvers_raise() -> None:
    from underhook import Underhook, UnderhookMiddleware

    engine = Underhook(preset="publisher", mode="live")
    captured_headers: list[tuple[bytes, bytes]] = []

    async def downstream_app(scope, receive, send) -> None:
        captured_headers.extend(scope.get("headers", []))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    def exploding_auth(_scope):
        raise RuntimeError("transient session store error")

    mw = UnderhookMiddleware(downstream_app, engine=engine, auth_resolver=exploding_auth)

    async def _run() -> int:
        status_code = 0

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/articles/42",
            "headers": [
                (b"user-agent", b"curl/8.7.1"),
                (b"x-underhook-decision", b"forged"),
            ],
            "client": ("198.51.100.42", 12345),
        }
        await mw(scope, receive, send)
        return status_code

    assert asyncio.run(_run()) == 200
    header_names = {k.lower() for k, _ in captured_headers}
    assert b"x-underhook-decision" not in header_names


def test_python_cloud_batcher_preserves_bot_category_and_wba_verified() -> None:
    import json
    from types import SimpleNamespace

    captured: list[dict] = []

    def fake_sender(_url: str, _headers: dict[str, str], body: bytes, _timeout: float):
        captured.extend(json.loads(body.decode("utf-8"))["events"])
        return (202, None)

    async def _run() -> None:
        batcher = CloudEventBatcher(
            "uhk_ing_test_py_wba_cat",
            batch_size=10,
            flush_interval_seconds=0.0,
            max_queue_size=10,
            sender=fake_sender,
        )
        fake_decision = SimpleNamespace(
            mode=SimpleNamespace(value="live"),
            conclusion=SimpleNamespace(value="allow"),
            enforced_conclusion=SimpleNamespace(value="allow"),
            client_kind=SimpleNamespace(value="verified_agent"),
            traffic_category=SimpleNamespace(value="ai_assistant"),
            risk_score=0,
            bot_name="ChatGPT-User",
            bot_category="AI Assistant",
            asn=15169,
            network_bucket="198.51.100.0/24",
            reasons=["verified_web_bot_auth"],
            confidence=95,
            bot_verification="verified_wba",
        )
        batcher.record(fake_decision, host="example.com", path="/a", user_agent="a" * 600)
        batcher.record_event(
            {
                "ts_ms": 1_797_500_000_000,
                "mode": "live",
                "conclusion": "allow",
                "enforced_conclusion": "allow",
                "client_kind": "verified_agent",
                "traffic_category": "ai_assistant",
                "bot_verification": "verified_wba",
                "risk_score": 0,
                "reasons": ["verified_web_bot_auth"],
            },
            status=200,
        )
        res = await batcher.flush()
        assert res.ok is True
        await batcher.close()

    asyncio.run(_run())
    assert len(captured) == 2
    assert captured[0]["bot_category"] == "AI Assistant"
    assert captured[0]["wba_verified"] is True
    assert len(captured[0]["user_agent"]) == 512
    assert captured[1]["wba_verified"] is True

"""The browser check at `/_uh/*` is answered by Underhook Cloud through the app."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import httpx
import pytest
from starlette.applications import Starlette

from underhook import CloudEventBatcher, Underhook, UnderhookCloudClient, UnderhookCloudConfig
from underhook.asgi import UnderhookMiddleware

BROWSER = {
    "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36",
    "origin": "https://example.com",
    "sec-fetch-site": "same-origin",
}


@pytest.fixture
def cloud() -> Iterator[Any]:
    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            size = int(self.headers.get("content-length") or 0)
            server.seen.append((self.path, dict(self.headers), self.rfile.read(size)))  # type: ignore[attr-defined]
            status, headers, body = server.answer  # type: ignore[attr-defined]
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []  # type: ignore[attr-defined]
    server.answer = (200, {"content-type": "application/json"}, b"{}")  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def _client(cloud: Any, key: str | None = "uhk_test") -> httpx.AsyncClient:
    middleware = UnderhookMiddleware(
        Starlette(),
        first_party={"serve_endpoints": True},
        cloud_api_key=key,
        cloud_endpoint=f"http://127.0.0.1:{cloud.server_port}",
        cloud_telemetry=False,
    )
    transport = httpx.ASGITransport(app=middleware)
    return httpx.AsyncClient(transport=transport, base_url="https://example.com")


@pytest.mark.asyncio
async def test_a_passed_check_sets_the_token_cookie(cloud: Any) -> None:
    body = json.dumps({"request_token": "tok", "max_age_s": 600}).encode()
    cloud.answer = (200, {"content-type": "application/json"}, body)
    async with _client(cloud) as client:
        resp = await client.post("/_uh/t", json={"p": 1}, headers=BROWSER)
    assert resp.status_code == 200
    cookie = resp.headers["set-cookie"]
    assert "=tok; Path=/; HttpOnly;" in cookie and cookie.endswith("Max-Age=600; Secure")
    path, headers, sent = cloud.seen[0]
    assert path == "/v1/sensor/t"
    assert headers["Authorization"] == "Bearer uhk_test"
    assert headers["X-Underhook-Visitor-Ua"] == BROWSER["user-agent"]
    assert json.loads(sent) == {"p": 1}


@pytest.mark.asyncio
async def test_a_refusal_is_passed_on_and_never_cached(cloud: Any) -> None:
    cloud.answer = (
        403,
        {"cache-control": "public, max-age=60"},
        b'{"error":"verification_required"}',
    )
    async with _client(cloud) as client:
        resp = await client.post("/_uh/t", json={}, headers=BROWSER)
    assert resp.status_code == 403
    assert resp.json() == {"error": "verification_required"}
    assert resp.headers["cache-control"] == "private, no-store"
    assert "set-cookie" not in resp.headers


@pytest.mark.asyncio
async def test_the_key_does_not_follow_a_redirect(cloud: Any) -> None:
    cloud.answer = (302, {"location": f"http://127.0.0.1:{cloud.server_port}/elsewhere"}, b"")
    async with _client(cloud) as client:
        await client.get("/_uh/s.js", headers=BROWSER)
    assert [path for path, _, _ in cloud.seen] == ["/v1/sensor/s.js"]


@pytest.mark.asyncio
async def test_an_oversized_body_never_leaves_the_app(cloud: Any) -> None:
    async with _client(cloud) as client:
        resp = await client.post("/_uh/t", json={"p": "a" * 200_000}, headers=BROWSER)
    assert (resp.status_code, cloud.seen) == (413, [])


@pytest.mark.asyncio
async def test_without_a_key_or_a_cloud_the_check_is_unavailable(cloud: Any) -> None:
    async with _client(cloud, key=None) as client:
        assert (await client.get("/_uh/s.js", headers=BROWSER)).status_code == 503
    assert cloud.seen == []
    cloud.shutdown()
    cloud.server_close()
    async with _client(cloud) as client:
        assert (await client.get("/_uh/s.js", headers=BROWSER)).status_code == 502


@pytest.mark.asyncio
async def test_telemetry_and_the_feed_do_not_follow_a_redirect_either(cloud: Any) -> None:
    base = f"http://127.0.0.1:{cloud.server_port}"
    cloud.answer = (302, {"location": f"{base}/elsewhere"}, b"")
    engine = Underhook()
    batcher = CloudEventBatcher("uhk_test", endpoint=base)
    batcher.record(engine.protect(headers=BROWSER, client_ip="192.0.2.1"))
    assert not (await batcher.flush()).ok
    config = UnderhookCloudConfig("uhk_test", endpoint=base, public_key_b64="unused")
    assert not await UnderhookCloudClient(config).refresh(engine)
    paths = [path for path, _, _ in cloud.seen]
    assert len(paths) == 2 and "/elsewhere" not in paths

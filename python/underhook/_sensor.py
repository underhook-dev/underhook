"""Relays the browser check at `/_uh/*` between a visitor and Underhook Cloud."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

MAX_SENSOR_BODY_BYTES = 2 * 1024 * 1024
_READ_ERRORS = {
    "too_large": (413, "payload_too_large"),
    "timed_out": (408, "request_timeout"),
}
_OPTIONAL_HEADERS = {
    "visitor_ip": "X-Underhook-Visitor-Ip",
    "visitor_host": "X-Underhook-Host",
    "visitor_accept_encoding": "X-Underhook-Visitor-Accept-Encoding",
    "visitor_ja4": "X-Underhook-Visitor-Ja4",
    "visitor_h2_pseudo": "X-Underhook-Visitor-H2-Pseudo",
}


def _error(status: int, code: str, ref_id: str) -> dict[str, Any]:
    return {
        "status": status,
        "headers": [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Cache-Control", "private, no-store"),
            ("X-Underhook-Ref", ref_id),
        ],
        "body": json.dumps({"error": code}),
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The API key must never follow a redirect to another host."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _fetch(
    url: str, method: str, headers: dict[str, str], body: bytes | None, timeout: float
) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        resp = _opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as err:
        resp = err
    with resp:
        data = resp.read(MAX_SENSOR_BODY_BYTES + 1)
        if len(data) > MAX_SENSOR_BODY_BYTES:
            raise ValueError("sensor response too large")
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return int(resp.status or 502), hdrs, data.decode("utf-8")


def _token_cookie(action: Mapping[str, Any], text: str) -> str | None:
    try:
        parsed = json.loads(text)
        token = parsed["request_token"]
        max_age = int(parsed.get("max_age_s", 900))
    except (ValueError, TypeError, KeyError, AttributeError):
        return None
    if not isinstance(token, str) or not token:
        return None
    secure = "; Secure" if action["secure_cookie"] else ""
    return (
        f"{action['cookie_name']}={token}; Path=/; HttpOnly; SameSite={action['same_site']}; "
        f"Max-Age={max(60, min(86_400, max_age))}{secure}"
    )


async def relay_sensor(
    action: Mapping[str, Any],
    *,
    api_key: str | None,
    endpoint: str,
    body: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """The answer for the visitor. `body` is the outcome of reading a POST body."""
    ref_id = str(action["ref_id"])
    if api_key is None:
        return _error(503, "cloud_sensor_unavailable", ref_id)
    data: bytes | None = None
    if action["method"] == "POST":
        outcome = (body or {}).get("outcome")
        if outcome != "ok":
            return _error(*_READ_ERRORS.get(str(outcome), (400, "invalid_payload")), ref_id)
        data = str((body or {}).get("body", "")).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Underhook-Visitor-Ua": str(action["visitor_ua"]),
    }
    for field, name in _OPTIONAL_HEADERS.items():
        if action.get(field):
            headers[name] = str(action[field])
    if action.get("wire_order_drift"):
        headers["X-Underhook-Wire-Order-Drift"] = "1"
    if action.get("visitor_plain_http"):
        headers["X-Underhook-Visitor-Plain-Http"] = "1"
    if data is not None:
        headers["Content-Type"] = "application/json"
    timeout = max(1.0, int(action["timeout_ms"]) / 1000)
    method = "GET" if action["method"] == "HEAD" else str(action["method"])
    url = f"{endpoint.rstrip('/')}/v1/sensor/{action['endpoint']}"
    try:
        status, upstream, text = await asyncio.wait_for(
            asyncio.to_thread(_fetch, url, method, headers, data, timeout), timeout=timeout
        )
    except Exception:
        return _error(502, "cloud_sensor_unavailable", ref_id)

    cache = upstream.get("cache-control", "private, no-store")
    refused = status in (403, 429, 502, 503)
    if refused and "no-store" not in cache.lower():
        cache = "private, no-store"
    out = [
        ("Content-Type", upstream.get("content-type", "application/json; charset=utf-8")),
        ("Cache-Control", cache),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Robots-Tag", "noindex, nofollow"),
    ]
    if refused:
        out.append(("X-Underhook-Ref", ref_id))
    if action["endpoint"] == "t" and 200 <= status < 300:
        cookie = _token_cookie(action, text)
        if cookie:
            out.append(("Set-Cookie", cookie))
    return {
        "status": status,
        "headers": out,
        "body": "" if action["method"] == "HEAD" else text,
    }

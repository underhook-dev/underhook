"""Wire-compatibility contract tests for Python SDK."""

from __future__ import annotations

import base64
import json
import logging
import time
from importlib.metadata import version
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from underhook import (
    PROTOCOL_VERSION,
    SDK_NAME,
    SDK_VERSION,
    CloudEventBatcher,
    Mode,
    Underhook,
    UnderhookCloudClient,
    UnderhookCloudConfig,
    UnderhookMiddleware,
    __version__,
)
from underhook._version import compare_semver, parse_semver


def _make_signed_v2_bundle(key_id: str = "uhk_rot_py") -> tuple[str, dict[str, Any]]:
    priv = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(
        priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")
    now = int(time.time() * 1000)
    payload_json = json.dumps({"datacenter_cidrs": ["198.51.100.0/24"]})
    issued = now - 1_000
    expires = now + 3_600_000
    canonical = f"uh-feed:s2\n{key_id}\nv15\n{issued}\n{expires}\n{payload_json}".encode()
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    return pub_b64, {
        "schema_version": 2,
        "key_id": key_id,
        "version": 15,
        "issued_at_ms": issued,
        "expires_at_ms": expires,
        "payload_json": payload_json,
        "signature_b64": sig_b64,
    }


def test_version_matches_the_installed_package_and_strict_semver_parsing() -> None:
    assert __version__ == version("underhook")
    assert __version__ == SDK_VERSION
    assert PROTOCOL_VERSION == 1

    v01 = parse_semver("0.1.0")
    v02_rc1 = parse_semver("0.2.0-rc.1")
    v02_rc10 = parse_semver("0.2.0-rc.10")
    v02 = parse_semver("v0.2.0+build.42")
    assert v01 is not None and v02_rc1 is not None and v02_rc10 is not None and v02 is not None
    assert v02.canonical == "0.2.0"
    assert compare_semver(v01, v02_rc1) < 0
    assert compare_semver(v02_rc1, v02_rc10) < 0
    assert compare_semver(v02_rc10, v02) < 0
    assert parse_semver("0.2.0-rc..1") is None
    assert parse_semver("0.2.0+bad\r\n") is None
    assert parse_semver("1.2") is None


@pytest.mark.asyncio
async def test_zero_egress_and_feed_only_mode_with_keyring_and_deprecation_warnings(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[str] = []

    def never_sender(url: str, headers: dict[str, str], body: bytes, timeout: float) -> int:
        calls.append(url)
        return 202

    # Whitespace-only api_key is strictly zero-egress.
    offline = CloudEventBatcher("   ", endpoint="https://cloud.example", sender=never_sender)
    assert offline.is_enabled is False
    offline.record(Underhook(mode=Mode.SHADOW).protect(path="/"))
    assert offline.pending_count == 0
    res = await offline.flush()
    assert res.ok is True and res.skipped is True and res.sent == 0
    assert calls == []

    # Feed-Only Mode via telemetry=False: batcher skips POSTs, cloud client syncs v2 keyring feed.
    pub_b64, v2_env = _make_signed_v2_bundle("uhk_py_2")
    cfg = UnderhookCloudConfig(
        api_key="uhk_ing_feed_only",
        feed_url="https://feeds.custom.example/v1/feeds/v1/bundle.json",
        ingest_url="https://ingest.custom.example/v1/events",
        public_keys={"uhk_py_2": pub_b64},
        telemetry=False,
    )
    assert cfg.telemetry is False
    batcher = CloudEventBatcher.from_config(cfg, sender=never_sender)
    assert batcher.is_enabled is False
    batcher.record(Underhook(mode=Mode.SHADOW).protect(path="/doc"))
    assert batcher.pending_count == 0
    flush_res = await batcher.flush()
    assert flush_res.ok is True and flush_res.skipped is True and flush_res.sent == 0
    assert calls == []

    seen_headers: list[dict[str, str]] = []
    seen_urls: list[str] = []

    def fake_fetch(
        url: str, headers: dict[str, str], timeout: float
    ) -> tuple[int, dict[str, str], str]:
        seen_urls.append(url)
        seen_headers.append(dict(headers))
        return (
            200,
            {
                "ETag": '"py-etag-1"',
                "X-Underhook-Min-Sdk": "0.9.0",
                "Deprecation": "true",
            },
            json.dumps(v2_env),
        )

    client = UnderhookCloudClient(cfg, fetcher=fake_fetch)
    assert client.is_configured is True
    engine = Underhook(mode=Mode.SHADOW)
    with caplog.at_level(logging.WARNING, logger="underhook.cloud"):
        assert await client.refresh(engine) is True
        assert await client.refresh(engine) is True

    assert seen_urls[0] == "https://feeds.custom.example/v1/feeds/v1/bundle.json"
    assert seen_headers[0]["X-Underhook-Protocol"] == "1"
    assert seen_headers[0]["X-Underhook-Sdk"] == f"{SDK_NAME}/{SDK_VERSION}"
    assert f"{SDK_NAME}/{SDK_VERSION}" in seen_headers[0]["User-Agent"]
    assert seen_headers[1].get("If-None-Match") == '"py-etag-1"'
    min_warns = [r.message for r in caplog.records if "0.9.0" in r.message]
    dep_warns = [r.message for r in caplog.records if "Deprecation" in r.message]
    assert len(min_warns) == 1
    assert len(dep_warns) == 1

    # UNDERHOOK_TELEMETRY=0 disables telemetry by default, explicit telemetry=True overrides.
    monkeypatch.setenv("UNDERHOOK_TELEMETRY", "0")
    monkeypatch.setenv("UNDERHOOK_ENDPOINT", "https://env-base.example")
    env_cfg = UnderhookCloudConfig.from_env()
    assert env_cfg.feed_url == "https://env-base.example/v1/feeds/bundle"
    assert env_cfg.ingest_url == "https://env-base.example/v1/events"
    assert env_cfg.telemetry is False

    posted: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def capture_sender(
        url: str, headers: dict[str, str], body: bytes, timeout: float
    ) -> tuple[int, dict[str, str], bytes]:
        posted.append((url, dict(headers), json.loads(body.decode("utf-8"))))
        return 202, {"X-Underhook-Min-Sdk": "0.5.0"}, b""

    explicit_on = CloudEventBatcher(
        "uhk_ing_override",
        telemetry=True,
        privacy_mode="raw_ip",
        sender=capture_sender,
        flush_interval_seconds=0.0,
    )
    assert explicit_on.is_enabled is True
    explicit_on.record(Underhook(mode=Mode.SHADOW).protect(path="/api"))
    flushed = await explicit_on.flush()
    assert flushed.ok is True and flushed.sent == 1
    assert posted[0][0] == "https://env-base.example/v1/events"
    assert posted[0][1]["X-Underhook-Protocol"] == "1"
    assert posted[0][2]["sdk"]["name"] == SDK_NAME
    assert posted[0][2]["sdk"]["version"] == SDK_VERSION
    assert posted[0][2]["sdk"]["protocol_version"] == 1
    assert posted[0][2]["sdk"]["privacy_mode"] == "standard"


def test_asgi_middleware_preserves_prefix_only_and_honors_telemetry_false() -> None:
    async def dummy_app(scope: Any, receive: Any, send: Any) -> None:
        return None

    parent = Underhook(mode=Mode.SHADOW, privacy_mode="prefix_only")
    ext_batcher = CloudEventBatcher("uhk_ing_ext", flush_interval_seconds=0.0)

    # Inherited engine prefix_only must NOT be downgraded when cloud_privacy_mode is omitted.
    mw_keep = UnderhookMiddleware(dummy_app, engine=parent)
    assert mw_keep.engine.config["privacy_mode"] == "prefix_only"

    # Explicit telemetry=False alongside an external cloud_batcher disables telemetry completely.
    mw_off = UnderhookMiddleware(
        dummy_app, engine=parent, cloud_batcher=ext_batcher, telemetry=False
    )
    assert mw_off.cloud_batcher is None
    assert mw_off.engine.config["privacy_mode"] == "prefix_only"


def test_parse_semver_handles_huge_digit_strings_without_raising() -> None:
    # Regression: Python 3.11+ raises ValueError on int() > 4300 digits unless bounded first.
    assert parse_semver("9" * 4305 + ".0.0") is None
    parsed_zeros = parse_semver("0" * 4305 + "1.0.0")
    assert parsed_zeros is not None
    assert (parsed_zeros.major, parsed_zeros.minor, parsed_zeros.patch) == (1, 0, 0)
    assert parse_semver("1000000.0.0") is None

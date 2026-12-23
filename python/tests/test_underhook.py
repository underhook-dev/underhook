"""Comprehensive test suite for the Underhook PyO3 native Python ASGI SDK."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

import underhook
from underhook import (
    AdmissionPool,
    BucketSpec,
    ClientKind,
    DualBucketSpec,
    Mode,
    Preset,
    Underhook,
    UnderhookCloudClient,
    UnderhookCloudConfig,
    UnderhookMiddleware,
    ValkeyDualBucketStore,
    hash_bucket_key,
)
from underhook.valkey import _EMBEDDED_LUA_SCRIPT, load_dual_token_bucket_lua


def _mint_signal(secret: bytes | str, day: str, net: str, ua: str) -> str:
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    mac = hmac.new(key, f"underhook:browser-signal:v1\n{day}\n{net}\n{ua}".encode(), hashlib.sha256)
    return f"uhs1.{day}.{mac.hexdigest()[:32]}"


REPO_UNDERHOOK_DIR = Path(__file__).resolve().parents[2]
LUA_PATH = REPO_UNDERHOOK_DIR / "lua" / "dual_token_bucket.lua"


def _generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, base64.b64encode(pub_bytes).decode("ascii")


def _sign_feed(
    priv: Ed25519PrivateKey,
    payload: dict[str, Any],
    *,
    version: int = 1,
    issued_at_ms: int = 1_700_000_000_000,
    expires_at_ms: int = 1_700_003_600_000,
) -> dict[str, Any]:
    payload_json = json.dumps(payload, separators=(",", ":"))
    canonical = f"uh-feed:v{version}\n{issued_at_ms}\n{expires_at_ms}\n{payload_json}"
    sig = priv.sign(canonical.encode("utf-8"))
    return {
        "version": version,
        "issued_at_ms": issued_at_ms,
        "expires_at_ms": expires_at_ms,
        "payload_json": payload_json,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def test_decision_helpers_and_modes() -> None:
    shadow = Underhook(preset=Preset.ECOMMERCE, mode=Mode.SHADOW)
    shadow_dec = shadow.protect(
        headers={
            "user-agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/118.0.0.0 Safari/537.36"
            ),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
        },
        client_ip="203.0.113.10",
        now_ms=1_700_000_000_000,
    )
    assert shadow_dec.allowed is True
    assert shadow_dec.is_denied() is False
    assert shadow_dec.is_challenged() is True
    # Solo residential Chrome >= 90 stays traffic_category=human -> is_bot() is False.
    assert shadow_dec.is_bot() is False
    assert shadow_dec.is_verified_bot() is False
    assert shadow_dec.http_status() == 200
    assert shadow_dec.conclusion.http_status() == 403

    eol_dec = shadow.protect(
        headers={
            "user-agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/79.0.3945.88 Safari/537.36"
            ),
        },
        client_ip="203.0.113.11",
        now_ms=1_700_000_000_000,
    )
    assert eol_dec.is_bot() is True

    live = Underhook(preset="publisher", mode="live")
    live.load_intelligence(
        {
            "bot_cidrs": [
                {
                    "cidr": "66.249.64.0/19",
                    "bot_name": "Googlebot",
                    "bot_category": "Search Engine Crawler",
                }
            ]
        }
    )
    bot_dec = live.protect(
        headers={"user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"},
        client_ip="66.249.66.42",
        now_ms=1_700_000_000_000,
    )
    assert bot_dec.allowed is True
    assert bot_dec.is_verified_bot() is True
    assert bot_dec.is_bot() is False
    assert bot_dec.http_status() == 200

    # Trigger rate limiting on an unverified client via small burst override.
    tight = Underhook(
        preset="publisher",
        mode="live",
        tiers={
            "page": {
                "per_ip": {
                    "long": {"burst": 1.0, "refill_per_sec": 0.1},
                    "short": {"burst": 1.0, "refill_per_sec": 1.0},
                },
                "per_network": {
                    "long": {"burst": 10.0, "refill_per_sec": 1.0},
                    "short": {"burst": 10.0, "refill_per_sec": 10.0},
                },
            }
        },
    )
    hdrs = {
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "none",
    }
    first = tight.protect(headers=hdrs, client_ip="198.51.100.4", now_ms=1_700_000_000_000)
    second = tight.protect(headers=hdrs, client_ip="198.51.100.4", now_ms=1_700_000_000_000)
    assert first.allowed is True
    assert second.is_denied() is True
    assert second.is_rate_limited() is True
    assert second.http_status() == 429
    assert second.retry_after_seconds >= 1


def test_ed25519_signed_feed_valid_tampered_and_expired() -> None:
    priv, pub_b64 = _generate_ed25519_keypair()
    payload = {
        "bot_cidrs": [
            {
                "cidr": "66.249.64.0/19",
                "bot_name": "Googlebot",
                "bot_category": "Search Engine Crawler",
            }
        ],
        "hosting_asns": [24940, 51167],
        "proxy_seller_asns": [398781],
        "human_relay_asns": [36183, 13335, 54113],
    }
    envelope = _sign_feed(priv, payload)

    uh = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        trust_edge_headers=True,
        trust_proxy_headers=True,
        trusted_edge_headers=["x-underhook-asn"],
    )
    uh.load_signed_feed(envelope, pub_b64, now_ms=1_700_000_500_000)

    dec = uh.protect(
        headers={
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "x-underhook-asn": "24940",
        },
        client_ip="95.216.10.10",
        now_ms=1_700_000_500_000,
    )
    assert dec.client_kind == ClientKind.HOSTING_SCRAPER

    # Tampered payload must be rejected by Rust Ed25519 verification.
    tampered = dict(envelope)
    tampered["payload_json"] = json.dumps({"hosting_asns": [12345]})
    with pytest.raises(ValueError, match="SignatureMismatch"):
        uh.load_signed_feed(tampered, pub_b64, now_ms=1_700_000_500_000)

    # Expired envelope must be rejected.
    with pytest.raises(ValueError, match="Expired"):
        uh.load_signed_feed(envelope, pub_b64, now_ms=1_700_003_600_001)


@pytest.mark.asyncio
async def test_middleware_concurrency_pool_isolation_and_finally_release() -> None:
    secret = b"middleware-signal-secret"
    fixed_now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36"

    entered_count = 0
    six_entered = asyncio.Event()
    release_gate = asyncio.Event()

    async def slow_page(request: Request) -> PlainTextResponse:
        nonlocal entered_count
        if request.query_params.get("hold") == "1":
            entered_count += 1
            if entered_count >= 6:
                six_entered.set()
            await release_gate.wait()
        if request.query_params.get("crash") == "1":
            raise RuntimeError("boom")
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/page", slow_page)])
    engine = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE, trust_edge_headers=True)
    wrapped = UnderhookMiddleware(
        app,
        engine=engine,
        signal_secret=secret,
        acquire_slot=True,
        now_fn=lambda: fixed_now,
    )

    transport = httpx.ASGITransport(app=wrapped, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="https://example.test") as client:
        # Hold all 6 slots of the unverified_browser quarantine pool across distinct IPs.
        tasks = [
            asyncio.create_task(
                client.get(
                    "/page?hold=1",
                    headers={
                        "user-agent": ua,
                        "sec-fetch-mode": "navigate",
                        "sec-fetch-site": "none",
                        "cf-connecting-ip": f"198.51.100.{i}",
                    },
                )
            )
            for i in range(1, 7)
        ]
        await asyncio.wait_for(six_entered.wait(), timeout=2.0)

        # 7th unverified browser is immediately shed with 503 + Retry-After (JSON).
        shed_json = await client.get(
            "/page",
            headers={
                "user-agent": ua,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
                "accept": "application/json",
                "cf-connecting-ip": "198.51.100.7",
            },
        )
        assert shed_json.status_code == 503
        assert int(shed_json.headers["retry-after"]) == 30
        body = shed_json.json()
        ref_id = shed_json.headers.get("x-underhook-ref", "")
        assert ref_id.startswith("uh_ref_")
        assert body["error"] == "service_busy"
        assert body["retry_after_seconds"] == 30
        assert body["ref"] == ref_id
        # Zero internal error / rule / risk leaks in public responses!
        assert "admission_pool_saturated" not in shed_json.text
        assert "x-underhook-rule" not in shed_json.headers
        assert "x-underhook-risk" not in shed_json.headers
        assert "x-underhook-client-kind" not in shed_json.headers

        # Plain text denial when Accept is not application/json.
        shed_text = await client.get(
            "/page",
            headers={
                "user-agent": ua,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
                "accept": "text/html",
                "cf-connecting-ip": "198.51.100.8",
            },
        )
        assert shed_text.status_code == 503
        assert shed_text.text
        assert int(shed_text.headers["retry-after"]) == 30

        # Verified browser (with valid /browser-signal cookie) STILL gets 200 OK!
        verified_ip = "198.51.100.9"
        sig_token = _mint_signal(secret, "2026-12-14", "198.51.100.0/24", ua)
        verified_resp = await client.get(
            "/page",
            headers={
                "user-agent": ua,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
                "cf-connecting-ip": verified_ip,
                "cookie": f"other=1; uh_signal={sig_token}",
            },
        )
        assert verified_resp.status_code == 200
        assert verified_resp.text == "ok"

        # Release the 6 held requests and verify all slots are freed in `finally`.
        release_gate.set()
        held_responses = await asyncio.gather(*tasks)
        assert all(r.status_code == 200 for r in held_responses)

        # Even if downstream handler crashes, slots MUST still be released in `finally`.
        for i in range(10, 18):
            crashed = await client.get(
                "/page?crash=1",
                headers={
                    "user-agent": ua,
                    "sec-fetch-mode": "navigate",
                    "sec-fetch-site": "none",
                    "cf-connecting-ip": f"198.51.100.{i}",
                },
            )
            assert crashed.status_code == 500

        after_crash = await client.get(
            "/page",
            headers={
                "user-agent": ua,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
                "cf-connecting-ip": "198.51.100.99",
            },
        )
        assert after_crash.status_code == 200


@pytest.mark.asyncio
async def test_middleware_strips_forged_headers_and_stamps_enrichment() -> None:
    seen_headers: dict[str, str] = {}

    async def echo(request: Request) -> JSONResponse:
        seen_headers.clear()
        seen_headers.update(dict(request.headers))
        return JSONResponse({"ok": True})

    app = Starlette(
        routes=[
            Route("/protected", echo),
            Route("/healthz", echo),
        ]
    )
    engine = Underhook(preset=Preset.ECOMMERCE, mode=Mode.SHADOW)
    wrapped = UnderhookMiddleware(
        app,
        engine=engine,
        tier_resolver=lambda path: None if path == "/healthz" else "page",
        expose_headers=True,
    )

    transport = httpx.ASGITransport(app=wrapped)
    async with httpx.AsyncClient(transport=transport, base_url="https://example.test") as client:
        # Forged x-underhook-* headers sent by a spoofed browser (missing Sec-Fetch-*).
        resp = await client.get(
            "/protected",
            headers={
                "user-agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0 Safari/537.36"
                ),
                "cf-connecting-ip": "203.0.113.55",
                "x-underhook-action": "allow",
                "x-underhook-verified-bot": "Search Engine Crawler",
                "x-underhook-forged-extra": "evil",
                "cf-ray": "abc123-ZRH",
            },
        )
        assert resp.status_code == 200
        # Forged headers must be completely scrubbed and replaced with real engine verdict.
        assert "x-underhook-forged-extra" not in seen_headers
        assert "x-underhook-verified-bot" not in seen_headers
        assert seen_headers["x-underhook-action"] == "challenge"
        assert seen_headers["x-underhook-mode"] == "shadow"
        assert seen_headers["x-underhook-client-kind"] == "spoofed_browser"
        # With expose_headers=True and no matching debug_key, response only carries
        # opaque X-Underhook-Ref.
        assert resp.headers["x-underhook-ref"].startswith("uh_ref_")
        assert "x-underhook-action" not in resp.headers
        assert "x-underhook-risk" not in resp.headers
        assert "x-underhook-client-kind" not in resp.headers
        assert "x-underhook-rule" not in resp.headers

        # Exempt route (/healthz) still strips forged x-underhook-* headers!
        health = await client.get(
            "/healthz",
            headers={"x-underhook-action": "forged", "x-underhook-risk": "0"},
        )
        assert health.status_code == 200
        assert "x-underhook-action" not in seen_headers
        assert "x-underhook-risk" not in seen_headers


@pytest.mark.asyncio
async def test_middleware_auth_resolver_exempts_authenticated_principal() -> None:
    async def endpoint(request: Request) -> JSONResponse:
        return JSONResponse({"rule": request.headers.get("x-underhook-rule"), "ok": True})

    app = Starlette(routes=[Route("/api/chat", endpoint)])
    engine = Underhook(preset=Preset.SAAS_API, mode=Mode.LIVE)
    wrapped = UnderhookMiddleware(
        app,
        engine=engine,
        tier_resolver=lambda _: "expensive",
        auth_resolver=lambda scope: (True, "user_42"),
    )

    transport = httpx.ASGITransport(app=wrapped)
    async with httpx.AsyncClient(transport=transport, base_url="https://example.test") as client:
        resp = await client.get(
            "/api/chat",
            headers={"user-agent": "python-httpx/0.29", "cf-connecting-ip": "203.0.113.60"},
        )
        assert resp.status_code == 200
        assert resp.json()["rule"] == "authenticated_exempt"


class _FakeAsyncRedis:
    def __init__(
        self,
        *,
        result: list[int] | None = None,
        delay_seconds: float = 0.0,
        raise_noscript_once: bool = False,
    ) -> None:
        self.result = result if result is not None else [1, 39, 0]
        self.delay_seconds = delay_seconds
        self.raise_noscript_once = raise_noscript_once
        self.evalsha_calls: list[tuple[Any, ...]] = []
        self.eval_calls: list[tuple[Any, ...]] = []

    async def evalsha(self, *args: Any) -> list[int]:
        self.evalsha_calls.append(args)
        if self.delay_seconds > 0:
            await asyncio.sleep(self.delay_seconds)
        if self.raise_noscript_once:
            self.raise_noscript_once = False
            raise RuntimeError("NOSCRIPT No matching script. Please use EVAL.")
        return list(self.result)

    async def eval(self, *args: Any) -> list[int]:
        self.eval_calls.append(args)
        if self.delay_seconds > 0:
            await asyncio.sleep(self.delay_seconds)
        return list(self.result)


@pytest.mark.asyncio
async def test_valkey_dual_bucket_store_normal_noscript_and_timeout_fail_open() -> None:
    # Embedded fallback Lua script must stay byte-for-byte identical to repo Lua file.
    repo_lua = LUA_PATH.read_text(encoding="utf-8")
    assert load_dual_token_bucket_lua() == repo_lua
    assert repo_lua == _EMBEDDED_LUA_SCRIPT

    secret = b"valkey-daily-secret"
    spec = DualBucketSpec(
        long=BucketSpec(burst=40.0, refill_per_sec=0.5),
        short=BucketSpec(burst=8.0, refill_per_sec=8.0),
    )

    # 1. Normal execution + NOSCRIPT fallback to EVAL + HMAC key (no raw IP).
    fake_redis = _FakeAsyncRedis(result=[1, 38, 0], raise_noscript_once=True)
    store = ValkeyDualBucketStore(fake_redis, daily_secret=secret, timeout_seconds=0.15)
    outcome = await store.check(
        namespace="ip",
        subject="203.0.113.77",
        tier="page",
        spec=spec,
        cost=1.0,
        now_ms=1_700_000_000_000,
    )
    assert outcome is not None
    assert outcome.allowed is True
    assert outcome.remaining == 38
    assert outcome.retry_after_ms == 0
    assert len(fake_redis.evalsha_calls) == 1
    assert len(fake_redis.eval_calls) == 1

    sent_key = fake_redis.evalsha_calls[0][2]
    assert sent_key == hash_bucket_key(secret, "ip", "203.0.113.77", "page")
    assert "203.0.113.77" not in sent_key

    # 2. Timeout (> 150ms) triggers 30s fail-open cooldown cleanly.
    now_monotonic = 100.0
    slow_redis = _FakeAsyncRedis(delay_seconds=0.25)
    timeout_store = ValkeyDualBucketStore(
        slow_redis,
        daily_secret=secret,
        timeout_seconds=0.05,
        unavailable_cooldown_seconds=30.0,
        clock=lambda: now_monotonic,
    )
    first = await timeout_store.check(
        namespace="ip",
        subject="203.0.113.77",
        tier="page",
        spec=spec,
        now_ms=1_700_000_000_000,
    )
    assert first is None
    assert timeout_store.is_in_cooldown is True
    assert len(slow_redis.evalsha_calls) == 1

    # During cooldown, Redis is NOT even called (immediate fail-open).
    second = await timeout_store.check(
        namespace="ip",
        subject="203.0.113.77",
        tier="page",
        spec=spec,
        now_ms=1_700_000_001_000,
    )
    assert second is None
    assert len(slow_redis.evalsha_calls) == 1

    # After 30s cooldown expires, store probes Redis again.
    now_monotonic = 131.0
    assert timeout_store.is_in_cooldown is False


@pytest.mark.asyncio
async def test_middleware_with_valkey_throttle_and_fail_open() -> None:
    async def ok_page(request: Request) -> PlainTextResponse:
        return PlainTextResponse("hello")

    app = Starlette(routes=[Route("/page", ok_page)])
    ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36"
    hdrs = {
        "user-agent": ua,
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "none",
        "cf-connecting-ip": "198.51.100.20",
        "accept": "application/json",
    }

    # Case A: Distributed Valkey bucket denies -> 429 + Retry-After (and slot released!).
    throttling_redis = _FakeAsyncRedis(result=[0, 0, 4200])
    throttle_store = ValkeyDualBucketStore(throttling_redis, daily_secret=b"sec")
    engine = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE, trust_edge_headers=True)
    wrapped = UnderhookMiddleware(app, engine=engine, valkey_store=throttle_store)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped), base_url="https://example.test"
    ) as client:
        resp = await client.get("/page", headers=hdrs)
        assert resp.status_code == 429
        assert resp.headers["retry-after"] == "5"
        ref_id = resp.headers["x-underhook-ref"]
        assert ref_id.startswith("uh_ref_")
        assert resp.json()["error"] == "rate_limited"
        assert resp.json()["retry_after_seconds"] == 5
        assert resp.json()["ref"] == ref_id

    # Case B: Valkey times out -> automatic fail-open to native Rust LRU -> 200 OK!
    slow_redis = _FakeAsyncRedis(delay_seconds=0.2)
    fail_open_store = ValkeyDualBucketStore(slow_redis, daily_secret=b"sec", timeout_seconds=0.05)
    wrapped_fail_open = UnderhookMiddleware(
        app,
        engine=Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE),
        valkey_store=fail_open_store,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped_fail_open), base_url="https://example.test"
    ) as client:
        resp = await client.get("/page", headers=hdrs)
        assert resp.status_code == 200
        assert resp.text == "hello"
        assert fail_open_store.is_in_cooldown is True


@pytest.mark.asyncio
async def test_cloud_client_signed_feed_refresh_and_fail_open() -> None:
    priv, pub_b64 = _generate_ed25519_keypair()
    envelope = _sign_feed(priv, {"hosting_asns": [64512]})

    seen_auth: list[str] = []

    async def fake_fetch(url: str, headers: dict[str, str], timeout: float) -> str:
        seen_auth.append(headers["Authorization"])
        return json.dumps(envelope)

    cfg = UnderhookCloudConfig(
        api_key="uh_live_test_key",
        feed_url="https://underhook.dev/v1/feeds/bundle",
        public_key_b64=pub_b64,
    )
    cloud = UnderhookCloudClient(cfg, fetcher=fake_fetch)
    engine = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.LIVE,
        trust_edge_headers=True,
        trust_proxy_headers=True,
        trusted_edge_headers=["x-underhook-asn"],
    )

    loaded = await cloud.refresh(engine, now_ms=1_700_000_500_000)
    assert loaded is True
    assert seen_auth == ["Bearer uh_live_test_key"]

    dec = engine.protect(
        headers={
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "x-underhook-asn": "64512",
        },
        client_ip="198.51.100.1",
        now_ms=1_700_000_500_000,
    )
    assert dec.client_kind == ClientKind.HOSTING_SCRAPER

    # Cloud outage fails open cleanly without raising.
    async def failing_fetch(url: str, headers: dict[str, str], timeout: float) -> str:
        raise ConnectionError("cloud unreachable")

    failing_cloud = UnderhookCloudClient(cfg, fetcher=failing_fetch)
    assert await failing_cloud.refresh(engine, now_ms=1_700_000_500_000) is False

    # Sanity check top-level exports exist.
    assert AdmissionPool.UNVERIFIED_BROWSER.value == "unverified_browser"
    assert hasattr(underhook, "UnderhookMiddleware")


@pytest.mark.asyncio
async def test_valkey_buckets_use_core_bucket_keys_with_allowance_profile_isolation() -> None:
    async def ok_page(request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    app = Starlette(routes=[Route("/page", ok_page)])
    fake_redis = _FakeAsyncRedis(result=[1, 30, 0])
    secret = b"isolation-secret"
    store = ValkeyDualBucketStore(fake_redis, daily_secret=secret)
    engine = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE, trust_edge_headers=True)
    wrapped = UnderhookMiddleware(app, engine=engine, valkey_store=store)

    stale_ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36"
    )
    human_ua = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=wrapped), base_url="https://example.test"
    ) as client:
        r_stale = await client.get(
            "/page",
            headers={
                "user-agent": stale_ua,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
                "cf-connecting-ip": "73.60.1.1",
            },
        )
        assert r_stale.status_code == 200
        r_human = await client.get(
            "/page",
            headers={
                "user-agent": human_ua,
                "sec-fetch-mode": "navigate",
                "sec-fetch-site": "none",
                "cf-connecting-ip": "73.60.1.2",
            },
        )
        assert r_human.status_code == 200

    keys_sent = [key for call in fake_redis.evalsha_calls for key in call[2 : 2 + call[1]]]
    stale_net_key = hash_bucket_key(secret, "net", "73.60.1.0/24", "page:spoofed")
    human_net_key = hash_bucket_key(secret, "net", "73.60.1.0/24", "page")
    assert stale_net_key in keys_sent
    assert human_net_key in keys_sent
    assert stale_net_key != human_net_key


def test_parity_config_allowances_mcp_paths_and_scaling() -> None:
    uh = Underhook(
        preset=Preset.SAAS_API,
        mode=Mode.LIVE,
        trust_edge_headers=True,
        unverified_browser_allowance={
            "long": {"burst": 2.0, "refill_per_sec": 0.01},
            "short": {"burst": 2.0, "refill_per_sec": 2.0},
        },
        assistant_allowance={
            "per_ip": {
                "long": {"burst": 2.0, "refill_per_sec": 0.01},
                "short": {"burst": 2.0, "refill_per_sec": 2.0},
            },
            "per_network": {
                "long": {"burst": 4.0, "refill_per_sec": 0.01},
                "short": {"burst": 4.0, "refill_per_sec": 4.0},
            },
        },
        mcp_paths=["/mcp"],
        process_share=1,
        fanout_multiplier=2.0,
    )

    mcp_dec = uh.protect(
        method="POST",
        path="/mcp/tools",
        tier="api",
        client_ip="43.130.10.90",
        now_ms=1_750_000_000_000,
        headers={
            "user-agent": (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/155.0.0.0 Safari/537.36"
            ),
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
            "cf-ipasn": "398781",
            "cf-ray": "8abc-fra",
        },
    )
    assert mcp_dec.allowed is True
    assert mcp_dec.client_kind == ClientKind.BROWSER_UNVERIFIED

    asst_dec = uh.protect(
        method="GET",
        path="/docs",
        tier="page",
        client_ip="198.51.100.77",
        now_ms=1_750_000_000_010,
        headers={"user-agent": "ChatGPT-User/1.0"},
    )
    assert asst_dec.allowed is True
    assert any(k.allowance_profile == "assistant" for k in asst_dec.bucket_keys)

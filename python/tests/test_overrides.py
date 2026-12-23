from __future__ import annotations

from typing import Any

import pytest
from starlette.requests import Request

from underhook import (
    BucketSpec,
    CloudEventBatcher,
    DualBucketSpec,
    Mode,
    Preset,
    Underhook,
    UnderhookMiddleware,
    ValkeyDualBucketStore,
    underhook_dependency,
)
from underhook._engine import ClientKind, TrafficCategory


def _make_request(
    path: str = "/login",
    headers: dict[str, str] | None = None,
    peer_ip: str = "198.51.100.81",
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
    ]
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": (peer_ip, 51234),
        "server": ("example.com", 443),
    }
    return Request(scope)


def test_python_is_bot_respects_human_stale_browser() -> None:
    guard = Underhook(preset=Preset.PUBLISHER, mode=Mode.LIVE)
    residential_stale = guard.protect(
        client_ip="198.51.100.20",
        headers={
            "user-agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36"
            ),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-dest": "document",
        },
        now_ms=1_766_000_000_000,
    )
    assert residential_stale.client_kind is ClientKind.STALE_BROWSER
    assert residential_stale.traffic_category is TrafficCategory.HUMAN
    assert residential_stale.is_bot() is False

    eol_chrome = guard.protect(
        client_ip="198.51.100.21",
        headers={
            "user-agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/79.0.3945.88 Safari/537.36"
            ),
        },
        now_ms=1_766_000_000_000,
    )
    assert eol_chrome.traffic_category is TrafficCategory.EVASIVE_BOT
    assert eol_chrome.is_bot() is True


@pytest.mark.asyncio
async def test_fastapi_and_asgi_do_not_mutate_shared_engine_and_sync_mode_override() -> None:
    shared = Underhook(
        preset=Preset.PUBLISHER,
        mode=Mode.SHADOW,
        trust_edge_headers=False,
    )

    # 1. UnderhookMiddleware with a shared engine must NOT mutate shared.config in place.
    async def dummy_app(_scope: Any, _receive: Any, _send: Any) -> None:
        return None

    _mw = UnderhookMiddleware(dummy_app, engine=shared, edge_provider="cloudflare")
    assert shared.config["proxy"]["trust_edge_headers"] is False
    assert shared.config["proxy"]["edge_provider"] is None

    # 2. FastAPI dependency with edge_provider + mode=Mode.LIVE keeps shared engine untouched
    #    and emits mode="live" consistently on Decision, enrichment_headers, and cloud telemetry.
    recorded: list[dict[str, Any]] = []
    batcher = CloudEventBatcher(
        api_key="uh_test", endpoint="http://127.0.0.1:9", site="example.com"
    )
    orig_record_event = batcher.record_event

    def _spy_record_event(event: Any, **kwargs: Any) -> None:
        recorded.append({"mode": event.get("mode")})
        orig_record_event(event, **kwargs)

    batcher.record_event = _spy_record_event  # type: ignore[method-assign]

    dep = underhook_dependency(shared, mode=Mode.LIVE, edge_provider="cloudflare")
    req = _make_request(
        headers={
            "cf-connecting-ip": "203.0.113.99",
            "cf-ray": "8f1234567890abcd-ORD",
            "cf-ipasn": "14061",
            "user-agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36"
            ),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-dest": "document",
        }
    )
    decision = await dep(req)
    assert decision.mode is Mode.LIVE
    assert decision.enrichment_headers.get("x-underhook-mode") == "live"
    assert decision.asn == 14061
    assert shared.config["proxy"]["trust_edge_headers"] is False
    assert shared.config["proxy"]["edge_provider"] is None

    mw_with_batcher = UnderhookMiddleware(
        dummy_app,
        engine=shared,
        edge_provider="cloudflare",
        cloud_batcher=batcher,
    )
    dep_mw = underhook_dependency(mw_with_batcher, mode=Mode.LIVE)
    req_mw = _make_request(
        headers={
            "cf-connecting-ip": "203.0.113.98",
            "cf-ray": "8f1234567890abcd-ORD",
            "cf-ipasn": "14061",
            "user-agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36"
            ),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-dest": "document",
        }
    )
    dec_mw = await dep_mw(req_mw)
    assert dec_mw.mode is Mode.LIVE
    assert dec_mw.enrichment_headers.get("x-underhook-mode") == "live"
    assert dec_mw.asn == 14061
    assert recorded and recorded[-1] == {"mode": "live"}

    # Re-evaluating a middleware-attached SHADOW decision with mode=Mode.LIVE syncs mode + header.
    req2 = _make_request(
        headers={
            "user-agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36"
            ),
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-dest": "document",
        }
    )
    shadow_dec = shared.protect(
        headers=dict(req2.headers), client_ip="198.51.100.82", now_ms=1_766_000_000_000
    )
    req2.scope["underhook.decision"] = shadow_dec
    req2.scope["underhook.tier"] = "page"
    req2.scope["underhook.cost"] = 1.0
    reused = await dep(req2)
    assert reused.mode is Mode.LIVE
    assert reused.enrichment_headers.get("x-underhook-mode") == "live"


@pytest.mark.asyncio
async def test_valkey_crossslot_sequential_does_not_leak_ip_tokens_on_net_denial() -> None:
    class _ClusterRedis:
        def __init__(self, net_key: str) -> None:
            self.net_key = net_key
            self.committed_keys: list[str] = []

        async def evalsha(self, sha: str, numkeys: int, *args: Any) -> Any:
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT Keys in request don't hash to the same slot")
            key = str(args[0])
            if sha == store._dry_run_script_sha:
                if key == self.net_key:
                    return [0, 0, 5000]
                return [1, 9, 0]
            self.committed_keys.append(key)
            if key == self.net_key:
                return [0, 0, 5000]
            return [1, 9, 0]

        async def eval(self, _script: str, numkeys: int, *args: Any) -> Any:
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT Keys in request don't hash to the same slot")
            return [1, 9, 0]

    dummy_redis = _ClusterRedis(net_key="")
    store = ValkeyDualBucketStore(dummy_redis, daily_secret="test-secret")
    net_key = store.hash_key("net", "198.51.100.0/24", "page")
    dummy_redis.net_key = net_key

    spec = DualBucketSpec(
        long=BucketSpec(burst=10, refill_per_sec=1.0),
        short=BucketSpec(burst=5, refill_per_sec=5.0),
    )
    res = await store.check_many(
        [("ip", "198.51.100.1", "page", spec), ("net", "198.51.100.0/24", "page", spec)],
        now_ms=1_766_000_000_000,
    )
    assert res is not None
    outcome, denied_idx = res
    assert outcome.allowed is False
    assert outcome.remaining == 0
    assert outcome.retry_after_ms == 5000
    assert denied_idx == 1
    assert dummy_redis.committed_keys == [], (
        "per-IP bucket must not be debited when /24 net bucket denies"
    )

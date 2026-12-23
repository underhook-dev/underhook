"""Optional Underhook Cloud signed intelligence feed client and async telemetry batcher."""

from __future__ import annotations

import asyncio
import contextlib
import email.utils
import gzip
import inspect
import io
import json
import logging
import math
import os
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal
from weakref import WeakKeyDictionary

from ._engine import Decision, Underhook
from ._http import opener
from ._version import (
    DEFAULT_CLOUD_ENDPOINT,
    DEFAULT_CLOUD_FEED_URL,
    DeprecationWarnState,
    build_cloud_headers,
    build_sdk_metadata,
    canonical_privacy_mode,
    inspect_deprecation_headers,
    resolve_endpoint,
    resolve_feed_endpoint,
    resolve_ingest_endpoint,
    resolve_telemetry_enabled,
    trim_non_empty,
)

logger = logging.getLogger("underhook.cloud")
MAX_FEED_BODY_BYTES = 4 * 1024 * 1024
BASE_BACKOFF_MS, MAX_BACKOFF_MS, MAX_RETRY_AFTER_MS = 1_000, 60_000, 300_000

PrivacyMode = Literal["raw_ip", "prefix_only", "standard"]
FeedFetcher = Callable[[str, dict[str, str], float], Awaitable[Any] | Any]
EventSender = Callable[[str, dict[str, str], bytes, float], Awaitable[Any] | Any]


@dataclass(frozen=True, slots=True, init=False)
class UnderhookCloudConfig:
    api_key: str | None
    feed_url: str
    public_key_b64: str | None
    timeout_seconds: float
    refresh_interval_seconds: float
    ingest_url: str
    public_keys: dict[str, str] | None
    telemetry: bool

    def __init__(
        self,
        api_key: str | None = None,
        feed_url: str | None = None,
        public_key_b64: str | None = None,
        timeout_seconds: float = 5.0,
        refresh_interval_seconds: float = 300.0,
        *,
        endpoint: str | None = None,
        ingest_url: str | None = None,
        public_keys: Mapping[str, str] | None = None,
        telemetry: bool | None = None,
    ) -> None:
        cleaned_key = trim_non_empty(api_key)
        cleaned_pub = trim_non_empty(public_key_b64)
        copied_keys = (
            {str(k): str(v) for k, v in public_keys.items()} if public_keys is not None else None
        )
        object.__setattr__(self, "api_key", cleaned_key)
        object.__setattr__(
            self,
            "feed_url",
            resolve_feed_endpoint(feed_url=feed_url, endpoint=endpoint),
        )
        object.__setattr__(self, "public_key_b64", cleaned_pub)
        object.__setattr__(self, "timeout_seconds", float(timeout_seconds))
        object.__setattr__(self, "refresh_interval_seconds", float(refresh_interval_seconds))
        object.__setattr__(
            self,
            "ingest_url",
            resolve_ingest_endpoint(ingest_url=ingest_url, endpoint=endpoint),
        )
        object.__setattr__(self, "public_keys", copied_keys)
        object.__setattr__(self, "telemetry", resolve_telemetry_enabled(cleaned_key, telemetry))

    @classmethod
    def from_env(
        cls,
        *,
        public_key_b64: str | None = None,
        feed_url: str | None = None,
        endpoint: str | None = None,
        ingest_url: str | None = None,
        public_keys: Mapping[str, str] | None = None,
        telemetry: bool | None = None,
    ) -> UnderhookCloudConfig:
        return cls(
            api_key=os.environ.get("UNDERHOOK_KEY"),
            feed_url=feed_url,
            public_key_b64=public_key_b64 or os.environ.get("UNDERHOOK_FEED_PUBLIC_KEY_B64"),
            endpoint=endpoint,
            ingest_url=ingest_url,
            public_keys=public_keys,
            telemetry=telemetry,
        )


@dataclass(frozen=True, slots=True)
class TelemetryFlushResult:
    ok: bool
    skipped: bool
    sent: int
    error: str | None = None


def _parse_retry_after_ms(header_val: str | None, now_ms: int) -> int | None:
    s = (header_val or "").strip()
    if not s:
        return None
    if s.isdigit():
        return min(MAX_RETRY_AFTER_MS, max(BASE_BACKOFF_MS, int(s) * 1000))
    try:
        delta = int(email.utils.parsedate_to_datetime(s).timestamp() * 1000) - now_ms
        return min(MAX_RETRY_AFTER_MS, max(BASE_BACKOFF_MS, delta)) if delta > 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


def _sync_http_ex(
    url: str, headers: dict[str, str], body: bytes | None, timeout: float
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(
        url, data=body, headers=headers, method="POST" if body is not None else "GET"
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = b"" if body is not None else resp.read(MAX_FEED_BODY_BYTES + 1)
            if (
                body is None
                and len(data) <= MAX_FEED_BODY_BYTES
                and resp_headers.get("content-encoding", "").lower() == "gzip"
            ):
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                    data = gz.read(MAX_FEED_BODY_BYTES + 1)
            return int(getattr(resp, "status", 200)), resp_headers, data
    except urllib.error.HTTPError as err:
        with err:
            resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            return int(err.code), resp_headers, b""


def _sync_http(
    url: str, headers: dict[str, str], body: bytes | None, timeout: float
) -> tuple[int, str | None, bytes]:
    code, resp_headers, data = _sync_http_ex(url, headers, body, timeout)
    return code, resp_headers.get("retry-after"), data


def _unpack_sender_response(raw: Any) -> tuple[int, str | None, dict[str, str]]:
    if isinstance(raw, tuple):
        if len(raw) >= 3 and isinstance(raw[1], Mapping):
            hdrs = {str(k).lower(): str(v) for k, v in raw[1].items()}
            return int(raw[0]), hdrs.get("retry-after"), hdrs
        if len(raw) >= 2:
            second = raw[1]
            if isinstance(second, Mapping):
                hdrs = {str(k).lower(): str(v) for k, v in second.items()}
                return int(raw[0]), hdrs.get("retry-after"), hdrs
            return int(raw[0]), str(second) if second is not None else None, {}
        if len(raw) == 1:
            return int(raw[0]), None, {}
        raise ValueError("empty tuple from telemetry sender")
    return int(raw), None, {}


class CloudEventBatcher:
    """Fire-and-forget buffered async telemetry sink for ``POST /v1/events``."""

    def __init__(
        self,
        api_key: str | None,
        *,
        endpoint: str | None = None,
        ingest_url: str | None = None,
        telemetry: bool | None = None,
        site: str | None = None,
        privacy_mode: PrivacyMode = "standard",
        batch_size: int = 50,
        flush_interval_seconds: float = 5.0,
        max_queue_size: int | None = None,
        timeout_seconds: float = 3.0,
        sender: EventSender | None = None,
        now_ms_fn: Callable[[], int] | None = None,
    ) -> None:
        if privacy_mode not in ("raw_ip", "prefix_only", "standard"):
            raise ValueError(f"invalid privacy_mode: {privacy_mode!r}")
        self._api_key = trim_non_empty(api_key)
        self._telemetry_enabled = resolve_telemetry_enabled(self._api_key, telemetry)
        self.endpoint = resolve_endpoint(endpoint)
        self.ingest_url = resolve_ingest_endpoint(ingest_url=ingest_url, endpoint=endpoint)
        self.site = trim_non_empty(site)
        self.mode: str | None = None
        self.privacy_mode: PrivacyMode = privacy_mode
        self.batch_size = max(1, int(batch_size))
        self.flush_interval_seconds = max(0.0, float(flush_interval_seconds))
        self.max_queue_size = max(
            1, max(self.batch_size, 500) if max_queue_size is None else int(max_queue_size)
        )
        self.timeout_seconds = max(0.01, float(timeout_seconds))
        self._sender = sender
        self._now_ms_fn = now_ms_fn or (lambda: int(time.time() * 1000))
        self._queue: deque[dict[str, Any]] = deque(maxlen=self.max_queue_size)
        self._flush_lock = asyncio.Lock()
        self._tasks: set[asyncio.Task[Any]] = set()
        self._flush_task: asyncio.Task[Any] | None = None
        self._periodic_task: asyncio.Task[None] | None = None
        self._consecutive_failures, self._next_retry_at_ms, self._closed = 0, 0, False
        self._warn_state = DeprecationWarnState()

    @classmethod
    def from_config(
        cls,
        config: UnderhookCloudConfig,
        *,
        site: str | None = None,
        privacy_mode: PrivacyMode = "standard",
        batch_size: int = 50,
        flush_interval_seconds: float = 5.0,
        max_queue_size: int | None = None,
        timeout_seconds: float | None = None,
        sender: EventSender | None = None,
        now_ms_fn: Callable[[], int] | None = None,
    ) -> CloudEventBatcher:
        return cls(
            config.api_key,
            ingest_url=config.ingest_url,
            telemetry=config.telemetry,
            site=site,
            privacy_mode=privacy_mode,
            batch_size=batch_size,
            flush_interval_seconds=flush_interval_seconds,
            max_queue_size=max_queue_size,
            timeout_seconds=(
                config.timeout_seconds if timeout_seconds is None else timeout_seconds
            ),
            sender=sender,
            now_ms_fn=now_ms_fn,
        )

    @property
    def is_enabled(self) -> bool:
        return self._api_key is not None and self._telemetry_enabled

    @property
    def pending_count(self) -> int:
        return len(self._queue) if self.is_enabled else 0

    def _enqueue(self, ev: dict[str, Any]) -> None:
        if not self.is_enabled or self._closed:
            return
        self._queue.append(ev)
        if self.flush_interval_seconds > 0 and (
            self._periodic_task is None or self._periodic_task.done()
        ):
            with contextlib.suppress(RuntimeError):

                async def _loop() -> None:
                    with contextlib.suppress(asyncio.CancelledError):
                        while not self._closed:
                            await asyncio.sleep(self.flush_interval_seconds)
                            if self._queue and int(self._now_ms_fn()) >= self._next_retry_at_ms:
                                await self.flush(automatic=True)

                self._periodic_task = asyncio.get_running_loop().create_task(_loop())
        if len(self._queue) >= self.batch_size:
            self._schedule_flush()

    def _schedule_flush(self) -> None:
        if (self._flush_task and not self._flush_task.done()) or int(
            self._now_ms_fn()
        ) < self._next_retry_at_ms:
            return
        with contextlib.suppress(RuntimeError):
            task = asyncio.get_running_loop().create_task(self.flush(automatic=True))
            self._flush_task = task
            self._tasks.add(task)

            def _done(t: asyncio.Task[Any]) -> None:
                self._tasks.discard(t)
                if self._flush_task is t:
                    self._flush_task = None
                    if (
                        not t.cancelled()
                        and t.exception() is None
                        and getattr(t.result(), "ok", False)
                        and not self._closed
                        and len(self._queue) >= self.batch_size
                    ):
                        self._schedule_flush()

            task.add_done_callback(_done)

    @staticmethod
    def _normalize_sample_rate(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            return 1
        return max(1, min(100, value))

    def record_event(self, event: Mapping[str, Any], *, status: int | None = None) -> None:
        if not self.is_enabled or self._closed:
            return
        ev = dict(event)
        if status is not None:
            ev["status"] = int(status)
        if self.site and not ev.get("site"):
            ev["site"] = self.site
        if self.privacy_mode == "prefix_only":
            ev.pop("client_ip", None)
            ev["privacy_mode"] = "prefix_only"
        if ev.get("wba_verified") is None:
            ev["wba_verified"] = ev.get("bot_verification") == "verified_wba"
        if "sample_rate" in ev:
            ev["sample_rate"] = self._normalize_sample_rate(ev["sample_rate"])
        self._enqueue(ev)

    def record(self, decision: Decision, **fields: Any) -> None:
        if not self.is_enabled or self._closed:
            return
        ev: dict[str, Any] = {
            "ts_ms": int(self._now_ms_fn()),
            "mode": decision.mode.value,
            "conclusion": decision.conclusion.value,
            "enforced_conclusion": decision.enforced_conclusion.value,
            "client_kind": decision.client_kind.value,
            "traffic_category": decision.traffic_category.value,
            "risk_score": decision.risk_score,
            "bot_name": decision.bot_name,
            "asn": decision.asn,
            "network_bucket": decision.network_bucket,
            "reasons": list(decision.reasons),
            "source": "sdk",
            "privacy_mode": self.privacy_mode,
        }
        for k in ("confidence", "bot_verification", "bot_category"):
            val = getattr(decision, k, None)
            if val is not None:
                ev[k] = val
        for k, v in fields.items():
            if v is not None and not (k == "client_ip" and self.privacy_mode == "prefix_only"):
                if k == "sample_rate":
                    ev[k] = self._normalize_sample_rate(v)
                else:
                    ev[k] = v[:512] if k == "user_agent" and isinstance(v, str) else v
        if ev.get("wba_verified") is None:
            ev["wba_verified"] = ev.get("bot_verification") == "verified_wba"
        if self.site and not ev.get("site"):
            ev["site"] = self.site
        self._enqueue(ev)

    def _fail(self, batch: list[dict[str, Any]], retry_after: str | None, requeue: bool) -> None:
        if requeue and batch:
            combined = (batch + list(self._queue))[-self.max_queue_size :]
            self._queue.clear()
            self._queue.extend(combined)
        self._consecutive_failures += 1
        now = int(self._now_ms_fn())
        parsed = _parse_retry_after_ms(retry_after, now)
        exp = min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * (2 ** min(self._consecutive_failures - 1, 6)))
        self._next_retry_at_ms = now + (parsed if parsed is not None else exp)

    def _batch_privacy_mode(self, batch: list[dict[str, Any]]) -> str:
        if canonical_privacy_mode(self.privacy_mode) == "prefix_only":
            return "prefix_only"
        if batch and all(
            canonical_privacy_mode(ev.get("privacy_mode")) == "prefix_only" for ev in batch
        ):
            return "prefix_only"
        return "standard"

    async def flush(self, *, automatic: bool = False) -> TelemetryFlushResult:
        if not self.is_enabled or self._api_key is None:
            self._queue.clear()
            return TelemetryFlushResult(True, True, 0)
        if automatic and int(self._now_ms_fn()) < self._next_retry_at_ms:
            return TelemetryFlushResult(True, True, 0)
        async with self._flush_lock:
            if (automatic and int(self._now_ms_fn()) < self._next_retry_at_ms) or not self._queue:
                return TelemetryFlushResult(True, True, 0)
            url = self.ingest_url
            headers = build_cloud_headers(self._api_key, {"Content-Type": "application/json"})
            sent = 0
            for _ in range(math.ceil(self.max_queue_size / self.batch_size) + 1):
                if not self._queue:
                    break
                batch = [
                    self._queue.popleft() for _ in range(min(self.batch_size, len(self._queue)))
                ]
                payload = {
                    "sdk": build_sdk_metadata(self._batch_privacy_mode(batch), self.mode),
                    "events": batch,
                }
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                try:
                    if self._sender is not None:
                        res = self._sender(url, headers, body, self.timeout_seconds)
                        raw = (
                            await asyncio.wait_for(res, timeout=self.timeout_seconds)
                            if inspect.isawaitable(res)
                            else res
                        )
                        code, ra, resp_hdrs = _unpack_sender_response(raw)
                    else:
                        code, resp_hdrs, _ = await asyncio.wait_for(
                            asyncio.to_thread(
                                _sync_http_ex, url, headers, body, self.timeout_seconds
                            ),
                            timeout=self.timeout_seconds,
                        )
                        ra = resp_hdrs.get("retry-after")
                    inspect_deprecation_headers(resp_hdrs, self._warn_state, logger)
                    if not (200 <= code < 300):
                        if code == 429 or code >= 500:
                            self._fail(batch, ra, requeue=True)
                        elif code in (401, 403):
                            self._fail(batch, ra, requeue=False)
                        return TelemetryFlushResult(False, False, sent, f"http_{code}")
                    self._consecutive_failures, self._next_retry_at_ms = 0, 0
                    sent += len(batch)
                except TimeoutError:
                    self._fail(batch, None, requeue=True)
                    return TelemetryFlushResult(False, False, sent, "telemetry_flush_timeout")
                except Exception as exc:
                    self._fail(batch, None, requeue=True)
                    return TelemetryFlushResult(
                        False, False, sent, str(exc) or "telemetry_flush_failed"
                    )
            return TelemetryFlushResult(True, False, sent)

    async def close(self) -> TelemetryFlushResult:
        self._closed = True
        if self._periodic_task and not self._periodic_task.done():
            self._periodic_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._periodic_task
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        return (
            await self.flush()
            if (self.is_enabled and self._queue)
            else TelemetryFlushResult(True, True, 0)
        )


class UnderhookCloudClient:
    """Fail-open client that fetches and locally verifies signed Underhook Cloud feeds."""

    def __init__(self, config: UnderhookCloudConfig, *, fetcher: FeedFetcher | None = None) -> None:
        self.config, self._fetcher = config, fetcher
        self._etag_by_engine: WeakKeyDictionary[Underhook, tuple[int, str]] = WeakKeyDictionary()
        self._warn_state = DeprecationWarnState()

    def _has_feed_key(self) -> bool:
        return bool(self.config.public_keys) or (self.config.public_key_b64 is not None)

    @property
    def is_configured(self) -> bool:
        return bool(self.config.api_key and self._has_feed_key())

    def apply_signed_bundle(
        self, engine: Underhook, envelope: Mapping[str, Any] | str, *, now_ms: int | None = None
    ) -> None:
        if self.config.public_keys:
            engine.load_signed_feed_with_keyring(envelope, self.config.public_keys, now_ms=now_ms)
            return
        if not self.config.public_key_b64:
            raise ValueError("public_key_b64 or public_keys is required to verify signed feeds")
        engine.load_signed_feed(envelope, self.config.public_key_b64, now_ms=now_ms)

    async def refresh(self, engine: Underhook, *, now_ms: int | None = None) -> bool:
        if not self.is_configured or self.config.api_key is None:
            return False
        headers = build_cloud_headers(
            self.config.api_key,
            {"Accept": "application/json", "Accept-Encoding": "gzip"},
        )
        if engine._chosen_mode is not None:
            headers["X-Underhook-Mode"] = engine._chosen_mode.value
        cached_etag = self._etag_by_engine.get(engine)
        sent_if_none_match = False
        if cached_etag is not None and cached_etag[0] == engine._intel_epoch:
            headers["If-None-Match"] = cached_etag[1]
            sent_if_none_match = True
        try:
            response_etag: str | None = None
            if self._fetcher is not None:
                res = self._fetcher(self.config.feed_url, headers, self.config.timeout_seconds)
                fetched = (
                    await asyncio.wait_for(res, timeout=self.config.timeout_seconds)
                    if inspect.isawaitable(res)
                    else res
                )
                if isinstance(fetched, tuple) and len(fetched) == 3:
                    code, resp_hdrs, payload = fetched
                    hdr_map = (
                        {str(k).lower(): str(v) for k, v in resp_hdrs.items()}
                        if isinstance(resp_hdrs, Mapping)
                        else {}
                    )
                    inspect_deprecation_headers(hdr_map, self._warn_state, logger)
                    if int(code) == 304:
                        return sent_if_none_match
                    if not (200 <= int(code) < 300):
                        return False
                    response_etag = hdr_map.get("etag", "").strip() or None
                    raw = (
                        payload.decode("utf-8")
                        if isinstance(payload, (bytes, bytearray))
                        else payload
                    )
                else:
                    raw = fetched
            else:
                code, resp_headers, data = await asyncio.to_thread(
                    _sync_http_ex, self.config.feed_url, headers, None, self.config.timeout_seconds
                )
                inspect_deprecation_headers(resp_headers, self._warn_state, logger)
                if code == 304:
                    return sent_if_none_match
                if not (200 <= code < 300) or len(data) > MAX_FEED_BODY_BYTES:
                    return False
                response_etag = resp_headers.get("etag", "").strip() or None
                raw = data.decode("utf-8")
            ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
            raw_str = raw if isinstance(raw, str) else json.dumps(raw)
            self.apply_signed_bundle(engine, raw_str, now_ms=ts)
            if response_etag:
                self._etag_by_engine[engine] = (engine._intel_epoch, response_etag)
            else:
                self._etag_by_engine.pop(engine, None)
            return True
        except Exception:
            logger.warning("Underhook Cloud signed feed refresh failed; continuing locally")
            return False


__all__ = [
    "DEFAULT_CLOUD_ENDPOINT",
    "DEFAULT_CLOUD_FEED_URL",
    "CloudEventBatcher",
    "EventSender",
    "FeedFetcher",
    "PrivacyMode",
    "TelemetryFlushResult",
    "UnderhookCloudClient",
    "UnderhookCloudConfig",
]

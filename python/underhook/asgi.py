"""Pure ASGI 3.0 middleware delegating all HTTP defense to the unified Rust gateway."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import secrets
from collections.abc import Awaitable, Callable, Iterable, Mapping, MutableMapping
from datetime import UTC, datetime
from typing import Any

from ._engine import ClientKind, Conclusion, Decision, Mode, Preset, Underhook
from ._sensor import relay_sensor
from ._version import (
    canonical_privacy_mode,
    resolve_endpoint,
    resolve_telemetry_enabled,
    trim_non_empty,
)
from .cloud import CloudEventBatcher, TelemetryFlushResult
from .valkey import DualBucketSpec, ValkeyDualBucketStore

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]
TierResolver = Callable[[str], str | Awaitable[str | None] | None]
AuthResolver = Callable[[Scope], tuple[bool, str | None] | Awaitable[tuple[bool, str | None]]]
CostResolver = Callable[[Scope, str], float | Awaitable[float]]


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


def _scope_raw_path_and_query(scope: Mapping[str, Any]) -> str:
    root, raw = str(scope.get("root_path") or ""), scope.get("raw_path")
    if isinstance(raw, (bytes, bytearray)) and raw:
        path = raw.decode("latin-1")
    elif isinstance(raw, str) and raw:
        path = raw
    else:
        path = str(scope.get("path") or "/")
    if root and not path.startswith(root):
        path = f"{root.rstrip('/')}/{path.lstrip('/')}"
    if not path.startswith("/"):
        path = f"/{path}"
    qs = scope.get("query_string")
    if "?" not in path and qs:
        q = qs.decode("latin-1") if isinstance(qs, (bytes, bytearray)) else str(qs)
        if q:
            path = f"{path}?{q}"
    return path


def _scope_is_tls(scope: Mapping[str, Any]) -> bool | None:
    raw = scope.get("scheme")
    if not isinstance(raw, str) or not raw.strip():
        return None
    low = raw.strip().lower()
    return True if low == "https" else (False if low == "http" else None)


def _scope_peer_ip(scope: Mapping[str, Any]) -> str | None:
    c = scope.get("client")
    return str(c[0]) if isinstance(c, (tuple, list)) and c and c[0] else None


def _apply_debug_cache_guard(headers: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    out, vary = [], []
    for k, v in headers:
        lk = k.lower()
        if lk == b"cache-control":
            continue
        if lk == b"vary":
            vary.append(v.decode("latin-1"))
            continue
        out.append((k, v))
    out.append((b"cache-control", b"private, no-store"))
    merged = ", ".join(p.strip() for part in vary for p in part.split(",") if p.strip())
    tokens = {t.strip().lower() for t in merged.split(",") if t.strip()}
    if "*" not in tokens and "x-underhook-debug-key" not in tokens:
        merged = f"{merged}, X-Underhook-Debug-Key" if merged else "X-Underhook-Debug-Key"
    out.append((b"vary", merged.encode("latin-1")))
    return out


async def _read_asgi_body(receive: Receive, max_bytes: int, timeout_ms: int) -> dict[str, Any]:
    buf = bytearray()

    async def _drain() -> dict[str, Any]:
        while True:
            msg = await receive()
            if msg.get("type") == "http.disconnect":
                return {"outcome": "read_error"}
            chunk = msg.get("body") or b""
            if len(buf) + len(chunk) > max_bytes:
                return {"outcome": "too_large"}
            buf.extend(chunk)
            if not msg.get("more_body", False):
                return {"outcome": "ok", "body": buf.decode("utf-8", errors="replace")}

    try:
        return await asyncio.wait_for(_drain(), timeout=max(0.05, timeout_ms / 1000.0))
    except TimeoutError:
        return {"outcome": "timed_out"}
    except Exception:
        return {"outcome": "read_error"}


_HANDLED_ACTIONS = frozenset({"exempt", "read_body", "relay_cloud_sensor", "respond"})


class UnderhookMiddleware:
    """Pure ASGI 3.0 middleware delegating all HTTP defense to the unified Rust gateway."""

    def __init__(
        self,
        app: ASGIApp,
        engine: Underhook | None = None,
        *,
        preset: Preset | str | None = None,
        mode: Mode | str | None = None,
        block: Iterable[str] | None = None,
        tier_resolver: TierResolver | None = None,
        auth_resolver: AuthResolver | None = None,
        cost_resolver: CostResolver | None = None,
        valkey_store: ValkeyDualBucketStore | None = None,
        now_fn: Callable[[], datetime] | None = None,
        cloud_batcher: CloudEventBatcher | None = None,
        **config: Any,
    ) -> None:
        self.app, self.tier_resolver, self.auth_resolver = app, tier_resolver, auth_resolver
        self.cost_resolver, self.valkey_store = cost_resolver, valkey_store
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        cloud_key = trim_non_empty(config.pop("cloud_api_key", None))
        cloud_ep = config.pop("cloud_endpoint", None)
        cloud_ingest = config.pop("cloud_ingest_url", None)
        ingest_alt = config.pop("ingest_url", None)
        effective_ingest = cloud_ingest if cloud_ingest is not None else ingest_alt
        cloud_site = config.pop("cloud_site", None)
        cloud_priv = config.pop("cloud_privacy_mode", None)
        cloud_tel = config.pop("cloud_telemetry", None)
        tel_alt = config.pop("telemetry", None)
        explicit_telemetry: bool | None = (
            bool(cloud_tel)
            if cloud_tel is not None
            else (bool(tel_alt) if tel_alt is not None else None)
        )
        self.acquire_slot = bool(config.setdefault("acquire_slot", True))
        config.setdefault("signal_cookie_name", "uh_signal")
        if "trust_client_ip_headers" not in config and "trust_proxy_headers" not in config:
            config["trust_proxy_headers"] = True
        if cloud_site or (cloud_batcher and cloud_batcher.site and explicit_telemetry is not False):
            config.setdefault("site", cloud_site or (cloud_batcher.site if cloud_batcher else None))

        active_batcher = None if explicit_telemetry is False else cloud_batcher
        engine_resolved = getattr(engine, "_resolved", None)
        engine_priv = (
            engine_resolved.get("privacy_mode") if isinstance(engine_resolved, Mapping) else None
        )
        explicit_cfg_priv = config.get("privacy_mode")
        if cloud_priv == "prefix_only" or (
            active_batcher is not None and active_batcher.privacy_mode == "prefix_only"
        ):
            resolved_priv = "prefix_only"
        elif explicit_cfg_priv is not None:
            resolved_priv = canonical_privacy_mode(str(explicit_cfg_priv))
        elif cloud_priv is not None:
            resolved_priv = canonical_privacy_mode(str(cloud_priv))
        elif engine_priv is not None:
            resolved_priv = canonical_privacy_mode(str(engine_priv))
        elif active_batcher is not None:
            resolved_priv = canonical_privacy_mode(active_batcher.privacy_mode)
        else:
            resolved_priv = "standard"
        config["privacy_mode"] = resolved_priv

        chosen = {"preset": preset, "mode": mode, "block": block}
        config.update({k: v for k, v in chosen.items() if v is not None})
        self.engine = engine.fork(**config) if engine is not None else Underhook(**config)
        self._sensor_key = cloud_key or (cloud_batcher._api_key if cloud_batcher else None)
        self._sensor_endpoint = resolve_endpoint(
            cloud_ep or (cloud_batcher.endpoint if cloud_batcher else None)
        )
        if explicit_telemetry is False:
            self.cloud_batcher: CloudEventBatcher | None = None
        elif cloud_batcher is not None:
            self.cloud_batcher = cloud_batcher
        elif cloud_key and resolve_telemetry_enabled(cloud_key, explicit_telemetry):
            self.cloud_batcher = CloudEventBatcher(
                cloud_key,
                endpoint=cloud_ep,
                ingest_url=effective_ingest,
                telemetry=explicit_telemetry,
                site=cloud_site,
                privacy_mode=resolved_priv,
            )
        else:
            self.cloud_batcher = None
        if self.cloud_batcher is not None and self.engine._chosen_mode is not None:
            self.cloud_batcher.mode = self.engine._chosen_mode.value

    async def flush_telemetry(self) -> TelemetryFlushResult:
        if not self.cloud_batcher:
            return TelemetryFlushResult(True, True, 0)
        return await self.cloud_batcher.flush()

    async def close(self) -> TelemetryFlushResult:
        if not self.cloud_batcher:
            return TelemetryFlushResult(True, True, 0)
        return await self.cloud_batcher.close()

    async def _eval_action(
        self, raw_http: dict[str, Any], *, gw: Underhook | None = None
    ) -> tuple[dict[str, Any], int | None]:
        target, slot_tok = gw or self.engine, None
        try:
            if self.valkey_store is None:
                action = target.handle_request(raw_http)
                return action, (
                    action.get("slot_token") if action.get("action") == "forward" else None
                )
            res = target.evaluate_stateless(raw_http)
            action, specs = res["action"], res.get("bucket_specs") or ()
            if action.get("action") == "forward" and action.get("slot_token") is not None:
                slot_tok = int(action["slot_token"])
            if not specs:
                return action, slot_tok
            checks = [
                (
                    s["key"]["namespace"],
                    s["key"]["subject"],
                    s["key"]["tier"]
                    if (
                        s["key"]["namespace"] == "asn" or s["key"]["allowance_profile"] == "default"
                    )
                    else f"{s['key']['tier']}:{s['key']['allowance_profile']}",
                    DualBucketSpec.from_dict(s["spec"]),
                )
                for s in specs
            ]
            cost = float(raw_http.get("overrides", {}).get("cost") or 1.0)
            vres = await self.valkey_store.check_many(
                checks, cost=cost, now_ms=int(raw_http["now_ms"])
            )
            if vres is None:
                if slot_tok is not None:
                    target.release_slot(slot_tok)
                    slot_tok = None
                action = target.handle_request(raw_http)
                return action, (
                    action.get("slot_token") if action.get("action") == "forward" else None
                )
            outcome, denied_idx = vres
            if outcome.allowed:
                if action.get("action") == "forward" and isinstance(action.get("decision"), dict):
                    action["decision"]["remaining"] = outcome.remaining
                return action, slot_tok
            if slot_tok is not None:
                target.release_slot(slot_tok)
                slot_tok = None
            denied_ov = {
                **raw_http.get("overrides", {}),
                "external_bucket_denied": {
                    "reason": str(specs[denied_idx]["reason"]),
                    "retry_after_ms": int(outcome.retry_after_ms),
                },
            }
            action = target.handle_request({**raw_http, "overrides": denied_ov})
            return action, (action.get("slot_token") if action.get("action") == "forward" else None)
        except asyncio.CancelledError:
            if slot_tok is not None:
                with contextlib.suppress(Exception):
                    target.release_slot(slot_tok)
            raise

    async def _send_respond(self, action: Mapping[str, Any], send: Send) -> None:
        status = int(action["status"])
        hdrs = [
            (str(k).lower().encode("latin-1"), str(v).encode("latin-1"))
            for k, v in action.get("headers", ())
        ]
        if action.get("debug_cache_guard") and status != 101:
            hdrs = _apply_debug_cache_guard(hdrs)
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send(
            {"type": "http.response.body", "body": str(action.get("body", "")).encode("utf-8")}
        )
        if self.cloud_batcher and isinstance(action.get("telemetry_event"), Mapping):
            self.cloud_batcher.record_event(action["telemetry_event"], status=status)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        stype = scope.get("type")
        if stype == "lifespan" and self.cloud_batcher is not None:
            try:
                await self.app(scope, receive, send)
            finally:
                await self.close()
            return
        if stype != "http":
            await self.app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or ())
        raw_path = _scope_raw_path_and_query(scope)
        action, slot_tok, raw_http, tier_ov, cost_ov = None, None, None, None, None
        dec: Decision | None = None
        try:
            ov: dict[str, Any] = {}
            if self.tier_resolver is not None:
                tier = await _maybe_await(self.tier_resolver(raw_path.split("?", 1)[0]))
                if tier is None:
                    ov["exempt"] = True
                else:
                    ov["tier"] = tier_ov = str(tier)
            sp_cfg = self.engine._resolved.get("sitemap_protection")
            sitemap_allow_auth = (
                isinstance(sp_cfg, Mapping)
                and sp_cfg.get("mode", "off") != "off"
                and bool(sp_cfg.get("allow_authenticated", False))
            )
            if not ov.get("exempt"):
                if self.auth_resolver is not None:
                    auth, principal = await _maybe_await(self.auth_resolver(scope))
                    ov["authenticated"], ov["principal_id"] = bool(auth), principal
                if self.cost_resolver is not None:
                    ov["cost"] = cost_ov = float(
                        await _maybe_await(self.cost_resolver(scope, tier_ov or "page"))
                    )
            elif sitemap_allow_auth and self.auth_resolver is not None:
                auth, principal = await _maybe_await(self.auth_resolver(scope))
                ov["authenticated"], ov["principal_id"] = bool(auth), principal
            raw_http = {
                "method": str(scope.get("method", "GET")),
                "raw_path_and_query": raw_path,
                "peer_ip": _scope_peer_ip(scope),
                "is_tls": _scope_is_tls(scope),
                "headers": [(k.decode("latin-1"), v.decode("latin-1")) for k, v in raw_headers],
                "now_ms": int(self._now_fn().timestamp() * 1000),
                "entropy_hex": secrets.token_hex(16),
                "overrides": ov,
            }
            action, slot_tok = await self._eval_action(raw_http)
            if action["action"] == "forward":
                dec = Decision.from_dict(action["decision"])
            elif action["action"] not in _HANDLED_ACTIONS:
                action = None
        except asyncio.CancelledError:
            raise
        except Exception:
            action = None
            if slot_tok is not None:
                with contextlib.suppress(Exception):
                    self.engine.release_slot(slot_tok)
                slot_tok = None

        if action is None or raw_http is None:
            clean_hdrs = [
                (k, v) for k, v in raw_headers if not k.lower().startswith(b"x-underhook-")
            ]
            fail_dec = Decision(
                True,
                Conclusion.ALLOW,
                Conclusion.ALLOW,
                self.engine.mode,
                0,
                ClientKind.BROWSER_UNVERIFIED,
            )
            await self.app(
                {**scope, "headers": clean_hdrs, "underhook.decision": fail_dec}, receive, send
            )
            return

        kind = action["action"]
        if kind == "exempt":
            strip = {h.lower().encode("latin-1") for h in action.get("strip_request_headers", ())}
            clean = [(k, v) for k, v in raw_headers if k.lower() not in strip]
            await self.app({**scope, "headers": clean}, receive, send)
            return
        if kind == "relay_cloud_sensor":
            body = None
            if action["method"] == "POST" and self._sensor_key is not None:
                body = await _read_asgi_body(
                    receive, int(action["max_body_bytes"]), int(action["timeout_ms"])
                )
            relayed = await relay_sensor(
                action, api_key=self._sensor_key, endpoint=self._sensor_endpoint, body=body
            )
            await self._send_respond(relayed, send)
            return
        if kind == "read_body":
            outcome = await _read_asgi_body(
                receive, int(action["max_bytes"]), int(action["timeout_ms"])
            )
            await self._send_respond(self.engine.complete_first_party_post(raw_http, outcome), send)
            return
        if kind == "respond":
            await self._send_respond(action, send)
            return

        assert dec is not None
        strip = {h.lower().encode("latin-1") for h in action.get("strip_request_headers", ())}
        fwd = [(k, v) for k, v in raw_headers if k.lower() not in strip]
        fwd.extend(
            (str(k).lower().encode("latin-1"), str(v).encode("latin-1"))
            for k, v in action.get("add_request_headers", ())
        )
        rc = action.get("recheck_context") or {}
        downstream = {
            **scope,
            "headers": fwd,
            "underhook.decision": dec,
            "underhook.ref_id": action["ref_id"],
            "underhook.debug_authorized": bool(action.get("debug_cache_guard")),
            "underhook.recheck_context": action.get("recheck_context"),
            "underhook.telemetry_event": action.get("telemetry_event"),
            "underhook.tier": tier_ov or rc.get("base_tier", "page"),
            "underhook.cost": cost_ov if cost_ov is not None else rc.get("base_cost", 1.0),
        }
        if isinstance(downstream.get("state"), MutableMapping):
            downstream["state"].update(
                {
                    "underhook": dec,
                    "underhook_ref_id": action["ref_id"],
                    "underhook_debug_authorized": downstream["underhook.debug_authorized"],
                    "underhook_tier": downstream["underhook.tier"],
                    "underhook_cost": downstream["underhook.cost"],
                }
            )
        add_resp = [
            (str(k).lower().encode("latin-1"), str(v).encode("latin-1"))
            for k, v in action.get("add_response_headers", ())
        ]
        dbg, status_code = bool(action.get("debug_cache_guard")), None

        async def _send(msg: Message) -> None:
            nonlocal status_code
            if msg.get("type") == "http.response.start":
                status_code = int(msg.get("status", 200))
                hdrs: list[tuple[bytes, bytes]] = list(msg.get("headers") or ())
                if add_resp:
                    ow = {k for k, _ in add_resp if k != b"set-cookie"}
                    hdrs = [(k, v) for k, v in hdrs if k.lower() not in ow] + add_resp
                if dbg and status_code != 101:
                    hdrs = _apply_debug_cache_guard(hdrs)
                msg = {**msg, "headers": hdrs}
            await send(msg)

        try:
            await self.app(downstream, receive, _send)
        finally:
            if slot_tok is not None:
                with contextlib.suppress(Exception):
                    self.engine.release_slot(slot_tok)
            if self.cloud_batcher and isinstance(
                downstream.get("underhook.telemetry_event"), Mapping
            ):
                self.cloud_batcher.record_event(
                    downstream["underhook.telemetry_event"], status=status_code
                )

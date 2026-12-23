"""FastAPI and Starlette `Depends()` integration delegating to the unified Rust gateway."""

from __future__ import annotations

import contextlib
import json
import secrets
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from datetime import UTC, datetime
from typing import Any, Literal, cast

from ._engine import ClientKind, Conclusion, Decision, Mode, Underhook, normalize_mode
from .asgi import (
    AuthResolver,
    UnderhookMiddleware,
    _maybe_await,
    _scope_is_tls,
    _scope_peer_ip,
    _scope_raw_path_and_query,
)

__all__ = [
    "UnderhookHTTPException",
    "UnderhookMiddleware",
    "get_underhook_decision",
    "get_underhook_ref_id",
    "underhook_dependency",
]
DependencyMode = Mode | Literal["shadow", "enforce", "live"]
GuardTarget = Underhook | UnderhookMiddleware | Callable[[Any], Decision | Awaitable[Decision]]

try:
    from starlette.requests import Request as _InjectedRequestType  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    _InjectedRequestType = Any


class UnderhookHTTPException(Exception):
    def __init__(
        self, status_code: int, detail: Any, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(str(detail))
        self.status_code, self.detail, self.headers = status_code, detail, headers or {}


def _http_exc(status: int, detail: Any, headers: dict[str, str]) -> Exception:
    for mod in ("fastapi", "starlette.exceptions"):
        with contextlib.suppress(ImportError):
            cls = __import__(mod, fromlist=["HTTPException"]).HTTPException
            return cls(status_code=status, detail=detail, headers=headers)
    return UnderhookHTTPException(status, detail, headers)


def get_underhook_decision(request: Any) -> Decision | None:
    st, sc = getattr(request, "state", None), getattr(request, "scope", None)
    if isinstance(own := getattr(st, "underhook", None), Decision):
        return own
    if isinstance(sc, Mapping):
        state = sc.get("state")
        nested = state.get("underhook") if isinstance(state, Mapping) else None
        for cand in (sc.get("underhook.decision"), nested):
            if isinstance(cand, Decision):
                return cand
    d = getattr(request, "underhook", None)
    return d if isinstance(d, Decision) else None


def get_underhook_ref_id(request: Any) -> str | None:
    st, sc = getattr(request, "state", None), getattr(request, "scope", None)
    cands = [getattr(st, "underhook_ref_id", None) if st is not None else None]
    if isinstance(sc, Mapping):
        state = sc.get("state")
        nested = state.get("underhook_ref_id") if isinstance(state, Mapping) else None
        cands.extend([sc.get("underhook.ref_id"), nested])
    return next((c.strip() for c in cands if isinstance(c, str) and c.strip()), None)


def _store(request: Any, dec: Decision, ref: str, tier: str, cost: float, dbg: bool) -> None:
    vals = {
        "underhook": dec,
        "underhook_ref_id": ref,
        "underhook_debug_authorized": dbg,
        "underhook_tier": tier,
        "underhook_cost": cost,
    }
    st, sc = getattr(request, "state", None), getattr(request, "scope", None)
    if st is not None:
        with contextlib.suppress(Exception):
            for k, v in vals.items():
                setattr(st, k, v)
    if isinstance(sc, MutableMapping):
        sc.update(
            {
                "underhook.decision": dec,
                "underhook.ref_id": ref,
                "underhook.debug_authorized": dbg,
                "underhook.tier": tier,
                "underhook.cost": cost,
            }
        )
        if isinstance(sc.get("state"), MutableMapping):
            sc["state"].update(vals)


def _request_to_raw_http(
    request: Any, *, now_ms: int, overrides: Mapping[str, Any]
) -> dict[str, Any]:
    sc, url = getattr(request, "scope", None), getattr(request, "url", None)
    if isinstance(sc, Mapping) and sc.get("headers"):
        hdrs = [
            (k.decode("latin-1"), v.decode("latin-1"))
            for k, v in sc["headers"]
            if isinstance(k, (bytes, bytearray))
        ]
    else:
        rh = getattr(request, "headers", None)
        if rh is not None and hasattr(rh, "multi_items"):
            hdrs = [(str(k), str(v)) for k, v in rh.multi_items()]
        elif rh is not None and hasattr(rh, "items"):
            hdrs = [(str(k), str(v)) for k, v in rh.items()]
        else:
            hdrs = []
    if isinstance(sc, Mapping) and (sc.get("raw_path") or sc.get("path")):
        raw_path = _scope_raw_path_and_query(sc)
    else:
        raw_path = str(getattr(url, "path", "/"))
        if query := getattr(url, "query", ""):
            raw_path = f"{raw_path}?{query}"
    peer = _scope_peer_ip(sc) if isinstance(sc, Mapping) else None
    if peer is None:
        peer = str(getattr(getattr(request, "client", None), "host", "")) or None
    is_tls = _scope_is_tls(sc) if isinstance(sc, Mapping) else None
    if is_tls is None and url is not None:
        sch = str(getattr(url, "scheme", "") or "").strip().lower()
        is_tls = True if sch == "https" else (False if sch == "http" else None)
    method = (
        str(sc["method"])
        if isinstance(sc, Mapping) and sc.get("method")
        else str(getattr(request, "method", "GET"))
    )
    return {
        "method": method,
        "raw_path_and_query": raw_path,
        "peer_ip": peer,
        "is_tls": is_tls,
        "headers": hdrs,
        "now_ms": now_ms,
        "entropy_hex": secrets.token_hex(16),
        "overrides": dict(overrides),
    }


def underhook_dependency(
    guard: GuardTarget,
    *,
    tier: str | None = None,
    cost: float | None = None,
    mode: DependencyMode | None = None,
    auth_resolver: AuthResolver | None = None,
    now_fn: Callable[[], Any] | None = None,
    fail_open: bool = True,
    reuse_middleware_decision: bool = True,
    **config: Any,
) -> Callable[[Any], Awaitable[Decision]]:
    """Build a FastAPI ``Depends(...)`` callable backed by the unified Rust gateway."""
    fov = {k: v for k, v in config.items() if v is not None}
    if "signal_secret" in fov:
        fov.setdefault("signal_cookie_name", "uh_signal")
    if (
        isinstance(guard, Underhook)
        and "trust_client_ip_headers" not in fov
        and "trust_proxy_headers" not in fov
    ):
        fov["trust_proxy_headers"] = True
    gw: Underhook | None = (
        (guard.engine.fork(**fov) if fov else guard.engine)
        if isinstance(guard, UnderhookMiddleware)
        else ((guard.fork(**fov) if fov else guard) if isinstance(guard, Underhook) else None)
    )
    rtier, rcost = tier or "page", float(cost) if cost is not None else 1.0
    nmode = normalize_mode(mode) if mode is not None else None
    sitemap_reuse_blocked = (
        gw is not None
        and isinstance(guard, UnderhookMiddleware)
        and gw._resolved.get("sitemap_protection")
        != guard.engine._resolved.get("sitemap_protection")
    ) or (
        gw is not None
        and isinstance(guard, Underhook)
        and (gw._resolved.get("sitemap_protection") or {}).get("mode", "off") != "off"
    )
    effective_reuse = reuse_middleware_decision and not sitemap_reuse_blocked

    async def _dependency(request: Any) -> Decision:
        sc = getattr(request, "scope", None)
        if effective_reuse and (mw_dec := get_underhook_decision(request)) is not None:
            st = getattr(request, "state", None)
            mw_tier = getattr(st, "underhook_tier", None) if st is not None else None
            mw_cost = getattr(st, "underhook_cost", None) if st is not None else None
            if mw_tier is None and isinstance(sc, Mapping):
                mw_tier = sc.get("underhook.tier")
            if mw_cost is None and isinstance(sc, Mapping):
                mw_cost = sc.get("underhook.cost")
            has_remote_policy_verdict = any(
                r in ("policy_remote_bot_block", "policy_remote_bot_challenge")
                for r in mw_dec.reasons
            )
            can_reuse_mode = not (
                nmode is Mode.LIVE
                and mw_dec.mode is Mode.SHADOW
                and gw is not None
                and has_remote_policy_verdict
            )
            if (
                can_reuse_mode
                and (tier is None or mw_tier is None or mw_tier == tier)
                and (cost is None or mw_cost is None or float(mw_cost) >= float(cost))
            ):
                if nmode is None:
                    blocked = not mw_dec.allowed
                elif nmode is Mode.SHADOW:
                    blocked = False
                else:
                    blocked = (not mw_dec.allowed) or (
                        mw_dec.mode is Mode.SHADOW and mw_dec.conclusion is not Conclusion.ALLOW
                    )
                if nmode is not None:
                    mw_dec.mode = nmode
                    mw_dec.enforced_conclusion = mw_dec.conclusion if blocked else Conclusion.ALLOW
                    mw_dec.allowed = not blocked
                    mw_dec.enrichment_headers["x-underhook-mode"] = nmode.value
                if blocked:
                    ref = get_underhook_ref_id(request) or f"uh_ref_{secrets.token_hex(8)}"
                    status = mw_dec.effective_http_status()
                    hdrs = {
                        "Cache-Control": "no-store",
                        "X-Content-Type-Options": "nosniff",
                        "X-Robots-Tag": "noindex, nofollow",
                        "X-Underhook-Ref": ref,
                    }
                    if status == 404:
                        raise _http_exc(
                            404,
                            {"error": "not_found", "message": "Not found."},
                            hdrs,
                        )
                    if mw_dec.conclusion in (Conclusion.THROTTLE, Conclusion.SHED):
                        hdrs["Retry-After"] = str(max(1, mw_dec.retry_after_seconds))
                    raise _http_exc(
                        status,
                        {"error": "Forbidden", "code": mw_dec.conclusion.value, "ref": ref},
                        hdrs,
                    )
                return mw_dec

        if gw is None:
            try:
                dec = await _maybe_await(cast(Callable[[Any], Any], guard)(request))
            except Exception:
                if not fail_open:
                    raise
                return Decision(
                    True,
                    Conclusion.ALLOW,
                    Conclusion.ALLOW,
                    nmode or Mode.SHADOW,
                    0,
                    ClientKind.BROWSER_UNVERIFIED,
                )
            promoted = (
                nmode is Mode.LIVE
                and dec.mode is Mode.SHADOW
                and dec.conclusion is not Conclusion.ALLOW
            )
            if dec.is_denied() or promoted:
                if promoted:
                    dec.mode = Mode.LIVE
                    dec.enforced_conclusion = dec.conclusion
                    dec.allowed = False
                ref = get_underhook_ref_id(request) or f"uh_ref_{secrets.token_hex(8)}"
                status = dec.effective_http_status()
                hdrs = {
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "X-Robots-Tag": "noindex, nofollow",
                    "X-Underhook-Ref": ref,
                }
                if status == 404:
                    raise _http_exc(
                        404,
                        {"error": "not_found", "message": "Not found."},
                        hdrs,
                    )
                raise _http_exc(
                    status,
                    {"error": "Forbidden", "code": dec.conclusion.value, "ref": ref},
                    hdrs,
                )
            return dec

        try:
            eff_now = now_fn or (guard._now_fn if isinstance(guard, UnderhookMiddleware) else None)
            now_ms = int((eff_now() if eff_now else datetime.now(UTC)).timestamp() * 1000)
            ov: dict[str, Any] = {"tier": rtier, "cost": rcost}
            if nmode is not None:
                ov["mode_override"] = nmode.value
            eff_auth = auth_resolver or (
                guard.auth_resolver if isinstance(guard, UnderhookMiddleware) else None
            )
            if eff_auth is not None and isinstance(sc, MutableMapping):
                auth, principal = await _maybe_await(eff_auth(sc))
                ov["authenticated"], ov["principal_id"] = bool(auth), principal
            if isinstance(sc, Mapping) and sc.get("underhook.recheck_context") is not None:
                ov["recheck_context"] = sc["underhook.recheck_context"]
            raw_http = _request_to_raw_http(request, now_ms=now_ms, overrides=ov)
            if isinstance(guard, UnderhookMiddleware):
                action, slot_tok = await guard._eval_action(raw_http, gw=gw)
            else:
                action = gw.handle_request(raw_http)
                slot_tok = action.get("slot_token") if action.get("action") == "forward" else None
            if slot_tok is not None:
                gw.release_slot(slot_tok)
        except Exception:
            if not fail_open:
                raise
            return Decision(
                True,
                Conclusion.ALLOW,
                Conclusion.ALLOW,
                nmode or gw.mode,
                0,
                ClientKind.BROWSER_UNVERIFIED,
            )

        dec = (
            Decision.from_dict(action["decision"])
            if isinstance(action.get("decision"), Mapping)
            else Decision(
                True, Conclusion.ALLOW, Conclusion.ALLOW, gw.mode, 0, ClientKind.BROWSER_UNVERIFIED
            )
        )
        _store(
            request,
            dec,
            str(action.get("ref_id") or f"uh_ref_{secrets.token_hex(8)}"),
            rtier,
            rcost,
            bool(action.get("debug_cache_guard")),
        )
        if isinstance(sc, MutableMapping) and action.get("recheck_context") is not None:
            sc["underhook.recheck_context"] = action["recheck_context"]
        if action.get("telemetry_event") is not None:
            new_ev = action["telemetry_event"]
            if isinstance(sc, MutableMapping) and "underhook.telemetry_event" in sc:
                existing_ev = sc.get("underhook.telemetry_event")
                existing_non_allow = isinstance(existing_ev, Mapping) and (
                    existing_ev.get("conclusion") != "allow"
                    or existing_ev.get("enforced_conclusion") != "allow"
                )
                new_is_routine_allow = (
                    isinstance(new_ev, Mapping)
                    and new_ev.get("conclusion") == "allow"
                    and new_ev.get("enforced_conclusion") == "allow"
                )
                if not (existing_non_allow and new_is_routine_allow):
                    sc["underhook.telemetry_event"] = new_ev
            elif isinstance(guard, UnderhookMiddleware) and guard.cloud_batcher is not None:
                guard.cloud_batcher.record_event(
                    new_ev,
                    status=int(action["status"]) if action["action"] == "respond" else 200,
                )
        if action["action"] == "respond":
            hdrs = {str(k): str(v) for k, v in action.get("headers", ())}
            try:
                detail: Any = json.loads(str(action.get("body", "{}")))
            except Exception:
                detail = str(action.get("body", ""))
            raise _http_exc(int(action["status"]), detail, hdrs)
        return dec

    _dependency.__annotations__ = {"request": _InjectedRequestType, "return": Decision}
    return _dependency

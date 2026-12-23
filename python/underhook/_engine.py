"""Core Python types and native Rust gateway wrapper for Underhook."""

from __future__ import annotations

import copy
import json
import math
import secrets
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from . import _core

_PROXY_KEYS = frozenset(
    {
        "trusted_proxies",
        "trust_proxy_headers",
        "trust_edge_headers",
        "trust_cf_headers",
        "trust_cf_ipasn",
        "edge_provider",
        "require_edge_ray",
        "trusted_edge_headers",
        "extra_verified_bot_headers",
    }
)
_RESPONSE_KEYS = frozenset(
    {
        "blocked_format",
        "machine_nudge",
        "debug_key",
        "stamp_request_headers",
        "stamp_response_headers",
        "signal_secret",
        "signal_cookie_name",
        "signal_header_name",
    }
)


class Mode(StrEnum):
    SHADOW = "shadow"
    LIVE = "live"


class Preset(StrEnum):
    PUBLISHER = "publisher"
    SAAS_API = "saas_api"
    ECOMMERCE = "ecommerce"


class SitemapProtectionMode(StrEnum):
    OFF = "off"
    SEARCH_ENGINES_ONLY = "search_engines_only"
    SEARCH_AND_AI_SEARCH = "search_and_ai_search"


@dataclass(frozen=True, slots=True)
class SitemapProtectionConfig:
    mode: SitemapProtectionMode | str = SitemapProtectionMode.OFF
    paths: tuple[str, ...] | list[str] = ()
    status: int = 403
    allow_authenticated: bool = False

    def to_dict(self) -> dict[str, Any]:
        mode_val = (
            self.mode.value
            if isinstance(self.mode, SitemapProtectionMode)
            else SitemapProtectionMode(str(self.mode).strip().lower()).value
        )
        return {
            "mode": mode_val,
            "paths": [str(p) for p in self.paths],
            "status": int(self.status),
            "allow_authenticated": bool(self.allow_authenticated),
        }


class Conclusion(StrEnum):
    ALLOW = "allow"
    THROTTLE = "throttle"
    SHED = "shed"
    CHALLENGE = "challenge"
    DENY = "deny"

    def http_status(self) -> int:
        return {Conclusion.ALLOW: 200, Conclusion.THROTTLE: 429, Conclusion.SHED: 503}.get(
            self, 403
        )


class ClientKind(StrEnum):
    VERIFIED_SEARCH_PRIMARY = "verified_search_primary"
    VERIFIED_SEARCH = "verified_search"
    VERIFIED_CRAWLER = "verified_crawler"
    VERIFIED_AGENT = "verified_agent"
    SPOOFED_BROWSER = "spoofed_browser"
    STALE_BROWSER = "stale_browser"
    HOSTING_SCRAPER = "hosting_scraper"
    PROXY_SELLER = "proxy_seller"
    BROWSER_VERIFIED = "browser_verified"
    BROWSER_UNVERIFIED = "browser_unverified"
    PROGRAM = "program"


class TrafficCategory(StrEnum):
    HUMAN = "human"
    SEARCH_CRAWLER = "search_crawler"
    AI_ASSISTANT = "ai_assistant"
    AI_TRAINING = "ai_training"
    UTILITY_BOT = "utility_bot"
    EVASIVE_BOT = "evasive_bot"


class AdmissionPool(StrEnum):
    VERIFIED_SEARCH_PRIMARY = "verified_search_primary"
    VERIFIED_SEARCH = "verified_search"
    VERIFIED_CRAWLER = "verified_crawler"
    VERIFIED_BROWSER = "verified_browser"
    UNVERIFIED_BROWSER = "unverified_browser"
    UNVERIFIED_CRAWLER = "unverified_crawler"


_BOT_KINDS = frozenset(
    {
        ClientKind.SPOOFED_BROWSER,
        ClientKind.STALE_BROWSER,
        ClientKind.HOSTING_SCRAPER,
        ClientKind.PROXY_SELLER,
    }
)
_VERIFIED_BOT_KINDS = frozenset(
    {
        ClientKind.VERIFIED_SEARCH_PRIMARY,
        ClientKind.VERIFIED_SEARCH,
        ClientKind.VERIFIED_CRAWLER,
        ClientKind.VERIFIED_AGENT,
    }
)


def normalize_mode(mode: Any) -> Mode:
    if isinstance(mode, Mode):
        return mode
    norm = str(mode).strip().lower()
    return Mode.LIVE if norm == "enforce" else Mode(norm)


@dataclass(frozen=True, slots=True)
class BucketKeySpec:
    namespace: str
    subject: str
    tier: str
    allowance_profile: str

    def isolated_tier(self) -> str:
        if self.namespace == "asn" or self.allowance_profile == "default":
            return self.tier
        return f"{self.tier}:{self.allowance_profile}"


@dataclass(slots=True)
class Decision:
    allowed: bool
    conclusion: Conclusion
    enforced_conclusion: Conclusion
    mode: Mode
    risk_score: int
    client_kind: ClientKind
    traffic_category: TrafficCategory = TrafficCategory.HUMAN
    bot_name: str | None = None
    bot_category: str | None = None
    asn: int | None = None
    network_bucket: str | None = None
    bucket_keys: list[BucketKeySpec] = field(default_factory=list)
    pool: AdmissionPool | None = None
    slot_acquired: bool = False
    retry_after_seconds: int = 0
    remaining: int | None = None
    reasons: list[str] = field(default_factory=list)
    privacy_signals: list[str] = field(default_factory=list)
    enrichment_headers: dict[str, str] = field(default_factory=dict)
    confidence: int | None = None
    confidence_band: str | None = None
    bot_verification: str | None = None
    evidence: list[dict[str, Any]] = field(default_factory=list)
    shadow_policy_conclusion: Conclusion | None = None
    status_override: int | None = None

    def is_denied(self) -> bool:
        return not self.allowed

    def is_bot(self) -> bool:
        return self.traffic_category is not TrafficCategory.HUMAN and self.client_kind in _BOT_KINDS

    def is_verified_bot(self) -> bool:
        return self.client_kind in _VERIFIED_BOT_KINDS

    def is_rate_limited(self) -> bool:
        return self.conclusion is Conclusion.THROTTLE

    def is_shed(self) -> bool:
        return self.conclusion is Conclusion.SHED

    def is_challenged(self) -> bool:
        return self.conclusion is Conclusion.CHALLENGE

    def effective_http_status(self) -> int:
        if self.enforced_conclusion is Conclusion.ALLOW:
            return 200
        if self.status_override is not None and 400 <= self.status_override <= 599:
            return self.status_override
        return self.enforced_conclusion.http_status()

    def http_status(self) -> int:
        return self.effective_http_status()

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Decision:
        return cls(
            allowed=bool(d["allowed"]),
            conclusion=Conclusion(d["conclusion"]),
            enforced_conclusion=Conclusion(d["enforced_conclusion"]),
            mode=Mode(d["mode"]),
            risk_score=int(d["risk_score"]),
            client_kind=ClientKind(d["client_kind"]),
            traffic_category=TrafficCategory(d["traffic_category"])
            if d.get("traffic_category")
            else TrafficCategory.HUMAN,
            bot_name=d.get("bot_name"),
            bot_category=d.get("bot_category"),
            asn=int(d["asn"]) if d.get("asn") is not None else None,
            network_bucket=d.get("network_bucket"),
            bucket_keys=[
                BucketKeySpec(
                    str(b["namespace"]),
                    str(b["subject"]),
                    str(b["tier"]),
                    str(b["allowance_profile"]),
                )
                for b in d.get("bucket_keys", ())
                if isinstance(b, Mapping)
            ],
            pool=AdmissionPool(d["pool"]) if d.get("pool") is not None else None,
            slot_acquired=bool(d.get("slot_acquired", False)),
            retry_after_seconds=int(d.get("retry_after_seconds", 0)),
            remaining=int(d["remaining"]) if d.get("remaining") is not None else None,
            reasons=[str(r) for r in d.get("reasons", ())],
            privacy_signals=[str(s) for s in d.get("privacy_signals", ())],
            enrichment_headers={str(k): str(v) for k, v in d.get("enrichment_headers", {}).items()},
            confidence=int(d["confidence"]) if d.get("confidence") is not None else None,
            confidence_band=str(d["confidence_band"])
            if d.get("confidence_band") is not None
            else None,
            bot_verification=str(d["bot_verification"])
            if d.get("bot_verification") is not None
            else None,
            evidence=[dict(e) for e in d.get("evidence", ()) if isinstance(e, Mapping)],
            shadow_policy_conclusion=Conclusion(d["shadow_policy_conclusion"])
            if d.get("shadow_policy_conclusion") is not None
            else None,
            status_override=int(d["status_override"])
            if d.get("status_override") is not None
            else None,
        )


def hash_bucket_key(secret: bytes | str, namespace: str, subject: str, tier: str) -> str:
    return _core.hash_bucket_key(secret, namespace, subject, tier)


def normalize_gateway_overrides(raw: Mapping[str, Any]) -> dict[str, Any]:
    ov = dict(raw)
    if "trust_client_ip_headers" in ov:
        ov["trust_proxy_headers"] = bool(ov.pop("trust_client_ip_headers"))
    if "expose_headers" in ov:
        ov["stamp_response_headers"] = bool(ov.pop("expose_headers"))
    ep = ov.get("edge_provider")
    if isinstance(ep, str) and ep.strip():
        ov["edge_provider"] = ep.strip().lower()
        ov.setdefault("trust_edge_headers", True)
    elif ep is not None and not str(ep).strip():
        ov.pop("edge_provider", None)
    if ov.get("trusted_edge_headers"):
        ov.setdefault("trust_edge_headers", True)
    if "trusted_proxies" in ov and ov["trusted_proxies"] is not None:
        proxies = list(ov["trusted_proxies"])
        ov["trusted_proxies"] = proxies
        if "trust_cf_headers" not in ov and proxies and ov.get("edge_provider") != "cloudflare":
            ov["trust_cf_headers"] = False
    if "debug_key" in ov and isinstance(ov["debug_key"], str):
        ov["debug_key"] = ov["debug_key"].strip() or None
    return ov


def _normalize_sitemap_protection(raw: Any) -> dict[str, Any]:
    if isinstance(raw, SitemapProtectionConfig):
        return raw.to_dict()
    if isinstance(raw, SitemapProtectionMode):
        return {"mode": raw.value}
    if isinstance(raw, Mapping):
        out: dict[str, Any] = {}
        if raw.get("mode") is not None:
            m = raw["mode"]
            out["mode"] = (
                m.value
                if isinstance(m, SitemapProtectionMode)
                else SitemapProtectionMode(str(m).strip().lower()).value
            )
        if raw.get("paths") is not None:
            paths = raw["paths"]
            if isinstance(paths, (str, bytes)):
                raise TypeError("sitemap_protection.paths must be a sequence of strings")
            out["paths"] = [str(p) for p in paths]
        if raw.get("status") is not None:
            st = raw["status"]
            if isinstance(st, bool):
                raise TypeError("sitemap_protection.status must be an integer")
            out["status"] = int(st)
        if raw.get("allow_authenticated") is not None:
            out["allow_authenticated"] = bool(raw["allow_authenticated"])
        return out
    raise TypeError(f"invalid sitemap_protection config: {type(raw).__name__}")


def _local_block(targets: Any, mode: str) -> dict[str, Any]:
    if isinstance(targets, (str, bytes)):
        raise TypeError('block must be a list of crawler IDs, for example block=["gptbot"]')
    return {"targets": [str(t) for t in targets], "mode": mode}


def _merge_config(base: Mapping[str, Any] | None, overrides: Mapping[str, Any]) -> dict[str, Any]:
    cfg: dict[str, Any] = copy.deepcopy(dict(base)) if base is not None else {}
    if "sitemap_protection" in cfg and cfg["sitemap_protection"] is not None:
        cfg["sitemap_protection"] = _normalize_sitemap_protection(cfg["sitemap_protection"])
    elif "sitemap_protection" in cfg:
        cfg.pop("sitemap_protection", None)
    proxy, response = dict(cfg.get("proxy") or {}), dict(cfg.get("response") or {})
    for key, val in normalize_gateway_overrides(overrides).items():
        if val is None and key not in ("edge_provider", "site", "debug_key", "signal_secret"):
            continue
        if key == "proxy" and isinstance(val, Mapping):
            proxy.update(val)
        elif key == "response" and isinstance(val, Mapping):
            response.update(val)
        elif key == "sitemap_protection":
            if isinstance(val, SitemapProtectionConfig):
                cfg["sitemap_protection"] = val.to_dict()
            else:
                norm_sp = _normalize_sitemap_protection(val)
                prev_sp = cfg.get("sitemap_protection")
                if isinstance(prev_sp, Mapping):
                    cfg["sitemap_protection"] = {**dict(prev_sp), **norm_sp}
                else:
                    cfg["sitemap_protection"] = norm_sp
        elif key in _PROXY_KEYS:
            proxy[key] = list(val) if isinstance(val, (set, frozenset, tuple)) else val
        elif key in _RESPONSE_KEYS:
            response[key] = val.decode("utf-8") if isinstance(val, bytes) else val
        elif key == "mode":
            cfg["mode"] = normalize_mode(val).value
        elif key == "preset":
            cfg["preset"] = Preset(val).value
        else:
            cfg[key] = val
    if proxy:
        cfg["proxy"] = proxy
    if response:
        cfg["response"] = response
    return cfg


_GATEWAY_OPTIONS = frozenset(json.loads(_core.NativeGateway("{}").config_json()))


def _reject_unknown_options(config: Mapping[str, Any]) -> None:
    """The engine skips fields it does not know, so a typo would silently protect nothing."""
    unknown = sorted(set(config) - _GATEWAY_OPTIONS)
    if unknown:
        raise TypeError(f"unknown Underhook option: {', '.join(unknown)}")


class Underhook:
    """Native Rust-backed unified Underhook gateway (PyO3, GIL-released)."""

    def __init__(
        self,
        *,
        preset: Preset | str | None = None,
        mode: Mode | str | None = None,
        block: Iterable[str] | None = None,
        config: Mapping[str, Any] | None = None,
        _gw: _core.NativeGateway | None = None,
        _intel_epoch_box: list[int] | None = None,
        _chosen_mode: Mode | None = None,
        **config_overrides: Any,
    ) -> None:
        # The mode the caller asked for. Without one the preset only watches, while a `block`
        # list still blocks: naming a crawler is the choice.
        self._chosen_mode = _chosen_mode
        if _gw is not None:
            self._gw = _gw
        else:
            asked = mode if mode is not None else (config or {}).get("mode")
            self._chosen_mode = None if asked is None else normalize_mode(asked)
            if block is None and config is not None:
                block = config.get("block")
                config = {k: v for k, v in config.items() if k != "block"}
            ov = dict(config_overrides)
            if preset is not None:
                ov["preset"] = preset
            elif config is None or "preset" not in config:
                ov["preset"] = Preset.PUBLISHER
            if mode is not None:
                ov["mode"] = mode
            elif config is None or "mode" not in config:
                ov["mode"] = Mode.SHADOW
            if block is not None:
                ov["local_block"] = _local_block(block, (self._chosen_mode or Mode.LIVE).value)
            merged = _merge_config(_merge_config(None, config or {}), ov)
            _reject_unknown_options(merged)
            self._gw = _core.NativeGateway(json.dumps(merged))
        self._resolved: dict[str, Any] = json.loads(self._gw.config_json())
        self.preset, self.mode = Preset(self._resolved["preset"]), Mode(self._resolved["mode"])
        self._intel_epoch_box: list[int] = _intel_epoch_box if _intel_epoch_box is not None else [0]

    @property
    def _intel_epoch(self) -> int:
        return self._intel_epoch_box[0]

    @property
    def config(self) -> dict[str, Any]:
        return copy.deepcopy(self._resolved)

    def fork(self, config: Mapping[str, Any] | None = None, **overrides: Any) -> Underhook:
        ov = {**dict(config or {}), **overrides}
        asked = ov.get("mode")
        chosen = self._chosen_mode if asked is None else normalize_mode(asked)
        block = ov.pop("block", None)
        if block is None and asked is not None:
            block = (self._resolved.get("local_block") or {}).get("targets") or None
        if block is not None:
            ov["local_block"] = _local_block(block, (chosen or Mode.LIVE).value)
        merged = _merge_config(self._resolved, ov)
        _reject_unknown_options(merged)
        return Underhook(
            _gw=self._gw.fork(json.dumps(merged)),
            _intel_epoch_box=self._intel_epoch_box,
            _chosen_mode=chosen,
        )

    def handle_request(self, raw_http: Mapping[str, Any]) -> dict[str, Any]:
        return json.loads(self._gw.handle_request_json(json.dumps(raw_http)))

    def complete_first_party_post(
        self, raw_http: Mapping[str, Any], outcome: Mapping[str, Any]
    ) -> dict[str, Any]:
        return json.loads(
            self._gw.complete_first_party_post_json(json.dumps(raw_http), json.dumps(outcome))
        )

    def release_slot(self, slot_token: int) -> None:
        self._gw.release_slot(int(slot_token))

    def evaluate_stateless(self, raw_http: Mapping[str, Any]) -> dict[str, Any]:
        return json.loads(self._gw.evaluate_stateless_json(json.dumps(raw_http)))

    def check_auth_shield(
        self,
        peer_ip: str | None,
        headers: list[tuple[str, str]] | Mapping[str, str],
        now_ms: int | None = None,
        key_check_cost: float | None = None,
    ) -> dict[str, Any]:
        hdrs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
        ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
        return json.loads(
            self._gw.check_auth_shield_json(peer_ip, json.dumps(hdrs), ts, key_check_cost)
        )

    def record_auth_outcome(self, shield_key: str, outcome: str, now_ms: int | None = None) -> None:
        ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
        self._gw.record_auth_outcome(shield_key, outcome, ts)

    def load_intelligence(self, data: Mapping[str, Any] | str) -> None:
        self._gw.load_intelligence_json(data if isinstance(data, str) else json.dumps(dict(data)))
        self._intel_epoch_box[0] += 1

    def load_signed_feed(
        self,
        envelope: Mapping[str, Any] | str,
        public_key_b64: str | None = None,
        *,
        now_ms: int | None = None,
        public_keys: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        raw = envelope if isinstance(envelope, str) else json.dumps(dict(envelope))
        ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
        if public_keys is not None:
            keys_json = json.dumps({str(k): str(v) for k, v in public_keys.items()})
            res = json.loads(self._gw.load_signed_feed_json(raw, "", ts, keys_json))
        else:
            res = json.loads(self._gw.load_signed_feed_json(raw, public_key_b64 or "", ts, None))
        if not res.get("ok"):
            raise ValueError(res.get("error") or "signed feed verification failed")
        self._intel_epoch_box[0] += 1
        return res

    def load_signed_feed_with_keyring(
        self,
        envelope: Mapping[str, Any] | str,
        public_keys: Mapping[str, str],
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        return self.load_signed_feed(envelope, None, now_ms=now_ms, public_keys=public_keys)

    def protect(
        self,
        *,
        headers: Mapping[str, str] | list[tuple[str, str]] | None = None,
        method: str = "GET",
        path: str = "/",
        tier: str = "page",
        cost: float = 1.0,
        client_ip: str | None = None,
        now_ms: int | None = None,
        mode_override: Mode | str | None = None,
        **kw: Any,
    ) -> Decision:
        hdrs = list(headers.items()) if isinstance(headers, Mapping) else list(headers or ())
        ov: dict[str, Any] = {
            "client_ip": client_ip,
            "authenticated": bool(kw.get("authenticated", False)),
            "principal_id": kw.get("principal_id"),
            "tier": tier,
            "cost": float(cost) if math.isfinite(float(cost)) else 1.0,
        }
        if mode_override is not None:
            ov["mode_override"] = normalize_mode(mode_override).value
        action = self.handle_request(
            {
                "method": method,
                "raw_path_and_query": path,
                "peer_ip": client_ip,
                "is_tls": kw.get("is_tls"),
                "headers": hdrs,
                "now_ms": int(time.time() * 1000) if now_ms is None else int(now_ms),
                "entropy_hex": secrets.token_hex(16),
                "runtime": {
                    "asn": int(kw["asn"]) if kw.get("asn") is not None else None,
                    "cloud_cidr_source": kw.get("cloud_cidr_source"),
                    "is_anonymizer": bool(kw.get("is_anonymizer", False)),
                    "browser_signal_verified": bool(kw.get("browser_signal_verified", False)),
                    "web_bot_auth_agent": kw.get("web_bot_auth_agent"),
                },
                "overrides": ov,
            }
        )
        if action.get("action") == "forward" and action.get("slot_token") is not None:
            self.release_slot(int(action["slot_token"]))
        dec = action.get("decision")
        return (
            Decision.from_dict(dec)
            if isinstance(dec, Mapping)
            else Decision(
                True,
                Conclusion.ALLOW,
                Conclusion.ALLOW,
                self.mode,
                0,
                ClientKind.BROWSER_UNVERIFIED,
            )
        )

"""Canonical Underhook Python SDK wire version, endpoint resolution, and SemVer helpers."""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

SDK_NAME = "underhook-python"
SDK_VERSION = "0.1.0"
CORE_VERSION = "0.1.0"
PROTOCOL_VERSION = 1

DEFAULT_CLOUD_ENDPOINT = "https://underhook.dev"
DEFAULT_CLOUD_FEED_URL = f"{DEFAULT_CLOUD_ENDPOINT}/v1/feeds/bundle"
DEFAULT_CLOUD_INGEST_URL = f"{DEFAULT_CLOUD_ENDPOINT}/v1/events"

_ASCII_DIGITS = re.compile(r"^[0-9]+$")
_SEMVER_IDENT = re.compile(r"^[0-9A-Za-z-]+$")
_TELEMETRY_FALSE_VALUES = frozenset({"0", "false", "off", "no"})


def detect_runtime() -> str:
    return f"python-{sys.version_info.major}.{sys.version_info.minor}"


def trim_non_empty(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if stripped else None


def resolve_telemetry_enabled(api_key: str | None, explicit: bool | None) -> bool:
    if trim_non_empty(api_key) is None:
        return False
    if explicit is not None:
        return bool(explicit)
    env_val = (os.environ.get("UNDERHOOK_TELEMETRY") or "").strip().lower()
    return env_val not in _TELEMETRY_FALSE_VALUES


def _resolve_endpoint(
    explicit_url: str | None,
    explicit_endpoint: str | None,
    env_url_var: str,
    suffix: str,
) -> str:
    url = trim_non_empty(explicit_url)
    if url is not None:
        return url
    ep = trim_non_empty(explicit_endpoint)
    if ep is not None:
        return f"{ep.rstrip('/')}{suffix}"
    env_url = trim_non_empty(os.environ.get(env_url_var))
    if env_url is not None:
        return env_url
    env_ep = trim_non_empty(os.environ.get("UNDERHOOK_ENDPOINT"))
    base = (env_ep or DEFAULT_CLOUD_ENDPOINT).rstrip("/")
    return f"{base}{suffix}"


def resolve_endpoint(endpoint: str | None = None) -> str:
    chosen = trim_non_empty(endpoint) or trim_non_empty(os.environ.get("UNDERHOOK_ENDPOINT"))
    return (chosen or DEFAULT_CLOUD_ENDPOINT).rstrip("/")


def resolve_feed_endpoint(*, feed_url: str | None = None, endpoint: str | None = None) -> str:
    return _resolve_endpoint(feed_url, endpoint, "UNDERHOOK_FEED_URL", "/v1/feeds/bundle")


def resolve_ingest_endpoint(*, ingest_url: str | None = None, endpoint: str | None = None) -> str:
    return _resolve_endpoint(ingest_url, endpoint, "UNDERHOOK_INGEST_URL", "/v1/events")


def canonical_privacy_mode(mode: str | None) -> Literal["standard", "prefix_only"]:
    if isinstance(mode, str) and mode.strip().lower() == "prefix_only":
        return "prefix_only"
    return "standard"


def build_cloud_headers(api_key: str, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {api_key}",
        "User-Agent": f"{SDK_NAME}/{SDK_VERSION} ({detect_runtime()}; core/{CORE_VERSION})",
        "X-Underhook-Protocol": str(PROTOCOL_VERSION),
        "X-Underhook-Sdk": f"{SDK_NAME}/{SDK_VERSION}",
    }
    if extra:
        headers.update(extra)
    return headers


def build_sdk_metadata(privacy_mode: str | None, mode: str | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "name": SDK_NAME,
        "version": SDK_VERSION,
        "core_version": CORE_VERSION,
        "runtime": detect_runtime(),
        "protocol_version": PROTOCOL_VERSION,
        "privacy_mode": canonical_privacy_mode(privacy_mode),
    }
    if mode:
        meta["mode"] = mode
    return meta


@dataclass(frozen=True, slots=True)
class ParsedSemver:
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...]
    canonical: str


@dataclass(slots=True)
class DeprecationWarnState:
    warned_min_sdk: bool = False
    warned_deprecated: bool = False


def parse_semver(raw: str | None) -> ParsedSemver | None:
    if not isinstance(raw, str) or "\r" in raw or "\n" in raw:
        return None
    s = raw.strip()
    if not s:
        return None
    if s[0] in ("v", "V"):
        s = s[1:]
    if "+" in s:
        s, build = s.split("+", 1)
        if not build or any(not _SEMVER_IDENT.match(p) for p in build.split(".")):
            return None
    prerelease: tuple[str, ...] = ()
    pre_raw = ""
    if "-" in s:
        s, pre_raw = s.split("-", 1)
        if not pre_raw:
            return None
        pre_parts = pre_raw.split(".")
        if any(not _SEMVER_IDENT.match(p) for p in pre_parts):
            return None
        prerelease = tuple(pre_parts)
    parts = s.split(".")
    if len(parts) != 3 or any(not _ASCII_DIGITS.match(p) for p in parts):
        return None
    trimmed_parts = [p.lstrip("0") or "0" for p in parts]
    if any(len(p) > 6 for p in trimmed_parts):
        return None
    major, minor, patch = (int(p) for p in trimmed_parts)
    canonical = f"{major}.{minor}.{patch}-{pre_raw}" if pre_raw else f"{major}.{minor}.{patch}"
    return ParsedSemver(major, minor, patch, prerelease, canonical)


def _cmp_numeric_ident(a: str, b: str) -> int:
    na = a.lstrip("0") or "0"
    nb = b.lstrip("0") or "0"
    if len(na) != len(nb):
        return -1 if len(na) < len(nb) else 1
    if na == nb:
        return 0
    return -1 if na < nb else 1


def compare_semver(a: ParsedSemver, b: ParsedSemver) -> int:
    a_core, b_core = (a.major, a.minor, a.patch), (b.major, b.minor, b.patch)
    if a_core != b_core:
        return -1 if a_core < b_core else 1
    if not a.prerelease and not b.prerelease:
        return 0
    if not a.prerelease:
        return 1
    if not b.prerelease:
        return -1
    for ai, bi in zip(a.prerelease, b.prerelease, strict=False):
        if ai == bi:
            continue
        a_num, b_num = bool(_ASCII_DIGITS.match(ai)), bool(_ASCII_DIGITS.match(bi))
        if a_num and b_num:
            return _cmp_numeric_ident(ai, bi)
        if a_num != b_num:
            return -1 if a_num else 1
        return -1 if ai < bi else 1
    if len(a.prerelease) == len(b.prerelease):
        return 0
    return -1 if len(a.prerelease) < len(b.prerelease) else 1


def inspect_deprecation_headers(
    headers: Mapping[str, str] | None,
    state: DeprecationWarnState,
    log: logging.Logger,
) -> None:
    if not headers:
        return
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    if not state.warned_min_sdk:
        min_ver = parse_semver(lower.get("x-underhook-min-sdk"))
        cur_ver = parse_semver(SDK_VERSION)
        if min_ver is not None and cur_ver is not None and compare_semver(cur_ver, min_ver) < 0:
            state.warned_min_sdk = True
            log.warning(
                "SDK %s/%s is below server minimum %s; please upgrade.",
                SDK_NAME,
                SDK_VERSION,
                min_ver.canonical,
            )
    if not state.warned_deprecated:
        dep_raw = lower.get("deprecation", "").strip().lower()
        if dep_raw and dep_raw not in ("false", "0"):
            state.warned_deprecated = True
            log.warning(
                "Underhook Cloud endpoint returned Deprecation header; check SDK upgrade notes."
            )

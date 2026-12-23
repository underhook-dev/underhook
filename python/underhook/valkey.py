"""Distributed Valkey / Redis atomic dual token-bucket store with strict fail-open."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._engine import hash_bucket_key

logger = logging.getLogger("underhook.valkey")

_MAX_SAFE_REM = 9_007_199_254_740_991

# Byte-for-byte fallback copy of lua/dual_token_bucket.lua
# so built wheels run standalone without needing the repository tree on disk.
_EMBEDDED_LUA_SCRIPT = """\
-- Underhook atomic dual token-bucket rate limiter for Valkey / Redis.
-- Shared verbatim across Rust and TypeScript SDKs.
--
-- Checks BOTH buckets atomically in one server round-trip:
--   1. Long bucket: (long_burst, long_refill_per_sec)
--   2. Short bucket: (short_burst, short_refill_per_sec)
-- Consumes `cost` tokens from BOTH buckets ONLY when both have >= `cost` tokens.
-- Denied requests are strictly read-only (0 HSET / 0 EXPIRE writes) except when
-- healing an anomalous >60s future timestamp on an existing hash key.
-- Keys MUST be HMAC-hashed daily digests (never raw visitor IP addresses).
--
-- KEYS[1]: bucket hash key (e.g. "uh:rl:<hmac32>:<tier>")
-- ARGV[1]: now_ms (integer epoch milliseconds)
-- ARGV[2]: cost (number, default 1)
-- ARGV[3]: long_burst (number >= 0)
-- ARGV[4]: long_refill_per_sec (number >= 0)
-- ARGV[5]: short_burst (number >= 0)
-- ARGV[6]: short_refill_per_sec (number >= 0)
--
-- Returns: { allowed (0|1), remaining_long_floor, retry_after_ms }

local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local cost = tonumber(ARGV[2])
local long_burst = tonumber(ARGV[3])
local long_rate = tonumber(ARGV[4])
local short_burst = tonumber(ARGV[5])
local short_rate = tonumber(ARGV[6])

local MAX_SAFE_REM = 9007199254740991

local function is_finite(n)
  return n ~= nil and n == n and n ~= math.huge and n ~= -math.huge
end

local function clamp_remaining(v)
  return math.min(MAX_SAFE_REM, math.max(0, math.floor(v))) + 0
end

-- Guard against NaN / Infinity / nil cost or bucket parameters so malformed callers can never
-- bypass rate limiting or poison stored bucket state (`tonumber("nan") == nil` resets bursts).
if not is_finite(now_ms) then
  now_ms = 0
else
  now_ms = math.floor(now_ms) + 0
end
if not is_finite(cost) then
  cost = 1.0
end
if not is_finite(long_burst) or long_burst < 0 then
  long_burst = 0.0
end
if not is_finite(short_burst) or short_burst < 0 then
  short_burst = 0.0
end
if not is_finite(long_rate) or long_rate < 0 then
  long_rate = 0.0
end
if not is_finite(short_rate) or short_rate < 0 then
  short_rate = 0.0
end

if cost <= 0 then
  return { 1, clamp_remaining(long_burst), 0 }
end

local fields = redis.call("HMGET", key, "lt", "st", "ts")
local long_tokens = tonumber(fields[1])
local short_tokens = tonumber(fields[2])
local last_ms = tonumber(fields[3])
local had_existing_state =
  is_finite(long_tokens) and long_tokens >= 0
  and is_finite(short_tokens) and short_tokens >= 0
  and is_finite(last_ms)

if not had_existing_state then
  long_tokens = long_burst
  short_tokens = short_burst
  last_ms = now_ms
else
  local elapsed_sec = math.max(0, (now_ms - last_ms) / 1000.0)
  if long_rate > 0 and elapsed_sec > 0 then
    long_tokens = math.min(long_burst, long_tokens + elapsed_sec * long_rate)
  else
    long_tokens = math.min(long_burst, long_tokens)
  end
  if short_rate > 0 and elapsed_sec > 0 then
    short_tokens = math.min(short_burst, short_tokens + elapsed_sec * short_rate)
  else
    short_tokens = math.min(short_burst, short_tokens)
  end
end

local wait_long_ms = 0
if long_tokens < cost then
  if long_rate <= 0 or cost > long_burst then
    wait_long_ms = 60000
  else
    local raw_ms = math.ceil(((cost - long_tokens) / long_rate) * 1000.0)
    wait_long_ms = math.min(3600000, math.max(1, raw_ms))
  end
end

local wait_short_ms = 0
if short_tokens < cost then
  if short_rate <= 0 or cost > short_burst then
    wait_short_ms = 60000
  else
    local raw_ms = math.ceil(((cost - short_tokens) / short_rate) * 1000.0)
    wait_short_ms = math.min(3600000, math.max(1, raw_ms))
  end
end

local retry_after_ms = math.max(wait_long_ms, wait_short_ms)

if retry_after_ms > 0 then
  if had_existing_state and last_ms > now_ms and (last_ms - now_ms) > 60000 then
    redis.call("HSET", key, "ts", string.format("%.0f", now_ms))
  end
  return { 0, 0, retry_after_ms }
end

long_tokens = math.max(0.0, long_tokens - cost) + 0.0
short_tokens = math.max(0.0, short_tokens - cost) + 0.0

-- Auto-expire hash once both buckets would be completely full (min 60s, max 86400s).
local ttl_long = 60
if long_rate > 0 then
  ttl_long = math.ceil(math.max(0.0, long_burst - long_tokens) / long_rate)
end
local ttl_short = 60
if short_rate > 0 then
  ttl_short = math.ceil(math.max(0.0, short_burst - short_tokens) / short_rate)
end
local ttl_sec = math.max(60, math.min(86400, math.max(ttl_long, ttl_short) + 5))
-- Guard against small backward NTP jitter (<= 60s) without allowing an anomalous future
-- timestamp to freeze bucket refill indefinitely.
local next_ts = math.max(last_ms, now_ms)
if last_ms > now_ms and (last_ms - now_ms) > 60000 then
  next_ts = now_ms
end
next_ts = math.floor(next_ts) + 0

redis.call("HSET", key,
  "lt", string.format("%.6f", long_tokens),
  "st", string.format("%.6f", short_tokens),
  "ts", string.format("%.0f", next_ts)
)
redis.call("EXPIRE", key, ttl_sec)

return { 1, clamp_remaining(long_tokens), 0 }
"""

# Byte-for-byte fallback copy of lua/dual_token_bucket_multi.lua.
_EMBEDDED_MULTI_KEY_LUA_SCRIPT = """\
-- Underhook atomic multi-key dual token-bucket check-then-commit for Valkey / Redis.
-- Shared verbatim across Rust and TypeScript SDKs.
--
-- Checks EVERY key in Phase 1 before deducting tokens from ANY key in Phase 2,
-- guaranteeing zero token leakage when a later bucket (e.g. network / unverified_net) denies.
-- Keys MUST be HMAC-hashed daily digests (never raw visitor IP addresses).
--
-- KEYS[1..N]: HMAC-hashed bucket keys
-- ARGV[1]: now_ms, ARGV[2]: cost
-- ARGV[3 + (i-1)*4 .. 6 + (i-1)*4]: long_burst, long_rate, short_burst, short_rate for KEYS[i]
-- Returns: { allowed (0|1), min_remaining_long, retry_after_ms, denied_index_1based }

local n = #KEYS
if n == 0 then
  return { 1, 0, 0, 0 }
end

local now_ms = tonumber(ARGV[1])
local cost = tonumber(ARGV[2])

local MAX_SAFE_REM = 9007199254740991

local function is_finite(v)
  return v ~= nil and v == v and v ~= math.huge and v ~= -math.huge
end

local function clamp_remaining(v)
  return math.min(MAX_SAFE_REM, math.max(0, math.floor(v))) + 0
end

if not is_finite(now_ms) then
  now_ms = 0
else
  now_ms = math.floor(now_ms) + 0
end
if not is_finite(cost) then
  cost = 1.0
end

if cost <= 0 then
  local min_burst = nil
  for i = 1, n do
    local base = 2 + (i - 1) * 4
    local lb = tonumber(ARGV[base + 1])
    if not is_finite(lb) or lb < 0 then
      lb = 0.0
    end
    local rem = clamp_remaining(lb)
    if min_burst == nil or rem < min_burst then
      min_burst = rem
    end
  end
  return { 1, min_burst or 0, 0, 0 }
end

local states = {}
local prior_by_key = {}
local last_index_by_key = {}
local denied_idx = 0
local denied_retry_ms = 0

for i = 1, n do
  local base = 2 + (i - 1) * 4
  local long_burst = tonumber(ARGV[base + 1])
  local long_rate = tonumber(ARGV[base + 2])
  local short_burst = tonumber(ARGV[base + 3])
  local short_rate = tonumber(ARGV[base + 4])
  if not is_finite(long_burst) or long_burst < 0 then long_burst = 0.0 end
  if not is_finite(short_burst) or short_burst < 0 then short_burst = 0.0 end
  if not is_finite(long_rate) or long_rate < 0 then long_rate = 0.0 end
  if not is_finite(short_rate) or short_rate < 0 then short_rate = 0.0 end

  local key = KEYS[i]
  local prev = prior_by_key[key]
  local lt, st, last_ms, existing, max_lt, max_st, refill_lr, refill_sr

  if prev == nil then
    local fields = redis.call("HMGET", key, "lt", "st", "ts")
    lt = tonumber(fields[1])
    st = tonumber(fields[2])
    last_ms = tonumber(fields[3])
    existing =
      is_finite(lt) and lt >= 0
      and is_finite(st) and st >= 0
      and is_finite(last_ms)
    if not existing then
      lt = long_burst
      st = short_burst
      last_ms = now_ms
    else
      local elapsed_sec = math.max(0, (now_ms - last_ms) / 1000.0)
      if long_rate > 0 and elapsed_sec > 0 then
        lt = math.min(long_burst, lt + elapsed_sec * long_rate)
      else
        lt = math.min(long_burst, lt)
      end
      if short_rate > 0 and elapsed_sec > 0 then
        st = math.min(short_burst, st + elapsed_sec * short_rate)
      else
        st = math.min(short_burst, st)
      end
    end
    max_lt = long_burst
    max_st = short_burst
    refill_lr = long_rate
    refill_sr = short_rate
  else
    lt = math.min(long_burst, math.max(0.0, prev.lt - cost))
    st = math.min(short_burst, math.max(0.0, prev.st - cost))
    max_lt = math.min(long_burst, math.max(0.0, prev.max_lt - cost))
    max_st = math.min(short_burst, math.max(0.0, prev.max_st - cost))
    last_ms = prev.last_ms
    existing = prev.existing
    refill_lr = prev.refill_lr
    refill_sr = prev.refill_sr
  end

  local wait_long_ms = 0
  if lt < cost then
    if refill_lr <= 0 or cost > max_lt then
      wait_long_ms = 60000
    else
      wait_long_ms = math.min(3600000, math.max(1, math.ceil(((cost - lt) / refill_lr) * 1000.0)))
    end
  end
  local wait_short_ms = 0
  if st < cost then
    if refill_sr <= 0 or cost > max_st then
      wait_short_ms = 60000
    else
      wait_short_ms = math.min(3600000, math.max(1, math.ceil(((cost - st) / refill_sr) * 1000.0)))
    end
  end
  local retry_ms = math.max(wait_long_ms, wait_short_ms)
  if retry_ms > 0 and denied_idx == 0 then
    denied_idx = i
    denied_retry_ms = retry_ms
  end

  states[i] = {
    lt = lt,
    st = st,
    last_ms = last_ms,
    existing = existing,
    lb = long_burst,
    lr = long_rate,
    sb = short_burst,
    sr = short_rate,
    max_lt = max_lt,
    max_st = max_st,
    refill_lr = refill_lr,
    refill_sr = refill_sr,
  }
  prior_by_key[key] = states[i]
  last_index_by_key[key] = i
end

if denied_idx > 0 then
  -- Heal any existing bucket whose stored timestamp jumped >60s into the future so refill resumes.
  local healed = {}
  for i = 1, n do
    local key = KEYS[i]
    local s = states[i]
    if s.existing and not healed[key] and s.last_ms > now_ms and (s.last_ms - now_ms) > 60000 then
      healed[key] = true
      redis.call("HSET", key, "ts", string.format("%.0f", now_ms))
    end
  end
  return { 0, 0, denied_retry_ms, denied_idx }
end

local committed_min_rem = nil
local max_ttl_by_key = {}
for i = 1, n do
  local key = KEYS[i]
  local s = states[i]
  local lt = math.max(0.0, s.lt - cost) + 0.0
  local final_s = states[last_index_by_key[key]]
  local final_lt = math.max(0.0, final_s.lt - cost) + 0.0
  local final_st = math.max(0.0, final_s.st - cost) + 0.0

  local ttl_long = s.lr > 0 and math.ceil(math.max(0.0, s.lb - final_lt) / s.lr) or 60
  local ttl_short = s.sr > 0 and math.ceil(math.max(0.0, s.sb - final_st) / s.sr) or 60
  local ttl_sec = math.max(60, math.min(86400, math.max(ttl_long, ttl_short) + 5))
  local prev_ttl = max_ttl_by_key[key]
  if prev_ttl == nil or ttl_sec > prev_ttl then
    max_ttl_by_key[key] = ttl_sec
  end

  local rem = clamp_remaining(lt)
  if committed_min_rem == nil or rem < committed_min_rem then
    committed_min_rem = rem
  end

  if i == last_index_by_key[key] then
    local next_ts = math.max(s.last_ms, now_ms)
    if s.last_ms > now_ms and (s.last_ms - now_ms) > 60000 then
      next_ts = now_ms
    end
    next_ts = math.floor(next_ts) + 0
    redis.call("HSET", key,
      "lt", string.format("%.6f", final_lt),
      "st", string.format("%.6f", final_st),
      "ts", string.format("%.0f", next_ts)
    )
    redis.call("EXPIRE", key, max_ttl_by_key[key])
  end
end

return { 1, committed_min_rem or 0, 0, 0 }
"""

# Byte-for-byte fallback copy of lua/dual_token_bucket_dry_run.lua.
_EMBEDDED_DRY_RUN_LUA_SCRIPT = """\
-- Underhook non-mutating single-key dual token-bucket preflight check for Valkey / Redis.
-- Shared verbatim across Rust and TypeScript SDKs.
--
-- Used by Redis Cluster CROSSSLOT Phase 1 preflight. Never deducts tokens, never calls EXPIRE,
-- and never creates missing keys; heals anomalous >60s future timestamps on existing hash keys.
--
-- KEYS[1]: bucket hash key (e.g. "uh:rl:<hmac32>:<tier>")
-- ARGV[1..6]: now_ms, cost, long_burst, long_rate, short_burst, short_rate
-- Returns: { allowed (0|1), remaining_long_floor, retry_after_ms }

local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local cost = tonumber(ARGV[2])
local long_burst = tonumber(ARGV[3])
local long_rate = tonumber(ARGV[4])
local short_burst = tonumber(ARGV[5])
local short_rate = tonumber(ARGV[6])

local MAX_SAFE_REM = 9007199254740991

local function is_finite(x)
  return x ~= nil and x == x and x ~= math.huge and x ~= -math.huge
end

local function clamp_remaining(v)
  return math.min(MAX_SAFE_REM, math.max(0, math.floor(v))) + 0
end

if not is_finite(now_ms) then
  now_ms = 0
else
  now_ms = math.floor(now_ms) + 0
end
if not is_finite(cost) then
  cost = 1.0
end
if not is_finite(long_burst) or long_burst < 0 then
  long_burst = 0.0
end
if not is_finite(short_burst) or short_burst < 0 then
  short_burst = 0.0
end
if not is_finite(long_rate) or long_rate < 0 then
  long_rate = 0.0
end
if not is_finite(short_rate) or short_rate < 0 then
  short_rate = 0.0
end

if cost <= 0 then
  return { 1, clamp_remaining(long_burst), 0 }
end

local fields = redis.call("HMGET", key, "lt", "st", "ts")
local lt = tonumber(fields[1])
local st = tonumber(fields[2])
local last_ms = tonumber(fields[3])
local had_existing_state =
  is_finite(lt) and lt >= 0
  and is_finite(st) and st >= 0
  and is_finite(last_ms)

if not had_existing_state then
  lt = long_burst
  st = short_burst
  last_ms = now_ms
else
  local elapsed_sec = math.max(0, (now_ms - last_ms) / 1000.0)
  if long_rate > 0 and elapsed_sec > 0 then
    lt = math.min(long_burst, lt + elapsed_sec * long_rate)
  else
    lt = math.min(long_burst, lt)
  end
  if short_rate > 0 and elapsed_sec > 0 then
    st = math.min(short_burst, st + elapsed_sec * short_rate)
  else
    st = math.min(short_burst, st)
  end
end

local wait_long_ms = 0
if lt < cost then
  if long_rate <= 0 or cost > long_burst then
    wait_long_ms = 60000
  else
    wait_long_ms = math.min(3600000, math.max(1, math.ceil(((cost - lt) / long_rate) * 1000.0)))
  end
end
local wait_short_ms = 0
if st < cost then
  if short_rate <= 0 or cost > short_burst then
    wait_short_ms = 60000
  else
    wait_short_ms = math.min(3600000, math.max(1, math.ceil(((cost - st) / short_rate) * 1000.0)))
  end
end

if had_existing_state and last_ms > now_ms and (last_ms - now_ms) > 60000 then
  redis.call("HSET", key, "ts", string.format("%.0f", now_ms))
end

local retry_ms = math.max(wait_long_ms, wait_short_ms)
if retry_ms > 0 then
  return { 0, 0, retry_ms }
end

return { 1, clamp_remaining(math.max(0.0, lt - cost)), 0 }
"""


def _load_canonical_lua(filename: str, fallback: str) -> str:
    resolved = Path(__file__).resolve()
    if len(resolved.parents) > 2:
        candidate = resolved.parents[2] / "lua" / filename
        if candidate.is_file():
            return candidate.read_text(encoding="utf-8")
    return fallback


def load_dual_token_bucket_lua() -> str:
    """Load the shared single-key Lua dual token-bucket script from disk or embedded fallback."""
    return _load_canonical_lua("dual_token_bucket.lua", _EMBEDDED_LUA_SCRIPT)


def load_dual_token_bucket_multi_lua() -> str:
    """Load the shared multi-key Lua dual token-bucket script from disk or embedded fallback."""
    return _load_canonical_lua("dual_token_bucket_multi.lua", _EMBEDDED_MULTI_KEY_LUA_SCRIPT)


def load_dual_token_bucket_dry_run_lua() -> str:
    """Load the shared non-mutating preflight Lua script from disk or embedded fallback."""
    return _load_canonical_lua("dual_token_bucket_dry_run.lua", _EMBEDDED_DRY_RUN_LUA_SCRIPT)


def _sanitize_non_neg(value: float) -> float:
    return float(value) if (math.isfinite(value) and value > 0.0) else 0.0


def _clamp_remaining(burst: float) -> int:
    return min(_MAX_SAFE_REM, max(0, math.floor(_sanitize_non_neg(burst))))


def _sanitize_now_ms(now_ms: int | float | None) -> int:
    if isinstance(now_ms, int) and not isinstance(now_ms, bool):
        return now_ms
    if isinstance(now_ms, float) and math.isfinite(now_ms):
        return math.floor(now_ms)
    return int(time.time() * 1000)


def _parse_strict_int(value: Any) -> int:
    if value is None or isinstance(value, bool):
        raise ValueError("Expected integer Valkey reply value")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError("Expected finite integer Valkey reply value")
        return int(value)
    if isinstance(value, (bytes, bytearray)):
        text = value.decode("utf-8", errors="strict").strip()
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise TypeError("Unsupported Valkey reply type")
    if not text:
        raise ValueError("Empty Valkey reply value")
    try:
        return int(text)
    except ValueError:
        parsed = float(text)
        if not math.isfinite(parsed) or not parsed.is_integer():
            raise ValueError("Non-integer Valkey reply value") from None
        return int(parsed)


def _parse_allowed(value: Any) -> bool:
    parsed = _parse_strict_int(value)
    if parsed not in (0, 1):
        raise ValueError("Valkey allowed flag must be 0 or 1")
    return parsed == 1


@dataclass(frozen=True, slots=True)
class BucketSpec:
    """Single token bucket specification."""

    burst: float
    refill_per_sec: float

    def scaled(self, multiplier: float) -> BucketSpec:
        """Scale burst and refill rate, clamping non-zero burst to >= 1.0."""
        factor = multiplier if (multiplier > 0.0 and multiplier == multiplier) else 1.0
        if abs(factor - 1.0) < 1e-12:
            return self
        burst = max(1.0, self.burst * factor) if self.burst > 0.0 else 0.0
        refill = self.refill_per_sec * factor if self.refill_per_sec > 0.0 else 0.0
        return BucketSpec(burst=burst, refill_per_sec=refill)


@dataclass(frozen=True, slots=True)
class DualBucketSpec:
    """Long + short window dual token-bucket specification."""

    long: BucketSpec
    short: BucketSpec

    def scaled(self, multiplier: float) -> DualBucketSpec:
        return DualBucketSpec(
            long=self.long.scaled(multiplier),
            short=self.short.scaled(multiplier),
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DualBucketSpec:
        return cls(
            long=BucketSpec(
                burst=float(data["long"]["burst"]),
                refill_per_sec=float(data["long"]["refill_per_sec"]),
            ),
            short=BucketSpec(
                burst=float(data["short"]["burst"]),
                refill_per_sec=float(data["short"]["refill_per_sec"]),
            ),
        )


@dataclass(frozen=True, slots=True)
class BucketOutcome:
    """Result of an atomic Valkey/Redis dual token-bucket evaluation."""

    allowed: bool
    remaining: int
    retry_after_ms: int


@dataclass(slots=True)
class _CrossSlotKeyTracker:
    count: int
    first_lb: float
    first_sb: float
    first_lr: float
    first_sr: float
    max_lt: float
    max_st: float


def _is_noscript_error(exc: BaseException) -> bool:
    return "NOSCRIPT" in str(exc).upper()


def _is_crossslot_error(exc: BaseException) -> bool:
    return "CROSSSLOT" in str(exc).upper()


class ValkeyDualBucketStore:
    """Async Valkey/Redis dual token-bucket store with privacy-safe HMAC keys and fail-open.

    Any network timeout or backend error trips a short cooldown window (default 30s) and
    returns ``None`` so callers seamlessly fall back to the native Rust in-process LRU.
    """

    def __init__(
        self,
        client: Any,
        *,
        daily_secret: bytes | str,
        timeout_seconds: float = 0.15,
        unavailable_cooldown_seconds: float = 30.0,
        script: str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._client = client
        self._daily_secret = daily_secret
        raw_timeout = float(timeout_seconds)
        self.timeout_seconds = (
            raw_timeout if (math.isfinite(raw_timeout) and raw_timeout > 0.0) else 0.15
        )
        raw_cooldown = float(unavailable_cooldown_seconds)
        self.unavailable_cooldown_seconds = (
            raw_cooldown if (math.isfinite(raw_cooldown) and raw_cooldown >= 0.0) else 30.0
        )
        self._uses_default_script = script is None
        self._script = script if script is not None else load_dual_token_bucket_lua()
        self._script_sha = hashlib.sha1(self._script.encode("utf-8")).hexdigest()
        self._multi_script = load_dual_token_bucket_multi_lua()
        self._multi_script_sha = hashlib.sha1(self._multi_script.encode("utf-8")).hexdigest()
        self._dry_run_script = load_dual_token_bucket_dry_run_lua()
        self._dry_run_script_sha = hashlib.sha1(self._dry_run_script.encode("utf-8")).hexdigest()
        self._clock = clock if clock is not None else time.monotonic
        self._cooldown_until: float = float("-inf")

    @property
    def script_sha(self) -> str:
        return self._script_sha

    @property
    def multi_script_sha(self) -> str:
        return self._multi_script_sha

    @property
    def dry_run_script_sha(self) -> str:
        return self._dry_run_script_sha

    def _clock_now(self) -> float:
        now = float(self._clock())
        return now if math.isfinite(now) else time.monotonic()

    @property
    def is_in_cooldown(self) -> bool:
        return self._clock_now() < self._cooldown_until

    def hash_key(self, namespace: str, subject: str, tier: str) -> str:
        """Hash a rate-limit subject using Rust HMAC-SHA256 so raw IPs never reach Valkey."""
        return hash_bucket_key(self._daily_secret, namespace, subject, tier)

    def _trip_cooldown(self) -> None:
        self._cooldown_until = self._clock_now() + self.unavailable_cooldown_seconds

    async def _eval_with_deadline(
        self,
        *,
        script: str,
        sha: str,
        keys: Sequence[str],
        args: Sequence[Any],
        deadline: float,
    ) -> Any:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise TimeoutError("Valkey call deadline exceeded")
        try:
            return await asyncio.wait_for(
                self._client.evalsha(sha, len(keys), *keys, *args),
                timeout=remaining,
            )
        except Exception as exc:
            if not _is_noscript_error(exc):
                raise
            remaining_retry = deadline - time.monotonic()
            if remaining_retry <= 0.0:
                raise TimeoutError("Valkey call deadline exceeded") from exc
            return await asyncio.wait_for(
                self._client.eval(script, len(keys), *keys, *args),
                timeout=remaining_retry,
            )

    async def _eval_single_raw(
        self,
        *,
        key: str,
        spec: DualBucketSpec,
        cost: float,
        now_ms: int,
        script: str,
        sha: str,
        deadline: float,
        log_label: str,
    ) -> BucketOutcome | None:
        if self.is_in_cooldown:
            return None
        args = (
            now_ms,
            cost,
            _sanitize_non_neg(spec.long.burst),
            _sanitize_non_neg(spec.long.refill_per_sec),
            _sanitize_non_neg(spec.short.burst),
            _sanitize_non_neg(spec.short.refill_per_sec),
        )
        try:
            raw = await self._eval_with_deadline(
                script=script,
                sha=sha,
                keys=(key,),
                args=args,
                deadline=deadline,
            )
        except Exception:
            self._trip_cooldown()
            logger.warning(
                "Valkey %s failed; entering %.1fs fail-open cooldown",
                log_label,
                self.unavailable_cooldown_seconds,
            )
            return None

        if not isinstance(raw, (list, tuple)) or len(raw) < 3:
            self._trip_cooldown()
            return None

        try:
            return BucketOutcome(
                allowed=_parse_allowed(raw[0]),
                remaining=max(0, _parse_strict_int(raw[1])),
                retry_after_ms=max(0, _parse_strict_int(raw[2])),
            )
        except (TypeError, ValueError, OverflowError):
            self._trip_cooldown()
            return None

    async def check(
        self,
        *,
        namespace: str,
        subject: str,
        tier: str,
        spec: DualBucketSpec,
        cost: float = 1.0,
        now_ms: int | float | None = None,
    ) -> BucketOutcome | None:
        """Atomically evaluate and consume tokens in Valkey, or return ``None`` on fail-open."""
        effective_cost = float(cost)
        if not math.isfinite(effective_cost):
            effective_cost = 1.0
        if self._uses_default_script and effective_cost <= 0.0:
            return BucketOutcome(
                allowed=True,
                remaining=_clamp_remaining(spec.long.burst),
                retry_after_ms=0,
            )
        if self.is_in_cooldown:
            return None

        key = self.hash_key(namespace, subject, tier)
        ts_ms = _sanitize_now_ms(now_ms)
        deadline = time.monotonic() + self.timeout_seconds
        return await self._eval_single_raw(
            key=key,
            spec=spec,
            cost=effective_cost,
            now_ms=ts_ms,
            script=self._script,
            sha=self._script_sha,
            deadline=deadline,
            log_label="dual-bucket check",
        )

    async def check_many(
        self,
        checks: Sequence[tuple[str, str, str, DualBucketSpec]],
        *,
        cost: float = 1.0,
        now_ms: int | float | None = None,
    ) -> tuple[BucketOutcome, int] | None:
        """Atomically check-then-commit multiple dual buckets in one Lua call (zero token leaks).

        Returns ``(outcome, denied_index)`` where ``denied_index`` is 0-based when denied
        (and ``-1`` when allowed), or ``None`` when Valkey is unavailable / in fail-open cooldown.
        Falls back to sequential preflight+commit only on Redis Cluster ``CROSSSLOT`` errors or
        legacy 3-element test stubs.
        """
        if not checks:
            return BucketOutcome(allowed=True, remaining=0, retry_after_ms=0), -1
        if len(checks) == 1:
            ns, subject, tier, spec = checks[0]
            outcome = await self.check(
                namespace=ns,
                subject=subject,
                tier=tier,
                spec=spec,
                cost=cost,
                now_ms=now_ms,
            )
            if outcome is None:
                return None
            return outcome, (-1 if outcome.allowed else 0)

        effective_cost = float(cost)
        if not math.isfinite(effective_cost):
            effective_cost = 1.0
        if effective_cost <= 0.0:
            min_burst = min(_clamp_remaining(spec.long.burst) for _, _, _, spec in checks)
            return BucketOutcome(allowed=True, remaining=min_burst, retry_after_ms=0), -1
        if self.is_in_cooldown:
            return None

        keys = [self.hash_key(ns, subject, tier) for ns, subject, tier, _ in checks]
        ts_ms = _sanitize_now_ms(now_ms)
        args: list[Any] = [ts_ms, effective_cost]
        for _, _, _, spec in checks:
            args.extend(
                (
                    _sanitize_non_neg(spec.long.burst),
                    _sanitize_non_neg(spec.long.refill_per_sec),
                    _sanitize_non_neg(spec.short.burst),
                    _sanitize_non_neg(spec.short.refill_per_sec),
                )
            )

        deadline = time.monotonic() + self.timeout_seconds
        try:
            raw = await self._eval_with_deadline(
                script=self._multi_script,
                sha=self._multi_script_sha,
                keys=keys,
                args=args,
                deadline=deadline,
            )
        except Exception as exc:
            if _is_crossslot_error(exc):
                return await self._check_many_sequential(
                    checks,
                    keys=keys,
                    cost=effective_cost,
                    now_ms=ts_ms,
                    deadline=deadline,
                )
            self._trip_cooldown()
            logger.warning(
                "Valkey multi-bucket check failed; entering %.1fs fail-open cooldown",
                self.unavailable_cooldown_seconds,
            )
            return None

        if not isinstance(raw, (list, tuple)) or len(raw) < 3:
            self._trip_cooldown()
            return None

        try:
            allowed = _parse_allowed(raw[0])
            remaining = max(0, _parse_strict_int(raw[1]))
            retry_after_ms = max(0, _parse_strict_int(raw[2]))
            if len(raw) >= 4:
                denied_1based = _parse_strict_int(raw[3])
                denied_idx = -1 if allowed else max(0, min(len(checks) - 1, denied_1based - 1))
                return (
                    BucketOutcome(
                        allowed=allowed,
                        remaining=remaining,
                        retry_after_ms=retry_after_ms,
                    ),
                    denied_idx,
                )

            # Compatibility fallback for 3-tuple single-key test fakes.
            return (
                BucketOutcome(
                    allowed=allowed,
                    remaining=remaining,
                    retry_after_ms=retry_after_ms,
                ),
                -1 if allowed else 0,
            )
        except (TypeError, ValueError, OverflowError):
            self._trip_cooldown()
            return None

    async def _check_dry_run(
        self,
        *,
        namespace: str,
        subject: str,
        tier: str,
        spec: DualBucketSpec,
        cost: float,
        now_ms: int,
        deadline: float | None = None,
    ) -> BucketOutcome | None:
        """Non-mutating single-key preflight check for Redis Cluster CROSSSLOT fallback."""
        effective_cost = float(cost)
        if not math.isfinite(effective_cost):
            effective_cost = 1.0
        key = self.hash_key(namespace, subject, tier)
        effective_deadline = (
            deadline if deadline is not None else time.monotonic() + self.timeout_seconds
        )
        return await self._eval_single_raw(
            key=key,
            spec=spec,
            cost=effective_cost,
            now_ms=now_ms,
            script=self._dry_run_script,
            sha=self._dry_run_script_sha,
            deadline=effective_deadline,
            log_label="dry-run dual-bucket check",
        )

    async def _check_many_sequential(
        self,
        checks: Sequence[tuple[str, str, str, DualBucketSpec]],
        *,
        keys: Sequence[str],
        cost: float,
        now_ms: int,
        deadline: float,
    ) -> tuple[BucketOutcome, int] | None:
        # Phase 1: dry-run all buckets without debiting, using the exact duplicate-key
        # recurrence so mixed-spec duplicate keys never leak tokens in Phase 2.
        trackers: dict[str, _CrossSlotKeyTracker] = {}
        for idx, (_, _, _, spec) in enumerate(checks):
            key = keys[idx]
            lb = _sanitize_non_neg(spec.long.burst)
            lr = _sanitize_non_neg(spec.long.refill_per_sec)
            sb = _sanitize_non_neg(spec.short.burst)
            sr = _sanitize_non_neg(spec.short.refill_per_sec)

            entry = trackers.get(key)
            if entry is None:
                entry = _CrossSlotKeyTracker(
                    count=1,
                    first_lb=lb,
                    first_sb=sb,
                    first_lr=lr,
                    first_sr=sr,
                    max_lt=lb,
                    max_st=sb,
                )
                trackers[key] = entry
            else:
                entry.count += 1
                entry.max_lt = min(lb, max(0.0, entry.max_lt - cost))
                entry.max_st = min(sb, max(0.0, entry.max_st - cost))

            accumulated_cost = entry.count * cost
            if not math.isfinite(accumulated_cost):
                return (
                    BucketOutcome(allowed=False, remaining=0, retry_after_ms=60_000),
                    idx,
                )

            probe_spec = DualBucketSpec(
                long=BucketSpec(
                    burst=entry.first_lb if cost <= entry.max_lt else 0.0,
                    refill_per_sec=entry.first_lr,
                ),
                short=BucketSpec(
                    burst=entry.first_sb if cost <= entry.max_st else 0.0,
                    refill_per_sec=entry.first_sr,
                ),
            )
            probe = await self._eval_single_raw(
                key=key,
                spec=probe_spec,
                cost=accumulated_cost,
                now_ms=now_ms,
                script=self._dry_run_script,
                sha=self._dry_run_script_sha,
                deadline=deadline,
                log_label="dry-run dual-bucket check",
            )
            if probe is None:
                return None
            if not probe.allowed:
                return (
                    BucketOutcome(
                        allowed=False,
                        remaining=0,
                        retry_after_ms=probe.retry_after_ms,
                    ),
                    idx,
                )

        # Phase 2: commit all buckets now that every bucket has sufficient capacity.
        min_rem: int | None = None
        for idx, (_, _, _, spec) in enumerate(checks):
            outcome = await self._eval_single_raw(
                key=keys[idx],
                spec=spec,
                cost=cost,
                now_ms=now_ms,
                script=self._script,
                sha=self._script_sha,
                deadline=deadline,
                log_label="dual-bucket check",
            )
            if outcome is None:
                return None
            min_rem = outcome.remaining if min_rem is None else min(min_rem, outcome.remaining)
            if not outcome.allowed:
                return (
                    BucketOutcome(
                        allowed=False,
                        remaining=0,
                        retry_after_ms=outcome.retry_after_ms,
                    ),
                    idx,
                )
        return BucketOutcome(allowed=True, remaining=min_rem or 0, retry_after_ms=0), -1

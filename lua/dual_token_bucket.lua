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

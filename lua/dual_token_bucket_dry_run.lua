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

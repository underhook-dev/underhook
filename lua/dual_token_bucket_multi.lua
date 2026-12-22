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

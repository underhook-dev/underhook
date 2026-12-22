// Canonical Valkey / Redis Lua dual token-bucket scripts and pure-JS FIPS 180-4 SHA-1.
// Zero `node:*` imports so `@underhook/sdk/stores` bundles cleanly for Edge, Workers, browser, Bun, and Node.

/** Pure-JS synchronous FIPS 180-4 SHA-1 hex digest matching Redis / Valkey `SCRIPT LOAD`. */
export function sha1Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const len = bytes.length;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[len] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(len / 0x20000000);
  const lowBits = (len * 8) >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Uint32Array(80);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 80; i += 1) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = ((x << 1) | (x >>> 31)) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i += 1) {
      let f: number;
      let k: number;
      if (i < 20) {
        f = ((b & c) | (~b & d)) >>> 0;
        k = 0x5a827999;
      } else if (i < 40) {
        f = (b ^ c ^ d) >>> 0;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = ((b & c) | (b & d) | (c & d)) >>> 0;
        k = 0x8f1bbcdc;
      } else {
        f = (b ^ c ^ d) >>> 0;
        k = 0xca62c1d6;
      }
      const rotA = ((a << 5) | (a >>> 27)) >>> 0;
      const temp = (rotA + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = ((b << 30) | (b >>> 2)) >>> 0;
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  return (
    (h0 >>> 0).toString(16).padStart(8, "0") +
    (h1 >>> 0).toString(16).padStart(8, "0") +
    (h2 >>> 0).toString(16).padStart(8, "0") +
    (h3 >>> 0).toString(16).padStart(8, "0") +
    (h4 >>> 0).toString(16).padStart(8, "0")
  );
}

/** Shared atomic dual token-bucket Lua script for Valkey / Redis (matches `lua/dual_token_bucket.lua` verbatim). */
export const DUAL_TOKEN_BUCKET_LUA: string = `-- Underhook atomic dual token-bucket rate limiter for Valkey / Redis.
-- Shared verbatim across Rust and TypeScript SDKs.
--
-- Checks BOTH buckets atomically in one server round-trip:
--   1. Long bucket: (long_burst, long_refill_per_sec)
--   2. Short bucket: (short_burst, short_refill_per_sec)
-- Consumes \`cost\` tokens from BOTH buckets ONLY when both have >= \`cost\` tokens.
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
-- bypass rate limiting or poison stored bucket state (\`tonumber("nan") == nil\` resets bursts).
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
`;

/** Shared atomic multi-key dual token-bucket Lua script (matches `lua/dual_token_bucket_multi.lua` verbatim). */
export const DUAL_TOKEN_BUCKET_MULTI_LUA: string = `-- Underhook atomic multi-key dual token-bucket check-then-commit for Valkey / Redis.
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
`;

/** Shared non-mutating preflight Lua script for Redis Cluster CROSSSLOT fallback (matches `lua/dual_token_bucket_dry_run.lua` verbatim). */
export const DUAL_TOKEN_BUCKET_DRY_RUN_LUA: string = `-- Underhook non-mutating single-key dual token-bucket preflight check for Valkey / Redis.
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
`;

export const DUAL_TOKEN_BUCKET_LUA_SHA = /*#__PURE__*/ sha1Hex(DUAL_TOKEN_BUCKET_LUA);
export const DUAL_TOKEN_BUCKET_MULTI_LUA_SHA = /*#__PURE__*/ sha1Hex(DUAL_TOKEN_BUCKET_MULTI_LUA);
export const DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA = /*#__PURE__*/ sha1Hex(DUAL_TOKEN_BUCKET_DRY_RUN_LUA);

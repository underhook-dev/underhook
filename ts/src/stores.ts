import type { DualBucketSpec, FleetBucketSpec } from "./types";
import {
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA,
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA,
  DUAL_TOKEN_BUCKET_LUA,
  DUAL_TOKEN_BUCKET_LUA_SHA,
  DUAL_TOKEN_BUCKET_MULTI_LUA,
  DUAL_TOKEN_BUCKET_MULTI_LUA_SHA,
} from "./valkey-lua";

export {
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA,
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA,
  DUAL_TOKEN_BUCKET_LUA,
  DUAL_TOKEN_BUCKET_LUA_SHA,
  DUAL_TOKEN_BUCKET_MULTI_LUA,
  DUAL_TOKEN_BUCKET_MULTI_LUA_SHA,
};

export interface RedisEvalClient {
  eval(script: string, keys: string[], args: (string | number)[]): Promise<unknown>;
  evalsha?(sha: string, keys: string[], args: (string | number)[]): Promise<unknown>;
}

export type BucketKeyHasher =
  | ((secret: string, namespace: string, subject: string, tier: string) => string)
  | { hashBucketKey(secret: string, namespace: string, subject: string, tier: string): string };

export interface ValkeyDualBucketStoreOptions {
  client: RedisEvalClient;
  dailySecret: string | (() => string);
  hasher: BucketKeyHasher;
  namespace?: string;
  timeoutMs?: number;
  unavailableCooldownMs?: number;
  now?: () => number;
}

export interface DistributedBucketOutcome {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
  degraded: boolean;
  hashedKey: string;
}

export interface ValkeyBucketCheck {
  /** Optional namespace override (defaults to the store's configured `namespace`, e.g. `"rl"`). */
  namespace?: string;
  subject: string;
  tier: string;
  spec: DualBucketSpec;
}

export interface DistributedMultiBucketOutcome {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
  /** 0-based index of the first denied check, or -1 when allowed or degraded. */
  deniedIndex: number;
  degraded: boolean;
  hashedKeys: string[];
}

/** Map `evaluateStateless().bucket_specs` into `ValkeyDualBucketStore.checkMany()` inputs with profile isolation. */
export function bucketChecksFromFleetSpecs(specs: readonly FleetBucketSpec[]): ValkeyBucketCheck[] {
  return specs.map((s) => ({
    namespace: s.key.namespace,
    subject: s.key.subject,
    tier:
      s.key.namespace === "asn" || s.key.allowance_profile === "default"
        ? s.key.tier
        : `${s.key.tier}:${s.key.allowance_profile}`,
    spec: s.spec,
  }));
}

const MAX_TIMEOUT_MS = 2_147_483_647;

const invokeHasher = (h: BucketKeyHasher, s: string, ns: string, sub: string, tier: string) =>
  typeof h === "function" ? h(s, ns, sub, tier) : h.hashBucketKey(s, ns, sub, tier);
const resolveSecret = (s: string | (() => string)) => (typeof s === "function" ? s() : s);
const sanitizeNonNeg = (v: number): number => (Number.isFinite(v) && v > 0 ? v + 0 : 0);
const safeBurstFloor = (spec: DualBucketSpec): number =>
  Math.min(Number.MAX_SAFE_INTEGER, Math.max(0, Math.floor(sanitizeNonNeg(spec.long.burst)))) + 0;

function parseStrictInt(v: unknown): number | null {
  if (typeof v === "number") {
    return Number.isFinite(v) && Number.isInteger(v) ? v + 0 : null;
  }
  if (typeof v === "string") {
    const trimmed = v.trim();
    if (!trimmed) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) && Number.isInteger(n) ? n + 0 : null;
  }
  return null;
}

function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === "object" && err !== null && "message" in err) {
    const msg = (err as { message: unknown }).message;
    if (typeof msg === "string") return msg;
    try {
      return String(msg);
    } catch {
      return "";
    }
  }
  try {
    return String(err);
  } catch {
    return "";
  }
}

const isNoScriptError = (err: unknown): boolean => extractErrorMessage(err).toUpperCase().includes("NOSCRIPT");
const isCrossSlotError = (err: unknown): boolean => extractErrorMessage(err).toUpperCase().includes("CROSSSLOT");

function withTimeout<T>(promise: Promise<T> | T, timeoutMs: number): Promise<T> {
  const delayMs = Math.min(MAX_TIMEOUT_MS, Math.max(1, Math.ceil(timeoutMs)));
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Valkey eval timed out after ${delayMs}ms`)), delayMs);
    Promise.resolve(promise).then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

interface RawSingleOutcome {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
}

interface CrossSlotKeyTracker {
  count: number;
  firstLb: number;
  firstSb: number;
  firstLr: number;
  firstSr: number;
  maxLt: number;
  maxSt: number;
}

export class ValkeyDualBucketStore {
  private unavailableUntilMs = Number.NEGATIVE_INFINITY;
  private readonly ns: string;
  private readonly timeoutMs: number;
  private readonly cooldownMs: number;
  private readonly nowFn: () => number;

  constructor(private readonly opts: ValkeyDualBucketStoreOptions) {
    this.ns = opts.namespace ?? "rl";
    const rawTimeout = opts.timeoutMs;
    this.timeoutMs =
      typeof rawTimeout === "number" && Number.isFinite(rawTimeout) && rawTimeout > 0
        ? Math.min(MAX_TIMEOUT_MS, rawTimeout)
        : 150;
    const rawCooldown = opts.unavailableCooldownMs;
    this.cooldownMs =
      typeof rawCooldown === "number" && Number.isFinite(rawCooldown) && rawCooldown >= 0 ? rawCooldown : 30_000;
    this.nowFn = opts.now ?? Date.now;
  }

  get scriptSha(): string {
    return DUAL_TOKEN_BUCKET_LUA_SHA;
  }

  get multiScriptSha(): string {
    return DUAL_TOKEN_BUCKET_MULTI_LUA_SHA;
  }

  get dryRunScriptSha(): string {
    return DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA;
  }

  private clockNow(): number {
    const t = this.nowFn();
    return Number.isFinite(t) ? t : Date.now();
  }

  private monotonicNow(): number {
    return typeof performance !== "undefined" && typeof performance.now === "function" ? performance.now() : Date.now();
  }

  private tripCooldown(): void {
    this.unavailableUntilMs = this.clockNow() + this.cooldownMs;
  }

  isUnavailable(nowMs?: number): boolean {
    const checkNow = nowMs !== undefined && Number.isFinite(nowMs) ? nowMs : this.clockNow();
    return checkNow < this.unavailableUntilMs;
  }

  resetCooldown(): void {
    this.unavailableUntilMs = Number.NEGATIVE_INFINITY;
  }

  private async evalScript(
    script: string,
    sha: string,
    keys: string[],
    args: (string | number)[],
    deadlineMono: number,
  ): Promise<unknown> {
    const remainingFirst = deadlineMono - this.monotonicNow();
    if (remainingFirst <= 0) {
      throw new Error(`Valkey eval timed out after ${this.timeoutMs}ms`);
    }
    if (typeof this.opts.client.evalsha === "function") {
      try {
        return await withTimeout(this.opts.client.evalsha(sha, keys, args), remainingFirst);
      } catch (err) {
        if (!isNoScriptError(err)) throw err;
        const remainingRetry = deadlineMono - this.monotonicNow();
        if (remainingRetry <= 0) {
          throw new Error(`Valkey eval timed out after ${this.timeoutMs}ms`);
        }
        return await withTimeout(this.opts.client.eval(script, keys, args), remainingRetry);
      }
    }
    return await withTimeout(this.opts.client.eval(script, keys, args), remainingFirst);
  }

  private async evalSingleRaw(
    script: string,
    sha: string,
    hashedKey: string,
    spec: DualBucketSpec,
    safeCost: number,
    safeNow: number,
    deadlineMono: number,
  ): Promise<RawSingleOutcome | null> {
    if (this.isUnavailable()) return null;
    try {
      const raw = await this.evalScript(
        script,
        sha,
        [hashedKey],
        [
          safeNow,
          safeCost,
          sanitizeNonNeg(spec.long.burst),
          sanitizeNonNeg(spec.long.refill_per_sec),
          sanitizeNonNeg(spec.short.burst),
          sanitizeNonNeg(spec.short.refill_per_sec),
        ],
        deadlineMono,
      );
      if (!Array.isArray(raw) || raw.length < 3) throw new Error("Unexpected Valkey reply");
      const a = parseStrictInt(raw[0]);
      const rem = parseStrictInt(raw[1]);
      const retry = parseStrictInt(raw[2]);
      if ((a !== 0 && a !== 1) || rem === null || retry === null) {
        throw new Error("Malformed Valkey reply");
      }
      return {
        allowed: a === 1,
        remaining: Math.max(0, rem),
        retryAfterMs: Math.max(0, retry),
      };
    } catch {
      this.tripCooldown();
      return null;
    }
  }

  async check(
    subject: string,
    tier: string,
    spec: DualBucketSpec,
    cost = 1,
    nowMs?: number,
    namespace: string = this.ns,
  ): Promise<DistributedBucketOutcome> {
    const safeNow = Math.floor(nowMs !== undefined && Number.isFinite(nowMs) ? nowMs : this.clockNow()) + 0;
    const safeCost = (Number.isFinite(cost) ? cost : 1) + 0;
    const hashedKey = invokeHasher(this.opts.hasher, resolveSecret(this.opts.dailySecret), namespace, subject, tier);
    const burstFloor = safeBurstFloor(spec);
    if (safeCost <= 0) {
      return { allowed: true, remaining: burstFloor, retryAfterMs: 0, degraded: false, hashedKey };
    }
    const degraded = (): DistributedBucketOutcome => ({
      allowed: true,
      remaining: burstFloor,
      retryAfterMs: 0,
      degraded: true,
      hashedKey,
    });
    if (this.isUnavailable()) return degraded();
    const deadlineMono = this.monotonicNow() + this.timeoutMs;
    const outcome = await this.evalSingleRaw(
      DUAL_TOKEN_BUCKET_LUA,
      DUAL_TOKEN_BUCKET_LUA_SHA,
      hashedKey,
      spec,
      safeCost,
      safeNow,
      deadlineMono,
    );
    if (!outcome) return degraded();
    return {
      allowed: outcome.allowed,
      remaining: outcome.remaining,
      retryAfterMs: outcome.retryAfterMs,
      degraded: false,
      hashedKey,
    };
  }

  async checkMany(
    checks: readonly ValkeyBucketCheck[],
    cost = 1,
    nowMs?: number,
  ): Promise<DistributedMultiBucketOutcome> {
    if (checks.length === 0) {
      return { allowed: true, remaining: 0, retryAfterMs: 0, deniedIndex: -1, degraded: false, hashedKeys: [] };
    }
    if (checks.length === 1) {
      const only = checks[0];
      if (!only) {
        return { allowed: true, remaining: 0, retryAfterMs: 0, deniedIndex: -1, degraded: false, hashedKeys: [] };
      }
      const outcome = await this.check(only.subject, only.tier, only.spec, cost, nowMs, only.namespace ?? this.ns);
      return {
        allowed: outcome.allowed,
        remaining: outcome.remaining,
        retryAfterMs: outcome.retryAfterMs,
        deniedIndex: outcome.allowed ? -1 : 0,
        degraded: outcome.degraded,
        hashedKeys: [outcome.hashedKey],
      };
    }

    const safeNow = Math.floor(nowMs !== undefined && Number.isFinite(nowMs) ? nowMs : this.clockNow()) + 0;
    const safeCost = (Number.isFinite(cost) ? cost : 1) + 0;
    const secret = resolveSecret(this.opts.dailySecret);
    const hashedKeys = checks.map((c) =>
      invokeHasher(this.opts.hasher, secret, c.namespace ?? this.ns, c.subject, c.tier),
    );
    const minBurst = checks.reduce((acc, c) => Math.min(acc, safeBurstFloor(c.spec)), Number.MAX_SAFE_INTEGER);

    if (safeCost <= 0) {
      return { allowed: true, remaining: minBurst, retryAfterMs: 0, deniedIndex: -1, degraded: false, hashedKeys };
    }

    const degraded = (): DistributedMultiBucketOutcome => ({
      allowed: true,
      remaining: minBurst,
      retryAfterMs: 0,
      deniedIndex: -1,
      degraded: true,
      hashedKeys,
    });
    if (this.isUnavailable()) return degraded();

    const args: (string | number)[] = [safeNow, safeCost];
    for (const c of checks) {
      args.push(
        sanitizeNonNeg(c.spec.long.burst),
        sanitizeNonNeg(c.spec.long.refill_per_sec),
        sanitizeNonNeg(c.spec.short.burst),
        sanitizeNonNeg(c.spec.short.refill_per_sec),
      );
    }

    const deadlineMono = this.monotonicNow() + this.timeoutMs;
    let raw: unknown;
    try {
      raw = await this.evalScript(
        DUAL_TOKEN_BUCKET_MULTI_LUA,
        DUAL_TOKEN_BUCKET_MULTI_LUA_SHA,
        hashedKeys,
        args,
        deadlineMono,
      );
    } catch (err) {
      if (isCrossSlotError(err)) {
        return await this.checkManySequential(checks, hashedKeys, safeCost, safeNow, minBurst, deadlineMono);
      }
      this.tripCooldown();
      return degraded();
    }

    if (!Array.isArray(raw) || raw.length < 3) {
      this.tripCooldown();
      return degraded();
    }
    const a = parseStrictInt(raw[0]);
    const rem = parseStrictInt(raw[1]);
    const retry = parseStrictInt(raw[2]);
    if ((a !== 0 && a !== 1) || rem === null || retry === null) {
      this.tripCooldown();
      return degraded();
    }

    let deniedIndex: number;
    if (raw.length >= 4) {
      const denied1 = parseStrictInt(raw[3]);
      if (denied1 === null) {
        this.tripCooldown();
        return degraded();
      }
      deniedIndex = a === 1 ? -1 : Math.max(0, Math.min(checks.length - 1, denied1 - 1));
    } else {
      deniedIndex = a === 1 ? -1 : 0;
    }

    return {
      allowed: a === 1,
      remaining: Math.max(0, rem),
      retryAfterMs: Math.max(0, retry),
      deniedIndex,
      degraded: false,
      hashedKeys,
    };
  }

  private async checkManySequential(
    checks: readonly ValkeyBucketCheck[],
    hashedKeys: string[],
    safeCost: number,
    safeNow: number,
    minBurst: number,
    deadlineMono: number,
  ): Promise<DistributedMultiBucketOutcome> {
    const degraded = (): DistributedMultiBucketOutcome => ({
      allowed: true,
      remaining: minBurst,
      retryAfterMs: 0,
      deniedIndex: -1,
      degraded: true,
      hashedKeys,
    });

    // Phase 1: non-mutating preflight across all keys with exact duplicate-key recurrence.
    const trackers = new Map<string, CrossSlotKeyTracker>();
    for (let i = 0; i < checks.length; i += 1) {
      const key = hashedKeys[i];
      const item = checks[i];
      if (key === undefined || !item) return degraded();
      const spec = item.spec;
      const lb = sanitizeNonNeg(spec.long.burst);
      const lr = sanitizeNonNeg(spec.long.refill_per_sec);
      const sb = sanitizeNonNeg(spec.short.burst);
      const sr = sanitizeNonNeg(spec.short.refill_per_sec);

      let entry = trackers.get(key);
      if (!entry) {
        entry = {
          count: 1,
          firstLb: lb,
          firstSb: sb,
          firstLr: lr,
          firstSr: sr,
          maxLt: lb,
          maxSt: sb,
        };
        trackers.set(key, entry);
      } else {
        entry.count += 1;
        entry.maxLt = Math.min(lb, Math.max(0, entry.maxLt - safeCost));
        entry.maxSt = Math.min(sb, Math.max(0, entry.maxSt - safeCost));
      }

      const accumulatedCost = entry.count * safeCost;
      if (!Number.isFinite(accumulatedCost)) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterMs: 60_000,
          deniedIndex: i,
          degraded: false,
          hashedKeys,
        };
      }

      const probeSpec: DualBucketSpec = {
        long: { burst: safeCost <= entry.maxLt ? entry.firstLb : 0, refill_per_sec: entry.firstLr },
        short: { burst: safeCost <= entry.maxSt ? entry.firstSb : 0, refill_per_sec: entry.firstSr },
      };
      const probe = await this.evalSingleRaw(
        DUAL_TOKEN_BUCKET_DRY_RUN_LUA,
        DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA,
        key,
        probeSpec,
        accumulatedCost,
        safeNow,
        deadlineMono,
      );
      if (!probe) return degraded();
      if (!probe.allowed) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterMs: probe.retryAfterMs,
          deniedIndex: i,
          degraded: false,
          hashedKeys,
        };
      }
    }

    // Phase 2: commit all buckets now that every bucket has sufficient capacity.
    let minRem: number | null = null;
    for (let i = 0; i < checks.length; i += 1) {
      const key = hashedKeys[i];
      const item = checks[i];
      if (key === undefined || !item) return degraded();
      const outcome = await this.evalSingleRaw(
        DUAL_TOKEN_BUCKET_LUA,
        DUAL_TOKEN_BUCKET_LUA_SHA,
        key,
        item.spec,
        safeCost,
        safeNow,
        deadlineMono,
      );
      if (!outcome) return degraded();
      minRem = minRem === null ? outcome.remaining : Math.min(minRem, outcome.remaining);
      if (!outcome.allowed) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterMs: outcome.retryAfterMs,
          deniedIndex: i,
          degraded: false,
          hashedKeys,
        };
      }
    }

    return {
      allowed: true,
      remaining: minRem ?? 0,
      retryAfterMs: 0,
      deniedIndex: -1,
      degraded: false,
      hashedKeys,
    };
  }
}

export interface D1CounterDb {
  prepare(sql: string): { bind(...values: unknown[]): { first<T = Record<string, unknown>>(): Promise<T | null> } };
}

export interface D1FixedWindowStoreOptions {
  db: D1CounterDb;
  dailySecret: string | (() => string);
  hasher: BucketKeyHasher;
  namespace?: string;
  tableName?: string;
  failOpen?: boolean;
  now?: () => number;
}

export interface D1FixedWindowOutcome {
  ok: boolean;
  remaining: number;
  retryAfterSeconds: number;
  degraded: boolean;
  hashedKey: string;
}

const SAFE_SQL_IDENTIFIER = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

export class D1FixedWindowStore {
  private readonly ns: string;
  private readonly table: string;
  private readonly failOpen: boolean;
  private readonly nowFn: () => number;

  constructor(private readonly opts: D1FixedWindowStoreOptions) {
    const table = opts.tableName ?? "rate_limits";
    if (!SAFE_SQL_IDENTIFIER.test(table)) throw new Error(`Invalid D1 table name "${table}"`);
    this.ns = opts.namespace ?? "d1";
    this.table = table;
    this.failOpen = opts.failOpen ?? true;
    this.nowFn = opts.now ?? Date.now;
  }

  async check(
    name: string,
    subject: string,
    limit: number,
    windowSeconds: number,
    options?: { cost?: number; nowMs?: number },
  ): Promise<D1FixedWindowOutcome> {
    const rawNow = options?.nowMs ?? this.nowFn();
    const nowMs = Number.isFinite(rawNow) ? rawNow : this.nowFn();
    const safeLimit = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 1;
    const safeWin = Number.isFinite(windowSeconds) && windowSeconds > 0 ? Math.floor(windowSeconds) : 60;
    const hashedKey = invokeHasher(this.opts.hasher, resolveSecret(this.opts.dailySecret), this.ns, subject, name);
    const rawCost = options?.cost;
    if (typeof rawCost === "number" && Number.isFinite(rawCost) && rawCost <= 0) {
      return { ok: true, remaining: safeLimit, retryAfterSeconds: 0, degraded: false, hashedKey };
    }
    const cost =
      typeof rawCost === "number" && Number.isFinite(rawCost) && rawCost > 0 ? Math.max(1, Math.ceil(rawCost)) : 1;
    const bucket = Math.floor(nowMs / 1000 / safeWin);
    const expiresAt = (bucket + 1) * safeWin * 1000;
    const retryOnBlock = Math.max(1, Math.ceil((expiresAt - nowMs) / 1000));
    const bucketKey = `${name}:${hashedKey}:${bucket}`;
    const fallback = (): D1FixedWindowOutcome =>
      this.failOpen
        ? { ok: true, remaining: safeLimit, retryAfterSeconds: 0, degraded: true, hashedKey }
        : { ok: false, remaining: 0, retryAfterSeconds: retryOnBlock, degraded: true, hashedKey };
    try {
      const sql =
        cost === 1
          ? `INSERT INTO ${this.table} (bucket, hits, expires_at) VALUES (?1, 1, ?2) ON CONFLICT(bucket) DO UPDATE SET hits = hits + 1 RETURNING hits`
          : `INSERT INTO ${this.table} (bucket, hits, expires_at) VALUES (?1, ?2, ?3) ON CONFLICT(bucket) DO UPDATE SET hits = hits + ?2 RETURNING hits`;
      const stmt = this.opts.db.prepare(sql);
      const row = await (cost === 1 ? stmt.bind(bucketKey, expiresAt) : stmt.bind(bucketKey, cost, expiresAt)).first<{
        hits: number;
      }>();
      if (row === null || typeof row.hits !== "number") return fallback();
      const ok = row.hits <= safeLimit;
      return {
        ok,
        remaining: Math.max(0, safeLimit - row.hits),
        retryAfterSeconds: ok ? 0 : retryOnBlock,
        degraded: false,
        hashedKey,
      };
    } catch {
      return fallback();
    }
  }
}

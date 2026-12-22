import { describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createUnderhook } from "../src/index";
import {
  bucketChecksFromFleetSpecs,
  D1FixedWindowStore,
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA,
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA,
  DUAL_TOKEN_BUCKET_LUA,
  DUAL_TOKEN_BUCKET_LUA_SHA,
  DUAL_TOKEN_BUCKET_MULTI_LUA,
  DUAL_TOKEN_BUCKET_MULTI_LUA_SHA,
  type RedisEvalClient,
  ValkeyDualBucketStore,
} from "../src/stores";
import type { DualBucketSpec, FleetBucketSpec } from "../src/types";
import { sha1Hex } from "../src/valkey-lua";

const PKG_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const nodeSha1 = (s: string) => createHash("sha1").update(s, "utf8").digest("hex");

const SPEC_10: DualBucketSpec = { long: { burst: 10, refill_per_sec: 1 }, short: { burst: 5, refill_per_sec: 5 } };
const SPEC_3: DualBucketSpec = { long: { burst: 3, refill_per_sec: 1 }, short: { burst: 10, refill_per_sec: 1 } };
const SPEC_10_BOTH: DualBucketSpec = {
  long: { burst: 10, refill_per_sec: 1 },
  short: { burst: 10, refill_per_sec: 1 },
};

describe("Distributed stores (ValkeyDualBucketStore & D1FixedWindowStore)", () => {
  it("matches all three canonical lua/dual_token_bucket*.lua files byte-for-byte (including trailing LF) and SHA-1", () => {
    const singleFile = readFileSync(join(PKG_ROOT, "lua", "dual_token_bucket.lua"), "utf8");
    const multiFile = readFileSync(join(PKG_ROOT, "lua", "dual_token_bucket_multi.lua"), "utf8");
    const dryRunFile = readFileSync(join(PKG_ROOT, "lua", "dual_token_bucket_dry_run.lua"), "utf8");

    expect(singleFile.endsWith("\n")).toBe(true);
    expect(multiFile.endsWith("\n")).toBe(true);
    expect(dryRunFile.endsWith("\n")).toBe(true);

    // Strict equality with NO .trim() so SHA-1 digests stay 100% identical across Rust, TS, and Valkey.
    expect(DUAL_TOKEN_BUCKET_LUA).toBe(singleFile);
    expect(DUAL_TOKEN_BUCKET_MULTI_LUA).toBe(multiFile);
    expect(DUAL_TOKEN_BUCKET_DRY_RUN_LUA).toBe(dryRunFile);

    expect(DUAL_TOKEN_BUCKET_LUA_SHA).toBe(nodeSha1(singleFile));
    expect(DUAL_TOKEN_BUCKET_MULTI_LUA_SHA).toBe(nodeSha1(multiFile));
    expect(DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA).toBe(nodeSha1(dryRunFile));

    // Verify pure-JS FIPS 180-4 sha1Hex across empty, UTF-8 multi-byte, and block boundary lengths.
    const samples = [
      "",
      "a",
      "abc",
      "a".repeat(55),
      "a".repeat(56),
      "a".repeat(63),
      "a".repeat(64),
      "a".repeat(65),
      "a".repeat(128),
      "🚀 café 日本語 — Underhook Lua SHA-1 check",
    ];
    for (const s of samples) {
      expect(sha1Hex(s)).toBe(nodeSha1(s));
    }
  });

  it("ValkeyDualBucketStore hashes keys via WASM, supports eval-only & evalsha/NOSCRIPT, and isolates cooldown clock", async () => {
    const uh = await createUnderhook({ mode: "live" });
    try {
      let fakeClock = 1_760_000_000_000;
      let seenKey = "";
      let mode: "ok" | "timeout" = "ok";

      // 1. Legacy eval-only client remains 100% backwards-compatible.
      const legacyStore = new ValkeyDualBucketStore({
        client: {
          eval: async (_script, keys) => {
            seenKey = keys[0] ?? "";
            if (mode === "timeout") {
              await new Promise((r) => setTimeout(r, 80));
            }
            return [1, 9, 0];
          },
        },
        dailySecret: "daily-hmac-secret-0000",
        hasher: uh,
        timeoutMs: 25,
        unavailableCooldownMs: 30_000,
        now: () => fakeClock,
      });

      expect(legacyStore.scriptSha).toBe(DUAL_TOKEN_BUCKET_LUA_SHA);
      expect(legacyStore.multiScriptSha).toBe(DUAL_TOKEN_BUCKET_MULTI_LUA_SHA);
      expect(legacyStore.dryRunScriptSha).toBe(DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA);
      expect(legacyStore.isUnavailable()).toBe(false);
      expect(legacyStore.isUnavailable(-1000)).toBe(false);

      const ok = await legacyStore.check("198.51.100.42", "api", SPEC_10, 1, 1_760_000_000_000);
      expect(ok.allowed).toBe(true);
      expect(ok.degraded).toBe(false);
      expect(ok.remaining).toBe(9);
      expect(seenKey).not.toContain("198.51.100.42");
      expect(seenKey).toMatch(/^uh:rl:[0-9a-f]{32}:api$/);

      // Timeout trips cooldown based on opts.now() (isolated from caller-injected past/future nowMs).
      mode = "timeout";
      const degraded = await legacyStore.check("198.51.100.42", "api", SPEC_10, 1, 1_000);
      expect(degraded.allowed).toBe(true);
      expect(degraded.degraded).toBe(true);
      expect(legacyStore.isUnavailable()).toBe(true);
      expect(legacyStore.isUnavailable(fakeClock + 29_999)).toBe(true);
      expect(legacyStore.isUnavailable(fakeClock + 30_000)).toBe(false);

      // Advance clock past cooldown -> recovers; resetCooldown() clears even for negative clocks.
      fakeClock += 30_001;
      expect(legacyStore.isUnavailable()).toBe(false);
      legacyStore.resetCooldown();
      expect(legacyStore.isUnavailable(-999_999)).toBe(false);

      // 2. EVALSHA -> NOSCRIPT (Error, plain {message}, string) -> EVAL without tripping cooldown.
      let evalshaCalls = 0;
      let evalCalls = 0;
      const noscriptErrors: unknown[] = [
        new Error("NOSCRIPT No matching script. Please use EVAL."),
        { message: "noscript cache flushed" },
        "NOSCRIPT string rejection",
      ];
      const shaClient: RedisEvalClient = {
        evalsha: async (sha) => {
          evalshaCalls += 1;
          expect(sha).toBe(DUAL_TOKEN_BUCKET_LUA_SHA);
          if (noscriptErrors.length > 0) throw noscriptErrors.shift();
          return [1, 8, 0];
        },
        eval: async (script) => {
          evalCalls += 1;
          expect(script).toBe(DUAL_TOKEN_BUCKET_LUA);
          return [1, 9, 0];
        },
      };
      const shaStore = new ValkeyDualBucketStore({
        client: shaClient,
        dailySecret: "sha-secret",
        hasher: uh,
      });

      for (let i = 0; i < 3; i += 1) {
        const r = await shaStore.check("198.51.100.1", "page", SPEC_10, 1, 1_760_000_000_000);
        expect(r.allowed).toBe(true);
        expect(r.degraded).toBe(false);
        expect(shaStore.isUnavailable()).toBe(false);
      }
      expect(evalshaCalls).toBe(3);
      expect(evalCalls).toBe(3);
      const cached = await shaStore.check("198.51.100.1", "page", SPEC_10, 1, 1_760_000_000_000);
      expect(cached.remaining).toBe(8);
      expect(evalshaCalls).toBe(4);
      expect(evalCalls).toBe(3);

      // Null-prototype rejection must not crash extractErrorMessage; trips cooldown cleanly.
      const nullProtoStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async () => {
            throw Object.create(null);
          },
          eval: async () => [1, 9, 0],
        },
        dailySecret: "sec",
        hasher: uh,
      });
      const npRes = await nullProtoStore.check("198.51.100.1", "page", SPEC_10);
      expect(npRes.degraded).toBe(true);
      expect(nullProtoStore.isUnavailable()).toBe(true);

      // NOSCRIPT -> eval shared-deadline timeout trips cooldown (assert eval actually ran).
      let nsFailEvalCalls = 0;
      const nsFailStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async () => {
            await new Promise((r) => setTimeout(r, 30));
            throw new Error("NOSCRIPT");
          },
          eval: async () => {
            nsFailEvalCalls += 1;
            await new Promise((r) => setTimeout(r, 150));
            return [1, 9, 0];
          },
        },
        dailySecret: "sec",
        hasher: uh,
        timeoutMs: 100,
        now: () => fakeClock,
      });
      const nsFail = await nsFailStore.check("198.51.100.1", "page", SPEC_10);
      expect(nsFail.degraded).toBe(true);
      expect(nsFailEvalCalls).toBe(1);
      expect(nsFailStore.isUnavailable()).toBe(true);
    } finally {
      uh.dispose();
    }
  });

  it("ValkeyDualBucketStore.checkMany handles 0/1/2+ keys, secret single-read, CROSSSLOT recurrence, MAX_SAFE_INTEGER, and races", async () => {
    const uh = await createUnderhook({ mode: "live" });
    try {
      let secretReads = 0;
      let redisCalls = 0;

      // 0 checks: 0 Redis calls, 0 dailySecret reads.
      const zeroStore = new ValkeyDualBucketStore({
        client: {
          eval: async () => {
            redisCalls += 1;
            return [1, 9, 0];
          },
        },
        dailySecret: () => {
          secretReads += 1;
          return "rot-secret";
        },
        hasher: uh,
      });
      const emptyRes = await zeroStore.checkMany([]);
      expect(emptyRes).toEqual({
        allowed: true,
        remaining: 0,
        retryAfterMs: 0,
        deniedIndex: -1,
        degraded: false,
        hashedKeys: [],
      });
      expect(secretReads).toBe(0);
      expect(redisCalls).toBe(0);

      // 1 check delegates to single-key respecting per-check namespace override.
      let seenSingleKeys: string[] = [];
      let seenSingleScript = "";
      const oneStore = new ValkeyDualBucketStore({
        client: {
          eval: async (script, keys) => {
            seenSingleScript = script;
            seenSingleKeys = keys;
            return [0, 0, 1200];
          },
        },
        dailySecret: () => {
          secretReads += 1;
          return "rot-secret";
        },
        hasher: uh,
        namespace: "default_ns",
      });
      const oneRes = await oneStore.checkMany([{ namespace: "asn", subject: "64512", tier: "page", spec: SPEC_10 }]);
      expect(oneRes.allowed).toBe(false);
      expect(oneRes.deniedIndex).toBe(0);
      expect(oneRes.retryAfterMs).toBe(1200);
      expect(seenSingleScript).toBe(DUAL_TOKEN_BUCKET_LUA);
      expect(seenSingleKeys[0]).toMatch(/^uh:asn:[0-9a-f]{32}:page$/);

      // 2+ checks: atomic multi-key, secret resolved ONCE per call, mixed namespaces.
      secretReads = 0;
      let capturedKeys: string[] = [];
      let capturedArgs: (string | number)[] = [];
      const atomicStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async (sha, keys, args) => {
            expect(sha).toBe(DUAL_TOKEN_BUCKET_MULTI_LUA_SHA);
            capturedKeys = keys;
            capturedArgs = args;
            return [0, 0, 4200, 2];
          },
          eval: async () => [1, 0, 0, 0],
        },
        dailySecret: () => {
          secretReads += 1;
          return "rot-secret";
        },
        hasher: uh,
      });
      const multiDenied = await atomicStore.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
          { namespace: "net", subject: "198.51.100.0/24", tier: "page:hosting", spec: SPEC_3 },
        ],
        1.5,
        1_760_000_000_123.9,
      );
      expect(secretReads).toBe(1);
      expect(multiDenied.allowed).toBe(false);
      expect(multiDenied.deniedIndex).toBe(1);
      expect(multiDenied.retryAfterMs).toBe(4200);
      expect(multiDenied.degraded).toBe(false);
      expect(capturedKeys).toHaveLength(2);
      expect(capturedKeys[0]).toMatch(/^uh:ip:[0-9a-f]{32}:page$/);
      expect(capturedKeys[1]).toMatch(/^uh:net:[0-9a-f]{32}:page:hosting$/);
      expect(capturedArgs[0]).toBe(1_760_000_000_123); // Math.floor applied

      // Legacy 3-element reply compatibility in checkMany (both denied and allowed).
      let legacyReply: number[] = [0, 0, 5000];
      const legacyMultiStore = new ValkeyDualBucketStore({
        client: { eval: async () => legacyReply },
        dailySecret: "sec",
        hasher: uh,
      });
      const legRes = await legacyMultiStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
      ]);
      expect(legRes.allowed).toBe(false);
      expect(legRes.deniedIndex).toBe(0);
      expect(legRes.retryAfterMs).toBe(5000);
      legacyReply = [1, 9, 0];
      const legAllow = await legacyMultiStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
      ]);
      expect(legAllow.allowed).toBe(true);
      expect(legAllow.deniedIndex).toBe(-1);
      expect(legAllow.remaining).toBe(9);

      // CROSSSLOT (via NOSCRIPT -> CROSSSLOT) exact duplicate-key recurrence + zero-leak.
      const hashes = new Map<string, { lt: number; st: number; ts: number }>();
      const committed: string[] = [];
      const seenShas = new Set<string>();
      const simEval = (sha: string, key: string, args: (string | number)[]) => {
        const [nowMs = 0, cost = 1, lb = 0, lr = 0, sb = 0, sr = 0] = args.map(Number);
        const cur = hashes.get(key);
        let lt: number;
        let st: number;
        if (cur) {
          const elapsed = Math.max(0, (nowMs - cur.ts) / 1000);
          lt = lr > 0 && elapsed > 0 ? Math.min(lb, cur.lt + elapsed * lr) : Math.min(lb, cur.lt);
          st = sr > 0 && elapsed > 0 ? Math.min(sb, cur.st + elapsed * sr) : Math.min(sb, cur.st);
        } else {
          lt = lb;
          st = sb;
        }
        const waitL =
          lt < cost
            ? lr <= 0 || cost > lb
              ? 60_000
              : Math.min(3_600_000, Math.max(1, Math.ceil(((cost - lt) / lr) * 1000)))
            : 0;
        const waitS =
          st < cost
            ? sr <= 0 || cost > sb
              ? 60_000
              : Math.min(3_600_000, Math.max(1, Math.ceil(((cost - st) / sr) * 1000)))
            : 0;
        const retry = Math.max(waitL, waitS);
        if (sha === DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA) {
          return retry > 0 ? [0, 0, retry] : [1, Math.max(0, Math.floor(lt - cost)), 0];
        }
        committed.push(key);
        if (retry > 0) return [0, 0, retry];
        hashes.set(key, { lt: lt - cost, st: st - cost, ts: nowMs });
        return [1, Math.max(0, Math.floor(lt - cost)), 0];
      };

      secretReads = 0;
      const clusterStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async (sha, keys, args) => {
            if (keys.length > 1) throw new Error("NOSCRIPT");
            if (!seenShas.has(sha)) throw new Error("NOSCRIPT");
            return simEval(sha, keys[0] ?? "", args);
          },
          eval: async (script, keys, args) => {
            if (keys.length > 1) throw new Error("CROSSSLOT Keys in request don't hash to the same slot");
            const sha = sha1Hex(script);
            seenShas.add(sha);
            return simEval(sha, keys[0] ?? "", args);
          },
        },
        dailySecret: () => {
          secretReads += 1;
          return "cluster-secret";
        },
        hasher: uh,
      });

      // Duplicate identical [A, B, A] burst=3, cost=2 -> denies in Phase 1, 0 commits, secret read once!
      const dupIdent = await clusterStore.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_3 },
          { namespace: "net", subject: "198.51.100.0/24", tier: "page", spec: SPEC_10_BOTH },
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_3 },
        ],
        2,
        1_000,
      );
      expect(secretReads).toBe(1);
      expect(dupIdent.allowed).toBe(false);
      expect(dupIdent.deniedIndex).toBe(2);
      expect(dupIdent.retryAfterMs).toBe(60_000);
      expect(clusterStore.isUnavailable()).toBe(false);
      expect(committed).toEqual([]);

      // Tighter-first [(A, 3), (B, 10), (A, 10)] cost=2 -> denies in Phase 1, 0 commits!
      const dupTF = await clusterStore.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_3 },
          { namespace: "net", subject: "198.51.100.0/24", tier: "page", spec: SPEC_10_BOTH },
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_10_BOTH },
        ],
        2,
        1_000,
      );
      expect(dupTF.allowed).toBe(false);
      expect(dupTF.deniedIndex).toBe(2);
      expect(committed).toEqual([]);

      // Tighter-second [(A, 10), (B, 10), (A, 3)] cost=2 -> achievable & allowed!
      const dupTS = await clusterStore.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_10_BOTH },
          { namespace: "net", subject: "198.51.100.0/24", tier: "page", spec: SPEC_10_BOTH },
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_3 },
        ],
        2,
        1_000,
      );
      expect(dupTS.allowed).toBe(true);
      expect(dupTS.deniedIndex).toBe(-1);
      expect(committed).toHaveLength(3);

      // Partial-token tighter-second parity: A has lt=3 -> retryAfterMs === 1000!
      const keyA = uh.hashBucketKey("cluster-secret", "ip", "198.51.100.1", "page");
      hashes.set(keyA, { lt: 3, st: 10, ts: 2_000 });
      committed.length = 0;
      const partialTS = await clusterStore.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_10_BOTH },
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_3 },
        ],
        2,
        2_000,
      );
      expect(partialTS.allowed).toBe(false);
      expect(partialTS.retryAfterMs).toBe(1_000);
      expect(partialTS.deniedIndex).toBe(1);
      expect(committed).toEqual([]);

      // Slower-first rate duplicate: A has lt=0 at ts=0, nowMs=10_000 refills at 0.6 (=6 < 10) -> denies 0 commits!
      const spec20Slow: DualBucketSpec = {
        long: { burst: 20, refill_per_sec: 0.6 },
        short: { burst: 20, refill_per_sec: 2 },
      };
      const spec20Fast: DualBucketSpec = {
        long: { burst: 20, refill_per_sec: 2 },
        short: { burst: 20, refill_per_sec: 2 },
      };
      hashes.set(keyA, { lt: 0, st: 20, ts: 0 });
      committed.length = 0;
      const slowFirst = await clusterStore.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: spec20Slow },
          { namespace: "net", subject: "198.51.100.0/24", tier: "page", spec: SPEC_10_BOTH },
          { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: spec20Fast },
        ],
        5,
        10_000,
      );
      expect(slowFirst.allowed).toBe(false);
      expect(slowFirst.deniedIndex).toBe(2);
      expect(committed).toEqual([]);

      // Overflow duplicate cost (2 * 1e308 = Infinity) -> immediate 60_000 denial, 0 commits.
      const hugeSpec: DualBucketSpec = {
        long: { burst: 1e308, refill_per_sec: 1 },
        short: { burst: 1e308, refill_per_sec: 1 },
      };
      const ovfRes = await clusterStore.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.9", tier: "page", spec: hugeSpec },
          { namespace: "ip", subject: "198.51.100.9", tier: "page", spec: hugeSpec },
        ],
        1e308,
        2_000,
      );
      expect(ovfRes.allowed).toBe(false);
      expect(ovfRes.retryAfterMs).toBe(60_000);
      expect(ovfRes.deniedIndex).toBe(1);
      expect(committed).toEqual([]);

      // Phase 2 returning Number.MAX_SAFE_INTEGER (9007199254740991) must NOT collapse to 0!
      const maxRemStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async (_sha, keys) => {
            if (keys.length > 1) throw new Error("CROSSSLOT");
            return [1, Number.MAX_SAFE_INTEGER, 0];
          },
          eval: async () => [1, Number.MAX_SAFE_INTEGER, 0],
        },
        dailySecret: "sec",
        hasher: uh,
      });
      const maxRemRes = await maxRemStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
      ]);
      expect(maxRemRes.allowed).toBe(true);
      expect(maxRemRes.remaining).toBe(Number.MAX_SAFE_INTEGER);

      // Phase 2 concurrent-race denial stops at index 1 without tripping cooldown or committing index 2.
      let raceCommitIdx = 0;
      const raceCommitted: string[] = [];
      const raceStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async (sha, keys) => {
            if (keys.length > 1) throw new Error("CROSSSLOT");
            if (sha === DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA) return [1, 9, 0];
            raceCommitted.push(keys[0] ?? "");
            const idx = raceCommitIdx++;
            return idx === 1 ? [0, 0, 2500] : [1, 9, 0];
          },
          eval: async () => [1, 9, 0],
        },
        dailySecret: "sec",
        hasher: uh,
      });
      const raceRes = await raceStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.3", tier: "page", spec: SPEC_10 },
      ]);
      expect(raceRes.allowed).toBe(false);
      expect(raceRes.deniedIndex).toBe(1);
      expect(raceRes.retryAfterMs).toBe(2500);
      expect(raceRes.degraded).toBe(false);
      expect(raceStore.isUnavailable()).toBe(false);
      expect(raceCommitted).toHaveLength(2);

      // Phase 1 error trips cooldown with 0 Phase 2 commits; Phase 2 error trips cooldown and fails open.
      let p1Commits = 0;
      const p1ErrStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async (sha, keys) => {
            if (keys.length > 1) throw new Error("CROSSSLOT");
            if (sha === DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA) throw new Error("boom");
            p1Commits += 1;
            return [1, 9, 0];
          },
          eval: async () => [1, 9, 0],
        },
        dailySecret: "sec",
        hasher: uh,
      });
      const p1Err = await p1ErrStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
      ]);
      expect(p1Err.degraded).toBe(true);
      expect(p1ErrStore.isUnavailable()).toBe(true);
      expect(p1Commits).toBe(0);

      let p2Hits = 0;
      const p2ErrStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async (sha, keys) => {
            if (keys.length > 1) throw new Error("CROSSSLOT");
            if (sha === DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA) return [1, 9, 0];
            p2Hits += 1;
            if (p2Hits === 2) throw new Error("p2_down");
            return [1, 9, 0];
          },
          eval: async () => [1, 9, 0],
        },
        dailySecret: "sec",
        hasher: uh,
      });
      const p2Err = await p2ErrStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
      ]);
      expect(p2Err.degraded).toBe(true);
      expect(p2ErrStore.isUnavailable()).toBe(true);

      // Shared call-level deadline across CROSSSLOT sequential steps (exhausts before all 6 RPCs).
      let csDeadlineSteps = 0;
      const csDeadlineStore = new ValkeyDualBucketStore({
        client: {
          evalsha: async (_sha, keys) => {
            if (keys.length > 1) throw new Error("CROSSSLOT");
            csDeadlineSteps += 1;
            await new Promise((r) => setTimeout(r, 45));
            return [1, 9, 0];
          },
          eval: async () => [1, 9, 0],
        },
        dailySecret: "sec",
        hasher: uh,
        timeoutMs: 100,
      });
      const csTimeout = await csDeadlineStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
        { subject: "198.51.100.3", tier: "page", spec: SPEC_10 },
      ]);
      expect(csTimeout.degraded).toBe(true);
      expect(csDeadlineSteps).toBeGreaterThanOrEqual(2);
      expect(csDeadlineSteps).toBeLessThan(6);
      expect(csDeadlineStore.isUnavailable()).toBe(true);
    } finally {
      uh.dispose();
    }
  });

  it("enforces cost<=0 before cooldown, strict integer replies, negative clamping, config caps, late rejections, and FleetBucketSpec mapping", async () => {
    const uh = await createUnderhook({ mode: "live" });
    try {
      // 1. cost <= 0 bypasses Redis AND cooldown across check, checkMany([1]), checkMany([2+]).
      let calls = 0;
      const cdStore = new ValkeyDualBucketStore({
        client: {
          eval: async () => {
            calls += 1;
            throw new Error("down");
          },
        },
        dailySecret: "sec",
        hasher: uh,
        timeoutMs: 9_999_999_999, // capped to MAX_TIMEOUT_MS (2_147_483_647) without 32-bit wrap
        unavailableCooldownMs: Number.NaN, // defaults to 30_000
        now: () => Number.NaN, // falls back to Date.now()
      });
      const trip = await cdStore.check("198.51.100.1", "page", SPEC_10);
      expect(trip.degraded).toBe(true);
      expect(cdStore.isUnavailable()).toBe(true);
      calls = 0;

      const z1 = await cdStore.check("198.51.100.1", "page", SPEC_10, 0);
      const z2 = await cdStore.checkMany([{ subject: "198.51.100.1", tier: "page", spec: SPEC_10 }], -1);
      const z3 = await cdStore.checkMany(
        [
          { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
          { subject: "198.51.100.2", tier: "page", spec: SPEC_3 },
        ],
        0,
      );
      expect(z1.allowed && !z1.degraded && z1.remaining === 10).toBe(true);
      expect(z2.allowed && !z2.degraded && z2.remaining === 10).toBe(true);
      expect(z3.allowed && !z3.degraded && z3.remaining === 3).toBe(true);
      expect(calls).toBe(0);

      // 2. Active (non-cooldown) non-finite spec/cost/nowMs args are sanitized before eval,
      //    and degraded remaining stays finite >= 0 (never NaN or Infinity).
      const nanSpec: DualBucketSpec = {
        long: { burst: Number.NaN, refill_per_sec: Number.POSITIVE_INFINITY },
        short: { burst: Number.NEGATIVE_INFINITY, refill_per_sec: -1 },
      };
      let sanitizedArgs: (string | number)[] = [];
      const activeSanitizeStore = new ValkeyDualBucketStore({
        client: {
          eval: async (_script, _keys, args) => {
            sanitizedArgs = args;
            return [0, 0, 60_000];
          },
        },
        dailySecret: "sec",
        hasher: uh,
        timeoutMs: 0, // invalid <= 0 defaults to 150
        unavailableCooldownMs: -50, // invalid < 0 defaults to 30_000
      });
      const activeNan = await activeSanitizeStore.check("198.51.100.1", "page", nanSpec, Number.NaN, Number.NaN);
      expect(activeNan.degraded).toBe(false);
      expect(activeNan.allowed).toBe(false);
      expect(Number.isInteger(sanitizedArgs[0])).toBe(true);
      expect(sanitizedArgs.slice(1)).toEqual([1, 0, 0, 0, 0]);

      // timeoutMs >= cooldownMs still produces a full cooldown measured at failure time.
      let tClock = 1_000;
      const slowTimeoutStore = new ValkeyDualBucketStore({
        client: {
          eval: async () => {
            tClock += 80;
            throw new Error("slow_fail");
          },
        },
        dailySecret: "sec",
        hasher: uh,
        timeoutMs: 100,
        unavailableCooldownMs: 50,
        now: () => tClock,
      });
      const sf = await slowTimeoutStore.check("198.51.100.1", "page", SPEC_10, 1, 1_000);
      expect(sf.degraded).toBe(true);
      expect(slowTimeoutStore.isUnavailable()).toBe(true);
      expect(slowTimeoutStore.isUnavailable(tClock + 49)).toBe(true);
      expect(slowTimeoutStore.isUnavailable(tClock + 50)).toBe(false);

      // Invalid negative/NaN timeoutMs defaults cleanly without throwing or firing immediately.
      for (const badTimeout of [-1, Number.NaN]) {
        const tsStore = new ValkeyDualBucketStore({
          client: { eval: async () => [1, 9, 0] },
          dailySecret: "sec",
          hasher: uh,
          timeoutMs: badTimeout,
        });
        expect((await tsStore.check("198.51.100.1", "page", SPEC_10)).degraded).toBe(false);
      }

      const degSingle = await cdStore.check("198.51.100.1", "page", nanSpec, 1);
      expect(degSingle.degraded).toBe(true);
      expect(degSingle.remaining).toBe(0);
      const degMulti = await cdStore.checkMany([
        { subject: "198.51.100.1", tier: "page", spec: nanSpec },
        { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
      ]);
      expect(degMulti.degraded).toBe(true);
      expect(degMulti.remaining).toBe(0);

      // 3. Negative integer replies clamp to 0.
      const negReplyStore = new ValkeyDualBucketStore({
        client: { eval: async () => [1, -5, -10] },
        dailySecret: "sec",
        hasher: uh,
      });
      const clamped = await negReplyStore.check("198.51.100.1", "page", SPEC_10);
      expect(clamped.allowed).toBe(true);
      expect(clamped.degraded).toBe(false);
      expect(clamped.remaining).toBe(0);
      expect(clamped.retryAfterMs).toBe(0);

      // 4. Strict malformed reply matrix trips cooldown and fails open.
      const malformed: unknown[] = [
        null,
        [1, 5],
        [true, 9, 0],
        [false, 0, 100],
        [1, true, 0],
        [2, 0, 0],
        [-1, 0, 0],
        [1.5, 0, 0],
        [1, 1.5, 0],
        [0, 0, 100.5],
        [1, Number.NaN, 0],
        [0, 0, Number.POSITIVE_INFINITY],
        [0, 0, "Infinity"],
      ];
      for (const bad of malformed) {
        const s = new ValkeyDualBucketStore({
          client: { eval: async () => bad },
          dailySecret: "sec",
          hasher: uh,
        });
        const out = await s.check("198.51.100.1", "page", SPEC_10);
        expect(out.degraded).toBe(true);
        expect(s.isUnavailable()).toBe(true);
      }
      for (const bad4 of [true, false, 1.5, "1.5", "bad", Number.POSITIVE_INFINITY, Number.NaN]) {
        const s = new ValkeyDualBucketStore({
          client: { eval: async () => [0, 0, 100, bad4] },
          dailySecret: "sec",
          hasher: uh,
        });
        const out = await s.checkMany([
          { subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
          { subject: "198.51.100.2", tier: "page", spec: SPEC_10 },
        ]);
        expect(out.degraded).toBe(true);
        expect(s.isUnavailable()).toBe(true);
      }

      // 5. Late rejection after timeout must not emit unhandledRejection (100% deterministic).
      const unhandled: unknown[] = [];
      const onUnhandled = (reason: unknown) => {
        unhandled.push(reason);
      };
      process.on("unhandledRejection", onUnhandled);
      try {
        const deferred: { reject: ((err: Error) => void) | null } = { reject: null };
        const lateRejectStore = new ValkeyDualBucketStore({
          client: {
            eval: () =>
              new Promise((_resolve, reject) => {
                deferred.reject = reject;
              }),
          },
          dailySecret: "sec",
          hasher: uh,
          timeoutMs: 15,
        });
        const r = await lateRejectStore.check("198.51.100.1", "page", SPEC_10);
        expect(r.degraded).toBe(true);
        expect(deferred.reject).not.toBeNull();
        deferred.reject?.(new Error("late_boom"));
        await new Promise((res) => setTimeout(res, 20));
        expect(unhandled).toEqual([]);
      } finally {
        process.off("unhandledRejection", onUnhandled);
      }

      // 6. bucketChecksFromFleetSpecs matches underhook-core profile isolation rules.
      const fleetSpecs: FleetBucketSpec[] = [
        {
          key: { namespace: "ip", subject: "198.51.100.1", tier: "page", allowance_profile: "default" },
          spec: SPEC_10,
          reason: "rate_limit_ip",
        },
        {
          key: { namespace: "net", subject: "198.51.100.0/24", tier: "page", allowance_profile: "hosting" },
          spec: SPEC_3,
          reason: "rate_limit_net",
        },
        {
          key: { namespace: "asn", subject: "14061", tier: "page", allowance_profile: "hosting" },
          spec: SPEC_3,
          reason: "rate_limit_asn",
        },
      ];
      expect(bucketChecksFromFleetSpecs(fleetSpecs)).toEqual([
        { namespace: "ip", subject: "198.51.100.1", tier: "page", spec: SPEC_10 },
        { namespace: "net", subject: "198.51.100.0/24", tier: "page:hosting", spec: SPEC_3 },
        { namespace: "asn", subject: "14061", tier: "page", spec: SPEC_3 },
      ]);
    } finally {
      uh.dispose();
    }
  });

  it("D1FixedWindowStore hashes keys, honors cost <= 0 without DB hits, and respects failOpen vs failClosed", async () => {
    const uh = await createUnderhook({ mode: "live" });
    try {
      let hits = 0;
      let shouldThrow = false;
      const db = {
        prepare: () => ({
          bind: () => ({
            first: async <T>() => {
              if (shouldThrow) throw new Error("d1_down");
              hits += 1;
              return { hits } as unknown as T;
            },
          }),
        }),
      };

      expect(
        () => new D1FixedWindowStore({ db, dailySecret: "s", hasher: uh, tableName: "bad; DROP TABLE" }),
      ).toThrow();

      const store = new D1FixedWindowStore({ db, dailySecret: "d1-secret-0000", hasher: uh, failOpen: false });
      const zeroCost = await store.check("login", "198.51.100.9", 2, 60, { cost: 0 });
      expect(zeroCost.ok).toBe(true);
      expect(hits).toBe(0);

      expect((await store.check("login", "198.51.100.9", 2, 60)).ok).toBe(true);
      expect((await store.check("login", "198.51.100.9", 2, 60)).ok).toBe(true);
      expect((await store.check("login", "198.51.100.9", 2, 60)).ok).toBe(false);

      shouldThrow = true;
      const failClosed = await store.check("login", "198.51.100.9", 2, 60);
      expect(failClosed.ok).toBe(false);
      expect(failClosed.degraded).toBe(true);
    } finally {
      uh.dispose();
    }
  });
});

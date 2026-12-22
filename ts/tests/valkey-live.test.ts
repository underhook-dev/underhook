import { describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createUnderhook } from "../src/index";
import {
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA,
  DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA,
  DUAL_TOKEN_BUCKET_LUA,
  DUAL_TOKEN_BUCKET_LUA_SHA,
  DUAL_TOKEN_BUCKET_MULTI_LUA,
  DUAL_TOKEN_BUCKET_MULTI_LUA_SHA,
  type RedisEvalClient,
  ValkeyDualBucketStore,
} from "../src/stores";
import type { DualBucketSpec } from "../src/types";

const VALKEY_ADDR = (process.env.UNDERHOOK_TEST_VALKEY_URL ?? "").trim();
const PKG_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function parseHostPort(addr: string): { host: string; port: number } {
  const cleaned = addr.replace(/^(redis|valkey):\/\//, "");
  const idx = cleaned.lastIndexOf(":");
  if (idx === -1) return { host: cleaned || "127.0.0.1", port: 6379 };
  return { host: cleaned.slice(0, idx) || "127.0.0.1", port: Number(cleaned.slice(idx + 1)) || 6379 };
}

class RespError extends Error {}

function encodeRespCommand(parts: (string | number)[]): Uint8Array {
  const chunks: Uint8Array[] = [encoder.encode(`*${parts.length}\r\n`)];
  for (const part of parts) {
    const raw = encoder.encode(String(part));
    chunks.push(encoder.encode(`$${raw.length}\r\n`), raw, encoder.encode("\r\n"));
  }
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function findCrlf(buf: Uint8Array, start: number): number {
  for (let i = start; i + 1 < buf.length; i += 1) {
    if (buf[i] === 13 && buf[i + 1] === 10) return i;
  }
  return -1;
}

function tryDecodeResp(buf: Uint8Array, offset: number): { value: unknown; nextOffset: number } | null {
  if (offset >= buf.length) return null;
  const prefix = buf[offset];
  const eol = findCrlf(buf, offset + 1);
  if (eol === -1) return null;
  const line = decoder.decode(buf.subarray(offset + 1, eol));
  const afterLine = eol + 2;

  if (prefix === 43) return { value: line, nextOffset: afterLine }; // '+'
  if (prefix === 45) return { value: new RespError(line), nextOffset: afterLine }; // '-'
  if (prefix === 58) return { value: Number(line), nextOffset: afterLine }; // ':'
  if (prefix === 36) {
    // '$' exact UTF-8 byte-length bulk string
    const byteLen = Number(line);
    if (byteLen === -1) return { value: null, nextOffset: afterLine };
    if (afterLine + byteLen + 2 > buf.length) return null;
    const body = decoder.decode(buf.subarray(afterLine, afterLine + byteLen));
    return { value: body, nextOffset: afterLine + byteLen + 2 };
  }
  if (prefix === 42) {
    // '*' array
    const count = Number(line);
    if (count === -1) return { value: null, nextOffset: afterLine };
    const items: unknown[] = [];
    let pos = afterLine;
    for (let i = 0; i < count; i += 1) {
      const parsed = tryDecodeResp(buf, pos);
      if (!parsed) return null;
      items.push(parsed.value);
      pos = parsed.nextOffset;
    }
    return { value: items, nextOffset: pos };
  }
  throw new Error(`Unexpected RESP2 prefix byte: ${prefix}`);
}

class BunResp2Client implements RedisEvalClient {
  private buf = new Uint8Array(0);
  private socket: Awaited<ReturnType<typeof Bun.connect>> | null = null;
  private queue: Array<{ resolve: (v: unknown) => void; reject: (e: unknown) => void }> = [];

  async connect(host: string, port: number): Promise<void> {
    this.socket = await Bun.connect({
      hostname: host,
      port,
      socket: {
        data: (_sock, data) => {
          const chunk = new Uint8Array(data);
          const merged = new Uint8Array(this.buf.length + chunk.length);
          merged.set(this.buf);
          merged.set(chunk, this.buf.length);
          this.buf = merged;
          this.drainBuffer();
        },
        error: (_sock, err) => {
          for (let pending = this.queue.shift(); pending; pending = this.queue.shift()) {
            pending.reject(err);
          }
        },
        close: () => {
          for (let pending = this.queue.shift(); pending; pending = this.queue.shift()) {
            pending.reject(new Error("Valkey socket closed"));
          }
        },
      },
    });
  }

  private drainBuffer(): void {
    while (this.queue.length > 0) {
      const decoded = tryDecodeResp(this.buf, 0);
      if (!decoded) return;
      this.buf = this.buf.slice(decoded.nextOffset);
      const pending = this.queue.shift();
      if (!pending) return;
      if (decoded.value instanceof RespError) pending.reject(decoded.value);
      else pending.resolve(decoded.value);
    }
  }

  cmd(...parts: (string | number)[]): Promise<unknown> {
    const sock = this.socket;
    if (!sock) return Promise.reject(new Error("Not connected"));
    const payload = encodeRespCommand(parts);
    return new Promise((resolve, reject) => {
      this.queue.push({ resolve, reject });
      sock.write(payload);
    });
  }

  evalsha(sha: string, keys: string[], args: (string | number)[]): Promise<unknown> {
    return this.cmd("EVALSHA", sha, keys.length, ...keys, ...args);
  }

  eval(script: string, keys: string[], args: (string | number)[]): Promise<unknown> {
    return this.cmd("EVAL", script, keys.length, ...keys, ...args);
  }

  close(): void {
    this.socket?.end();
    this.socket = null;
  }
}

function cmdstatCalls(infoText: string, cmdName: string): number {
  const m = infoText.match(new RegExp(`^cmdstat_${cmdName}:calls=(\\d+),`, "m"));
  return m ? Number(m[1]) : 0;
}

describe.skipIf(!VALKEY_ADDR)("Live Valkey 8.1 Lua 5.1 integration (TypeScript)", () => {
  it("verifies SHA-1, cold EVALSHA/NOSCRIPT, 0 denied writes, fractional refill, math, and CROSSSLOT parity", async () => {
    const { host, port } = parseHostPort(VALKEY_ADDR);
    const client = new BunResp2Client();
    const uh = await createUnderhook({ mode: "live" });
    await client.connect(host, port);
    try {
      expect(await client.cmd("PING")).toBe("PONG");
      await client.cmd("FLUSHDB");
      await client.cmd("SCRIPT", "FLUSH");

      // 1. SCRIPT LOAD SHA-1 matches pure-JS sha1Hex and disk files.
      for (const [filename, lua, sha] of [
        ["dual_token_bucket.lua", DUAL_TOKEN_BUCKET_LUA, DUAL_TOKEN_BUCKET_LUA_SHA],
        ["dual_token_bucket_multi.lua", DUAL_TOKEN_BUCKET_MULTI_LUA, DUAL_TOKEN_BUCKET_MULTI_LUA_SHA],
        ["dual_token_bucket_dry_run.lua", DUAL_TOKEN_BUCKET_DRY_RUN_LUA, DUAL_TOKEN_BUCKET_DRY_RUN_LUA_SHA],
      ] as const) {
        const disk = readFileSync(join(PKG_ROOT, "lua", filename), "utf8");
        expect(lua).toBe(disk);
        const valkeySha = await client.cmd("SCRIPT", "LOAD", lua);
        expect(valkeySha).toBe(sha);
        expect(valkeySha).toBe(createHash("sha1").update(disk, "utf8").digest("hex"));
      }

      // 2. Cold EVALSHA -> real Valkey NOSCRIPT -> EVAL -> warm EVALSHA for check() and checkMany().
      await client.cmd("SCRIPT", "FLUSH");
      await client.cmd("CONFIG", "RESETSTAT");
      const spec: DualBucketSpec = { long: { burst: 5, refill_per_sec: 1 }, short: { burst: 5, refill_per_sec: 5 } };
      const store = new ValkeyDualBucketStore({
        client,
        dailySecret: "ts-live-secret",
        hasher: uh,
        timeoutMs: 1_000,
      });

      const bS1 = String(await client.cmd("INFO", "commandstats"));
      const s1 = await store.check("198.51.100.1", "page", spec, 1, 10_000);
      const aS1 = String(await client.cmd("INFO", "commandstats"));
      expect(s1.allowed).toBe(true);
      expect(s1.degraded).toBe(false);
      expect(s1.remaining).toBe(4);
      expect(store.isUnavailable()).toBe(false);
      expect(cmdstatCalls(aS1, "eval") - cmdstatCalls(bS1, "eval")).toBe(1);

      const s2 = await store.check("198.51.100.1", "page", spec, 1, 10_000);
      const aS2 = String(await client.cmd("INFO", "commandstats"));
      expect(s2.allowed).toBe(true);
      expect(s2.remaining).toBe(3);
      expect(cmdstatCalls(aS2, "eval") - cmdstatCalls(aS1, "eval")).toBe(0);
      expect(cmdstatCalls(aS2, "evalsha") - cmdstatCalls(aS1, "evalsha")).toBe(1);

      const bM1 = String(await client.cmd("INFO", "commandstats"));
      const m1 = await store.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.2", tier: "page", spec },
          { namespace: "net", subject: "198.51.100.0/24", tier: "page", spec },
        ],
        1,
        10_000,
      );
      const aM1 = String(await client.cmd("INFO", "commandstats"));
      expect(m1.allowed).toBe(true);
      expect(m1.degraded).toBe(false);
      expect(m1.remaining).toBe(4);
      expect(store.isUnavailable()).toBe(false);
      expect(cmdstatCalls(aM1, "eval") - cmdstatCalls(bM1, "eval")).toBe(1);

      const m2 = await store.checkMany(
        [
          { namespace: "ip", subject: "198.51.100.2", tier: "page", spec },
          { namespace: "net", subject: "198.51.100.0/24", tier: "page", spec },
        ],
        1,
        10_000,
      );
      const aM2 = String(await client.cmd("INFO", "commandstats"));
      expect(m2.allowed).toBe(true);
      expect(m2.remaining).toBe(3);
      expect(cmdstatCalls(aM2, "eval") - cmdstatCalls(aM1, "eval")).toBe(0);
      expect(cmdstatCalls(aM2, "evalsha") - cmdstatCalls(aM1, "evalsha")).toBe(1);

      // 3. Positive control + 0 HSET / 0 EXPIRE across 50 denied calls.
      await client.cmd("CONFIG", "RESETSTAT");
      const kDeny = "uh:test:ts:deny_writes";
      const beforeAllow = String(await client.cmd("INFO", "commandstats"));
      expect(await client.evalsha(DUAL_TOKEN_BUCKET_LUA_SHA, [kDeny], [100_000, 1, 1, 0.1, 1, 0.1])).toEqual([1, 0, 0]);
      const afterAllow = String(await client.cmd("INFO", "commandstats"));
      expect(cmdstatCalls(afterAllow, "hset") - cmdstatCalls(beforeAllow, "hset")).toBe(1);
      expect(cmdstatCalls(afterAllow, "expire") - cmdstatCalls(beforeAllow, "expire")).toBe(1);

      for (let i = 0; i < 50; i += 1) {
        const d = (await client.evalsha(
          DUAL_TOKEN_BUCKET_LUA_SHA,
          [kDeny],
          [100_000 + i, 1, 1, 0.1, 1, 0.1],
        )) as number[];
        expect(d[0]).toBe(0);
      }
      const afterDenies = String(await client.cmd("INFO", "commandstats"));
      expect(cmdstatCalls(afterDenies, "hset") - cmdstatCalls(afterAllow, "hset")).toBe(0);
      expect(cmdstatCalls(afterDenies, "expire") - cmdstatCalls(afterAllow, "expire")).toBe(0);

      // 4. Zero garbage keys & zero HSET/EXPIRE on cost > burst and burst == 0.
      const kImp = "uh:test:ts:impossible";
      const kZeroBurst = "uh:test:ts:zero_burst";
      const beforeImp = String(await client.cmd("INFO", "commandstats"));
      expect(await client.evalsha(DUAL_TOKEN_BUCKET_LUA_SHA, [kImp], [100_000, 50, 10, 1, 10, 1])).toEqual([
        0, 0, 60_000,
      ]);
      expect(await client.evalsha(DUAL_TOKEN_BUCKET_LUA_SHA, [kZeroBurst], [100_000, 1, 0, 1, 10, 1])).toEqual([
        0, 0, 60_000,
      ]);
      const afterImp = String(await client.cmd("INFO", "commandstats"));
      expect(await client.cmd("EXISTS", kImp)).toBe(0);
      expect(await client.cmd("EXISTS", kZeroBurst)).toBe(0);
      expect(cmdstatCalls(afterImp, "hset") - cmdstatCalls(beforeImp, "hset")).toBe(0);
      expect(cmdstatCalls(afterImp, "expire") - cmdstatCalls(beforeImp, "expire")).toBe(0);

      // 5. Slow-bucket fractional refill non-starvation at exact boundary t = 3_598_000 ms.
      const kSlow = "uh:test:ts:slow";
      expect(await client.evalsha(DUAL_TOKEN_BUCKET_LUA_SHA, [kSlow], [0, 1, 1, 0.000278, 1, 1])).toEqual([1, 0, 0]);
      const beforePoll = String(await client.cmd("INFO", "commandstats"));
      for (let ms = 1; ms <= 1000; ms += 1) {
        const r = (await client.evalsha(DUAL_TOKEN_BUCKET_LUA_SHA, [kSlow], [ms, 1, 1, 0.000278, 1, 1])) as number[];
        expect(r[0]).toBe(0);
      }
      const afterPoll = String(await client.cmd("INFO", "commandstats"));
      expect(cmdstatCalls(afterPoll, "hset") - cmdstatCalls(beforePoll, "hset")).toBe(0);
      expect(await client.evalsha(DUAL_TOKEN_BUCKET_LUA_SHA, [kSlow], [3_598_000, 1, 1, 0.000278, 1, 1])).toEqual([
        1, 0, 0,
      ]);

      // 6. End-to-end CROSSSLOT wrapper parity vs atomic checkMany on real Valkey 8.1.
      const csWrapper: RedisEvalClient = {
        evalsha: async (sha, keys, args) => {
          if (keys.length > 1) throw new RespError("CROSSSLOT Keys in request don't hash to the same slot");
          return await client.evalsha(sha, keys, args);
        },
        eval: async (script, keys, args) => {
          if (keys.length > 1) throw new RespError("CROSSSLOT Keys in request don't hash to the same slot");
          return await client.eval(script, keys, args);
        },
      };
      const atomicStore = new ValkeyDualBucketStore({
        client,
        dailySecret: "ts-parity-atomic",
        hasher: uh,
        timeoutMs: 1_000,
      });
      const csStore = new ValkeyDualBucketStore({
        client: csWrapper,
        dailySecret: "ts-parity-crossslot",
        hasher: uh,
        timeoutMs: 1_000,
      });
      const s10: DualBucketSpec = { long: { burst: 10, refill_per_sec: 1 }, short: { burst: 10, refill_per_sec: 1 } };
      const s3: DualBucketSpec = { long: { burst: 3, refill_per_sec: 1 }, short: { burst: 10, refill_per_sec: 1 } };

      // Non-duplicate bucket-2 denial [A, B] zero-leak parity: A has tokens, B exhausted.
      for (const sec of ["ts-parity-atomic", "ts-parity-crossslot"]) {
        const ka = uh.hashBucketKey(sec, "ip", "198.51.100.9", "page");
        const kb = uh.hashBucketKey(sec, "net", "198.51.100.9/24", "page");
        await client.cmd("HSET", ka, "lt", "5.000000", "st", "5.000000", "ts", "5000");
        await client.cmd("HSET", kb, "lt", "0.000000", "st", "0.000000", "ts", "5000");
      }
      const b2Checks = [
        { namespace: "ip", subject: "198.51.100.9", tier: "page", spec: s10 },
        { namespace: "net", subject: "198.51.100.9/24", tier: "page", spec: s10 },
      ];
      const [b2A, b2C] = [await atomicStore.checkMany(b2Checks, 1, 5_000), await csStore.checkMany(b2Checks, 1, 5_000)];
      expect({ allowed: b2C.allowed, retryAfterMs: b2C.retryAfterMs, deniedIndex: b2C.deniedIndex }).toEqual({
        allowed: b2A.allowed,
        retryAfterMs: b2A.retryAfterMs,
        deniedIndex: b2A.deniedIndex,
      });
      expect(b2C.allowed).toBe(false);
      expect(b2C.deniedIndex).toBe(1);
      expect(await client.cmd("HGET", b2C.hashedKeys[0] ?? "", "lt")).toBe("5.000000");

      const identChecks = [
        { namespace: "ip", subject: "198.51.100.10", tier: "page", spec: s3 },
        { namespace: "net", subject: "198.51.100.0/24", tier: "page", spec: s10 },
        { namespace: "ip", subject: "198.51.100.10", tier: "page", spec: s3 },
      ];
      const [idA, idC] = [
        await atomicStore.checkMany(identChecks, 2, 5_000),
        await csStore.checkMany(identChecks, 2, 5_000),
      ];
      expect({ allowed: idC.allowed, retryAfterMs: idC.retryAfterMs, deniedIndex: idC.deniedIndex }).toEqual({
        allowed: idA.allowed,
        retryAfterMs: idA.retryAfterMs,
        deniedIndex: idA.deniedIndex,
      });
      expect(await client.cmd("EXISTS", idC.hashedKeys[1] ?? "")).toBe(0);

      const tfChecks = [
        { namespace: "ip", subject: "198.51.100.11", tier: "page", spec: s3 },
        { namespace: "ip", subject: "198.51.100.11", tier: "page", spec: s10 },
      ];
      const [tfA, tfC] = [await atomicStore.checkMany(tfChecks, 2, 5_000), await csStore.checkMany(tfChecks, 2, 5_000)];
      expect({ allowed: tfC.allowed, retryAfterMs: tfC.retryAfterMs, deniedIndex: tfC.deniedIndex }).toEqual({
        allowed: tfA.allowed,
        retryAfterMs: tfA.retryAfterMs,
        deniedIndex: tfA.deniedIndex,
      });
      expect(tfC.allowed).toBe(false);

      const tsChecks = [
        { namespace: "ip", subject: "198.51.100.12", tier: "page", spec: s10 },
        { namespace: "ip", subject: "198.51.100.12", tier: "page", spec: s3 },
      ];
      const [tsA, tsC] = [await atomicStore.checkMany(tsChecks, 2, 5_000), await csStore.checkMany(tsChecks, 2, 5_000)];
      expect({ allowed: tsC.allowed, remaining: tsC.remaining, deniedIndex: tsC.deniedIndex }).toEqual({
        allowed: tsA.allowed,
        remaining: tsA.remaining,
        deniedIndex: tsA.deniedIndex,
      });
      expect(tsC.allowed).toBe(true);

      // Partial-token tighter-second parity: lt=3 -> both deny idx=1, retryAfterMs=1000!
      const pKeyA = uh.hashBucketKey("ts-parity-atomic", "ip", "198.51.100.13", "page");
      const pKeyC = uh.hashBucketKey("ts-parity-crossslot", "ip", "198.51.100.13", "page");
      await client.cmd("HSET", pKeyA, "lt", "3.000000", "st", "10.000000", "ts", "6000");
      await client.cmd("HSET", pKeyC, "lt", "3.000000", "st", "10.000000", "ts", "6000");
      const pChecks = [
        { namespace: "ip", subject: "198.51.100.13", tier: "page", spec: s10 },
        { namespace: "ip", subject: "198.51.100.13", tier: "page", spec: s3 },
      ];
      const [pA, pC] = [await atomicStore.checkMany(pChecks, 2, 6_000), await csStore.checkMany(pChecks, 2, 6_000)];
      expect({ allowed: pC.allowed, retryAfterMs: pC.retryAfterMs, deniedIndex: pC.deniedIndex }).toEqual({
        allowed: pA.allowed,
        retryAfterMs: pA.retryAfterMs,
        deniedIndex: pA.deniedIndex,
      });
      expect(pC.allowed).toBe(false);
      expect(pC.retryAfterMs).toBe(1_000);
      expect(pC.deniedIndex).toBe(1);
    } finally {
      client.close();
      uh.dispose();
    }
  });
});

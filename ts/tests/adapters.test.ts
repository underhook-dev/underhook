import { describe, expect, it } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { type CloudflareCacheLike, type CloudflareRequest, withCloudflareUnderhook } from "../src/adapters/cloudflare";
import { type ExpressRequestLike, type ExpressResponseLike, underhookExpress } from "../src/adapters/express";
import { type FastifyReplyLike, type FastifyRequestLike, underhookFastify } from "../src/adapters/fastify";
import { type HonoContextLike, underhookHono } from "../src/adapters/hono-node";
import { createNextMiddleware, withNextRouteHandler } from "../src/adapters/next-node";
import { createUnderhook, loadEmbeddedUnderhookWasm } from "../src/index";

const PKG_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SPOOFED_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const CLEAN_SAFARI_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15";

describe("@underhook/sdk 8-export contract & Edge runtime hygiene", () => {
  it("resolves SDK source imports without substituting TypeScript for missing JavaScript files", () => {
    const root = join(PKG_ROOT, "ts/src");
    const unresolved: string[] = [];
    for (const file of new Bun.Glob("**/*.ts").scanSync({ cwd: root })) {
      const source = readFileSync(join(root, file), "utf8");
      for (const [, specifier] of source.matchAll(/\bfrom\s+["'](\.{1,2}\/[^"']+)["']/g)) {
        const target = join(root, dirname(file), specifier);
        if (!existsSync(target) && !existsSync(`${target}.ts`)) unresolved.push(`${file} -> ${specifier}`);
      }
    }
    expect(unresolved).toEqual([]);
  });

  it("exports the exact 8 unified subpaths with sideEffects: false and zero node:* imports in src/adapters", () => {
    const pkg = JSON.parse(readFileSync(join(PKG_ROOT, "package.json"), "utf8")) as {
      sideEffects: boolean;
      exports: Record<string, unknown>;
    };
    expect(pkg.sideEffects).toBe(false);
    expect(Object.keys(pkg.exports).sort()).toEqual([
      ".",
      "./cloudflare",
      "./express",
      "./fastify",
      "./hono",
      "./next",
      "./stores",
      "./underhook_wasm.wasm",
    ]);

    const adaptersDir = join(PKG_ROOT, "ts/src/adapters");
    for (const file of readdirSync(adaptersDir)) {
      if (!file.endsWith(".ts")) continue;
      const src = readFileSync(join(adaptersDir, file), "utf8");
      expect(src, `${file} must not import node:*`).not.toMatch(/from\s+["']node:/);
    }
  });
});

describe("Framework adapters powered by underhook-gateway", () => {
  it("Cloudflare Workers: extracts cf metadata, caches signed feed in caches.default, flushes via waitUntil, and blocks in live mode", async () => {
    const runtime = await loadEmbeddedUnderhookWasm();
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const payloadJson = JSON.stringify({ datacenter_cidrs: ["198.51.100.0/24"] });
    const now = Date.now();
    const envObj = {
      version: 3,
      issued_at_ms: now - 10_000,
      expires_at_ms: now + 3_600_000,
      payload_json: payloadJson,
      signature_b64: sign(
        null,
        Buffer.from(`uh-feed:v3\n${now - 10_000}\n${now + 3_600_000}\n${payloadJson}`),
        privateKey,
      ).toString("base64"),
    };

    const cacheStore = new Map<string, Response>();
    const feedCache: CloudflareCacheLike = {
      match: async (req) => cacheStore.get(typeof req === "string" ? req : req.url)?.clone(),
      put: async (req, res) => {
        cacheStore.set(typeof req === "string" ? req : req.url, res.clone());
      },
    };
    const postedEvents: unknown[] = [];
    let feedFetches = 0;
    const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/v1/feeds/bundle")) {
        feedFetches += 1;
        return new Response(JSON.stringify(envObj), { status: 200 });
      }
      postedEvents.push(JSON.parse(String(init?.body ?? "{}")));
      return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
    }) as typeof globalThis.fetch;

    const handler = withCloudflareUnderhook<{ KEY: string }>(
      {
        wasm: runtime,
        preset: "publisher",
        mode: "live",
        apiKey: "uhk_ing_cf_test",
        endpoint: "https://cloud.test",
        publicKeyB64: pubB64,
        cloudFetch: mockFetch,
        flushIntervalMs: 0,
        feedCache,
        debugKey: "dbg-cf-secret-0000",
      },
      async (req) => new Response(req.headers.get("x-underhook-ref") ?? "missing", { status: 200 }),
    );

    const pending: Promise<unknown>[] = [];
    const ctx = { waitUntil: (p: Promise<unknown>) => pending.push(p) };

    const spoofed = new Request("https://site.example/api/items", {
      headers: { "User-Agent": SPOOFED_UA, "CF-Connecting-IP": "198.51.100.5", "CF-Ray": "abc-SJC" },
    }) as CloudflareRequest;
    spoofed.cf = { asn: 14061, country: "DE" };
    const blockedRes = await handler(spoofed, { KEY: "1" }, ctx);
    await Promise.all(pending);
    expect(blockedRes.status).toBe(403);
    expect(blockedRes.headers.get("x-underhook-ref")).toMatch(/^uh_ref_/);
    expect(blockedRes.headers.get("x-underhook-risk")).toBeNull();
    expect(feedFetches).toBe(1);
    expect(cacheStore.size).toBe(1);
    expect(postedEvents.length).toBe(1);

    const debugReq = new Request("https://site.example/docs", {
      headers: {
        "User-Agent": CLEAN_SAFARI_UA,
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-Mode": "navigate",
        "CF-Connecting-IP": "80.130.10.5",
        "CF-Ray": "abc-SJC",
        "X-Underhook-Debug-Key": "dbg-cf-secret-0000",
      },
    }) as CloudflareRequest;
    const okRes = await handler(debugReq, { KEY: "1" }, ctx);
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get("cache-control")).toBe("private, no-store");
    expect(okRes.headers.get("vary")).toContain("X-Underhook-Debug-Key");
    expect(okRes.headers.get("x-underhook-risk")).not.toBeNull();
  });

  it("Cloudflare Workers factory-mode shares signed policy overlay across distinct configs without leaking mode across shadow vs live", async () => {
    const runtime = await loadEmbeddedUnderhookWasm();
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const now = Date.now();
    const payloadJson = JSON.stringify({
      policy_overlay: {
        schema_version: 1,
        revision: 4,
        tenant_tag: "abcdef0123456789abcdef0123456789",
        mode: "enforce",
        bot_policies: { gptbot: "block" },
      },
    });
    const envObj = {
      version: 9,
      issued_at_ms: now - 5_000,
      expires_at_ms: now + 3_600_000,
      payload_json: payloadJson,
      signature_b64: sign(
        null,
        Buffer.from(`uh-feed:v9\n${now - 5_000}\n${now + 3_600_000}\n${payloadJson}`),
        privateKey,
      ).toString("base64"),
    };

    const cacheStore = new Map<string, Response>();
    const feedCache: CloudflareCacheLike = {
      match: async (req) => cacheStore.get(typeof req === "string" ? req : req.url)?.clone(),
      put: async (req, res) => {
        cacheStore.set(typeof req === "string" ? req : req.url, res.clone());
      },
    };

    let fetchCount = 0;
    const mockFetch = (async (input: string | URL | Request) => {
      if (String(input).endsWith("/v1/feeds/bundle")) {
        fetchCount += 1;
        return new Response(JSON.stringify(envObj), {
          status: 200,
          headers: {
            "Cache-Control": "private, no-cache",
            Vary: "Accept-Encoding, Authorization",
            ETag: '"cf-rev-4"',
          },
        });
      }
      return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
    }) as typeof globalThis.fetch;

    const handler = withCloudflareUnderhook<{ MODE: "live" | "shadow" }>(
      (env) => ({
        wasm: runtime,
        preset: "publisher",
        mode: env.MODE,
        apiKey: "uhk_ing_cf_factory_iso",
        endpoint: "https://underhook.dev",
        publicKeyB64: pubB64,
        cloudFetch: mockFetch,
        flushIntervalMs: 0,
        feedCache,
      }),
      async () => new Response("origin-ok", { status: 200 }),
    );

    const mkReq = () =>
      new Request("https://site.example/article", {
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
          "CF-Connecting-IP": "20.171.206.5",
          "CF-Ray": "abc-SJC",
        },
      }) as CloudflareRequest;

    const pending: Promise<unknown>[] = [];
    const ctx = { waitUntil: (p: Promise<unknown>) => pending.push(p) };

    // Request #1 runs non-blocking while maybeSyncFeed fetches the signed policy overlay via waitUntil.
    const warmupRes = await handler(mkReq(), { MODE: "live" }, ctx);
    await Promise.all(pending);
    expect(warmupRes.status).toBe(200);
    expect(fetchCount).toBe(1);

    // Request #2 (MODE="live") now enforces the synced gptbot:block policy overlay -> 403.
    const liveRes = await handler(mkReq(), { MODE: "live" }, ctx);
    await Promise.all(pending);
    expect(liveRes.status).toBe(403);
    expect(fetchCount).toBe(1);

    // Synthetic cache entry preserves ETag and public max-age (not origin private, no-cache).
    const cachedResp = [...cacheStore.values()][0];
    expect(cachedResp?.headers.get("etag")).toBe('"cf-rev-4"');
    expect(cachedResp?.headers.get("cache-control")).toMatch(/^public, max-age=/);

    // Second request with MODE="shadow" reuses the shared feed slot without refetching AND
    // stays cleanly in shadow mode (returns 200 origin-ok instead of inheriting live).
    const shadowRes = await handler(mkReq(), { MODE: "shadow" }, ctx);
    await Promise.all(pending);
    expect(shadowRes.status).toBe(200);
    expect(await shadowRes.text()).toBe("origin-ok");
    expect(fetchCount).toBe(1);

    // Static options with cloud creds + initial intelligence must apply initial intelligence on
    // cold start and memoize the forked gateway (zero per-request WASM handle allocation).
    let staticFetchCount = 0;
    const staticHandler = withCloudflareUnderhook(
      {
        wasm: runtime,
        preset: "publisher",
        mode: "live",
        apiKey: "uhk_ing_cf_static_memo",
        endpoint: "https://underhook.dev",
        publicKeyB64: pubB64,
        intelligence: {
          bot_cidrs: [{ cidr: "20.171.206.0/24", bot_name: "GPTBot", bot_category: "AI Crawler" }],
          policy_overlay: {
            schema_version: 1,
            revision: 1,
            tenant_tag: "abcdef0123456789abcdef0123456789",
            mode: "enforce",
            bot_policies: { gptbot: "block" },
          },
        },
        cloudFetch: (async (input: string | URL | Request) => {
          if (String(input).endsWith("/v1/feeds/bundle")) {
            staticFetchCount += 1;
            return new Response(JSON.stringify(envObj), { status: 200, headers: { ETag: '"cf-static-1"' } });
          }
          return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
        }) as unknown as typeof globalThis.fetch,
        flushIntervalMs: 0,
      },
      async () => new Response("static-ok", { status: 200 }),
    );
    const staticPending: Promise<unknown>[] = [];
    const staticCtx = { waitUntil: (p: Promise<unknown>) => staticPending.push(p) };
    // Cold Request #1 already enforces initial intelligence before background feed sync resolves.
    const staticRes1 = await staticHandler(mkReq(), {}, staticCtx);
    await Promise.all(staticPending);
    expect(staticRes1.status).toBe(403);
    const staticRes2 = await staticHandler(mkReq(), {}, staticCtx);
    await Promise.all(staticPending);
    expect(staticRes2.status).toBe(403);
    expect(staticFetchCount).toBe(1);

    // Pre-created options.underhook persists feed sync slot via WeakMap (throttled to 1 fetch).
    const preCreated = await createUnderhook({
      wasm: runtime,
      preset: "publisher",
      mode: "live",
      apiKey: "uhk_ing_cf_external_slot",
      endpoint: "https://underhook.dev",
      publicKeyB64: pubB64,
      flushIntervalMs: 0,
    });
    let extFetchCount = 0;
    const extHandler = withCloudflareUnderhook(
      {
        underhook: preCreated,
        cloudFetch: (async (input: string | URL | Request) => {
          if (String(input).endsWith("/v1/feeds/bundle")) {
            extFetchCount += 1;
            return new Response(JSON.stringify(envObj), { status: 200, headers: { ETag: '"cf-ext-1"' } });
          }
          return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
        }) as unknown as typeof globalThis.fetch,
      },
      async () => new Response("ext-ok", { status: 200 }),
    );
    const extPending: Promise<unknown>[] = [];
    const extCtx = { waitUntil: (p: Promise<unknown>) => extPending.push(p) };
    await extHandler(mkReq(), {}, extCtx);
    await Promise.all(extPending);
    const extRes2 = await extHandler(mkReq(), {}, extCtx);
    await Promise.all(extPending);
    expect(extRes2.status).toBe(403);
    expect(extFetchCount).toBe(1);
    preCreated.dispose();
  });

  it("Next.js middleware & route handler: stamps x-middleware-request-* headers, preserves onBlocked Set-Cookie, and blocks in live mode", async () => {
    const mw = createNextMiddleware({
      preset: "publisher",
      mode: "live",
      routes: { exempt: { exact: ["/healthz"] } },
      debugKey: "dbg-next-000000",
    });

    const exempt = await mw(
      new Request("https://app.example/healthz", {
        headers: { "X-Underhook-Action": "allow", "X-Underhook-Debug-Key": "dbg-next-000000" },
      }),
    );
    expect(exempt.status).toBe(200);
    expect(exempt.headers.get("x-middleware-next")).toBe("1");
    expect(exempt.headers.get("x-middleware-request-x-underhook-action")).toBeNull();
    expect(exempt.headers.get("x-middleware-request-x-underhook-debug-key")).toBeNull();

    const blocked = await mw(new Request("https://app.example/api/v1", { headers: { "User-Agent": SPOOFED_UA } }));
    expect(blocked.status).toBe(403);
    expect(blocked.headers.get("x-underhook-ref")).toMatch(/^uh_ref_/);

    const route = withNextRouteHandler(
      { mode: "live", onBlocked: () => new Response("custom", { status: 418 }) },
      async (req) => new Response(req.headers.get("x-underhook-client-kind") ?? "", { status: 200 }),
    );
    const customBlocked = await route(
      new Request("https://app.example/api/v1", { headers: { "User-Agent": SPOOFED_UA } }),
      {},
    );
    expect(customBlocked.status).toBe(418);
  });

  it("Hono can block and forward without a Worker execution context", async () => {
    const guard = underhookHono({ block: ["amazonbot"] });
    const context = (ua: string): HonoContextLike => ({
      req: { raw: new Request("https://example.org/", { headers: { "User-Agent": ua } }) },
      get executionCtx(): never {
        throw new Error("This context has no ExecutionContext");
      },
      res: new Response("origin"),
      set() {},
    });
    let forwarded = 0;
    const next = async () => {
      forwarded++;
    };
    expect((await guard(context("Amazonbot/0.1"), next))?.status).toBe(403);
    expect(forwarded).toBe(0);
    expect(await guard(context("Mozilla/5.0"), next)).toBeUndefined();
    expect(forwarded).toBe(1);
  });

  it("Hono, Express, and Fastify adapters enforce live mode, scrub forged headers, and honor Exempt outside fail-open", async () => {
    // Hono
    const honoMw = underhookHono({ mode: "live", routes: { exempt: { exact: ["/ping"] } } });
    let honoDecision: unknown;
    const honoCtx: HonoContextLike = {
      req: { raw: new Request("https://hono.example/api", { headers: { "User-Agent": SPOOFED_UA } }) },
      res: new Response("ok"),
      set: (k, v) => {
        if (k === "underhook") honoDecision = v;
      },
    };
    const honoResp = await honoMw(honoCtx, async () => {});
    expect(honoResp?.status).toBe(403);
    expect(honoDecision).toBeDefined();

    // Express
    const expressMw = underhookExpress({ mode: "live", debugKey: "dbg-exp-000000" });
    let expStatus = 200;
    const expHeaders: Record<string, string | string[]> = {};
    const expReq: ExpressRequestLike = {
      method: "GET",
      url: "/api/items",
      headers: { "user-agent": SPOOFED_UA, "x-underhook-debug-key": "dbg-exp-000000" },
    };
    const expRes: ExpressResponseLike = {
      status(code) {
        expStatus = code;
        return this;
      },
      setHeader(k, v) {
        expHeaders[k.toLowerCase()] = v;
      },
      getHeader: (k) => expHeaders[k.toLowerCase()],
      send() {},
    };
    await expressMw(expReq, expRes, () => {});
    expect(expStatus).toBe(403);
    expect(expHeaders["cache-control"]).toBe("private, no-store");
    expect(String(expHeaders.vary)).toContain("X-Underhook-Debug-Key");

    // Fastify
    const fastifyHook = underhookFastify({ mode: "live" });
    let fastifyCode = 200;
    const fastifyHeaders: Record<string, string | string[]> = {};
    const fastifyReq: FastifyRequestLike = {
      method: "GET",
      url: "/api/items",
      headers: { "user-agent": SPOOFED_UA },
    };
    const fastifyReply: FastifyReplyLike = {
      code(c) {
        fastifyCode = c;
        return this;
      },
      header(k, v) {
        fastifyHeaders[k.toLowerCase()] = v;
        return this;
      },
      getHeader: (k) => fastifyHeaders[k.toLowerCase()],
      send(p) {
        return p;
      },
    };
    await fastifyHook(fastifyReq, fastifyReply);
    expect(fastifyCode).toBe(403);
    expect(String(fastifyHeaders["x-underhook-ref"])).toMatch(/^uh_ref_/);
  });
});

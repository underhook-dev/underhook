import { describe, expect, it } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type CloudflareCacheLike, type CloudflareRequest, withCloudflareUnderhook } from "../src/adapters/cloudflare";
import { CORE_VERSION, compareSemver, parseSemver, SDK_NAME, SDK_VERSION } from "../src/cloud-meta";
import { buildRawHttpRequestFromWeb, createUnderhook, loadEmbeddedUnderhookWasm } from "../src/index";

describe("Underhook thin Cloud client (Ed25519 feed sync & telemetry flush)", () => {
  it("operates offline as a clean no-op without apiKey", async () => {
    const uh = await createUnderhook({ mode: "shadow" });
    try {
      expect(await uh.syncFeed()).toEqual({ ok: true, skipped: true });
      expect(await uh.flush()).toEqual({ ok: true, sent: 0, skipped: true });
    } finally {
      uh.dispose();
    }
  });

  it("verifies Ed25519 signed feed, rejects tampered signatures, and flushes prefix_only telemetry without client_ip", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const now = Date.now();
    const payloadJson = JSON.stringify({ datacenter_cidrs: ["203.0.113.0/24"] });
    const validEnv = {
      version: 5,
      issued_at_ms: now - 5_000,
      expires_at_ms: now + 3_600_000,
      payload_json: payloadJson,
      signature_b64: sign(
        null,
        Buffer.from(`uh-feed:v5\n${now - 5_000}\n${now + 3_600_000}\n${payloadJson}`),
        privateKey,
      ).toString("base64"),
    };

    const posted: Array<{ events: Array<Record<string, unknown>> }> = [];
    const uh = await createUnderhook({
      mode: "shadow",
      site: "docs.example.com",
      privacyMode: "prefix_only",
      trust_edge_headers: true,
      edge_provider: "cloudflare",
      apiKey: "uhk_ing_test_000",
      endpoint: "https://cloud.example",
      publicKeyB64: pubB64,
      flushIntervalMs: 0,
      cloudFetch: (async (input: string | URL | Request, init?: RequestInit) => {
        if (String(input).endsWith("/v1/feeds/bundle")) {
          return new Response(JSON.stringify(validEnv), { status: 200 });
        }
        posted.push(JSON.parse(String(init?.body ?? "{}")) as { events: Array<Record<string, unknown>> });
        return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
      }) as typeof globalThis.fetch,
    });

    try {
      const synced = await uh.syncFeed();
      expect(synced).toEqual({ ok: true, skipped: false, version: 5 });

      const tampered = uh.loadSignedFeed({ ...validEnv, payload_json: "{}" }, pubB64, now);
      expect(tampered.ok).toBe(false);

      const action = uh.handleRequest(
        buildRawHttpRequestFromWeb(
          new Request("https://docs.example.com/guide", {
            headers: {
              "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
              "Sec-Fetch-Site": "none",
              "Sec-Fetch-Mode": "navigate",
              "CF-Connecting-IP": "203.0.113.42",
              "CF-Ray": "abc-SJC",
            },
          }),
        ),
      );
      expect(action.action).toBe("forward");
      if (action.action === "forward" && action.telemetry_event) {
        action.telemetry_event.status = 200;
        uh.recordTelemetry(action.telemetry_event);
      }
      expect(uh.pendingTelemetryCount()).toBe(1);
      const flushed = await uh.flush();
      expect(flushed).toMatchObject({ ok: true, sent: 1 });
      expect(posted).toHaveLength(1);
      expect(posted[0]?.events[0]?.client_ip).toBeUndefined();
      expect(posted[0]?.events[0]?.network_bucket).toBe("203.0.113.0/24");
      expect(posted[0]?.events[0]?.source).toBe("sdk");
      expect(posted[0]?.events[0]?.site).toBe("docs.example.com");
      expect(posted[0]?.events[0]?.user_agent).toContain("Safari");
    } finally {
      uh.dispose();
    }
  });

  it("revalidates feed ETags with 304, rejects cold-start 304, shares feedState across fork, and applies/clears signed policy overlays", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const tenantTag = "0123456789abcdef0123456789abcdef";
    const now = Date.now();

    const makeEnvelope = (version: number, revision: number, policies: Record<string, string>) => {
      const payloadJson = JSON.stringify({
        policy_overlay: {
          schema_version: 1,
          revision,
          tenant_tag: tenantTag,
          mode: "enforce",
          bot_policies: policies,
        },
      });
      const issued = now - 2_000 + version * 100;
      const expires = now + 3_600_000;
      return {
        version,
        issued_at_ms: issued,
        expires_at_ms: expires,
        payload_json: payloadJson,
        signature_b64: sign(
          null,
          Buffer.from(`uh-feed:v${version}\n${issued}\n${expires}\n${payloadJson}`),
          privateKey,
        ).toString("base64"),
      };
    };

    const rev1 = makeEnvelope(10, 1, { gptbot: "block" });
    const rev2 = makeEnvelope(11, 2, {});

    // 1. Cold-start unexpected 304 without prior loaded bundle must fail closed.
    const coldUh = await createUnderhook({
      mode: "live",
      apiKey: "uhk_ing_cold_304",
      endpoint: "https://underhook.dev",
      publicKeyB64: pubB64,
      flushIntervalMs: 0,
      cloudFetch: (async () => new Response(null, { status: 304 })) as unknown as typeof globalThis.fetch,
    });
    try {
      const coldRes = await coldUh.syncFeed();
      expect(coldRes.ok).toBe(false);
    } finally {
      coldUh.dispose();
    }

    // 2. Normal 200 -> 304 revalidation -> 200 rev2 clear, shared across fork().
    let stage = 0;
    const seenIfNoneMatch: Array<string | null> = [];
    const uh = await createUnderhook({
      mode: "live",
      apiKey: "uhk_ing_overlay_sync",
      endpoint: "https://underhook.dev",
      publicKeyB64: pubB64,
      flushIntervalMs: 0,
      cloudFetch: (async (_input: string | URL | Request, init?: RequestInit) => {
        const hdrs = new Headers(init?.headers);
        seenIfNoneMatch.push(hdrs.get("if-none-match"));
        // The sync is the only sign of life an install without telemetry gives.
        expect(hdrs.get("x-underhook-mode")).toBe("live");
        stage += 1;
        if (stage === 1) {
          return new Response(JSON.stringify(rev1), {
            status: 200,
            headers: { ETag: '"etag-rev-1"' },
          });
        }
        if (stage === 2) {
          return new Response(null, {
            status: 304,
            headers: { ETag: '"etag-rev-1"' },
          });
        }
        return new Response(JSON.stringify(rev2), {
          status: 200,
          headers: { ETag: '"etag-rev-2"' },
        });
      }) as typeof globalThis.fetch,
    });
    const forked = uh.fork({ site: "docs.example" });
    try {
      const s1 = await uh.syncFeed();
      expect(s1).toEqual({ ok: true, skipped: false, version: 10, policyRevision: 1 });
      expect(seenIfNoneMatch[0]).toBeNull();

      // Fork shares the same loaded WASM engine & policy overlay immediately.
      const gptReq = () =>
        buildRawHttpRequestFromWeb(
          new Request("https://docs.example/page", {
            headers: {
              "User-Agent": "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
            },
          }),
        );
      const blocked = forked.handleRequest(gptReq());
      expect(blocked.action).toBe("respond");
      if (blocked.action === "respond") {
        expect(blocked.decision?.reasons).toContain("policy_remote_bot_block");
      }

      // Second sync from the fork sends If-None-Match from shared feedState and handles 304.
      const s2 = await forked.syncFeed();
      expect(s2).toEqual({
        ok: true,
        skipped: false,
        notModified: true,
        version: 10,
        policyRevision: 1,
      });
      expect(seenIfNoneMatch[1]).toBe('"etag-rev-1"');

      // Third sync pulls rev2 with empty bot_policies -> clears gptbot block cleanly.
      const s3 = await uh.syncFeed();
      expect(s3).toEqual({ ok: true, skipped: false, version: 11, policyRevision: 2 });
      expect(seenIfNoneMatch[2]).toBe('"etag-rev-1"');

      const cleared = forked.handleRequest(gptReq());
      expect(cleared.action).toBe("forward");
      if (cleared.action === "forward") {
        expect(cleared.decision.reasons).not.toContain("policy_remote_bot_block");
      }

      // Direct loadIntelligence clears ETag so subsequent syncFeed does not send stale If-None-Match.
      uh.loadIntelligence({});
      stage = 0;
      await uh.syncFeed();
      expect(seenIfNoneMatch[3]).toBeNull();
    } finally {
      uh.dispose();
    }
  });

  it("matches package.json version, parses SemVer 2.0.0 strictly, and blocks raw-JSON public_keys injection", async () => {
    const pkgPath = join(fileURLToPath(new URL("../..", import.meta.url)), "package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { version: string };
    expect(SDK_VERSION).toBe(pkg.version);

    const v01 = parseSemver("0.1.0");
    const v02 = parseSemver("v0.2.0+build.123");
    const v02Rc = parseSemver("0.2.0-rc.1");
    const v02Rc10 = parseSemver("0.2.0-rc.10");
    expect(v01?.canonical).toBe("0.1.0");
    expect(v02?.canonical).toBe("0.2.0");
    expect(v02Rc?.canonical).toBe("0.2.0-rc.1");
    expect(v01 && v02 ? compareSemver(v01, v02) : 0).toBe(-1);
    expect(v02Rc && v02 ? compareSemver(v02Rc, v02) : 0).toBe(-1);
    expect(v02Rc && v02Rc10 ? compareSemver(v02Rc, v02Rc10) : 0).toBe(-1);
    expect(parseSemver("0.2.0-rc..1")).toBeNull();
    expect(parseSemver("0.2.0+bad\r\n")).toBeNull();
    expect(parseSemver("1.2")).toBeNull();

    // Key-injection regression: untrusted raw string containing ,"public_keys":{...} must NEVER inject a keyring.
    const attacker = generateKeyPairSync("ed25519");
    const trusted = generateKeyPairSync("ed25519");
    const attackerPub = attacker.publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const trustedPub = trusted.publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const now = Date.now();
    const payloadJson = JSON.stringify({ datacenter_cidrs: ["203.0.113.0/24"] });
    const forgedSig = sign(
      null,
      Buffer.from(`uh-feed:v7\n${now - 1000}\n${now + 60_000}\n${payloadJson}`),
      attacker.privateKey,
    ).toString("base64");
    const forgedEnv = JSON.stringify({
      version: 7,
      key_id: "uhk_evil",
      issued_at_ms: now - 1000,
      expires_at_ms: now + 60_000,
      payload_json: payloadJson,
      signature_b64: forgedSig,
    });
    const injectionPayload = `${forgedEnv},"public_keys":{"uhk_evil":${JSON.stringify(attackerPub)}}`;
    const uh = await createUnderhook({ mode: "shadow", flushIntervalMs: 0 });
    try {
      const injected = uh.loadSignedFeed(injectionPayload, trustedPub, now);
      expect(injected.ok).toBe(false);
      // Explicit null/empty keyring never falls back to single key.
      const emptyRing = uh.loadSignedFeedWithKeyring(forgedEnv, {}, now);
      expect(emptyRing.ok).toBe(false);
      expect(emptyRing.error).toBe("InvalidPublicKey");
    } finally {
      uh.dispose();
    }
  });

  it("enforces zero-egress on unset/whitespace apiKey and Feed-Only Mode via telemetry: false or UNDERHOOK_TELEMETRY=0", async () => {
    let fetchCalls = 0;
    const spyFetch = (async () => {
      fetchCalls += 1;
      return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
    }) as unknown as typeof globalThis.fetch;

    const offline = await createUnderhook({
      mode: "shadow",
      apiKey: "   ",
      endpoint: "https://cloud.example",
      cloudFetch: spyFetch,
    });
    try {
      expect(offline.isTelemetryEnabled).toBe(false);
      const action = offline.handleRequest(
        buildRawHttpRequestFromWeb(new Request("https://site.example/", { headers: { "User-Agent": "curl/8.5" } })),
      );
      if (action.action === "forward" && action.telemetry_event) {
        offline.recordTelemetry(action.telemetry_event);
      }
      expect(offline.pendingTelemetryCount()).toBe(0);
      expect(await offline.syncFeed()).toEqual({ ok: true, skipped: true });
      expect(await offline.flush()).toEqual({ ok: true, sent: 0, skipped: true });
      expect(fetchCalls).toBe(0);
    } finally {
      offline.dispose();
    }

    // Feed-Only Mode with telemetry: false: syncFeed succeeds with wire headers & keyring, flush sends 0 POSTs.
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const now = Date.now();
    const payloadJson = JSON.stringify({ datacenter_cidrs: ["198.51.100.0/24"] });
    const v2Env = {
      schema_version: 2,
      key_id: "uhk_rot_2",
      version: 22,
      issued_at_ms: now - 1000,
      expires_at_ms: now + 3_600_000,
      payload_json: payloadJson,
      signature_b64: sign(
        null,
        Buffer.from(`uh-feed:s2\nuhk_rot_2\nv22\n${now - 1000}\n${now + 3_600_000}\n${payloadJson}`),
        privateKey,
      ).toString("base64"),
    };

    const requests: Array<{ url: string; method: string; headers: Headers }> = [];
    const feedOnly = await createUnderhook({
      mode: "shadow",
      apiKey: "uhk_ing_feed_only",
      feedEndpoint: "https://feeds.custom.example/v1/feeds/v1/bundle.json",
      ingestEndpoint: "https://ingest.custom.example/v1/events",
      publicKeys: { uhk_rot_2: pubB64 },
      telemetry: false,
      cloudFetch: (async (input: string | URL | Request, init?: RequestInit) => {
        requests.push({ url: String(input), method: init?.method ?? "GET", headers: new Headers(init?.headers) });
        return new Response(JSON.stringify(v2Env), {
          status: 200,
          headers: {
            "X-Underhook-Min-Sdk": "0.9.0",
            Deprecation: "true",
          },
        });
      }) as typeof globalThis.fetch,
    });
    const warns: string[] = [];
    const origWarn = console.warn;
    console.warn = (...args: unknown[]) => {
      warns.push(args.map(String).join(" "));
    };
    try {
      expect(feedOnly.isTelemetryEnabled).toBe(false);
      const action = feedOnly.handleRequest(
        buildRawHttpRequestFromWeb(new Request("https://site.example/doc", { headers: { "User-Agent": "curl/8.5" } })),
      );
      if (action.action === "forward" && action.telemetry_event) {
        feedOnly.recordTelemetry(action.telemetry_event);
      }
      expect(feedOnly.pendingTelemetryCount()).toBe(0);
      expect(await feedOnly.flush()).toEqual({ ok: true, sent: 0, skipped: true });

      const sync1 = await feedOnly.syncFeed();
      expect(sync1).toEqual({ ok: true, skipped: false, version: 22, keyId: "uhk_rot_2" });
      await feedOnly.syncFeed();

      expect(requests).toHaveLength(2);
      expect(requests[0]?.url).toBe("https://feeds.custom.example/v1/feeds/v1/bundle.json");
      expect(requests[0]?.headers.get("x-underhook-protocol")).toBe("1");
      expect(requests[0]?.headers.get("x-underhook-sdk")).toBe(`${SDK_NAME}/${SDK_VERSION}`);
      expect(requests[0]?.headers.get("user-agent")).toContain(`${SDK_NAME}/${SDK_VERSION}`);
      // Independent once-per-client warnings for X-Underhook-Min-Sdk and Deprecation.
      expect(warns.filter((w) => w.includes("0.9.0"))).toHaveLength(1);
      expect(warns.filter((w) => w.toLowerCase().includes("deprecation"))).toHaveLength(1);
    } finally {
      console.warn = origWarn;
      feedOnly.dispose();
    }

    // UNDERHOOK_TELEMETRY=0 env opt-out (and explicit telemetry: true override).
    const prevTel = process.env.UNDERHOOK_TELEMETRY;
    const prevFeed = process.env.UNDERHOOK_FEED_URL;
    const prevIngest = process.env.UNDERHOOK_INGEST_URL;
    process.env.UNDERHOOK_TELEMETRY = "0";
    process.env.UNDERHOOK_FEED_URL = "https://env-feeds.example/bundle.json";
    process.env.UNDERHOOK_INGEST_URL = "https://env-ingest.example/events";
    try {
      const envOptOut = await createUnderhook({ mode: "shadow", apiKey: "uhk_ing_env_opt_out", flushIntervalMs: 0 });
      expect(envOptOut.isTelemetryEnabled).toBe(false);
      envOptOut.dispose();

      const postedUrls: string[] = [];
      const postedBodies: Array<Record<string, unknown>> = [];
      const explicitOn = await createUnderhook({
        mode: "shadow",
        apiKey: "uhk_ing_env_override",
        telemetry: true,
        flushIntervalMs: 0,
        cloudFetch: (async (input: string | URL | Request, init?: RequestInit) => {
          postedUrls.push(String(input));
          postedBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
          return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
        }) as typeof globalThis.fetch,
      });
      try {
        expect(explicitOn.isTelemetryEnabled).toBe(true);
        const a = explicitOn.handleRequest(
          buildRawHttpRequestFromWeb(new Request("https://site.example/p", { headers: { "User-Agent": "curl/8.5" } })),
        );
        if (a.action === "forward" && a.telemetry_event) explicitOn.recordTelemetry(a.telemetry_event);
        await explicitOn.flush();
        expect(postedUrls).toEqual(["https://env-ingest.example/events"]);
        expect(postedBodies[0]?.sdk).toMatchObject({
          name: SDK_NAME,
          version: SDK_VERSION,
          core_version: CORE_VERSION,
          protocol_version: 1,
          privacy_mode: "standard",
        });
      } finally {
        explicitOn.dispose();
      }
    } finally {
      if (prevTel === undefined) delete process.env.UNDERHOOK_TELEMETRY;
      else process.env.UNDERHOOK_TELEMETRY = prevTel;
      if (prevFeed === undefined) delete process.env.UNDERHOOK_FEED_URL;
      else process.env.UNDERHOOK_FEED_URL = prevFeed;
      if (prevIngest === undefined) delete process.env.UNDERHOOK_INGEST_URL;
      else process.env.UNDERHOOK_INGEST_URL = prevIngest;
    }
  });

  it("isolates fork() privacyMode, ingest sink, and Cloudflare caches.default per apiKey + fails open on disposed external underhook", async () => {
    const parentPosts: Array<{
      url: string;
      body: { sdk: { privacy_mode: string }; events: Array<Record<string, unknown>> };
    }> = [];
    const childPosts: Array<{
      url: string;
      body: { sdk: { privacy_mode: string }; events: Array<Record<string, unknown>> };
    }> = [];

    const parent = await createUnderhook({
      mode: "shadow",
      apiKey: "uhk_ing_parent",
      endpoint: "https://parent.example",
      privacyMode: "standard",
      flushIntervalMs: 0,
      cloudFetch: (async (input: string | URL | Request, init?: RequestInit) => {
        parentPosts.push({ url: String(input), body: JSON.parse(String(init?.body ?? "{}")) });
        return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
      }) as typeof globalThis.fetch,
    });
    const childPrefix = parent.fork({
      privacyMode: "prefix_only",
      endpoint: "https://child.example",
      cloudFetch: (async (input: string | URL | Request, init?: RequestInit) => {
        childPosts.push({ url: String(input), body: JSON.parse(String(init?.body ?? "{}")) });
        return new Response(JSON.stringify({ accepted: 1 }), { status: 202 });
      }) as typeof globalThis.fetch,
    });
    const childDisabled = parent.fork({ apiKey: "" });
    try {
      expect(childDisabled.isTelemetryEnabled).toBe(false);
      const req = buildRawHttpRequestFromWeb(
        new Request("https://site.example/test", {
          headers: { "User-Agent": "curl/8.5", "X-Forwarded-For": "203.0.113.9" },
        }),
      );
      const aChild = childPrefix.handleRequest(req);
      if (aChild.action === "forward" && aChild.telemetry_event) childPrefix.recordTelemetry(aChild.telemetry_event);
      expect(parent.pendingTelemetryCount()).toBe(0);
      expect(childPrefix.pendingTelemetryCount()).toBe(1);
      await childPrefix.flush();
      expect(parentPosts).toHaveLength(0);
      expect(childPosts).toHaveLength(1);
      expect(childPosts[0]?.url).toBe("https://child.example/v1/events");
      expect(childPosts[0]?.body.sdk.privacy_mode).toBe("prefix_only");
    } finally {
      childDisabled.dispose();
      childPrefix.dispose();
      parent.dispose();
    }

    // Cloudflare Workers: caches.default keys isolate distinct apiKeys on the same feedEndpoint,
    // and disposed external options.underhook with overrides fails open cleanly.
    const wasm = await loadEmbeddedUnderhookWasm();
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
    const now = Date.now();
    const makeSigned = (ver: number) => {
      const payloadJson = JSON.stringify({ datacenter_cidrs: ["198.51.100.0/24"] });
      return JSON.stringify({
        version: ver,
        issued_at_ms: now - 1000,
        expires_at_ms: now + 3_600_000,
        payload_json: payloadJson,
        signature_b64: sign(
          null,
          Buffer.from(`uh-feed:v${ver}\n${now - 1000}\n${now + 3_600_000}\n${payloadJson}`),
          privateKey,
        ).toString("base64"),
      });
    };

    const cacheStore = new Map<string, Response>();
    const feedCache: CloudflareCacheLike = {
      match: async (req) => cacheStore.get(typeof req === "string" ? req : req.url)?.clone(),
      put: async (req, res) => {
        cacheStore.set(typeof req === "string" ? req : req.url, res.clone());
      },
    };
    const cfHandler = withCloudflareUnderhook<{ KEY: string }>(
      (env) => ({
        wasm,
        mode: "shadow",
        apiKey: env.KEY,
        feedEndpoint: "https://feeds.shared.example/v1/feeds/v1/bundle.json",
        publicKeyB64: pubB64,
        telemetry: false,
        feedCache,
        cloudFetch: (async () =>
          new Response(makeSigned(env.KEY === "uhk_tenant_a" ? 1 : 2), {
            status: 200,
          })) as unknown as typeof globalThis.fetch,
      }),
      async () => new Response("ok", { status: 200 }),
    );
    const pending: Promise<unknown>[] = [];
    const ctx = { waitUntil: (p: Promise<unknown>) => pending.push(p) };
    await cfHandler(new Request("https://a.example/") as CloudflareRequest, { KEY: "uhk_tenant_a" }, ctx);
    await cfHandler(new Request("https://b.example/") as CloudflareRequest, { KEY: "uhk_tenant_b" }, ctx);
    await Promise.all(pending);
    expect(cacheStore.size).toBe(2);

    // Disposed parent underhook passed with overrides fails open cleanly (never crashes Worker).
    const disposedParent = await createUnderhook({ wasm, mode: "live", flushIntervalMs: 0 });
    disposedParent.dispose();
    const errors: unknown[] = [];
    const failOpenHandler = withCloudflareUnderhook(
      {
        underhook: disposedParent,
        site: "override.example",
        onError: (err) => errors.push(err),
      },
      async () => new Response("failed-open", { status: 200 }),
    );
    const foRes = await failOpenHandler(new Request("https://override.example/") as CloudflareRequest, {}, ctx);
    expect(foRes.status).toBe(200);
    expect(await foRes.text()).toBe("failed-open");
    expect(errors.length).toBeGreaterThan(0);
  });

  it("relays /_uh/c and /_uh/t with X-Underhook-Host, X-Underhook-Ref on errors, and no-store headers", async () => {
    const wasm = await loadEmbeddedUnderhookWasm();
    const seen: Array<{ url: string; headers: Record<string, string> }> = [];
    const cloudFetch = async function (this: unknown, input: string | URL | Request, init?: RequestInit) {
      // Cloudflare Workers throws TypeError("Illegal invocation") when fetch is invoked as a method on a non-global object.
      if (this !== undefined && this !== globalThis) {
        throw new TypeError("Illegal invocation");
      }
      const headers = Object.fromEntries(new Headers(init?.headers).entries());
      seen.push({ url: String(input), headers });
      if (String(input).endsWith("/v1/sensor/c")) {
        return new Response(JSON.stringify({ c: "chal-1", cid: "cid-1", d: 8, exp: 1999999999 }), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { n?: string };
      if (parsed.n === "reject-me") {
        return new Response(JSON.stringify({ error: "verification_failed" }), {
          status: 403,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        });
      }
      return new Response(JSON.stringify({ request_token: "uh_rt2.aaa.bbb", expires_at: 1999999999, max_age_s: 900 }), {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      });
    } as unknown as typeof globalThis.fetch;

    const handler = withCloudflareUnderhook(
      {
        wasm,
        mode: "shadow",
        apiKey: "uhk_test_sensor",
        endpoint: "https://underhook.test",
        telemetry: false,
        first_party: { serve_endpoints: true },
        cloudFetch,
      },
      async () => new Response("origin", { status: 200 }),
    );
    const ctx = { waitUntil: (_p: Promise<unknown>) => {} };
    const ua = "Mozilla/5.0 Chrome/145.0.0.0";

    const cResp = await handler(
      new Request("https://app.example.com/_uh/c", {
        headers: { Host: "app.example.com", "User-Agent": ua, "CF-Connecting-IP": "198.51.100.42" },
      }) as CloudflareRequest,
      {},
      ctx,
    );
    expect(cResp.status).toBe(200);
    expect(seen[0]?.headers["x-underhook-host"]).toBe("app.example.com");
    expect(seen[0]?.headers["x-underhook-visitor-ua"]).toBe(ua);

    const tOk = await handler(
      new Request("https://app.example.com/_uh/t", {
        method: "POST",
        headers: {
          Host: "app.example.com",
          Origin: "https://app.example.com",
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "User-Agent": ua,
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({ c: "chal-1", n: "nonce-ok", e: "enc", p: { tz: "UTC" } }),
      }) as CloudflareRequest,
      {},
      ctx,
    );
    expect(tOk.status).toBe(200);
    expect(tOk.headers.get("set-cookie")).toContain("__uh_rt=uh_rt2.aaa.bbb");
    expect(seen[1]?.headers["x-underhook-host"]).toBe("app.example.com");

    const t403 = await handler(
      new Request("https://app.example.com/_uh/t", {
        method: "POST",
        headers: {
          Host: "app.example.com",
          Origin: "https://app.example.com",
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "User-Agent": ua,
        },
        body: JSON.stringify({ c: "chal-1", n: "reject-me", e: "enc", p: {} }),
      }) as CloudflareRequest,
      {},
      ctx,
    );
    expect(t403.status).toBe(403);
    expect(t403.headers.get("set-cookie")).toBeNull();
    expect(t403.headers.get("x-underhook-ref")).toMatch(/^uh_ref_/);
    expect(t403.headers.get("cache-control")).toContain("no-store");

    const t413 = await handler(
      new Request("https://app.example.com/_uh/t", {
        method: "POST",
        headers: {
          Host: "app.example.com",
          Origin: "https://app.example.com",
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/json",
          "User-Agent": ua,
        },
        body: "x".repeat(9_000),
      }) as CloudflareRequest,
      {},
      ctx,
    );
    expect(t413.status).toBe(413);
    expect(t413.headers.get("cache-control")).toContain("no-store");

    const noCloudHandler = withCloudflareUnderhook(
      { wasm, mode: "shadow", telemetry: false, first_party: { serve_endpoints: true } },
      async () => new Response("origin", { status: 200 }),
    );
    const c503 = await noCloudHandler(
      new Request("https://app.example.com/_uh/c", {
        headers: { Host: "app.example.com", "User-Agent": ua },
      }) as CloudflareRequest,
      {},
      ctx,
    );
    expect(c503.status).toBe(503);
    expect(c503.headers.get("x-underhook-ref")).toMatch(/^uh_ref_/);
    expect(c503.headers.get("cache-control")).toContain("no-store");
  });
});

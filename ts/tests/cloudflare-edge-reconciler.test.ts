import { describe, expect, it } from "bun:test";
import {
  type CloudflareExecutionContext,
  type CloudflareRequest,
  computeJitteredTtlMs,
  createCloudflareEdgeProxy,
  matchesPathPrefix,
  matchesStaticBypassPrefix,
  maybeInjectSensorScript,
  preVerifySignedFeedWebCrypto,
  scrubUnderhookRequestHeaders,
  withCloudflareUnderhook,
} from "../src/adapters/cloudflare";
import { loadEmbeddedUnderhookWasm } from "../src/index";
import type { SignedFeedEnvelope } from "../src/types";

function makeCtx(): {
  ctx: CloudflareExecutionContext;
  passThroughCalls: number;
  waitUntilPromises: Promise<unknown>[];
} {
  const state = {
    passThroughCalls: 0,
    waitUntilPromises: [] as Promise<unknown>[],
    ctx: {} as CloudflareExecutionContext,
  };
  state.ctx = {
    passThroughOnException() {
      state.passThroughCalls += 1;
    },
    waitUntil(p) {
      state.waitUntilPromises.push(p);
    },
  };
  return state;
}

describe("Cloudflare edge reconciler hardening", () => {
  it("prefix-only static bypass allows configured GET/HEAD prefixes and fails closed on traversal/POST/extensions", () => {
    const prefixes = ["/_next/static/", "/assets", "/favicon.ico"];

    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/_next/static/chunk.js"), prefixes)).toBe(
      true,
    );
    expect(
      matchesStaticBypassPrefix(new Request("https://docs.example.com/assets/logo.png", { method: "HEAD" }), prefixes),
    ).toBe(true);
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/favicon.ico"), prefixes)).toBe(true);

    // POST must NEVER bypass
    expect(
      matchesStaticBypassPrefix(new Request("https://docs.example.com/assets/upload", { method: "POST" }), prefixes),
    ).toBe(false);
    // Extension tricks must NEVER bypass
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/api/export.css"), prefixes)).toBe(false);
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/api/users/.png"), prefixes)).toBe(false);
    // Traversal / dot-segments / malformed percent-encoding must fail closed
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/_next/static/../admin"), prefixes)).toBe(
      false,
    );
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/_next/static/%2e%2e/admin"), prefixes)).toBe(
      false,
    );
    expect(
      matchesStaticBypassPrefix(new Request("https://docs.example.com/_next/static/%252e%252e/admin"), prefixes),
    ).toBe(false);
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/assets%2fsecret"), prefixes)).toBe(false);
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/assets/..;/admin"), prefixes)).toBe(false);
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com?x=/assets/foo"), prefixes)).toBe(false);
    expect(matchesStaticBypassPrefix(new Request("https://docs.example.com/assets-private/key"), prefixes)).toBe(false);

    // Boundary-safe path prefix helper for host API tiering
    expect(matchesPathPrefix("https://docs.example.com/api/v1", ["/api"])).toBe(true);
    expect(matchesPathPrefix("https://docs.example.com/public/../api/v1", ["/api"])).toBe(true);
    expect(matchesPathPrefix("https://docs.example.com/api-docs", ["/api"])).toBe(false);
  });

  it("computes jittered refresh TTL within ±25% with 15s floor", () => {
    expect(computeJitteredTtlMs(60, () => 0)).toBe(45_000);
    expect(computeJitteredTtlMs(60, () => 0.5)).toBe(60_000);
    expect(computeJitteredTtlMs(60, () => 1)).toBe(75_000);
    expect(computeJitteredTtlMs(5, () => 0)).toBe(15_000);
  });

  it("pre-verifies Ed25519 signed feed envelopes outside WASM via WebCrypto", async () => {
    let keyPair: CryptoKeyPair | null = null;
    try {
      keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    } catch {
      return; // Runtime lacks WebCrypto Ed25519; WASM path remains authoritative.
    }
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
    const pubB64 = Buffer.from(rawPub).toString("base64");
    const now = 1_760_000_000_000;
    const payloadJson = JSON.stringify({ datacenter_cidrs: [] });
    const canonical = `uh-feed:s2\nuhk_test\nv1\n${now}\n${now + 900_000}\n${payloadJson}`;
    const sigBuf = await crypto.subtle.sign("Ed25519", keyPair.privateKey, new TextEncoder().encode(canonical));
    const env: SignedFeedEnvelope = {
      schema_version: 2,
      key_id: "uhk_test",
      version: 1,
      issued_at_ms: now,
      expires_at_ms: now + 900_000,
      payload_json: payloadJson,
      signature_b64: Buffer.from(new Uint8Array(sigBuf)).toString("base64"),
    };

    expect(
      await preVerifySignedFeedWebCrypto(JSON.stringify(env), { publicKeys: { uhk_test: pubB64 } }, now + 1000),
    ).toBe("verified");
    // Expired envelope fails fast
    expect(
      await preVerifySignedFeedWebCrypto(JSON.stringify(env), { publicKeys: { uhk_test: pubB64 } }, now + 900_001),
    ).toBe("invalid");
    // Unknown key_id fails fast
    expect(
      await preVerifySignedFeedWebCrypto(JSON.stringify(env), { publicKeys: { uhk_other: pubB64 } }, now + 1000),
    ).toBe("invalid");
    // Tampered payload fails fast
    const tampered = { ...env, payload_json: '{"datacenter_cidrs":["1.2.3.4/32"]}' };
    expect(
      await preVerifySignedFeedWebCrypto(JSON.stringify(tampered), { publicKeys: { uhk_test: pubB64 } }, now + 1000),
    ).toBe("invalid");

    // URL-safe unpadded pubkey matches Rust parse_public_key_b64
    const pubUrlSafe = Buffer.from(rawPub).toString("base64url");
    expect(
      await preVerifySignedFeedWebCrypto(JSON.stringify(env), { publicKeys: { uhk_test: pubUrlSafe } }, now + 1000),
    ).toBe("verified");

    // Reject schema_version: null, non-integer version, whitespace in signature, prototype key_id
    expect(
      await preVerifySignedFeedWebCrypto(
        JSON.stringify({ ...env, schema_version: null }),
        { publicKeys: { uhk_test: pubB64 } },
        now + 1000,
      ),
    ).toBe("invalid");
    expect(
      await preVerifySignedFeedWebCrypto(
        JSON.stringify({ ...env, version: 1.5 }),
        { publicKeys: { uhk_test: pubB64 } },
        now + 1000,
      ),
    ).toBe("invalid");
    expect(
      await preVerifySignedFeedWebCrypto(
        JSON.stringify({ ...env, signature_b64: ` ${env.signature_b64}` }),
        { publicKeys: { uhk_test: pubB64 } },
        now + 1000,
      ),
    ).toBe("invalid");
    expect(
      await preVerifySignedFeedWebCrypto(
        JSON.stringify({ ...env, key_id: "toString" }),
        { publicKeys: { uhk_test: pubB64 } },
        now + 1000,
      ),
    ).toBe("invalid");
  });

  it("respects CSP nonces and script-src restrictions when HTMLRewriter is available", async () => {
    const origRewriter = (globalThis as Record<string, unknown>).HTMLRewriter;
    const appended: string[] = [];
    class FakeHTMLRewriter {
      on(_selector: string, handlers: { element?: (el: { append(c: string): void }) => void }) {
        this._handler = handlers.element;
        return this;
      }
      private _handler?: (el: { append(c: string): void }) => void;
      transform(resp: Response) {
        this._handler?.({
          append(c: string) {
            appended.push(c);
          },
        });
        return resp;
      }
    }
    (globalThis as Record<string, unknown>).HTMLRewriter = FakeHTMLRewriter;
    try {
      const okHtml = new Response("<html><head></head><body>hi</body></html>", {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "content-security-policy": "script-src 'self' 'nonce-abc123'",
        },
      });
      maybeInjectSensorScript(okHtml, "/_uh/s.js");
      expect(appended).toEqual(['<script src="/_uh/s.js" defer nonce="abc123"></script>']);

      appended.length = 0;
      const lockedCsp = new Response("<html><head></head></html>", {
        status: 200,
        headers: {
          "content-type": "text/html",
          "content-security-policy": "script-src 'none'",
        },
      });
      maybeInjectSensorScript(lockedCsp);
      expect(appended).toEqual([]);

      // Non-HTML JSON never gets rewritten
      const jsonResp = new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
      maybeInjectSensorScript(jsonResp);
      expect(appended).toEqual([]);

      // HEAD request, attachment download, protocol-relative URL, wildcard subdomain CSP, script-src-elem, multi-policy CSP
      maybeInjectSensorScript(
        new Response("<html><head></head></html>", { status: 200, headers: { "content-type": "text/html" } }),
        "/_uh/s.js",
        "HEAD",
      );
      maybeInjectSensorScript(
        new Response("<html><head></head></html>", {
          status: 200,
          headers: { "content-type": "text/html", "content-disposition": 'attachment; filename="report.html"' },
        }),
      );
      maybeInjectSensorScript(
        new Response("<html><head></head></html>", { status: 200, headers: { "content-type": "text/html" } }),
        "//evil.example/s.js",
      );
      maybeInjectSensorScript(
        new Response("<html><head></head></html>", {
          status: 200,
          headers: {
            "content-type": "text/html",
            "content-security-policy": "script-src https://*.cdn.example.com",
          },
        }),
      );
      maybeInjectSensorScript(
        new Response("<html><head></head></html>", {
          status: 200,
          headers: {
            "content-type": "text/html",
            "content-security-policy": "script-src 'self'; script-src-elem 'none'",
          },
        }),
      );
      maybeInjectSensorScript(
        new Response("<html><head></head></html>", {
          status: 200,
          headers: {
            "content-type": "text/html",
            "content-security-policy": "script-src 'self', script-src 'none'",
          },
        }),
      );
      expect(appended).toEqual([]);
    } finally {
      (globalThis as Record<string, unknown>).HTMLRewriter = origRewriter;
    }
  });

  it("createCloudflareEdgeProxy calls passThroughOnException, routes multi-host PolicyOverlay v2, and skips static bypass", async () => {
    const wasm = await loadEmbeddedUnderhookWasm();
    const pinnedTag = "0123456789abcdef0123456789abcdef";
    let originCalls = 0;
    const worker = createCloudflareEdgeProxy<Record<string, never>>({
      wasm,
      preset: "publisher",
      mode: "live",
      expectedTenantTag: pinnedTag,
      staticBypassPrefixes: ["/_next/static/"],
      intelligence: {
        policy_overlay: {
          schema_version: 2,
          revision: 7,
          tenant_tag: pinnedTag,
          mode: "enforce",
          issued_at_ms: Date.now() - 1_000,
          expires_at_ms: Date.now() + 900_000,
          host_policies: {
            "docs.example.com": {
              mode: "enforce",
              sitemap: { mode: "search_engines_only", status: 404 },
              rules: [
                {
                  id: "deny-export",
                  when: { path_prefix: "/export", not_verified_bot: true },
                  action: "deny",
                },
              ],
            },
          },
        },
      },
      hosts: {
        "docs.example.com": { staticBypassPrefixes: ["/_next/static/", "/assets/"] },
      },
      forwardToOrigin: async (req) => {
        originCalls += 1;
        // Static bypass must scrub client-forged X-Underhook-* headers before forwarding.
        expect(req.headers.get("x-underhook-bot")).toBeNull();
        return new Response("origin-ok", { status: 200 });
      },
    });

    // 1. Static prefix fast-path bypass skips WASM, scrubs forged X-Underhook-* headers, and calls passThroughOnException
    const c1 = makeCtx();
    const staticReq = new Request("https://docs.example.com/assets/app.css", {
      headers: { host: "docs.example.com", "x-underhook-bot": "verified" },
    }) as CloudflareRequest;
    const staticRes = await worker(staticReq, {}, c1.ctx);
    expect(staticRes.status).toBe(200);
    expect(c1.passThroughCalls).toBe(1);
    expect(originCalls).toBe(1);
    expect(scrubUnderhookRequestHeaders(staticReq).headers.get("x-underhook-bot")).toBeNull();

    // 2. Host-scoped PolicyOverlay v2 rule denies /export on docs.example.com at the edge (origin NOT hit)
    const c2 = makeCtx();
    const exportReq = new Request("https://docs.example.com/export/all", {
      headers: {
        host: "docs.example.com",
        "user-agent": "curl/8.5.0",
        "cf-connecting-ip": "203.0.113.55",
        "cf-ray": "test-ray",
      },
    }) as CloudflareRequest;
    const exportRes = await worker(exportReq, {}, c2.ctx);
    expect(exportRes.status).toBe(403);
    expect(exportRes.headers.get("x-underhook-ref")).toMatch(/^uh_ref_/);
    expect(originCalls).toBe(1);

    // 3. Same path on another host (other.example.com) reaches origin
    const c3 = makeCtx();
    const otherReq = new Request("https://other.example.com/export/all", {
      headers: {
        host: "other.example.com",
        "user-agent": "curl/8.5.0",
        "cf-connecting-ip": "203.0.113.55",
        "cf-ray": "test-ray",
      },
    }) as CloudflareRequest;
    const otherRes = await worker(otherReq, {}, c3.ctx);
    expect(otherRes.status).toBe(200);
    expect(originCalls).toBe(2);

    // 4. Host-scoped sitemap protection returns 404 for unverified curl on docs.example.com/sitemap.xml
    const c3b = makeCtx();
    const sitemapReq = new Request("https://docs.example.com/sitemap.xml", {
      headers: {
        host: "docs.example.com",
        "user-agent": "curl/8.5.0",
        "cf-connecting-ip": "203.0.113.55",
        "cf-ray": "test-ray",
      },
    }) as CloudflareRequest;
    const sitemapRes = await worker(sitemapReq, {}, c3b.ctx);
    expect(sitemapRes.status).toBe(404);
    expect(originCalls).toBe(2);

    // 5. Direct withCloudflareUnderhook also invokes passThroughOnException
    const c4 = makeCtx();
    const simple = withCloudflareUnderhook({ wasm, preset: "publisher", mode: "shadow" }, () => new Response("ok"));
    await simple(otherReq, {}, c4.ctx);
    expect(c4.passThroughCalls).toBe(1);
  });

  it("enforces static expectedTenantTag during Cloudflare Cloud feed sync", async () => {
    let keyPair: CryptoKeyPair | null = null;
    try {
      keyPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    } catch {
      return;
    }
    const wasm = await loadEmbeddedUnderhookWasm();
    const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
    const pubB64 = Buffer.from(rawPub).toString("base64");
    const tagA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const tagB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const now = Date.now();
    const payloadB = JSON.stringify({
      policy_overlay: {
        schema_version: 2,
        revision: 9,
        tenant_tag: tagB,
        mode: "enforce",
        issued_at_ms: now - 1_000,
        expires_at_ms: now + 900_000,
        host_policies: {
          "docs.example.com": {
            mode: "enforce",
            rules: [{ id: "deny-all", when: { path_prefix: "/" }, action: "deny" }],
          },
        },
      },
    });
    const canonical = `uh-feed:s2\nuhk_pin\nv1\n${now}\n${now + 900_000}\n${payloadB}`;
    const sigBuf = await crypto.subtle.sign("Ed25519", keyPair.privateKey, new TextEncoder().encode(canonical));
    const signedWrongTenant = JSON.stringify({
      schema_version: 2,
      key_id: "uhk_pin",
      version: 1,
      issued_at_ms: now,
      expires_at_ms: now + 900_000,
      payload_json: payloadB,
      signature_b64: Buffer.from(new Uint8Array(sigBuf)).toString("base64"),
    });

    const worker = withCloudflareUnderhook<Record<string, never>>(
      {
        wasm,
        preset: "publisher",
        mode: "live",
        apiKey: "uhk_ing_test_key",
        expectedTenantTag: tagA,
        telemetry: false,
        publicKeys: { uhk_pin: pubB64 },
        cloudFetch: (async () => new Response(signedWrongTenant, { status: 200 })) as unknown as typeof fetch,
      },
      () => new Response("origin-ok", { status: 200 }),
    );

    const c1 = makeCtx();
    const req = new Request("https://docs.example.com/article", {
      headers: {
        host: "docs.example.com",
        "user-agent": "curl/8.5.0",
        "cf-connecting-ip": "203.0.113.55",
        "cf-ray": "pin-ray",
      },
    }) as CloudflareRequest;
    const r1 = await worker(req, {}, c1.ctx);
    expect(r1.status).toBe(200);
    await Promise.all(c1.waitUntilPromises);

    // Second request after feed sync completed: wrong-tenant deny-all overlay MUST NOT have been applied!
    const c2 = makeCtx();
    const r2 = await worker(req, {}, c2.ctx);
    expect(r2.status).toBe(200);
  });
});

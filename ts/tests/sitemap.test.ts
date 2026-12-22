import { describe, expect, it } from "bun:test";
import { withCloudflareUnderhook } from "../src/adapters/cloudflare";
import { createGatewayResolver } from "../src/gateway-http";
import { createUnderhook, loadEmbeddedUnderhookWasm, type RawHttpRequest } from "../src/index";

const HUMAN_HEADERS: [string, string][] = [
  [
    "User-Agent",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
  ],
  ["Accept", "text/html"],
  ["Accept-Language", "en-US,en;q=0.9"],
  ["Sec-Fetch-Site", "none"],
  ["Sec-Fetch-Mode", "navigate"],
  ["Sec-Fetch-Dest", "document"],
];

function sitemapReq(overrides?: RawHttpRequest["overrides"]): RawHttpRequest {
  return {
    method: "GET",
    raw_path_and_query: "/sitemap.xml",
    peer_ip: "198.51.100.12",
    headers: HUMAN_HEADERS,
    now_ms: 1_760_000_000_000,
    entropy_hex: "0123456789abcdef0123456789abcdef",
    overrides,
  };
}

describe("TypeScript SDK sitemap protection ergonomics & fork semantics", () => {
  it("supports camelCase sitemapProtection, shallow fork merge, and disabling on child fork", async () => {
    const runtime = await loadEmbeddedUnderhookWasm();
    const parent = await createUnderhook({
      wasm: runtime,
      mode: "live",
      preset: "publisher",
      sitemapProtection: {
        mode: "search_engines_only",
        status: 404,
        allowAuthenticated: true,
      },
    });
    const child403 = parent.fork({
      sitemapProtection: { status: 403 },
    });
    const childOff = parent.fork({
      sitemapProtection: { mode: "off" },
    });

    try {
      // Parent blocks unauthenticated human with stealth 404, allows authenticated caller.
      const pAnon = parent.handleRequest(sitemapReq());
      expect(pAnon.action).toBe("respond");
      if (pAnon.action === "respond") {
        expect(pAnon.status).toBe(404);
        expect(pAnon.decision?.status_override).toBe(404);
      }
      const pAuth = parent.handleRequest(sitemapReq({ authenticated: true }));
      expect(pAuth.action).toBe("forward");

      // Child fork shallow-merges status: 403 while preserving parent's mode & allowAuthenticated.
      const cAnon = child403.handleRequest(sitemapReq());
      expect(cAnon.action).toBe("respond");
      if (cAnon.action === "respond") {
        expect(cAnon.status).toBe(403);
        expect(cAnon.decision?.status_override).toBeUndefined();
      }
      const cAuth = child403.handleRequest(sitemapReq({ authenticated: true }));
      expect(cAuth.action).toBe("forward");

      // Child fork with mode: "off" disables sitemap protection while parent still enforces 404.
      const offRes = childOff.handleRequest(sitemapReq());
      expect(offRes.action).toBe("forward");
      const pStill = parent.handleRequest(sitemapReq());
      expect(pStill.action).toBe("respond");
    } finally {
      childOff.dispose();
      child403.dispose();
      parent.dispose();
    }
  });

  it("createGatewayResolver() and Cloudflare Workers adapter enforce sitemapProtection cleanly", async () => {
    const runtime = await loadEmbeddedUnderhookWasm();
    const base = await createUnderhook({
      wasm: runtime,
      mode: "live",
      preset: "publisher",
    });
    try {
      // createGatewayResolver detects sitemapProtection in hasOverrides and forks base without mutating it.
      const resolve = createGatewayResolver({
        underhook: base,
        sitemapProtection: {
          mode: "search_engines_only",
          status: 404,
        },
      });
      const forked = await resolve();
      try {
        expect(forked).not.toBe(base);
        const forkedAct = forked.handleRequest(sitemapReq());
        expect(forkedAct.action).toBe("respond");
        if (forkedAct.action === "respond") {
          expect(forkedAct.status).toBe(404);
        }
      } finally {
        forked.dispose();
      }

      // Base gateway remains unmodified (sitemap_protection still off).
      const baseAct = base.handleRequest(sitemapReq());
      expect(baseAct.action).toBe("forward");

      // Cloudflare Workers adapter enforces stealth 404 directly.
      const wrapped = withCloudflareUnderhook(
        {
          wasm: runtime,
          mode: "live",
          preset: "publisher",
          sitemapProtection: {
            mode: "search_engines_only",
            status: 404,
          },
        },
        async () => new Response("<urlset/>", { status: 200 }),
      );

      const req = new Request("https://example.com/sitemap.xml", {
        headers: Object.fromEntries(HUMAN_HEADERS),
      });
      const resp = await wrapped(req, {}, { waitUntil: () => {} });
      expect(resp.status).toBe(404);
      const body = await resp.text();
      expect(body.toLowerCase()).not.toContain("sitemap");
    } finally {
      base.dispose();
    }
  });
});

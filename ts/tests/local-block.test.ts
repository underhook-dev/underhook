import { describe, expect, it } from "bun:test";
import { underhook as edge } from "../src/adapters/cloudflare";
import { underhook as express } from "../src/adapters/express";
import { createGatewayResolver } from "../src/gateway-http";
import { createUnderhook, loadEmbeddedUnderhookWasm, type RawHttpRequest } from "../src/index";

function request(ua: string, overrides?: RawHttpRequest["overrides"]): RawHttpRequest {
  return {
    method: "GET",
    raw_path_and_query: "/",
    peer_ip: "192.0.2.1",
    headers: [["user-agent", ua]],
    now_ms: 1760000000000,
    entropy_hex: "ab".repeat(16),
    overrides,
  };
}

describe("local crawler blocks", () => {
  it("blocks training claims without turning on the whole preset", async () => {
    const guard = await createUnderhook({ block: ["ai-training"] });
    try {
      for (const ua of ["ClaudeBot/1.0", "GPTBot/1.0", "Amazonbot/0.1", "ElevenlabsCrawler/1.0"]) {
        const res = guard.handleRequest(request(ua));
        expect(res).toMatchObject({
          action: "respond",
          status: 403,
          decision: {
            conclusion: "deny",
            enforced_conclusion: "deny",
            mode: "live",
            bot_verification: "unverified_claim",
          },
        });
        if (res.action === "respond") expect(res.decision?.reasons).toContain("policy_local_bot_block");
      }
      for (const ua of [
        "Googlebot/2.1",
        "Bingbot/2.0",
        "Claude-User",
        "Claude-SearchBot",
        "Amzn-SearchBot/0.1 (+https://developer.amazon.com/support/amazonbot)",
        "ElevenlabsBot",
        "Mozilla/5.0",
        "curl/8",
      ]) {
        expect(guard.handleRequest(request(ua))).toMatchObject({
          action: "forward",
          decision: { mode: "shadow", enforced_conclusion: "allow" },
        });
      }
      expect(guard.handleRequest(request("ClaudeBot", { authenticated: true })).action).toBe("forward");
      expect(guard.handleRequest(request("ClaudeBot", { exempt: true })).action).toBe("exempt");
      expect(guard.handleRequest(request("ClaudeBot", { mode_override: "shadow" }))).toMatchObject({
        action: "forward",
        decision: { mode: "shadow", conclusion: "deny", enforced_conclusion: "allow" },
      });
    } finally {
      guard.dispose();
    }
  });
  it("keeps previews and named targets isolated across forks and external store evaluation", async () => {
    const parent = await createUnderhook({ block: ["AMAZONBOT"], mode: "shadow" });
    const child = await createGatewayResolver({ underhook: parent, block: ["elevenlabscrawler"], mode: "live" })();
    const off = child.fork({ block: [] });
    try {
      expect(parent.evaluateStateless(request("Amazonbot")).action).toMatchObject({
        action: "forward",
        decision: { conclusion: "deny", enforced_conclusion: "allow" },
      });
      expect(child.evaluateStateless(request("Amazonbot")).action.action).toBe("forward");
      expect(child.evaluateStateless(request("ElevenlabsCrawler")).action).toMatchObject({
        action: "respond",
        status: 403,
      });
      expect(off.handleRequest(request("ElevenlabsCrawler")).action).toBe("forward");
      expect(parent.handleRequest(request("ElevenlabsCrawler")).action).toBe("forward");
    } finally {
      off.dispose();
      child.dispose();
      parent.dispose();
    }
  });
  it("keeps explicit blocks live when an earlier sitemap or malformed-path check is in shadow", async () => {
    const guard = await createUnderhook({
      block: ["amazonbot"],
      sitemapProtection: { mode: "search_engines_only" },
      routes: { malformed_tier: "block_403" },
    });
    try {
      for (const path of ["/sitemap.xml", "/%zz"]) {
        const req = { ...request("Amazonbot"), raw_path_and_query: path };
        expect(guard.handleRequest(req)).toMatchObject({ action: "respond", status: 403 });
        expect(guard.handleRequest({ ...req, headers: [["User-Agent", "Mozilla/5.0"]] }).action).toBe("forward");
      }
    } finally {
      guard.dispose();
    }
  });
  it("preserves the verified primary search lock even with a matching local rule", async () => {
    const guard = await createUnderhook({
      block: ["googlebot"],
      intelligence: { bot_cidrs: [{ cidr: "192.0.2.0/24", bot_name: "Googlebot", bot_category: "search_crawler" }] },
    });
    try {
      expect(guard.handleRequest(request("Googlebot/2.1"))).toMatchObject({
        action: "forward",
        decision: { bot_verification: "verified_official_ip", enforced_conclusion: "allow" },
      });
    } finally {
      guard.dispose();
    }
  });
  it("does not promote inherited shadow rules when optional overrides are undefined", async () => {
    const parent = await createUnderhook({ block: ["amazonbot"], mode: "shadow" });
    const child = parent.fork({ mode: undefined, block: undefined });
    try {
      expect(child.handleRequest(request("Amazonbot"))).toMatchObject({
        action: "forward",
        decision: { mode: "shadow", conclusion: "deny", enforced_conclusion: "allow" },
      });
    } finally {
      child.dispose();
      parent.dispose();
    }
  });
  it("rejects typos instead of silently disabling protection", async () => {
    await expect(createUnderhook({ block: ["ai-trainning"] })).rejects.toThrow("ai-trainning");
    expect(() => express({ block: ["amazn"] })).toThrow("Unknown block target");
    expect(() => edge({ block: ["amazn"] })).toThrow("Unknown block target");
  });
  it("blocks before the edge origin and leaves other traffic alone without a Cloud key", async () => {
    let forwards = 0;
    const handler = edge({
      wasm: await loadEmbeddedUnderhookWasm(),
      block: ["amazonbot"],
      forwardToOrigin: () => {
        forwards++;
        return new Response("ok");
      },
    });
    const fetchUa = (ua: string) =>
      handler(new Request("https://example.com/", { headers: { "user-agent": ua } }), {}, { waitUntil: () => {} });
    expect((await fetchUa("Amazonbot/0.1")).status).toBe(403);
    expect((await fetchUa("ClaudeBot/1.0")).status).toBe(200);
    expect(forwards).toBe(1);
  });
});

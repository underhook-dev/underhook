import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildRawHttpRequestFromWeb,
  canonicalizePathname,
  createUnderhook,
  type GatewayConfig,
  type IntelligenceData,
  loadEmbeddedUnderhookWasm,
  type RawHttpRequest,
  safeDecodePathname,
} from "../src/index";

const PKG_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CONFORMANCE_PATH = join(PKG_ROOT, "spec", "gateway-conformance.json");

interface ConformanceCase {
  id: string;
  config: GatewayConfig;
  intelligence?: IntelligenceData;
  request: RawHttpRequest;
  expect: {
    action: string;
    kind?: string;
    status?: number;
    max_bytes?: number;
    body_empty?: boolean;
    body_not_contains?: string[];
    debug_cache_guard?: boolean;
    telemetry_tier?: string;
    telemetry_site?: string;
    telemetry_has_ip?: boolean;
    telemetry_has_ua?: boolean;
    telemetry_client_ip?: string;
    telemetry_reason?: string;
    telemetry_reasons?: string[];
    telemetry_conclusion?: string;
    telemetry_enforced_conclusion?: string;
    decision_conclusion?: string;
    decision_enforced_conclusion?: string;
    decision_client_kind?: string;
    decision_bot_name?: string;
    decision_traffic_category?: string;
    decision_status_override?: number;
    decision_status_override_absent?: boolean;
    strip_contains?: string[];
    header_contains?: [string, string];
    headers_contain?: [string, string][];
    request_header_contains?: [string, string];
  };
}

describe("underhook-gateway WASM conformance & Edge bundle isolation", () => {
  it("passes 100% of spec/gateway-conformance.json vectors (>=60) through TypeScript WASM", async () => {
    const corpus = JSON.parse(readFileSync(CONFORMANCE_PATH, "utf8")) as { cases: ConformanceCase[] };
    expect(corpus.cases.length).toBeGreaterThanOrEqual(60);

    const runtime = await loadEmbeddedUnderhookWasm();
    for (const c of corpus.cases) {
      const gw = await createUnderhook({ ...c.config, wasm: runtime, intelligence: c.intelligence });
      try {
        const action = gw.handleRequest(c.request);
        expect(String(action.action), `case ${c.id}`).toBe(c.expect.action);

        if (action.action === "exempt") {
          for (const expStrip of c.expect.strip_contains ?? []) {
            expect(
              action.strip_request_headers.some((h) => h.toLowerCase() === expStrip.toLowerCase()),
              c.id,
            ).toBe(true);
          }
        } else if (action.action === "read_body") {
          if (c.expect.max_bytes !== undefined) expect(action.max_bytes, c.id).toBe(c.expect.max_bytes);
        } else if (action.action === "respond") {
          if (c.expect.kind) expect(String(action.kind), c.id).toBe(c.expect.kind);
          if (c.expect.status !== undefined) expect(action.status, c.id).toBe(c.expect.status);
          if (c.expect.body_empty) expect(action.body, c.id).toBe("");
          if (c.expect.body_not_contains && c.expect.body_not_contains.length > 0) {
            const bodyLower = action.body.toLowerCase();
            for (const forbidden of c.expect.body_not_contains) {
              expect(bodyLower.includes(forbidden.toLowerCase()), `${c.id} leaked ${forbidden}`).toBe(false);
            }
          }
          if (c.expect.header_contains) {
            const [hk, hv] = c.expect.header_contains;
            expect(
              action.headers.some(([k, v]) => k.toLowerCase() === hk.toLowerCase() && v.includes(hv)),
              c.id,
            ).toBe(true);
          }
          for (const [hk, hv] of c.expect.headers_contain ?? []) {
            expect(
              action.headers.some(([k, v]) => k.toLowerCase() === hk.toLowerCase() && v.includes(hv)),
              `${c.id} missing header ${hk}~=${hv}`,
            ).toBe(true);
          }
          if (c.expect.decision_client_kind) {
            expect(action.decision, c.id).not.toBeNull();
            expect(String(action.decision?.client_kind), c.id).toBe(c.expect.decision_client_kind);
          }
          if (c.expect.decision_bot_name) {
            expect(action.decision, c.id).not.toBeNull();
            expect(action.decision?.bot_name, c.id).toBe(c.expect.decision_bot_name);
          }
          if (c.expect.decision_traffic_category) {
            expect(action.decision, c.id).not.toBeNull();
            expect(String(action.decision?.traffic_category), c.id).toBe(c.expect.decision_traffic_category);
          }
          if (c.expect.decision_conclusion) {
            expect(action.decision, c.id).not.toBeNull();
            expect(String(action.decision?.conclusion), c.id).toBe(c.expect.decision_conclusion);
          }
          if (c.expect.decision_enforced_conclusion) {
            expect(action.decision, c.id).not.toBeNull();
            expect(String(action.decision?.enforced_conclusion), c.id).toBe(c.expect.decision_enforced_conclusion);
          }
          if (c.expect.decision_status_override !== undefined) {
            expect(action.decision, c.id).not.toBeNull();
            expect(action.decision?.status_override, c.id).toBe(c.expect.decision_status_override);
          }
          if (c.expect.decision_status_override_absent === true) {
            expect(action.decision, c.id).not.toBeNull();
            expect(action.decision?.status_override, c.id).toBeUndefined();
          }
          if (c.expect.telemetry_reason) {
            expect(action.telemetry_event, c.id).not.toBeNull();
            expect(action.telemetry_event?.reasons, c.id).toContain(c.expect.telemetry_reason);
          }
          for (const expReason of c.expect.telemetry_reasons ?? []) {
            expect(action.telemetry_event, c.id).not.toBeNull();
            expect(action.telemetry_event?.reasons, c.id).toContain(expReason);
          }
          if (c.expect.telemetry_conclusion) {
            expect(action.telemetry_event, c.id).not.toBeNull();
            expect(String(action.telemetry_event?.conclusion), c.id).toBe(c.expect.telemetry_conclusion);
          }
          if (c.expect.telemetry_enforced_conclusion) {
            expect(action.telemetry_event, c.id).not.toBeNull();
            expect(String(action.telemetry_event?.enforced_conclusion), c.id).toBe(
              c.expect.telemetry_enforced_conclusion,
            );
          }
        } else if (action.action === "forward") {
          for (const expStrip of c.expect.strip_contains ?? []) {
            expect(
              action.strip_request_headers.some((h) => h.toLowerCase() === expStrip.toLowerCase()),
              c.id,
            ).toBe(true);
          }
          if (c.expect.header_contains) {
            const [hk, hv] = c.expect.header_contains;
            expect(
              action.add_response_headers.some(([k, v]) => k.toLowerCase() === hk.toLowerCase() && v.includes(hv)),
              c.id,
            ).toBe(true);
          }
          for (const [hk, hv] of c.expect.headers_contain ?? []) {
            expect(
              action.add_response_headers.some(([k, v]) => k.toLowerCase() === hk.toLowerCase() && v.includes(hv)),
              `${c.id} missing response header ${hk}~=${hv}`,
            ).toBe(true);
          }
          if (c.expect.request_header_contains) {
            const [rk, rv] = c.expect.request_header_contains;
            expect(
              action.add_request_headers.some(([k, v]) => k.toLowerCase() === rk.toLowerCase() && v.includes(rv)),
              c.id,
            ).toBe(true);
          }
          if (c.expect.debug_cache_guard !== undefined)
            expect(action.debug_cache_guard, c.id).toBe(c.expect.debug_cache_guard);
          if (c.expect.decision_client_kind)
            expect(String(action.decision.client_kind), c.id).toBe(c.expect.decision_client_kind);
          if (c.expect.decision_bot_name) expect(action.decision.bot_name, c.id).toBe(c.expect.decision_bot_name);
          if (c.expect.decision_traffic_category)
            expect(String(action.decision.traffic_category), c.id).toBe(c.expect.decision_traffic_category);
          if (c.expect.decision_conclusion)
            expect(String(action.decision.conclusion), c.id).toBe(c.expect.decision_conclusion);
          if (c.expect.decision_enforced_conclusion)
            expect(String(action.decision.enforced_conclusion), c.id).toBe(c.expect.decision_enforced_conclusion);
          if (c.expect.decision_status_override !== undefined)
            expect(action.decision.status_override, c.id).toBe(c.expect.decision_status_override);
          if (c.expect.decision_status_override_absent === true)
            expect(action.decision.status_override, c.id).toBeUndefined();
          const ev = action.telemetry_event;
          expect(ev, c.id).not.toBeNull();
          if (ev) {
            if (c.expect.telemetry_tier) expect(ev.tier, c.id).toBe(c.expect.telemetry_tier);
            if (c.expect.telemetry_site) expect(ev.site, c.id).toBe(c.expect.telemetry_site);
            if (c.expect.telemetry_has_ip !== undefined)
              expect(ev.client_ip !== undefined, c.id).toBe(c.expect.telemetry_has_ip);
            if (c.expect.telemetry_has_ua !== undefined)
              expect(ev.user_agent !== undefined, c.id).toBe(c.expect.telemetry_has_ua);
            if (c.expect.telemetry_client_ip) expect(ev.client_ip, c.id).toBe(c.expect.telemetry_client_ip);
            if (c.expect.telemetry_reason) expect(ev.reasons, c.id).toContain(c.expect.telemetry_reason);
            for (const expReason of c.expect.telemetry_reasons ?? []) {
              expect(ev.reasons, c.id).toContain(expReason);
            }
            if (c.expect.telemetry_conclusion) expect(String(ev.conclusion), c.id).toBe(c.expect.telemetry_conclusion);
            if (c.expect.telemetry_enforced_conclusion)
              expect(String(ev.enforced_conclusion), c.id).toBe(c.expect.telemetry_enforced_conclusion);
          }
        }
      } finally {
        gw.dispose();
      }
    }
  });

  it("supports fork(), AuthShield, evaluateStateless(), hashBucketKey(), safeDecodePathname, and idempotent dispose()", async () => {
    const parent = await createUnderhook({
      mode: "shadow",
      auth_shield: { max_failures: 2 },
    });
    const child = parent.fork({ mode: "live" });
    try {
      const now = 1_760_000_000_000;
      const v1 = parent.checkAuthShield("198.51.100.7", [], now);
      expect(v1.blocked).toBe(false);
      parent.recordAuthOutcome(v1.shield_key, "failure", now);
      parent.recordAuthOutcome(v1.shield_key, "failure", now + 50);
      const v2 = child.checkAuthShield("198.51.100.7", [], now + 100);
      expect(v2.blocked).toBe(true);
      expect(v2.blocked_scope).toBe("auth_cooldown");

      const hash = parent.hashBucketKey("daily-secret-0000", "rl", "198.51.100.7", "api");
      expect(hash).toMatch(/^uh:rl:[0-9a-f]{32}:api$/);

      const stateless = parent.evaluateStateless(
        buildRawHttpRequestFromWeb(
          new Request("https://example.com/api/items", {
            headers: {
              "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
              "Sec-Fetch-Site": "none",
              "Sec-Fetch-Mode": "navigate",
            },
          }),
          { peerIp: "198.51.100.9" },
        ),
      );
      expect(stateless.action.action).toBe("forward");
      expect(stateless.bucket_specs.length).toBeGreaterThan(0);

      expect(safeDecodePathname("/%61pi/v1")).toBe("/api/v1");
      expect(safeDecodePathname("/%61pi/../admin")).toBeNull();
      expect(safeDecodePathname("/%ZZ")).toBeNull();
      expect(canonicalizePathname("//api/./v1/items")).toBe("/api/v1/items");
    } finally {
      child.dispose();
      child.dispose();
      parent.dispose();
      parent.dispose();
    }
    expect(() => parent.hashBucketKey("s", "rl", "1.2.3.4", "page")).toThrow(/disposed/i);
  });

  it("ships ZERO embedded base64 WASM bytes in Edge/Workers bundles (<45 KiB minified JS)", async () => {
    for (const rel of [
      "ts/src/index-edge.ts",
      "ts/src/adapters/cloudflare.ts",
      "ts/src/adapters/next-edge.ts",
      "ts/src/adapters/hono-edge.ts",
    ]) {
      const built = await Bun.build({
        entrypoints: [join(PKG_ROOT, rel)],
        target: "browser",
        format: "esm",
        splitting: false,
        minify: false,
      });
      expect(built.success, `${rel} must bundle cleanly`).toBe(true);
      const artifact = built.outputs[0];
      if (!artifact) throw new Error(`${rel} produced no artifact`);
      const content = await artifact.text();
      expect(content, `${rel} must not bundle EMBEDDED_WASM_GZIP_BASE64`).not.toContain("EMBEDDED_WASM_GZIP_BASE64");
      expect(content.length, `${rel} must stay compact (<75 KiB raw JS)`).toBeLessThan(75 * 1024);

      const minified = await Bun.build({
        entrypoints: [join(PKG_ROOT, rel)],
        target: "browser",
        format: "esm",
        splitting: false,
        minify: true,
      });
      expect(minified.success, `${rel} must minify cleanly`).toBe(true);
      const minText = await minified.outputs[0]?.text();
      expect(minText?.length ?? Infinity, `${rel} must stay compact (<45 KiB minified JS)`).toBeLessThan(45 * 1024);
    }
  });
});

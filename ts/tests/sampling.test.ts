import { describe, expect, it } from "bun:test";
import { createGatewayResolver } from "../src/gateway-http.js";
import { createUnderhook } from "../src/index.js";
import { normalizeGatewayConfig } from "../src/underhook.js";

describe("routineAllowSampleRate gateway config & WASM sampling parity", () => {
  it("normalizes camelCase & snake_case sampling options and clamps to 1..=100", () => {
    expect(normalizeGatewayConfig({ routineAllowSampleRate: 10 }).routine_allow_sample_rate).toBe(10);
    expect(normalizeGatewayConfig({ routine_allow_sample_rate: 25 }).routine_allow_sample_rate).toBe(25);
    expect(
      normalizeGatewayConfig({ routineAllowSampleRate: 15, routine_allow_sample_rate: 5 }).routine_allow_sample_rate,
    ).toBe(15);
    expect(normalizeGatewayConfig({ routineAllowSampleRate: 0 }).routine_allow_sample_rate).toBe(1);
    expect(normalizeGatewayConfig({ routineAllowSampleRate: 500 }).routine_allow_sample_rate).toBe(100);
  });

  it("propagates routineAllowSampleRate through fork() and createGatewayResolver()", async () => {
    const parent = await createUnderhook({
      preset: "publisher",
      mode: "shadow",
      routine_allow_sample_rate: 5,
    });
    parent.loadIntelligence({ datacenter_cidrs: ["104.248.0.0/16"] });
    try {
      const forked = parent.fork({ routineAllowSampleRate: 25 });
      try {
        expect(forked.config.routine_allow_sample_rate).toBe(25);
      } finally {
        forked.dispose();
      }

      const resolve = createGatewayResolver({ underhook: parent, routineAllowSampleRate: 20 });
      const resolved = await resolve();
      try {
        expect(resolved).not.toBe(parent);
        expect(resolved.config.routine_allow_sample_rate).toBe(20);

        let kept = 0;
        let dropped = 0;
        for (let i = 1; i <= 200; i++) {
          const action = resolved.handleRequest({
            method: "GET",
            raw_path_and_query: "/articles/guide",
            host: "example.com",
            peer_ip: `73.${Math.floor(i / 200) + 1}.${(i % 200) + 1}.10`,
            is_tls: true,
            headers: [
              [
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
              ],
              ["accept", "text/html"],
              ["accept-language", "en-US,en;q=0.9"],
              ["sec-fetch-mode", "navigate"],
              ["sec-fetch-site", "none"],
              ["sec-fetch-dest", "document"],
            ],
            now_ms: 1_797_516_800_000 + i * 1_000,
            entropy_hex: i.toString(16).padStart(32, "0"),
          });
          expect(action.action).toBe("forward");
          if (action.action === "forward") {
            if (action.telemetry_event) {
              expect(action.telemetry_event.sample_rate).toBe(20);
              kept += 1;
            } else {
              dropped += 1;
            }
          }
        }
        expect(kept).toBeGreaterThan(0);
        expect(dropped).toBeGreaterThan(100);
      } finally {
        resolved.dispose();
      }
    } finally {
      parent.dispose();
    }
  });
});

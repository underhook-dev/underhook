import { describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { buildRawHttpRequestFromWeb, createUnderhook } from "../src/index";

const SECRET = "test-pow-sdk-secret-000000000000";
const MAC_CHROME_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

function solvePowForTest(salt: string, difficulty: number): number {
  for (let nonce = 0; nonce < 500_000; nonce += 1) {
    const hash = createHash("sha256").update(`${salt}:${nonce}`).digest();
    let bits = 0;
    for (const byte of hash) {
      if (byte === 0) bits += 8;
      else {
        bits += Math.clz32(byte) - 24;
        break;
      }
    }
    if (bits >= difficulty) return nonce;
  }
  throw new Error("failed to solve test PoW");
}

describe("First-party adaptive Proof-of-Work & Cloud sensor relay", () => {
  it("issues JSON PoW challenge, redeems valid nonce on POST /_uh/pow/verify, and rejects replay with 409", async () => {
    const uh = await createUnderhook({
      preset: "publisher",
      mode: "live",
      trust_edge_headers: true,
      firstPartyProxy: { secret: SECRET, pow: { enabled: true, difficulty: 8 } },
    });
    try {
      const chalAction = uh.handleRequest(
        buildRawHttpRequestFromWeb(
          new Request("https://example.com/api/items", {
            headers: {
              "User-Agent": MAC_CHROME_UA,
              Accept: "application/json",
              "CF-Connecting-IP": "198.51.100.20",
              "CF-Ray": "r2-SJC",
            },
          }),
        ),
      );
      expect(chalAction.action).toBe("respond");
      if (chalAction.action !== "respond") return;
      expect(chalAction.kind).toBe("pow_challenge");
      const { pow } = JSON.parse(chalAction.body) as { pow: { c: string; s: string; d: number } };
      const nonce = solvePowForTest(pow.s, pow.d);

      const verifyRaw = buildRawHttpRequestFromWeb(
        new Request("https://example.com/_uh/pow/verify", {
          method: "POST",
          headers: {
            "User-Agent": MAC_CHROME_UA,
            "Content-Type": "application/json",
            Origin: "https://example.com",
            "Sec-Fetch-Site": "same-origin",
            "CF-Connecting-IP": "198.51.100.20",
            "CF-Ray": "r2-SJC",
          },
        }),
      );
      const body = JSON.stringify({ challenge: pow.c, nonce });
      const first = uh.completeFirstPartyPost(verifyRaw, { outcome: "ok", body });
      expect(first.action).toBe("respond");
      if (first.action === "respond") {
        expect(first.status).toBe(200);
        expect(first.headers.some(([k, v]) => k.toLowerCase() === "set-cookie" && v.includes("__uh_pow="))).toBe(true);
      }
      const second = uh.completeFirstPartyPost(verifyRaw, { outcome: "ok", body });
      expect(second.action).toBe("respond");
      if (second.action === "respond") expect(second.status).toBe(409);
    } finally {
      uh.dispose();
    }
  });
});

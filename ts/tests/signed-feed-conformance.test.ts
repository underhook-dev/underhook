import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createUnderhook, loadEmbeddedUnderhookWasm } from "../src/index";

interface ConformanceCase {
  id: string;
  description: string;
  now_ms: number;
  public_key_b64?: string;
  public_keys?: Record<string, string>;
  envelope: Record<string, unknown>;
  expect: {
    ok: boolean;
    version?: number;
    key_id?: string | null;
    error?: string;
  };
}

interface ConformanceFile {
  schema_version: number;
  cases: ConformanceCase[];
}

const PKG_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CONFORMANCE_PATH = join(PKG_ROOT, "spec/signed-feed-conformance.json");

describe("Signed feed versioning & key_id rotation conformance (TS WASM)", () => {
  it("passes every vector in spec/signed-feed-conformance.json identically", async () => {
    const file = JSON.parse(readFileSync(CONFORMANCE_PATH, "utf8")) as ConformanceFile;
    expect(file.schema_version).toBe(1);
    expect(file.cases.length).toBeGreaterThanOrEqual(17);

    const wasm = await loadEmbeddedUnderhookWasm();
    for (const tc of file.cases) {
      const uh = await createUnderhook({ wasm, mode: "shadow", flushIntervalMs: 0 });
      try {
        const rawEnvelope = JSON.stringify(tc.envelope);
        const res =
          tc.public_keys !== undefined
            ? uh.loadSignedFeedWithKeyring(rawEnvelope, tc.public_keys, tc.now_ms)
            : uh.loadSignedFeed(rawEnvelope, tc.public_key_b64 ?? "", tc.now_ms);

        expect(res.ok, `${tc.id}: ${tc.description} (got ${JSON.stringify(res)})`).toBe(tc.expect.ok);
        if (tc.expect.ok) {
          expect(res.version, `${tc.id}: version`).toBe(tc.expect.version ?? null);
          expect(res.key_id ?? null, `${tc.id}: key_id`).toBe(tc.expect.key_id ?? null);
        } else {
          expect(res.error, `${tc.id}: error`).toBe(tc.expect.error ?? null);
        }
      } finally {
        uh.dispose();
      }
    }
  });
});

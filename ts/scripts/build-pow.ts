import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const ENTRY_PATH = fileURLToPath(new URL("../../browser/src/pow.ts", import.meta.url));
const DIST_JS_PATH = fileURLToPath(new URL("../../browser/dist/underhook-pow.min.js", import.meta.url));
const GATEWAY_ASSET_PATH = fileURLToPath(
  new URL("../../crates/underhook-gateway/src/assets/pow.min.js", import.meta.url),
);
const MAX_INTERSTITIAL_GZIP_BYTES = 3072;

const result = await Bun.build({
  entrypoints: [ENTRY_PATH],
  target: "browser",
  format: "iife",
  minify: true,
  sourcemap: "none",
});

if (!result.success) {
  const details = result.logs.map((l) => l.message).join("\n");
  throw new Error(`Failed to build PoW solver IIFE:\n${details}`);
}

const artifact = result.outputs[0];
if (!artifact) {
  throw new Error("Bun.build produced zero outputs for PoW solver");
}

const rawJs = (await artifact.text()).trim();
const rawBytes = Buffer.byteLength(rawJs, "utf8");
const gzippedBytes = gzipSync(Buffer.from(rawJs, "utf8"), { level: 9 }).byteLength;
const sha256 = createHash("sha256").update(rawJs, "utf8").digest("hex");

// Verify a representative rendered interstitial HTML fits strictly under 3 KB gzipped.
const sampleHtml = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Verifying your browser</title><style>:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;font:15px/1.5 system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a}@media(prefers-color-scheme:dark){body{background:#0b1120;color:#e2e8f0}.card{background:#111827;border-color:#1e293b}}.card{max-width:380px;padding:28px;border:1px solid #e2e8f0;border-radius:10px;background:#fff;text-align:center}.sp{width:28px;height:28px;margin:0 auto 14px;border:3px solid #cbd5e1;border-top-color:#1d4ed8;border-radius:50%;animation:r .8s linear infinite}@keyframes r{to{transform:rotate(360deg)}}h1{font-size:17px;margin:0 0 6px}p{margin:0;opacity:.78;font-size:14px}noscript p{margin-top:12px;color:#b91c1c}</style></head><body><main class="card"><div class="sp" aria-hidden="true"></div><h1>Verifying your browser</h1><p id="uh-pow-status" role="status" aria-live="polite">Please wait a moment while we verify this request.</p><noscript><p>JavaScript is required to complete this security check. Enable JavaScript and reload the page.</p></noscript></main><script id="uh-pow-cfg" type="application/json">{"c":"uh_pow1.sample.sig","s":"0123456789abcdef0123456789abcdef","d":16,"v":"/_uh/pow/verify","r":"/"}</script><script>${rawJs}</script></body></html>`;
const sampleHtmlGz = gzipSync(Buffer.from(sampleHtml, "utf8"), { level: 9 }).byteLength;

if (sampleHtmlGz > MAX_INTERSTITIAL_GZIP_BYTES) {
  throw new Error(
    `PoW interstitial HTML exceeds 3 KB gzipped budget: ${sampleHtmlGz} bytes > ${MAX_INTERSTITIAL_GZIP_BYTES} bytes`,
  );
}

mkdirSync(dirname(DIST_JS_PATH), { recursive: true });
writeFileSync(DIST_JS_PATH, `${rawJs}\n`, "utf8");
mkdirSync(dirname(GATEWAY_ASSET_PATH), { recursive: true });
writeFileSync(GATEWAY_ASSET_PATH, rawJs, "utf8");

console.log(
  `Built PoW solver IIFE: raw=${rawBytes}B js_gzip=${gzippedBytes}B full_html_gzip=${sampleHtmlGz}B sha256=${sha256.slice(0, 12)} (limit=${MAX_INTERSTITIAL_GZIP_BYTES}B) -> browser/dist/underhook-pow.min.js & crates/underhook-gateway/src/assets/pow.min.js`,
);

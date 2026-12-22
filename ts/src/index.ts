import { gunzipSync } from "./inflate";
import type { CreateUnderhookOptions } from "./types";
import { createUnderhookWithLoader, type Underhook } from "./underhook";
import { loadUnderhookWasmFromBytes, type UnderhookWasmRuntime } from "./wasm-core";
import { EMBEDDED_WASM_GZIP_BASE64 } from "./wasm-embedded";

let embeddedPromise: Promise<UnderhookWasmRuntime> | null = null;

export function loadEmbeddedUnderhookWasm(): Promise<UnderhookWasmRuntime> {
  if (!embeddedPromise) {
    const bin = atob(EMBEDDED_WASM_GZIP_BASE64);
    const gz = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) gz[i] = bin.charCodeAt(i);
    embeddedPromise = loadUnderhookWasmFromBytes(gunzipSync(gz)).catch((err) => {
      embeddedPromise = null;
      throw err;
    });
  }
  return embeddedPromise;
}

export function createUnderhook(options: CreateUnderhookOptions = {}): Promise<Underhook> {
  return createUnderhookWithLoader(options, loadEmbeddedUnderhookWasm);
}

export { crawlerIds } from "./crawlers";
export {
  applyDebugCacheGuard,
  buildRawHttpRequestFromWeb,
  executeWebGatewayRequest,
  generateEntropyHex,
  headersToPairs,
  readBoundedWebBody,
  responseFromGatewayRespond,
} from "./gateway-http";
export * from "./types";
export { canonicalizePathname, normalizeGatewayConfig, safeDecodePathname, Underhook } from "./underhook";
export { loadUnderhookWasmFromBytes, loadUnderhookWasmFromModule, UnderhookWasmRuntime } from "./wasm-core";

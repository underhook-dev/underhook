import type { CreateUnderhookOptions } from "./types";
import { createUnderhookWithLoader, type Underhook } from "./underhook";

/**
 * Edge/Workers entrypoint (`edge-light` / `workerd`) with ZERO embedded base64 WASM bytes.
 * Pass a precompiled WebAssembly.Module via `{ wasm: wasmModule }`.
 */
export function createUnderhook(options: CreateUnderhookOptions = {}): Promise<Underhook> {
  return createUnderhookWithLoader(options);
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

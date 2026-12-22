import type { AuthOutcome, WasmInput, WasmRuntimeLike } from "./types";

interface WasmExports {
  memory: WebAssembly.Memory;
  uh_alloc(len: number): number;
  uh_dealloc(ptr: number, len: number): void;
  uh_gateway_new(ptr: number, len: number): number;
  uh_gateway_free(handle: number): void;
  uh_gateway_fork(handle: number, ptr: number, len: number): number;
  uh_gateway_handle_request(handle: number, ptr: number, len: number): bigint;
  uh_gateway_complete_first_party_post(handle: number, ptr: number, len: number): bigint;
  uh_gateway_release_slot(handle: number, token: bigint): void;
  uh_gateway_load_signed_feed(handle: number, ptr: number, len: number): bigint;
  uh_gateway_load_intelligence(handle: number, ptr: number, len: number): bigint;
  uh_gateway_check_auth_shield(handle: number, ptr: number, len: number): bigint;
  uh_gateway_record_auth_outcome(handle: number, ptr: number, len: number): void;
  uh_gateway_evaluate_stateless(handle: number, ptr: number, len: number): bigint;
  uh_hash_bucket_key(ptr: number, len: number): bigint;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const SHIFT_32 = BigInt(32);
const MASK_32 = BigInt(0xffffffff);

export class UnderhookWasmRuntime implements WasmRuntimeLike {
  private readonly ex: WasmExports;
  constructor(instance: WebAssembly.Instance) {
    this.ex = instance.exports as unknown as WasmExports;
  }

  private withStr<T>(val: string, fn: (ptr: number, len: number) => T): T {
    const bytes = enc.encode(val);
    if (bytes.byteLength === 0) return fn(0, 0);
    const ptr = this.ex.uh_alloc(bytes.byteLength);
    if (ptr === 0) throw new Error("underhook WASM allocation failed");
    new Uint8Array(this.ex.memory.buffer, ptr, bytes.byteLength).set(bytes);
    try {
      return fn(ptr, bytes.byteLength);
    } finally {
      this.ex.uh_dealloc(ptr, bytes.byteLength);
    }
  }

  private unpack(packed: bigint): string {
    const ptr = Number((packed >> SHIFT_32) & MASK_32);
    const len = Number(packed & MASK_32);
    if (ptr === 0 || len === 0) return "";
    const out = dec.decode(new Uint8Array(this.ex.memory.buffer, ptr, len));
    this.ex.uh_dealloc(ptr, len);
    return out;
  }

  gatewayNew(configJson: string): number {
    const h = this.withStr(configJson, (p, l) => this.ex.uh_gateway_new(p, l));
    if (h === 0) throw new Error("uh_gateway_new failed (invalid config or CIDR)");
    return h;
  }
  gatewayFree(handle: number): void {
    this.ex.uh_gateway_free(handle);
  }
  gatewayFork(handle: number, configJson: string): number {
    const h = this.withStr(configJson, (p, l) => this.ex.uh_gateway_fork(handle, p, l));
    if (h === 0) throw new Error("uh_gateway_fork failed");
    return h;
  }
  gatewayHandleRequest(handle: number, rawHttpJson: string): string {
    return this.unpack(this.withStr(rawHttpJson, (p, l) => this.ex.uh_gateway_handle_request(handle, p, l)));
  }
  gatewayCompleteFirstPartyPost(handle: number, rawHttpJson: string, outcomeJson: string): string {
    const payload = `{"request":${rawHttpJson},"outcome":${outcomeJson}}`;
    return this.unpack(this.withStr(payload, (p, l) => this.ex.uh_gateway_complete_first_party_post(handle, p, l)));
  }
  gatewayReleaseSlot(handle: number, slotToken: number): void {
    if (Number.isFinite(slotToken) && slotToken > 0)
      this.ex.uh_gateway_release_slot(handle, BigInt(Math.trunc(slotToken)));
  }
  gatewayLoadSignedFeed(
    handle: number,
    envelopeJson: string,
    pubkeyB64: string,
    nowMs: number,
    publicKeys?: Record<string, string>,
  ): string {
    const payload = JSON.stringify({
      envelope_json: envelopeJson,
      public_key_b64: pubkeyB64,
      now_ms: Math.trunc(nowMs),
      ...(publicKeys !== undefined ? { public_keys: publicKeys } : {}),
    });
    return this.unpack(this.withStr(payload, (p, l) => this.ex.uh_gateway_load_signed_feed(handle, p, l)));
  }
  gatewayLoadIntelligence(handle: number, intelJson: string): string {
    return this.unpack(this.withStr(intelJson, (p, l) => this.ex.uh_gateway_load_intelligence(handle, p, l)));
  }
  gatewayCheckAuthShield(
    handle: number,
    peerIp: string | null,
    headers: Array<[string, string]>,
    nowMs: number,
    keyCheckCost?: number,
  ): string {
    const body = JSON.stringify({
      peer_ip: peerIp,
      headers,
      now_ms: Math.trunc(nowMs),
      ...(keyCheckCost !== undefined ? { key_check_cost: keyCheckCost } : {}),
    });
    return this.unpack(this.withStr(body, (p, l) => this.ex.uh_gateway_check_auth_shield(handle, p, l)));
  }
  gatewayRecordAuthOutcome(handle: number, shieldKey: string, outcome: AuthOutcome, nowMs: number): void {
    const body = JSON.stringify({ shield_key: shieldKey, outcome, now_ms: Math.trunc(nowMs) });
    this.withStr(body, (p, l) => this.ex.uh_gateway_record_auth_outcome(handle, p, l));
  }
  gatewayEvaluateStateless(handle: number, rawHttpJson: string): string {
    return this.unpack(this.withStr(rawHttpJson, (p, l) => this.ex.uh_gateway_evaluate_stateless(handle, p, l)));
  }
  hashBucketKey(secret: string, namespace: string, subject: string, tier: string): string {
    const raw = this.unpack(
      this.withStr(JSON.stringify({ secret, namespace, subject, tier }), (p, l) => this.ex.uh_hash_bucket_key(p, l)),
    );
    if (!raw) return "";
    return (JSON.parse(raw) as { key?: string }).key ?? "";
  }
}

export async function loadUnderhookWasmFromModule(module: WebAssembly.Module): Promise<UnderhookWasmRuntime> {
  return new UnderhookWasmRuntime(await WebAssembly.instantiate(module, {}));
}

export async function loadUnderhookWasmFromBytes(bytes: Uint8Array | ArrayBuffer): Promise<UnderhookWasmRuntime> {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const copy = new ArrayBuffer(view.byteLength);
  new Uint8Array(copy).set(view);
  return new UnderhookWasmRuntime((await WebAssembly.instantiate(copy, {})).instance);
}

export async function resolveWasmRuntime(
  wasm?: WasmInput,
  fallbackLoader?: () => Promise<WasmRuntimeLike>,
): Promise<WasmRuntimeLike> {
  if (wasm) {
    if ("gatewayHandleRequest" in wasm) return wasm;
    if (typeof WebAssembly !== "undefined" && wasm instanceof WebAssembly.Module)
      return loadUnderhookWasmFromModule(wasm);
    return loadUnderhookWasmFromBytes(wasm as Uint8Array | ArrayBuffer);
  }
  if (fallbackLoader) return fallbackLoader();
  throw new Error(
    'Edge/Workers runtime requires `{ wasm: wasmModule }` (import wasmModule from "@underhook/sdk/underhook_wasm.wasm").',
  );
}

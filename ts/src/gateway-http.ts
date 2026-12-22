import { validatePolicyOptions } from "./local-block";
import type {
  BodyReadOutcome,
  CreateUnderhookOptions,
  DecisionData,
  HttpAction,
  RawHttpRequest,
  ResolveRequestOverrides,
  WasmRuntimeLike,
} from "./types";
import { createUnderhookWithLoader, normalizeMode, type Underhook } from "./underhook";

const enc = new TextEncoder();
const dec = new TextDecoder();

function concatBytes(chunks: Uint8Array[], total: number): string {
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return dec.decode(merged);
}

export function generateEntropyHex(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  return out;
}

export function mergeDebugVary(existing: string | undefined): string | null {
  if (!existing) return "X-Underhook-Debug-Key";
  const parts = existing.split(",").map((p) => p.trim());
  if (parts.includes("*") || parts.some((p) => p.toLowerCase() === "x-underhook-debug-key")) return null;
  return `${existing}, X-Underhook-Debug-Key`;
}

export function applyDebugCacheGuard(headers: Headers): void {
  headers.set("Cache-Control", "private, no-store");
  const nextVary = mergeDebugVary(headers.get("Vary") ?? undefined);
  if (nextVary) headers.set("Vary", nextVary);
}

export function scheduleTelemetryFlush(gw: Underhook, waitUntil?: (p: Promise<unknown>) => void): void {
  if (!gw.isTelemetryEnabled || gw.pendingTelemetryCount() === 0) return;
  const p = gw.flush({ skipIfInFlight: true }).catch(() => undefined);
  try {
    if (waitUntil) waitUntil(p);
    else void p;
  } catch {
    void p;
  }
}

export function applyWebResponseHeaders(
  response: Response,
  addHeaders: Array<[string, string]>,
  debugGuard: boolean,
): Response {
  const isWs = response.status === 101 || Boolean((response as { webSocket?: unknown }).webSocket);
  if (isWs || (addHeaders.length === 0 && !debugGuard)) return response;
  const outH = new Headers(response.headers);
  for (const [k, v] of addHeaders) {
    if (k.toLowerCase() === "set-cookie") outH.append(k, v);
    else outH.set(k, v);
  }
  if (debugGuard) applyDebugCacheGuard(outH);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers: outH });
}

export async function readBoundedWebBody(
  request: Request,
  maxBytes: number,
  timeoutMs: number,
): Promise<BodyReadOutcome> {
  const declared = Number.parseInt(request.headers.get("content-length") ?? "", 10);
  if (Number.isFinite(declared) && declared > maxBytes) return { outcome: "too_large" };
  const stream = request.body;
  if (!stream || typeof stream.getReader !== "function") {
    try {
      const text = await request.text();
      return enc.encode(text).byteLength > maxBytes ? { outcome: "too_large" } : { outcome: "ok", body: text };
    } catch {
      return { outcome: "read_error" };
    }
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  const deadline = Date.now() + timeoutMs;
  try {
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        await reader.cancel().catch(() => {});
        return { outcome: "timed_out" };
      }
      let timer: ReturnType<typeof setTimeout> | undefined;
      const raced = await Promise.race([
        reader.read().then((r) => ({ done: false as const, r })),
        new Promise<{ done: true }>((resolve) => {
          timer = setTimeout(() => resolve({ done: true }), remaining);
        }),
      ]).finally(() => clearTimeout(timer));
      if (raced.done) {
        await reader.cancel().catch(() => {});
        return { outcome: "timed_out" };
      }
      if (raced.r.done) break;
      if (raced.r.value) {
        total += raced.r.value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { outcome: "too_large" };
        }
        chunks.push(raced.r.value);
      }
    }
  } catch {
    return { outcome: "read_error" };
  }
  return { outcome: "ok", body: concatBytes(chunks, total) };
}

export interface NodeStreamLike {
  on?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
}

export function readNodeStreamBody(
  preParsed: unknown,
  stream: NodeStreamLike | undefined,
  maxBytes: number,
  timeoutMs: number,
): Promise<BodyReadOutcome> {
  if (preParsed !== undefined) {
    const body = typeof preParsed === "string" ? preParsed : JSON.stringify(preParsed);
    return Promise.resolve(enc.encode(body).byteLength > maxBytes ? { outcome: "too_large" } : { outcome: "ok", body });
  }
  if (!stream || typeof stream.on !== "function") return Promise.resolve({ outcome: "ok", body: "" });
  return new Promise<BodyReadOutcome>((resolve) => {
    const chunks: Uint8Array[] = [];
    let total = 0;
    let settled = false;
    const finish = (outcome: BodyReadOutcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stream.removeListener?.("data", onData);
      stream.removeListener?.("end", onEnd);
      stream.removeListener?.("error", onErr);
      resolve(outcome);
    };
    const timer = setTimeout(() => finish({ outcome: "timed_out" }), timeoutMs);
    const onData = (chunk: unknown) => {
      const bytes = chunk instanceof Uint8Array ? chunk : typeof chunk === "string" ? enc.encode(chunk) : null;
      if (!bytes) return;
      total += bytes.byteLength;
      if (total > maxBytes) finish({ outcome: "too_large" });
      else chunks.push(bytes);
    };
    const onEnd = () => finish({ outcome: "ok", body: concatBytes(chunks, total) });
    const onErr = () => finish({ outcome: "read_error" });
    stream.on?.("data", onData);
    stream.on?.("end", onEnd);
    stream.on?.("error", onErr);
  });
}

export function applyNodeHeaders(
  setHeader: (name: string, value: string | string[]) => unknown,
  getHeader: ((name: string) => string | number | string[] | undefined) | undefined,
  pairs: Array<[string, string]>,
  debugGuard: boolean,
): void {
  const cookies: string[] = [];
  for (const [k, v] of pairs) {
    if (k.toLowerCase() === "set-cookie") cookies.push(v);
    else setHeader(k, v);
  }
  if (cookies.length > 0) {
    const existing = getHeader?.("Set-Cookie");
    const prev = Array.isArray(existing) ? existing : typeof existing === "string" ? [existing] : [];
    setHeader("Set-Cookie", [...prev, ...cookies]);
  }
  if (debugGuard) {
    setHeader("Cache-Control", "private, no-store");
    const varyRaw = getHeader?.("Vary");
    const nextVary = mergeDebugVary(
      Array.isArray(varyRaw) ? varyRaw.join(", ") : typeof varyRaw === "string" ? varyRaw : undefined,
    );
    if (nextVary) setHeader("Vary", nextVary);
  }
}

export function headersToPairs(headers: Headers): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  headers.forEach((v, k) => {
    out.push([k, v]);
  });
  return out;
}

export function recordHeadersToPairs(headers: Record<string, string | string[] | undefined>): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") out.push([k, v]);
    else if (Array.isArray(v)) for (const item of v) out.push([k, item]);
  }
  return out;
}

export function mapResolveOverrides(r?: ResolveRequestOverrides): RawHttpRequest["overrides"] | undefined {
  if (!r) return undefined;
  return {
    ...(r.clientIp !== undefined ? { client_ip: r.clientIp } : {}),
    ...(r.exempt !== undefined ? { exempt: r.exempt } : {}),
    ...(r.authenticated !== undefined ? { authenticated: r.authenticated } : {}),
    ...(r.principalId !== undefined ? { principal_id: r.principalId } : {}),
    ...(r.tier !== undefined ? { tier: r.tier } : {}),
    ...(r.cost !== undefined ? { cost: r.cost } : {}),
    ...(r.mode !== undefined ? { mode_override: normalizeMode(r.mode) } : {}),
    ...(r.allowInterstitial !== undefined ? { allow_interstitial: r.allowInterstitial } : {}),
    ...(r.policyAction !== undefined ? { policy_action: r.policyAction } : {}),
  };
}

export function buildRawHttpRequestFromWeb(
  request: Request,
  extra?: {
    peerIp?: string | null;
    asn?: number | null;
    country?: string | null;
    httpProtocol?: string | null;
    sslProtocol?: string | null;
    tlsCipher?: string | null;
    tcpRttBucket?: string | null;
    cfColo?: string | null;
    ja4?: string | null;
    h2PseudoOrder?: string | null;
    wireHeaderOrderDrift?: boolean;
    wireHeaderOrderPreserved?: boolean;
    overrides?: RawHttpRequest["overrides"];
    nowMs?: number;
  },
): RawHttpRequest {
  let rawPathAndQuery = "/";
  let host: string | null = null;
  let isTls: boolean | null = null;
  try {
    const parsed = new URL(request.url);
    host = parsed.host || null;
    if (parsed.protocol === "https:") isTls = true;
    const sep = request.url.indexOf("://");
    const pStart = sep !== -1 ? request.url.indexOf("/", sep + 3) : -1;
    const hStart = sep !== -1 ? request.url.indexOf("#", sep + 3) : -1;
    rawPathAndQuery =
      pStart !== -1 && (hStart === -1 || pStart < hStart)
        ? hStart === -1
          ? request.url.slice(pStart)
          : request.url.slice(pStart, hStart)
        : `${parsed.pathname}${parsed.search}`;
  } catch {
    /* relative/malformed URL */
  }
  return {
    method: request.method || "GET",
    raw_path_and_query: rawPathAndQuery,
    host,
    peer_ip: extra?.peerIp ?? null,
    is_tls: isTls,
    headers: headersToPairs(request.headers),
    wire_header_order_preserved: Boolean(extra?.wireHeaderOrderPreserved),
    now_ms: extra?.nowMs ?? Date.now(),
    entropy_hex: generateEntropyHex(),
    runtime: {
      asn: extra?.asn ?? null,
      country: extra?.country ?? null,
      ...(extra?.httpProtocol ? { http_protocol: extra.httpProtocol } : {}),
      ...(extra?.sslProtocol ? { ssl_protocol: extra.sslProtocol } : {}),
      ...(extra?.tlsCipher ? { tls_cipher: extra.tlsCipher } : {}),
      ...(extra?.tcpRttBucket ? { tcp_rtt_bucket: extra.tcpRttBucket } : {}),
      ...(extra?.cfColo ? { cf_colo: extra.cfColo } : {}),
      ...(extra?.ja4 ? { ja4: extra.ja4 } : {}),
      ...(extra?.h2PseudoOrder ? { h2_pseudo_order: extra.h2PseudoOrder } : {}),
      ...(extra?.wireHeaderOrderDrift ? { wire_header_order_drift: true } : {}),
    },
    overrides: extra?.overrides,
  };
}

export interface WebGatewayExecuteOptions {
  onBlocked?: (decision: DecisionData, request: Request) => Response | Promise<Response>;
  onDecision?: (decision: DecisionData, request: Request) => void | Promise<void>;
  onError?: (err: unknown) => void;
}

export function responseFromGatewayRespond(action: Extract<HttpAction, { action: "respond" }>): Response {
  const headers = new Headers();
  for (const [k, v] of action.headers) headers.append(k, v);
  const body = action.status === 204 || action.status === 304 || action.body.length === 0 ? null : action.body;
  return new Response(body, { status: action.status, headers });
}

export async function finalizeWebRespond(
  action: Extract<HttpAction, { action: "respond" }>,
  request: Request,
  onBlocked?: (decision: DecisionData, request: Request) => Response | Promise<Response>,
): Promise<Response> {
  let response = responseFromGatewayRespond(action);
  if (onBlocked && action.decision && (action.kind === "blocked" || action.kind === "pow_challenge")) {
    try {
      const custom = await onBlocked(action.decision, request);
      const merged = new Headers(custom.headers);
      for (const [k, v] of action.headers) if (k.toLowerCase() === "set-cookie") merged.append("Set-Cookie", v);
      if (action.debug_cache_guard) applyDebugCacheGuard(merged);
      response = new Response(custom.body, { status: custom.status, statusText: custom.statusText, headers: merged });
    } catch {
      /* fall back to Rust-shaped Respond */
    }
  }
  return response;
}

export async function runWebAction(gw: Underhook, request: Request, rawHttp: RawHttpRequest): Promise<HttpAction> {
  const action = gw.handleRequest(rawHttp);
  return action.action === "read_body"
    ? gw.completeFirstPartyPost(rawHttp, await readBoundedWebBody(request, action.max_bytes, action.timeout_ms))
    : action;
}

async function relayCloudSensorToResponse(
  gateway: Underhook,
  action: Extract<HttpAction, { action: "relay_cloud_sensor" }>,
  readBody: (maxBytes: number, timeoutMs: number) => Promise<BodyReadOutcome>,
): Promise<{ status: number; headers: Array<[string, string]>; body: string }> {
  const relayCfg = gateway.getCloudSensorRelayConfig();
  if (!relayCfg) {
    return {
      status: 503,
      headers: [
        ["Content-Type", "application/json; charset=utf-8"],
        ["Cache-Control", "private, no-store"],
        ["X-Underhook-Ref", action.ref_id],
      ],
      body: JSON.stringify({ error: "cloud_sensor_unavailable" }),
    };
  }
  let bodyText: string | undefined;
  if (action.method === "POST") {
    const outcome = await readBody(action.max_body_bytes, action.timeout_ms);
    if (outcome.outcome === "too_large") {
      return {
        status: 413,
        headers: [
          ["Content-Type", "application/json; charset=utf-8"],
          ["Cache-Control", "private, no-store"],
        ],
        body: JSON.stringify({ error: "payload_too_large" }),
      };
    }
    if (outcome.outcome === "timed_out") {
      return {
        status: 408,
        headers: [
          ["Content-Type", "application/json; charset=utf-8"],
          ["Cache-Control", "private, no-store"],
        ],
        body: JSON.stringify({ error: "request_timeout" }),
      };
    }
    if (outcome.outcome !== "ok") {
      return {
        status: 400,
        headers: [
          ["Content-Type", "application/json; charset=utf-8"],
          ["Cache-Control", "private, no-store"],
        ],
        body: JSON.stringify({ error: "invalid_payload" }),
      };
    }
    bodyText = outcome.body;
  }
  const reqHeaders: Record<string, string> = {
    Authorization: `Bearer ${relayCfg.apiKey}`,
    "X-Underhook-Visitor-Ua": action.visitor_ua,
  };
  if (action.visitor_ip) reqHeaders["X-Underhook-Visitor-Ip"] = action.visitor_ip;
  if (action.visitor_host) reqHeaders["X-Underhook-Host"] = action.visitor_host;
  if (action.visitor_accept_encoding) {
    reqHeaders["X-Underhook-Visitor-Accept-Encoding"] = action.visitor_accept_encoding;
  }
  if (action.visitor_ja4) reqHeaders["X-Underhook-Visitor-Ja4"] = action.visitor_ja4;
  if (action.visitor_h2_pseudo) reqHeaders["X-Underhook-Visitor-H2-Pseudo"] = action.visitor_h2_pseudo;
  if (action.wire_order_drift) reqHeaders["X-Underhook-Wire-Order-Drift"] = "1";
  if (action.visitor_plain_http) reqHeaders["X-Underhook-Visitor-Plain-Http"] = "1";
  if (action.method === "POST") reqHeaders["Content-Type"] = "application/json";

  try {
    const fetchFn = relayCfg.fetchFn;
    const resp = await fetchFn(`${relayCfg.baseUrl}/${action.endpoint}`, {
      method: action.method === "HEAD" ? "GET" : action.method,
      headers: reqHeaders,
      ...(bodyText !== undefined ? { body: bodyText } : {}),
      signal: AbortSignal.timeout(Math.max(1_000, action.timeout_ms)),
    });
    const text = action.method === "HEAD" ? "" : await resp.text();
    const isAntiOracleError = resp.status === 403 || resp.status === 429 || resp.status === 502 || resp.status === 503;
    const upstreamCacheControl = resp.headers.get("cache-control");
    const cacheControl =
      isAntiOracleError && !upstreamCacheControl?.toLowerCase().includes("no-store")
        ? "private, no-store"
        : (upstreamCacheControl ?? "private, no-store");
    const outHeaders: Array<[string, string]> = [
      ["Content-Type", resp.headers.get("content-type") ?? "application/json; charset=utf-8"],
      ["Cache-Control", cacheControl],
      ["X-Content-Type-Options", "nosniff"],
      ["X-Robots-Tag", "noindex, nofollow"],
    ];
    if (isAntiOracleError) {
      outHeaders.push(["X-Underhook-Ref", action.ref_id]);
    }
    if (action.endpoint === "t" && resp.ok && text) {
      try {
        const parsed = JSON.parse(text) as { request_token?: string; max_age_s?: number };
        if (typeof parsed.request_token === "string" && parsed.request_token.length > 0) {
          const maxAge = Math.max(60, Math.min(86_400, Math.floor(parsed.max_age_s ?? 900)));
          const secureAttr = action.secure_cookie ? "; Secure" : "";
          outHeaders.push([
            "Set-Cookie",
            `${action.cookie_name}=${parsed.request_token}; Path=/; HttpOnly; SameSite=${action.same_site}; Max-Age=${maxAge}${secureAttr}`,
          ]);
        }
      } catch {
        /* pass upstream JSON body through as-is */
      }
    }
    return { status: resp.status, headers: outHeaders, body: text };
  } catch {
    return {
      status: 502,
      headers: [
        ["Content-Type", "application/json; charset=utf-8"],
        ["Cache-Control", "private, no-store"],
        ["X-Underhook-Ref", action.ref_id],
      ],
      body: JSON.stringify({ error: "cloud_sensor_unavailable" }),
    };
  }
}

export async function executeWebGatewayRequest(
  gateway: Underhook,
  request: Request,
  rawHttp: RawHttpRequest,
  next: (enrichedRequest: Request, decision?: DecisionData) => Response | Promise<Response>,
  options: WebGatewayExecuteOptions = {},
): Promise<Response> {
  let action: HttpAction;
  try {
    action = await runWebAction(gateway, request, rawHttp);
  } catch (err) {
    try {
      options.onError?.(err);
    } catch {}
    return next(request);
  }
  if (action.action === "exempt") {
    const h = new Headers(request.headers);
    for (const k of action.strip_request_headers) h.delete(k);
    return next(new Request(request, { headers: h }));
  }
  if (action.action === "relay_cloud_sensor") {
    const relayed = await relayCloudSensorToResponse(gateway, action, (maxBytes, timeoutMs) =>
      readBoundedWebBody(request, maxBytes, timeoutMs),
    );
    const headers = new Headers();
    for (const [k, v] of relayed.headers) headers.append(k, v);
    return new Response(relayed.body.length === 0 ? null : relayed.body, { status: relayed.status, headers });
  }
  if (action.action === "respond") {
    if (action.decision && options.onDecision) await options.onDecision(action.decision, request);
    const response = await finalizeWebRespond(action, request, options.onBlocked);
    if (action.telemetry_event) {
      action.telemetry_event.status = response.status;
      gateway.recordTelemetry(action.telemetry_event);
    }
    return response;
  }
  if (action.action !== "forward") return next(request);
  try {
    if (options.onDecision) await options.onDecision(action.decision, request);
    const reqH = new Headers(request.headers);
    for (const k of action.strip_request_headers) reqH.delete(k);
    for (const [k, v] of action.add_request_headers) reqH.set(k, v);
    const response = await next(new Request(request, { headers: reqH }), action.decision);
    if (action.telemetry_event) {
      action.telemetry_event.status = response.status;
      gateway.recordTelemetry(action.telemetry_event);
    }
    return applyWebResponseHeaders(response, action.add_response_headers, action.debug_cache_guard);
  } finally {
    gateway.releaseSlot(action.slot_token);
  }
}

export interface NodeGatewayHooks {
  headers: Record<string, string | string[] | undefined>;
  rawHttp: () => Promise<RawHttpRequest>;
  readBody: (maxBytes: number, timeoutMs: number) => Promise<BodyReadOutcome>;
  setDecision: (d: DecisionData) => void;
  setHeader: (name: string, value: string | string[]) => unknown;
  getHeader?: (name: string) => string | number | string[] | undefined;
  getStatus: () => number | undefined;
  sendRespond: (status: number, body: string) => unknown;
  onFinish?: (fn: () => void) => void;
  onNext: () => unknown;
  onDecision?: (d: DecisionData) => void | Promise<void>;
  onBlocked?: (d: DecisionData) => unknown | Promise<unknown>;
  onError?: (err: unknown) => void;
}

export async function executeNodeGatewayRequest(
  getGateway: () => Promise<Underhook>,
  h: NodeGatewayHooks,
): Promise<unknown> {
  let gw: Underhook;
  let action: HttpAction;
  try {
    gw = await getGateway();
    const rawHttp = await h.rawHttp();
    action = gw.handleRequest(rawHttp);
    if (action.action === "read_body") {
      action = gw.completeFirstPartyPost(rawHttp, await h.readBody(action.max_bytes, action.timeout_ms));
    }
  } catch (err) {
    h.onError?.(err);
    return h.onNext();
  }
  if (action.action === "exempt") {
    for (const k of action.strip_request_headers) delete h.headers[k.toLowerCase()];
    return h.onNext();
  }
  if (action.action === "relay_cloud_sensor") {
    const relayed = await relayCloudSensorToResponse(gw, action, h.readBody);
    applyNodeHeaders(h.setHeader, h.getHeader, relayed.headers, false);
    return h.sendRespond(relayed.status, relayed.body);
  }
  if (action.action === "respond") {
    if (action.decision) {
      h.setDecision(action.decision);
      if (h.onDecision) await h.onDecision(action.decision);
    }
    if (h.onBlocked && action.decision && (action.kind === "blocked" || action.kind === "pow_challenge")) {
      applyNodeHeaders(
        h.setHeader,
        h.getHeader,
        action.headers.filter(([k]) => k.toLowerCase() === "set-cookie"),
        action.debug_cache_guard,
      );
      try {
        const out = await h.onBlocked(action.decision);
        if (action.telemetry_event) {
          action.telemetry_event.status = h.getStatus() ?? action.status;
          gw.recordTelemetry(action.telemetry_event);
        }
        return out;
      } catch {}
    }
    applyNodeHeaders(h.setHeader, h.getHeader, action.headers, action.debug_cache_guard);
    if (action.telemetry_event) {
      action.telemetry_event.status = action.status;
      gw.recordTelemetry(action.telemetry_event);
    }
    return h.sendRespond(action.status, action.body);
  }
  if (action.action !== "forward") return h.onNext();
  h.setDecision(action.decision);
  let released = false;
  const finalize = () => {
    if (released) return;
    released = true;
    gw.releaseSlot(action.slot_token);
    if (action.telemetry_event) {
      action.telemetry_event.status = h.getStatus();
      gw.recordTelemetry(action.telemetry_event);
    }
  };
  try {
    if (h.onDecision) await h.onDecision(action.decision);
    for (const k of action.strip_request_headers) delete h.headers[k.toLowerCase()];
    for (const [k, v] of action.add_request_headers) h.headers[k.toLowerCase()] = v;
    if (action.add_response_headers.length > 0 || action.debug_cache_guard) {
      applyNodeHeaders(h.setHeader, h.getHeader, action.add_response_headers, action.debug_cache_guard);
    }
    if (h.onFinish) h.onFinish(finalize);
    else finalize();
    return h.onNext();
  } catch (err) {
    finalize();
    throw err;
  }
}

export interface GatewayAdapterBaseOptions extends CreateUnderhookOptions {
  underhook?: Underhook;
  onError?: (err: unknown) => void;
}

export function createGatewayResolver(
  options: GatewayAdapterBaseOptions,
  fallbackLoader?: () => Promise<WasmRuntimeLike>,
): () => Promise<Underhook> {
  validatePolicyOptions(options);
  if (options.underhook) {
    const parent = options.underhook;
    let forked: Underhook | null = null;
    const hasOverrides = [
      options.mode,
      options.block,
      options.site,
      options.firstPartyProxy,
      options.first_party,
      options.debugKey,
      options.blockedResponseFormat,
      options.routes,
      options.proxy,
      options.response,
      options.defaults?.acquireSlot,
      options.acquire_slot,
      options.routine_allow_sample_rate,
      options.routineAllowSampleRate,
      options.sitemap_protection,
      options.sitemapProtection,
      options.privacyMode,
      options.privacy_mode,
      options.cloud,
      options.apiKey,
      options.cloudApiKey,
      options.endpoint,
      options.cloudEndpoint,
      options.feedEndpoint,
      options.ingestEndpoint,
      options.telemetry,
      options.publicKeyB64,
      options.cloudPublicKeyB64,
      options.publicKeys,
      options.cloudFetch,
      options.telemetryBatchSize,
      options.flushIntervalMs,
    ].some((v) => v !== undefined);
    return async () => {
      if (!hasOverrides) return parent;
      if (!forked) {
        const { underhook: _u, onError: _e, ...rest } = options;
        forked = parent.fork(rest);
      }
      return forked;
    };
  }
  let cached: Promise<Underhook> | null = null;
  return () => {
    if (!cached) {
      cached = createUnderhookWithLoader(options, fallbackLoader).catch((err) => {
        cached = null;
        throw err;
      });
    }
    return cached;
  };
}

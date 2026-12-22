import {
  buildCloudHeaders,
  canonicalKeyMaterial,
  type DeprecationWarnState,
  feedIdentityKey,
  hasConfiguredFeedKey,
  inspectCloudDeprecationHeaders,
  resolveFeedEndpoint,
  resolveIngestEndpoint,
  resolveTelemetryEnabled,
  trimNonEmpty,
} from "../cloud-meta";
import {
  buildRawHttpRequestFromWeb,
  executeWebGatewayRequest,
  type GatewayAdapterBaseOptions,
  mapResolveOverrides,
  scheduleTelemetryFlush,
} from "../gateway-http";
import { validatePolicyOptions } from "../local-block";
import type { CloudOptions, DecisionData, ResolveRequestOverrides } from "../types";
import {
  createUnderhookWithLoader,
  extractCloudOptions,
  mergeForkCloudOptions,
  normalizeGatewayConfig,
  type Underhook,
} from "../underhook";
import {
  computeJitteredTtlMs,
  matchesPathPrefix,
  matchesStaticBypassPrefix,
  maybeInjectSensorScript,
  normalizeEdgeHost,
  preVerifySignedFeedWebCrypto,
  scrubUnderhookRequestHeaders,
} from "./cloudflare-edge";

export {
  computeJitteredTtlMs,
  matchesPathPrefix,
  matchesStaticBypassPrefix,
  maybeInjectSensorScript,
  normalizeEdgeHost,
  preVerifySignedFeedWebCrypto,
  scrubUnderhookRequestHeaders,
};

export interface CloudflareRequest extends Request {
  cf?: { asn?: number; country?: string; [key: string]: unknown };
}
export interface CloudflareExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?: () => void;
}
export interface CloudflareCacheLike {
  match(request: Request | string): Promise<Response | undefined>;
  put(request: Request | string, response: Response): Promise<void>;
}
export interface CloudflareAdapterOptions<Env = unknown> extends GatewayAdapterBaseOptions {
  resolveOptions?: (request: CloudflareRequest, env: Env) => ResolveRequestOverrides | Promise<ResolveRequestOverrides>;
  onBlocked?: (decision: DecisionData, request: CloudflareRequest, env: Env) => Response | Promise<Response>;
  onDecision?: (decision: DecisionData, request: CloudflareRequest, env: Env) => void | Promise<void>;
  feedCache?: CloudflareCacheLike;
  feedCacheTtlSeconds?: number;
  /**
   * Explicit URL path prefixes (e.g. `["/_next/static/", "/assets/"]`) skipped before WASM on
   * `GET`/`HEAD` only. Never extension-based; dot-segments and malformed encodings fail closed.
   */
  staticBypassPrefixes?: readonly string[];
  /**
   * Opt-in Cloudflare `HTMLRewriter` injection of `<script src="/_uh/s.js" defer></script>` on
   * `200 OK` `text/html` origin responses (for non-TS origins like Python, Go, Rails, PHP).
   */
  injectSensorScript?: boolean;
  /** First-party sensor script path injected when `injectSensorScript: true` (default `"/_uh/s.js"`). */
  sensorScriptPath?: string;
}

const FEED_CACHE_KEY_PREFIX = "https://underhook.internal/feed-bundle/v1/";
const MAX_CACHED = 8;
const ADAPTER_KEYS = new Set([
  "underhook",
  "wasm",
  "onError",
  "resolveOptions",
  "onBlocked",
  "onDecision",
  "feedCache",
  "feedCacheTtlSeconds",
  "staticBypassPrefixes",
  "injectSensorScript",
  "sensorScriptPath",
]);

function stripAdapterKeys<Env>(opts: CloudflareAdapterOptions<Env>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(opts)) if (v !== undefined && !ADAPTER_KEYS.has(k)) out[k] = v;
  return out;
}

async function sha256Hex16(raw: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw)));
  return Array.from(bytes.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec)
    .filter((k) => rec[k] !== undefined && typeof rec[k] !== "function")
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(rec[k])}`).join(",")}}`;
}

function evictOldest<V>(map: Map<string, V>, onEvict: (v: V) => void): void {
  if (map.size < MAX_CACHED) return;
  const k = map.keys().next().value;
  if (!k) return;
  const v = map.get(k);
  map.delete(k);
  if (v !== undefined) onEvict(v);
}

interface FeedSyncSlot extends DeprecationWarnState {
  rootGwPromise: Promise<Underhook>;
  rootGw: Underhook | null;
  lastFeedSyncAt: number;
  nextFeedSyncAt: number;
  lastFeedEtag: string | null;
  loadedOnce: boolean;
  feedCooldownUntil: number;
  feedSyncInFlight: Promise<void> | null;
}

interface CacheEntry {
  promise: Promise<Underhook>;
  gw: Underhook | null;
}

async function verifyAndLoadFeedText(gw: Underhook, text: string): Promise<boolean> {
  const nowMs = Date.now();
  const pre = await preVerifySignedFeedWebCrypto(text, gw.cloud, nowMs);
  if (pre === "invalid") return false;
  const keys = gw.cloud.publicKeys;
  if (keys && Object.keys(keys).length > 0) return gw.loadSignedFeedWithKeyring(text, keys, nowMs).ok;
  const pub = trimNonEmpty(gw.cloud.publicKeyB64);
  return pub ? gw.loadSignedFeed(text, pub, nowMs).ok : false;
}

async function executeFeedSync<Env>(
  gw: Underhook,
  opts: CloudflareAdapterOptions<Env>,
  state: FeedSyncSlot,
  apiKey: string,
  ttlS: number,
  cache: CloudflareCacheLike | undefined,
): Promise<void> {
  const feedUrl = resolveFeedEndpoint(gw.cloud);
  const expectedTag = trimNonEmpty(opts.expectedTenantTag ?? opts.expected_tenant_tag) ?? "";
  const keyUrl = cache
    ? `${FEED_CACHE_KEY_PREFIX}${await sha256Hex16(`${feedUrl}:${apiKey}:${canonicalKeyMaterial(gw.cloud)}:${expectedTag}`)}`
    : null;
  if (!state.loadedOnce && cache && keyUrl) {
    const hit = await cache.match(keyUrl);
    if (hit && (await verifyAndLoadFeedText(gw, await hit.text()))) {
      const now = Date.now();
      state.loadedOnce = true;
      state.lastFeedSyncAt = now;
      state.nextFeedSyncAt = now + computeJitteredTtlMs(ttlS);
      state.lastFeedEtag = hit.headers.get("etag")?.trim() || null;
      return;
    }
  }
  const headers = buildCloudHeaders(apiKey, { Accept: "application/json" });
  const sentEtag = Boolean(state.loadedOnce && state.lastFeedEtag);
  if (sentEtag && state.lastFeedEtag) headers["If-None-Match"] = state.lastFeedEtag;
  const fetchFn = opts.cloud?.fetch ?? opts.cloudFetch ?? gw.cloud.fetch ?? globalThis.fetch;
  const resp = await fetchFn(feedUrl, {
    method: "GET",
    headers,
    signal: AbortSignal.timeout(gw.cloud.timeoutMs ?? 5_000),
  });
  inspectCloudDeprecationHeaders(resp.headers, state);
  if (resp.status === 304) {
    const now = Date.now();
    if (sentEtag) {
      state.lastFeedSyncAt = now;
      state.nextFeedSyncAt = now + computeJitteredTtlMs(ttlS);
    } else {
      state.feedCooldownUntil = now + 30_000;
    }
    return;
  }
  const text = resp.ok ? await resp.text() : "";
  if (!text || !(await verifyAndLoadFeedText(gw, text))) {
    state.feedCooldownUntil = Date.now() + 30_000;
    return;
  }
  const etag = resp.headers?.get("etag")?.trim() || null;
  const now = Date.now();
  state.loadedOnce = true;
  state.lastFeedSyncAt = now;
  state.nextFeedSyncAt = now + computeJitteredTtlMs(ttlS);
  state.lastFeedEtag = etag;
  if (cache && keyUrl) {
    // Synthetic Worker-private cache key (`underhook.internal/.../<sha256(url+apiKey+keys)>`);
    // Cloudflare `caches.default.put` ignores responses with `Cache-Control: private`.
    const ch: Record<string, string> = {
      "Content-Type": "application/json",
      "Cache-Control": `public, max-age=${ttlS}`,
    };
    if (etag) ch.ETag = etag;
    await cache.put(keyUrl, new Response(text, { headers: ch })).catch(() => {});
  }
}

export function withCloudflareUnderhook<Env = unknown>(
  optionsOrFactory: CloudflareAdapterOptions<Env> | ((env: Env) => CloudflareAdapterOptions<Env>),
  handler: (
    request: CloudflareRequest,
    env: Env,
    ctx: CloudflareExecutionContext,
    decision?: DecisionData,
  ) => Response | Promise<Response>,
): (request: CloudflareRequest, env: Env, ctx: CloudflareExecutionContext) => Promise<Response> {
  const isFactory = typeof optionsOrFactory === "function";
  if (!isFactory) validatePolicyOptions(optionsOrFactory);
  let staticResolver: (() => Promise<Underhook>) | null = null;
  const objectIds = new WeakMap<object, number>();
  let nextId = 1;
  const idOf = (obj: unknown): number => {
    if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return 0;
    const k = obj as object;
    let id = objectIds.get(k);
    if (!id) {
      id = nextId++;
      objectIds.set(k, id);
    }
    return id;
  };

  const feedSlots = new Map<string, FeedSyncSlot>();
  const externalSlots = new WeakMap<Underhook, FeedSyncSlot>();
  const gwCache = new Map<string, CacheEntry>();

  const memoStatic = (build: () => Promise<Underhook>): (() => Promise<Underhook>) => {
    if (!staticResolver) {
      let p: Promise<Underhook> | null = null;
      staticResolver = () =>
        (p ??= build().catch((e) => {
          p = null;
          throw e;
        }));
    }
    return staticResolver;
  };

  const getOrCacheGw = (key: string, build: () => Promise<Underhook>): Promise<Underhook> => {
    let entry = gwCache.get(key);
    if (!entry) {
      evictOldest(gwCache, (e) => e.gw?.dispose());
      const created: CacheEntry = {
        promise: build()
          .then((gw) => {
            created.gw = gw;
            return gw;
          })
          .catch((e) => {
            if (gwCache.get(key) === created) gwCache.delete(key);
            throw e;
          }),
        gw: null,
      };
      gwCache.set(key, created);
      entry = created;
    }
    return entry.promise;
  };

  const getExternalSlot = (gw: Underhook): FeedSyncSlot => {
    let s = externalSlots.get(gw);
    if (!s) {
      s = {
        rootGwPromise: Promise.resolve(gw),
        rootGw: gw,
        lastFeedSyncAt: 0,
        nextFeedSyncAt: 0,
        lastFeedEtag: null,
        loadedOnce: false,
        feedCooldownUntil: 0,
        feedSyncInFlight: null,
      };
      externalSlots.set(gw, s);
    }
    return s;
  };

  const getFeedSlot = (
    key: string,
    opts: CloudflareAdapterOptions<Env>,
    c: CloudOptions,
    expectedTenantTag?: string,
  ): FeedSyncSlot => {
    let s = feedSlots.get(key);
    if (!s) {
      evictOldest(feedSlots, (e) => e.rootGw?.dispose());
      const created: FeedSyncSlot = {
        rootGwPromise: createUnderhookWithLoader({
          wasm: opts.wasm,
          apiKey: c.apiKey,
          endpoint: c.endpoint,
          feedEndpoint: c.feedEndpoint,
          publicKeyB64: c.publicKeyB64,
          publicKeys: c.publicKeys,
          expected_tenant_tag: expectedTenantTag,
          telemetry: false,
          flushIntervalMs: 0,
        })
          .then((r) => {
            created.rootGw = r;
            return r;
          })
          .catch((e) => {
            if (feedSlots.get(key) === created) feedSlots.delete(key);
            throw e;
          }),
        rootGw: null,
        lastFeedSyncAt: 0,
        nextFeedSyncAt: 0,
        lastFeedEtag: null,
        loadedOnce: false,
        feedCooldownUntil: 0,
        feedSyncInFlight: null,
      };
      feedSlots.set(key, created);
      s = created;
    }
    return s;
  };

  const forkSlot = (slot: FeedSyncSlot, norm: CloudflareAdapterOptions<Env>): Promise<Underhook> =>
    slot.rootGwPromise.then((r) => {
      if (norm.intelligence !== undefined && !slot.loadedOnce) r.loadIntelligence(norm.intelligence);
      return r.forkWithExactConfig(norm);
    });

  const resolveForEnv = (env: Env) => {
    const opts = isFactory ? optionsOrFactory(env) : optionsOrFactory;
    if (opts.underhook) {
      const ext = opts.underhook;
      const rest = stripAdapterKeys(opts);
      if (Object.keys(rest).length === 0) {
        return { opts, getGateway: () => Promise.resolve(ext), slot: getExternalSlot(ext) };
      }
      const merged = mergeForkCloudOptions(ext.cloud, rest);
      const slot = feedIdentityKey(ext.cloud) === feedIdentityKey(merged) ? getExternalSlot(ext) : null;
      const build = () => Promise.resolve().then(() => ext.fork(rest));
      const getGateway = isFactory
        ? () => getOrCacheGw(`ext|${idOf(ext)}|${stableJson(rest)}|f${idOf(extractCloudOptions(rest).fetch)}`, build)
        : memoStatic(build);
      return { opts, getGateway, slot };
    }

    const norm: CloudflareAdapterOptions<Env> = {
      ...opts,
      flushIntervalMs: opts.flushIntervalMs ?? opts.cloud?.flushIntervalMs ?? 0,
      proxy: {
        edge_provider: "cloudflare",
        trust_edge_headers: true,
        ...(opts.proxy ?? {}),
        ...(opts.edge_provider !== undefined ? { edge_provider: opts.edge_provider } : {}),
        ...(opts.trust_edge_headers !== undefined ? { trust_edge_headers: opts.trust_edge_headers } : {}),
      },
    };
    const c = extractCloudOptions(norm);
    const key = trimNonEmpty(c.apiKey) ?? "";
    const km = canonicalKeyMaterial(c);
    const fUrl = resolveFeedEndpoint(c);
    const expectedTag = trimNonEmpty(norm.expectedTenantTag ?? norm.expected_tenant_tag);
    const hasFeed = Boolean(key && hasConfiguredFeedKey(c));
    const slot = hasFeed
      ? getFeedSlot(`${fUrl}:${key}:${km}:${expectedTag ?? ""}:${idOf(norm.wasm)}`, norm, c, expectedTag)
      : null;
    const build = () => (slot ? forkSlot(slot, norm) : createUnderhookWithLoader(norm));
    if (!isFactory) return { opts: norm, getGateway: memoStatic(build), slot };
    const sink = `${key}|${fUrl}|${resolveIngestEndpoint(c)}|t${resolveTelemetryEnabled(c.apiKey, c.telemetry) ? 1 : 0}|${km}`;
    const cfgKey = `${stableJson(normalizeGatewayConfig(norm))}|${sink}|w${idOf(norm.wasm)}|f${idOf(c.fetch)}|i${stableJson(norm.intelligence)}`;
    return { opts: norm, getGateway: () => getOrCacheGw(cfgKey, build), slot };
  };

  const maybeSyncFeed = (
    gw: Underhook,
    opts: CloudflareAdapterOptions<Env>,
    ctx: CloudflareExecutionContext,
    slot: FeedSyncSlot | null,
  ) => {
    const apiKey = trimNonEmpty(gw.cloud.apiKey);
    if (!apiKey || !hasConfiguredFeedKey(gw.cloud)) return;
    const state = slot ?? getExternalSlot(gw);
    if (state.feedSyncInFlight) return;
    const ttlS = Math.max(15, opts.feedCacheTtlSeconds ?? 60);
    const now = Date.now();
    if ((state.loadedOnce && now < state.nextFeedSyncAt) || now < state.feedCooldownUntil) {
      return;
    }
    const cache =
      opts.feedCache ?? (globalThis as unknown as { caches?: { default?: CloudflareCacheLike } }).caches?.default;
    state.feedSyncInFlight = executeFeedSync(gw, opts, state, apiKey, ttlS, cache)
      .catch(() => {
        state.feedCooldownUntil = Date.now() + 30_000;
      })
      .finally(() => {
        state.feedSyncInFlight = null;
      });
    try {
      ctx.waitUntil(state.feedSyncInFlight);
    } catch {
      void state.feedSyncInFlight;
    }
  };

  return async (request, env, ctx) => {
    try {
      ctx?.passThroughOnException?.();
    } catch {
      /* ignore runtime test mocks */
    }
    const { opts, getGateway, slot } = resolveForEnv(env);
    if (matchesStaticBypassPrefix(request, opts.staticBypassPrefixes)) {
      return handler(scrubUnderhookRequestHeaders(request), env, ctx);
    }
    let gw: Underhook;
    let resolved: ResolveRequestOverrides | undefined;
    try {
      gw = await getGateway();
      maybeSyncFeed(gw, opts, ctx, slot);
      resolved = opts.resolveOptions ? await opts.resolveOptions(request, env) : undefined;
    } catch (err) {
      opts.onError?.(err);
      return handler(request, env, ctx);
    }
    const cf = request.cf;
    const rawRtt = typeof cf?.clientTcpRtt === "number" && Number.isFinite(cf.clientTcpRtt) ? cf.clientTcpRtt : null;
    const tcpRttBucket =
      rawRtt === null
        ? null
        : rawRtt < 10
          ? "<10ms"
          : rawRtt < 50
            ? "10-50ms"
            : rawRtt < 150
              ? "50-150ms"
              : rawRtt < 500
                ? "150-500ms"
                : ">500ms";
    const cfBotMgmt = cf?.botManagement as { ja4?: unknown } | undefined;
    const rawHttp = buildRawHttpRequestFromWeb(request, {
      asn: typeof cf?.asn === "number" ? cf.asn : null,
      country: typeof cf?.country === "string" ? cf.country : null,
      httpProtocol: typeof cf?.httpProtocol === "string" ? cf.httpProtocol : null,
      sslProtocol: typeof cf?.tlsVersion === "string" ? cf.tlsVersion : null,
      tlsCipher: typeof cf?.tlsCipher === "string" ? cf.tlsCipher : null,
      tcpRttBucket,
      cfColo: typeof cf?.colo === "string" ? cf.colo : null,
      ja4: typeof cfBotMgmt?.ja4 === "string" ? cfBotMgmt.ja4 : null,
      // Fetch Headers always sort names lexicographically; never mark as wire order.
      wireHeaderOrderPreserved: false,
      overrides: mapResolveOverrides(resolved),
    });
    const { onBlocked, onDecision, onError, injectSensorScript, sensorScriptPath } = opts;
    const response = await executeWebGatewayRequest(
      gw,
      request,
      rawHttp,
      async (enriched, decision) => {
        const originResp = await handler(enriched as CloudflareRequest, env, ctx, decision);
        return injectSensorScript ? maybeInjectSensorScript(originResp, sensorScriptPath, request.method) : originResp;
      },
      {
        onBlocked: onBlocked ? (d, r) => onBlocked(d, r as CloudflareRequest, env) : undefined,
        onDecision: onDecision ? (d, r) => onDecision(d, r as CloudflareRequest, env) : undefined,
        onError,
      },
    );
    scheduleTelemetryFlush(gw, (p) => ctx.waitUntil(p));
    return response;
  };
}

export interface CloudflareHostEdgeOverride {
  mode?: "shadow" | "live" | "enforce";
  staticBypassPrefixes?: readonly string[];
  injectSensorScript?: boolean;
  sensorScriptPath?: string;
  apiPathPrefixes?: readonly string[];
}

export interface CloudflareEdgeProxyOptions<Env = unknown> extends CloudflareAdapterOptions<Env> {
  /**
   * Optional per-host overrides for a single shared multi-host Worker protecting multiple zones
   * inside one Cloudflare account (keyed by lowercase DNS hostname).
   */
  hosts?: Record<string, CloudflareHostEdgeOverride>;
  /** Custom origin forwarder (defaults to `fetch(request)` without mutating the `Host` header). */
  forwardToOrigin?: (
    request: CloudflareRequest,
    env: Env,
    ctx: CloudflareExecutionContext,
    decision?: DecisionData,
  ) => Response | Promise<Response>;
}

/**
 * Turn-key Cloudflare Edge Proxy Worker builder supporting BOTH single-tenant customer zones
 * (with pinned `expectedTenantTag`) and multi-host single-account fleet Workers (`hosts` map).
 * Always invokes `ctx.passThroughOnException()` and forwards allowed traffic via `fetch(request)`
 * without mutating `Host`.
 */
export function createCloudflareEdgeProxy<Env = unknown>(
  optionsOrFactory: CloudflareEdgeProxyOptions<Env> | ((env: Env) => CloudflareEdgeProxyOptions<Env>),
): (request: CloudflareRequest, env: Env, ctx: CloudflareExecutionContext) => Promise<Response> {
  const isFactory = typeof optionsOrFactory === "function";
  if (!isFactory) validatePolicyOptions(optionsOrFactory);
  const normalizeHosts = (
    raw?: Record<string, CloudflareHostEdgeOverride>,
  ): Map<string, CloudflareHostEdgeOverride> => {
    const map = new Map<string, CloudflareHostEdgeOverride>();
    if (!raw) return map;
    for (const [k, v] of Object.entries(raw)) {
      const clean = k.trim().replace(/\.+$/, "").toLowerCase();
      if (clean) map.set(clean, v);
    }
    return map;
  };
  const staticHostMap = isFactory ? null : normalizeHosts(optionsOrFactory.hosts);
  const envOptsCache = new WeakMap<
    object,
    { opts: CloudflareEdgeProxyOptions<Env>; hostMap: Map<string, CloudflareHostEdgeOverride> }
  >();
  const getOptsAndHosts = (env: Env) => {
    if (!isFactory) return { opts: optionsOrFactory, hostMap: staticHostMap ?? new Map() };
    if (env && typeof env === "object") {
      const hit = envOptsCache.get(env as object);
      if (hit) return hit;
      const opts = optionsOrFactory(env);
      const entry = { opts, hostMap: normalizeHosts(opts.hosts) };
      envOptsCache.set(env as object, entry);
      return entry;
    }
    const opts = optionsOrFactory(env);
    return { opts, hostMap: normalizeHosts(opts.hosts) };
  };

  const guard = withCloudflareUnderhook<Env>(
    (env) => {
      const { opts, hostMap } = getOptsAndHosts(env);
      const {
        hosts: _hosts,
        forwardToOrigin: _fwd,
        staticBypassPrefixes: _bypass,
        injectSensorScript: _inject,
        ...adapterOpts
      } = opts;
      return {
        ...adapterOpts,
        injectSensorScript: false,
        resolveOptions: async (req, e) => {
          const base = opts.resolveOptions ? await opts.resolveOptions(req, e) : {};
          const host = normalizeEdgeHost(req);
          const hostCfg = hostMap.get(host);
          let tier = base.tier;
          if (!tier && hostCfg?.apiPathPrefixes && hostCfg.apiPathPrefixes.length > 0) {
            if (matchesPathPrefix(req.url, hostCfg.apiPathPrefixes)) tier = "api";
          }
          return {
            ...base,
            ...(hostCfg?.mode !== undefined && base.mode === undefined ? { mode: hostCfg.mode } : {}),
            ...(tier !== undefined ? { tier } : {}),
          };
        },
      };
    },
    async (request, env, ctx, decision) => {
      const { opts, hostMap } = getOptsAndHosts(env);
      const hostCfg = hostMap.get(normalizeEdgeHost(request));
      const forward = opts.forwardToOrigin ?? ((req: CloudflareRequest) => fetch(req));
      const originResp = await forward(request, env, ctx, decision);
      const shouldInject = hostCfg?.injectSensorScript ?? opts.injectSensorScript ?? false;
      if (shouldInject) {
        return maybeInjectSensorScript(originResp, hostCfg?.sensorScriptPath ?? opts.sensorScriptPath, request.method);
      }
      return originResp;
    },
  );

  return async (request, env, ctx) => {
    try {
      ctx?.passThroughOnException?.();
    } catch {
      /* ignore runtime test mocks */
    }
    const { opts, hostMap } = getOptsAndHosts(env);
    const hostCfg = hostMap.get(normalizeEdgeHost(request));
    const bypassPrefixes = hostCfg?.staticBypassPrefixes ?? opts.staticBypassPrefixes;
    if (matchesStaticBypassPrefix(request, bypassPrefixes)) {
      const forward = opts.forwardToOrigin ?? ((req: CloudflareRequest) => fetch(req));
      return forward(scrubUnderhookRequestHeaders(request), env, ctx);
    }
    return guard(request, env, ctx);
  };
}

export const cloudflareGateway = withCloudflareUnderhook;

export { createCloudflareEdgeProxy as underhook };

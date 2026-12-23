import {
  buildCloudHeaders,
  buildSdkMetadata,
  canonicalPrivacyMode,
  clonePublicKeys,
  type DeprecationWarnState,
  detectRuntime,
  feedIdentityKey,
  hasConfiguredFeedKey,
  inspectCloudDeprecationHeaders,
  resolveFeedEndpoint,
  resolveIngestEndpoint,
  resolveTelemetryEnabled,
  trimNonEmpty,
} from "./cloud-meta";
import { validatePolicyOptions } from "./local-block";
import type {
  AuthOutcome,
  AuthShieldVerdict,
  BodyReadOutcome,
  CloudFlushResult,
  CloudOptions,
  CloudSyncResult,
  CreateUnderhookOptions,
  FeedLoadResult,
  FirstPartyConfig,
  GatewayConfig,
  HttpAction,
  IntelligenceData,
  Mode,
  ProxyConfig,
  RawHttpRequest,
  ResponseConfig,
  SignedFeedEnvelope,
  SitemapProtectionConfig,
  SitemapProtectionOptions,
  StatelessEvalResult,
  TelemetryEvent,
  WasmRuntimeLike,
} from "./types";
import { resolveWasmRuntime } from "./wasm-core";

interface SharedFeedState extends DeprecationWarnState {
  lastFeedEtag: string | null;
  etagEpoch?: number;
  lastFeedVersion?: number;
  lastPolicyRevision?: number;
}

interface IntelEpochBox {
  value: number;
}

export function safeDecodePathname(raw: string): string | null {
  try {
    const decoded = decodeURIComponent(raw);
    if (decoded.includes("\0") || decoded.includes("\\")) return null;
    if (decoded.split("/").some((seg) => seg === "..")) return null;
    return decoded;
  } catch {
    return null;
  }
}

export function canonicalizePathname(decoded: string): string {
  const stack: string[] = [];
  for (const part of decoded.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") stack.pop();
    else stack.push(part);
  }
  return `/${stack.join("/")}`;
}

export function normalizeMode(mode?: CreateUnderhookOptions["mode"]): Mode | undefined {
  return mode === "shadow" ? "shadow" : mode === "live" || mode === "enforce" ? "live" : undefined;
}

export function extractCloudOptions(o: CreateUnderhookOptions): CloudOptions {
  const c = o.cloud ?? {};
  const rawApiKey = c.apiKey ?? o.apiKey ?? o.cloudApiKey;
  const rawPubKey = c.publicKeyB64 ?? o.publicKeyB64 ?? o.cloudPublicKeyB64;
  return {
    apiKey: trimNonEmpty(rawApiKey),
    endpoint: trimNonEmpty(c.endpoint ?? o.endpoint ?? o.cloudEndpoint),
    feedEndpoint: trimNonEmpty(c.feedEndpoint ?? o.feedEndpoint),
    ingestEndpoint: trimNonEmpty(c.ingestEndpoint ?? o.ingestEndpoint),
    telemetry: c.telemetry ?? o.telemetry,
    publicKeyB64: trimNonEmpty(rawPubKey),
    publicKeys: clonePublicKeys(c.publicKeys ?? o.publicKeys),
    fetch: c.fetch ?? o.cloudFetch,
    batchSize: c.batchSize ?? o.telemetryBatchSize,
    flushIntervalMs: c.flushIntervalMs ?? o.flushIntervalMs,
    timeoutMs: c.timeoutMs,
    maxQueueSize: c.maxQueueSize,
  };
}

function defaultFlushIntervalMs(cloud: CloudOptions): number {
  if (cloud.flushIntervalMs !== undefined) return cloud.flushIntervalMs;
  const rt = detectRuntime();
  return rt === "cloudflare-workers" || rt === "edge" ? 0 : 5_000;
}

export function mergeForkCloudOptions(parent: CloudOptions, o: CreateUnderhookOptions): CloudOptions {
  const c = o.cloud ?? {};
  const ex = extractCloudOptions(o);
  const m: CloudOptions = { ...parent, ...compact(ex as Record<string, unknown>) };
  const has = (...vs: unknown[]) => vs.some((v) => v !== undefined);
  if (has(c.apiKey, o.apiKey, o.cloudApiKey)) m.apiKey = ex.apiKey;
  if (has(c.endpoint, o.endpoint, o.cloudEndpoint)) {
    m.endpoint = ex.endpoint;
    if (!has(c.feedEndpoint, o.feedEndpoint)) m.feedEndpoint = undefined;
    if (!has(c.ingestEndpoint, o.ingestEndpoint)) m.ingestEndpoint = undefined;
  }
  const hasSingle = has(c.publicKeyB64, o.publicKeyB64, o.cloudPublicKeyB64);
  const hasRing = has(c.publicKeys, o.publicKeys);
  if (hasSingle && !hasRing) m.publicKeys = undefined;
  else if (hasRing && !hasSingle) m.publicKeyB64 = undefined;
  if (has(c.telemetry, o.telemetry)) m.telemetry = ex.telemetry;
  return m;
}

function compact<T extends Record<string, unknown>>(obj: T): Partial<T> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) if (v !== undefined) out[k] = v;
  return out as Partial<T>;
}

function clampSampleRate(raw: number | undefined): number | undefined {
  if (raw === undefined || !Number.isFinite(raw)) return undefined;
  return Math.max(1, Math.min(100, Math.trunc(raw)));
}

function normalizeSitemapProtection(
  camel?: SitemapProtectionOptions,
  snake?: SitemapProtectionConfig,
): SitemapProtectionConfig | undefined {
  if (!camel && !snake) return undefined;
  const out = compact({
    mode: camel?.mode ?? snake?.mode,
    paths: camel?.paths ?? snake?.paths,
    status: camel?.status ?? snake?.status,
    allow_authenticated: camel?.allowAuthenticated ?? snake?.allow_authenticated,
  });
  return Object.keys(out).length ? out : undefined;
}

function pick<T, K extends keyof T>(source: T, keys: readonly K[]): Partial<Pick<T, K>> {
  const out: Partial<Pick<T, K>> = {};
  for (const key of keys) if (source[key] !== undefined) out[key] = source[key];
  return out;
}

export function normalizeGatewayConfig(o: CreateUnderhookOptions = {}): GatewayConfig {
  validatePolicyOptions(o);
  const fp = o.firstPartyProxy;
  const pow = typeof fp?.pow === "object" && fp.pow ? fp.pow : undefined;
  const firstParty: FirstPartyConfig = compact({
    ...(o.first_party ?? {}),
    serve_endpoints: o.first_party?.serve_endpoints ?? (fp ? true : undefined),
    secret: o.first_party?.secret ?? fp?.secret ?? o.browser_token_secret,
    base_path: o.first_party?.base_path ?? fp?.basePath,
    token_ttl_s: o.first_party?.token_ttl_s ?? fp?.ttlSeconds,
    cookie_name: o.first_party?.cookie_name ?? fp?.cookieName ?? o.browser_token_cookie_name,
    same_site: o.first_party?.same_site ?? fp?.sameSite,
    require_challenge: o.first_party?.require_challenge ?? fp?.requireChallenge,
    challenge_ttl_s: o.first_party?.challenge_ttl_s ?? fp?.challengeTtlSeconds,
    challenge_difficulty: o.first_party?.challenge_difficulty ?? fp?.challengeDifficulty,
    pre_html_l3_gate: o.first_party?.pre_html_l3_gate ?? fp?.preHtmlL3Gate,
    interstitial_csp: o.first_party?.interstitial_csp ?? fp?.interstitialCsp,
    unconfigured_proxy_404: o.first_party?.unconfigured_proxy_404 ?? fp?.unconfiguredProxy404,
    shadow_l3_header: o.first_party?.shadow_l3_header ?? fp?.shadowL3Header,
    pow_enabled: o.first_party?.pow_enabled ?? (fp?.pow === true || pow?.enabled === true ? true : undefined),
    pow_secret: o.first_party?.pow_secret ?? pow?.secret ?? o.pow_secret,
    pow_difficulty: o.first_party?.pow_difficulty ?? pow?.difficulty,
    pow_min_difficulty: o.first_party?.pow_min_difficulty ?? pow?.minDifficulty ?? o.pow_min_difficulty,
    pow_cookie_name: o.first_party?.pow_cookie_name ?? pow?.cookieName ?? o.pow_cookie_name,
    pow_challenge_ttl_s: o.first_party?.pow_challenge_ttl_s ?? pow?.challengeTtlSeconds,
    pow_clearance_ttl_s: o.first_party?.pow_clearance_ttl_s ?? pow?.clearanceTtlSeconds,
  });

  const proxy: ProxyConfig = compact({
    ...o.proxy,
    ...pick(o, [
      "trusted_proxies",
      "trust_edge_headers",
      "trust_proxy_headers",
      "trust_cf_headers",
      "trust_cf_ipasn",
      "edge_provider",
      "require_edge_ray",
      "trusted_edge_headers",
      "extra_verified_bot_headers",
    ]),
  });

  const nudge = o.machineClientNudge;
  const response: ResponseConfig = compact({
    ...(o.response ?? {}),
    debug_key: o.debugKey ?? o.response?.debug_key,
    blocked_format: o.blockedResponseFormat ?? o.response?.blocked_format,
    stamp_request_headers: o.stampRequestHeaders ?? o.response?.stamp_request_headers,
    stamp_response_headers: o.stampResponseHeaders ?? o.response?.stamp_response_headers,
    machine_nudge: o.response?.machine_nudge ?? (typeof nudge === "string" ? { message: nudge } : nudge),
  });

  return compact({
    ...pick(o, [
      "preset",
      "site",
      "tiers",
      "admission",
      "search_engine_protection_lock",
      "exempt_authenticated",
      "max_bucket_entries",
      "spoofed_action",
      "stale_browser_action",
      "spoofed_allowance",
      "hosting_allowance",
      "verified_crawler_allowance",
      "unverified_browser_allowance",
      "assistant_allowance",
      "proxy_seller_asn_bucket",
      "challenge_desktop_linux_chrome",
      "fanout_multiplier",
      "process_share",
      "mcp_paths",
      "api_path_prefixes",
      "routes",
      "auth_shield",
    ]),
    mode: normalizeMode(o.mode),
    block: o.block?.slice(),
    expected_tenant_tag: trimNonEmpty(o.expectedTenantTag ?? o.expected_tenant_tag),
    acquire_slot: o.acquire_slot ?? o.defaults?.acquireSlot,
    privacy_mode: o.privacy_mode ?? o.privacyMode,
    routine_allow_sample_rate: clampSampleRate(o.routineAllowSampleRate ?? o.routine_allow_sample_rate),
    proxy: Object.keys(proxy).length ? proxy : undefined,
    first_party: Object.keys(firstParty).length ? firstParty : undefined,
    response: Object.keys(response).length ? response : undefined,
    sitemap_protection: normalizeSitemapProtection(o.sitemapProtection, o.sitemap_protection),
  });
}

// A local list opts only its matches into blocking. Never make other preset or
// cloud decisions live just because a caller supplied a list.
function gatewayJson({ block, ...config }: GatewayConfig): string {
  if (!block?.length) return JSON.stringify(config);
  return JSON.stringify({ ...config, local_block: { targets: block, mode: config.mode ?? "live" } });
}

export class Underhook {
  private disposed = false;
  private readonly queue: TelemetryEvent[];
  private readonly feedState: SharedFeedState;
  private readonly intelEpochBox: IntelEpochBox;
  private readonly resolvedFlushIntervalMs: number;
  private flushInFlight: Promise<CloudFlushResult> | null = null;
  private flushTimer: ReturnType<typeof setInterval> | null = null;
  readonly isTelemetryEnabled: boolean;

  constructor(
    private readonly runtime: WasmRuntimeLike,
    private readonly handle: number,
    readonly config: GatewayConfig,
    readonly cloud: CloudOptions = {},
    sharedQueue?: TelemetryEvent[],
    sharedFeedState?: SharedFeedState,
    sharedIntelEpochBox?: IntelEpochBox,
  ) {
    this.queue = sharedQueue ?? [];
    this.feedState = sharedFeedState ?? { lastFeedEtag: null };
    this.intelEpochBox = sharedIntelEpochBox ?? { value: 0 };
    this.isTelemetryEnabled = resolveTelemetryEnabled(cloud.apiKey, cloud.telemetry);
    this.resolvedFlushIntervalMs = defaultFlushIntervalMs(cloud);
    if (
      !sharedQueue &&
      this.isTelemetryEnabled &&
      this.resolvedFlushIntervalMs > 0 &&
      typeof setInterval === "function"
    ) {
      try {
        this.flushTimer = setInterval(() => {
          if (this.queue.length > 0) void this.flush({ skipIfInFlight: true }).catch(() => undefined);
        }, this.resolvedFlushIntervalMs);
        (this.flushTimer as { unref?: () => void }).unref?.();
      } catch {
        /* Workers global scope disallows setInterval; caller flushes via waitUntil */
      }
    }
  }

  private assertAlive(): void {
    if (this.disposed) throw new Error("Underhook instance has been disposed");
  }

  get requireEdgeRay(): boolean {
    return this.config.proxy?.require_edge_ray ?? true;
  }

  fork(o: CreateUnderhookOptions = {}): Underhook {
    this.assertAlive();
    const {
      routineAllowSampleRate: _a,
      routine_allow_sample_rate: _b,
      sitemapProtection: _c,
      sitemap_protection: _d,
      privacyMode: _e,
      privacy_mode: _f,
      acquire_slot: _g,
      ...rest
    } = o;
    const childSitemap = normalizeSitemapProtection(o.sitemapProtection, o.sitemap_protection);
    const childCfg = normalizeGatewayConfig({
      ...this.config,
      ...rest,
      mode: o.mode ?? this.config.mode,
      block: o.block ?? this.config.block,
      acquire_slot: o.acquire_slot ?? o.defaults?.acquireSlot ?? this.config.acquire_slot,
      privacy_mode: o.privacyMode ?? o.privacy_mode ?? this.config.privacy_mode,
      routine_allow_sample_rate:
        o.routineAllowSampleRate ?? o.routine_allow_sample_rate ?? this.config.routine_allow_sample_rate,
      proxy: { ...(this.config.proxy ?? {}), ...(o.proxy ?? {}) },
      routes: o.routes ?? this.config.routes,
      first_party: { ...(this.config.first_party ?? {}), ...(o.first_party ?? {}) },
      response: { ...(this.config.response ?? {}), ...(o.response ?? {}) },
      auth_shield: o.auth_shield ?? this.config.auth_shield,
      sitemap_protection: childSitemap
        ? compact({ ...(this.config.sitemap_protection ?? {}), ...childSitemap })
        : this.config.sitemap_protection,
    });
    const childHandle = this.runtime.gatewayFork(this.handle, gatewayJson(childCfg));
    const childCloud = mergeForkCloudOptions(this.cloud, o);
    const shareQueue =
      this.isTelemetryEnabled &&
      resolveTelemetryEnabled(childCloud.apiKey, childCloud.telemetry) &&
      trimNonEmpty(this.cloud.apiKey) === trimNonEmpty(childCloud.apiKey) &&
      resolveIngestEndpoint(this.cloud) === resolveIngestEndpoint(childCloud) &&
      canonicalPrivacyMode(this.config.privacy_mode) === canonicalPrivacyMode(childCfg.privacy_mode) &&
      this.cloud.fetch === childCloud.fetch &&
      this.resolvedFlushIntervalMs === defaultFlushIntervalMs(childCloud);
    const pFeed = feedIdentityKey(this.cloud);
    const shareFeed = Boolean(pFeed && pFeed === feedIdentityKey(childCloud));
    return new Underhook(
      this.runtime,
      childHandle,
      childCfg,
      childCloud,
      shareQueue ? this.queue : undefined,
      shareFeed ? this.feedState : undefined,
      this.intelEpochBox,
    );
  }

  /** Internal helper: fork sharing the WASM engine & intel epoch with an exact normalized config (no parent merge). */
  forkWithExactConfig(exactOptions: CreateUnderhookOptions): Underhook {
    this.assertAlive();
    const childCfg = normalizeGatewayConfig(exactOptions);
    const childHandle = this.runtime.gatewayFork(this.handle, gatewayJson(childCfg));
    const childCloud = extractCloudOptions(exactOptions);
    const parentFeedId = feedIdentityKey(this.cloud);
    const childFeedId = feedIdentityKey(childCloud);
    const shareFeedState = Boolean(parentFeedId && parentFeedId === childFeedId);
    return new Underhook(
      this.runtime,
      childHandle,
      childCfg,
      childCloud,
      undefined,
      shareFeedState ? this.feedState : undefined,
      this.intelEpochBox,
    );
  }

  handleRequest(rawHttp: RawHttpRequest): HttpAction {
    this.assertAlive();
    return JSON.parse(this.runtime.gatewayHandleRequest(this.handle, JSON.stringify(rawHttp))) as HttpAction;
  }

  completeFirstPartyPost(rawHttp: RawHttpRequest, bodyOutcome: BodyReadOutcome): HttpAction {
    this.assertAlive();
    return JSON.parse(
      this.runtime.gatewayCompleteFirstPartyPost(this.handle, JSON.stringify(rawHttp), JSON.stringify(bodyOutcome)),
    ) as HttpAction;
  }

  releaseSlot(slotToken: number | null | undefined): void {
    if (!this.disposed && typeof slotToken === "number" && slotToken > 0)
      this.runtime.gatewayReleaseSlot(this.handle, slotToken);
  }

  checkAuthShield(
    peerIp: string | null,
    headers: Array<[string, string]>,
    nowMs = Date.now(),
    keyCheckCost?: number,
  ): AuthShieldVerdict {
    this.assertAlive();
    return JSON.parse(
      this.runtime.gatewayCheckAuthShield(this.handle, peerIp, headers, nowMs, keyCheckCost),
    ) as AuthShieldVerdict;
  }

  recordAuthOutcome(shieldKey: string, outcome: AuthOutcome, nowMs = Date.now()): void {
    this.assertAlive();
    this.runtime.gatewayRecordAuthOutcome(this.handle, shieldKey, outcome, nowMs);
  }

  private loadSignedFeedRaw(
    envelope: SignedFeedEnvelope | string,
    pubkeyB64: string,
    nowMs = Date.now(),
    publicKeys?: Record<string, string>,
  ): FeedLoadResult {
    this.assertAlive();
    const json = typeof envelope === "string" ? envelope : JSON.stringify(envelope);
    const res = JSON.parse(
      this.runtime.gatewayLoadSignedFeed(this.handle, json, pubkeyB64, nowMs, publicKeys),
    ) as FeedLoadResult;
    if (res.ok) {
      this.intelEpochBox.value += 1;
      if (typeof res.version === "number") this.feedState.lastFeedVersion = res.version;
      this.feedState.lastPolicyRevision =
        typeof res.policy_revision === "number" && res.policy_revision > 0 ? res.policy_revision : undefined;
    }
    return res;
  }

  loadSignedFeed(envelope: SignedFeedEnvelope | string, pubkeyB64: string, nowMs = Date.now()): FeedLoadResult {
    const res = this.loadSignedFeedRaw(envelope, pubkeyB64, nowMs);
    if (res.ok) {
      this.feedState.lastFeedEtag = null;
      this.feedState.etagEpoch = undefined;
    }
    return res;
  }

  loadSignedFeedWithKeyring(
    envelope: SignedFeedEnvelope | string,
    publicKeys: Record<string, string>,
    nowMs = Date.now(),
  ): FeedLoadResult {
    const safeKeys = publicKeys && typeof publicKeys === "object" && !Array.isArray(publicKeys) ? publicKeys : {};
    const res = this.loadSignedFeedRaw(envelope, "", nowMs, safeKeys);
    if (res.ok) {
      this.feedState.lastFeedEtag = null;
      this.feedState.etagEpoch = undefined;
    }
    return res;
  }

  loadIntelligence(intel: IntelligenceData): { ok: boolean; error?: string } {
    this.assertAlive();
    const res = JSON.parse(this.runtime.gatewayLoadIntelligence(this.handle, JSON.stringify(intel))) as {
      ok: boolean;
      error?: string;
    };
    if (res.ok) {
      this.intelEpochBox.value += 1;
      this.feedState.lastFeedEtag = null;
      this.feedState.etagEpoch = undefined;
    }
    return res;
  }

  evaluateStateless(rawHttp: RawHttpRequest): StatelessEvalResult {
    this.assertAlive();
    return JSON.parse(
      this.runtime.gatewayEvaluateStateless(this.handle, JSON.stringify(rawHttp)),
    ) as StatelessEvalResult;
  }

  hashBucketKey(secret: string, namespace: string, subject: string, tier: string): string {
    this.assertAlive();
    return this.runtime.hashBucketKey(secret, namespace, subject, tier);
  }

  recordTelemetry(event: TelemetryEvent | null | undefined): void {
    if (!event || !this.isTelemetryEnabled) return;
    const maxQueue = Math.max(10, this.cloud.maxQueueSize ?? 2_000);
    if (this.queue.length >= maxQueue) this.queue.shift();
    this.queue.push(event);
    if (
      this.queue.length >= Math.max(1, this.cloud.batchSize ?? 50) &&
      !this.flushInFlight &&
      this.resolvedFlushIntervalMs > 0
    ) {
      void this.flush({ skipIfInFlight: true }).catch(() => undefined);
    }
  }

  pendingTelemetryCount(): number {
    return this.isTelemetryEnabled ? this.queue.length : 0;
  }

  get lastPolicyRevision(): number | undefined {
    return this.feedState.lastPolicyRevision;
  }

  get lastFeedVersion(): number | undefined {
    return this.feedState.lastFeedVersion;
  }

  async syncFeed(options?: { nowMs?: number }): Promise<CloudSyncResult> {
    const apiKey = trimNonEmpty(this.cloud.apiKey);
    if (!apiKey || !hasConfiguredFeedKey(this.cloud)) return { ok: true, skipped: true };
    const fetchFn = this.cloud.fetch ?? globalThis.fetch;
    const feedUrl = resolveFeedEndpoint(this.cloud);
    const headers = buildCloudHeaders(apiKey, {
      Accept: "application/json",
      ...(this.config.mode ? { "X-Underhook-Mode": this.config.mode } : {}),
    });
    const sentIfNoneMatch = Boolean(
      this.feedState.lastFeedEtag &&
        this.feedState.lastFeedVersion !== undefined &&
        this.feedState.etagEpoch === this.intelEpochBox.value,
    );
    if (sentIfNoneMatch && this.feedState.lastFeedEtag) {
      headers["If-None-Match"] = this.feedState.lastFeedEtag;
    }
    try {
      const resp = await fetchFn(feedUrl, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(this.cloud.timeoutMs ?? 5_000),
      });
      inspectCloudDeprecationHeaders(resp.headers, this.feedState);
      if (resp.status === 304) {
        if (!sentIfNoneMatch) return { ok: false, error: "HTTP 304" };
        return {
          ok: true,
          skipped: false,
          notModified: true,
          version: this.feedState.lastFeedVersion,
          ...(this.feedState.lastPolicyRevision !== undefined
            ? { policyRevision: this.feedState.lastPolicyRevision }
            : {}),
        };
      }
      if (!resp.ok) return { ok: false, error: `HTTP ${resp.status}` };
      const useRing = Boolean(this.cloud.publicKeys && Object.keys(this.cloud.publicKeys).length > 0);
      const loaded = this.loadSignedFeedRaw(
        await resp.text(),
        useRing ? "" : (this.cloud.publicKeyB64 ?? ""),
        options?.nowMs ?? Date.now(),
        useRing ? this.cloud.publicKeys : undefined,
      );
      if (!loaded.ok) return { ok: false, error: loaded.error ?? "feed verification failed" };
      const etag = resp.headers?.get("etag")?.trim() || null;
      this.feedState.lastFeedEtag = etag;
      this.feedState.etagEpoch = etag ? this.intelEpochBox.value : undefined;
      return {
        ok: true,
        skipped: false,
        version: loaded.version ?? undefined,
        ...(this.feedState.lastPolicyRevision !== undefined
          ? { policyRevision: this.feedState.lastPolicyRevision }
          : {}),
        ...(loaded.key_id ? { keyId: loaded.key_id } : {}),
      };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  async flush(options?: { skipIfInFlight?: boolean }): Promise<CloudFlushResult> {
    const apiKey = trimNonEmpty(this.cloud.apiKey);
    if (!this.isTelemetryEnabled || !apiKey || this.queue.length === 0) return { ok: true, sent: 0, skipped: true };
    if (this.flushInFlight) return options?.skipIfInFlight ? { ok: true, sent: 0, skipped: true } : this.flushInFlight;
    const run = async (): Promise<CloudFlushResult> => {
      const fetchFn = this.cloud.fetch ?? globalThis.fetch;
      const ingestUrl = resolveIngestEndpoint(this.cloud);
      const batch = this.queue.splice(0, Math.max(1, this.cloud.batchSize ?? 50));
      try {
        const resp = await fetchFn(ingestUrl, {
          method: "POST",
          headers: buildCloudHeaders(apiKey, { "Content-Type": "application/json" }),
          body: JSON.stringify({
            sdk: buildSdkMetadata(this.config.privacy_mode, {
              policyRevision: this.feedState.lastPolicyRevision,
              intelVersion: this.feedState.lastFeedVersion,
              mode: this.config.mode,
            }),
            events: batch,
          }),
          signal: AbortSignal.timeout(this.cloud.timeoutMs ?? 5_000),
        });
        inspectCloudDeprecationHeaders(resp.headers, this.feedState);
        return resp.ok
          ? { ok: true, sent: batch.length, status: resp.status }
          : { ok: false, sent: 0, dropped: batch.length, status: resp.status };
      } catch (err) {
        return { ok: false, sent: 0, dropped: batch.length, error: err instanceof Error ? err.message : String(err) };
      }
    };
    this.flushInFlight = run().finally(() => {
      this.flushInFlight = null;
    });
    return this.flushInFlight;
  }

  getCloudSensorRelayConfig(): {
    baseUrl: string;
    apiKey: string;
    fetchFn: (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  } | null {
    const apiKey = trimNonEmpty(this.cloud.apiKey);
    if (!apiKey) return null;
    const base = (trimNonEmpty(this.cloud.endpoint) ?? "https://underhook.dev").replace(/\/+$/, "");
    return {
      baseUrl: `${base}/v1/sensor`,
      apiKey,
      fetchFn: this.cloud.fetch ?? ((input, init) => globalThis.fetch(input, init)),
    };
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    this.runtime.gatewayFree(this.handle);
  }
}

export async function createUnderhookWithLoader(
  options: CreateUnderhookOptions = {},
  fallbackLoader?: () => Promise<WasmRuntimeLike>,
): Promise<Underhook> {
  const runtime = await resolveWasmRuntime(options.wasm, fallbackLoader);
  const cfg = normalizeGatewayConfig(options);
  const instance = new Underhook(runtime, runtime.gatewayNew(gatewayJson(cfg)), cfg, extractCloudOptions(options));
  if (options.intelligence) instance.loadIntelligence(options.intelligence);
  return instance;
}

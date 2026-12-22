export type Mode = "shadow" | "live";
export type AdapterMode = Mode | "enforce";
export type Preset = "publisher" | "saas_api" | "ecommerce";
export type Conclusion = "allow" | "throttle" | "shed" | "challenge" | "deny";
export type EdgeProvider = "cloudflare" | "cloudfront" | "vercel" | "custom";
export type PrivacyMode = "standard" | "prefix_only";
export type BlockedFormat = "auto" | "json" | "html" | "text";
export type CookieSameSite = "Lax" | "Strict";
export type BlockedScope = "cookie_oversized" | "auth_cooldown" | "key_check_per_block" | "key_check_global";
export type AuthOutcome = "success" | "failure";
export type RespondKind = "first_party_proxy" | "l3_interstitial" | "pow_challenge" | "blocked";
export type ClientKind =
  | "verified_search_primary"
  | "verified_search"
  | "verified_crawler"
  | "verified_agent"
  | "browser_verified"
  | "browser_unverified"
  | "stale_browser"
  | "spoofed_browser"
  | "hosting_scraper"
  | "proxy_seller"
  | "program";
export type TrafficCategory =
  | "human"
  | "search_crawler"
  | "ai_assistant"
  | "ai_training"
  | "utility_bot"
  | "evasive_bot";
export type BotVerification =
  | "verified_wba"
  | "verified_official_ip"
  | "unverified_claim"
  | "spoofed_imposter"
  | "not_applicable";
export type AdmissionPool =
  | "verified_search_primary"
  | "verified_search"
  | "verified_crawler"
  | "verified_browser"
  | "unverified_browser"
  | "unverified_crawler";

export interface TokenBucketSpec {
  burst: number;
  refill_per_sec: number;
}
export interface DualBucketSpec {
  long: TokenBucketSpec;
  short: TokenBucketSpec;
}
export interface TierAllowance {
  per_ip: DualBucketSpec;
  per_network: DualBucketSpec;
}
export interface AdmissionConfig {
  total_slots: number;
  retry_after_seconds: number;
  pool_limits: Partial<Record<AdmissionPool, number>>;
}
export type ConfidenceBand = "high" | "medium" | "low";
export type EvidenceKind = "risk" | "protective" | "context";
export interface Evidence {
  code: string;
  category: string;
  delta: number;
  observed: string;
  expected: string;
  kind: EvidenceKind;
}
export interface BucketKeySpec {
  namespace: string;
  subject: string;
  tier: string;
  allowance_profile: string;
}

export interface DecisionData {
  allowed: boolean;
  conclusion: Conclusion;
  enforced_conclusion: Conclusion;
  mode: Mode;
  client_kind: ClientKind;
  traffic_category: TrafficCategory;
  bot_verification: BotVerification;
  risk_score: number;
  confidence: number;
  confidence_band: ConfidenceBand;
  bot_name: string | null;
  bot_category: string | null;
  asn: number | null;
  network_bucket: string | null;
  pool: AdmissionPool | null;
  slot_acquired: boolean;
  retry_after_seconds: number;
  remaining: number | null;
  reasons: string[];
  privacy_signals: string[];
  evidence: Evidence[];
  enrichment_headers: Record<string, string>;
  bucket_keys: BucketKeySpec[];
  ref_id?: string;
  shadow_policy_conclusion?: Conclusion;
  status_override?: number;
}

export type RemoteBotAction = "allow" | "rate_limit" | "challenge" | "block";
export type PolicyOverlayMode = "shadow" | "enforce";
export type PolicyAction = "allow" | "throttle" | "challenge_pow" | "challenge_l3" | "deny";

export interface PolicyPredicate {
  path_prefix?: string;
  tier?: string;
  signals_any?: string[];
  client_kinds?: ClientKind[];
  not_verified_bot?: boolean;
  authenticated?: boolean;
  desktop_linux_chrome?: boolean;
}

export interface PolicyRule {
  id: string;
  description?: string;
  when: PolicyPredicate;
  action: PolicyAction;
  shadow_only?: boolean;
}

export interface HostPolicyOverlay {
  mode?: PolicyOverlayMode;
  preserve_verified_search?: boolean;
  sitemap?: SitemapProtectionConfig;
  bot_policies?: Record<string, RemoteBotAction>;
  rules?: PolicyRule[];
}

export interface PolicyOverlay {
  schema_version?: number;
  revision?: number;
  tenant_tag?: string;
  mode?: PolicyOverlayMode;
  bot_policies?: Record<string, RemoteBotAction>;
  issued_at_ms?: number;
  expires_at_ms?: number;
  host_policies?: Record<string, HostPolicyOverlay>;
}

export interface BrowserBaseline {
  chrome_stable_major?: number;
  firefox_stable_major?: number;
  max_major_behind?: number;
}

export interface IntelligenceData {
  bot_cidrs?: Array<{ cidr: string; bot_name: string; bot_category: string }>;
  datacenter_cidrs?: string[];
  asn_ranges?: Array<{ cidr: string; asn: number; org_name?: string }>;
  hosting_asns?: number[];
  proxy_seller_asns?: number[];
  human_relay_asns?: number[];
  browser_baseline?: BrowserBaseline;
  policy_overlay?: PolicyOverlay;
  [key: string]: unknown;
}

export interface SignedFeedEnvelope {
  schema_version?: number;
  key_id?: string | null;
  version: number;
  issued_at_ms: number;
  expires_at_ms: number;
  payload_json: string;
  signature_b64: string;
}

export interface ProxyConfig {
  trusted_proxies?: string[];
  trust_edge_headers?: boolean;
  trust_proxy_headers?: boolean;
  trust_cf_headers?: boolean;
  trust_cf_ipasn?: boolean;
  edge_provider?: EdgeProvider;
  require_edge_ray?: boolean;
  trusted_edge_headers?: string[];
  extra_verified_bot_headers?: string[];
}

export interface RouteRuleSet {
  exact?: string[];
  prefixes?: string[];
  suffixes?: string[];
}
export interface RouteTierRule extends RouteRuleSet {
  tier: string;
  methods?: string[];
}
export interface RouteConfig {
  exempt?: RouteRuleSet;
  exempt_methods?: string[];
  tier_rules?: RouteTierRule[];
  static_extensions?: string[];
  default_tier?: string;
  malformed_tier?: string;
}
export interface MachineClientNudge {
  site_name?: string;
  docs_url?: string;
  mcp_url?: string;
  message?: string;
}

export interface FirstPartyConfig {
  serve_endpoints?: boolean;
  base_path?: string;
  secret?: string;
  token_ttl_s?: number;
  cookie_name?: string;
  same_site?: CookieSameSite;
  require_challenge?: boolean;
  challenge_ttl_s?: number;
  challenge_difficulty?: number;
  pow_enabled?: boolean;
  pow_secret?: string;
  pow_difficulty?: number;
  pow_min_difficulty?: number;
  pow_cookie_name?: string;
  pow_challenge_ttl_s?: number;
  pow_clearance_ttl_s?: number;
  pre_html_l3_gate?: boolean;
  interstitial_csp?: string;
  unconfigured_proxy_404?: boolean;
  shadow_l3_header?: string;
}

export interface FirstPartyProxyShorthand {
  secret: string;
  basePath?: string;
  ttlSeconds?: number;
  cookieName?: string;
  sameSite?: CookieSameSite;
  requireChallenge?: boolean;
  challengeTtlSeconds?: number;
  challengeDifficulty?: number;
  preHtmlL3Gate?: boolean;
  interstitialCsp?: string;
  unconfiguredProxy404?: boolean;
  shadowL3Header?: string;
  pow?:
    | boolean
    | {
        enabled?: boolean;
        secret?: string;
        difficulty?: number;
        minDifficulty?: number;
        cookieName?: string;
        challengeTtlSeconds?: number;
        clearanceTtlSeconds?: number;
      };
}

export interface ResponseConfig {
  blocked_format?: BlockedFormat;
  machine_nudge?: MachineClientNudge;
  debug_key?: string;
  stamp_request_headers?: boolean;
  stamp_response_headers?: boolean;
  signal_secret?: string;
  signal_cookie_name?: string;
  signal_header_name?: string;
}

export type SitemapProtectionMode = "off" | "search_engines_only" | "search_and_ai_search";

export interface SitemapProtectionConfig {
  mode?: SitemapProtectionMode;
  paths?: string[];
  status?: 403 | 404;
  allow_authenticated?: boolean;
}

export interface SitemapProtectionOptions {
  mode?: SitemapProtectionMode;
  paths?: string[];
  status?: 403 | 404;
  allowAuthenticated?: boolean;
}

export interface AuthShieldConfig {
  max_cookie_bytes?: number;
  failure_window_s?: number;
  max_failures?: number;
  max_entries?: number;
  key_check_per_block?: DualBucketSpec;
  key_check_global?: DualBucketSpec;
}

export interface GatewayConfig {
  /** Local registry names or "ai-training". Without mode, only these targets go live. */
  block?: readonly string[];
  preset?: Preset;
  mode?: Mode;
  site?: string;
  expected_tenant_tag?: string;
  tiers?: Record<string, TierAllowance>;
  admission?: AdmissionConfig;
  acquire_slot?: boolean;
  search_engine_protection_lock?: boolean;
  exempt_authenticated?: boolean;
  max_bucket_entries?: number;
  spoofed_action?: Conclusion;
  stale_browser_action?: Conclusion;
  spoofed_allowance?: TierAllowance;
  hosting_allowance?: TierAllowance;
  verified_crawler_allowance?: TierAllowance;
  unverified_browser_allowance?: DualBucketSpec;
  assistant_allowance?: TierAllowance;
  proxy_seller_asn_bucket?: DualBucketSpec;
  challenge_desktop_linux_chrome?: boolean;
  fanout_multiplier?: number;
  process_share?: number;
  mcp_paths?: string[];
  api_path_prefixes?: string[];
  privacy_mode?: PrivacyMode;
  routine_allow_sample_rate?: number;
  proxy?: ProxyConfig;
  routes?: RouteConfig;
  first_party?: FirstPartyConfig;
  response?: ResponseConfig;
  auth_shield?: AuthShieldConfig;
  sitemap_protection?: SitemapProtectionConfig;
}

export interface CloudOptions {
  apiKey?: string;
  endpoint?: string;
  feedEndpoint?: string;
  ingestEndpoint?: string;
  telemetry?: boolean;
  publicKeyB64?: string;
  publicKeys?: Record<string, string>;
  fetch?: typeof globalThis.fetch;
  batchSize?: number;
  flushIntervalMs?: number;
  timeoutMs?: number;
  maxQueueSize?: number;
}

export interface WasmRuntimeLike {
  gatewayNew(configJson: string): number;
  gatewayFree(handle: number): void;
  gatewayFork(handle: number, configJson: string): number;
  gatewayHandleRequest(handle: number, rawHttpJson: string): string;
  gatewayCompleteFirstPartyPost(handle: number, rawHttpJson: string, outcomeJson: string): string;
  gatewayReleaseSlot(handle: number, slotToken: number): void;
  gatewayLoadSignedFeed(
    handle: number,
    envelopeJson: string,
    pubkeyB64: string,
    nowMs: number,
    publicKeys?: Record<string, string>,
  ): string;
  gatewayLoadIntelligence(handle: number, intelJson: string): string;
  gatewayCheckAuthShield(
    handle: number,
    peerIp: string | null,
    headers: Array<[string, string]>,
    nowMs: number,
    keyCheckCost?: number,
  ): string;
  gatewayRecordAuthOutcome(handle: number, shieldKey: string, outcome: AuthOutcome, nowMs: number): void;
  gatewayEvaluateStateless(handle: number, rawHttpJson: string): string;
  hashBucketKey(secret: string, namespace: string, subject: string, tier: string): string;
}

export type WasmInput = WasmRuntimeLike | WebAssembly.Module | Uint8Array | ArrayBuffer;

export interface CreateUnderhookOptions extends Omit<GatewayConfig, "mode"> {
  mode?: AdapterMode;
  expectedTenantTag?: string;
  wasm?: WasmInput;
  intelligence?: IntelligenceData;
  cloud?: CloudOptions;
  apiKey?: string;
  cloudApiKey?: string;
  endpoint?: string;
  cloudEndpoint?: string;
  feedEndpoint?: string;
  ingestEndpoint?: string;
  telemetry?: boolean;
  publicKeyB64?: string;
  cloudPublicKeyB64?: string;
  publicKeys?: Record<string, string>;
  cloudFetch?: typeof globalThis.fetch;
  telemetryBatchSize?: number;
  flushIntervalMs?: number;
  privacyMode?: PrivacyMode;
  routineAllowSampleRate?: number;
  sitemapProtection?: SitemapProtectionOptions;
  trust_edge_headers?: boolean;
  trust_proxy_headers?: boolean;
  trust_cf_headers?: boolean;
  trust_cf_ipasn?: boolean;
  trusted_proxies?: string[];
  edge_provider?: EdgeProvider;
  require_edge_ray?: boolean;
  trusted_edge_headers?: string[];
  extra_verified_bot_headers?: string[];
  firstPartyProxy?: FirstPartyProxyShorthand;
  browser_token_secret?: string;
  browser_token_cookie_name?: string;
  pow_secret?: string;
  pow_cookie_name?: string;
  pow_min_difficulty?: number;
  debugKey?: string;
  blockedResponseFormat?: BlockedFormat;
  machineClientNudge?: MachineClientNudge | string;
  stampRequestHeaders?: boolean;
  stampResponseHeaders?: boolean;
  defaults?: { acquireSlot?: boolean; tier?: string; cost?: number };
}

export interface RuntimeContext {
  asn?: number | null;
  country?: string | null;
  web_bot_auth_agent?: string | null;
  browser_signal_verified?: boolean;
  cloud_cidr_source?: string | null;
  is_anonymizer?: boolean;
  http_protocol?: string | null;
  ssl_protocol?: string | null;
  tls_cipher?: string | null;
  tcp_rtt_bucket?: string | null;
  cf_colo?: string | null;
  ja4?: string | null;
  h2_pseudo_order?: string | null;
  wire_header_order_drift?: boolean;
}
export interface RecheckContext {
  preserved_headers: Array<[string, string]>;
  client_ip: string | null;
  debug_authorized: boolean;
  base_tier: string;
  base_cost: number;
  telemetry_sampled_in?: boolean;
  telemetry_sample_rate?: number;
}
export interface RequestOverrides {
  client_ip?: string | null;
  exempt?: boolean;
  authenticated?: boolean | null;
  principal_id?: string | null;
  tier?: string | null;
  cost?: number | null;
  mode_override?: Mode | null;
  allow_interstitial?: boolean | null;
  policy_action?: string | null;
  recheck_context?: RecheckContext | null;
  external_bucket_denied?: { reason: string; retry_after_ms: number } | null;
}
export interface RawHttpRequest {
  method: string;
  raw_path_and_query: string;
  host?: string | null;
  peer_ip?: string | null;
  is_tls?: boolean | null;
  headers: Array<[string, string]>;
  wire_header_order_preserved?: boolean;
  now_ms: number;
  entropy_hex: string;
  runtime?: RuntimeContext;
  overrides?: RequestOverrides;
}
export type BodyReadOutcome =
  | { outcome: "ok"; body: string }
  | { outcome: "too_large" }
  | { outcome: "timed_out" }
  | { outcome: "read_error" };

export interface TelemetryFingerprint {
  header_set_hash?: string;
  wire_header_order_hash?: string;
  http_protocol?: string;
  ssl_protocol?: string;
  tls_cipher?: string;
  tcp_rtt_bucket?: string;
  cf_colo?: string;
  accept?: string;
  accept_lang?: string;
  accept_encoding?: string;
  sec_ch_ua?: string;
  sec_ch_ua_mobile?: string;
  sec_ch_ua_platform?: string;
  sec_fetch_site?: string;
  sec_fetch_mode?: string;
  sec_fetch_dest?: string;
  priority?: string;
}

export interface TelemetryEvent {
  ts_ms: number;
  source: string;
  ref_id: string;
  privacy_mode: PrivacyMode;
  site?: string;
  host?: string;
  method: string;
  path: string;
  tier: string;
  mode: Mode;
  conclusion: Conclusion;
  enforced_conclusion: Conclusion;
  client_kind: string;
  traffic_category: string;
  bot_verification: string;
  wba_verified?: boolean;
  risk_score: number;
  confidence: number;
  bot_name?: string;
  bot_category?: string;
  asn?: number;
  country?: string;
  ja4?: string;
  client_ip?: string;
  network_bucket?: string;
  user_agent?: string;
  ua_hash?: string;
  reasons: string[];
  status?: number;
  sample_rate?: number;
  fp?: TelemetryFingerprint;
}

export type HttpAction =
  | { action: "exempt"; strip_request_headers: string[] }
  | { action: "read_body"; max_bytes: number; timeout_ms: number }
  | {
      action: "relay_cloud_sensor";
      endpoint: string;
      method: string;
      max_body_bytes: number;
      timeout_ms: number;
      visitor_ip: string | null;
      visitor_ua: string;
      visitor_host?: string | null;
      visitor_accept_encoding?: string | null;
      visitor_ja4?: string | null;
      visitor_h2_pseudo?: string | null;
      wire_order_drift?: boolean;
      visitor_plain_http?: boolean;
      cookie_name: string;
      same_site: CookieSameSite;
      secure_cookie: boolean;
      ref_id: string;
    }
  | {
      action: "respond";
      kind: RespondKind;
      status: number;
      headers: Array<[string, string]>;
      wire_header_order_preserved?: boolean;
      body: string;
      decision: DecisionData | null;
      ref_id: string;
      debug_cache_guard: boolean;
      telemetry_event: TelemetryEvent | null;
    }
  | {
      action: "forward";
      strip_request_headers: string[];
      add_request_headers: Array<[string, string]>;
      add_response_headers: Array<[string, string]>;
      debug_cache_guard: boolean;
      decision: DecisionData;
      slot_token: number | null;
      ref_id: string;
      telemetry_event: TelemetryEvent | null;
      recheck_context: RecheckContext | null;
    };

export interface AuthShieldVerdict {
  blocked: boolean;
  blocked_scope: BlockedScope | null;
  cookie_oversized: boolean;
  retry_after_seconds: number;
  trusted_client_ip: string | null;
  shield_key: string;
  is_verified_search_bot: boolean;
}
export interface FeedLoadResult {
  ok: boolean;
  version: number | null;
  issued_at_ms: number | null;
  policy_revision?: number | null;
  key_id?: string | null;
  error: string | null;
}
export interface FleetBucketSpec {
  key: BucketKeySpec;
  spec: DualBucketSpec;
  reason: string;
}
export interface StatelessEvalResult {
  action: HttpAction;
  bucket_specs: FleetBucketSpec[];
}
export interface CloudSyncResult {
  ok: boolean;
  skipped?: boolean;
  notModified?: boolean;
  version?: number;
  issued_at_ms?: number;
  policyRevision?: number;
  keyId?: string;
  error?: string;
}
export interface CloudFlushResult {
  ok: boolean;
  sent: number;
  dropped?: number;
  skipped?: boolean;
  status?: number;
  error?: string;
}
export interface ResolveRequestOverrides {
  tier?: string;
  cost?: number;
  authenticated?: boolean;
  principalId?: string;
  clientIp?: string;
  exempt?: boolean;
  mode?: AdapterMode;
  allowInterstitial?: boolean;
  policyAction?: string;
}

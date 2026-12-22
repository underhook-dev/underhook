use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use underhook_core::admission::AdmissionConfig;
use underhook_core::bucket::{DualBucketSpec, TierAllowance};
use underhook_core::ip::CidrPrefix;
use underhook_core::presets::{
    Conclusion, EdgeProvider, Mode, Preset, UnderhookConfig, default_fanout_multiplier,
    default_mcp_paths, default_process_share,
};
use underhook_core::sitemap::SitemapProtectionConfig;

pub const MAX_ROUTINE_ALLOW_SAMPLE_RATE: u16 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    #[default]
    Standard,
    PrefixOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockedFormat {
    Auto,
    #[default]
    Json,
    Html,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CookieSameSite {
    #[default]
    Lax,
    Strict,
}

impl CookieSameSite {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Explicit trusted proxy/CDN CIDRs or IPs. Blank/whitespace entries are ignored;
    /// non-empty malformed entries fail construction (unless `infallible_trusted_proxies` is set).
    /// A non-empty list that yields zero valid CIDRs forces `trust_proxy_headers = false`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Opt-in trust for edge/CDN headers (`CF-Connecting-IP`, `CF-IPASN`, `X-Underhook-Verified-Bot`, etc.).
    /// Defaults to `false`; auto-enabled when `edge_provider` or `trusted_edge_headers` is set unless explicitly `false`.
    #[serde(default)]
    pub trust_edge_headers: Option<bool>,
    /// Trust proxy IP forwarding headers (`X-Forwarded-For`, `CF-Connecting-IP`).
    /// When omitted (`None`), defaults to `effective_trust_edge_headers || !valid_trusted_proxies.is_empty()`
    /// unless forced `false` by a blank-only `trusted_proxies` list.
    #[serde(default)]
    pub trust_proxy_headers: Option<bool>,
    /// Allow honoring Cloudflare-specific headers when proxy headers are trusted.
    #[serde(default = "default_true")]
    pub trust_cf_headers: bool,
    /// Allow honoring `CF-IPASN` header (defaults to `true` matching `underhook-core`; set `false` on CF Free/Pro).
    #[serde(default = "default_true")]
    pub trust_cf_ipasn: bool,
    #[serde(default)]
    pub edge_provider: Option<EdgeProvider>,
    #[serde(default = "default_true")]
    pub require_edge_ray: bool,
    #[serde(default)]
    pub trusted_edge_headers: Vec<String>,
    #[serde(default)]
    pub extra_verified_bot_headers: Vec<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            trust_edge_headers: None,
            trust_proxy_headers: None,
            trust_cf_headers: true,
            trust_cf_ipasn: true,
            edge_provider: None,
            require_edge_ray: true,
            trusted_edge_headers: Vec::new(),
            extra_verified_bot_headers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteRuleSet {
    #[serde(default)]
    pub exact: Vec<String>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub suffixes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteTierRule {
    pub tier: String,
    #[serde(default)]
    pub exact: Vec<String>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub suffixes: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    #[serde(default)]
    pub exempt: RouteRuleSet,
    #[serde(default)]
    pub exempt_methods: Vec<String>,
    #[serde(default)]
    pub tier_rules: Vec<RouteTierRule>,
    #[serde(default)]
    pub static_extensions: Vec<String>,
    #[serde(default = "default_page_tier")]
    pub default_tier: String,
    /// Fail-closed tier on malformed percent-encoding or `..` traversal (default `"expensive"`).
    /// Setting `"block_403"` denies in Live mode and observes (`Forward`, `conclusion: deny`) in Shadow mode.
    #[serde(default = "default_malformed_tier")]
    pub malformed_tier: String,
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            exempt: RouteRuleSet::default(),
            exempt_methods: Vec::new(),
            tier_rules: Vec::new(),
            static_extensions: Vec::new(),
            default_tier: default_page_tier(),
            malformed_tier: default_malformed_tier(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MachineClientNudge {
    #[serde(default)]
    pub site_name: Option<String>,
    #[serde(default)]
    pub docs_url: Option<String>,
    #[serde(default)]
    pub mcp_url: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirstPartyConfig {
    /// Serve `/_uh/*` first-party endpoints (`s.js`, `interstitial.js`, `pow.js`, `c`, `t`, `pow/verify`).
    /// Decoupled from `secret` so bodyless origins can verify `__uh_rt` cookies read-only (`serve_endpoints: false`).
    #[serde(default)]
    pub serve_endpoints: bool,
    #[serde(default = "default_base_path")]
    pub base_path: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default = "default_token_ttl")]
    pub token_ttl_s: u32,
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    #[serde(default)]
    pub same_site: CookieSameSite,
    #[serde(default = "default_true")]
    pub require_challenge: bool,
    #[serde(default = "default_challenge_ttl")]
    pub challenge_ttl_s: u32,
    #[serde(default = "default_challenge_difficulty")]
    pub challenge_difficulty: u8,
    #[serde(default)]
    pub pow_enabled: bool,
    #[serde(default)]
    pub pow_secret: Option<String>,
    #[serde(default)]
    pub pow_difficulty: Option<u8>,
    #[serde(default)]
    pub pow_min_difficulty: Option<u8>,
    #[serde(default = "default_pow_cookie_name")]
    pub pow_cookie_name: String,
    #[serde(default = "default_pow_challenge_ttl")]
    pub pow_challenge_ttl_s: u32,
    #[serde(default = "default_pow_clearance_ttl")]
    pub pow_clearance_ttl_s: u32,
    #[serde(default)]
    pub pre_html_l3_gate: bool,
    #[serde(default)]
    pub interstitial_csp: Option<String>,
    /// Return 404 on `<base_path>/*` when `serve_endpoints` is false or `secret` is missing.
    #[serde(default)]
    pub unconfigured_proxy_404: bool,
    /// Optional response header name stamped in Shadow mode when pre-HTML L3 gate would trigger.
    #[serde(default)]
    pub shadow_l3_header: Option<String>,
}

impl Default for FirstPartyConfig {
    fn default() -> Self {
        Self {
            serve_endpoints: false,
            base_path: default_base_path(),
            secret: None,
            token_ttl_s: default_token_ttl(),
            cookie_name: default_cookie_name(),
            same_site: CookieSameSite::Lax,
            require_challenge: true,
            challenge_ttl_s: default_challenge_ttl(),
            challenge_difficulty: default_challenge_difficulty(),
            pow_enabled: false,
            pow_secret: None,
            pow_difficulty: None,
            pow_min_difficulty: None,
            pow_cookie_name: default_pow_cookie_name(),
            pow_challenge_ttl_s: default_pow_challenge_ttl(),
            pow_clearance_ttl_s: default_pow_clearance_ttl(),
            pre_html_l3_gate: false,
            interstitial_csp: None,
            unconfigured_proxy_404: false,
            shadow_l3_header: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseConfig {
    #[serde(default)]
    pub blocked_format: BlockedFormat,
    #[serde(default)]
    pub machine_nudge: Option<MachineClientNudge>,
    #[serde(default)]
    pub debug_key: Option<String>,
    #[serde(default = "default_true")]
    pub stamp_request_headers: bool,
    #[serde(default)]
    pub stamp_response_headers: bool,
    #[serde(default)]
    pub signal_secret: Option<String>,
    #[serde(default = "default_signal_cookie_name")]
    pub signal_cookie_name: String,
    #[serde(default = "default_signal_header_name")]
    pub signal_header_name: String,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self {
            blocked_format: BlockedFormat::Json,
            machine_nudge: None,
            debug_key: None,
            stamp_request_headers: true,
            stamp_response_headers: false,
            signal_secret: None,
            signal_cookie_name: default_signal_cookie_name(),
            signal_header_name: default_signal_header_name(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthShieldConfig {
    #[serde(default = "default_max_cookie_bytes")]
    pub max_cookie_bytes: usize,
    #[serde(default = "default_failure_window_s")]
    pub failure_window_s: u32,
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,
    #[serde(default = "default_max_shield_entries")]
    pub max_entries: usize,
    #[serde(default)]
    pub key_check_per_block: Option<DualBucketSpec>,
    #[serde(default)]
    pub key_check_global: Option<DualBucketSpec>,
}

impl Default for AuthShieldConfig {
    fn default() -> Self {
        Self {
            max_cookie_bytes: default_max_cookie_bytes(),
            failure_window_s: default_failure_window_s(),
            max_failures: default_max_failures(),
            max_entries: default_max_shield_entries(),
            key_check_per_block: None,
            key_check_global: None,
        }
    }
}

/// Single flat, non-overlapping gateway configuration compiled one-way into `UnderhookConfig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    #[serde(default)]
    pub preset: Preset,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub local_block: underhook_core::local_block::LocalBlock,
    /// Optional explicit site identifier stamped onto `TelemetryEvent` (distinct from `Host`).
    #[serde(default)]
    pub site: Option<String>,
    /// Optional pinned 32-char lowercase hex tenant tag. Rejects malformed values at startup
    /// and rejects any signed feed bundle whose `policy_overlay.tenant_tag` does not match.
    #[serde(default)]
    pub expected_tenant_tag: Option<String>,
    #[serde(default)]
    pub tiers: HashMap<String, TierAllowance>,
    #[serde(default)]
    pub admission: AdmissionConfig,
    #[serde(default)]
    pub acquire_slot: bool,
    #[serde(default = "default_true")]
    pub search_engine_protection_lock: bool,
    #[serde(default = "default_true")]
    pub exempt_authenticated: bool,
    #[serde(default = "default_max_bucket_entries")]
    pub max_bucket_entries: usize,
    #[serde(default)]
    pub spoofed_action: Option<Conclusion>,
    #[serde(default)]
    pub stale_browser_action: Option<Conclusion>,
    #[serde(default)]
    pub spoofed_allowance: Option<TierAllowance>,
    #[serde(default)]
    pub hosting_allowance: Option<TierAllowance>,
    #[serde(default)]
    pub verified_crawler_allowance: Option<TierAllowance>,
    #[serde(default)]
    pub unverified_browser_allowance: Option<DualBucketSpec>,
    #[serde(default)]
    pub assistant_allowance: Option<TierAllowance>,
    #[serde(default)]
    pub proxy_seller_asn_bucket: Option<DualBucketSpec>,
    #[serde(default)]
    pub challenge_desktop_linux_chrome: Option<bool>,
    #[serde(default = "default_fanout_multiplier")]
    pub fanout_multiplier: f64,
    #[serde(default = "default_process_share")]
    pub process_share: u16,
    #[serde(default = "default_mcp_paths")]
    pub mcp_paths: Vec<String>,
    #[serde(default = "default_api_path_prefixes")]
    pub api_path_prefixes: Vec<String>,
    #[serde(default)]
    pub privacy_mode: PrivacyMode,
    /// Deterministic 1-in-N telemetry sampling rate for routine clean human allows (1..=100, default 1).
    /// Bots, non-allow verdicts, shadow policy/L3 hits, debug traces, and risk-signaled traffic always emit at 1.
    #[serde(
        default = "default_sample_rate",
        deserialize_with = "deserialize_sample_rate"
    )]
    pub routine_allow_sample_rate: u16,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub routes: RouteConfig,
    #[serde(default)]
    pub first_party: FirstPartyConfig,
    #[serde(default)]
    pub response: ResponseConfig,
    #[serde(default)]
    pub auth_shield: Option<AuthShieldConfig>,
    #[serde(default)]
    pub sitemap_protection: SitemapProtectionConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        let base = UnderhookConfig::default();
        Self {
            preset: base.preset,
            mode: base.mode,
            local_block: base.local_block,
            site: None,
            expected_tenant_tag: base.expected_tenant_tag,
            tiers: base.tiers,
            admission: base.admission,
            acquire_slot: false,
            search_engine_protection_lock: base.search_engine_protection_lock,
            exempt_authenticated: base.exempt_authenticated,
            max_bucket_entries: base.max_bucket_entries,
            spoofed_action: base.spoofed_action,
            stale_browser_action: base.stale_browser_action,
            spoofed_allowance: Some(base.spoofed_allowance),
            hosting_allowance: Some(base.hosting_allowance),
            verified_crawler_allowance: Some(base.verified_crawler_allowance),
            unverified_browser_allowance: base.unverified_browser_allowance,
            assistant_allowance: base.assistant_allowance,
            proxy_seller_asn_bucket: Some(base.proxy_seller_asn_bucket),
            challenge_desktop_linux_chrome: base.challenge_desktop_linux_chrome,
            fanout_multiplier: base.fanout_multiplier,
            process_share: base.process_share,
            mcp_paths: base.mcp_paths,
            api_path_prefixes: default_api_path_prefixes(),
            privacy_mode: PrivacyMode::Standard,
            routine_allow_sample_rate: default_sample_rate(),
            proxy: ProxyConfig::default(),
            routes: RouteConfig::default(),
            first_party: FirstPartyConfig::default(),
            response: ResponseConfig::default(),
            auth_shield: None,
            sitemap_protection: base.sitemap_protection,
        }
    }
}

impl GatewayConfig {
    /// Construct a `GatewayConfig` from an existing `UnderhookConfig` (with `serve_endpoints: false`
    /// so bodyless callers like Tower `UnderhookLayer::new` keep read-only `__uh_rt` verification).
    pub fn from_underhook_config(cfg: UnderhookConfig) -> Self {
        Self {
            preset: cfg.preset,
            mode: cfg.mode,
            local_block: cfg.local_block,
            site: None,
            expected_tenant_tag: cfg.expected_tenant_tag,
            tiers: cfg.tiers,
            admission: cfg.admission,
            acquire_slot: false,
            search_engine_protection_lock: cfg.search_engine_protection_lock,
            exempt_authenticated: cfg.exempt_authenticated,
            max_bucket_entries: cfg.max_bucket_entries,
            spoofed_action: cfg.spoofed_action,
            stale_browser_action: cfg.stale_browser_action,
            spoofed_allowance: Some(cfg.spoofed_allowance),
            hosting_allowance: Some(cfg.hosting_allowance),
            verified_crawler_allowance: Some(cfg.verified_crawler_allowance),
            unverified_browser_allowance: cfg.unverified_browser_allowance,
            assistant_allowance: cfg.assistant_allowance,
            proxy_seller_asn_bucket: Some(cfg.proxy_seller_asn_bucket),
            challenge_desktop_linux_chrome: cfg.challenge_desktop_linux_chrome,
            fanout_multiplier: cfg.fanout_multiplier,
            process_share: cfg.process_share,
            mcp_paths: cfg.mcp_paths,
            api_path_prefixes: default_api_path_prefixes(),
            privacy_mode: PrivacyMode::Standard,
            routine_allow_sample_rate: default_sample_rate(),
            proxy: ProxyConfig {
                trust_edge_headers: Some(cfg.trust_edge_headers),
                edge_provider: cfg.edge_provider,
                require_edge_ray: cfg.require_edge_ray,
                extra_verified_bot_headers: cfg.extra_verified_bot_headers,
                ..ProxyConfig::default()
            },
            routes: RouteConfig::default(),
            first_party: FirstPartyConfig {
                serve_endpoints: false,
                secret: cfg.browser_token_secret,
                cookie_name: cfg
                    .browser_token_cookie_name
                    .unwrap_or_else(default_cookie_name),
                pow_secret: cfg.pow_secret,
                pow_cookie_name: cfg.pow_cookie_name.unwrap_or_else(default_pow_cookie_name),
                pow_min_difficulty: cfg.pow_min_difficulty,
                ..FirstPartyConfig::default()
            },
            response: ResponseConfig::default(),
            auth_shield: None,
            sitemap_protection: cfg.sitemap_protection,
        }
    }

    pub fn effective_trust_edge_headers(&self) -> bool {
        match self.proxy.trust_edge_headers {
            Some(v) => v,
            None => {
                self.proxy.edge_provider.is_some() || !self.proxy.trusted_edge_headers.is_empty()
            }
        }
    }

    pub fn effective_routine_allow_sample_rate(&self) -> u16 {
        self.routine_allow_sample_rate
            .clamp(1, MAX_ROUTINE_ALLOW_SAMPLE_RATE)
    }

    /// Parse `proxy.trusted_proxies` according to the fail-closed blank/malformed contract.
    /// - Blank/whitespace entries are skipped without error.
    /// - Non-empty malformed entries return `Err` when `strict == true` (skipped when `false`, e.g. Tower infallible builder).
    /// - Returns `(parsed_cidrs, force_disable_proxy_headers)` where `force_disable_proxy_headers` is `true`
    ///   whenever a non-empty `trusted_proxies` list yielded zero valid CIDRs.
    pub fn parse_trusted_proxies(&self, strict: bool) -> Result<(Vec<CidrPrefix>, bool), String> {
        if self.proxy.trusted_proxies.is_empty() {
            return Ok((Vec::new(), false));
        }
        let mut parsed = Vec::new();
        for raw in &self.proxy.trusted_proxies {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(prefix) = parse_cidr_or_ip(trimmed) {
                parsed.push(prefix);
            } else if strict {
                return Err(format!("invalid trusted_proxies entry: {trimmed}"));
            }
        }
        let force_disable = parsed.is_empty();
        Ok((parsed, force_disable))
    }

    /// Compile one-way into `UnderhookConfig` for `underhook-core`.
    pub fn compile_underhook_config(&self) -> UnderhookConfig {
        let mut base = UnderhookConfig::for_preset(self.preset, self.mode);
        if !self.tiers.is_empty() {
            base.tiers = self.tiers.clone();
        }
        base.local_block = self.local_block.clone();
        base.admission = self.admission.clone();
        base.search_engine_protection_lock = self.search_engine_protection_lock;
        base.exempt_authenticated = self.exempt_authenticated;
        base.max_bucket_entries = self.max_bucket_entries.max(64);
        base.spoofed_action = self.spoofed_action;
        base.stale_browser_action = self.stale_browser_action;
        if let Some(v) = self.spoofed_allowance {
            base.spoofed_allowance = v;
        }
        if let Some(v) = self.hosting_allowance {
            base.hosting_allowance = v;
        }
        if let Some(v) = self.verified_crawler_allowance {
            base.verified_crawler_allowance = v;
        }
        base.unverified_browser_allowance = self.unverified_browser_allowance;
        base.assistant_allowance = self.assistant_allowance;
        if let Some(v) = self.proxy_seller_asn_bucket {
            base.proxy_seller_asn_bucket = v;
        }
        base.challenge_desktop_linux_chrome = self.challenge_desktop_linux_chrome;
        base.fanout_multiplier = self.fanout_multiplier;
        base.process_share = self.process_share.max(1);
        base.mcp_paths = self.mcp_paths.clone();
        base.require_edge_ray = self.proxy.require_edge_ray;
        base.trust_edge_headers = self.effective_trust_edge_headers();
        base.edge_provider = self.proxy.edge_provider;
        base.extra_verified_bot_headers = self.proxy.extra_verified_bot_headers.clone();
        base.browser_token_secret = self
            .first_party
            .secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        base.browser_token_cookie_name = Some(self.first_party.cookie_name.clone());
        base.pow_secret = self
            .first_party
            .pow_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        base.pow_cookie_name = Some(self.first_party.pow_cookie_name.clone());
        base.pow_min_difficulty = self.first_party.pow_min_difficulty;
        base.sitemap_protection = self.sitemap_protection.clone();
        base.expected_tenant_tag = self
            .expected_tenant_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        base
    }

    /// Validate `expected_tenant_tag` when explicitly configured (must be 32-char lowercase hex).
    pub fn validate_expected_tenant_tag(&self) -> Result<(), String> {
        let Some(raw) = self.expected_tenant_tag.as_deref() else {
            return Ok(());
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if !underhook_core::remote_policy::is_valid_tenant_tag(trimmed) {
            return Err("invalid expected_tenant_tag: expected 32 lowercase hex characters".into());
        }
        Ok(())
    }
}

pub fn parse_cidr_or_ip(raw: &str) -> Option<CidrPrefix> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('/') {
        return CidrPrefix::parse(trimmed);
    }
    let ip: IpAddr = underhook_core::ip::parse_ip(trimmed)?;
    match ip {
        IpAddr::V4(v4) => CidrPrefix::parse(&format!("{v4}/32")),
        IpAddr::V6(v6) => CidrPrefix::parse(&format!("{v6}/128")),
    }
}

fn default_true() -> bool {
    true
}
fn default_page_tier() -> String {
    "page".to_string()
}
fn default_malformed_tier() -> String {
    "expensive".to_string()
}
fn default_base_path() -> String {
    "/_uh".to_string()
}
fn default_token_ttl() -> u32 {
    900
}
fn default_cookie_name() -> String {
    "__uh_rt".to_string()
}
fn default_challenge_ttl() -> u32 {
    90
}
fn default_challenge_difficulty() -> u8 {
    10
}
fn default_pow_cookie_name() -> String {
    "__uh_pow".to_string()
}
fn default_pow_challenge_ttl() -> u32 {
    120
}
fn default_pow_clearance_ttl() -> u32 {
    900
}
fn default_signal_cookie_name() -> String {
    "__uh_bs".to_string()
}
fn default_signal_header_name() -> String {
    "x-underhook-signal".to_string()
}
fn default_max_cookie_bytes() -> usize {
    16_384
}
fn default_failure_window_s() -> u32 {
    60
}
fn default_max_failures() -> u32 {
    5
}
fn default_max_shield_entries() -> usize {
    4_096
}
fn default_max_bucket_entries() -> usize {
    25_000
}
fn default_api_path_prefixes() -> Vec<String> {
    vec!["/api/".to_string(), "/v1/".to_string()]
}
fn default_sample_rate() -> u16 {
    1
}
fn deserialize_sample_rate<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<u64>::deserialize(deserializer)?;
    let clamped = raw
        .unwrap_or(1)
        .clamp(1, u64::from(MAX_ROUTINE_ALLOW_SAMPLE_RATE));
    Ok(clamped as u16)
}

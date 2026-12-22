//! Core request/response types and allowance-profile helpers for `UnderhookEngine`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::admission::AdmissionPool;
use crate::bucket::{BucketKeySpec, DualBucketSpec, TierAllowance};
use crate::classify::{BotVerification, ClientKind, ConfidenceBand, EvidenceItem};
use crate::coherence::EvalChannel;
use crate::presets::{Conclusion, EdgeProvider, Mode, UnderhookConfig, build_enrichment_headers};
use crate::signals::SignalId;
use crate::taxonomy::TrafficCategory;

/// Incoming request envelope evaluated by `UnderhookEngine::protect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectInput {
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default = "default_root_path")]
    pub path: String,
    /// Optional normalized request hostname (e.g. `"docs.example.com"`) used to match host-scoped
    /// desired-state `PolicyOverlay` v2 rules.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default = "default_page_tier")]
    pub tier: String,
    #[serde(default = "default_cost")]
    pub cost: f64,
    #[serde(default)]
    pub authenticated: bool,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub client_ip: Option<String>,
    /// Optional runtime-trusted ASN (e.g. Cloudflare Workers `request.cf.asn`), honored
    /// directly without requiring `trust_edge_headers: true`.
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub now_ms: i64,
    #[serde(default)]
    pub browser_signal_verified: bool,
    #[serde(default)]
    pub web_bot_auth_agent: Option<String>,
    /// Whether to acquire an in-process concurrency admission slot (caller must call `release_slot` if `slot_acquired == true`).
    #[serde(default)]
    pub acquire_slot: bool,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Optional pre-enriched cloud CIDR / cloud provider source (e.g. `"aws"`, `"gcp"`, `"AS396982"`)
    /// fed into `FactSnapshot` before classification.
    #[serde(default)]
    pub cloud_cidr_source: Option<String>,
    /// Optional pre-enriched privacy anonymizer flag (Tor exit, consumer VPN)
    /// that exempts human browsers from cloud/hosting escalation.
    #[serde(default)]
    pub is_anonymizer: bool,
    /// Optional per-request enforcement mode override (Shadow vs Live) so route-level adapters
    /// sharing one engine instance get consistent `mode`, `allowed`, `enforced_conclusion`,
    /// `enrichment_headers`, and concurrency `acquire_slot` semantics from Rust core.
    #[serde(default)]
    pub mode_override: Option<Mode>,
    /// Optional per-request `trust_edge_headers` override (thread-safe alternative to mutating
    /// shared engine config across concurrent route handlers).
    #[serde(default)]
    pub trust_edge_headers_override: Option<bool>,
    /// Optional per-request `edge_provider` override (thread-safe alternative to mutating
    /// shared engine config across concurrent route handlers).
    #[serde(default)]
    pub edge_provider_override: Option<EdgeProvider>,
    /// Optional runtime-trusted transport scheme indicator (`Some(true)` when the server
    /// accepted plain HTTP directly, e.g. ASGI `scope["scheme"] == "http"`), so real browsers
    /// on non-localhost plain HTTP (which omit `Sec-Fetch-*` per W3C spec) are not mislabelled.
    #[serde(default)]
    pub is_plain_http: Option<bool>,
    /// Optional runtime-trusted TLS JA4 fingerprint (populated only from trusted proxies/edges).
    #[serde(default)]
    pub ja4: Option<String>,
    /// Optional runtime-trusted HTTP/2 pseudo-header order (e.g. `"m,a,s,p"` or `"a,m,p,s"`).
    #[serde(default)]
    pub h2_pseudo_order: Option<String>,
    /// Optional wire header-order hash when the caller preserved raw wire header order.
    #[serde(default)]
    pub wire_header_order_hash: Option<String>,
    /// Explicit temporal header-order drift flag for stateless/replay evaluation.
    #[serde(default)]
    pub wire_header_order_drift: bool,
    /// Evaluation channel (`stable` in live production; `experimental` for Lab feature trials).
    #[serde(default)]
    pub eval_channel: EvalChannel,
}

impl Default for ProtectInput {
    fn default() -> Self {
        Self {
            method: default_get(),
            path: default_root_path(),
            host: None,
            tier: default_page_tier(),
            cost: default_cost(),
            authenticated: false,
            principal_id: None,
            client_ip: None,
            asn: None,
            now_ms: 0,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: HashMap::new(),
            cloud_cidr_source: None,
            is_anonymizer: false,
            mode_override: None,
            trust_edge_headers_override: None,
            edge_provider_override: None,
            is_plain_http: None,
            ja4: None,
            h2_pseudo_order: None,
            wire_header_order_hash: None,
            wire_header_order_drift: false,
            eval_channel: EvalChannel::Stable,
        }
    }
}

fn default_get() -> String {
    "GET".to_string()
}

fn default_root_path() -> String {
    "/".to_string()
}

fn default_page_tier() -> String {
    "page".to_string()
}

fn default_cost() -> f64 {
    1.0
}

/// Structured evaluation verdict returned by `UnderhookEngine::protect`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    /// Final allow/deny boolean after applying `Mode::Shadow` vs `Mode::Live`.
    pub allowed: bool,
    /// Policy conclusion (what Underhook recommends; in `Shadow` mode `allowed` stays `true`).
    pub conclusion: Conclusion,
    /// Enforced conclusion (`Allow` in `Shadow` mode, equals `conclusion` in `Live` mode).
    pub enforced_conclusion: Conclusion,
    pub mode: Mode,
    pub risk_score: u8,
    #[serde(default)]
    pub confidence: u8,
    #[serde(default)]
    pub confidence_band: ConfidenceBand,
    #[serde(default)]
    pub bot_verification: BotVerification,
    pub client_kind: ClientKind,
    /// Canonical six-category traffic classification shared across core, SDKs, and Cloud.
    pub traffic_category: TrafficCategory,
    pub bot_name: Option<String>,
    pub bot_category: Option<String>,
    pub asn: Option<u32>,
    pub network_bucket: Option<String>,
    /// Canonical rate-limit bucket key specs (including allowance-profile isolation) consumed
    /// by both the native LRU store and distributed Valkey / Redis / D1 wrappers.
    #[serde(default)]
    pub bucket_keys: Vec<BucketKeySpec>,
    pub pool: Option<AdmissionPool>,
    pub slot_acquired: bool,
    pub retry_after_seconds: u32,
    pub remaining: Option<u64>,
    pub reasons: Vec<String>,
    pub privacy_signals: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceItem>,
    pub enrichment_headers: HashMap<String, String>,
    /// Counterfactual conclusion from a `PolicyOverlayMode::Shadow` overlay on a `Mode::Live`
    /// engine (kept separate so `Mode::Live` preserves `conclusion == enforced_conclusion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_policy_conclusion: Option<Conclusion>,
    /// Optional HTTP status override (e.g. `404` for stealth sitemap hiding).
    /// Ignored whenever `enforced_conclusion == Conclusion::Allow`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_override: Option<u16>,
}

/// Pure HTTP status resolver shared by [`Decision::effective_http_status`] and Kani verification.
///
/// Guarantees Shadow/allowed responses always return `200` and non-allow enforced conclusions
/// always return a valid `400..=599` HTTP status code.
pub const fn effective_http_status_for(
    enforced_conclusion: Conclusion,
    status_override: Option<u16>,
) -> u16 {
    if matches!(enforced_conclusion, Conclusion::Allow) {
        return 200;
    }
    match status_override {
        Some(code) if code >= 400 && code <= 599 => code,
        _ => enforced_conclusion.http_status(),
    }
}

impl Decision {
    pub const fn effective_http_status(&self) -> u16 {
        effective_http_status_for(self.enforced_conclusion, self.status_override)
    }

    pub fn is_denied(&self) -> bool {
        !self.allowed
    }

    pub fn is_bot(&self) -> bool {
        self.traffic_category != TrafficCategory::Human
            && matches!(
                self.client_kind,
                ClientKind::SpoofedBrowser
                    | ClientKind::StaleBrowser
                    | ClientKind::HostingScraper
                    | ClientKind::ProxySeller
            )
    }

    pub fn is_verified_bot(&self) -> bool {
        matches!(
            self.client_kind,
            ClientKind::VerifiedSearchPrimary
                | ClientKind::VerifiedSearch
                | ClientKind::VerifiedCrawler
                | ClientKind::VerifiedAgent
        )
    }
}

/// Resolve the canonical allowance profile name and [`TierAllowance`] for a classified request.
pub fn resolve_allowance_profile(
    config: &UnderhookConfig,
    client_kind: ClientKind,
    tier: &str,
) -> (&'static str, TierAllowance) {
    resolve_allowance_profile_for_request(config, client_kind, false, tier)
}

/// Resolve the canonical allowance profile name and scaled [`TierAllowance`] for a classified
/// request, applying `assistant_allowance`, `fanout_multiplier` (normal human and verified-crawler
/// profiles only), and `process_share` (`1 / N` failover divisor with burst `>= 1.0`).
pub fn resolve_allowance_profile_for_request(
    config: &UnderhookConfig,
    client_kind: ClientKind,
    is_assistant: bool,
    tier: &str,
) -> (&'static str, TierAllowance) {
    let share = config.effective_process_share();
    let fanout = config.effective_fanout_multiplier();
    match client_kind {
        ClientKind::SpoofedBrowser | ClientKind::StaleBrowser => (
            "spoofed",
            config.spoofed_allowance.scaled_for_process_share(share),
        ),
        ClientKind::HostingScraper | ClientKind::ProxySeller => (
            "hosting",
            config.hosting_allowance.scaled_for_process_share(share),
        ),
        ClientKind::VerifiedCrawler | ClientKind::VerifiedAgent | ClientKind::Program
            if is_assistant && config.assistant_allowance.is_some() =>
        {
            (
                "assistant",
                config
                    .assistant_allowance
                    .expect("checked is_some")
                    .scaled_for_process_share(share),
            )
        }
        ClientKind::VerifiedCrawler | ClientKind::VerifiedAgent => (
            "verified_crawler",
            config
                .verified_crawler_allowance
                .scaled_for_fanout_and_share(fanout, share),
        ),
        _ => (
            "default",
            config
                .tiers
                .get(tier)
                .or_else(|| config.tiers.get("page"))
                .copied()
                .unwrap_or_else(crate::presets::default_hosting_allowance)
                .scaled_for_fanout_and_share(fanout, share),
        ),
    }
}

/// Build the exact ordered [`BucketKeySpec`] list for Stage 4 rate limiting.
pub fn build_bucket_key_specs(
    client_kind: ClientKind,
    asn: Option<u32>,
    principal_id: Option<&str>,
    ip: Option<IpAddr>,
    net_bucket: Option<&str>,
    tier: &str,
    allowance_profile: &str,
) -> Vec<BucketKeySpec> {
    build_bucket_key_specs_with_options(
        client_kind,
        asn,
        principal_id,
        ip,
        net_bucket,
        tier,
        allowance_profile,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_bucket_key_specs_with_options(
    client_kind: ClientKind,
    asn: Option<u32>,
    principal_id: Option<&str>,
    ip: Option<IpAddr>,
    net_bucket: Option<&str>,
    tier: &str,
    allowance_profile: &str,
    include_unverified_browser_net: bool,
) -> Vec<BucketKeySpec> {
    let mut specs = Vec::with_capacity(4);
    if client_kind == ClientKind::ProxySeller
        && let Some(a) = asn
    {
        specs.push(BucketKeySpec {
            namespace: "asn".to_string(),
            subject: format!("AS{a}"),
            tier: tier.to_string(),
            allowance_profile: allowance_profile.to_string(),
        });
    }
    if let Some(p) = principal_id.filter(|s| !s.is_empty()) {
        specs.push(BucketKeySpec {
            namespace: "principal".to_string(),
            subject: p.to_string(),
            tier: tier.to_string(),
            allowance_profile: allowance_profile.to_string(),
        });
    } else if let Some(addr) = ip {
        specs.push(BucketKeySpec {
            namespace: "ip".to_string(),
            subject: addr.to_string(),
            tier: tier.to_string(),
            allowance_profile: allowance_profile.to_string(),
        });
    } else {
        specs.push(BucketKeySpec {
            namespace: "ip".to_string(),
            subject: "unknown".to_string(),
            tier: tier.to_string(),
            allowance_profile: allowance_profile.to_string(),
        });
    }
    if let Some(net) = net_bucket {
        specs.push(BucketKeySpec {
            namespace: "net".to_string(),
            subject: net.to_string(),
            tier: tier.to_string(),
            allowance_profile: allowance_profile.to_string(),
        });
        if include_unverified_browser_net {
            specs.push(BucketKeySpec {
                namespace: "unverified_net".to_string(),
                subject: net.to_string(),
                tier: "all".to_string(),
                allowance_profile: "unverified_browser".to_string(),
            });
        }
    }
    specs
}

pub(crate) fn resolve_bucket_spec_and_reason(
    cfg: &UnderhookConfig,
    allowance: &TierAllowance,
    client_kind: ClientKind,
    share: u16,
    key_spec: &BucketKeySpec,
) -> (DualBucketSpec, SignalId) {
    match key_spec.namespace.as_str() {
        "asn" => (
            cfg.proxy_seller_asn_bucket.scaled_for_process_share(share),
            SignalId::RateLimitProxySellerAsn,
        ),
        "unverified_net" => (
            cfg.unverified_browser_allowance
                .unwrap_or(allowance.per_network)
                .scaled_for_process_share(share),
            SignalId::RateLimitUnverifiedBrowserNetwork,
        ),
        "net" => (allowance.per_network, SignalId::RateLimitNetwork),
        _ => (
            allowance.per_ip,
            if client_kind == ClientKind::SpoofedBrowser {
                SignalId::RateLimitSpoofedIp
            } else {
                SignalId::RateLimitIp
            },
        ),
    }
}

pub(crate) fn pool_for_client_kind(kind: ClientKind) -> AdmissionPool {
    match kind {
        ClientKind::VerifiedSearchPrimary => AdmissionPool::VerifiedSearchPrimary,
        ClientKind::VerifiedSearch => AdmissionPool::VerifiedSearch,
        ClientKind::VerifiedCrawler | ClientKind::VerifiedAgent => AdmissionPool::VerifiedCrawler,
        ClientKind::BrowserVerified => AdmissionPool::VerifiedBrowser,
        ClientKind::BrowserUnverified => AdmissionPool::UnverifiedBrowser,
        ClientKind::SpoofedBrowser
        | ClientKind::StaleBrowser
        | ClientKind::HostingScraper
        | ClientKind::ProxySeller
        | ClientKind::Program => AdmissionPool::UnverifiedCrawler,
    }
}

pub(crate) fn retry_after_seconds(retry_after_ms: u64) -> u32 {
    if retry_after_ms == 0 {
        0
    } else {
        retry_after_ms.div_ceil(1000).max(1) as u32
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_decision(
    effective_mode: Mode,
    conclusion: Conclusion,
    risk_score: u8,
    confidence: u8,
    confidence_band: ConfidenceBand,
    bot_verification: BotVerification,
    client_kind: ClientKind,
    traffic_category: TrafficCategory,
    bot_name: Option<String>,
    bot_category: Option<String>,
    asn: Option<u32>,
    network_bucket: Option<String>,
    bucket_keys: Vec<BucketKeySpec>,
    pool: Option<AdmissionPool>,
    slot_acquired: bool,
    retry_after_seconds: u32,
    remaining: Option<u64>,
    reasons: Vec<String>,
    privacy_signals: Vec<String>,
    evidence: Vec<EvidenceItem>,
) -> Decision {
    let enforced_conclusion = match effective_mode {
        Mode::Shadow => Conclusion::Allow,
        Mode::Live => conclusion,
    };
    let allowed = enforced_conclusion == Conclusion::Allow;
    let primary_rule = reasons.last().map(String::as_str);
    let enrichment_headers = build_enrichment_headers(
        conclusion,
        effective_mode,
        client_kind,
        risk_score,
        bot_name.as_deref(),
        primary_rule,
    );
    Decision {
        allowed,
        conclusion,
        enforced_conclusion,
        mode: effective_mode,
        risk_score,
        confidence,
        confidence_band,
        bot_verification,
        client_kind,
        traffic_category,
        bot_name,
        bot_category,
        asn,
        network_bucket,
        bucket_keys,
        pool,
        slot_acquired,
        retry_after_seconds,
        remaining,
        reasons,
        privacy_signals,
        evidence,
        enrichment_headers,
        shadow_policy_conclusion: None,
        status_override: None,
    }
}

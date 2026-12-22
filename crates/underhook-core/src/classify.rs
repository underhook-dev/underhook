use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use crate::facts::{FactSnapshot, is_scraper_framework, truncate_snippet};
use crate::ip::{AsnRangeTable, BotCidrIndex, CidrSet};
use crate::presets::EdgeProvider;
use crate::remote_policy::{
    HostPolicyOverlay, PolicyOverlay, PolicyOverlayMode, RemoteBotAction,
    sanitize_policy_overlay_infallible,
};
use crate::signals::http::evaluate_http_signals;
use crate::signals::identity::{
    collect_privacy_posture, evaluate_bot_claim, evaluate_verified_identity,
};
use crate::signals::l3_physics::evaluate_l3_browser_token;
use crate::signals::network::evaluate_network_signals;
use crate::signals::{SignalBatch, SignalId};
use crate::taxonomy::{
    CanonicalBucket, TrafficCategory, classify_cf_verified_category, resolve_bot,
};

pub use crate::facts::is_browser_sending_fetch_metadata;

pub const VERIFIED_BOT_HEADER: &str = "x-underhook-verified-bot";
pub const VERIFIED_SEARCH_ENGINE_CATEGORY: &str = "Search Engine Crawler";

/// Default human-browsing relay ASNs (Apple iCloud Private Relay via Akamai/Cloudflare/Fastly
/// and Cloudflare WARP) that must NEVER be penalized as datacenter scrapers.
pub const DEFAULT_HUMAN_RELAY_ASNS: &[u32] = &[36183, 13335, 54113];

/// Default pure-cloud scraper ASNs observed harvesting with unverified browser UAs.
pub const DEFAULT_PURE_CLOUD_SCRAPER_ASNS: &[u32] = &[132203, 136907, 150436, 45102];

/// Default known proxy-seller ASNs where rotating-IP scrapers share one whole-ASN bucket
/// (e.g. Oculus Proxies AS398781).
pub const DEFAULT_PROXY_SELLER_ASNS: &[u32] = &[398781];

/// Benign reason codes permitted on routine clean human browser allows eligible for
/// deterministic 1-in-N telemetry sampling.
pub const SDK_BENIGN_ROUTINE_REASONS: &[&str] = &[
    "valid_browser_token",
    "browser_signal_verified",
    "authenticated_exempt",
    "privacy_relay_exempt",
    "l1_mullvad_vpn_exit",
];

/// Returns `true` only when no evidence item carries a risk signal, positive risk delta, or
/// sub-threshold browser runtime physics anomaly (`0 < l3_risk < 25`).
pub fn has_clean_l3_evidence(evidence: &[EvidenceItem]) -> bool {
    evidence.iter().all(|item| {
        if item.kind == EvidenceKind::Risk || item.delta > 0 {
            return false;
        }
        if item.code == "valid_browser_token"
            && (item.kind == EvidenceKind::Context || !item.observed.ends_with(" l3_risk=0"))
        {
            return false;
        }
        true
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    VerifiedSearchPrimary,
    VerifiedSearch,
    VerifiedCrawler,
    VerifiedAgent,
    SpoofedBrowser,
    StaleBrowser,
    HostingScraper,
    ProxySeller,
    BrowserVerified,
    BrowserUnverified,
    Program,
}

impl ClientKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedSearchPrimary => "verified_search_primary",
            Self::VerifiedSearch => "verified_search",
            Self::VerifiedCrawler => "verified_crawler",
            Self::VerifiedAgent => "verified_agent",
            Self::SpoofedBrowser => "spoofed_browser",
            Self::StaleBrowser => "stale_browser",
            Self::HostingScraper => "hosting_scraper",
            Self::ProxySeller => "proxy_seller",
            Self::BrowserVerified => "browser_verified",
            Self::BrowserUnverified => "browser_unverified",
            Self::Program => "program",
        }
    }
}

/// Direction of an individual evidence item in the classification waterfall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Risk,
    Protective,
    Context,
}

/// Structured evidence record emitted by the classifier waterfall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub code: String,
    pub category: String,
    pub delta: i16,
    pub observed: String,
    pub expected: String,
    pub kind: EvidenceKind,
}

/// Calibrated confidence band orthogonal to `risk_score`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceBand {
    High,
    Medium,
    #[default]
    Low,
}

impl ConfidenceBand {
    pub const fn from_score(score: u8) -> Self {
        if score >= 80 {
            Self::High
        } else if score >= 50 {
            Self::Medium
        } else {
            Self::Low
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// 4-state bot identity verification outcome (+ `NotApplicable` for non-bot clients).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BotVerification {
    VerifiedWba,
    VerifiedOfficialIp,
    UnverifiedClaim,
    SpoofedImposter,
    #[default]
    NotApplicable,
}

impl BotVerification {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedWba => "verified_wba",
            Self::VerifiedOfficialIp => "verified_official_ip",
            Self::UnverifiedClaim => "unverified_claim",
            Self::SpoofedImposter => "spoofed_imposter",
            Self::NotApplicable => "not_applicable",
        }
    }
}

const fn default_chrome_stable_major() -> u32 {
    155
}

const fn default_firefox_stable_major() -> u32 {
    151
}

const fn default_max_major_behind() -> u32 {
    15
}

/// Stable browser baseline used for dynamic stale-browser detection.
/// `firefox_stable_major` is tracked for telemetry metadata only and is not penalized,
/// because Firefox RFP and ESR intentionally report older major versions (e.g. 128/140).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserBaseline {
    #[serde(default = "default_chrome_stable_major")]
    pub chrome_stable_major: u32,
    #[serde(default = "default_firefox_stable_major")]
    pub firefox_stable_major: u32,
    #[serde(default = "default_max_major_behind", alias = "max_chrome_lag")]
    pub max_major_behind: u32,
}

impl Default for BrowserBaseline {
    fn default() -> Self {
        Self {
            chrome_stable_major: default_chrome_stable_major(),
            firefox_stable_major: default_firefox_stable_major(),
            max_major_behind: default_max_major_behind(),
        }
    }
}

fn default_hosting_asns() -> Vec<u32> {
    DEFAULT_PURE_CLOUD_SCRAPER_ASNS.to_vec()
}

fn default_proxy_seller_asns() -> Vec<u32> {
    DEFAULT_PROXY_SELLER_ASNS.to_vec()
}

fn default_human_relay_asns() -> Vec<u32> {
    DEFAULT_HUMAN_RELAY_ASNS.to_vec()
}

/// Signed/updatable intelligence snapshot loaded into `UnderhookEngine`.
/// OSS ships sane minimal defaults; Underhook Cloud pushes hourly signed updates
/// with official verified bot CIDR feeds, budget-VPS/proxy ASNs, and fresh stable versions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceData {
    #[serde(default)]
    pub bot_cidrs: Vec<BotCidrRecord>,
    #[serde(default)]
    pub asn_ranges: Vec<AsnRangeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datacenter_cidrs: Vec<String>,
    #[serde(default = "default_hosting_asns")]
    pub hosting_asns: Vec<u32>,
    #[serde(default = "default_proxy_seller_asns")]
    pub proxy_seller_asns: Vec<u32>,
    #[serde(default = "default_human_relay_asns")]
    pub human_relay_asns: Vec<u32>,
    #[serde(default)]
    pub browser_baseline: BrowserBaseline,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_overlay: Option<PolicyOverlay>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotCidrRecord {
    pub cidr: String,
    pub bot_name: String,
    pub bot_category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsnRangeRecord {
    pub cidr: String,
    pub asn: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
}

impl Default for IntelligenceData {
    fn default() -> Self {
        Self {
            bot_cidrs: Vec::new(),
            asn_ranges: Vec::new(),
            datacenter_cidrs: Vec::new(),
            hosting_asns: DEFAULT_PURE_CLOUD_SCRAPER_ASNS.to_vec(),
            proxy_seller_asns: DEFAULT_PROXY_SELLER_ASNS.to_vec(),
            human_relay_asns: DEFAULT_HUMAN_RELAY_ASNS.to_vec(),
            browser_baseline: BrowserBaseline::default(),
            policy_overlay: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct IntelligenceStore {
    pub bot_cidrs: BotCidrIndex,
    pub asn_table: AsnRangeTable,
    pub datacenter_cidrs: CidrSet,
    pub hosting_asns: HashSet<u32>,
    pub proxy_seller_asns: HashSet<u32>,
    pub human_relay_asns: HashSet<u32>,
    pub browser_baseline: BrowserBaseline,
    pub bot_policies: BTreeMap<String, RemoteBotAction>,
    pub policy_overlay_mode: PolicyOverlayMode,
    pub policy_revision: u64,
    pub policy_tenant_tag: Option<String>,
    pub host_policies: BTreeMap<String, HostPolicyOverlay>,
    pub token_verifying_keys: Vec<[u8; 32]>,
}

impl Default for IntelligenceStore {
    fn default() -> Self {
        Self::from_data(IntelligenceData::default())
    }
}

impl IntelligenceStore {
    pub fn from_data(data: IntelligenceData) -> Self {
        let mut bot_cidrs = BotCidrIndex::new();
        for rec in data.bot_cidrs {
            bot_cidrs.insert(&rec.cidr, rec.bot_name, rec.bot_category);
        }
        bot_cidrs.finalize();

        let mut asn_table = AsnRangeTable::new();
        for rec in data.asn_ranges {
            asn_table.insert_cidr(&rec.cidr, rec.asn, rec.org_name);
        }
        asn_table.finalize();

        let datacenter_cidrs = CidrSet::from_cidrs(&data.datacenter_cidrs);
        let sanitized = sanitize_policy_overlay_infallible(data.policy_overlay.as_ref());

        Self {
            bot_cidrs,
            asn_table,
            datacenter_cidrs,
            hosting_asns: data.hosting_asns.into_iter().collect(),
            proxy_seller_asns: data.proxy_seller_asns.into_iter().collect(),
            human_relay_asns: data.human_relay_asns.into_iter().collect(),
            browser_baseline: data.browser_baseline,
            bot_policies: sanitized.bot_policies,
            policy_overlay_mode: sanitized.mode,
            policy_revision: sanitized.revision,
            policy_tenant_tag: sanitized.tenant_tag,
            host_policies: sanitized.host_policies,
            token_verifying_keys: Vec::new(),
        }
    }

    /// Replace only global threat intelligence tables while preserving any loaded tenant
    /// `PolicyOverlay` (`bot_policies`, `policy_overlay_mode`, `policy_revision`,
    /// `policy_tenant_tag`, and `host_policies`).
    pub fn update_global_intel(&mut self, data: IntelligenceData) {
        let mut bot_cidrs = BotCidrIndex::new();
        for rec in data.bot_cidrs {
            bot_cidrs.insert(&rec.cidr, rec.bot_name, rec.bot_category);
        }
        bot_cidrs.finalize();

        let mut asn_table = AsnRangeTable::new();
        for rec in data.asn_ranges {
            asn_table.insert_cidr(&rec.cidr, rec.asn, rec.org_name);
        }
        asn_table.finalize();

        self.bot_cidrs = bot_cidrs;
        self.asn_table = asn_table;
        self.datacenter_cidrs = CidrSet::from_cidrs(&data.datacenter_cidrs);
        self.hosting_asns = data.hosting_asns.into_iter().collect();
        self.proxy_seller_asns = data.proxy_seller_asns.into_iter().collect();
        self.human_relay_asns = data.human_relay_asns.into_iter().collect();
        self.browser_baseline = data.browser_baseline;
    }

    /// Replace only tenant `PolicyOverlay` fields while preserving loaded global threat
    /// intelligence tables (used when a tenant policy bundle arrives after fresher global intel).
    pub fn update_policy_overlay(&mut self, overlay: Option<&PolicyOverlay>) {
        let sanitized = sanitize_policy_overlay_infallible(overlay);
        self.bot_policies = sanitized.bot_policies;
        self.policy_overlay_mode = sanitized.mode;
        self.policy_revision = sanitized.revision;
        self.policy_tenant_tag = sanitized.tenant_tag;
        self.host_policies = sanitized.host_policies;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassificationResult {
    pub client_kind: ClientKind,
    pub traffic_category: TrafficCategory,
    pub bot_name: Option<String>,
    pub bot_category: Option<String>,
    pub asn: Option<u32>,
    pub risk_score: u8,
    pub confidence: u8,
    pub confidence_band: ConfidenceBand,
    pub bot_verification: BotVerification,
    pub signals: Vec<SignalId>,
    pub reasons: Vec<String>,
    pub privacy_signals: Vec<String>,
    pub evidence: Vec<EvidenceItem>,
    pub is_desktop_linux_chrome: bool,
}

pub struct ClassifyContext<'a> {
    pub headers: &'a HashMap<String, String>,
    pub ip: Option<IpAddr>,
    pub explicit_asn: Option<u32>,
    pub require_edge_ray: bool,
    pub trust_edge_headers: bool,
    pub edge_provider: Option<EdgeProvider>,
    pub extra_verified_bot_headers: &'a [String],
    pub browser_signal_verified: bool,
    pub web_bot_auth_agent: Option<&'a str>,
    pub browser_token_secret: Option<&'a str>,
    pub browser_token_cookie_name: Option<&'a str>,
    pub now_unix: i64,
    pub intelligence: &'a IntelligenceStore,
    pub cloud_cidr_source: Option<&'a str>,
    pub is_anonymizer: bool,
    pub explicit_is_plain_http: Option<bool>,
}

/// Canonical six-category traffic classification derived from `ClientKind`, bot taxonomy,
/// verification posture, User-Agent, and risk score. Shared across core, SDKs, and Cloud.
/// True when a `StaleBrowser` client should be classified into `TrafficCategory::EvasiveBot`
/// rather than `TrafficCategory::Human`. Solo residential modern-era Chrome (major >= 90)
/// with clean headers and no datacenter/proxy/evasion/rate-limit corroboration stays `Human`
/// for analytics (while preserving `ClientKind::StaleBrowser` and tight burst rate limits).
pub fn stale_browser_is_evasive(ua: &str, bot_name: Option<&str>, reasons: &[String]) -> bool {
    if bot_name.is_some_and(|n| !n.trim().is_empty())
        || reasons
            .iter()
            .any(|r| r == "policy_remote_bot_block" || r == "policy_remote_bot_challenge")
        || resolve_bot(ua, bot_name).is_some()
        || crate::taxonomy::extract_ua_identity(ua).is_some()
        || crate::facts::is_scraper_framework(ua)
        || crate::facts::detect_forged_browser_ua_typo(ua).is_some()
    {
        return true;
    }
    let is_webview = crate::facts::is_in_app_webview_ua(ua);
    if reasons.iter().any(|r| {
        let code = r.split(':').next().unwrap_or(r);
        if is_webview && code == "missing_fetch_metadata" {
            return false;
        }
        matches!(
            code,
            "missing_fetch_metadata"
                | "invalid_fetch_metadata"
                | "client_hints_platform_mismatch"
                | "non_chromium_client_hints"
                | "same_host_referer_fetch_site_mismatch"
                | "explicit_headless_ua"
                | "forged_browser_ua_typo"
                | "spoofed_verified_bot"
                | "hosting_asn_browser_ua"
                | "datacenter_ip"
                | "datacenter_ip_browser_ua"
                | "cloud_browser_unverified"
                | "proxy_seller_asn"
                | "rate_limit_exceeded"
                | "policy_spoofed_browser"
                | "policy_hosting_scraper"
        ) || r.starts_with("rate_limit_")
            || r.starts_with("l3_")
            || (r.starts_with("datacenter:")
                && !r.ends_with("_vpn")
                && !matches!(
                    r.as_str(),
                    "datacenter:apple_icloud_relay" | "datacenter:cloudflare" | "datacenter:fastly"
                ))
            || r.starts_with("stale_browser_eol:")
    }) {
        return true;
    }
    if let Some(major) = crate::facts::extract_chrome_major(ua)
        && major < 90
    {
        return true;
    }
    crate::facts::is_ancient_eol_non_chrome_browser(ua).is_some()
}

/// True when every recorded reason is benign network/rate-limit metadata (no spoofing,
/// headless, proxy-seller, or evasion signals), so throttling a declared utility bot or
/// programmatic client never mislabels it as `evasive_bot`.
pub fn has_only_non_evasive_reasons(reasons: &[String]) -> bool {
    !reasons.is_empty()
        && reasons.iter().all(|r| {
            r.starts_with("rate_limit_")
                || r.starts_with("policy_remote_bot_")
                || r == "policy_sitemap_protection"
                || r == "declared_program_ua"
                || r == "admission_pool_saturated"
                || r == "tor_exit"
                || r == "pow_clearance_verified"
                || r.starts_with("datacenter:")
                || r.starts_with("enterprise_proxy:")
                || r == "privacy_relay_exempt"
                || r == "anonymizer_relay_exempt"
                || r == "ip_intel_prefix_enriched"
                || r.starts_with("cf_")
                || r == "ua_omitted_privacy"
        })
}

pub fn resolve_traffic_category(
    kind: ClientKind,
    bot_name: Option<&str>,
    bot_category: Option<&str>,
    ua: &str,
    wba_verified: bool,
    risk_score: u8,
) -> TrafficCategory {
    resolve_traffic_category_with_reasons(
        kind,
        bot_name,
        bot_category,
        ua,
        wba_verified,
        risk_score,
        &[],
    )
}

pub fn resolve_traffic_category_with_reasons(
    kind: ClientKind,
    bot_name: Option<&str>,
    bot_category: Option<&str>,
    ua: &str,
    wba_verified: bool,
    risk_score: u8,
    reasons: &[String],
) -> TrafficCategory {
    let cf_cat = bot_category.map(str::trim).filter(|s| {
        !s.is_empty()
            && !matches!(
                s.to_ascii_lowercase().as_str(),
                "web bot auth" | "true" | "1" | "yes" | "verified"
            )
    });

    // 1. Cryptographically verified Web Bot Auth agent.
    if wba_verified || kind == ClientKind::VerifiedAgent {
        if let Some(def) = bot_name.and_then(crate::taxonomy::lookup_bot_by_name) {
            return def.traffic_category;
        }
        if let Some(def) = resolve_bot(ua, bot_name).filter(|d| {
            !d.is_primary_search && d.traffic_category != TrafficCategory::SearchCrawler
        }) {
            return def.traffic_category;
        }
        return cf_cat
            .map(classify_cf_verified_category)
            .unwrap_or(TrafficCategory::AiAssistant);
    }

    // 2. Hostile client kinds always route to `evasive_bot`, except solo modern-era residential
    //    `StaleBrowser` (Chrome >= 90 with no corroborating infra/evasion/rate-limit signals).
    if matches!(
        kind,
        ClientKind::SpoofedBrowser | ClientKind::HostingScraper | ClientKind::ProxySeller
    ) {
        return TrafficCategory::EvasiveBot;
    }
    if kind == ClientKind::StaleBrowser {
        return if stale_browser_is_evasive(ua, bot_name, reasons) {
            TrafficCategory::EvasiveBot
        } else {
            TrafficCategory::Human
        };
    }

    let is_verified_bot = matches!(
        kind,
        ClientKind::VerifiedSearchPrimary
            | ClientKind::VerifiedSearch
            | ClientKind::VerifiedCrawler
            | ClientKind::VerifiedAgent
    );
    let has_forged_typo = crate::facts::detect_forged_browser_ua_typo(ua).is_some()
        || reasons
            .iter()
            .any(|r| r == SignalId::ForgedBrowserUaTypo.code());
    if !is_verified_bot && has_forged_typo {
        return TrafficCategory::EvasiveBot;
    }

    // 3. Canonical bot taxonomy takes precedence over coarse edge category strings.
    if let Some(def) = resolve_bot(ua, bot_name) {
        if def.verifiable_by_ip && def.bucket == CanonicalBucket::VerifiedAgent && !is_verified_bot
        {
            return TrafficCategory::EvasiveBot;
        }
        if def.traffic_category == TrafficCategory::UtilityBot
            && !is_verified_bot
            && (is_scraper_framework(ua)
                || (risk_score >= 40 && !has_only_non_evasive_reasons(reasons)))
        {
            return TrafficCategory::EvasiveBot;
        }
        return def.traffic_category;
    }

    // 4. Verified bots without a taxonomy entry fall back to edge category or kind.
    if is_verified_bot && let Some(cat) = cf_cat {
        return classify_cf_verified_category(cat);
    }
    if is_verified_bot {
        return match kind {
            ClientKind::VerifiedSearchPrimary | ClientKind::VerifiedSearch => {
                TrafficCategory::SearchCrawler
            }
            _ => TrafficCategory::UtilityBot,
        };
    }

    // 5. Programmatic clients never count as human.
    if kind == ClientKind::Program {
        let ua_was_privacy_stripped = reasons.iter().any(|r| r == "ua_omitted_privacy");
        let is_empty_ua = ua.trim().is_empty() && bot_name.is_none() && !ua_was_privacy_stripped;
        let is_hostile = is_empty_ua
            || crate::taxonomy::is_bare_url_probe_ua(ua)
            || is_scraper_framework(ua)
            || bot_name.is_some_and(is_scraper_framework)
            || (risk_score >= 40 && !has_only_non_evasive_reasons(reasons));
        return if is_hostile {
            TrafficCategory::EvasiveBot
        } else {
            TrafficCategory::UtilityBot
        };
    }

    TrafficCategory::Human
}

/// Pure, deterministic request classifier with 0%-FPR privacy-browser calibration,
/// single-decision `FactSnapshot` parsing, and non-short-circuiting Stage 4-6 evidence collection.
pub fn classify_request(ctx: &ClassifyContext<'_>) -> ClassificationResult {
    let facts = FactSnapshot::from_classify_context(
        ctx,
        "GET",
        "/",
        "page",
        false,
        ctx.now_unix.saturating_mul(1000),
    );
    classify_facts(
        &facts,
        ctx.extra_verified_bot_headers,
        ctx.browser_token_secret,
        ctx.browser_token_cookie_name,
        ctx.intelligence,
    )
}

/// Pure classification over an immutable [`FactSnapshot`].
pub fn classify_facts(
    facts: &FactSnapshot,
    extra_verified_bot_headers: &[String],
    browser_token_secret: Option<&str>,
    browser_token_cookie_name: Option<&str>,
    intelligence: &IntelligenceStore,
) -> ClassificationResult {
    let (privacy_signals, mut evidence) = collect_privacy_posture(facts);

    // Stages 1-3: Cryptographically / edge / CIDR verified bot identities.
    if let Some(verified) =
        evaluate_verified_identity(facts, extra_verified_bot_headers, intelligence)
    {
        evidence.push(verified.evidence);
        let wba = verified.bot_verification == BotVerification::VerifiedWba;
        // When Stage 2/3 deliberately withheld `bot_name` (e.g. a verified AI Crawler spoofing
        // `User-Agent: Googlebot`), OR when an official CIDR belongs to an uncatalogued custom
        // bot (e.g. a partner webhook range), do not pass the untrusted UA into
        // `resolve_traffic_category` so spoofed UAs cannot promote uncatalogued CIDRs.
        let effective_ua = if wba
            || verified
                .bot_name
                .as_deref()
                .is_some_and(|n| crate::taxonomy::lookup_bot_by_name(n).is_some())
        {
            facts.ua.as_str()
        } else {
            ""
        };
        let traffic_category = resolve_traffic_category(
            verified.client_kind,
            verified.bot_name.as_deref(),
            verified.bot_category.as_deref(),
            effective_ua,
            wba,
            0,
        );
        return ClassificationResult {
            client_kind: verified.client_kind,
            traffic_category,
            bot_name: verified.bot_name,
            bot_category: verified.bot_category,
            asn: facts.asn,
            risk_score: 0,
            confidence: verified.confidence,
            confidence_band: ConfidenceBand::from_score(verified.confidence),
            bot_verification: verified.bot_verification,
            signals: vec![verified.signal],
            reasons: vec![verified.signal.code().to_string()],
            privacy_signals,
            evidence,
            is_desktop_linux_chrome: false,
        };
    }

    // Stages 4-6: Full non-short-circuiting evidence waterfall across modular evaluators.
    let mut batch = SignalBatch {
        evidence,
        ..SignalBatch::default()
    };

    evaluate_l3_browser_token(
        facts,
        browser_token_secret,
        &intelligence.token_verifying_keys,
        browser_token_cookie_name,
        facts
            .expected_tenant_tag
            .as_deref()
            .or(intelligence.policy_tenant_tag.as_deref()),
        &mut batch,
    );
    evaluate_http_signals(facts, intelligence.browser_baseline, &mut batch);
    let bot_verification = evaluate_bot_claim(facts, intelligence, &mut batch);
    evaluate_network_signals(facts, intelligence, &mut batch);
    let _coherence = crate::coherence::evaluate_coherence_signals(facts, &mut batch);

    // Consolidate Stage 4-6 risk verdict with primary `client_kind` precedence:
    // SpoofedBrowser > ProxySeller > HostingScraper > StaleBrowser.
    if batch.spoofed || batch.stale || batch.proxy_seller || batch.hosting_scraper {
        let client_kind = if batch.spoofed {
            ClientKind::SpoofedBrowser
        } else if batch.proxy_seller {
            ClientKind::ProxySeller
        } else if batch.hosting_scraper {
            ClientKind::HostingScraper
        } else {
            ClientKind::StaleBrowser
        };

        let cat_count = batch.signal_categories.len();
        let confidence: u8 = if bot_verification == BotVerification::SpoofedImposter {
            if cat_count >= 2 { 95 } else { 90 }
        } else if cat_count >= 2 {
            (75 + (cat_count.min(4) as u8) * 5).min(95)
        } else {
            65
        };

        let risk_score = batch.risk.saturating_add(batch.invalid_token_risk).min(100) as u8;
        let bot_name = facts.claimed_bot.map(|d| d.canonical_name.to_string());
        let bot_category = facts
            .claimed_bot
            .map(|d| d.traffic_category.as_str().to_string());
        let traffic_category = resolve_traffic_category_with_reasons(
            client_kind,
            bot_name.as_deref(),
            bot_category.as_deref(),
            &facts.ua,
            false,
            risk_score,
            &batch.reasons,
        );

        return ClassificationResult {
            client_kind,
            traffic_category,
            bot_name,
            bot_category,
            asn: facts.asn,
            risk_score,
            confidence,
            confidence_band: ConfidenceBand::from_score(confidence),
            bot_verification,
            signals: batch.signals,
            reasons: batch.reasons,
            privacy_signals,
            evidence: batch.evidence,
            is_desktop_linux_chrome: facts.is_desktop_linux_chrome,
        };
    }

    // Stage 7: Single-decision browser vs declared programmatic client via `facts.is_browser_ua`.
    if facts.is_browser_ua {
        let kind = if facts.browser_signal_verified || batch.token_verified_clean {
            if facts.browser_signal_verified {
                let sig = SignalId::BrowserSignalVerified;
                batch.reasons.push(sig.code().to_string());
                batch.record_evidence(
                    sig,
                    0,
                    "valid browser signal token".to_string(),
                    "HMAC-verified browser token".to_string(),
                    sig.evidence_kind(),
                );
            }
            ClientKind::BrowserVerified
        } else {
            ClientKind::BrowserUnverified
        };
        let (risk_score, confidence) = if kind == ClientKind::BrowserVerified {
            (0, 90)
        } else {
            (
                10u16
                    .saturating_add(batch.risk)
                    .saturating_add(batch.invalid_token_risk)
                    .min(100) as u8,
                40,
            )
        };
        ClassificationResult {
            client_kind: kind,
            traffic_category: TrafficCategory::Human,
            bot_name: None,
            bot_category: None,
            asn: facts.asn,
            risk_score,
            confidence,
            confidence_band: ConfidenceBand::from_score(confidence),
            bot_verification,
            signals: batch.signals,
            reasons: batch.reasons,
            privacy_signals,
            evidence: batch.evidence,
            is_desktop_linux_chrome: facts.is_desktop_linux_chrome,
        }
    } else {
        let sig = SignalId::DeclaredProgramUa;
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(sig.default_weight()),
            truncate_snippet(&facts.ua, 128),
            "browser or verified bot User-Agent".to_string(),
            sig.evidence_kind(),
        );
        let bot_name = facts
            .claimed_bot
            .map(|d| d.canonical_name.to_string())
            .or_else(|| facts.ua_identity.clone());
        let bot_category = facts
            .claimed_bot
            .map(|d| d.traffic_category.as_str().to_string());
        let confidence = if facts.claimed_bot.is_some() { 35 } else { 60 };
        let risk_score = 15u16
            .saturating_add(batch.risk)
            .saturating_add(batch.invalid_token_risk)
            .min(100) as u8;
        let traffic_category = resolve_traffic_category(
            ClientKind::Program,
            bot_name.as_deref(),
            bot_category.as_deref(),
            &facts.ua,
            false,
            risk_score,
        );
        ClassificationResult {
            client_kind: ClientKind::Program,
            traffic_category,
            bot_name,
            bot_category,
            asn: facts.asn,
            risk_score,
            confidence,
            confidence_band: ConfidenceBand::from_score(confidence),
            bot_verification,
            signals: batch.signals,
            reasons: batch.reasons,
            privacy_signals,
            evidence: batch.evidence,
            is_desktop_linux_chrome: facts.is_desktop_linux_chrome,
        }
    }
}

#[cfg(test)]
mod reason_helper_tests {
    use super::*;

    #[test]
    fn relay_cdn_and_enterprise_proxy_reasons_stay_non_evasive() {
        let chrome_120 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        for benign in [
            "datacenter:apple_icloud_relay",
            "datacenter:cloudflare",
            "datacenter:fastly",
            "datacenter:x4bnet_vpn",
            "enterprise_proxy:zscaler",
            "enterprise_proxy:azure_desktop",
            "privacy_relay_exempt",
            "anonymizer_relay_exempt",
        ] {
            assert!(
                !stale_browser_is_evasive(chrome_120, None, &[benign.to_string()]),
                "benign reason {benign:?} must not mark a stale browser as evasive"
            );
        }
        assert!(stale_browser_is_evasive(
            chrome_120,
            None,
            &["datacenter:oci".to_string()]
        ));

        let reasons = vec![
            "declared_program_ua".to_string(),
            "rate_limit_ip".to_string(),
            "enterprise_proxy:zscaler".to_string(),
            "privacy_relay_exempt".to_string(),
        ];
        assert!(has_only_non_evasive_reasons(&reasons));
        assert_eq!(
            resolve_traffic_category_with_reasons(
                ClientKind::Program,
                Some("curl"),
                None,
                "curl/8.7.1",
                false,
                45,
                &reasons,
            ),
            TrafficCategory::UtilityBot
        );
    }
}

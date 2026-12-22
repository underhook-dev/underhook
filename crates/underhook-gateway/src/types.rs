use serde::{Deserialize, Serialize};
use underhook_core::Decision;
use underhook_core::bucket::{BucketKeySpec, DualBucketSpec};
use underhook_core::presets::{Conclusion, Mode};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeContext {
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub web_bot_auth_agent: Option<String>,
    #[serde(default)]
    pub browser_signal_verified: bool,
    #[serde(default)]
    pub cloud_cidr_source: Option<String>,
    #[serde(default)]
    pub is_anonymizer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cipher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_rtt_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_colo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_pseudo_order: Option<String>,
    #[serde(default)]
    pub wire_header_order_drift: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecheckContext {
    #[serde(default)]
    pub preserved_headers: Vec<(String, String)>,
    #[serde(default)]
    pub client_ip: Option<String>,
    #[serde(default)]
    pub debug_authorized: bool,
    pub base_tier: String,
    pub base_cost: f64,
    #[serde(default = "default_true")]
    pub telemetry_sampled_in: bool,
    #[serde(default = "default_sample_rate")]
    pub telemetry_sample_rate: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalBucketDenial {
    pub reason: String,
    #[serde(default)]
    pub retry_after_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestOverrides {
    /// Authoritative client IP override (takes precedence over proxy headers).
    #[serde(default)]
    pub client_ip: Option<String>,
    #[serde(default)]
    pub exempt: bool,
    #[serde(default)]
    pub authenticated: Option<bool>,
    #[serde(default)]
    pub principal_id: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub cost: Option<f64>,
    #[serde(default)]
    pub mode_override: Option<Mode>,
    #[serde(default)]
    pub allow_interstitial: Option<bool>,
    #[serde(default)]
    pub policy_action: Option<String>,
    #[serde(default)]
    pub recheck_context: Option<RecheckContext>,
    #[serde(default)]
    pub external_bucket_denied: Option<ExternalBucketDenial>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawHttpRequest {
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default = "default_root")]
    pub raw_path_and_query: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub peer_ip: Option<String>,
    /// Transport TLS indicator:
    /// - TS/Go/Tower pass `Some(true)` on `https` and `None` on `http`.
    /// - Reverse-proxy/HTTP hosts pass `Some(true)` on `"https"`, `Some(false)` on `"http"`, and `None` when absent/blank.
    #[serde(default)]
    pub is_tls: Option<bool>,
    /// Multi-value preserved headers (NOT collapsed to HashMap) for duplicate Cookie/XFF defense.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// True only when the host preserved exact arrival wire header order (never Fetch Headers).
    #[serde(default)]
    pub wire_header_order_preserved: bool,
    #[serde(default)]
    pub now_ms: i64,
    /// Host CSPRNG entropy (>= 32 hex chars, non-all-zero).
    #[serde(default)]
    pub entropy_hex: String,
    #[serde(default)]
    pub runtime: RuntimeContext,
    #[serde(default)]
    pub overrides: RequestOverrides,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum BodyReadOutcome {
    Ok { body: String },
    TooLarge,
    TimedOut,
    ReadError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RespondKind {
    FirstPartyProxy,
    L3Interstitial,
    PowChallenge,
    Blocked,
}

/// Compact non-PII HTTP/transport fingerprint attached to optional telemetry events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryFingerprint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_set_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_header_order_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cipher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_rtt_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_colo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_lang: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_ch_ua: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_ch_ua_mobile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_ch_ua_platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_fetch_site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_fetch_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sec_fetch_dest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub ts_ms: i64,
    pub source: String,
    pub ref_id: String,
    pub privacy_mode: crate::config::PrivacyMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub method: String,
    pub path: String,
    pub tier: String,
    pub mode: Mode,
    pub conclusion: Conclusion,
    pub enforced_conclusion: Conclusion,
    pub client_kind: String,
    pub traffic_category: String,
    pub bot_verification: String,
    #[serde(default)]
    pub wba_verified: bool,
    pub risk_score: u8,
    pub confidence: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ua_hash: Option<String>,
    pub reasons: Vec<String>,
    /// ONLY host-writable field: origin HTTP response status (or custom `onBlocked` status).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Deterministic sampling multiplier (`1` for all non-routine events, `1..=100` for sampled clean allows).
    #[serde(default = "default_sample_rate")]
    pub sample_rate: u16,
    /// Optional compact non-PII HTTP header shape and edge transport fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp: Option<TelemetryFingerprint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HttpAction {
    Exempt {
        strip_request_headers: Vec<String>,
    },
    ReadBody {
        max_bytes: usize,
        timeout_ms: u32,
    },
    RelayCloudSensor {
        endpoint: String,
        method: String,
        max_body_bytes: usize,
        timeout_ms: u32,
        visitor_ip: Option<String>,
        visitor_ua: String,
        #[serde(default)]
        visitor_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        visitor_accept_encoding: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        visitor_ja4: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        visitor_h2_pseudo: Option<String>,
        #[serde(default)]
        wire_order_drift: bool,
        #[serde(default)]
        visitor_plain_http: bool,
        cookie_name: String,
        same_site: crate::config::CookieSameSite,
        secure_cookie: bool,
        ref_id: String,
    },
    Respond {
        kind: RespondKind,
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
        decision: Option<Decision>,
        ref_id: String,
        debug_cache_guard: bool,
        telemetry_event: Option<TelemetryEvent>,
    },
    Forward {
        strip_request_headers: Vec<String>,
        add_request_headers: Vec<(String, String)>,
        add_response_headers: Vec<(String, String)>,
        debug_cache_guard: bool,
        decision: Decision,
        slot_token: Option<u64>,
        ref_id: String,
        telemetry_event: Option<TelemetryEvent>,
        recheck_context: Option<RecheckContext>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockedScope {
    CookieOversized,
    AuthCooldown,
    KeyCheckPerBlock,
    KeyCheckGlobal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthOutcome {
    Success,
    Failure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthShieldVerdict {
    pub blocked: bool,
    pub blocked_scope: Option<BlockedScope>,
    pub cookie_oversized: bool,
    pub retry_after_seconds: u32,
    pub trusted_client_ip: Option<String>,
    pub shield_key: String,
    pub is_verified_search_bot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetBucketSpec {
    pub key: BucketKeySpec,
    pub spec: DualBucketSpec,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatelessEvalResult {
    pub action: HttpAction,
    pub bucket_specs: Vec<FleetBucketSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedLoadResult {
    pub ok: bool,
    pub version: Option<u32>,
    pub issued_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub error: Option<String>,
}

fn default_get() -> String {
    "GET".to_string()
}

fn default_root() -> String {
    "/".to_string()
}

fn default_true() -> bool {
    true
}

fn default_sample_rate() -> u16 {
    1
}

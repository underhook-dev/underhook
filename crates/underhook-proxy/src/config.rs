use std::collections::HashMap;
use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use underhook_core::presets::{EdgeProvider, Mode, Preset};
use underhook_gateway::config::{
    BlockedFormat, FirstPartyConfig, GatewayConfig, PrivacyMode, ProxyConfig, ResponseConfig,
};
use url::Url;

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";
pub const DEFAULT_FEED_POLL_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_UPSTREAM_READ_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_ROUTINE_ALLOW_SAMPLE_RATE: u16 = 10;

#[derive(Clone)]
pub struct ProxyAppConfig {
    pub listen_addr: SocketAddr,
    pub upstream_base: String,
    pub mode: Mode,
    pub preset: Preset,
    pub site: Option<String>,
    pub expected_tenant_tag: Option<String>,
    pub privacy_mode: PrivacyMode,
    pub trust_edge_headers: bool,
    pub edge_provider: Option<EdgeProvider>,
    pub trusted_proxies: Vec<String>,
    pub trust_cf_ipasn: bool,
    pub stamp_request_headers: bool,
    pub stamp_response_headers: bool,
    pub debug_key: Option<String>,
    pub first_party_secret: Option<String>,
    pub serve_first_party: bool,
    pub first_party_base_path: String,
    pub pow_enabled: bool,
    pub pow_secret: Option<String>,
    pub pre_html_l3_gate: bool,
    pub cloud_endpoint: Option<String>,
    pub api_key: Option<String>,
    pub feed_public_key: Option<String>,
    pub feed_poll_interval: Duration,
    pub telemetry_enabled: bool,
    pub routine_allow_sample_rate: u16,
    pub upstream_connect_timeout: Duration,
    pub upstream_read_timeout: Duration,
    pub acquire_slot: bool,
    pub static_bypass_prefixes: Vec<String>,
}

impl fmt::Debug for ProxyAppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAppConfig")
            .field("listen_addr", &self.listen_addr)
            .field("upstream_base", &self.upstream_base)
            .field("mode", &self.mode)
            .field("preset", &self.preset)
            .field("site", &self.site)
            .field("privacy_mode", &self.privacy_mode)
            .field("cloud_endpoint", &self.cloud_endpoint)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("telemetry_enabled", &self.telemetry_enabled)
            .field("static_bypass_prefixes", &self.static_bypass_prefixes)
            .finish()
    }
}

impl ProxyAppConfig {
    pub fn from_env() -> Result<Self, String> {
        let map: HashMap<String, String> = env::vars().collect();
        Self::from_map(&map)
    }

    pub fn from_map(env: &HashMap<String, String>) -> Result<Self, String> {
        let raw_upstream = get_trimmed(env, "UNDERHOOK_UPSTREAM").ok_or_else(|| {
            "UNDERHOOK_UPSTREAM is required (e.g. http://127.0.0.1:3000)".to_string()
        })?;
        let upstream_base = validate_http_base_url(&raw_upstream, "UNDERHOOK_UPSTREAM")?;

        let listen_raw =
            get_trimmed(env, "UNDERHOOK_LISTEN").unwrap_or_else(|| DEFAULT_LISTEN_ADDR.to_string());
        let listen_addr: SocketAddr = listen_raw
            .parse()
            .map_err(|err| format!("invalid UNDERHOOK_LISTEN '{listen_raw}': {err}"))?;

        let mode = match get_trimmed(env, "UNDERHOOK_MODE")
            .unwrap_or_else(|| "shadow".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "shadow" => Mode::Shadow,
            "live" | "enforce" => Mode::Live,
            other => {
                return Err(format!(
                    "invalid UNDERHOOK_MODE '{other}': expected shadow or live"
                ));
            }
        };

        let preset = match get_trimmed(env, "UNDERHOOK_PRESET")
            .unwrap_or_else(|| "publisher".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "publisher" => Preset::Publisher,
            "saas_api" | "saas" | "api" => Preset::SaasApi,
            "ecommerce" => Preset::Ecommerce,
            other => {
                return Err(format!(
                    "invalid UNDERHOOK_PRESET '{other}': expected publisher, saas_api, or ecommerce"
                ));
            }
        };

        let privacy_mode = match get_trimmed(env, "UNDERHOOK_PRIVACY_MODE")
            .unwrap_or_else(|| "prefix_only".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "prefix_only" => PrivacyMode::PrefixOnly,
            "standard" => PrivacyMode::Standard,
            other => {
                return Err(format!(
                    "invalid UNDERHOOK_PRIVACY_MODE '{other}': expected prefix_only or standard"
                ));
            }
        };

        let edge_provider = match get_trimmed(env, "UNDERHOOK_EDGE_PROVIDER")
            .map(|v| v.to_ascii_lowercase())
            .as_deref()
        {
            None => None,
            Some("cloudflare") => Some(EdgeProvider::Cloudflare),
            Some("cloudfront") => Some(EdgeProvider::CloudFront),
            Some("vercel") => Some(EdgeProvider::Vercel),
            Some("custom") => Some(EdgeProvider::Custom),
            Some(other) => {
                return Err(format!(
                    "invalid UNDERHOOK_EDGE_PROVIDER '{other}': expected cloudflare, cloudfront, vercel, or custom"
                ));
            }
        };

        let trust_edge_headers =
            parse_bool(env, "UNDERHOOK_TRUST_EDGE_HEADERS").unwrap_or(edge_provider.is_some());
        let trust_cf_ipasn = parse_bool(env, "UNDERHOOK_TRUST_CF_IPASN").unwrap_or(false);
        let trusted_proxies = parse_csv(env, "UNDERHOOK_TRUSTED_PROXIES");
        let stamp_request_headers =
            parse_bool(env, "UNDERHOOK_STAMP_REQUEST_HEADERS").unwrap_or(mode == Mode::Live);
        let stamp_response_headers =
            parse_bool(env, "UNDERHOOK_STAMP_RESPONSE_HEADERS").unwrap_or(false);

        let first_party_secret = get_trimmed(env, "UNDERHOOK_FIRST_PARTY_SECRET");
        let serve_first_party =
            parse_bool(env, "UNDERHOOK_SERVE_FIRST_PARTY").unwrap_or(first_party_secret.is_some());
        let first_party_base_path =
            normalize_base_path(get_trimmed(env, "UNDERHOOK_FIRST_PARTY_BASE_PATH").as_deref());
        let pow_enabled = parse_bool(env, "UNDERHOOK_POW_ENABLED").unwrap_or(false);
        let pow_secret = get_trimmed(env, "UNDERHOOK_POW_SECRET");
        let pre_html_l3_gate = parse_bool(env, "UNDERHOOK_PRE_HTML_L3_GATE").unwrap_or(false);

        let cloud_endpoint = match get_trimmed(env, "UNDERHOOK_ENDPOINT") {
            Some(raw) => Some(validate_http_base_url(&raw, "UNDERHOOK_ENDPOINT")?),
            None => None,
        };
        let api_key = get_trimmed(env, "UNDERHOOK_API_KEY");
        let feed_public_key = get_trimmed(env, "UNDERHOOK_FEED_PUBLIC_KEY");

        let feed_poll_secs = parse_u64(
            env,
            "UNDERHOOK_FEED_POLL_INTERVAL_SECS",
            DEFAULT_FEED_POLL_INTERVAL_SECS,
        )
        .clamp(30, 3_600);

        let telemetry_default = cloud_endpoint.is_some() && api_key.is_some();
        let telemetry_enabled = parse_bool(env, "UNDERHOOK_TELEMETRY").unwrap_or(telemetry_default)
            && cloud_endpoint.is_some()
            && api_key.is_some();
        let routine_allow_sample_rate = parse_u64(
            env,
            "UNDERHOOK_ROUTINE_ALLOW_SAMPLE_RATE",
            u64::from(DEFAULT_ROUTINE_ALLOW_SAMPLE_RATE),
        )
        .clamp(1, 100) as u16;

        let upstream_connect_timeout = Duration::from_millis(
            parse_u64(
                env,
                "UNDERHOOK_UPSTREAM_CONNECT_TIMEOUT_MS",
                DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
            )
            .clamp(250, 60_000),
        );
        let upstream_read_timeout = Duration::from_millis(
            parse_u64(
                env,
                "UNDERHOOK_UPSTREAM_READ_TIMEOUT_MS",
                DEFAULT_UPSTREAM_READ_TIMEOUT_MS,
            )
            .clamp(1_000, 600_000),
        );

        let acquire_slot = parse_bool(env, "UNDERHOOK_ACQUIRE_SLOT").unwrap_or(false);
        let static_bypass_prefixes = parse_static_bypass_prefixes(env)?;

        Ok(Self {
            listen_addr,
            upstream_base,
            mode,
            preset,
            site: get_trimmed(env, "UNDERHOOK_SITE"),
            expected_tenant_tag: get_trimmed(env, "UNDERHOOK_TENANT_TAG"),
            privacy_mode,
            trust_edge_headers,
            edge_provider,
            trusted_proxies,
            trust_cf_ipasn,
            stamp_request_headers,
            stamp_response_headers,
            debug_key: get_trimmed(env, "UNDERHOOK_DEBUG_KEY"),
            first_party_secret,
            serve_first_party,
            first_party_base_path,
            pow_enabled,
            pow_secret,
            pre_html_l3_gate,
            cloud_endpoint,
            api_key,
            feed_public_key,
            feed_poll_interval: Duration::from_secs(feed_poll_secs),
            telemetry_enabled,
            routine_allow_sample_rate,
            upstream_connect_timeout,
            upstream_read_timeout,
            acquire_slot,
            static_bypass_prefixes,
        })
    }

    pub fn build_gateway_config(&self) -> GatewayConfig {
        GatewayConfig {
            preset: self.preset,
            mode: self.mode,
            site: self.site.clone(),
            expected_tenant_tag: self.expected_tenant_tag.clone(),
            privacy_mode: self.privacy_mode,
            acquire_slot: self.acquire_slot,
            routine_allow_sample_rate: self.routine_allow_sample_rate,
            proxy: ProxyConfig {
                trusted_proxies: self.trusted_proxies.clone(),
                trust_edge_headers: Some(self.trust_edge_headers),
                trust_proxy_headers: Some(
                    self.trust_edge_headers || !self.trusted_proxies.is_empty(),
                ),
                trust_cf_headers: true,
                trust_cf_ipasn: self.trust_cf_ipasn,
                edge_provider: self.edge_provider,
                ..ProxyConfig::default()
            },
            first_party: FirstPartyConfig {
                serve_endpoints: self.serve_first_party,
                base_path: self.first_party_base_path.clone(),
                secret: self.first_party_secret.clone(),
                pow_enabled: self.pow_enabled,
                pow_secret: self.pow_secret.clone(),
                pre_html_l3_gate: self.pre_html_l3_gate,
                ..FirstPartyConfig::default()
            },
            response: ResponseConfig {
                blocked_format: BlockedFormat::Auto,
                debug_key: self.debug_key.clone(),
                stamp_request_headers: self.stamp_request_headers,
                stamp_response_headers: self.stamp_response_headers,
                ..ResponseConfig::default()
            },
            ..GatewayConfig::default()
        }
    }

    pub fn mode_str(&self) -> &'static str {
        match self.mode {
            Mode::Shadow => "shadow",
            Mode::Live => "live",
        }
    }

    pub fn privacy_mode_str(&self) -> &'static str {
        match self.privacy_mode {
            PrivacyMode::PrefixOnly => "prefix_only",
            PrivacyMode::Standard => "standard",
        }
    }

    pub fn has_tenant_feed_sync(&self) -> bool {
        self.cloud_endpoint.is_some() && self.api_key.is_some() && self.feed_public_key.is_some()
    }
}

fn get_trimmed(env: &HashMap<String, String>, key: &str) -> Option<String> {
    env.get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_bool(env: &HashMap<String, String>, key: &str) -> Option<bool> {
    let raw = get_trimmed(env, key)?;
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_u64(env: &HashMap<String, String>, key: &str, default: u64) -> u64 {
    get_trimmed(env, key)
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(default)
}

fn parse_csv(env: &HashMap<String, String>, key: &str) -> Vec<String> {
    get_trimmed(env, key)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn normalize_base_path(raw: Option<&str>) -> String {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "/_uh".to_string();
    };
    let trimmed = val.trim_end_matches('/');
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        "/_uh".to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_http_base_url(raw: &str, var_name: &str) -> Result<String, String> {
    let parsed = Url::parse(raw).map_err(|err| format!("invalid {var_name} URL: {err}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(format!(
            "{var_name} must be an http:// or https:// URL with a host"
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "{var_name} must not contain embedded URL credentials"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "{var_name} must not contain a query string or fragment"
        ));
    }
    let path = parsed.path().trim_end_matches('/');
    if !path.is_empty() {
        return Err(format!(
            "{var_name} must be an origin base URL without a path prefix (got '{path}')"
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn parse_static_bypass_prefixes(env: &HashMap<String, String>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in parse_csv(env, "UNDERHOOK_STATIC_BYPASS_PREFIXES") {
        let trimmed = raw.trim();
        if trimmed == "/" || !trimmed.starts_with('/') {
            return Err(format!(
                "invalid UNDERHOOK_STATIC_BYPASS_PREFIXES entry '{trimmed}': must start with '/' and must not be '/'"
            ));
        }
        let normalized = if trimmed.ends_with('/') {
            trimmed.to_string()
        } else {
            format!("{trimmed}/")
        };
        if normalized.contains("..") || normalized.contains('\\') || normalized.contains('%') {
            return Err(format!(
                "invalid UNDERHOOK_STATIC_BYPASS_PREFIXES entry '{trimmed}': contains forbidden path characters"
            ));
        }
        out.push(normalized);
    }
    Ok(out)
}

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::admission::AdmissionConfig;
use crate::bucket::{DualBucketSpec, TierAllowance};
use crate::classify::ClientKind;
use crate::sitemap::SitemapProtectionConfig;

/// Enforcement mode: `Shadow` observes and populates full decisions + enrichment headers
/// without blocking production traffic; `Live` enforces throttle, shed, challenge, and deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Shadow,
    Live,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Live => "live",
        }
    }
}

/// Self-selecting ICP presets: zero manual rule-wrangling on Day 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    #[default]
    Publisher,
    SaasApi,
    Ecommerce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Conclusion {
    Allow,
    Throttle,
    Shed,
    Challenge,
    Deny,
}

impl Conclusion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Throttle => "throttle",
            Self::Shed => "shed",
            Self::Challenge => "challenge",
            Self::Deny => "deny",
        }
    }

    pub const fn http_status(self) -> u16 {
        match self {
            Self::Allow => 200,
            Self::Throttle => 429,
            Self::Shed => 503,
            Self::Challenge => 403,
            Self::Deny => 403,
        }
    }
}

/// Optional explicit fronting CDN/proxy identity so cross-CDN header injection
/// (e.g. `X-Amz-Cf-Id` sent through Cloudflare, or `CF-Ray` sent through CloudFront)
/// cannot neutralize authoritative edge headers or spoof another provider's headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeProvider {
    Cloudflare,
    #[serde(rename = "cloudfront")]
    CloudFront,
    Vercel,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnderhookConfig {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub local_block: crate::local_block::LocalBlock,
    #[serde(default)]
    pub preset: Preset,
    /// Hard guardrail: verified primary search engines (Googlebot, Bingbot) are NEVER
    /// denied, throttled, or challenged even if other rules tighten.
    #[serde(default = "default_true")]
    pub search_engine_protection_lock: bool,
    #[serde(default = "default_true")]
    pub require_edge_ray: bool,
    /// Opt-in trust for reverse-proxy/edge headers (`CF-Connecting-IP`, `X-Forwarded-For`,
    /// `CF-IPASN`, `X-Underhook-Verified-Bot`, etc.). Defaults to `false` (fail-closed) so
    /// direct-to-origin callers cannot spoof Googlebot or privacy-relay ASNs via headers.
    #[serde(default)]
    pub trust_edge_headers: bool,
    /// Optional explicit fronting CDN/proxy identity (`cloudflare`, `cloudfront`, `vercel`,
    /// `custom`). When omitted, auto-detection enforces strict cross-CDN fail-closed guards.
    #[serde(default)]
    pub edge_provider: Option<EdgeProvider>,
    #[serde(default = "default_true")]
    pub exempt_authenticated: bool,
    #[serde(default)]
    pub extra_verified_bot_headers: Vec<String>,
    #[serde(default = "default_max_entries")]
    pub max_bucket_entries: usize,
    #[serde(default)]
    pub tiers: HashMap<String, TierAllowance>,
    #[serde(default = "default_spoofed_allowance")]
    pub spoofed_allowance: TierAllowance,
    #[serde(default = "default_hosting_allowance")]
    pub hosting_allowance: TierAllowance,
    #[serde(default = "default_proxy_seller_asn_bucket")]
    pub proxy_seller_asn_bucket: DualBucketSpec,
    #[serde(default = "default_verified_crawler_allowance")]
    pub verified_crawler_allowance: TierAllowance,
    /// Optional per-network (`/24` or `/48`) dual-bucket cap applied to unverified browser UAs
    /// lacking a clean first-party browser proof (`__uh_rt` / `browser_signal_verified`).
    #[serde(default)]
    pub unverified_browser_allowance: Option<DualBucketSpec>,
    /// Optional dedicated allowance for user-triggered AI assistants (`ChatGPT-User`,
    /// `Claude-User`, etc.) and link preview fetchers (`Slackbot`, `Discordbot`, etc.).
    #[serde(default)]
    pub assistant_allowance: Option<TierAllowance>,
    /// Boundary-safe URL path prefixes (default `["/mcp"]`) where cloud/hosting/proxy-seller
    /// ASN penalties are bypassed so programmatic MCP agents on cloud infrastructure receive
    /// standard API/human allowances.
    #[serde(default = "default_mcp_paths")]
    pub mcp_paths: Vec<String>,
    /// Multi-replica in-memory failover divisor (`1 / process_share`, clamped `>= 1`; burst
    /// stays clamped `>= 1.0`).
    #[serde(default = "default_process_share")]
    pub process_share: u16,
    /// Scales normal human and verified-crawler allowances (`0.1..=20.0`, default `1.0`)
    /// for backend APIs serving multi-call SSR page fan-out without relaxing spoofed,
    /// hosting, proxy-seller, or unverified-browser caps.
    #[serde(default = "default_fanout_multiplier")]
    pub fanout_multiplier: f64,
    #[serde(default)]
    pub admission: AdmissionConfig,
    /// Action taken on `SpoofedBrowser` before rate-limit exhaustion (defaults to preset).
    #[serde(default)]
    pub spoofed_action: Option<Conclusion>,
    /// Action taken on `StaleBrowser` (e.g. Chrome/143 when stable is 159; defaults to preset).
    #[serde(default)]
    pub stale_browser_action: Option<Conclusion>,
    /// Challenge unverified desktop Linux Chrome (`X11; Linux ... Chrome/`; defaults to preset).
    #[serde(default)]
    pub challenge_desktop_linux_chrome: Option<bool>,
    /// Optional shared HMAC-SHA256 secret used to verify first-party `uh_rt1` browser request tokens.
    #[serde(default)]
    pub browser_token_secret: Option<String>,
    /// Optional first-party cookie name carrying `uh_rt1` browser request tokens (defaults to `"__uh_rt"`).
    #[serde(default)]
    pub browser_token_cookie_name: Option<String>,
    /// Optional shared HMAC-SHA256 secret used to verify first-party `uh_clr1` PoW clearance tokens.
    /// Falls back to `browser_token_secret` when omitted (domain-separated HMAC).
    #[serde(default)]
    pub pow_secret: Option<String>,
    /// Optional first-party cookie name carrying `uh_clr1` PoW clearance tokens (defaults to `"__uh_pow"`).
    #[serde(default)]
    pub pow_cookie_name: Option<String>,
    /// Optional minimum PoW difficulty override (defaults to adaptive `difficulty_for_risk`).
    #[serde(default)]
    pub pow_min_difficulty: Option<u8>,
    /// First-class sitemap and directory-enumerator protection policy (defaults to `Off`).
    #[serde(default)]
    pub sitemap_protection: SitemapProtectionConfig,
    /// Optional pinned 32-char lowercase hex tenant tag. When set, `load_signed_feed` rejects
    /// any signed bundle whose `policy_overlay.tenant_tag` does not match (eliminating cold-start
    /// TOFU pinning on ephemeral edge isolates).
    #[serde(default)]
    pub expected_tenant_tag: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_entries() -> usize {
    25_000
}

pub fn default_mcp_paths() -> Vec<String> {
    vec!["/mcp".to_string()]
}

pub const fn default_process_share() -> u16 {
    1
}

pub const fn default_fanout_multiplier() -> f64 {
    1.0
}

impl Preset {
    pub const fn default_spoofed_action(self) -> Conclusion {
        match self {
            Self::Publisher | Self::Ecommerce => Conclusion::Challenge,
            Self::SaasApi => Conclusion::Throttle,
        }
    }

    pub const fn default_stale_browser_action(self) -> Conclusion {
        match self {
            Self::Publisher | Self::SaasApi => Conclusion::Throttle,
            Self::Ecommerce => Conclusion::Challenge,
        }
    }

    pub const fn default_challenge_desktop_linux_chrome(self) -> bool {
        matches!(self, Self::Ecommerce)
    }
}

pub fn default_spoofed_allowance() -> TierAllowance {
    TierAllowance {
        per_ip: DualBucketSpec::new(6.0, 0.05, 2.0),
        per_network: DualBucketSpec::new(12.0, 0.1, 3.0),
    }
}

pub fn default_hosting_allowance() -> TierAllowance {
    TierAllowance {
        per_ip: DualBucketSpec::new(15.0, 0.1, 3.0),
        per_network: DualBucketSpec::new(60.0, 0.1, 5.0),
    }
}

pub fn default_proxy_seller_asn_bucket() -> DualBucketSpec {
    DualBucketSpec::new(60.0, 0.1, 5.0)
}

pub fn default_verified_crawler_allowance() -> TierAllowance {
    TierAllowance {
        per_ip: DualBucketSpec::new(200.0, 4.0, 25.0),
        per_network: DualBucketSpec::new(600.0, 8.0, 60.0),
    }
}

pub fn default_tiers_for_preset(preset: Preset) -> HashMap<String, TierAllowance> {
    let mut tiers = HashMap::new();
    match preset {
        Preset::Publisher => {
            tiers.insert(
                "page".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(40.0, 0.5, 8.0),
                    per_network: DualBucketSpec::new(120.0, 1.5, 20.0),
                },
            );
            tiers.insert(
                "expensive".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(12.0, 0.15, 3.0),
                    per_network: DualBucketSpec::new(30.0, 0.4, 8.0),
                },
            );
            tiers.insert(
                "api".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(30.0, 0.5, 6.0),
                    per_network: DualBucketSpec::new(90.0, 1.5, 15.0),
                },
            );
        }
        Preset::SaasApi => {
            tiers.insert(
                "page".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(60.0, 1.0, 12.0),
                    per_network: DualBucketSpec::new(180.0, 2.5, 30.0),
                },
            );
            tiers.insert(
                "expensive".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(8.0, 0.1, 2.0),
                    per_network: DualBucketSpec::new(24.0, 0.3, 6.0),
                },
            );
            tiers.insert(
                "api".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(40.0, 0.8, 10.0),
                    per_network: DualBucketSpec::new(120.0, 2.0, 25.0),
                },
            );
        }
        Preset::Ecommerce => {
            tiers.insert(
                "page".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(30.0, 0.4, 6.0),
                    per_network: DualBucketSpec::new(90.0, 1.2, 16.0),
                },
            );
            tiers.insert(
                "expensive".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(6.0, 0.1, 2.0),
                    per_network: DualBucketSpec::new(18.0, 0.25, 5.0),
                },
            );
            tiers.insert(
                "api".to_string(),
                TierAllowance {
                    per_ip: DualBucketSpec::new(20.0, 0.4, 5.0),
                    per_network: DualBucketSpec::new(60.0, 1.0, 12.0),
                },
            );
        }
    }
    tiers
}

impl UnderhookConfig {
    pub fn for_preset(preset: Preset, mode: Mode) -> Self {
        Self {
            mode,
            local_block: Default::default(),
            preset,
            search_engine_protection_lock: true,
            require_edge_ray: true,
            trust_edge_headers: false,
            edge_provider: None,
            exempt_authenticated: true,
            extra_verified_bot_headers: Vec::new(),
            max_bucket_entries: default_max_entries(),
            tiers: default_tiers_for_preset(preset),
            spoofed_allowance: default_spoofed_allowance(),
            hosting_allowance: default_hosting_allowance(),
            proxy_seller_asn_bucket: default_proxy_seller_asn_bucket(),
            verified_crawler_allowance: default_verified_crawler_allowance(),
            unverified_browser_allowance: None,
            assistant_allowance: None,
            mcp_paths: default_mcp_paths(),
            process_share: default_process_share(),
            fanout_multiplier: default_fanout_multiplier(),
            admission: AdmissionConfig::default(),
            spoofed_action: Some(preset.default_spoofed_action()),
            stale_browser_action: Some(preset.default_stale_browser_action()),
            challenge_desktop_linux_chrome: Some(preset.default_challenge_desktop_linux_chrome()),
            browser_token_secret: None,
            browser_token_cookie_name: None,
            pow_secret: None,
            pow_cookie_name: None,
            pow_min_difficulty: None,
            sitemap_protection: SitemapProtectionConfig::default(),
            expected_tenant_tag: None,
        }
    }

    pub fn effective_spoofed_action(&self) -> Conclusion {
        self.spoofed_action
            .unwrap_or_else(|| self.preset.default_spoofed_action())
    }

    pub fn effective_stale_browser_action(&self) -> Conclusion {
        self.stale_browser_action
            .unwrap_or_else(|| self.preset.default_stale_browser_action())
    }

    pub fn effective_challenge_desktop_linux_chrome(&self) -> bool {
        self.challenge_desktop_linux_chrome
            .unwrap_or_else(|| self.preset.default_challenge_desktop_linux_chrome())
    }

    pub fn effective_process_share(&self) -> u16 {
        self.process_share.max(1)
    }

    pub fn effective_fanout_multiplier(&self) -> f64 {
        if self.fanout_multiplier.is_finite() {
            self.fanout_multiplier.clamp(0.1, 20.0)
        } else {
            1.0
        }
    }
}

impl Default for UnderhookConfig {
    fn default() -> Self {
        Self::for_preset(Preset::Publisher, Mode::Shadow)
    }
}

/// Build standardized scrubbed `X-Underhook-*` downstream enrichment headers.
pub fn build_enrichment_headers(
    conclusion: Conclusion,
    mode: Mode,
    client_kind: ClientKind,
    risk_score: u8,
    bot_name: Option<&str>,
    primary_rule: Option<&str>,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    out.insert(
        "x-underhook-action".to_string(),
        conclusion.as_str().to_string(),
    );
    out.insert("x-underhook-mode".to_string(), mode.as_str().to_string());
    out.insert(
        "x-underhook-client-kind".to_string(),
        client_kind.as_str().to_string(),
    );
    out.insert("x-underhook-risk".to_string(), risk_score.to_string());
    if let Some(name) = bot_name {
        out.insert("x-underhook-bot-name".to_string(), name.to_string());
    }
    if let Some(rule) = primary_rule {
        out.insert("x-underhook-rule".to_string(), rule.to_string());
    }
    out
}

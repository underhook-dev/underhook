//! Exhaustive signal registry and modular per-layer detection evaluators.
//!
//! Every deterministic HTTP/identity/network/policy signal and every L3 hardware-physics
//! signal is declared in ONE exhaustive [`SignalId`] enum so wire IDs, default weights,
//! roles, disclosure classes, and human-readable labels never drift across crates.

pub mod http;
pub mod identity;
pub mod l3_physics;
pub mod network;

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::classify::{EvidenceItem, EvidenceKind};

/// Direction / enforcement severity class of a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalRole {
    Protective,
    Context,
    Risk,
    HardBlock,
}

impl SignalRole {
    pub const fn evidence_kind(self) -> EvidenceKind {
        match self {
            Self::Protective => EvidenceKind::Protective,
            Self::Context => EvidenceKind::Context,
            Self::Risk | Self::HardBlock => EvidenceKind::Risk,
        }
    }
}

/// Anti-oracle disclosure classification for every signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureClass {
    /// Deterministic physics, network, identity, or policy signal safe to explain verbatim.
    Class1Public,
    /// Proprietary/runtime hardware-physics signal that must collapse to coarse bands in APIs.
    Class2Private,
}

const fn const_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

macro_rules! define_signals {
    (
        $(
            $variant:ident => (
                $wire_id:literal,
                $code:literal,
                [$($alias:literal),*],
                $weight:literal,
                $role:ident,
                $disclosure:ident,
                $category:literal,
                $label:literal
            )
        ),+ $(,)?
    ) => {
        /// Exhaustive catalog of every detection, posture, and policy signal emitted by `underhook-core`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum SignalId {
            $($variant,)+
        }

        impl SignalId {
            /// Slice containing every defined [`SignalId`] variant in canonical order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Compact stable numeric wire identifier.
            pub const fn wire_id(self) -> u16 {
                match self {
                    $(Self::$variant => $wire_id,)+
                }
            }

            /// Stable canonical internal signal code string.
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// Default calibrated risk weight (`0` for protective or context signals).
            pub const fn default_weight(self) -> u8 {
                match self {
                    $(Self::$variant => $weight,)+
                }
            }

            /// Signal direction / severity role.
            pub const fn role(self) -> SignalRole {
                match self {
                    $(Self::$variant => SignalRole::$role,)+
                }
            }

            /// Anti-oracle disclosure class (Class 1 public vs Class 2 private).
            pub const fn disclosure_class(self) -> DisclosureClass {
                match self {
                    $(Self::$variant => DisclosureClass::$disclosure,)+
                }
            }

            /// Evidence category tag emitted alongside structured evidence items.
            pub const fn category(self) -> &'static str {
                match self {
                    $(Self::$variant => $category,)+
                }
            }

            /// Human-readable label for dashboards and inspection.
            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                }
            }

            /// Evidence kind derived from [`SignalRole`].
            pub const fn evidence_kind(self) -> EvidenceKind {
                self.role().evidence_kind()
            }

            /// Look up a signal by its canonical code (or normalized alias).
            pub const fn from_code(code: &str) -> Option<Self> {
                let bytes = code.as_bytes();
                $(
                    if const_bytes_eq(bytes, $code.as_bytes())
                        $(|| const_bytes_eq(bytes, $alias.as_bytes()))*
                    {
                        return Some(Self::$variant);
                    }
                )+
                None
            }

            /// Look up a signal by its numeric wire ID.
            pub const fn from_wire_id(id: u16) -> Option<Self> {
                match id {
                    $($wire_id => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

define_signals! {
    // Band 1 (20): Opaque Runtime Integrity Verdict from Cloud-signed browser tokens (Class 2 Private)
    L3BrowserAnomaly => (20, "l3_browser_anomaly", ["runtime_integrity_anomaly"], 25, Risk, Class2Private, "browser_l3", "Runtime integrity anomaly"),

    // Band 2 (100..=149): Identity & Verification Signals (Class 1 Public)
    VerifiedWebBotAuth => (100, "verified_web_bot_auth", [], 0, Protective, Class1Public, "cryptographic", "Verified RFC 9421 Web Bot Auth signature"),
    VerifiedEdgeBot => (101, "verified_edge_bot", [], 0, Protective, Class1Public, "identity", "Edge-verified official bot"),
    VerifiedCidrBot => (102, "verified_cidr_bot", [], 0, Protective, Class1Public, "network_identity", "Official published bot CIDR match"),
    SpoofedVerifiedBot => (103, "spoofed_verified_bot", [], 75, HardBlock, Class1Public, "identity", "Spoofed verified bot imposter"),
    UnverifiedBotClaim => (104, "unverified_bot_claim", [], 0, Context, Class1Public, "identity", "Unverified bot identity claim"),
    DeclaredProgramUa => (105, "declared_program_ua", [], 15, Context, Class1Public, "user_agent", "Declared programmatic User-Agent"),
    BrowserSignalVerified => (106, "browser_signal_verified", [], 0, Protective, Class1Public, "browser_proof", "Verified browser signal proof"),
    ValidBrowserToken => (107, "valid_browser_token", [], 0, Protective, Class1Public, "browser_proof", "Verified first-party browser request token"),
    InvalidBrowserToken => (108, "invalid_browser_token", [], 15, Risk, Class1Public, "browser_proof", "Invalid or expired browser request token"),
    AuthenticatedExempt => (109, "authenticated_exempt", [], 0, Protective, Class1Public, "auth", "Exempt authenticated principal"),
    PowClearanceVerified => (110, "pow_clearance_verified", [], 0, Protective, Class1Public, "challenge", "Verified Proof-of-Work clearance token"),

    // Band 3 (150..=179): Privacy & Relay Posture Signals (Class 1 Public)
    GlobalPrivacyControl => (150, "global-privacy-control", ["global_privacy_control"], 0, Protective, Class1Public, "privacy", "Global Privacy Control header present"),
    BraveShields => (151, "brave-shields", ["brave_shields"], 0, Protective, Class1Public, "privacy", "Brave Shields browser posture"),
    FirefoxNoClientHints => (152, "firefox-no-client-hints", ["firefox_no_client_hints"], 0, Protective, Class1Public, "privacy", "Firefox browser omitting Client Hints"),
    SafariNoClientHints => (153, "safari-no-client-hints", ["safari_no_client_hints"], 0, Protective, Class1Public, "privacy", "Safari browser omitting Client Hints"),
    HumanBrowsingRelayAsn => (154, "human-browsing-relay-asn", ["human_browsing_relay_asn"], 0, Protective, Class1Public, "privacy", "Consumer privacy relay ASN exemption"),
    PrivacyRelayExempt => (155, "privacy_relay_exempt", [], 0, Protective, Class1Public, "privacy", "Privacy relay network exemption"),
    AnonymizerRelayExempt => (156, "anonymizer_relay_exempt", [], 0, Protective, Class1Public, "privacy", "Privacy VPN or Tor anonymizer exemption"),

    // Band 4 (200..=249): Deterministic HTTP & Browser Version Signals (Class 1 Public)
    ExplicitHeadlessUa => (200, "explicit_headless_ua", [], 70, Risk, Class1Public, "user_agent", "Explicit headless or automation User-Agent"),
    MissingFetchMetadata => (201, "missing_fetch_metadata", [], 55, Risk, Class1Public, "fetch_metadata", "Modern browser User-Agent missing Sec-Fetch headers"),
    SameHostRefererFetchSiteMismatch => (202, "same_host_referer_fetch_site_mismatch", [], 25, Risk, Class1Public, "fetch_metadata", "Same-host Referer with cross-site Sec-Fetch-Site"),
    ClientHintsPlatformMismatch => (203, "client_hints_platform_mismatch", [], 50, Risk, Class1Public, "client_hints", "Sec-CH-UA-Platform disagrees with User-Agent OS"),
    NonChromiumClientHints => (204, "non_chromium_client_hints", [], 50, Risk, Class1Public, "client_hints", "Non-Chromium browser User-Agent sending Sec-CH-UA"),
    StaleChromeMajor => (205, "stale_chrome_major", [], 60, Risk, Class1Public, "browser_version", "Chrome major version significantly behind stable"),
    InvalidFetchMetadata => (206, "invalid_fetch_metadata", [], 55, Risk, Class1Public, "fetch_metadata", "Impossible or out-of-spec Sec-Fetch metadata headers"),
    ForgedBrowserUaTypo => (207, "forged_browser_ua_typo", [], 70, Risk, Class1Public, "user_agent", "Impossible typo in forged browser User-Agent"),
    ChromeHttpsNoBrotli => (208, "chrome_https_no_brotli", [], 20, Risk, Class1Public, "http_coherence", "HTTPS Chrome User-Agent omits Brotli Accept-Encoding"),
    Ja4StructuralMismatch => (209, "ja4_structural_mismatch", [], 30, Risk, Class1Public, "tls_coherence", "TLS JA4 structure disagrees with declared browser family"),
    H2PseudoOrderMismatch => (210, "h2_pseudo_order_mismatch", [], 25, Risk, Class1Public, "h2_coherence", "HTTP/2 pseudo-header order disagrees with declared browser family"),
    WireHeaderOrderDrift => (211, "wire_header_order_drift", [], 22, Risk, Class1Public, "http_coherence", "Non-deterministic HTTP header order across repeated requests"),

    // Band 5 (250..=299): Network Reputation & Infrastructure Signals (Class 1 Public)
    ProxySellerAsn => (250, "proxy_seller_asn", [], 65, Risk, Class1Public, "network_reputation", "Known rotating proxy-seller ASN"),
    HostingAsnBrowserUa => (251, "hosting_asn_browser_ua", [], 55, Risk, Class1Public, "network_reputation", "Unverified browser User-Agent from hosting ASN"),
    CloudBrowserUnverified => (252, "cloud_browser_unverified", [], 55, Risk, Class1Public, "network_reputation", "Unverified browser User-Agent from cloud infrastructure range"),
    TorExitNode => (253, "tor_exit_node", ["tor_exit"], 0, Context, Class1Public, "network", "Active Tor exit relay"),
    CloudDatacenterIp => (254, "cloud_datacenter_ip", ["datacenter"], 0, Context, Class1Public, "network", "Cloud provider IP range"),
    VpnDatacenterIp => (255, "vpn_datacenter_ip", [], 0, Context, Class1Public, "network", "VPN or hosting datacenter IP range"),
    IpIntelPrefixEnriched => (256, "ip_intel_prefix_enriched", [], 0, Context, Class1Public, "network", "Network metadata enriched from IP prefix"),
    DatacenterIpBrowserUa => (257, "datacenter_ip", ["datacenter_ip_browser_ua"], 55, Risk, Class1Public, "network_reputation", "Unverified browser User-Agent from datacenter IP range"),

    // Band 6 (300..=349): Policy, Rate Limit & Admission Signals (Class 1 Public)
    PolicyStaleBrowser => (300, "policy_stale_browser", [], 0, Context, Class1Public, "policy", "Stale browser enforcement policy"),
    PolicySpoofedBrowser => (301, "policy_spoofed_browser", [], 0, Context, Class1Public, "policy", "Spoofed browser enforcement policy"),
    PolicyDesktopLinuxChromeChallenge => (302, "policy_desktop_linux_chrome_challenge", [], 45, Risk, Class1Public, "policy", "Desktop Linux Chrome verification policy"),
    RateLimitProxySellerAsn => (303, "rate_limit_proxy_seller_asn", [], 75, Risk, Class1Public, "rate_limit", "Whole-ASN proxy-seller rate limit exceeded"),
    RateLimitSpoofedIp => (304, "rate_limit_spoofed_ip", [], 70, Risk, Class1Public, "rate_limit", "Spoofed client IP rate limit exceeded"),
    RateLimitIp => (305, "rate_limit_ip", [], 70, Risk, Class1Public, "rate_limit", "Per-IP rate limit exceeded"),
    RateLimitNetwork => (306, "rate_limit_network", [], 70, Risk, Class1Public, "rate_limit", "Per-network block rate limit exceeded"),
    AdmissionPoolSaturated => (307, "admission_pool_saturated", [], 50, Risk, Class1Public, "admission", "Concurrency admission pool saturated"),
    RateLimitUnverifiedBrowserNetwork => (308, "rate_limit_unverified_browser_network", [], 70, Risk, Class1Public, "rate_limit", "Unverified browser per-network rate limit exceeded"),
    PolicyRemoteBotAllow => (309, "policy_remote_bot_allow", [], 0, Protective, Class1Public, "policy", "Remote bot allow policy"),
    PolicyRemoteBotRateLimit => (310, "policy_remote_bot_rate_limit", [], 0, Context, Class1Public, "policy", "Remote bot rate-limit policy"),
    PolicyRemoteBotChallenge => (311, "policy_remote_bot_challenge", [], 45, Context, Class1Public, "policy", "Remote bot challenge policy"),
    PolicyRemoteBotBlock => (312, "policy_remote_bot_block", [], 85, Risk, Class1Public, "policy", "Remote bot block policy"),
    PolicyLocalBotBlock => (314, "policy_local_bot_block", [], 0, Context, Class1Public, "policy", "Local crawler block policy"),
    PolicySitemapProtection => (313, "policy_sitemap_protection", [], 80, Risk, Class1Public, "policy", "Sitemap access restricted to verified search crawlers"),
}

/// Shared non-short-circuiting signal accumulator passed across Stages 4-6 evaluators.
#[derive(Debug, Default)]
pub struct SignalBatch {
    pub risk: u16,
    pub invalid_token_risk: u16,
    pub token_verified_clean: bool,
    pub spoofed: bool,
    pub stale: bool,
    pub proxy_seller: bool,
    pub hosting_scraper: bool,
    pub signals: Vec<SignalId>,
    pub reasons: Vec<String>,
    pub evidence: Vec<EvidenceItem>,
    pub signal_categories: HashSet<&'static str>,
}

impl SignalBatch {
    pub fn record_evidence(
        &mut self,
        id: SignalId,
        delta: i16,
        observed: String,
        expected: String,
        kind: EvidenceKind,
    ) {
        self.signals.push(id);
        self.evidence.push(EvidenceItem {
            code: id.code().to_string(),
            category: id.category().to_string(),
            delta,
            observed,
            expected,
            kind,
        });
    }
}

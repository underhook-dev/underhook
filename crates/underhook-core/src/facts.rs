//! Immutable parsed request snapshot (`FactSnapshot`) constructed once before signal evaluation.
//!
//! "Is this a browser?" is decided in ONE place ([`FactSnapshot::is_browser_ua`]) using
//! `match_bot_from_ua` + `extract_ua_identity` + browser UA parsing so downstream rules,
//! network reputation checks, and analytics never diverge.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::classify::{ClassifyContext, IntelligenceStore};
use crate::coherence::EvalChannel;
use crate::ip::{extract_client_ip_with_proxies, network_bucket, parse_ip};
use crate::presets::EdgeProvider;
use crate::taxonomy::{BotDefinition, match_bot_from_ua};

pub use crate::ua_scan::{
    contains_ascii_ignore_case, contains_ascii_ignore_case_str, has_explicit_headless_client_hints,
    has_explicit_headless_marker, is_scraper_framework,
};

/// True when `headers` contains a non-empty (after trimming) value for `name`.
pub fn has_non_empty_header(headers: &HashMap<String, String>, name: &str) -> bool {
    headers.get(name).is_some_and(|v| !v.trim().is_empty())
}

/// Immutable normalized snapshot of one HTTP request and its pre-enriched network facts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactSnapshot {
    pub method: String,
    pub path: String,
    pub tier: String,
    pub authenticated: bool,
    pub now_ms: i64,
    pub now_unix: i64,
    pub ip: Option<IpAddr>,
    pub network_bucket: Option<String>,
    pub asn: Option<u32>,
    pub is_human_relay: bool,
    pub is_anonymizer: bool,
    #[serde(default)]
    pub is_mcp_path: bool,
    pub cloud_cidr_source: Option<String>,
    pub ua: String,
    #[serde(skip)]
    pub claimed_bot: Option<&'static BotDefinition>,
    pub claimed_bot_name: Option<String>,
    pub ua_identity: Option<String>,
    /// Single canonical answer to "does this request claim to be a human browser?"
    /// True iff UA starts with `Mozilla/5.0` and declares neither a catalogued bot nor
    /// an uncatalogued bot identity via `extract_ua_identity`.
    pub is_browser_ua: bool,
    /// True when the UA carries a concrete browser product token (`Chrome/`, `Firefox/`, `Safari/`).
    pub claims_browser_product: bool,
    pub is_desktop_linux_chrome: bool,
    pub is_browser_sending_fetch_metadata: bool,
    pub is_plain_http: bool,
    #[serde(default = "default_true")]
    pub is_tls_transport: bool,
    #[serde(default)]
    pub is_android_webview: bool,
    #[serde(default)]
    pub is_samsung_browser: bool,
    pub chrome_major: Option<u32>,
    #[serde(skip)]
    pub expected_ua_platform: Option<&'static str>,
    pub claims_firefox_or_safari: bool,
    pub has_explicit_headless_marker: bool,
    #[serde(skip)]
    pub forged_browser_ua_typo: Option<&'static str>,
    pub is_scraper_framework: bool,
    pub browser_signal_verified: bool,
    pub web_bot_auth_agent: Option<String>,
    pub edge_trusted: bool,
    #[serde(default)]
    pub accept_encoding: Option<String>,
    #[serde(default)]
    pub trusted_ja4: Option<String>,
    #[serde(default)]
    pub trusted_h2_pseudo_order: Option<String>,
    #[serde(default)]
    pub wire_header_order_hash: Option<String>,
    #[serde(default)]
    pub wire_header_order_drift: bool,
    #[serde(default)]
    pub eval_channel: EvalChannel,
    #[serde(default)]
    pub expected_tenant_tag: Option<String>,
    pub headers: HashMap<String, String>,
}

impl FactSnapshot {
    /// Construct a normalized immutable [`FactSnapshot`] from a [`ClassifyContext`].
    pub fn from_classify_context(
        ctx: &ClassifyContext<'_>,
        method: &str,
        path: &str,
        tier: &str,
        authenticated: bool,
        now_ms: i64,
    ) -> Self {
        let mut snap = Self::from_classify_context_no_header_clone(
            ctx,
            method,
            path,
            tier,
            authenticated,
            now_ms,
        );
        snap.headers = ctx.headers.clone();
        snap
    }

    /// Construct a normalized immutable [`FactSnapshot`] without cloning `ctx.headers`
    /// (callers that already own the normalized header map assign `snap.headers = owned`).
    pub fn from_classify_context_no_header_clone(
        ctx: &ClassifyContext<'_>,
        method: &str,
        path: &str,
        tier: &str,
        authenticated: bool,
        now_ms: i64,
    ) -> Self {
        let ua = ctx
            .headers
            .get("user-agent")
            .map(String::as_str)
            .unwrap_or("");
        let has_cf_ray = has_non_empty_header(ctx.headers, "cf-ray");
        let edge_trusted = ctx.trust_edge_headers && (!ctx.require_edge_ray || has_cf_ray);
        // When explicitly pinned to Cloudflare with `require_edge_ray: true`, missing `cf-ray`
        // indicates a direct-to-origin bypass: fail closed on all proxy/edge headers (ASN, plain HTTP).
        let proxy_headers_trusted = ctx.trust_edge_headers
            && !(ctx.edge_provider == Some(EdgeProvider::Cloudflare)
                && ctx.require_edge_ray
                && !has_cf_ray);
        let asn = resolve_asn_for_provider(
            ctx.explicit_asn,
            ctx.headers,
            ctx.ip,
            proxy_headers_trusted,
            ctx.edge_provider,
            ctx.intelligence,
        );
        let asn_table_hit = ctx
            .ip
            .and_then(|addr| ctx.intelligence.asn_table.lookup(addr));
        let is_human_relay = asn
            .map(|a| ctx.intelligence.human_relay_asns.contains(&a))
            .unwrap_or(false)
            || asn_table_hit
                .map(|(a, _)| a > 0 && ctx.intelligence.human_relay_asns.contains(&a))
                .unwrap_or(false);
        // Consumer VPN relays shipped in `asn_ranges` with `asn == 0` are marked anonymizers so
        // they stay exempt from datacenter/hosting escalation even when an edge ASN header is sent.
        let is_anonymizer = ctx.is_anonymizer || matches!(asn_table_hit, Some((0, _)));
        let forged_browser_ua_typo = detect_forged_browser_ua_typo(ua);
        let claimed_bot = match_bot_from_ua(ua);
        let ua_identity =
            crate::taxonomy::extract_ua_identity_with_forged(ua, forged_browser_ua_typo.is_some());
        let is_browser_ua = has_real_browser_signature(ua)
            && claimed_bot.is_none()
            && ua_identity.is_none()
            && forged_browser_ua_typo.is_none();
        let claims_browser_product =
            ua.contains("Chrome/") || ua.contains("Firefox/") || ua.contains("Safari/");
        let ch_is_android_or_mobile = ctx
            .headers
            .get("sec-ch-ua-platform")
            .is_some_and(|v| parse_ch_platform(v).eq_ignore_ascii_case("android"))
            || ctx
                .headers
                .get("sec-ch-ua-mobile")
                .is_some_and(|v| v.trim() == "?1");
        let has_explicit_headless_marker = has_explicit_headless_marker(ua)
            || has_explicit_headless_client_hints(ctx.headers).is_some();
        let is_scraper = is_scraper_framework(ua);
        let is_declared_compatible = is_declared_compatible_bot_parts_precomputed(
            ua,
            claimed_bot,
            ua_identity.as_deref(),
            has_explicit_headless_marker,
            is_scraper,
            forged_browser_ua_typo.is_some(),
        );
        let is_desktop_linux_chrome = ua.starts_with("Mozilla/5.0")
            && ua.contains("X11; Linux")
            && ua.contains("Chrome/")
            && !contains_ascii_ignore_case(ua, b"android")
            && !ch_is_android_or_mobile
            && !is_declared_compatible;
        let is_android_webview = is_in_app_webview_ua(ua);
        let is_samsung_browser = ua.contains("SamsungBrowser/");
        let chrome_major = extract_chrome_major(ua);
        let claims_firefox_or_safari = (ua.contains("Firefox/")
            || (ua.contains("Safari/") && !ua.contains("Chrome/") && !ua.contains("Chromium/")))
            && !ua.contains("CriOS/");

        let accept_encoding = ctx
            .headers
            .get("accept-encoding")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let trusted_ja4 = resolve_trusted_ja4(ctx.headers, edge_trusted, ctx.edge_provider);
        let trusted_h2_pseudo_order =
            resolve_trusted_h2_pseudo_order(ctx.headers, edge_trusted, ctx.edge_provider);

        Self {
            method: method.to_string(),
            path: path.to_string(),
            tier: tier.to_string(),
            authenticated,
            now_ms,
            now_unix: ctx.now_unix,
            ip: ctx.ip,
            network_bucket: ctx.ip.map(network_bucket),
            asn,
            is_human_relay,
            is_anonymizer,
            is_mcp_path: false,
            cloud_cidr_source: ctx
                .cloud_cidr_source
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            ua: ua.to_string(),
            claimed_bot,
            claimed_bot_name: claimed_bot.map(|d| d.canonical_name.to_string()),
            ua_identity,
            is_browser_ua,
            claims_browser_product,
            is_desktop_linux_chrome,
            is_browser_sending_fetch_metadata: is_browser_sending_fetch_metadata(ua),
            is_plain_http: is_plain_http_request_with_explicit(
                ctx.headers,
                proxy_headers_trusted,
                ctx.edge_provider,
                ctx.explicit_is_plain_http,
            ),
            is_tls_transport: !is_actual_plain_http_transport(
                ctx.headers,
                proxy_headers_trusted,
                ctx.edge_provider,
                ctx.explicit_is_plain_http,
            ),
            is_android_webview,
            is_samsung_browser,
            chrome_major,
            expected_ua_platform: expected_platform_from_ua(ua),
            claims_firefox_or_safari,
            has_explicit_headless_marker,
            forged_browser_ua_typo,
            is_scraper_framework: is_scraper,
            browser_signal_verified: ctx.browser_signal_verified,
            web_bot_auth_agent: ctx.web_bot_auth_agent.map(str::to_string),
            edge_trusted,
            accept_encoding,
            trusted_ja4,
            trusted_h2_pseudo_order,
            wire_header_order_hash: None,
            wire_header_order_drift: false,
            eval_channel: EvalChannel::Stable,
            expected_tenant_tag: None,
            headers: HashMap::new(),
        }
    }

    /// True when the request claims to be a browser (or embeds a concrete browser product
    /// alongside an unverified bot suffix without an explicit `compatible;` bot declaration)
    /// for hosting-network checks.
    ///
    /// Attackers appending `" Diffbot"` or `" Bytespider"` to a Chrome UA still trigger
    /// `HostingScraper`, while real self-declared `(compatible; Bytespider; ...)`,
    /// `(compatible; meta-webindexer/1.1 ...)`, `(compatible; SemrushBot/...)`, and
    /// `Chrome-Lighthouse` keep their canonical taxonomy category.
    pub fn is_declared_compatible_bot(&self) -> bool {
        is_declared_compatible_bot_parts_precomputed(
            &self.ua,
            self.claimed_bot,
            self.ua_identity.as_deref(),
            self.has_explicit_headless_marker,
            self.is_scraper_framework,
            self.forged_browser_ua_typo.is_some(),
        )
    }

    /// True when the request is a catalogued bot that legitimately embeds `Chrome/` or `Safari/`
    /// without sending browser `Sec-Fetch-*` metadata or staying on bleeding-edge Chrome major
    /// versions. Includes first-party crawlers (`Applebot`, `Storebot-Google`, `BingPreview`,
    /// `Mediapartners-Google`, `PlayStore-Google`, `Amazonbot`) that still fail hosting-ASN checks
    /// if spoofed from unrelated third-party clouds without official CIDRs loaded.
    pub fn is_catalogued_browser_embedding_bot(&self) -> bool {
        if self.is_declared_compatible_bot() {
            return true;
        }
        let Some(bot) = self.claimed_bot else {
            return false;
        };
        if self.has_explicit_headless_marker || self.forged_browser_ua_typo.is_some() {
            return false;
        }
        matches!(
            bot.family,
            "applebot"
                | "applebot-extended"
                | "storebot-google"
                | "bingpreview"
                | "mediapartners-google"
                | "playstore-google"
                | "amazonbot"
        )
    }

    pub fn claims_browser_for_hosting_check(&self) -> bool {
        if self.is_declared_compatible_bot() {
            return false;
        }
        self.is_browser_ua
            || self.forged_browser_ua_typo.is_some()
            || (self.claims_browser_product
                && (self.claimed_bot.is_some() || self.ua_identity.is_some()))
    }
}

fn is_declared_compatible_bot_parts_precomputed(
    ua: &str,
    claimed_bot: Option<&'static BotDefinition>,
    ua_identity: Option<&str>,
    has_explicit_headless_marker: bool,
    is_scraper: bool,
    has_forged_typo: bool,
) -> bool {
    if has_explicit_headless_marker || is_scraper || has_forged_typo {
        return false;
    }
    if contains_ascii_ignore_case(ua, b"compatible;")
        && (claimed_bot.is_some() || ua_identity.is_some())
    {
        return true;
    }
    let Some(bot) = claimed_bot else {
        return false;
    };
    matches!(
        bot.family,
        "chrome-lighthouse"
            | "datadog"
            | "gtmetrix"
            | "webpagetest"
            | "cloudflare-observatory"
            | "ghost-inspector"
            | "onetrust"
            | "silktide"
            | "cookiehub-verify"
            | "taginspector"
            | "foregenix"
            | "testlocally"
            | "statuscake"
            | "pingdom"
            | "manus-user"
            | "securityheaders"
            | "hardenize"
            | "sindup"
            | "dlc-checker"
    )
}

/// Normalize HTTP header names to ASCII lowercase once.
pub fn normalize_headers(headers: &HashMap<String, String>) -> HashMap<String, String> {
    let mut norm = HashMap::with_capacity(headers.len());
    for (k, v) in headers {
        norm.insert(k.to_ascii_lowercase(), v.clone());
    }
    norm
}

/// Resolve client IP from explicit input or trusted edge headers (auto-detecting provider).
pub fn resolve_client_ip(
    explicit_ip: Option<&str>,
    norm_headers: &HashMap<String, String>,
    trust_edge_headers: bool,
) -> Option<IpAddr> {
    resolve_client_ip_with_provider(explicit_ip, norm_headers, trust_edge_headers, None)
}

/// Resolve client IP from explicit input or trusted edge headers, honoring an optional
/// explicit [`EdgeProvider`] so rival CDN markers cannot spoof or neutralize IP extraction.
pub fn resolve_client_ip_with_provider(
    explicit_ip: Option<&str>,
    norm_headers: &HashMap<String, String>,
    trust_edge_headers: bool,
    edge_provider: Option<EdgeProvider>,
) -> Option<IpAddr> {
    explicit_ip.and_then(parse_ip).or_else(|| {
        if trust_edge_headers {
            let has_cf_ray = has_non_empty_header(norm_headers, "cf-ray");
            let has_non_cf_cdn = has_non_empty_header(norm_headers, "x-amz-cf-id")
                || has_non_empty_header(norm_headers, "x-vercel-id");
            let has_xff = has_non_empty_header(norm_headers, "x-forwarded-for");
            // Never allow a forged CF-Ray behind CloudFront/Vercel, nor forged CF-Connecting-IP
            // ahead of X-Forwarded-For on Nginx/Envoy/ALB proxies lacking CF-Ray.
            let trust_cf_header = match edge_provider {
                Some(EdgeProvider::Cloudflare) => true,
                Some(EdgeProvider::CloudFront | EdgeProvider::Vercel | EdgeProvider::Custom) => {
                    false
                }
                None => !has_non_cf_cdn && (has_cf_ray || !has_xff),
            };
            extract_client_ip_with_proxies(
                |k| norm_headers.get(k).map(String::as_str),
                &[],
                trust_cf_header,
            )
        } else {
            None
        }
    })
}

pub fn is_in_app_webview_ua(ua: &str) -> bool {
    ua.contains("; wv)")
        || ua.contains("; wv;")
        || (ua.contains("Android") && ua.contains("Version/4.0") && ua.contains("Chrome/"))
        || ua.contains("WindowsWechat")
        || ua.contains("XWEB/")
        || ua.contains("MicroMessenger/")
        || ua.contains("FBAN")
        || ua.contains("FBAV")
        || ua.contains("FB_IAB")
        || ua.contains("Instagram")
        || ua.contains("LinkedInApp")
        || ua.contains("BytedanceWebview")
        || ua.contains("Line/")
        || ua.contains("NAVER(inapp")
        || ua.contains("AirWatch Browser")
}

/// True when a `Mozilla/5.0` or `Opera/` User-Agent carries a structurally complete browser
/// signature (a trailing space after `Mozilla/5.0` or `Opera/`, a balanced `(...)` platform
/// comment, and a real browser rendering engine or product token). Rejects bare scanner stubs
/// such as `"Mozilla/5.0"`, `"Mozilla/5.0 (compatible)"`, `"Mozilla/5.0 (X11; Linux x86_64)"`,
/// `"Mozilla/5.00 (Nikto/...)"`, and `"Mozilla/5.0libwww-perl/..."` with 0% FP on real browsers.
pub fn has_real_browser_signature(ua: &str) -> bool {
    let is_opera_legacy = ua.starts_with("Opera/");
    if !ua.starts_with("Mozilla/5.0 ") && !is_opera_legacy {
        return false;
    }
    let Some(open) = ua.find('(') else {
        return false;
    };
    let Some(close) = ua[open + 1..].find(')') else {
        return false;
    };
    if close == 0 {
        return false;
    }
    if is_opera_legacy {
        return ua.contains("Presto/") || ua.contains("Opera Mini/");
    }
    const BROWSER_SIGNATURES: [&str; 20] = [
        "Chrome/",
        "Firefox/",
        "Safari/",
        "Gecko/",
        "like Gecko",
        "KHTML/",
        "Trident/",
        "Presto/",
        "Version/",
        "Opera",
        "OPR/",
        "Edg/",
        "CriOS/",
        "FxiOS/",
        "UCWEB",
        "UCBrowser",
        "IBrowse",
        "Konqueror",
        "Mobile/",
        "Fireweb",
    ];
    BROWSER_SIGNATURES.iter().any(|tok| ua.contains(tok))
}

/// Detect impossible misspelled browser tokens inside browser-emulation User-Agent strings
/// (e.g. `Mozlila/5.0`, `SM-G892A Bulid/NRD90M`, `Moblie Safari/537.36`).
///
/// Requires a `Mozilla/` or `Mozlila/` prefix and an RFC 9110 leading token boundary so
/// standalone custom HTTP clients (`Safrai/1.0`, `MyBulid/1.0`), URL paths
/// (`+https://example.com/bulid/bot`), and hyphenated compound tokens (`x-chorme/1.0`)
/// never false-positive.
pub fn detect_forged_browser_ua_typo(ua: &str) -> Option<&'static str> {
    const FORGED_TOKENS: [&str; 10] = [
        "mozlila/",
        "bulid/",
        "moblie ",
        "safrai/",
        "chorme/",
        "fireofx/",
        "applewebkti/",
        "geckko/",
        "andorid ",
        "windwos ",
    ];
    let trimmed = ua.trim();
    let tb = trimmed.as_bytes();
    if tb.len() < 8
        || !(tb[..8].eq_ignore_ascii_case(b"mozilla/") || tb[..8].eq_ignore_ascii_case(b"mozlila/"))
    {
        return None;
    }
    for tok in FORGED_TOKENS {
        let nb = tok.as_bytes();
        let n = nb.len();
        if n > tb.len() {
            continue;
        }
        let first = nb[0];
        let limit = tb.len() - n;
        let mut idx = 0;
        while idx <= limit {
            if tb[idx].to_ascii_lowercase() == first
                && (idx == 0 || matches!(tb[idx - 1], b' ' | b'\t' | b'(' | b')' | b';'))
            {
                let mut ok = true;
                let mut j = 1;
                while j < n {
                    if tb[idx + j].to_ascii_lowercase() != nb[j] {
                        ok = false;
                        break;
                    }
                    j += 1;
                }
                if ok {
                    return Some(tok);
                }
            }
            idx += 1;
        }
    }
    None
}

fn has_mozilla_5_or_forged_prefix(ua: &str) -> bool {
    ua.starts_with("Mozilla/5.0") || detect_forged_browser_ua_typo(ua).is_some()
}

/// True iff `ua` looks like a genuine non-headless browser declaring neither a catalogued bot,
/// an uncatalogued bot identity, a scraper framework, an explicit headless marker, nor an
/// impossible forged-browser User-Agent typo.
/// Used to gate browser request-token issuance and verification so non-browser clients cannot
/// mint clean browser proofs.
pub fn is_browser_only_ua(ua: &str) -> bool {
    has_real_browser_signature(ua)
        && crate::taxonomy::match_bot_from_ua(ua).is_none()
        && crate::taxonomy::extract_ua_identity(ua).is_none()
        && !is_scraper_framework(ua)
        && !has_explicit_headless_marker(ua)
        && detect_forged_browser_ua_typo(ua).is_none()
}

/// Resolve ASN from explicit runtime-trusted input, authoritative local IP range table, or
/// CDN-matched trusted edge header hint.
///
/// Precedence:
/// 1. `explicit_asn` (programmatically supplied by trusted server runtime, e.g. `req.cf.asn`).
/// 2. Authoritative local `intelligence.asn_table.lookup(ip)` (cannot be spoofed by client headers).
/// 3. Edge header hints when `edge_trusted` is true, enforcing cross-CDN exclusivity so
///    `CloudFront-Viewer-ASN` is ignored on Cloudflare (`cf-ray` present) and `CF-IPASN` is
///    ignored on CloudFront (`x-amz-cf-id` present).
pub fn resolve_asn(
    explicit_asn: Option<u32>,
    headers: &HashMap<String, String>,
    ip: Option<IpAddr>,
    edge_trusted: bool,
    intelligence: &IntelligenceStore,
) -> Option<u32> {
    resolve_asn_for_provider(explicit_asn, headers, ip, edge_trusted, None, intelligence)
}

/// Resolve ASN with optional explicit [`EdgeProvider`] pinning so rival CDN header injection
/// cannot wipe out the real fronting CDN's authoritative ASN header.
pub fn resolve_asn_for_provider(
    explicit_asn: Option<u32>,
    headers: &HashMap<String, String>,
    ip: Option<IpAddr>,
    edge_trusted: bool,
    edge_provider: Option<EdgeProvider>,
    intelligence: &IntelligenceStore,
) -> Option<u32> {
    if let Some(a) = explicit_asn.filter(|&a| a > 0) {
        return Some(a);
    }
    if let Some(a) = ip
        .and_then(|addr| intelligence.asn_table.lookup(addr).map(|(a, _)| a))
        .filter(|&a| a > 0)
    {
        return Some(a);
    }
    if !edge_trusted {
        return None;
    }
    let parse_hdr = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&a| a > 0)
    };
    let has_cf_ray = has_non_empty_header(headers, "cf-ray");
    let has_cf_dist = has_non_empty_header(headers, "x-amz-cf-id");
    let has_vercel_id = has_non_empty_header(headers, "x-vercel-id");
    match edge_provider {
        Some(EdgeProvider::Cloudflare) => {
            if has_cf_ray {
                parse_hdr("cf-ipasn")
            } else {
                None
            }
        }
        Some(EdgeProvider::CloudFront) => {
            if has_cf_dist {
                parse_hdr("cloudfront-viewer-asn")
            } else {
                None
            }
        }
        Some(EdgeProvider::Vercel) => None,
        Some(EdgeProvider::Custom) => parse_hdr("x-underhook-asn"),
        None => match (has_cf_ray, has_cf_dist, has_vercel_id) {
            (true, false, false) => parse_hdr("cf-ipasn"),
            (false, true, false) => parse_hdr("cloudfront-viewer-asn"),
            // Only accept `x-underhook-asn` when no public CDN marker is present (custom edge
            // proxy / middleware that scrubbed untrusted `x-underhook-*` headers); public CDNs
            // (Cloudflare, CloudFront, Vercel) do not strip arbitrary client `X-Underhook-ASN`.
            (false, false, false) => parse_hdr("x-underhook-asn"),
            // Conflicting CDN markers or Vercel marker: fail closed so an attacker cannot inject
            // CF-IPASN, CloudFront-Viewer-ASN, or X-Underhook-ASN to forge a human-relay exemption.
            _ => None,
        },
    }
}

pub fn parse_version_after(haystack: &str, token: &str) -> Option<(u32, u32)> {
    let idx = haystack.find(token)?;
    let rest = &haystack[idx + token.len()..];
    let mut digits = rest.chars().take_while(|c| c.is_ascii_digit());
    let major_str: String = digits.by_ref().collect();
    let major: u32 = major_str.parse().ok()?;
    let after_major = &rest[major_str.len()..];
    let minor = if let Some(after_sep) = after_major
        .strip_prefix('.')
        .or_else(|| after_major.strip_prefix('_'))
    {
        let minor_str: String = after_sep
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        minor_str.parse().unwrap_or(0)
    } else {
        0
    };
    Some((major, minor))
}

/// True when the User-Agent claims a modern browser version that always sends `Sec-Fetch-*`
/// on HTTPS requests (Chrome >= 80, Firefox >= 90, Safari / iOS >= 16.4).
pub fn is_browser_sending_fetch_metadata(ua: &str) -> bool {
    if !has_mozilla_5_or_forged_prefix(ua) {
        return false;
    }
    if ua.contains("CriOS/") || ua.contains("FxiOS/") {
        if let Some((major, minor)) = parse_version_after(ua, "OS ") {
            return major > 16 || (major == 16 && minor >= 4);
        }
        return false;
    }
    if let Some((major, _)) = parse_version_after(ua, "Chrome/") {
        return major >= 80;
    }
    if let Some((major, _)) = parse_version_after(ua, "Firefox/") {
        return major >= 90;
    }
    if ua.contains("Safari/") && !ua.contains("Chrome/") && !ua.contains("Chromium/") {
        if let Some((major, minor)) = parse_version_after(ua, "Version/") {
            return major > 16 || (major == 16 && minor >= 4);
        }
        // Desktop macOS Safari always sends `Version/<major>.<minor> Safari/...`; a macOS
        // desktop Safari UA omitting `Version/` and `Sec-Fetch-*` is a synthetic scraper,
        // while iOS `Mobile/` apps (e.g. GSA/in-app browsers) legitimately omit `Version/`.
        if ua.contains("Macintosh") && !ua.contains("Mobile/") {
            return true;
        }
    }
    false
}

/// Extract the desktop/Android `Chrome/<major>` version from a `Mozilla/5.0` User-Agent
/// (excluding iOS WebKit wrappers `CriOS/` and `FxiOS/`).
pub fn extract_chrome_major(ua: &str) -> Option<u32> {
    if has_mozilla_5_or_forged_prefix(ua) && !ua.contains("CriOS/") && !ua.contains("FxiOS/") {
        parse_version_after(ua, "Chrome/").map(|(major, _)| major)
    } else {
        None
    }
}

/// True when a browser User-Agent advertises an ancient EOL non-Chrome browser engine
/// (Firefox < 115, Safari Version/ < 15, or Internet Explorer Trident/) that modern
/// scrapers reuse to dodge Chrome stale-version and `Sec-Fetch-*` checks.
pub fn is_ancient_eol_non_chrome_browser(ua: &str) -> Option<&'static str> {
    if !has_mozilla_5_or_forged_prefix(ua) {
        return None;
    }
    if ua.contains("Trident/") {
        return Some("Trident");
    }
    if let Some((major, _)) = parse_version_after(ua, "Firefox/")
        && (1..115).contains(&major)
    {
        return Some("Firefox<115");
    }
    if ua.contains("Safari/")
        && !ua.contains("Chrome/")
        && !ua.contains("Chromium/")
        && !ua.contains("CriOS/")
        && !ua.contains("FxiOS/")
        && let Some((major, _)) = parse_version_after(ua, "Version/")
        && (1..15).contains(&major)
    {
        return Some("Safari<15");
    }
    None
}

pub fn truncate_snippet(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

pub fn extract_host_from_referer(referer: &str) -> Option<&str> {
    let after_scheme = referer
        .strip_prefix("https://")
        .or_else(|| referer.strip_prefix("http://"))?;
    let host_port = after_scheme.split('/').next()?;
    let host = host_port.split('?').next()?;
    if host.is_empty() { None } else { Some(host) }
}

pub fn parse_ch_platform(raw: &str) -> &str {
    raw.trim().trim_matches('"')
}

pub fn expected_platform_from_ua(ua: &str) -> Option<&'static str> {
    if ua.contains("Android") {
        Some("Android")
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        Some("iOS")
    } else if ua.contains("Macintosh") {
        Some("macOS")
    } else if ua.contains("Windows") {
        Some("Windows")
    } else if ua.contains("CrOS") {
        Some("Chrome OS")
    } else if ua.contains("Linux") {
        Some("Linux")
    } else {
        None
    }
}

pub fn is_plain_http_request(headers: &HashMap<String, String>, trust_edge_headers: bool) -> bool {
    is_plain_http_request_for_provider(headers, trust_edge_headers, None)
}

fn default_true() -> bool {
    true
}

/// Resolve a provider-scoped trusted JA4 fingerprint from normalized request headers.
///
/// - `cf-ja4` is honored strictly for `EdgeProvider::Cloudflare` (requiring `cf-ray`) or
///   auto-detected Cloudflare (`cf-ray` present without rival CloudFront/Vercel markers).
/// - `x-ja4` is honored strictly for `EdgeProvider::Custom` or when no public CDN marker
///   (`cf-ray`, `x-amz-cf-id`, `x-vercel-id`) is present.
pub fn resolve_trusted_ja4(
    headers: &HashMap<String, String>,
    edge_trusted: bool,
    edge_provider: Option<EdgeProvider>,
) -> Option<String> {
    if !edge_trusted {
        return None;
    }
    let non_empty = |k: &str| {
        headers
            .get(k)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let has_cf_ray = has_non_empty_header(headers, "cf-ray");
    let has_cf_dist = has_non_empty_header(headers, "x-amz-cf-id");
    let has_vercel_id = has_non_empty_header(headers, "x-vercel-id");
    match edge_provider {
        Some(EdgeProvider::Cloudflare) => {
            if has_cf_ray {
                non_empty("cf-ja4")
            } else {
                None
            }
        }
        Some(EdgeProvider::CloudFront | EdgeProvider::Vercel) => None,
        Some(EdgeProvider::Custom) => non_empty("x-ja4"),
        None => match (has_cf_ray, has_cf_dist, has_vercel_id) {
            (true, false, false) => non_empty("cf-ja4"),
            (false, false, false) => non_empty("x-ja4"),
            _ => None,
        },
    }
}

/// Resolve a provider-scoped trusted HTTP/2 pseudo-header order (`x-underhook-h2-pseudo`).
///
/// Honored strictly on `EdgeProvider::Custom` or when no public CDN marker (`cf-ray`,
/// `x-amz-cf-id`, `x-vercel-id`) is present, since public CDNs do not strip arbitrary
/// client `X-Underhook-*` headers.
pub fn resolve_trusted_h2_pseudo_order(
    headers: &HashMap<String, String>,
    edge_trusted: bool,
    edge_provider: Option<EdgeProvider>,
) -> Option<String> {
    if !edge_trusted {
        return None;
    }
    let has_public_cdn = has_non_empty_header(headers, "cf-ray")
        || has_non_empty_header(headers, "x-amz-cf-id")
        || has_non_empty_header(headers, "x-vercel-id");
    let allowed = match edge_provider {
        Some(EdgeProvider::Custom) => true,
        Some(EdgeProvider::Cloudflare | EdgeProvider::CloudFront | EdgeProvider::Vercel) => false,
        None => !has_public_cdn,
    };
    if !allowed {
        return None;
    }
    headers
        .get("x-underhook-h2-pseudo")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// True when the actual wire transport is plaintext HTTP (including `http://localhost` /
/// `http://127.0.0.1` / `http://[::1]` with explicit `X-Forwarded-Proto: http`, `cf-visitor`
/// scheme `http`, or `explicit_is_plain_http = Some(true)` without trusted HTTPS termination).
/// Unlike [`is_plain_http_request_with_explicit`], this does NOT exempt localhost because
/// browsers only advertise `Accept-Encoding: br` over real TLS.
pub fn is_actual_plain_http_transport(
    headers: &HashMap<String, String>,
    trust_edge_headers: bool,
    edge_provider: Option<EdgeProvider>,
    explicit_is_plain_http: Option<bool>,
) -> bool {
    if has_trusted_plain_http_header(headers, trust_edge_headers, edge_provider) {
        return true;
    }
    if explicit_is_plain_http != Some(true) {
        return false;
    }
    !(trust_edge_headers && has_trusted_https_indicator(headers, edge_provider))
}

pub fn is_plain_http_request_with_explicit(
    headers: &HashMap<String, String>,
    trust_edge_headers: bool,
    edge_provider: Option<EdgeProvider>,
    explicit_is_plain_http: Option<bool>,
) -> bool {
    if is_plain_http_request_for_provider(headers, trust_edge_headers, edge_provider) {
        return true;
    }
    if explicit_is_plain_http != Some(true) {
        return false;
    }
    // If trusted edge/proxy headers explicitly certify HTTPS termination, do not treat a
    // plaintext internal upstream hop (e.g. proxy -> uvicorn http://) as plain HTTP.
    if trust_edge_headers && has_trusted_https_indicator(headers, edge_provider) {
        return false;
    }
    !is_localhost_host_header(headers)
}

fn has_trusted_https_indicator(
    headers: &HashMap<String, String>,
    edge_provider: Option<EdgeProvider>,
) -> bool {
    let has_cf_ray = has_non_empty_header(headers, "cf-ray");
    let has_non_cf_cdn = has_non_empty_header(headers, "x-amz-cf-id")
        || has_non_empty_header(headers, "x-vercel-id");
    let trust_cf_visitor = match edge_provider {
        Some(EdgeProvider::Cloudflare) => has_cf_ray,
        Some(EdgeProvider::CloudFront | EdgeProvider::Vercel | EdgeProvider::Custom) => false,
        None => has_cf_ray && !has_non_cf_cdn,
    };
    if trust_cf_visitor
        && headers.get("cf-visitor").is_some_and(|v| {
            let compact: String = v
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            compact.contains("\"scheme\":\"https\"")
        })
    {
        return true;
    }
    headers.get("x-forwarded-proto").is_some_and(|xfp| {
        xfp.rsplit(',')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("https"))
    })
}

fn is_localhost_host_header(headers: &HashMap<String, String>) -> bool {
    let host = headers
        .get("host")
        .map(|h| h.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let host_only = host
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| host.split(':').next().unwrap_or(""));
    matches!(host_only, "localhost" | "127.0.0.1" | "::1")
}

fn has_trusted_plain_http_header(
    headers: &HashMap<String, String>,
    trust_edge_headers: bool,
    edge_provider: Option<EdgeProvider>,
) -> bool {
    if !trust_edge_headers {
        return false;
    }
    let has_cf_ray = has_non_empty_header(headers, "cf-ray");
    let has_non_cf_cdn = has_non_empty_header(headers, "x-amz-cf-id")
        || has_non_empty_header(headers, "x-vercel-id");
    let trust_cf_visitor = match edge_provider {
        Some(EdgeProvider::Cloudflare) => has_cf_ray,
        Some(EdgeProvider::CloudFront | EdgeProvider::Vercel | EdgeProvider::Custom) => false,
        None => has_cf_ray && !has_non_cf_cdn,
    };
    let cf_visitor_scheme = if trust_cf_visitor {
        headers.get("cf-visitor").and_then(|v| {
            let compact: String = v
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            if compact.contains("\"scheme\":\"https\"") {
                Some("https")
            } else if compact.contains("\"scheme\":\"http\"") {
                Some("http")
            } else {
                None
            }
        })
    } else {
        None
    };
    if cf_visitor_scheme == Some("https") {
        // Cloudflare explicitly terminated HTTPS at the edge; never let a downstream
        // origin/proxy `x-forwarded-proto: http` downgrade it and disable Fetch Metadata checks.
        false
    } else if let Some(xfp) = headers.get("x-forwarded-proto") {
        // Read the rightmost hop appended by our trusted edge proxy (not attacker-controlled leftmost).
        xfp.rsplit(',')
            .next()
            .map(|s| s.trim().eq_ignore_ascii_case("http"))
            .unwrap_or(false)
    } else {
        cf_visitor_scheme == Some("http")
    }
}

pub fn is_plain_http_request_for_provider(
    headers: &HashMap<String, String>,
    trust_edge_headers: bool,
    edge_provider: Option<EdgeProvider>,
) -> bool {
    if !has_trusted_plain_http_header(headers, trust_edge_headers, edge_provider) {
        return false;
    }
    // Browsers still send Sec-Fetch-* on localhost / loopback (potentially trustworthy origins).
    !is_localhost_host_header(headers)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly percent-decode a URL pathname. Returns `None` on malformed `%` sequences,
/// NUL bytes (`%00`), or invalid UTF-8 so callers can fail closed.
pub fn percent_decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return None;
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn percent_decode_lenient(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// True when any slash-delimited segment of `path` is `..` or contains backslashes.
pub fn has_parent_traversal(path: &str) -> bool {
    if path.contains('\\') {
        return true;
    }
    path.split('/').any(|seg| seg == "..")
}

fn matches_path_prefix(pathname: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return pathname.starts_with('/');
    }
    if pathname == prefix {
        return true;
    }
    pathname
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn normalize_dot_segments(pathname: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for seg in pathname.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
        } else {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn normalize_prefix(raw_prefix: &str) -> Option<&str> {
    let trimmed = raw_prefix.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return None;
    }
    let prefix = if trimmed == "/" {
        "/"
    } else {
        trimmed.trim_end_matches('/')
    };
    if prefix.is_empty() {
        None
    } else {
        Some(prefix)
    }
}

/// Boundary-safe URL path prefix matching for policy rules:
/// - Strips query (`?`) and fragment (`#`) before matching.
/// - For allow/exemption rules (`fail_closed_on_traversal = true`), rejects any raw,
///   percent-encoded, or double-encoded `..` traversal or malformed `%` sequence and
///   requires BOTH raw and decoded pathnames to match `prefix` cleanly.
/// - For restrictive rules (`fail_closed_on_traversal = false`), also resolves dot-segments
///   on percent-decoded pathnames so `/%64ocs/1` or `/a/../docs/1` cannot
///   evade a `/docs/` challenge or throttle rule.
pub(crate) fn path_matches_policy_prefix(
    raw_path: &str,
    raw_prefix: &str,
    fail_closed_on_traversal: bool,
) -> bool {
    let Some(prefix) = normalize_prefix(raw_prefix) else {
        return false;
    };
    let pathname = raw_path.split(['?', '#']).next().unwrap_or("").trim();
    if !pathname.starts_with('/') {
        return false;
    }
    if prefix == "/" {
        if fail_closed_on_traversal {
            if has_parent_traversal(pathname) {
                return false;
            }
            let Some(decoded) = percent_decode_path(pathname) else {
                return false;
            };
            if has_parent_traversal(&decoded)
                || has_parent_traversal(&percent_decode_lenient(&decoded))
            {
                return false;
            }
        }
        return true;
    }

    if fail_closed_on_traversal {
        if has_parent_traversal(pathname) {
            return false;
        }
        let Some(decoded) = percent_decode_path(pathname) else {
            return false;
        };
        if has_parent_traversal(&decoded) || has_parent_traversal(&percent_decode_lenient(&decoded))
        {
            return false;
        }
        return matches_path_prefix(pathname, prefix) && matches_path_prefix(&decoded, prefix);
    }

    if matches_path_prefix(pathname, prefix) {
        return true;
    }
    let decoded_once = percent_decode_lenient(pathname);
    let canonical_once = normalize_dot_segments(&decoded_once);
    if matches_path_prefix(&decoded_once, prefix) || matches_path_prefix(&canonical_once, prefix) {
        return true;
    }
    let decoded_twice = percent_decode_lenient(&decoded_once);
    let canonical_twice = normalize_dot_segments(&decoded_twice);
    matches_path_prefix(&decoded_twice, prefix) || matches_path_prefix(&canonical_twice, prefix)
}

/// Boundary-safe check for configured MCP endpoint prefixes (e.g. `"/mcp"` matches
/// `"/mcp"`, `"/mcp/"`, and `"/mcp/tools"`, never `"/mcp-admin"`, `"/mcp/%2e%2e/search"`,
/// or malformed percent-encodings).
pub fn is_mcp_path(raw_path: &str, mcp_paths: &[String]) -> bool {
    if mcp_paths.is_empty() {
        return false;
    }
    mcp_paths
        .iter()
        .any(|raw_prefix| path_matches_policy_prefix(raw_path, raw_prefix, true))
}

#[cfg(test)]
mod hosting_bot_token_tests {
    use super::*;
    use crate::classify::{ClassifyContext, IntelligenceStore};
    use crate::taxonomy::is_assistant_or_link_preview_category;

    #[test]
    fn stealth_chrome_with_uncatalogued_bot_token_still_triggers_hosting_check() {
        let store = IntelligenceStore::default();
        let mut headers = HashMap::new();
        headers.insert(
            "user-agent".to_string(),
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 CustomBot/1.0 (+https://example.invalid/bot)".to_string(),
        );
        let ctx = ClassifyContext {
            headers: &headers,
            ip: Some("167.99.10.20".parse().unwrap()),
            explicit_asn: Some(14061),
            trust_edge_headers: false,
            require_edge_ray: false,
            edge_provider: None,
            extra_verified_bot_headers: &[],
            browser_signal_verified: false,
            browser_token_secret: None,
            browser_token_cookie_name: Some("__uh_rt"),
            web_bot_auth_agent: None,
            intelligence: &store,
            now_unix: 1_797_000_000,
            cloud_cidr_source: Some("digitalocean"),
            is_anonymizer: false,
            explicit_is_plain_http: None,
        };
        let facts = FactSnapshot::from_classify_context(
            &ctx,
            "GET",
            "/article",
            "page",
            false,
            1_797_000_000_000,
        );
        assert!(
            facts.claims_browser_for_hosting_check(),
            "Chrome UA appending an uncatalogued bot token/URL must still trigger hosting/L3 checks"
        );

        let mut pure_bot_headers = HashMap::new();
        pure_bot_headers.insert(
            "user-agent".to_string(),
            "Mozilla/5.0 (compatible; FinseoBot/1.0; +https://finseo.example/bot)".to_string(),
        );
        let pure_bot_ctx = ClassifyContext {
            headers: &pure_bot_headers,
            ..ctx
        };
        let pure_bot_facts = FactSnapshot::from_classify_context(
            &pure_bot_ctx,
            "GET",
            "/article",
            "page",
            false,
            1_797_000_000_000,
        );
        assert!(
            !pure_bot_facts.claims_browser_for_hosting_check(),
            "pure compatible-style self-declared bot without browser product tokens stays non-browser"
        );

        assert!(is_assistant_or_link_preview_category("AI Search"));
        assert!(is_assistant_or_link_preview_category("ai_search"));
        assert!(!is_assistant_or_link_preview_category("AI Crawler"));
    }

    #[test]
    fn detect_forged_browser_ua_typo_catches_all_tokens_and_avoids_false_positives() {
        let positives = [
            (
                "Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/60.0.3112.107 Moblie Safari/537.36",
                "mozlila/",
            ),
            (
                "  Mozlila/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
                "mozlila/",
            ),
            (
                "Mozilla/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/60.0.3112.107 Moblie Safari/537.36",
                "bulid/",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Moblie Safari/537.36",
                "moblie ",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safrai/605.1.15",
                "safrai/",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chorme/134.0.0.0 Safari/537.36",
                "chorme/",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Fireofx/134.0",
                "fireofx/",
            ),
            (
                "Mozilla/5.0 (Linux; Android 10)AppleWebKti/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
                "applewebkti/",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:134.0) Geckko/20100101 Firefox/134.0",
                "geckko/",
            ),
            (
                "Mozilla/5.0 (Linux; Andorid 14; Pixel 8) AppleWebKit/537.36 Chrome/134.0.0.0 Mobile Safari/537.36",
                "andorid ",
            ),
            (
                "Mozilla/5.0 (Windwos NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36",
                "windwos ",
            ),
            (
                "Mozilla/5.0 (Linux; Android 10)\tChorme/120.0.0.0 Safari/537.36",
                "chorme/",
            ),
            (
                "Mozilla/5.0 (compatible; https://example.com/bulid/x) SM-G892A Bulid/NRD90M",
                "bulid/",
            ),
        ];
        for (ua, expected) in positives {
            assert_eq!(
                detect_forged_browser_ua_typo(ua),
                Some(expected),
                "expected forged typo {expected} for UA: {ua}"
            );
            assert!(
                !is_browser_only_ua(ua),
                "forged-typo UA must never pass is_browser_only_ua: {ua}"
            );
        }

        let negatives = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240805.005) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Mobile Safari/537.36",
            "Safrai/1.0",
            "Geckko/2.0",
            "MyBulid/1.0",
            "Mozilla/5.0 (compatible; AcmeBot/1.0; +https://example.com/bulid/bot)",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 x-chorme/1.0 Safari/537.36",
        ];
        for ua in negatives {
            assert_eq!(
                detect_forged_browser_ua_typo(ua),
                None,
                "unexpected forged typo match for UA: {ua}"
            );
        }
    }

    #[test]
    fn has_mozilla_5_or_forged_prefix_enables_corroboration_on_forged_uas() {
        let mozlila_stale = "Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/60.0.3112.107 Moblie Safari/537.36";
        assert_eq!(extract_chrome_major(mozlila_stale), Some(60));

        let mozlila_modern = "Mozlila/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
        assert!(is_browser_sending_fetch_metadata(mozlila_modern));

        let mozlila_eol = "Mozlila/5.0 (Windows NT 6.1; rv:52.0) Gecko/20100101 Firefox/52.0";
        assert_eq!(
            is_ancient_eol_non_chrome_browser(mozlila_eol),
            Some("Firefox<115")
        );

        let padded_forged = "  Mozilla/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M) Chrome/60.0.3112.107 Moblie Safari/537.36";
        assert_eq!(extract_chrome_major(padded_forged), Some(60));

        // Non-forged leading-whitespace UAs keep exact legacy behavior.
        let padded_non_forged =
            "  Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36";
        assert_eq!(extract_chrome_major(padded_non_forged), None);
        assert!(!is_browser_sending_fetch_metadata(padded_non_forged));
    }

    #[test]
    fn provider_scoped_ja4_h2_pseudo_and_localhost_plain_http_transport() {
        // 1. cf-ja4 accepted only for Cloudflare (with cf-ray), rejected on CloudFront/Vercel/Custom.
        let cf_hdrs = HashMap::from([
            ("cf-ray".to_string(), "123-ZRH".to_string()),
            ("cf-ja4".to_string(), "t13d1516h2_a_b".to_string()),
            ("x-ja4".to_string(), "t13d1312h2_forged_c".to_string()),
            ("x-underhook-h2-pseudo".to_string(), "a,m,p,s".to_string()),
        ]);
        assert_eq!(
            resolve_trusted_ja4(&cf_hdrs, true, Some(EdgeProvider::Cloudflare)).as_deref(),
            Some("t13d1516h2_a_b")
        );
        assert_eq!(
            resolve_trusted_ja4(&cf_hdrs, true, None).as_deref(),
            Some("t13d1516h2_a_b")
        );
        assert_eq!(
            resolve_trusted_ja4(&cf_hdrs, true, Some(EdgeProvider::CloudFront)),
            None
        );
        assert_eq!(
            resolve_trusted_ja4(&cf_hdrs, true, Some(EdgeProvider::Vercel)),
            None
        );
        // x-underhook-h2-pseudo is ignored when public CDN markers are present.
        assert_eq!(
            resolve_trusted_h2_pseudo_order(&cf_hdrs, true, Some(EdgeProvider::Cloudflare)),
            None
        );
        assert_eq!(resolve_trusted_h2_pseudo_order(&cf_hdrs, true, None), None);

        // 2. x-ja4 and x-underhook-h2-pseudo accepted on Custom or no-CDN-marker proxy.
        let custom_hdrs = HashMap::from([
            ("x-ja4".to_string(), "t13d1312h2_custom_c".to_string()),
            ("x-underhook-h2-pseudo".to_string(), "a,m,p,s".to_string()),
        ]);
        assert_eq!(
            resolve_trusted_ja4(&custom_hdrs, true, Some(EdgeProvider::Custom)).as_deref(),
            Some("t13d1312h2_custom_c")
        );
        assert_eq!(
            resolve_trusted_ja4(&custom_hdrs, true, None).as_deref(),
            Some("t13d1312h2_custom_c")
        );
        assert_eq!(
            resolve_trusted_ja4(&custom_hdrs, true, Some(EdgeProvider::Cloudflare)),
            None
        );
        assert_eq!(
            resolve_trusted_h2_pseudo_order(&custom_hdrs, true, Some(EdgeProvider::Custom))
                .as_deref(),
            Some("a,m,p,s")
        );
        assert_eq!(
            resolve_trusted_h2_pseudo_order(&custom_hdrs, true, None).as_deref(),
            Some("a,m,p,s")
        );

        // 3. Explicit X-Forwarded-Proto: http / cf-visitor http returns plain HTTP even on localhost.
        for host in ["localhost:3000", "127.0.0.1:8080", "[::1]:8080"] {
            let h = HashMap::from([
                ("host".to_string(), host.to_string()),
                ("x-forwarded-proto".to_string(), "http".to_string()),
            ]);
            assert!(
                is_actual_plain_http_transport(&h, true, None, None),
                "expected plain HTTP transport on {host} with X-Forwarded-Proto: http"
            );
            assert!(
                !is_plain_http_request_with_explicit(&h, true, None, None),
                "Sec-Fetch-* localhost exemption must remain intact on {host}"
            );
        }
        let cf_http_local = HashMap::from([
            ("host".to_string(), "localhost:3000".to_string()),
            ("cf-ray".to_string(), "123-ZRH".to_string()),
            ("cf-visitor".to_string(), r#"{"scheme":"http"}"#.to_string()),
        ]);
        assert!(is_actual_plain_http_transport(
            &cf_http_local,
            true,
            Some(EdgeProvider::Cloudflare),
            None
        ));
    }
}

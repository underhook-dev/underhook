use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use underhook_core::ip::{CidrPrefix, extract_client_ip_with_proxies, parse_ip};
use underhook_core::presets::EdgeProvider;
use underhook_core::signal::verify_browser_signal_token;

use crate::config::GatewayConfig;

pub const UNDERHOOK_HEADER_PREFIX: &str = "x-underhook-";
pub const UNDERHOOK_DEBUG_KEY_HEADER: &str = "x-underhook-debug-key";

const UNTRUSTED_PROXY_OR_EDGE_HEADERS: &[&str] = &[
    "cf-connecting-ip",
    "x-forwarded-for",
    "x-real-ip",
    "true-client-ip",
    "cf-ipasn",
    "cloudfront-viewer-asn",
    "cf-ray",
    "x-amz-cf-id",
    "x-vercel-id",
    "cf-visitor",
    "cf-ja4",
    "x-ja4",
    "x-forwarded-proto",
    "cf-ipcountry",
    "x-vercel-ip-country",
    "cloudfront-viewer-country",
];

#[derive(Debug, Clone)]
pub struct NormalizedHeaders {
    /// Original multi-value headers with lowercased keys.
    pub multi: Vec<(String, String)>,
    /// Collapsed header map for `underhook-core` (`Cookie` joined with `"; "`, others `", "`).
    pub map: HashMap<String, String>,
    /// Exact client header names to strip from downstream request.
    pub strip_names: Vec<String>,
    /// Preserved raw headers (client proofs, signal header, trusted edge headers) for FastAPI recheck.
    pub preserved_for_recheck: Vec<(String, String)>,
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_debug_key_authorized(headers: &[(String, String)], configured: Option<&str>) -> bool {
    let Some(expected) = configured.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(UNDERHOOK_DEBUG_KEY_HEADER))
        .map(|(_, v)| v.trim())
        .is_some_and(|actual| constant_time_eq(actual, expected))
}

pub fn is_internal_proxy_hop(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || a == 127
                || (a == 169 && b == 254)
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_internal_proxy_hop(IpAddr::V4(mapped));
            }
            v6 == Ipv6Addr::LOCALHOST
                || v6 == Ipv6Addr::UNSPECIFIED
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Evaluate whether proxy/edge IP headers from `peer_ip` may be trusted:
/// - If `force_disable_proxy_headers` (non-empty `trusted_proxies` yielded zero valid CIDRs) -> `false`.
/// - If `effective_trust_proxy_headers == false` -> `false`.
/// - If `trusted_proxies` is non-empty -> `peer_ip` MUST match one of `trusted_proxies`.
/// - If `trusted_proxies` is empty and `peer_ip` is a public IP -> reject unless
///   `edge_provider.is_some() || !trusted_edge_headers.is_empty() || effective_trust_edge_headers`.
pub fn allow_proxy_headers(
    cfg: &GatewayConfig,
    trusted_proxies: &[CidrPrefix],
    force_disable_proxy_headers: bool,
    peer_ip: Option<IpAddr>,
) -> bool {
    if force_disable_proxy_headers {
        return false;
    }
    let effective_trust_edge = cfg.effective_trust_edge_headers();
    let effective_trust_proxy = cfg
        .proxy
        .trust_proxy_headers
        .unwrap_or(effective_trust_edge || !trusted_proxies.is_empty());
    if !effective_trust_proxy {
        return false;
    }
    if !trusted_proxies.is_empty() {
        return peer_ip.is_some_and(|ip| trusted_proxies.iter().any(|p| p.contains(ip)));
    }
    if let Some(ip) = peer_ip
        && !is_internal_proxy_hop(ip)
    {
        return cfg.proxy.edge_provider.is_some()
            || !cfg.proxy.trusted_edge_headers.is_empty()
            || effective_trust_edge;
    }
    true
}

fn is_rival_cdn_header(lower_name: &str, provider: EdgeProvider) -> bool {
    match provider {
        EdgeProvider::Cloudflare => matches!(
            lower_name,
            "x-amz-cf-id"
                | "cloudfront-viewer-asn"
                | "cloudfront-viewer-country"
                | "x-vercel-id"
                | "x-vercel-ip-country"
                | "x-ja4"
        ),
        EdgeProvider::CloudFront => matches!(
            lower_name,
            "cf-ray"
                | "cf-connecting-ip"
                | "cf-ipasn"
                | "cf-ipcountry"
                | "cf-visitor"
                | "cf-ja4"
                | "x-ja4"
                | "x-vercel-id"
                | "x-vercel-ip-country"
        ),
        EdgeProvider::Vercel => matches!(
            lower_name,
            "cf-ray"
                | "cf-connecting-ip"
                | "cf-ipasn"
                | "cf-ipcountry"
                | "cf-visitor"
                | "cf-ja4"
                | "x-ja4"
                | "x-amz-cf-id"
                | "cloudfront-viewer-asn"
                | "cloudfront-viewer-country"
        ),
        EdgeProvider::Custom => matches!(
            lower_name,
            "cf-ray"
                | "cf-connecting-ip"
                | "cf-ipasn"
                | "cf-ipcountry"
                | "cf-visitor"
                | "cf-ja4"
                | "x-amz-cf-id"
                | "cloudfront-viewer-asn"
                | "cloudfront-viewer-country"
                | "x-vercel-id"
                | "x-vercel-ip-country"
        ),
    }
}

/// Scrub incoming headers, preserve multi-value cookies/XFF, apply proxy/edge/CF-IPASN trust,
/// and return exact header names for host request stripping and FastAPI recheck preservation.
pub fn scrub_and_normalize_headers(
    cfg: &GatewayConfig,
    raw_headers: &[(String, String)],
    allow_proxy: bool,
    fallback_host: Option<&str>,
) -> NormalizedHeaders {
    let mut trusted_edge_set: HashSet<String> = cfg
        .proxy
        .trusted_edge_headers
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    for h in &cfg.proxy.extra_verified_bot_headers {
        let lower = h.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            trusted_edge_set.insert(lower);
        }
    }
    let signal_header = cfg.response.signal_header_name.trim().to_ascii_lowercase();

    let mut multi: Vec<(String, String)> = Vec::with_capacity(raw_headers.len());
    let mut map: HashMap<String, String> = HashMap::with_capacity(raw_headers.len());
    let mut strip_names: Vec<String> = Vec::new();
    let mut seen_strip: HashSet<String> = HashSet::new();
    let mut preserved_for_recheck: Vec<(String, String)> = Vec::new();

    for (raw_name, raw_val) in raw_headers {
        let lower = raw_name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        let is_client_proof =
            lower == "x-underhook-token" || lower == "x-underhook-pow" || lower == signal_header;
        let is_trusted_custom = allow_proxy && trusted_edge_set.contains(&lower);

        if lower == UNDERHOOK_DEBUG_KEY_HEADER
            || (lower.starts_with(UNDERHOOK_HEADER_PREFIX) && !is_trusted_custom)
        {
            if seen_strip.insert(lower.clone()) {
                strip_names.push(raw_name.clone());
            }
            if is_client_proof {
                preserved_for_recheck.push((lower.clone(), raw_val.clone()));
            } else {
                continue;
            }
        } else if is_trusted_custom {
            if seen_strip.insert(lower.clone()) {
                strip_names.push(raw_name.clone());
            }
            preserved_for_recheck.push((lower.clone(), raw_val.clone()));
        }

        if !allow_proxy
            && (UNTRUSTED_PROXY_OR_EDGE_HEADERS.contains(&lower.as_str())
                || cfg
                    .proxy
                    .extra_verified_bot_headers
                    .iter()
                    .any(|h| h.trim().eq_ignore_ascii_case(&lower)))
        {
            if seen_strip.insert(lower.clone()) {
                strip_names.push(raw_name.clone());
            }
            continue;
        }
        if !cfg.proxy.trust_cf_headers && (lower == "cf-connecting-ip" || lower == "true-client-ip")
        {
            continue;
        }
        if !cfg.proxy.trust_cf_ipasn && lower == "cf-ipasn" {
            continue;
        }
        if let Some(provider) = cfg.proxy.edge_provider
            && is_rival_cdn_header(&lower, provider)
            && !(lower == "x-ja4" && is_trusted_custom)
        {
            if lower == "x-ja4" && seen_strip.insert(lower.clone()) {
                strip_names.push(raw_name.clone());
            }
            continue;
        }

        if UNTRUSTED_PROXY_OR_EDGE_HEADERS.contains(&lower.as_str()) {
            preserved_for_recheck.push((lower.clone(), raw_val.clone()));
        }

        multi.push((lower.clone(), raw_val.clone()));
        let sep = if lower == "cookie" { "; " } else { ", " };
        map.entry(lower)
            .and_modify(|existing| {
                existing.push_str(sep);
                existing.push_str(raw_val);
            })
            .or_insert_with(|| raw_val.clone());
    }

    if !map.contains_key("host")
        && let Some(host) = fallback_host.map(str::trim).filter(|s| !s.is_empty())
    {
        map.insert("host".to_string(), host.to_string());
        multi.push(("host".to_string(), host.to_string()));
    }

    NormalizedHeaders {
        multi,
        map,
        strip_names,
        preserved_for_recheck,
    }
}

/// Resolve authoritative client IP honoring `overrides.client_ip`, `allow_proxy`,
/// `edge_provider`, `require_edge_ray`, `trusted_proxies`, and socket `peer_ip`.
pub fn resolve_trusted_client_ip(
    cfg: &GatewayConfig,
    trusted_proxies: &[CidrPrefix],
    norm: &NormalizedHeaders,
    override_client_ip: Option<&str>,
    peer_ip: Option<IpAddr>,
    allow_proxy: bool,
) -> Option<IpAddr> {
    if let Some(explicit) = override_client_ip.and_then(parse_ip) {
        return Some(explicit);
    }
    if !allow_proxy {
        return peer_ip;
    }
    let get_hdr = |name: &str| norm.map.get(name).map(String::as_str);
    let has_cf_ray = get_hdr("cf-ray").is_some_and(|v| !v.trim().is_empty());
    let has_non_cf_cdn = get_hdr("x-amz-cf-id").is_some_and(|v| !v.trim().is_empty())
        || get_hdr("x-vercel-id").is_some_and(|v| !v.trim().is_empty());
    let has_xff = get_hdr("x-forwarded-for").is_some_and(|v| !v.trim().is_empty());

    if cfg.proxy.edge_provider == Some(EdgeProvider::Cloudflare)
        && cfg.proxy.require_edge_ray
        && !has_cf_ray
    {
        if !trusted_proxies.is_empty()
            && let Some(ip) = extract_client_ip_with_proxies(get_hdr, trusted_proxies, false)
        {
            return Some(ip);
        }
        return peer_ip;
    }

    let trust_cf_header = match cfg.proxy.edge_provider {
        Some(EdgeProvider::Cloudflare) => {
            cfg.proxy.trust_cf_headers && (!cfg.proxy.require_edge_ray || has_cf_ray)
        }
        Some(EdgeProvider::CloudFront | EdgeProvider::Vercel | EdgeProvider::Custom) => false,
        None => cfg.proxy.trust_cf_headers && !has_non_cf_cdn && (has_cf_ray || !has_xff),
    };

    if trust_cf_header && let Some(cf_ip) = get_hdr("cf-connecting-ip").and_then(parse_ip) {
        return Some(cf_ip);
    }

    if !trusted_proxies.is_empty() {
        if let Some(ip) = extract_client_ip_with_proxies(get_hdr, trusted_proxies, trust_cf_header)
        {
            return Some(ip);
        }
    } else if let Some(xff) = get_hdr("x-forwarded-for") {
        // Rightmost non-internal hop (or leftmost if all internal) matches standard reverse-proxy hygiene.
        let hops: Vec<IpAddr> = xff.split(',').filter_map(parse_ip).collect();
        if let Some(ip) = hops.iter().rev().find(|ip| !is_internal_proxy_hop(**ip)) {
            return Some(*ip);
        }
        if let Some(first) = hops.first() {
            return Some(*first);
        }
    }
    if let Some(real_ip) = get_hdr("x-real-ip").and_then(parse_ip) {
        return Some(real_ip);
    }
    if trust_cf_header && let Some(true_ip) = get_hdr("true-client-ip").and_then(parse_ip) {
        return Some(true_ip);
    }
    peer_ip
}

/// Detect effective HTTPS status for `Secure` cookies and scheme downgrade protection.
/// Proxy headers (`CF-Visitor`, `X-Forwarded-Proto`) are honored ONLY when `allow_proxy` is `true`.
pub fn detect_effective_https(
    is_tls: Option<bool>,
    norm: &NormalizedHeaders,
    allow_proxy: bool,
) -> bool {
    if is_tls == Some(true) {
        return true;
    }
    if !allow_proxy {
        return false;
    }
    if norm.map.get("cf-ray").is_some_and(|v| !v.trim().is_empty())
        && let Some(visitor) = norm.map.get("cf-visitor")
    {
        let compact: String = visitor
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if compact.contains("\"scheme\":\"https\"") {
            return true;
        }
    }
    norm.map
        .get("x-forwarded-proto")
        .and_then(|v| v.rsplit(',').next())
        .map(str::trim)
        .is_some_and(|p| p.eq_ignore_ascii_case("https"))
}

/// Extract CDN `(country, ja4)` only when backed by an authoritative CDN marker.
pub fn extract_cdn_telemetry_headers(
    norm: &NormalizedHeaders,
    edge_provider: Option<EdgeProvider>,
) -> (Option<String>, Option<String>) {
    let non_empty = |k: &str| {
        norm.map
            .get(k)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let has_cf = non_empty("cf-ray").is_some();
    let has_vercel = non_empty("x-vercel-id").is_some();
    let has_cf_front = non_empty("x-amz-cf-id").is_some();
    match edge_provider {
        Some(EdgeProvider::Cloudflare) => {
            if has_cf {
                (non_empty("cf-ipcountry"), non_empty("cf-ja4"))
            } else {
                (None, None)
            }
        }
        Some(EdgeProvider::Vercel) => {
            if has_vercel {
                (non_empty("x-vercel-ip-country"), None)
            } else {
                (None, None)
            }
        }
        Some(EdgeProvider::CloudFront) => {
            if has_cf_front {
                (non_empty("cloudfront-viewer-country"), None)
            } else {
                (None, None)
            }
        }
        Some(EdgeProvider::Custom) => (None, None),
        None => {
            if has_cf && !has_vercel && !has_cf_front {
                (non_empty("cf-ipcountry"), non_empty("cf-ja4"))
            } else if has_vercel && !has_cf && !has_cf_front {
                (non_empty("x-vercel-ip-country"), None)
            } else if has_cf_front && !has_cf && !has_vercel {
                (non_empty("cloudfront-viewer-country"), None)
            } else {
                (None, None)
            }
        }
    }
}

/// Format UTC `YYYY-MM-DD` from Unix milliseconds without external date crate (Howard Hinnant algorithm).
fn utc_day_from_ms(now_ms: i64) -> String {
    let days = now_ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Verify optional HMAC-signed browser signal header/cookie (`signal_secret`).
pub fn check_browser_signal_verified(
    cfg: &GatewayConfig,
    norm: &NormalizedHeaders,
    client_ip: Option<&str>,
    now_ms: i64,
) -> bool {
    let Some(secret) = cfg
        .response
        .signal_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let Some(net_bucket) = client_ip
        .and_then(parse_ip)
        .map(underhook_core::ip::network_bucket)
    else {
        return false;
    };
    let utc_day = utc_day_from_ms(now_ms);
    let ua = norm.map.get("user-agent").map(String::as_str).unwrap_or("");
    let hdr_name = cfg.response.signal_header_name.trim().to_ascii_lowercase();
    if let Some(tok) = norm.map.get(&hdr_name).map(String::as_str)
        && verify_browser_signal_token(secret.as_bytes(), &utc_day, &net_bucket, ua, tok.trim())
    {
        return true;
    }
    let cookie_name = cfg.response.signal_cookie_name.trim();
    if !cookie_name.is_empty()
        && let Some(cookie_hdr) = norm.map.get("cookie")
    {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == cookie_name
                && verify_browser_signal_token(
                    secret.as_bytes(),
                    &utc_day,
                    &net_bucket,
                    ua,
                    v.trim(),
                )
            {
                return true;
            }
        }
    }
    false
}

pub fn format_ipv4_or_v6(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                Ipv4Addr::from(v4.octets()).to_string()
            } else {
                v6.to_string()
            }
        }
        IpAddr::V4(v4) => v4.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x_ja4_is_stripped_when_untrusted_or_on_public_cdns_and_allowed_on_custom_or_explicit_trust()
    {
        let raw = vec![
            ("X-JA4".to_string(), "t13d1312h2_spoofed_1".to_string()),
            ("CF-Ray".to_string(), "123-ZRH".to_string()),
            ("CF-JA4".to_string(), "t13d1516h2_real_2".to_string()),
        ];

        // 1. Untrusted proxy (!allow_proxy): both x-ja4 and cf-ja4 stripped.
        let cfg = GatewayConfig::default();
        let norm_untrusted = scrub_and_normalize_headers(&cfg, &raw, false, None);
        assert!(!norm_untrusted.map.contains_key("x-ja4"));
        assert!(!norm_untrusted.map.contains_key("cf-ja4"));
        assert!(
            norm_untrusted
                .strip_names
                .iter()
                .any(|h| h.eq_ignore_ascii_case("x-ja4"))
        );

        // 2. Cloudflare / CloudFront / Vercel: x-ja4 stripped unless explicitly in trusted_edge_headers.
        for provider in [
            EdgeProvider::Cloudflare,
            EdgeProvider::CloudFront,
            EdgeProvider::Vercel,
        ] {
            let mut p_cfg = GatewayConfig::default();
            p_cfg.proxy.edge_provider = Some(provider);
            let norm = scrub_and_normalize_headers(&p_cfg, &raw, true, None);
            assert!(
                !norm.map.contains_key("x-ja4"),
                "x-ja4 must be stripped on {provider:?}"
            );
        }

        // 3. Custom edge provider: x-ja4 preserved (and cf-ja4 stripped as rival CDN).
        let mut custom_cfg = GatewayConfig::default();
        custom_cfg.proxy.edge_provider = Some(EdgeProvider::Custom);
        let norm_custom = scrub_and_normalize_headers(&custom_cfg, &raw, true, None);
        assert_eq!(
            norm_custom.map.get("x-ja4").map(String::as_str),
            Some("t13d1312h2_spoofed_1")
        );
        assert!(!norm_custom.map.contains_key("cf-ja4"));

        // 4. Explicit trusted_edge_headers opt-in allows x-ja4 even on Cloudflare.
        let mut explicit_cfg = GatewayConfig::default();
        explicit_cfg.proxy.edge_provider = Some(EdgeProvider::Cloudflare);
        explicit_cfg.proxy.trusted_edge_headers = vec!["x-ja4".to_string()];
        let norm_explicit = scrub_and_normalize_headers(&explicit_cfg, &raw, true, None);
        assert_eq!(
            norm_explicit.map.get("x-ja4").map(String::as_str),
            Some("t13d1312h2_spoofed_1")
        );
    }
}

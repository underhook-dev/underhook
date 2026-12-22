use sha2::{Digest, Sha256};
use underhook_core::Decision;
use underhook_core::classify::{
    BotVerification, ClientKind, EvidenceKind, SDK_BENIGN_ROUTINE_REASONS, has_clean_l3_evidence,
};
use underhook_core::facts::is_mcp_path;
use underhook_core::ip::{network_bucket, parse_ip};
use underhook_core::pow::{difficulty_for_risk, issue_pow_challenge};
use underhook_core::presets::{Conclusion, Mode};
use underhook_core::taxonomy::TrafficCategory;

use crate::config::{BlockedFormat, GatewayConfig, MAX_ROUTINE_ALLOW_SAMPLE_RATE, PrivacyMode};
use crate::first_party::{build_clear_cookie_header, derive_hex_16, normalized_base_path};
use crate::proxy::{NormalizedHeaders, extract_cdn_telemetry_headers};
use crate::types::{HttpAction, RawHttpRequest, RespondKind, TelemetryEvent, TelemetryFingerprint};

pub const DEFAULT_INTERSTITIAL_CSP: &str = "default-src 'self'; script-src 'self'";
pub const DEFAULT_POW_INTERSTITIAL_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; worker-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

pub fn hash_user_agent_short(ua: &str) -> Option<String> {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return None;
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

pub fn has_browser_token_in_headers(norm: &NormalizedHeaders, cookie_name: &str) -> bool {
    if norm
        .map
        .get("x-underhook-token")
        .is_some_and(|v| !v.trim().is_empty())
    {
        return true;
    }
    if let Some(cookie_hdr) = norm.map.get("cookie") {
        let target = cookie_name.trim();
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == target
                && !v.trim().is_empty()
            {
                return true;
            }
        }
    }
    false
}

pub fn wants_html_navigation(method: &str, norm: &NormalizedHeaders) -> bool {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    if let Some(mode) = norm.map.get("sec-fetch-mode") {
        let m = mode.trim().to_ascii_lowercase();
        if m == "cors" || m == "no-cors" || m == "websocket" {
            return false;
        }
    }
    if let Some(dest) = norm.map.get("sec-fetch-dest") {
        let d = dest.trim().to_ascii_lowercase();
        if !d.is_empty() && d != "document" && d != "iframe" && d != "empty" {
            return false;
        }
    }
    norm.map
        .get("accept")
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/html"))
}

fn is_recoverable_invalid_browser_token(decision: &Decision) -> bool {
    let invalid: Vec<&str> = decision
        .evidence
        .iter()
        .filter(|e| e.code == "invalid_browser_token")
        .map(|e| e.observed.as_str())
        .collect();
    !invalid.is_empty()
        && invalid
            .iter()
            .all(|obs| matches!(*obs, "expired" | "net_bucket_mismatch" | "ua_mismatch"))
}

pub fn is_pre_html_l3_candidate(
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: &Decision,
) -> bool {
    let has_code = |code: &str| {
        decision.reasons.iter().any(|r| r == code)
            || decision.evidence.iter().any(|e| e.code == code)
    };
    if has_code("authenticated_exempt")
        && decision.allowed
        && decision.enforced_conclusion == Conclusion::Allow
    {
        return false;
    }
    if has_code("policy_remote_bot_allow")
        && decision.shadow_policy_conclusion.is_none()
        && matches!(
            decision.bot_verification,
            BotVerification::VerifiedWba | BotVerification::VerifiedOfficialIp
        )
        && decision.allowed
        && decision.enforced_conclusion == Conclusion::Allow
    {
        return false;
    }
    let host_policy_is_l3 = decision.evidence.iter().any(|e| {
        e.code == "policy_remote_bot_challenge" && e.expected == "host policy action ChallengeL3"
    });
    if decision.conclusion == Conclusion::Challenge
        && has_code("policy_remote_bot_challenge")
        && !host_policy_is_l3
    {
        return false;
    }
    if !matches!(
        decision.conclusion,
        Conclusion::Allow | Conclusion::Challenge
    ) {
        return false;
    }
    if req.overrides.allow_interstitial == Some(false) || !wants_html_navigation(&req.method, norm)
    {
        return false;
    }
    if decision.bot_verification == BotVerification::SpoofedImposter {
        return false;
    }
    let policy_is_l3 = host_policy_is_l3
        || req
            .overrides
            .policy_action
            .as_deref()
            .is_some_and(|a| a == "challenge_l3");
    let is_untrusted_network = matches!(
        decision.client_kind,
        ClientKind::HostingScraper | ClientKind::ProxySeller
    );
    let is_l3 = is_untrusted_network
        || (policy_is_l3 && decision.client_kind == ClientKind::BrowserUnverified);
    if !is_l3 {
        return false;
    }
    let has_valid_token = if is_untrusted_network {
        decision.client_kind == ClientKind::BrowserVerified
            || decision
                .evidence
                .iter()
                .any(|e| e.code == "valid_browser_token" && e.kind == EvidenceKind::Protective)
    } else {
        decision.client_kind == ClientKind::BrowserVerified
            || decision.evidence.iter().any(|e| {
                e.code == "valid_browser_token"
                    && matches!(e.kind, EvidenceKind::Protective | EvidenceKind::Context)
            })
    };
    !has_valid_token
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowL3Outcome {
    WouldChallenge,
    WouldDeny,
}

pub fn evaluate_shadow_pre_html_l3_gate(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: &Decision,
) -> Option<ShadowL3Outcome> {
    if !is_pre_html_l3_candidate(req, norm, decision) {
        return None;
    }
    let presented = has_browser_token_in_headers(norm, &cfg.first_party.cookie_name);
    let recoverable = presented && is_recoverable_invalid_browser_token(decision);
    if presented && !recoverable {
        let sensor_configured = cfg.first_party.serve_endpoints
            || cfg
                .first_party
                .secret
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| s.len() >= 16);
        return if sensor_configured {
            Some(ShadowL3Outcome::WouldDeny)
        } else {
            None
        };
    }
    Some(ShadowL3Outcome::WouldChallenge)
}

pub fn would_trigger_pre_html_l3_gate(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: &Decision,
) -> bool {
    evaluate_shadow_pre_html_l3_gate(cfg, req, norm, decision).is_some()
}

pub fn build_public_response_headers(
    decision: &Decision,
    ref_id: &str,
    debug_authorized: bool,
    stamp_ref: bool,
) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    if stamp_ref || debug_authorized || !decision.allowed {
        headers.push(("X-Underhook-Ref".to_string(), ref_id.to_string()));
    }
    if debug_authorized {
        for (k, v) in &decision.enrichment_headers {
            headers.push((k.clone(), v.clone()));
        }
    }
    headers
}

fn is_ephemeral_or_sensitive_header(name_lower: &str) -> bool {
    name_lower.starts_with("cf-")
        || name_lower.starts_with("x-forwarded-")
        || name_lower.starts_with("x-real-ip")
        || name_lower.starts_with("x-underhook-")
        || matches!(
            name_lower,
            "cookie"
                | "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "traceparent"
                | "tracestate"
                | "if-none-match"
                | "if-modified-since"
                | "referer"
                | "content-length"
                | "host"
        )
}

fn sanitize_fp_value(raw: &str, max_len: usize) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && c.is_ascii())
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn extract_primary_lang(raw: &str) -> Option<String> {
    let first = raw.split(',').next()?.split(';').next()?.trim();
    sanitize_fp_value(first, 8).map(|s| s.to_ascii_lowercase())
}

fn is_ephemeral_wire_order_header(name_lower: &str) -> bool {
    name_lower.starts_with("x-underhook-")
        || name_lower.starts_with("x-forwarded-")
        || name_lower.starts_with("cf-")
        || matches!(
            name_lower,
            "cookie"
                | "referer"
                | "if-none-match"
                | "if-modified-since"
                | "if-match"
                | "if-range"
                | "cache-control"
                | "pragma"
                | "sec-fetch-user"
                | "upgrade-insecure-requests"
                | "priority"
                | "content-length"
                | "content-type"
                | "origin"
                | "authorization"
                | "range"
                | "purpose"
                | "sec-purpose"
                | "x-real-ip"
                | "x-ja4"
        )
}

/// Compute a stable wire header-order hash over ONLY the deterministic structural header
/// sequence (filtering out ephemeral per-request headers like `cookie`, `referer`, cache
/// validators, `priority`, and proxy/edge headers) so normal human navigation across pageviews
/// never false-positives `wire_header_order_drift`.
pub(crate) fn compute_stable_wire_header_order_hash(
    headers: &[(String, String)],
) -> Option<String> {
    let ordered: Vec<String> = headers
        .iter()
        .map(|(k, _)| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && !is_ephemeral_wire_order_header(k))
        .collect();
    if ordered.is_empty() {
        None
    } else {
        hash_user_agent_short(&ordered.join(","))
    }
}

pub fn build_telemetry_fingerprint(
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
) -> Option<TelemetryFingerprint> {
    let mut stable_names: Vec<String> = req
        .headers
        .iter()
        .map(|(k, _)| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && !is_ephemeral_or_sensitive_header(k))
        .collect();
    stable_names.sort();
    stable_names.dedup();
    let header_set_hash = if stable_names.is_empty() {
        None
    } else {
        hash_user_agent_short(&stable_names.join(","))
    };

    let wire_header_order_hash = if req.wire_header_order_preserved && !req.headers.is_empty() {
        compute_stable_wire_header_order_hash(&req.headers)
    } else {
        None
    };

    let get_hdr = |name: &str, max_len: usize| -> Option<String> {
        norm.map
            .get(name)
            .and_then(|v| sanitize_fp_value(v, max_len))
    };
    let rt_opt = |v: &Option<String>| v.as_deref().and_then(|s| sanitize_fp_value(s, 64));

    let fp = TelemetryFingerprint {
        header_set_hash,
        wire_header_order_hash,
        http_protocol: rt_opt(&req.runtime.http_protocol),
        ssl_protocol: rt_opt(&req.runtime.ssl_protocol),
        tls_cipher: rt_opt(&req.runtime.tls_cipher),
        tcp_rtt_bucket: rt_opt(&req.runtime.tcp_rtt_bucket),
        cf_colo: rt_opt(&req.runtime.cf_colo),
        accept: get_hdr("accept", 64),
        accept_encoding: get_hdr("accept-encoding", 64),
        accept_lang: norm
            .map
            .get("accept-language")
            .and_then(|v| extract_primary_lang(v)),
        // Strictly low-entropy Client Hints only; omit full-version-list, model, arch, platform-version.
        sec_ch_ua: get_hdr("sec-ch-ua", 96),
        sec_ch_ua_mobile: get_hdr("sec-ch-ua-mobile", 4),
        sec_ch_ua_platform: get_hdr("sec-ch-ua-platform", 32),
        sec_fetch_site: get_hdr("sec-fetch-site", 32),
        sec_fetch_mode: get_hdr("sec-fetch-mode", 32),
        sec_fetch_dest: get_hdr("sec-fetch-dest", 32),
        priority: get_hdr("priority", 32),
    };
    let has_any = fp.header_set_hash.is_some()
        || fp.http_protocol.is_some()
        || fp.ssl_protocol.is_some()
        || fp.accept.is_some()
        || fp.sec_ch_ua.is_some();
    has_any.then_some(fp)
}

#[allow(clippy::too_many_arguments)]
pub fn build_telemetry_event(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: &Decision,
    tier: &str,
    path: &str,
    client_ip: Option<&str>,
    ref_id: &str,
    status: Option<u16>,
) -> TelemetryEvent {
    let (cdn_country, cdn_ja4) = extract_cdn_telemetry_headers(norm, cfg.proxy.edge_provider);
    let country = req.runtime.country.clone().or(cdn_country);
    let ja4 = req
        .runtime
        .ja4
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(cdn_ja4);
    let ua = norm
        .map
        .get("user-agent")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let ua_hash = ua.and_then(hash_user_agent_short);
    let emit_ip = match cfg.privacy_mode {
        PrivacyMode::Standard => client_ip.map(str::to_string),
        PrivacyMode::PrefixOnly => None,
    };
    let emit_ua = ua.map(str::to_string);
    let net_bucket = decision
        .network_bucket
        .clone()
        .or_else(|| client_ip.and_then(parse_ip).map(network_bucket));
    let host = norm.map.get("host").cloned().or_else(|| req.host.clone());
    let fp = build_telemetry_fingerprint(req, norm);

    TelemetryEvent {
        ts_ms: req.now_ms,
        source: "sdk".to_string(),
        ref_id: ref_id.to_string(),
        privacy_mode: cfg.privacy_mode,
        site: cfg.site.clone(),
        host,
        method: req.method.to_ascii_uppercase(),
        path: path.to_string(),
        tier: tier.to_string(),
        mode: decision.mode,
        conclusion: decision.conclusion,
        enforced_conclusion: decision.enforced_conclusion,
        client_kind: decision.client_kind.as_str().to_string(),
        traffic_category: decision.traffic_category.as_str().to_string(),
        bot_verification: decision.bot_verification.as_str().to_string(),
        wba_verified: decision.bot_verification == BotVerification::VerifiedWba,
        risk_score: decision.risk_score,
        confidence: decision.confidence,
        bot_name: decision.bot_name.clone(),
        bot_category: decision.bot_category.clone(),
        asn: decision.asn,
        country,
        ja4,
        client_ip: emit_ip,
        network_bucket: net_bucket,
        user_agent: emit_ua,
        ua_hash,
        reasons: decision.reasons.clone(),
        status,
        sample_rate: 1,
        fp,
    }
}

/// Returns `true` strictly when a forwarded request is an unflagged, routine clean human browser
/// allow eligible for deterministic 1-in-N telemetry sampling (zero security blindness).
#[allow(clippy::too_many_arguments)]
pub fn is_routine_clean_human_allow_sdk(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: &Decision,
    telemetry: &TelemetryEvent,
    eval_path: &str,
    resolved_ip: Option<&str>,
    malformed_route: bool,
    debug_authorized: bool,
    engine_has_loaded_intelligence: bool,
) -> bool {
    if debug_authorized || malformed_route {
        return false;
    }
    if req
        .overrides
        .policy_action
        .as_deref()
        .map(str::trim)
        .is_some_and(|a| !a.is_empty())
    {
        return false;
    }
    if would_trigger_pre_html_l3_gate(cfg, req, norm, decision) {
        return false;
    }
    if decision.shadow_policy_conclusion.is_some()
        || telemetry.conclusion != Conclusion::Allow
        || telemetry.enforced_conclusion != Conclusion::Allow
    {
        return false;
    }
    if decision.traffic_category != TrafficCategory::Human {
        return false;
    }
    match decision.client_kind {
        ClientKind::BrowserVerified => {
            if decision.risk_score != 0 {
                return false;
            }
        }
        ClientKind::BrowserUnverified => {
            if decision.risk_score > 10 {
                return false;
            }
            if !engine_has_loaded_intelligence
                || resolved_ip.is_none()
                || decision.asn == Some(396982)
            {
                return false;
            }
        }
        _ => return false,
    }
    if decision.bot_name.is_some() || decision.bot_verification != BotVerification::NotApplicable {
        return false;
    }
    if is_mcp_path(eval_path, &cfg.mcp_paths) {
        return false;
    }
    if cfg.sitemap_protection.is_enabled()
        && (underhook_core::sitemap::matches_sitemap_path(
            &req.raw_path_and_query,
            &cfg.sitemap_protection,
        ) || underhook_core::sitemap::matches_sitemap_path(eval_path, &cfg.sitemap_protection))
    {
        return false;
    }
    if decision.privacy_signals.iter().any(|s| {
        matches!(
            s.as_str(),
            "anonymizer_relay_exempt" | "tor_exit" | "tor_exit_node"
        )
    }) {
        return false;
    }
    if !telemetry
        .reasons
        .iter()
        .all(|r| SDK_BENIGN_ROUTINE_REASONS.contains(&r.as_str()))
    {
        return false;
    }
    has_clean_l3_evidence(&decision.evidence)
}

/// Deterministic uniform 1-in-N draw using domain-separated SHA-256 over host entropy (falling
/// back to request metadata when entropy is missing or all-zero).
pub fn should_sample_routine_telemetry(
    entropy_hex: &str,
    ref_id: &str,
    now_ms: i64,
    eval_path: &str,
    resolved_ip: Option<&str>,
    sample_rate: u16,
) -> bool {
    let rate = sample_rate.clamp(1, MAX_ROUTINE_ALLOW_SAMPLE_RATE);
    if rate <= 1 {
        return true;
    }
    let trimmed = entropy_hex.trim();
    let valid_entropy = trimmed.len() >= 16
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && trimmed.bytes().any(|b| b != b'0');
    let mut hasher = Sha256::new();
    hasher.update(b"uh-sample-v1\x1f");
    if valid_entropy {
        hasher.update(trimmed.as_bytes());
    } else {
        hasher.update(ref_id.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(now_ms.to_string().as_bytes());
        hasher.update(b"\x1f");
        hasher.update(eval_path.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(resolved_ip.unwrap_or("").as_bytes());
    }
    let digest = hasher.finalize();
    let draw = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    draw % u64::from(rate) == 0
}

fn resolve_blocked_format(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    path: &str,
    norm: &NormalizedHeaders,
    status: u16,
) -> BlockedFormat {
    if cfg.response.blocked_format != BlockedFormat::Auto {
        return cfg.response.blocked_format;
    }
    if cfg
        .api_path_prefixes
        .iter()
        .any(|p| crate::routes::matches_route_prefix(path, p))
    {
        return BlockedFormat::Json;
    }
    if let Some(accept) = norm.map.get("accept") {
        let lower = accept.to_ascii_lowercase();
        if lower.contains("application/json") || lower.contains("+json") {
            return BlockedFormat::Json;
        }
    }
    if status == 404 {
        if wants_html_navigation(&req.method, norm) {
            return BlockedFormat::Html;
        }
        return BlockedFormat::Text;
    }
    if cfg.response.machine_nudge.is_some() && wants_html_navigation(&req.method, norm) {
        return BlockedFormat::Html;
    }
    BlockedFormat::Text
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn build_blocked_action(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: Decision,
    tier: &str,
    path: &str,
    client_ip: Option<&str>,
    ref_id: &str,
    debug_authorized: bool,
    extra_set_cookies: Vec<String>,
) -> HttpAction {
    let status = decision.effective_http_status();
    let is_stealth_404 = status == 404;
    let fmt = resolve_blocked_format(cfg, req, path, norm, status);
    let mut headers = build_public_response_headers(&decision, ref_id, debug_authorized, true);
    headers.push((
        "Cache-Control".to_string(),
        if debug_authorized {
            "private, no-store".to_string()
        } else {
            "no-store".to_string()
        },
    ));
    headers.push(("X-Robots-Tag".to_string(), "noindex, nofollow".to_string()));
    if debug_authorized {
        headers.push(("Vary".to_string(), "X-Underhook-Debug-Key".to_string()));
    }
    let is_rate_or_shed = matches!(
        decision.enforced_conclusion,
        Conclusion::Throttle | Conclusion::Shed
    );
    let retry_after = decision.retry_after_seconds.max(1);
    if is_rate_or_shed {
        headers.push(("Retry-After".to_string(), retry_after.to_string()));
    }
    for cookie in extra_set_cookies {
        headers.push(("Set-Cookie".to_string(), cookie));
    }

    let custom_nudge = cfg
        .response
        .machine_nudge
        .as_ref()
        .and_then(|n| n.message.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (error_code, message) = if is_stealth_404 {
        ("not_found", "Not found.")
    } else {
        match decision.enforced_conclusion {
            Conclusion::Throttle => ("rate_limited", "Too many requests. Please try again later."),
            Conclusion::Shed => (
                "service_busy",
                "Service temporarily busy. Please try again shortly.",
            ),
            Conclusion::Challenge => (
                "verification_required",
                custom_nudge.unwrap_or("Additional verification is required."),
            ),
            _ => ("access_denied", custom_nudge.unwrap_or("Access denied.")),
        }
    };

    let (content_type, raw_body) = match fmt {
        BlockedFormat::Json | BlockedFormat::Auto => {
            if is_stealth_404 {
                let payload = serde_json::json!({
                    "error": error_code,
                    "message": message,
                });
                ("application/json; charset=utf-8", payload.to_string())
            } else {
                let mut payload = serde_json::json!({
                    "error": error_code,
                    "message": message,
                    "ref": ref_id,
                });
                if is_rate_or_shed && let Some(obj) = payload.as_object_mut() {
                    obj.insert(
                        "retry_after_seconds".to_string(),
                        serde_json::json!(retry_after),
                    );
                }
                if let Some(nudge) = &cfg.response.machine_nudge
                    && let Some(obj) = payload.as_object_mut()
                {
                    if let Some(docs) = &nudge.docs_url {
                        obj.insert("docs_url".to_string(), serde_json::json!(docs));
                    }
                    if let Some(mcp) = &nudge.mcp_url {
                        obj.insert("mcp_url".to_string(), serde_json::json!(mcp));
                    }
                }
                ("application/json; charset=utf-8", payload.to_string())
            }
        }
        BlockedFormat::Html => {
            if is_stealth_404 {
                let html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>Not found</title></head><body><main><h1>Not found</h1><p>Not found.</p></main></body></html>".to_string();
                ("text/html; charset=utf-8", html)
            } else {
                let title = match decision.enforced_conclusion {
                    Conclusion::Throttle => "Too many requests",
                    Conclusion::Shed => "Service busy",
                    _ => "Access restricted",
                };
                headers.push((
                    "Content-Security-Policy".to_string(),
                    cfg.first_party
                        .interstitial_csp
                        .as_deref()
                        .unwrap_or(DEFAULT_INTERSTITIAL_CSP)
                        .to_string(),
                ));
                let html = format!(
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>{title}</title></head><body><main><h1>{title}</h1><p>{}</p><p>Reference: <code>{}</code></p></main></body></html>",
                    html_escape(message),
                    html_escape(ref_id)
                );
                ("text/html; charset=utf-8", html)
            }
        }
        BlockedFormat::Text => ("text/plain; charset=utf-8", message.to_string()),
    };
    headers.push(("Content-Type".to_string(), content_type.to_string()));
    headers.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));

    let body = if req.method.eq_ignore_ascii_case("HEAD") {
        String::new()
    } else {
        raw_body
    };
    let telemetry = build_telemetry_event(
        cfg,
        req,
        norm,
        &decision,
        tier,
        path,
        client_ip,
        ref_id,
        Some(status),
    );
    HttpAction::Respond {
        kind: RespondKind::Blocked,
        status,
        headers,
        body,
        decision: Some(decision),
        ref_id: ref_id.to_string(),
        debug_cache_guard: debug_authorized,
        telemetry_event: Some(telemetry),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_l3_interstitial_action(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    mut decision: Decision,
    tier: &str,
    path: &str,
    client_ip: Option<&str>,
    ref_id: &str,
    debug_authorized: bool,
    clear_cookie: Option<String>,
) -> HttpAction {
    decision.conclusion = Conclusion::Challenge;
    decision.enforced_conclusion = Conclusion::Challenge;
    decision.allowed = false;
    if !decision.reasons.iter().any(|r| r == "l3_gate_interstitial") {
        decision.reasons.push("l3_gate_interstitial".to_string());
    }
    let base = normalized_base_path(&cfg.first_party);
    let csp = cfg
        .first_party
        .interstitial_csp
        .as_deref()
        .unwrap_or(DEFAULT_INTERSTITIAL_CSP);

    let mut headers = build_public_response_headers(&decision, ref_id, debug_authorized, true);
    headers.push((
        "Content-Type".to_string(),
        "text/html; charset=utf-8".to_string(),
    ));
    headers.push((
        "Cache-Control".to_string(),
        if debug_authorized {
            "private, no-store".to_string()
        } else {
            "no-store, no-cache, must-revalidate, proxy-revalidate".to_string()
        },
    ));
    headers.push(("Pragma".to_string(), "no-cache".to_string()));
    headers.push(("X-Robots-Tag".to_string(), "noindex, nofollow".to_string()));
    headers.push(("Content-Security-Policy".to_string(), csp.to_string()));
    headers.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
    if debug_authorized {
        headers.push(("Vary".to_string(), "X-Underhook-Debug-Key".to_string()));
    }
    if let Some(cookie) = clear_cookie {
        headers.push(("Set-Cookie".to_string(), cookie));
    }

    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>Verifying your browser</title></head><body><main><h1>Verifying your browser</h1><p>Please wait a moment while we verify this request.</p></main><script src=\"{base}/s.js\" defer></script><script src=\"{base}/interstitial.js\" defer></script></body></html>"
    );
    let body = if req.method.eq_ignore_ascii_case("HEAD") {
        String::new()
    } else {
        html
    };
    let telemetry = build_telemetry_event(
        cfg,
        req,
        norm,
        &decision,
        tier,
        path,
        client_ip,
        ref_id,
        Some(403),
    );
    HttpAction::Respond {
        kind: RespondKind::L3Interstitial,
        status: 403,
        headers,
        body,
        decision: Some(decision),
        ref_id: ref_id.to_string(),
        debug_cache_guard: debug_authorized,
        telemetry_event: Some(telemetry),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn maybe_build_pow_challenge_action(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: &Decision,
    tier: &str,
    path: &str,
    client_ip: Option<&str>,
    ref_id: &str,
    debug_authorized: bool,
) -> Option<HttpAction> {
    if !cfg.first_party.pow_enabled || decision.enforced_conclusion != Conclusion::Challenge {
        return None;
    }
    if decision.bot_verification == BotVerification::SpoofedImposter
        || decision.evidence.iter().any(|e| e.category == "browser_l3")
    {
        return None;
    }
    let secret = cfg
        .first_party
        .pow_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() >= 16)
        .or_else(|| {
            cfg.first_party
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|s| s.len() >= 16)
        })?;
    let salt = derive_hex_16(&req.entropy_hex, "pow")?;
    let ua = norm.map.get("user-agent").map(String::as_str).unwrap_or("");
    let net_bucket = underhook_core::ip::resolve_network_bucket(client_ip);
    let now_unix = req.now_ms / 1000;
    let ttl = u64::from(cfg.first_party.pow_challenge_ttl_s.clamp(30, 600));
    let diff = cfg
        .first_party
        .pow_difficulty
        .unwrap_or_else(|| difficulty_for_risk(decision.risk_score));
    let issued = issue_pow_challenge(
        secret.as_bytes(),
        &salt,
        diff,
        ua,
        net_bucket.as_deref(),
        now_unix,
        ttl,
    )
    .ok()?;

    let base = normalized_base_path(&cfg.first_party);
    let verify_path = format!("{base}/pow/verify");
    let wants_html = wants_html_navigation(&req.method, norm);
    let mut headers = build_public_response_headers(decision, ref_id, debug_authorized, true);
    headers.push((
        "Cache-Control".to_string(),
        if debug_authorized {
            "private, no-store".to_string()
        } else {
            "no-store".to_string()
        },
    ));
    headers.push(("X-Robots-Tag".to_string(), "noindex, nofollow".to_string()));
    headers.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
    if debug_authorized {
        headers.push(("Vary".to_string(), "X-Underhook-Debug-Key".to_string()));
    }

    let raw_body = if wants_html {
        headers.push((
            "Content-Type".to_string(),
            "text/html; charset=utf-8".to_string(),
        ));
        let csp = cfg
            .first_party
            .interstitial_csp
            .as_deref()
            .unwrap_or(DEFAULT_POW_INTERSTITIAL_CSP);
        headers.push(("Content-Security-Policy".to_string(), csp.to_string()));
        let cfg_json = serde_json::json!({
            "c": issued.challenge,
            "s": issued.salt,
            "d": issued.difficulty,
            "v": verify_path,
            "r": if req.raw_path_and_query.starts_with('/') { req.raw_path_and_query.as_str() } else { "/" },
        })
        .to_string();
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>Verifying your browser</title></head><body><main><h1>Verifying your browser</h1><p id=\"uh-pow-status\">Please wait a moment.</p></main><script id=\"uh-pow-cfg\" type=\"application/json\">{}</script><script src=\"{base}/pow.js\" defer></script></body></html>",
            html_escape(&cfg_json)
        )
    } else {
        headers.push((
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ));
        serde_json::json!({
            "error": "challenge_required",
            "ref": ref_id,
            "pow": {
                "c": issued.challenge,
                "s": issued.salt,
                "d": issued.difficulty,
                "verify_url": verify_path,
                "expires_at": issued.expires_at,
            }
        })
        .to_string()
    };

    let body = if req.method.eq_ignore_ascii_case("HEAD") {
        String::new()
    } else {
        raw_body
    };
    let telemetry = build_telemetry_event(
        cfg,
        req,
        norm,
        decision,
        tier,
        path,
        client_ip,
        ref_id,
        Some(403),
    );
    Some(HttpAction::Respond {
        kind: RespondKind::PowChallenge,
        status: 403,
        headers,
        body,
        decision: Some(decision.clone()),
        ref_id: ref_id.to_string(),
        debug_cache_guard: debug_authorized,
        telemetry_event: Some(telemetry),
    })
}

/// Evaluate pre-HTML L3 gate in Live mode (`Some(HttpAction)`) or return `None`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_live_pre_html_l3_gate(
    cfg: &GatewayConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    decision: &Decision,
    tier: &str,
    path: &str,
    client_ip: Option<&str>,
    effective_https: bool,
    ref_id: &str,
    debug_authorized: bool,
) -> Option<HttpAction> {
    if !cfg.first_party.pre_html_l3_gate || decision.mode != Mode::Live {
        return None;
    }
    if !cfg.first_party.serve_endpoints
        && cfg
            .first_party
            .secret
            .as_deref()
            .map(str::trim)
            .is_none_or(|s| s.len() < 16)
    {
        return None;
    }
    if !is_pre_html_l3_candidate(req, norm, decision) {
        return None;
    }
    let presented = has_browser_token_in_headers(norm, &cfg.first_party.cookie_name);
    let recoverable = presented && is_recoverable_invalid_browser_token(decision);
    let clear_hdr = build_clear_cookie_header(
        &cfg.first_party.cookie_name,
        cfg.first_party.same_site,
        effective_https,
    );

    if presented && !recoverable {
        let mut updated = decision.clone();
        updated.conclusion = Conclusion::Deny;
        updated.enforced_conclusion = Conclusion::Deny;
        updated.allowed = false;
        if !updated.reasons.iter().any(|r| r == "l3_gate_invalid_token") {
            updated.reasons.push("l3_gate_invalid_token".to_string());
        }
        return Some(build_blocked_action(
            cfg,
            req,
            norm,
            updated,
            tier,
            path,
            client_ip,
            ref_id,
            debug_authorized,
            vec![clear_hdr],
        ));
    }

    Some(build_l3_interstitial_action(
        cfg,
        req,
        norm,
        decision.clone(),
        tier,
        path,
        client_ip,
        ref_id,
        debug_authorized,
        if recoverable { Some(clear_hdr) } else { None },
    ))
}

#[cfg(test)]
mod fp_tests {
    use super::*;

    fn make_norm(headers: &[(String, String)]) -> NormalizedHeaders {
        NormalizedHeaders {
            multi: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
            map: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
            strip_names: Vec::new(),
            preserved_for_recheck: Vec::new(),
        }
    }

    #[test]
    fn telemetry_fp_separates_header_set_from_wire_order_and_excludes_sensitive_hints() {
        let mut req = RawHttpRequest {
            headers: vec![
                ("Accept".to_string(), "text/html".to_string()),
                ("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()),
                ("Cookie".to_string(), "session=secret".to_string()),
                ("CF-Ray".to_string(), "abc-ZRH".to_string()),
                (
                    "Sec-CH-UA".to_string(),
                    "\"Chromium\";v=\"140\"".to_string(),
                ),
                (
                    "Sec-CH-UA-Full-Version-List".to_string(),
                    "high-entropy".to_string(),
                ),
            ],
            wire_header_order_preserved: false,
            ..Default::default()
        };
        let norm = make_norm(&req.headers);
        let fp_sorted = build_telemetry_fingerprint(&req, &norm).expect("fp expected");
        assert!(fp_sorted.header_set_hash.is_some());
        assert!(fp_sorted.wire_header_order_hash.is_none());
        assert_eq!(fp_sorted.accept_lang.as_deref(), Some("en-us"));
        assert_eq!(
            fp_sorted.sec_ch_ua.as_deref(),
            Some("\"Chromium\";v=\"140\"")
        );
        let serialized = serde_json::to_string(&fp_sorted).unwrap();
        assert!(!serialized.contains("high-entropy"));
        assert!(!serialized.contains("secret"));
        assert!(!serialized.contains("abc-ZRH"));

        req.headers.reverse();
        req.wire_header_order_preserved = true;
        let norm_rev = make_norm(&req.headers);
        let fp_rev = build_telemetry_fingerprint(&req, &norm_rev).expect("fp expected");
        assert_eq!(fp_sorted.header_set_hash, fp_rev.header_set_hash);
        assert!(fp_rev.wire_header_order_hash.is_some());
    }
}

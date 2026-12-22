use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use underhook_core::browser_token::MIN_TOKEN_SECRET_BYTES;
use underhook_core::pow::verify_pow_solution_and_issue_clearance;

use crate::config::{CookieSameSite, FirstPartyConfig};
use crate::proxy::NormalizedHeaders;
use crate::routes::strip_query_and_fragment;
use crate::types::{BodyReadOutcome, HttpAction, RawHttpRequest, RespondKind};

pub const EMBEDDED_POW_SCRIPT: &str = include_str!("assets/pow.min.js");

pub const MAX_BROWSER_VECTOR_BYTES: usize = 8_192;
pub const MAX_POW_VERIFY_BODY_BYTES: usize = 2_048;
pub const BODY_READ_TIMEOUT_MS: u32 = 5_000;
const MAX_REPLAY_ENTRIES: usize = 65_536;

#[derive(Debug)]
pub struct BoundedReplayCache {
    used: HashMap<String, i64>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl BoundedReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            used: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(64),
        }
    }

    pub fn consume_once(&mut self, key: &str, expires_at_unix: i64, now_unix: i64) -> bool {
        if let Some(&exp) = self.used.get(key)
            && exp > now_unix
        {
            return false;
        }
        if self.used.len() >= self.max_entries {
            let mut probed = 0usize;
            while let Some(front) = self.order.pop_front() {
                probed += 1;
                let expired = self.used.get(&front).is_none_or(|&e| e <= now_unix);
                if expired || self.used.len() >= self.max_entries {
                    self.used.remove(&front);
                } else {
                    self.order.push_back(front);
                }
                if self.used.len() < self.max_entries || probed >= 32 {
                    break;
                }
            }
        }
        let retain = expires_at_unix.max(now_unix + 60);
        self.used.insert(key.to_string(), retain);
        self.order.push_back(key.to_string());
        if self.order.len() > self.max_entries * 4 {
            self.order.retain(|k| self.used.contains_key(k));
        }
        true
    }
}

#[derive(Debug)]
pub struct FirstPartyState {
    pub challenge_replay: BoundedReplayCache,
    pub pow_replay: BoundedReplayCache,
}

impl Default for FirstPartyState {
    fn default() -> Self {
        Self {
            challenge_replay: BoundedReplayCache::new(MAX_REPLAY_ENTRIES),
            pow_replay: BoundedReplayCache::new(MAX_REPLAY_ENTRIES),
        }
    }
}

/// Validate host CSPRNG entropy (`>= 32` hex chars, valid hex, non-all-zero).
pub fn is_valid_entropy_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() < 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    trimmed.bytes().any(|b| b != b'0')
}

/// Derive 16 domain-separated random bytes via SHA-256(`entropy_hex || ":" || domain`).
pub fn derive_hex_16(entropy_hex: &str, domain: &str) -> Option<String> {
    if !is_valid_entropy_hex(entropy_hex) {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(entropy_hex.trim().as_bytes());
    hasher.update(b":");
    hasher.update(domain.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Some(out)
}

pub fn derive_ref_id(entropy_hex: &str, now_ms: i64) -> String {
    if let Some(hex) = derive_hex_16(entropy_hex, "ref") {
        format!("uh_ref_{}", &hex[..16])
    } else {
        // Safe non-secret fallback ref_id when host did not supply entropy (never used for crypto).
        let mut hasher = Sha256::new();
        hasher.update(now_ms.to_le_bytes());
        let d = hasher.finalize();
        format!(
            "uh_ref_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }
}

pub fn normalized_base_path(cfg: &FirstPartyConfig) -> String {
    let trimmed = cfg.base_path.trim().trim_end_matches('/');
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        "/_uh".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn build_clear_cookie_header(
    cookie_name: &str,
    same_site: CookieSameSite,
    is_https: bool,
) -> String {
    let mut out = format!(
        "{cookie_name}=; Path=/; HttpOnly; SameSite={}; Max-Age=0",
        same_site.as_str()
    );
    if is_https {
        out.push_str("; Secure");
    }
    out
}

pub fn build_set_cookie_header(
    cookie_name: &str,
    value: &str,
    same_site: CookieSameSite,
    ttl_s: u32,
    is_https: bool,
) -> String {
    let mut out = format!(
        "{cookie_name}={value}; Path=/; HttpOnly; SameSite={}; Max-Age={ttl_s}",
        same_site.as_str()
    );
    if is_https {
        out.push_str("; Secure");
    }
    out
}

fn json_respond(
    status: u16,
    body_json: String,
    extra_headers: Vec<(String, String)>,
    method: &str,
    ref_id: String,
) -> HttpAction {
    let mut headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Cache-Control".to_string(), "no-store".to_string()),
        ("X-Robots-Tag".to_string(), "noindex, nofollow".to_string()),
        ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
    ];
    if status >= 400 {
        headers.push(("X-Underhook-Ref".to_string(), ref_id.clone()));
    }
    headers.extend(extra_headers);
    let body = if method.eq_ignore_ascii_case("HEAD") {
        String::new()
    } else {
        body_json
    };
    HttpAction::Respond {
        kind: RespondKind::FirstPartyProxy,
        status,
        headers,
        body,
        decision: None,
        ref_id,
        debug_cache_guard: false,
        telemetry_event: None,
    }
}

fn js_respond(script: &str, method: &str, ref_id: String) -> HttpAction {
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return json_respond(
            405,
            r#"{"error":"method_not_allowed"}"#.to_string(),
            vec![("Allow".to_string(), "GET, HEAD".to_string())],
            method,
            ref_id,
        );
    }
    let body = if method.eq_ignore_ascii_case("HEAD") {
        String::new()
    } else {
        script.to_string()
    };
    HttpAction::Respond {
        kind: RespondKind::FirstPartyProxy,
        status: 200,
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/javascript; charset=utf-8".to_string(),
            ),
            (
                "Cache-Control".to_string(),
                "public, max-age=3600".to_string(),
            ),
            ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ],
        body,
        decision: None,
        ref_id,
        debug_cache_guard: false,
        telemetry_event: None,
    }
}

fn normalize_host_for_scheme(raw_host: &str, is_https: bool) -> Option<String> {
    let trimmed = raw_host.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains(' ') {
        return None;
    }
    if let Some(stripped) = trimmed.strip_suffix(if is_https { ":443" } else { ":80" })
        && !stripped.is_empty()
    {
        return Some(stripped.to_string());
    }
    Some(trimmed)
}

fn parse_origin(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https:", r)
    } else {
        let r = trimmed.strip_prefix("http://")?;
        ("http:", r)
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    let norm_host = normalize_host_for_scheme(rest, scheme == "https:")?;
    Some((scheme.to_string(), norm_host))
}

/// Validate CSRF (`Sec-Fetch-Site`, `Origin`, `Content-Type: application/json`) BEFORE reading body:
/// - Normalizes `host` using `Origin`'s scheme (stripping `:443` for `https:` / `:80` for `http:`).
/// - Allows `https:` on matching host when `effective_https == false`, rejects `http:` when `effective_https == true`.
fn validate_post_csrf(
    norm: &NormalizedHeaders,
    fallback_host: Option<&str>,
    effective_https: bool,
    method: &str,
    ref_id: &str,
) -> Option<HttpAction> {
    if let Some(sfs) = norm.map.get("sec-fetch-site")
        && !sfs.trim().eq_ignore_ascii_case("same-origin")
    {
        return Some(json_respond(
            403,
            r#"{"error":"forbidden_origin"}"#.to_string(),
            Vec::new(),
            method,
            ref_id.to_string(),
        ));
    }

    if let Some(origin_raw) = norm.map.get("origin") {
        let Some((origin_scheme, origin_host)) = parse_origin(origin_raw) else {
            return Some(json_respond(
                403,
                r#"{"error":"forbidden_origin"}"#.to_string(),
                Vec::new(),
                method,
                ref_id.to_string(),
            ));
        };
        let host_candidate = norm
            .map
            .get("host")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .or(fallback_host)
            .unwrap_or("");
        let expected_host = normalize_host_for_scheme(host_candidate, origin_scheme == "https:");
        if expected_host.as_deref() != Some(origin_host.as_str()) {
            return Some(json_respond(
                403,
                r#"{"error":"forbidden_origin"}"#.to_string(),
                Vec::new(),
                method,
                ref_id.to_string(),
            ));
        }
        if effective_https && origin_scheme != "https:" {
            return Some(json_respond(
                403,
                r#"{"error":"forbidden_origin"}"#.to_string(),
                Vec::new(),
                method,
                ref_id.to_string(),
            ));
        }
    }

    let media_type = norm
        .map
        .get("content-type")
        .and_then(|ct| ct.split(';').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if media_type != "application/json" {
        return Some(json_respond(
            415,
            r#"{"error":"unsupported_media_type"}"#.to_string(),
            Vec::new(),
            method,
            ref_id.to_string(),
        ));
    }

    None
}

fn secret_bytes(cfg: &FirstPartyConfig) -> Option<&[u8]> {
    cfg.secret
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() >= MIN_TOKEN_SECRET_BYTES)
        .map(str::as_bytes)
}

fn pow_secret_bytes(cfg: &FirstPartyConfig) -> Option<&[u8]> {
    cfg.pow_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() >= MIN_TOKEN_SECRET_BYTES)
        .map(str::as_bytes)
        .or_else(|| secret_bytes(cfg))
}

/// Gateway-verified L1/L2 transport facts forwarded alongside first-party `/_uh/*` sensor relays.
/// Derived strictly from scrubbed headers, provider-scoped edge headers, and gateway state —
/// NEVER from raw untrusted client `X-Underhook-*` headers.
#[derive(Debug, Clone, Default)]
pub struct RelayTransportFacts {
    pub visitor_accept_encoding: Option<String>,
    pub visitor_ja4: Option<String>,
    pub visitor_h2_pseudo: Option<String>,
    pub wire_order_drift: bool,
    pub visitor_plain_http: bool,
}

fn sanitize_relay_header_value(raw: Option<&str>, max_len: usize) -> Option<String> {
    let cleaned: String = raw?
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

/// Intercept `/_uh/*` first-party proxy routes on Phase 1 (`handle_request`).
/// Returns `Some(HttpAction::Respond | HttpAction::ReadBody)` if the path belongs to the first-party proxy.
#[allow(clippy::too_many_arguments)]
pub fn maybe_handle_first_party_route(
    cfg: &FirstPartyConfig,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    client_ip: Option<&str>,
    effective_https: bool,
    transport: RelayTransportFacts,
    ref_id: &str,
) -> Option<HttpAction> {
    let base = normalized_base_path(cfg);
    let path = strip_query_and_fragment(&req.raw_path_and_query);
    let prefix = format!("{base}/");
    if path != base && !path.starts_with(&prefix) {
        return None;
    }

    let script_path = format!("{base}/s.js");
    let interstitial_path = format!("{base}/interstitial.js");
    let pow_script_path = format!("{base}/pow.js");
    let challenge_path = format!("{base}/c");
    let token_path = format!("{base}/t");
    let pow_verify_path = format!("{base}/pow/verify");

    let is_known_route = path == script_path
        || path == interstitial_path
        || (cfg.pow_enabled && (path == pow_script_path || path == pow_verify_path))
        || path == challenge_path
        || path == token_path;

    let active_pow_secret = pow_secret_bytes(cfg);
    if !cfg.serve_endpoints && !cfg.pow_enabled {
        if cfg.unconfigured_proxy_404 {
            return Some(json_respond(
                404,
                r#"{"error":"not_found"}"#.to_string(),
                Vec::new(),
                &req.method,
                ref_id.to_string(),
            ));
        }
        return None;
    }

    if !is_known_route {
        if cfg.unconfigured_proxy_404 {
            return Some(json_respond(
                404,
                r#"{"error":"not_found"}"#.to_string(),
                Vec::new(),
                &req.method,
                ref_id.to_string(),
            ));
        }
        return None;
    }

    let http_ua = norm.map.get("user-agent").cloned().unwrap_or_default();

    // Serve local Layer 3A PoW script.
    if cfg.pow_enabled && path == pow_script_path {
        if active_pow_secret.is_none() {
            return if cfg.unconfigured_proxy_404 {
                Some(json_respond(
                    404,
                    r#"{"error":"not_found"}"#.to_string(),
                    Vec::new(),
                    &req.method,
                    ref_id.to_string(),
                ))
            } else {
                None
            };
        }
        return Some(js_respond(
            EMBEDDED_POW_SCRIPT,
            &req.method,
            ref_id.to_string(),
        ));
    }

    // Relay Layer 3B browser sensor GET/HEAD routes (`s.js`, `interstitial.js`, `c`) to Underhook Cloud.
    let cloud_get_endpoint = if path == script_path {
        Some("s.js")
    } else if path == interstitial_path {
        Some("interstitial.js")
    } else if path == challenge_path {
        Some("c")
    } else {
        None
    };
    if let Some(endpoint) = cloud_get_endpoint {
        if !cfg.serve_endpoints {
            return if cfg.unconfigured_proxy_404 {
                Some(json_respond(
                    404,
                    r#"{"error":"not_found"}"#.to_string(),
                    Vec::new(),
                    &req.method,
                    ref_id.to_string(),
                ))
            } else {
                None
            };
        }
        if !req.method.eq_ignore_ascii_case("GET") && !req.method.eq_ignore_ascii_case("HEAD") {
            return Some(json_respond(
                405,
                r#"{"error":"method_not_allowed"}"#.to_string(),
                vec![("Allow".to_string(), "GET, HEAD".to_string())],
                &req.method,
                ref_id.to_string(),
            ));
        }
        let visitor_host = sanitize_visitor_host(
            req.host
                .as_deref()
                .or_else(|| norm.map.get("host").map(String::as_str)),
        );
        return Some(HttpAction::RelayCloudSensor {
            endpoint: endpoint.to_string(),
            method: req.method.to_ascii_uppercase(),
            max_body_bytes: 0,
            timeout_ms: BODY_READ_TIMEOUT_MS,
            visitor_ip: client_ip.map(str::to_string),
            visitor_ua: http_ua,
            visitor_host,
            visitor_accept_encoding: sanitize_relay_header_value(
                transport.visitor_accept_encoding.as_deref(),
                128,
            ),
            visitor_ja4: sanitize_relay_header_value(transport.visitor_ja4.as_deref(), 96),
            visitor_h2_pseudo: sanitize_relay_header_value(
                transport.visitor_h2_pseudo.as_deref(),
                32,
            ),
            wire_order_drift: transport.wire_order_drift,
            visitor_plain_http: transport.visitor_plain_http,
            cookie_name: cfg.cookie_name.clone(),
            same_site: cfg.same_site,
            secure_cookie: effective_https,
            ref_id: ref_id.to_string(),
        });
    }

    // POST /_uh/t (Cloud Layer 3B relay) or POST /_uh/pow/verify (local Layer 3A PoW).
    let is_pow_verify = cfg.pow_enabled && path == pow_verify_path;
    if is_pow_verify && active_pow_secret.is_none() {
        return if cfg.unconfigured_proxy_404 {
            Some(json_respond(
                404,
                r#"{"error":"not_found"}"#.to_string(),
                Vec::new(),
                &req.method,
                ref_id.to_string(),
            ))
        } else {
            None
        };
    }
    if !is_pow_verify && !cfg.serve_endpoints {
        return if cfg.unconfigured_proxy_404 {
            Some(json_respond(
                404,
                r#"{"error":"not_found"}"#.to_string(),
                Vec::new(),
                &req.method,
                ref_id.to_string(),
            ))
        } else {
            None
        };
    }

    if !req.method.eq_ignore_ascii_case("POST") {
        return Some(json_respond(
            405,
            r#"{"error":"method_not_allowed"}"#.to_string(),
            vec![("Allow".to_string(), "POST".to_string())],
            &req.method,
            ref_id.to_string(),
        ));
    }

    if let Some(csrf_err) = validate_post_csrf(
        norm,
        req.host.as_deref(),
        effective_https,
        &req.method,
        ref_id,
    ) {
        return Some(csrf_err);
    }

    if !is_pow_verify {
        let visitor_host = sanitize_visitor_host(
            req.host
                .as_deref()
                .or_else(|| norm.map.get("host").map(String::as_str)),
        );
        return Some(HttpAction::RelayCloudSensor {
            endpoint: "t".to_string(),
            method: "POST".to_string(),
            max_body_bytes: MAX_BROWSER_VECTOR_BYTES,
            timeout_ms: BODY_READ_TIMEOUT_MS,
            visitor_ip: client_ip.map(str::to_string),
            visitor_ua: http_ua,
            visitor_host,
            visitor_accept_encoding: sanitize_relay_header_value(
                transport.visitor_accept_encoding.as_deref(),
                128,
            ),
            visitor_ja4: sanitize_relay_header_value(transport.visitor_ja4.as_deref(), 96),
            visitor_h2_pseudo: sanitize_relay_header_value(
                transport.visitor_h2_pseudo.as_deref(),
                32,
            ),
            wire_order_drift: transport.wire_order_drift,
            visitor_plain_http: transport.visitor_plain_http,
            cookie_name: cfg.cookie_name.clone(),
            same_site: cfg.same_site,
            secure_cookie: effective_https,
            ref_id: ref_id.to_string(),
        });
    }

    Some(HttpAction::ReadBody {
        max_bytes: MAX_POW_VERIFY_BODY_BYTES,
        timeout_ms: BODY_READ_TIMEOUT_MS,
    })
}

fn sanitize_visitor_host(raw: Option<&str>) -> Option<String> {
    let sanitized: String = raw?
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        .take(128)
        .collect();
    if sanitized.is_empty() {
        None
    } else {
        Some(sanitized)
    }
}

/// Complete a local first-party PoW verification POST (`/_uh/pow/verify`) after bounded body read.
#[allow(clippy::too_many_arguments)]
pub fn complete_first_party_post(
    cfg: &FirstPartyConfig,
    state: &mut FirstPartyState,
    req: &RawHttpRequest,
    norm: &NormalizedHeaders,
    client_ip: Option<&str>,
    effective_https: bool,
    outcome: &BodyReadOutcome,
    ref_id: &str,
) -> HttpAction {
    let base = normalized_base_path(cfg);
    let path = strip_query_and_fragment(&req.raw_path_and_query);
    let pow_verify_path = format!("{base}/pow/verify");
    let is_pow_verify = cfg.pow_enabled && path == pow_verify_path;

    if !is_pow_verify {
        return json_respond(
            404,
            r#"{"error":"not_found"}"#.to_string(),
            Vec::new(),
            &req.method,
            ref_id.to_string(),
        );
    }
    if !req.method.eq_ignore_ascii_case("POST") {
        return json_respond(
            405,
            r#"{"error":"method_not_allowed"}"#.to_string(),
            vec![("Allow".to_string(), "POST".to_string())],
            &req.method,
            ref_id.to_string(),
        );
    }
    if let Some(csrf_err) = validate_post_csrf(
        norm,
        req.host.as_deref(),
        effective_https,
        &req.method,
        ref_id,
    ) {
        return csrf_err;
    }

    let body_text = match outcome {
        BodyReadOutcome::TooLarge => {
            return json_respond(
                413,
                r#"{"error":"payload_too_large"}"#.to_string(),
                Vec::new(),
                &req.method,
                ref_id.to_string(),
            );
        }
        BodyReadOutcome::TimedOut => {
            return json_respond(
                408,
                r#"{"error":"request_timeout"}"#.to_string(),
                Vec::new(),
                &req.method,
                ref_id.to_string(),
            );
        }
        BodyReadOutcome::ReadError => {
            return json_respond(
                400,
                r#"{"error":"invalid_payload"}"#.to_string(),
                Vec::new(),
                &req.method,
                ref_id.to_string(),
            );
        }
        BodyReadOutcome::Ok { body } => {
            if body.len() > MAX_POW_VERIFY_BODY_BYTES {
                return json_respond(
                    413,
                    r#"{"error":"payload_too_large"}"#.to_string(),
                    Vec::new(),
                    &req.method,
                    ref_id.to_string(),
                );
            }
            body.as_str()
        }
    };

    let Ok(parsed_val) = serde_json::from_str::<serde_json::Value>(body_text) else {
        return json_respond(
            400,
            r#"{"error":"invalid_payload"}"#.to_string(),
            Vec::new(),
            &req.method,
            ref_id.to_string(),
        );
    };
    let Some(obj) = parsed_val.as_object() else {
        return json_respond(
            400,
            r#"{"error":"invalid_payload"}"#.to_string(),
            Vec::new(),
            &req.method,
            ref_id.to_string(),
        );
    };

    let http_ua = norm.map.get("user-agent").map(String::as_str).unwrap_or("");
    let now_unix = req.now_ms / 1000;

    let Some(secret) = pow_secret_bytes(cfg) else {
        return json_respond(
            404,
            r#"{"error":"not_found"}"#.to_string(),
            Vec::new(),
            &req.method,
            ref_id.to_string(),
        );
    };
    let Some(challenge_token) = obj
        .get("challenge")
        .or_else(|| obj.get("c"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_respond(
            400,
            r#"{"error":"invalid_payload"}"#.to_string(),
            Vec::new(),
            &req.method,
            ref_id.to_string(),
        );
    };
    let Some(nonce) = obj
        .get("nonce")
        .or_else(|| obj.get("n"))
        .and_then(|v| v.as_u64())
    else {
        return json_respond(
            400,
            r#"{"error":"invalid_payload"}"#.to_string(),
            Vec::new(),
            &req.method,
            ref_id.to_string(),
        );
    };
    let net_bucket = underhook_core::ip::resolve_network_bucket(client_ip);
    let clearance_ttl = u64::from(cfg.pow_clearance_ttl_s.clamp(60, 86_400));
    match verify_pow_solution_and_issue_clearance(
        secret,
        challenge_token,
        nonce,
        http_ua,
        net_bucket.as_deref(),
        now_unix,
        clearance_ttl,
    ) {
        Ok(clearance) => {
            let replay_key = format!("pow:{}:{}", clearance.difficulty, clearance.cid);
            if !state
                .pow_replay
                .consume_once(&replay_key, clearance.expires_at, now_unix)
            {
                return json_respond(
                    409,
                    r#"{"error":"challenge_replayed"}"#.to_string(),
                    Vec::new(),
                    &req.method,
                    ref_id.to_string(),
                );
            }
            let set_cookie = build_set_cookie_header(
                &cfg.pow_cookie_name,
                &clearance.clearance,
                cfg.same_site,
                cfg.pow_clearance_ttl_s.clamp(60, 86_400),
                effective_https,
            );
            let body = serde_json::json!({
                "ok": true,
                "clearance_token": clearance.clearance,
                "expires_at": clearance.expires_at,
            })
            .to_string();
            json_respond(
                200,
                body,
                vec![("Set-Cookie".to_string(), set_cookie)],
                &req.method,
                ref_id.to_string(),
            )
        }
        Err(_) => json_respond(
            403,
            r#"{"error":"pow_verification_failed"}"#.to_string(),
            Vec::new(),
            &req.method,
            ref_id.to_string(),
        ),
    }
}

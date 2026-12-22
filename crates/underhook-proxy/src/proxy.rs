use std::collections::HashSet;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HOST, SET_COOKIE, VARY};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use rand::RngCore as _;
use serde_json::json;
use underhook_gateway::Gateway;
use underhook_gateway::config::CookieSameSite;
use underhook_gateway::types::{BodyReadOutcome, HttpAction, RawHttpRequest, TelemetryEvent};

use crate::config::ProxyAppConfig;
use crate::telemetry::TelemetrySender;

const HEALTHZ_PATH: &str = "/_underhook/healthz";
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Clone)]
pub struct ProxyState {
    pub gateway: Gateway,
    pub upstream_client: reqwest::Client,
    pub config: ProxyAppConfig,
    pub telemetry: Option<TelemetrySender>,
}

impl ProxyState {
    pub fn new(
        config: ProxyAppConfig,
        gateway: Gateway,
        telemetry: Option<TelemetrySender>,
    ) -> Result<Self, String> {
        let upstream_client = build_upstream_http_client(&config)?;
        Ok(Self {
            gateway,
            upstream_client,
            config,
            telemetry,
        })
    }
}

pub fn build_upstream_http_client(cfg: &ProxyAppConfig) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(cfg.upstream_connect_timeout)
        .read_timeout(cfg.upstream_read_timeout)
        .build()
        .map_err(|err| format!("failed to build upstream HTTP client: {err}"))
}

pub fn build_router(state: ProxyState) -> Router {
    Router::new()
        .route(HEALTHZ_PATH, get(healthz_handler))
        .fallback(proxy_handler)
        .with_state(state)
}

async fn healthz_handler(State(state): State<ProxyState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "mode": state.config.mode_str(),
            "policy_revision": state.gateway.last_policy_revision(),
            "intel_version": state.gateway.last_intel_version(),
        })),
    )
}

struct SlotGuard {
    gateway: Gateway,
    token: u64,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.gateway.release_slot(self.token);
    }
}

struct SlotReleaseStream<S> {
    inner: Pin<Box<S>>,
    _slot_guard: Option<SlotGuard>,
}

impl<S> Stream for SlotReleaseStream<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
{
    type Item = Result<Bytes, reqwest::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn generate_entropy_hex() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_valid_origin_form_uri(uri: &http::Uri) -> Option<&str> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return None;
    }
    let pq = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
    if !pq.starts_with('/') || pq.starts_with("//") {
        return None;
    }
    Some(pq)
}

fn has_malformed_percent_encoding(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

pub fn matches_safe_static_bypass(
    method: &Method,
    path_and_query: &str,
    prefixes: &[String],
) -> bool {
    if prefixes.is_empty() || (*method != Method::GET && *method != Method::HEAD) {
        return false;
    }
    let path = path_and_query.split('?').next().unwrap_or("/");
    if path == "/" || path.contains('\\') || path.contains(';') || path.contains('\0') {
        return false;
    }
    if has_malformed_percent_encoding(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%25")
        || lower.contains("%2e")
        || lower.contains("%3b")
    {
        return false;
    }
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    prefixes.iter().any(|prefix| path.starts_with(prefix))
}

/// End-to-end security, routing, and framing headers that a client-supplied `Connection`
/// header MUST NEVER be allowed to nominate as hop-by-hop for stripping.
fn is_protected_end_to_end_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-length"
            | "content-type"
            | "authorization"
            | "cookie"
            | "origin"
            | "referer"
            | "user-agent"
            | "accept"
            | "accept-encoding"
            | "accept-language"
            | "x-real-ip"
            | "true-client-ip"
            | "forwarded"
    ) || lower.starts_with("sec-fetch-")
        || lower.starts_with("sec-ch-")
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("cf-")
        || lower.starts_with("x-underhook-")
}

fn is_untrusted_proxy_header(lower: &str) -> bool {
    matches!(lower, "x-real-ip" | "true-client-ip" | "forwarded")
        || lower.starts_with("x-forwarded-")
        || lower.starts_with("cf-")
}

fn collect_hop_by_hop_names(headers: &HeaderMap, protect_end_to_end: bool) -> HashSet<String> {
    let mut names: HashSet<String> = HOP_BY_HOP_HEADERS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let lower = token.trim().to_ascii_lowercase();
                if lower.is_empty() {
                    continue;
                }
                if protect_end_to_end && is_protected_end_to_end_header(&lower) {
                    continue;
                }
                names.insert(lower);
            }
        }
    }
    names
}

/// Sanitize incoming request headers BEFORE gateway evaluation and upstream forwarding so both
/// layers see the exact same header set: strips RFC 9110 hop-by-hop headers (never stripping
/// protected end-to-end headers via `Connection`) and drops non-UTF-8 (`obs-text`) header values
/// so raw bytes cannot bypass `underhook-gateway`. Rejects non-UTF-8 `Host` with `Err(())`.
fn sanitize_incoming_headers(raw: &HeaderMap) -> Result<HeaderMap, ()> {
    for val in raw.get_all(HOST) {
        if val.to_str().is_err() {
            return Err(());
        }
    }
    let hop_by_hop = collect_hop_by_hop_names(raw, true);
    let mut clean = HeaderMap::with_capacity(raw.len());
    for (name, value) in raw {
        let lower = name.as_str().to_ascii_lowercase();
        if hop_by_hop.contains(&lower) {
            continue;
        }
        if value.to_str().is_err() {
            continue;
        }
        clean.append(name.clone(), value.clone());
    }
    Ok(clean)
}

fn apply_debug_cache_guard(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    let existing_vary: Vec<String> = headers
        .get_all(VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    if existing_vary.is_empty() {
        headers.insert(VARY, HeaderValue::from_static("X-Underhook-Debug-Key"));
        return;
    }
    let combined = existing_vary.join(", ");
    let already_covered = combined.split(',').any(|tok| {
        let t = tok.trim();
        t == "*" || t.eq_ignore_ascii_case("x-underhook-debug-key")
    });
    if !already_covered
        && let Ok(hv) = HeaderValue::from_str(&format!("{combined}, X-Underhook-Debug-Key"))
    {
        headers.insert(VARY, hv);
    }
}

fn append_gateway_response_headers(target: &mut HeaderMap, extra: &[(String, String)]) {
    for (name, val) in extra {
        let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        let Ok(hv) = HeaderValue::from_str(val) else {
            continue;
        };
        if hn == SET_COOKIE || hn == VARY {
            target.append(hn, hv);
        } else {
            target.insert(hn, hv);
        }
    }
}

fn enqueue_telemetry(
    sender: Option<&TelemetrySender>,
    mut event: Option<TelemetryEvent>,
    status: u16,
) {
    if let (Some(tx), Some(ev)) = (sender, event.take()) {
        let mut ev = ev;
        ev.status = Some(status);
        tx.try_enqueue(ev);
    }
}

async fn read_bounded_body(body: Body, max_bytes: usize) -> BodyReadOutcome {
    let mut stream = body.into_data_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => {
                if buf.len().saturating_add(bytes.len()) > max_bytes {
                    return BodyReadOutcome::TooLarge;
                }
                buf.extend_from_slice(&bytes);
            }
            Err(_) => return BodyReadOutcome::ReadError,
        }
    }
    match String::from_utf8(buf) {
        Ok(s) => BodyReadOutcome::Ok { body: s },
        Err(_) => BodyReadOutcome::ReadError,
    }
}

fn build_respond_action_response(
    status: u16,
    resp_headers: Vec<(String, String)>,
    body: String,
    debug_cache_guard: bool,
    telemetry_event: Option<TelemetryEvent>,
    telemetry_sender: Option<&TelemetrySender>,
) -> Response {
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = (status_code, body).into_response();
    append_gateway_response_headers(response.headers_mut(), &resp_headers);
    if debug_cache_guard {
        apply_debug_cache_guard(response.headers_mut());
    }
    enqueue_telemetry(telemetry_sender, telemetry_event, status_code.as_u16());
    response
}

#[allow(clippy::too_many_arguments)]
async fn relay_cloud_sensor_request(
    state: &ProxyState,
    endpoint: &str,
    method: &str,
    max_body_bytes: usize,
    timeout_ms: u32,
    visitor_ip: Option<&str>,
    visitor_ua: &str,
    visitor_host: Option<&str>,
    visitor_accept_encoding: Option<&str>,
    visitor_ja4: Option<&str>,
    visitor_h2_pseudo: Option<&str>,
    wire_order_drift: bool,
    visitor_plain_http: bool,
    cookie_name: &str,
    same_site: CookieSameSite,
    secure_cookie: bool,
    ref_id: &str,
    body: Body,
) -> Response {
    if !matches!(endpoint, "s.js" | "interstitial.js" | "c" | "t") {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    let (Some(cloud_endpoint), Some(api_key)) = (
        state.config.cloud_endpoint.as_deref(),
        state.config.api_key.as_deref(),
    ) else {
        return build_respond_action_response(
            StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            vec![
                (
                    "Content-Type".to_string(),
                    "application/json; charset=utf-8".to_string(),
                ),
                ("Cache-Control".to_string(), "private, no-store".to_string()),
                ("X-Underhook-Ref".to_string(), ref_id.to_string()),
            ],
            r#"{"error":"cloud_sensor_unavailable"}"#.to_string(),
            false,
            None,
            None,
        );
    };

    let mut body_text: Option<String> = None;
    if method == "POST" {
        let outcome = match tokio::time::timeout(
            Duration::from_millis(u64::from(timeout_ms).max(1)),
            read_bounded_body(body, max_body_bytes),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => BodyReadOutcome::TimedOut,
        };
        match outcome {
            BodyReadOutcome::Ok { body } => body_text = Some(body),
            BodyReadOutcome::TooLarge => {
                return build_respond_action_response(
                    StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
                    vec![
                        (
                            "Content-Type".to_string(),
                            "application/json; charset=utf-8".to_string(),
                        ),
                        ("Cache-Control".to_string(), "private, no-store".to_string()),
                    ],
                    r#"{"error":"payload_too_large"}"#.to_string(),
                    false,
                    None,
                    None,
                );
            }
            BodyReadOutcome::TimedOut => {
                return build_respond_action_response(
                    StatusCode::REQUEST_TIMEOUT.as_u16(),
                    vec![
                        (
                            "Content-Type".to_string(),
                            "application/json; charset=utf-8".to_string(),
                        ),
                        ("Cache-Control".to_string(), "private, no-store".to_string()),
                    ],
                    r#"{"error":"request_timeout"}"#.to_string(),
                    false,
                    None,
                    None,
                );
            }
            BodyReadOutcome::ReadError => {
                return build_respond_action_response(
                    StatusCode::BAD_REQUEST.as_u16(),
                    vec![
                        (
                            "Content-Type".to_string(),
                            "application/json; charset=utf-8".to_string(),
                        ),
                        ("Cache-Control".to_string(), "private, no-store".to_string()),
                    ],
                    r#"{"error":"invalid_payload"}"#.to_string(),
                    false,
                    None,
                    None,
                );
            }
        }
    }

    let req_method = match method {
        "POST" => Method::POST,
        _ => Method::GET,
    };
    let target_url = format!(
        "{}/v1/sensor/{endpoint}",
        cloud_endpoint.trim_end_matches('/')
    );
    let mut req_builder = state
        .upstream_client
        .request(req_method, &target_url)
        .timeout(Duration::from_millis(u64::from(timeout_ms).max(1_000)))
        .header("Authorization", format!("Bearer {api_key}"))
        .header("X-Underhook-Visitor-Ua", visitor_ua);
    if let Some(ip) = visitor_ip {
        req_builder = req_builder.header("X-Underhook-Visitor-Ip", ip);
    }
    if let Some(host) = visitor_host.filter(|h| !h.is_empty()) {
        req_builder = req_builder.header("X-Underhook-Host", host);
    }
    if let Some(ae) = visitor_accept_encoding.filter(|v| !v.is_empty()) {
        req_builder = req_builder.header("X-Underhook-Visitor-Accept-Encoding", ae);
    }
    if let Some(ja4) = visitor_ja4.filter(|v| !v.is_empty()) {
        req_builder = req_builder.header("X-Underhook-Visitor-Ja4", ja4);
    }
    if let Some(h2) = visitor_h2_pseudo.filter(|v| !v.is_empty()) {
        req_builder = req_builder.header("X-Underhook-Visitor-H2-Pseudo", h2);
    }
    if wire_order_drift {
        req_builder = req_builder.header("X-Underhook-Wire-Order-Drift", "1");
    }
    if visitor_plain_http {
        req_builder = req_builder.header("X-Underhook-Visitor-Plain-Http", "1");
    }
    if let Some(payload) = body_text {
        req_builder = req_builder
            .header(CONTENT_TYPE, "application/json")
            .body(payload);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!(
                error = %err.without_url(),
                endpoint,
                "cloud sensor relay request failed"
            );
            return build_respond_action_response(
                StatusCode::BAD_GATEWAY.as_u16(),
                vec![
                    (
                        "Content-Type".to_string(),
                        "application/json; charset=utf-8".to_string(),
                    ),
                    ("Cache-Control".to_string(), "private, no-store".to_string()),
                    ("X-Underhook-Ref".to_string(), ref_id.to_string()),
                ],
                r#"{"error":"cloud_sensor_unavailable"}"#.to_string(),
                false,
                None,
                None,
            );
        }
    };

    let status = upstream_resp.status();
    let is_anti_oracle_error = matches!(
        status,
        StatusCode::FORBIDDEN
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
    );
    let content_type = upstream_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json; charset=utf-8")
        .to_string();
    let upstream_cache_control = upstream_resp
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|v| v.to_str().ok());
    let cache_control = if is_anti_oracle_error
        && !upstream_cache_control.is_some_and(|v| v.to_ascii_lowercase().contains("no-store"))
    {
        "private, no-store".to_string()
    } else {
        upstream_cache_control
            .unwrap_or("private, no-store")
            .to_string()
    };
    let text = if method == "HEAD" {
        String::new()
    } else {
        upstream_resp.text().await.unwrap_or_default()
    };

    let mut out_headers = vec![
        ("Content-Type".to_string(), content_type),
        ("Cache-Control".to_string(), cache_control),
        ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ("X-Robots-Tag".to_string(), "noindex, nofollow".to_string()),
    ];
    if is_anti_oracle_error {
        out_headers.push(("X-Underhook-Ref".to_string(), ref_id.to_string()));
    }
    if endpoint == "t"
        && status.is_success()
        && !text.is_empty()
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(token) = parsed.get("request_token").and_then(|v| v.as_str())
        && !token.is_empty()
        && !token.contains(';')
        && !token.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        let max_age = parsed
            .get("max_age_s")
            .and_then(|v| v.as_i64())
            .unwrap_or(900)
            .clamp(60, 86_400);
        let secure_attr = if secure_cookie { "; Secure" } else { "" };
        out_headers.push((
            "Set-Cookie".to_string(),
            format!(
                "{cookie_name}={token}; Path=/; HttpOnly; SameSite={}; Max-Age={max_age}{secure_attr}",
                same_site.as_str()
            ),
        ));
    }

    build_respond_action_response(status.as_u16(), out_headers, text, false, None, None)
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_upstream(
    state: &ProxyState,
    method: Method,
    path_and_query: &str,
    sanitized_headers: HeaderMap,
    body: Body,
    strip_request_headers: &[String],
    strip_untrusted_proxy_headers: bool,
    add_request_headers: &[(String, String)],
    add_response_headers: &[(String, String)],
    debug_cache_guard: bool,
    slot_guard: Option<SlotGuard>,
    telemetry_event: Option<TelemetryEvent>,
) -> Response {
    let target_url = format!("{}{}", state.config.upstream_base, path_and_query);
    let strip_set: HashSet<String> = strip_request_headers
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut out_headers = HeaderMap::new();
    for (name, value) in &sanitized_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if strip_set.contains(&lower) || lower.starts_with("x-underhook-") {
            continue;
        }
        if strip_untrusted_proxy_headers && is_untrusted_proxy_header(&lower) {
            continue;
        }
        out_headers.append(name.clone(), value.clone());
    }
    for (name, val) in add_request_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(val),
        ) {
            out_headers.insert(hn, hv);
        }
    }

    let is_empty_body = http_body::Body::is_end_stream(&body)
        || http_body::Body::size_hint(&body).exact() == Some(0);
    let mut req_builder = state
        .upstream_client
        .request(method, &target_url)
        .headers(out_headers);
    if !is_empty_body {
        req_builder = req_builder.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }
    let upstream_res = req_builder.send().await;

    let upstream_resp = match upstream_res {
        Ok(r) => r,
        Err(err) => {
            drop(slot_guard);
            let is_timeout = err.is_timeout();
            let safe_path = path_and_query.split('?').next().unwrap_or("/");
            tracing::warn!(
                error = %err.without_url(),
                path = %safe_path,
                "upstream proxy request failed"
            );
            let (status, msg) = if is_timeout {
                (StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout")
            } else {
                (StatusCode::BAD_GATEWAY, "Bad Gateway")
            };
            enqueue_telemetry(state.telemetry.as_ref(), telemetry_event, status.as_u16());
            return (status, msg).into_response();
        }
    };

    let status = upstream_resp.status();
    let resp_hop_by_hop = collect_hop_by_hop_names(upstream_resp.headers(), false);
    let mut final_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if resp_hop_by_hop.contains(&lower) {
            continue;
        }
        final_headers.append(name.clone(), value.clone());
    }
    append_gateway_response_headers(&mut final_headers, add_response_headers);
    if debug_cache_guard {
        apply_debug_cache_guard(&mut final_headers);
    }

    enqueue_telemetry(state.telemetry.as_ref(), telemetry_event, status.as_u16());

    let stream = SlotReleaseStream {
        inner: Box::pin(upstream_resp.bytes_stream()),
        _slot_guard: slot_guard,
    };
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = status;
    *response.headers_mut() = final_headers;
    response
}

async fn proxy_handler(
    State(state): State<ProxyState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response {
    let Some(path_and_query) = is_valid_origin_form_uri(req.uri()).map(str::to_string) else {
        return (StatusCode::BAD_REQUEST, "Bad Request").into_response();
    };
    let (parts, body) = req.into_parts();
    let Ok(clean_headers) = sanitize_incoming_headers(&parts.headers) else {
        return (StatusCode::BAD_REQUEST, "Bad Request").into_response();
    };

    if matches_safe_static_bypass(
        &parts.method,
        &path_and_query,
        &state.config.static_bypass_prefixes,
    ) {
        let strip_untrusted_proxy =
            !state.config.trust_edge_headers && state.config.trusted_proxies.is_empty();
        return forward_to_upstream(
            &state,
            parts.method,
            &path_and_query,
            clean_headers,
            body,
            &[],
            strip_untrusted_proxy,
            &[],
            &[],
            false,
            None,
            None,
        )
        .await;
    }

    let host_header = clean_headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let raw_headers: Vec<(String, String)> = clean_headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_string(), val.to_string()))
        })
        .collect();

    let raw_req = RawHttpRequest {
        method: parts.method.as_str().to_string(),
        raw_path_and_query: path_and_query.clone(),
        host: host_header,
        peer_ip: Some(peer_addr.ip().to_string()),
        is_tls: None,
        headers: raw_headers,
        now_ms: now_ms(),
        entropy_hex: generate_entropy_hex(),
        ..RawHttpRequest::default()
    };

    let action = state.gateway.handle_request(&raw_req);
    match action {
        HttpAction::Exempt {
            strip_request_headers,
        } => {
            forward_to_upstream(
                &state,
                parts.method,
                &path_and_query,
                clean_headers,
                body,
                &strip_request_headers,
                false,
                &[],
                &[],
                false,
                None,
                None,
            )
            .await
        }
        HttpAction::ReadBody {
            max_bytes,
            timeout_ms,
        } => {
            let outcome = match tokio::time::timeout(
                Duration::from_millis(u64::from(timeout_ms).max(1)),
                read_bounded_body(body, max_bytes),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => BodyReadOutcome::TimedOut,
            };
            match state.gateway.complete_first_party_post(&raw_req, &outcome) {
                HttpAction::Respond {
                    status,
                    headers,
                    body,
                    debug_cache_guard,
                    telemetry_event,
                    ..
                } => build_respond_action_response(
                    status,
                    headers,
                    body,
                    debug_cache_guard,
                    telemetry_event,
                    state.telemetry.as_ref(),
                ),
                _ => (StatusCode::BAD_REQUEST, "Bad Request").into_response(),
            }
        }
        HttpAction::RelayCloudSensor {
            endpoint,
            method,
            max_body_bytes,
            timeout_ms,
            visitor_ip,
            visitor_ua,
            visitor_host,
            visitor_accept_encoding,
            visitor_ja4,
            visitor_h2_pseudo,
            wire_order_drift,
            visitor_plain_http,
            cookie_name,
            same_site,
            secure_cookie,
            ref_id,
        } => {
            relay_cloud_sensor_request(
                &state,
                &endpoint,
                &method,
                max_body_bytes,
                timeout_ms,
                visitor_ip.as_deref(),
                &visitor_ua,
                visitor_host.as_deref(),
                visitor_accept_encoding.as_deref(),
                visitor_ja4.as_deref(),
                visitor_h2_pseudo.as_deref(),
                wire_order_drift,
                visitor_plain_http,
                &cookie_name,
                same_site,
                secure_cookie,
                &ref_id,
                body,
            )
            .await
        }
        HttpAction::Respond {
            status,
            headers,
            body,
            debug_cache_guard,
            telemetry_event,
            ..
        } => build_respond_action_response(
            status,
            headers,
            body,
            debug_cache_guard,
            telemetry_event,
            state.telemetry.as_ref(),
        ),
        HttpAction::Forward {
            strip_request_headers,
            add_request_headers,
            add_response_headers,
            debug_cache_guard,
            slot_token,
            telemetry_event,
            ..
        } => {
            let slot_guard = slot_token.map(|token| SlotGuard {
                gateway: state.gateway.clone(),
                token,
            });
            forward_to_upstream(
                &state,
                parts.method,
                &path_and_query,
                clean_headers,
                body,
                &strip_request_headers,
                false,
                &add_request_headers,
                &add_response_headers,
                debug_cache_guard,
                slot_guard,
                telemetry_event,
            )
            .await
        }
    }
}

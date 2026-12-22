use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE, ETAG, HOST, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use std::io::Write as _;
use tokio::net::TcpListener;
use underhook_core::classify::IntelligenceData;
use underhook_core::remote_policy::{
    HostPolicyOverlay, POLICY_OVERLAY_SCHEMA_VERSION_V2, PolicyOverlay, PolicyOverlayMode,
    RemoteBotAction,
};
use underhook_core::signal::{
    FEED_ENVELOPE_SCHEMA_VERSION_V2, SignedFeedEnvelope, build_feed_canonical_string,
};
use underhook_gateway::Gateway;
use underhook_proxy::config::ProxyAppConfig;
use underhook_proxy::feed_sync::{FeedKind, SyncOutcome, build_feed_http_client, sync_once};
use underhook_proxy::proxy::{ProxyState, build_router, matches_safe_static_bypass};
use underhook_proxy::telemetry::spawn_telemetry_batcher;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn sign_envelope(
    sk: &SigningKey,
    key_id: &str,
    version: u32,
    issued_at_ms: i64,
    expires_at_ms: i64,
    data: &IntelligenceData,
) -> SignedFeedEnvelope {
    let payload_json = serde_json::to_string(data).unwrap();
    let mut env = SignedFeedEnvelope {
        schema_version: FEED_ENVELOPE_SCHEMA_VERSION_V2,
        key_id: Some(key_id.to_string()),
        version,
        issued_at_ms,
        expires_at_ms,
        payload_json,
        signature_b64: String::new(),
    };
    let canonical = build_feed_canonical_string(&env).unwrap();
    let sig = sk.sign(canonical.as_bytes());
    env.signature_b64 = BASE64_STANDARD.encode(sig.to_bytes());
    env
}

type SeenRequests = Arc<Mutex<Vec<(String, String, HashMap<String, String>)>>>;
type CapturedBatches = Arc<Mutex<Vec<(HashMap<String, String>, Value)>>>;

async fn spawn_upstream() -> (SocketAddr, SeenRequests) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    let app = Router::new().fallback(any(move |req: Request<Body>| {
        let seen = Arc::clone(&seen_clone);
        async move {
            let method = req.method().as_str().to_string();
            let uri = req.uri().to_string();
            let mut hdrs = HashMap::new();
            for (k, v) in req.headers() {
                if let Ok(s) = v.to_str() {
                    hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                }
            }
            seen.lock()
                .unwrap()
                .push((method, uri.clone(), hdrs.clone()));

            if uri == "/gzip" {
                let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                enc.write_all(b"compressed-payload").unwrap();
                let gz = enc.finish().unwrap();
                return (
                    StatusCode::OK,
                    [
                        (CONTENT_TYPE, HeaderValue::from_static("text/plain")),
                        (CONTENT_ENCODING, HeaderValue::from_static("gzip")),
                    ],
                    gz,
                )
                    .into_response();
            }

            let mut resp = (
                StatusCode::OK,
                json!({
                    "upstream_uri": uri,
                    "host": hdrs.get("host").cloned(),
                    "has_custom_hop": hdrs.contains_key("x-hop-secret"),
                    "has_underhook_hdr": hdrs.keys().any(|k| k.starts_with("x-underhook-")),
                })
                .to_string(),
            )
                .into_response();
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp.headers_mut()
                .append(SET_COOKIE, HeaderValue::from_static("a=1; Path=/"));
            resp.headers_mut()
                .append(SET_COOKIE, HeaderValue::from_static("b=2; Path=/"));
            resp
        }
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, seen)
}

type CapturedSensorRequests = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

#[derive(Clone)]
struct MockCloudState {
    tenant_gz: Vec<u8>,
    events_received: CapturedBatches,
    sensor_requests: CapturedSensorRequests,
}

async fn spawn_mock_cloud(
    tenant_env: &SignedFeedEnvelope,
) -> (SocketAddr, CapturedBatches, CapturedSensorRequests) {
    let mut t_enc = GzEncoder::new(Vec::new(), Compression::fast());
    t_enc
        .write_all(&serde_json::to_vec(tenant_env).unwrap())
        .unwrap();
    let tenant_gz = t_enc.finish().unwrap();

    let events_received = Arc::new(Mutex::new(Vec::new()));
    let sensor_requests = Arc::new(Mutex::new(Vec::new()));
    let state = MockCloudState {
        tenant_gz,
        events_received: Arc::clone(&events_received),
        sensor_requests: Arc::clone(&sensor_requests),
    };

    let app = Router::new()
        .route(
            "/v1/feeds/bundle",
            get(
                |State(st): State<MockCloudState>, req: Request<Body>| async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok());
                    if auth != Some("Bearer test-key-123") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    if req
                        .headers()
                        .get("if-none-match")
                        .and_then(|v| v.to_str().ok())
                        == Some("\"tenant-etag-1\"")
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    (
                        StatusCode::OK,
                        [
                            (CONTENT_TYPE, HeaderValue::from_static("application/json")),
                            (CONTENT_ENCODING, HeaderValue::from_static("gzip")),
                            (ETAG, HeaderValue::from_static("\"tenant-etag-1\"")),
                        ],
                        st.tenant_gz,
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/sensor/c",
            get(
                |State(st): State<MockCloudState>, req: Request<Body>| async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok());
                    if auth != Some("Bearer test-key-123") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let mut hdrs = HashMap::new();
                    for (k, v) in req.headers() {
                        if let Ok(s) = v.to_str() {
                            hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    st.sensor_requests
                        .lock()
                        .unwrap()
                        .push(("c".to_string(), hdrs));
                    (
                        StatusCode::OK,
                        [(
                            CONTENT_TYPE,
                            HeaderValue::from_static("application/json; charset=utf-8"),
                        )],
                        r#"{"c":"mock-challenge","cid":"cid-123","d":8,"exp":1999999999}"#,
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/sensor/t",
            post(
                |State(st): State<MockCloudState>, req: Request<Body>| async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok());
                    if auth != Some("Bearer test-key-123") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let mut hdrs = HashMap::new();
                    for (k, v) in req.headers() {
                        if let Ok(s) = v.to_str() {
                            hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    st.sensor_requests
                        .lock()
                        .unwrap()
                        .push(("t".to_string(), hdrs));
                    let bytes = axum::body::to_bytes(req.into_body(), 16 * 1024)
                        .await
                        .unwrap();
                    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                        return (
                            StatusCode::BAD_REQUEST,
                            [(
                                CONTENT_TYPE,
                                HeaderValue::from_static("application/json; charset=utf-8"),
                            )],
                            r#"{"error":"invalid_payload"}"#,
                        )
                            .into_response();
                    };
                    if val.get("n").and_then(|v| v.as_str()) == Some("reject-me") {
                        return (
                            StatusCode::FORBIDDEN,
                            [(
                                CONTENT_TYPE,
                                HeaderValue::from_static("application/json; charset=utf-8"),
                            )],
                            r#"{"error":"verification_failed"}"#,
                        )
                            .into_response();
                    }
                    let valid = val.get("c").and_then(|v| v.as_str()).is_some()
                        && val.get("n").and_then(|v| v.as_str()).is_some()
                        && val.get("e").and_then(|v| v.as_str()).is_some()
                        && val.get("p").is_some();
                    if valid {
                        return (
                            StatusCode::OK,
                            [(
                                CONTENT_TYPE,
                                HeaderValue::from_static("application/json; charset=utf-8"),
                            )],
                            r#"{"request_token":"uh_rt2.mockpayload.mocksig","expires_at":1999999999,"max_age_s":900}"#,
                        )
                            .into_response();
                    }
                    (StatusCode::BAD_REQUEST, r#"{"error":"invalid_payload"}"#).into_response()
                },
            ),
        )
        .route(
            "/v1/events",
            post(
                |State(st): State<MockCloudState>, req: Request<Body>| async move {
                    let mut hdrs = HashMap::new();
                    for (k, v) in req.headers() {
                        if let Ok(s) = v.to_str() {
                            hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                        .await
                        .unwrap();
                    let payload: Value = serde_json::from_slice(&bytes).unwrap();
                    st.events_received.lock().unwrap().push((hdrs, payload));
                    (StatusCode::ACCEPTED, "{\"accepted\":1}").into_response()
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, events_received, sensor_requests)
}

#[tokio::test]
async fn proxy_end_to_end_fidelity_authenticated_feed_sync_first_party_and_telemetry() {
    let (upstream_addr, seen) = spawn_upstream().await;

    let sk = SigningKey::from_bytes(&[55u8; 32]);
    let pubkey_b64 = BASE64_STANDARD.encode(sk.verifying_key().as_bytes());
    let now = now_ms();
    let tenant_tag = "abcdef0123456789abcdef0123456789";

    let mut host_policies = BTreeMap::new();
    host_policies.insert(
        "protected.example.com".to_string(),
        HostPolicyOverlay {
            bot_policies: BTreeMap::from([("gptbot".to_string(), RemoteBotAction::Block)]),
            ..HostPolicyOverlay::default()
        },
    );
    let tenant_data = IntelligenceData {
        datacenter_cidrs: vec!["198.51.100.0/24".to_string(), "203.0.113.0/24".to_string()],
        hosting_asns: vec![24940],
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            mode: PolicyOverlayMode::Enforce,
            revision: 7,
            tenant_tag: Some(tenant_tag.to_string()),
            issued_at_ms: Some(now - 10_000),
            expires_at_ms: Some(now + 900_000),
            bot_policies: BTreeMap::new(),
            host_policies,
        }),
        ..IntelligenceData::default()
    };

    let tenant_env = sign_envelope(
        &sk,
        "uhk_test",
        15,
        now - 10_000,
        now + 900_000,
        &tenant_data,
    );
    let (cloud_addr, events_received, sensor_requests) = spawn_mock_cloud(&tenant_env).await;

    let mut env_map = HashMap::new();
    env_map.insert(
        "UNDERHOOK_UPSTREAM".into(),
        format!("http://{upstream_addr}"),
    );
    env_map.insert("UNDERHOOK_LISTEN".into(), "127.0.0.1:0".into());
    env_map.insert("UNDERHOOK_MODE".into(), "live".into());
    env_map.insert("UNDERHOOK_TENANT_TAG".into(), tenant_tag.into());
    env_map.insert("UNDERHOOK_ENDPOINT".into(), format!("http://{cloud_addr}"));
    env_map.insert("UNDERHOOK_API_KEY".into(), "test-key-123".into());
    env_map.insert("UNDERHOOK_FEED_PUBLIC_KEY".into(), pubkey_b64.clone());
    env_map.insert(
        "UNDERHOOK_FIRST_PARTY_SECRET".into(),
        "0123456789abcdef0123456789abcdef".into(),
    );
    env_map.insert("UNDERHOOK_SERVE_FIRST_PARTY".into(), "true".into());
    env_map.insert("UNDERHOOK_ACQUIRE_SLOT".into(), "true".into());
    env_map.insert("UNDERHOOK_ROUTINE_ALLOW_SAMPLE_RATE".into(), "1".into());
    env_map.insert("UNDERHOOK_STATIC_BYPASS_PREFIXES".into(), "/assets/".into());

    let cfg = ProxyAppConfig::from_map(&env_map).expect("valid config");
    let gateway = Gateway::new(cfg.build_gateway_config()).expect("gateway init");

    // 1. Authenticated /v1/feeds/bundle rejects missing API key and loads signed tenant + intel bundle.
    let feed_client = build_feed_http_client().unwrap();
    let unauth_err = sync_once(
        &feed_client,
        &gateway,
        FeedKind::TenantBundle,
        &format!("http://{cloud_addr}/v1/feeds/bundle"),
        None,
        &pubkey_b64,
        None,
    )
    .await;
    assert!(unauth_err.is_err(), "feed sync must reject missing API key");

    let r1 = sync_once(
        &feed_client,
        &gateway,
        FeedKind::TenantBundle,
        &format!("http://{cloud_addr}/v1/feeds/bundle"),
        Some("test-key-123"),
        &pubkey_b64,
        None,
    )
    .await
    .expect("tenant bundle sync");
    assert!(matches!(
        r1,
        SyncOutcome::Updated {
            version: Some(15),
            policy_revision: Some(7),
            ..
        }
    ));

    // Conditional 304 on unchanged ETag.
    let r1_304 = sync_once(
        &feed_client,
        &gateway,
        FeedKind::TenantBundle,
        &format!("http://{cloud_addr}/v1/feeds/bundle"),
        Some("test-key-123"),
        &pubkey_b64,
        Some("\"tenant-etag-1\""),
    )
    .await
    .expect("tenant 304 sync");
    assert_eq!(r1_304, SyncOutcome::NotModified);

    let telemetry_handle = spawn_telemetry_batcher(&cfg, gateway.clone())
        .unwrap()
        .expect("telemetry enabled");
    let state = ProxyState::new(cfg.clone(), gateway, Some(telemetry_handle.sender())).unwrap();
    let proxy_router = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (proxy_shutdown_tx, proxy_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let proxy_server = tokio::spawn(async move {
        axum::serve(
            listener,
            proxy_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = proxy_shutdown_rx.await;
        })
        .await
        .unwrap();
    });

    let client = reqwest::Client::builder()
        .no_gzip()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 2. Healthz responds directly without calling upstream.
    let health = client
        .get(format!("http://{proxy_addr}/_underhook/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let health_json: Value = health.json().await.unwrap();
    assert_eq!(health_json["policy_revision"], 7);
    assert_eq!(health_json["intel_version"], 15);
    assert!(seen.lock().unwrap().is_empty());

    // 3. Normal forwarded request preserves Host (even under `Connection: host` smuggling),
    //    multi-value Set-Cookie, strips custom hop-by-hop headers, and strips non-UTF-8 `X-Underhook-*`.
    let non_utf8_hdr = HeaderValue::from_bytes(b"Googlebot\xff").unwrap();
    let ok_resp = client
        .get(format!("http://{proxy_addr}/articles/1?q=eu"))
        .header(HOST, "other.example.com")
        .header("Connection", "keep-alive, host, X-Hop-Secret")
        .header("X-Hop-Secret", "drop-me")
        .header("X-Underhook-Verified-Bot", non_utf8_hdr)
        .header(
            "User-Agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
        )
        .header("Sec-Fetch-Mode", "navigate")
        .header("Sec-Fetch-Site", "none")
        .header("Sec-Fetch-Dest", "document")
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let cookies: Vec<&str> = ok_resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);
    let ok_body: Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_body["host"], "other.example.com");
    assert_eq!(ok_body["has_custom_hop"], false);
    assert_eq!(
        ok_body["has_underhook_hdr"], true,
        "live mode stamps server-generated X-Underhook-* headers"
    );

    // 4. Raw gzip upstream response passes through without proxy decompression.
    let gz_resp = client
        .get(format!("http://{proxy_addr}/gzip"))
        .header(
            "User-Agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
        )
        .header("Sec-Fetch-Mode", "navigate")
        .header("Sec-Fetch-Site", "none")
        .header("Sec-Fetch-Dest", "document")
        .send()
        .await
        .unwrap();
    assert_eq!(gz_resp.status(), StatusCode::OK);
    assert_eq!(
        gz_resp
            .headers()
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let gz_bytes = gz_resp.bytes().await.unwrap();
    assert_eq!(&gz_bytes[..2], &[0x1f, 0x8b], "must stay raw gzip bytes");

    // 5. Host-scoped policy blocks GPTBot on protected.example.com even after Global Intel reload.
    let blocked = client
        .get(format!("http://{proxy_addr}/docs"))
        .header(HOST, "protected.example.com")
        .header(
            "User-Agent",
            "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    // 6. First-party GET /_uh/c and POST /_uh/t relay to Underhook Cloud /v1/sensor/*
    //    and mint the first-party HttpOnly cookie on a valid Cloud token response.
    let sensor_ua =
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36";
    let fp_get = client
        .get(format!("http://{proxy_addr}/_uh/c"))
        .header("User-Agent", sensor_ua)
        .send()
        .await
        .unwrap();
    assert_eq!(fp_get.status(), StatusCode::OK);
    let fp_json: Value = fp_get.json().await.unwrap();
    assert_eq!(fp_json["c"], "mock-challenge");
    assert_eq!(fp_json["cid"], "cid-123");
    assert_eq!(fp_json["d"], 8);
    assert_eq!(fp_json["exp"], 1999999999);

    let fp_post = client
        .post(format!("http://{proxy_addr}/_uh/t"))
        .header("User-Agent", sensor_ua)
        .header(CONTENT_TYPE, "application/json")
        .header("Origin", format!("http://{proxy_addr}"))
        .header("Sec-Fetch-Site", "same-origin")
        .body("not-json")
        .send()
        .await
        .unwrap();
    assert_eq!(fp_post.status(), StatusCode::BAD_REQUEST);
    let fp_post_json: Value = fp_post.json().await.unwrap();
    assert_eq!(fp_post_json["error"], "invalid_payload");

    let fp_post_ok = client
        .post(format!("http://{proxy_addr}/_uh/t"))
        .header("User-Agent", sensor_ua)
        .header("Accept-Encoding", "gzip")
        .header(CONTENT_TYPE, "application/json")
        .header("Origin", format!("http://{proxy_addr}"))
        .header("Sec-Fetch-Site", "same-origin")
        .body(r#"{"c":"mock-challenge","n":"nonce-1","e":"enc-payload","p":{"tz":"UTC"}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(fp_post_ok.status(), StatusCode::OK);
    let fp_ok_json: Value = fp_post_ok.json().await.unwrap();
    assert_eq!(fp_ok_json["request_token"], "uh_rt2.mockpayload.mocksig");
    assert_eq!(fp_ok_json["expires_at"], 1999999999);
    assert!(fp_ok_json.get("ok").is_none());

    // Re-issue POST /_uh/t to inspect Set-Cookie directly (json() consumed response above).
    let fp_post_cookie = client
        .post(format!("http://{proxy_addr}/_uh/t"))
        .header("User-Agent", sensor_ua)
        .header(CONTENT_TYPE, "application/json")
        .header("Origin", format!("http://{proxy_addr}"))
        .header("Sec-Fetch-Site", "same-origin")
        .body(r#"{"c":"mock-challenge","n":"nonce-2","e":"enc-payload","p":{"tz":"UTC"}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(fp_post_cookie.status(), StatusCode::OK);
    let set_cookie = fp_post_cookie
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        set_cookie.contains("__uh_rt=uh_rt2.mockpayload.mocksig")
            && set_cookie.contains("HttpOnly")
            && set_cookie.contains("SameSite=Lax")
            && set_cookie.contains("Max-Age=900"),
        "expected relayed Cloud token cookie, got: {set_cookie}"
    );

    // Assert forwarded visitor headers on both /v1/sensor/c and /v1/sensor/t.
    {
        let recorded = sensor_requests.lock().unwrap();
        let (_, c_hdrs) = recorded
            .iter()
            .find(|(ep, _)| ep == "c")
            .expect("expected /v1/sensor/c call");
        assert_eq!(
            c_hdrs.get("x-underhook-visitor-ip").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            c_hdrs.get("x-underhook-visitor-ua").map(String::as_str),
            Some(sensor_ua)
        );
        assert_eq!(
            c_hdrs.get("x-underhook-host").map(String::as_str),
            Some(proxy_addr.to_string().as_str())
        );

        let (_, t_hdrs) = recorded
            .iter()
            .find(|(ep, _)| ep == "t")
            .expect("expected /v1/sensor/t call");
        assert_eq!(
            t_hdrs.get("x-underhook-visitor-ip").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            t_hdrs.get("x-underhook-visitor-ua").map(String::as_str),
            Some(sensor_ua)
        );
        assert_eq!(
            t_hdrs.get("x-underhook-host").map(String::as_str),
            Some(proxy_addr.to_string().as_str())
        );
        assert_eq!(
            recorded
                .iter()
                .filter(|(ep, _)| ep == "t")
                .find_map(|(_, h)| h
                    .get("x-underhook-visitor-accept-encoding")
                    .map(String::as_str)),
            Some("gzip")
        );
    }

    // 6b. Negative sensor relay checks: cross-site CSRF 403, Cloud 403, oversized 413.
    let csrf_403 = client
        .post(format!("http://{proxy_addr}/_uh/t"))
        .header("User-Agent", sensor_ua)
        .header(CONTENT_TYPE, "application/json")
        .header("Origin", "https://evil.example")
        .header("Sec-Fetch-Site", "cross-site")
        .body(r#"{"c":"mock-challenge","n":"nonce-1","e":"enc","p":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_403.status(), StatusCode::FORBIDDEN);
    assert!(csrf_403.headers().get(SET_COOKIE).is_none());
    assert!(
        csrf_403
            .headers()
            .get("x-underhook-ref")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("uh_ref_"))
    );

    let cloud_403 = client
        .post(format!("http://{proxy_addr}/_uh/t"))
        .header("User-Agent", sensor_ua)
        .header(CONTENT_TYPE, "application/json")
        .header("Origin", format!("http://{proxy_addr}"))
        .header("Sec-Fetch-Site", "same-origin")
        .body(r#"{"c":"mock-challenge","n":"reject-me","e":"enc","p":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(cloud_403.status(), StatusCode::FORBIDDEN);
    assert!(cloud_403.headers().get(SET_COOKIE).is_none());
    assert!(
        cloud_403
            .headers()
            .get("x-underhook-ref")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("uh_ref_"))
    );
    assert!(
        cloud_403
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("no-store"))
    );

    let oversized_413 = client
        .post(format!("http://{proxy_addr}/_uh/t"))
        .header("User-Agent", sensor_ua)
        .header(CONTENT_TYPE, "application/json")
        .header("Origin", format!("http://{proxy_addr}"))
        .header("Sec-Fetch-Site", "same-origin")
        .body("x".repeat(9_000))
        .send()
        .await
        .unwrap();
    assert_eq!(oversized_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        oversized_413
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("no-store"))
    );

    // 6c. Unconfigured cloud relay returns 503 with X-Underhook-Ref and Cache-Control: no-store.
    let mut no_cloud_env = HashMap::new();
    no_cloud_env.insert(
        "UNDERHOOK_UPSTREAM".into(),
        format!("http://{upstream_addr}"),
    );
    no_cloud_env.insert("UNDERHOOK_LISTEN".into(), "127.0.0.1:0".into());
    no_cloud_env.insert("UNDERHOOK_SERVE_FIRST_PARTY".into(), "true".into());
    let no_cloud_cfg = ProxyAppConfig::from_map(&no_cloud_env).expect("valid no-cloud config");
    let no_cloud_gw = Gateway::new(no_cloud_cfg.build_gateway_config()).expect("no-cloud gw");
    let no_cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let no_cloud_addr = no_cloud_listener.local_addr().unwrap();
    let (nc_tx, nc_rx) = tokio::sync::oneshot::channel::<()>();
    let nc_server = tokio::spawn(async move {
        let state = ProxyState::new(no_cloud_cfg, no_cloud_gw, None).unwrap();
        let router = build_router(state);
        axum::serve(
            no_cloud_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = nc_rx.await;
        })
        .await
        .unwrap();
    });
    let unconfigured_503 = client
        .get(format!("http://{no_cloud_addr}/_uh/c"))
        .header("User-Agent", sensor_ua)
        .send()
        .await
        .unwrap();
    assert_eq!(unconfigured_503.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        unconfigured_503
            .headers()
            .get("x-underhook-ref")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("uh_ref_"))
    );
    assert!(
        unconfigured_503
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("no-store"))
    );
    let _ = nc_tx.send(());
    nc_server.await.unwrap();

    // 7. Static bypass skips gateway for clean /assets/app.js and scrubs X-Underhook-* headers.
    let asset_resp = client
        .get(format!("http://{proxy_addr}/assets/app.js"))
        .header("X-Underhook-Verified-Bot", "spoofed")
        .send()
        .await
        .unwrap();
    assert_eq!(asset_resp.status(), StatusCode::OK);
    let asset_json: Value = asset_resp.json().await.unwrap();
    assert_eq!(asset_json["has_underhook_hdr"], false);

    // 8. Shut down proxy server so its TelemetrySender clone drops, then flush telemetry immediately.
    drop(client);
    let _ = proxy_shutdown_tx.send(());
    proxy_server.await.unwrap();
    telemetry_handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let batches = events_received.lock().unwrap().clone();
    assert!(!batches.is_empty(), "expected flushed telemetry batch");
    let (hdrs, batch) = &batches[0];
    assert_eq!(
        hdrs.get("x-underhook-protocol").map(String::as_str),
        Some("1")
    );
    assert!(
        hdrs.get("x-underhook-sdk")
            .is_some_and(|v| v.starts_with("underhook-proxy/"))
    );
    assert!(
        hdrs.get("user-agent")
            .is_some_and(|v| v.starts_with("underhook-proxy/"))
    );
    assert_eq!(batch["sdk"]["name"], "underhook-proxy");
    assert_eq!(batch["sdk"]["runtime"], "rust");
    assert_eq!(batch["sdk"]["mode"], "live");
    assert_eq!(batch["sdk"]["privacy_mode"], "prefix_only");
    assert_eq!(batch["sdk"]["policy_revision"], 7);
    assert_eq!(batch["sdk"]["intel_version"], 15);
    let events = batch["events"].as_array().unwrap();
    assert!(events.iter().any(|e| e["status"] == 200));
    assert!(events.iter().any(|e| e["status"] == 403));
}

#[test]
fn static_bypass_rejects_traversal_and_encoded_separators() {
    let prefixes = vec!["/assets/".to_string()];
    assert!(matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/app.js?v=1",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::POST,
        "/assets/app.js",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/../admin",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/%2e%2e/admin",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/%2fsecret",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/a;b",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/a%3bb",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/%ZZ",
        &prefixes
    ));
    assert!(!matches_safe_static_bypass(
        &http::Method::GET,
        "/assets/%2",
        &prefixes
    ));
}

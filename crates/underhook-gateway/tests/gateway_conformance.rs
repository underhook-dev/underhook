use serde::Deserialize;
use underhook_core::browser_token::issue_opaque_hmac_token;
use underhook_core::classify::IntelligenceData;
use underhook_core::presets::Mode;
use underhook_gateway::Gateway;
use underhook_gateway::config::{AuthShieldConfig, FirstPartyConfig, GatewayConfig};
use underhook_gateway::shields::default_key_check_per_block;
use underhook_gateway::types::{
    AuthOutcome, BlockedScope, ExternalBucketDenial, HttpAction, RawHttpRequest, RespondKind,
};

#[derive(Deserialize)]
struct ConformanceFile {
    cases: Vec<ConformanceCase>,
}

#[derive(Deserialize)]
struct ConformanceCase {
    id: String,
    config: GatewayConfig,
    #[serde(default)]
    intelligence: Option<IntelligenceData>,
    request: RawHttpRequest,
    expect: ConformanceExpect,
}

#[derive(Deserialize, Default)]
struct ConformanceExpect {
    action: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    body_empty: Option<bool>,
    #[serde(default)]
    body_not_contains: Vec<String>,
    #[serde(default)]
    debug_cache_guard: Option<bool>,
    #[serde(default)]
    telemetry_tier: Option<String>,
    #[serde(default)]
    telemetry_site: Option<String>,
    #[serde(default)]
    telemetry_has_ip: Option<bool>,
    #[serde(default)]
    telemetry_has_ua: Option<bool>,
    #[serde(default)]
    telemetry_client_ip: Option<String>,
    #[serde(default)]
    telemetry_reason: Option<String>,
    #[serde(default)]
    telemetry_reasons: Vec<String>,
    #[serde(default)]
    telemetry_conclusion: Option<String>,
    #[serde(default)]
    telemetry_enforced_conclusion: Option<String>,
    #[serde(default)]
    decision_conclusion: Option<String>,
    #[serde(default)]
    decision_enforced_conclusion: Option<String>,
    #[serde(default)]
    decision_client_kind: Option<String>,
    #[serde(default)]
    decision_bot_name: Option<String>,
    #[serde(default)]
    decision_traffic_category: Option<String>,
    #[serde(default)]
    decision_status_override: Option<u16>,
    #[serde(default)]
    decision_status_override_absent: Option<bool>,
    #[serde(default)]
    strip_contains: Vec<String>,
    #[serde(default)]
    header_contains: Option<(String, String)>,
    #[serde(default)]
    headers_contain: Vec<(String, String)>,
    #[serde(default)]
    request_header_contains: Option<(String, String)>,
}

#[test]
fn gateway_conformance_corpus_passes_all_vectors() {
    let raw = include_str!("../../../spec/gateway-conformance.json");
    let corpus: ConformanceFile =
        serde_json::from_str(raw).expect("valid gateway-conformance.json");
    assert!(
        corpus.cases.len() >= 60,
        "expected >= 60 conformance vectors, got {}",
        corpus.cases.len()
    );

    for case in corpus.cases {
        let gw = Gateway::new(case.config)
            .unwrap_or_else(|e| panic!("case {} failed to build gateway: {e}", case.id));
        if let Some(intel) = case.intelligence {
            gw.load_intelligence(intel);
        }
        let action = gw.handle_request(&case.request);
        match (case.expect.action.as_str(), action) {
            (
                "exempt",
                HttpAction::Exempt {
                    strip_request_headers,
                },
            ) => {
                for expected in &case.expect.strip_contains {
                    assert!(
                        strip_request_headers
                            .iter()
                            .any(|h| h.eq_ignore_ascii_case(expected)),
                        "case {} missing strip header {expected}; got {strip_request_headers:?}",
                        case.id
                    );
                }
            }
            ("read_body", HttpAction::ReadBody { max_bytes, .. }) => {
                if let Some(exp) = case.expect.max_bytes {
                    assert_eq!(max_bytes, exp, "case {} max_bytes mismatch", case.id);
                }
            }
            ("relay_cloud_sensor", HttpAction::RelayCloudSensor { max_body_bytes, .. }) => {
                if let Some(exp) = case.expect.max_bytes {
                    assert_eq!(max_body_bytes, exp, "case {} max_bytes mismatch", case.id);
                }
            }
            (
                "respond",
                HttpAction::Respond {
                    kind,
                    status,
                    headers,
                    body,
                    decision,
                    telemetry_event,
                    ..
                },
            ) => {
                if let Some(exp_kind) = &case.expect.kind {
                    let got_kind = serde_json::to_value(kind).unwrap();
                    assert_eq!(
                        got_kind.as_str(),
                        Some(exp_kind.as_str()),
                        "case {} kind mismatch",
                        case.id
                    );
                }
                if let Some(exp_status) = case.expect.status {
                    assert_eq!(status, exp_status, "case {} status mismatch", case.id);
                }
                if let Some(true) = case.expect.body_empty {
                    assert!(body.is_empty(), "case {} expected empty body", case.id);
                }
                if !case.expect.body_not_contains.is_empty() {
                    let body_lower = body.to_ascii_lowercase();
                    for forbidden in &case.expect.body_not_contains {
                        assert!(
                            !body_lower.contains(&forbidden.to_ascii_lowercase()),
                            "case {} response body leaked forbidden substring {forbidden:?}: {body}",
                            case.id
                        );
                    }
                }
                if let Some((hk, hv)) = &case.expect.header_contains {
                    assert!(
                        headers
                            .iter()
                            .any(|(k, v)| k.eq_ignore_ascii_case(hk) && v.contains(hv)),
                        "case {} missing header {hk} containing {hv}; got {headers:?}",
                        case.id
                    );
                }
                for (hk, hv) in &case.expect.headers_contain {
                    assert!(
                        headers
                            .iter()
                            .any(|(k, v)| k.eq_ignore_ascii_case(hk) && v.contains(hv)),
                        "case {} missing header {hk} containing {hv}; got {headers:?}",
                        case.id
                    );
                }
                if let Some(exp_ck) = &case.expect.decision_client_kind {
                    let dec = decision.as_ref().expect("respond decision present");
                    assert_eq!(
                        dec.client_kind.as_str(),
                        exp_ck,
                        "case {} client_kind",
                        case.id
                    );
                }
                if let Some(exp_bot) = &case.expect.decision_bot_name {
                    let dec = decision.as_ref().expect("respond decision present");
                    assert_eq!(
                        dec.bot_name.as_deref(),
                        Some(exp_bot.as_str()),
                        "case {} bot_name",
                        case.id
                    );
                }
                if let Some(exp_cat) = &case.expect.decision_traffic_category {
                    let dec = decision.as_ref().expect("respond decision present");
                    assert_eq!(
                        dec.traffic_category.as_str(),
                        exp_cat,
                        "case {} traffic_category",
                        case.id
                    );
                }
                if let Some(exp_c) = &case.expect.decision_conclusion {
                    let dec = decision.as_ref().expect("respond decision present");
                    assert_eq!(
                        dec.conclusion.as_str(),
                        exp_c,
                        "case {} conclusion",
                        case.id
                    );
                }
                if let Some(exp_ec) = &case.expect.decision_enforced_conclusion {
                    let dec = decision.as_ref().expect("respond decision present");
                    assert_eq!(
                        dec.enforced_conclusion.as_str(),
                        exp_ec,
                        "case {} enforced_conclusion",
                        case.id
                    );
                }
                if let Some(exp_so) = case.expect.decision_status_override {
                    let dec = decision.as_ref().expect("respond decision present");
                    assert_eq!(
                        dec.status_override,
                        Some(exp_so),
                        "case {} status_override",
                        case.id
                    );
                }
                if case.expect.decision_status_override_absent == Some(true) {
                    let dec = decision.as_ref().expect("respond decision present");
                    assert_eq!(
                        dec.status_override, None,
                        "case {} expected absent status_override",
                        case.id
                    );
                }
                if let Some(exp_reason) = &case.expect.telemetry_reason {
                    let ev = telemetry_event
                        .as_ref()
                        .expect("respond telemetry_event present");
                    assert!(
                        ev.reasons.iter().any(|r| r == exp_reason),
                        "case {} missing telemetry reason {exp_reason}; got {:?}",
                        case.id,
                        ev.reasons
                    );
                }
                for exp_reason in &case.expect.telemetry_reasons {
                    let ev = telemetry_event
                        .as_ref()
                        .expect("respond telemetry_event present");
                    assert!(
                        ev.reasons.iter().any(|r| r == exp_reason),
                        "case {} missing telemetry reason {exp_reason}; got {:?}",
                        case.id,
                        ev.reasons
                    );
                }
                if let Some(exp_c) = &case.expect.telemetry_conclusion {
                    let ev = telemetry_event
                        .as_ref()
                        .expect("respond telemetry_event present");
                    assert_eq!(
                        ev.conclusion.as_str(),
                        exp_c,
                        "case {} respond telemetry conclusion",
                        case.id
                    );
                }
                if let Some(exp_ec) = &case.expect.telemetry_enforced_conclusion {
                    let ev = telemetry_event
                        .as_ref()
                        .expect("respond telemetry_event present");
                    assert_eq!(
                        ev.enforced_conclusion.as_str(),
                        exp_ec,
                        "case {} respond telemetry enforced_conclusion",
                        case.id
                    );
                }
            }
            (
                "forward",
                HttpAction::Forward {
                    strip_request_headers,
                    add_request_headers,
                    add_response_headers,
                    debug_cache_guard,
                    decision,
                    telemetry_event,
                    ..
                },
            ) => {
                for expected in &case.expect.strip_contains {
                    assert!(
                        strip_request_headers
                            .iter()
                            .any(|h| h.eq_ignore_ascii_case(expected)),
                        "case {} missing strip header {expected}; got {strip_request_headers:?}",
                        case.id
                    );
                }
                if let Some((hk, hv)) = &case.expect.header_contains {
                    assert!(
                        add_response_headers
                            .iter()
                            .any(|(k, v)| k.eq_ignore_ascii_case(hk) && v.contains(hv)),
                        "case {} missing add_response_header {hk} containing {hv}; got {add_response_headers:?}",
                        case.id
                    );
                }
                for (hk, hv) in &case.expect.headers_contain {
                    assert!(
                        add_response_headers
                            .iter()
                            .any(|(k, v)| k.eq_ignore_ascii_case(hk) && v.contains(hv)),
                        "case {} missing add_response_header {hk} containing {hv}; got {add_response_headers:?}",
                        case.id
                    );
                }
                if let Some((rk, rv)) = &case.expect.request_header_contains {
                    assert!(
                        add_request_headers
                            .iter()
                            .any(|(k, v)| k.eq_ignore_ascii_case(rk) && v.contains(rv)),
                        "case {} missing add_request_header {rk} containing {rv}; got {add_request_headers:?}",
                        case.id
                    );
                }
                if let Some(exp_guard) = case.expect.debug_cache_guard {
                    assert_eq!(
                        debug_cache_guard, exp_guard,
                        "case {} debug_cache_guard",
                        case.id
                    );
                }
                if let Some(exp_ck) = &case.expect.decision_client_kind {
                    assert_eq!(
                        decision.client_kind.as_str(),
                        exp_ck,
                        "case {} client_kind",
                        case.id
                    );
                }
                if let Some(exp_bot) = &case.expect.decision_bot_name {
                    assert_eq!(
                        decision.bot_name.as_deref(),
                        Some(exp_bot.as_str()),
                        "case {} bot_name",
                        case.id
                    );
                }
                if let Some(exp_cat) = &case.expect.decision_traffic_category {
                    assert_eq!(
                        decision.traffic_category.as_str(),
                        exp_cat,
                        "case {} traffic_category",
                        case.id
                    );
                }
                if let Some(exp_c) = &case.expect.decision_conclusion {
                    assert_eq!(
                        decision.conclusion.as_str(),
                        exp_c,
                        "case {} conclusion",
                        case.id
                    );
                }
                if let Some(exp_ec) = &case.expect.decision_enforced_conclusion {
                    assert_eq!(
                        decision.enforced_conclusion.as_str(),
                        exp_ec,
                        "case {} enforced_conclusion",
                        case.id
                    );
                }
                if let Some(exp_so) = case.expect.decision_status_override {
                    assert_eq!(
                        decision.status_override,
                        Some(exp_so),
                        "case {} status_override",
                        case.id
                    );
                }
                if case.expect.decision_status_override_absent == Some(true) {
                    assert_eq!(
                        decision.status_override, None,
                        "case {} expected absent status_override",
                        case.id
                    );
                }
                let ev = telemetry_event.expect("forward telemetry_event present");
                if let Some(t) = &case.expect.telemetry_tier {
                    assert_eq!(&ev.tier, t, "case {} telemetry tier", case.id);
                }
                if let Some(s) = &case.expect.telemetry_site {
                    assert_eq!(
                        ev.site.as_deref(),
                        Some(s.as_str()),
                        "case {} site",
                        case.id
                    );
                }
                if let Some(has_ip) = case.expect.telemetry_has_ip {
                    assert_eq!(ev.client_ip.is_some(), has_ip, "case {} has_ip", case.id);
                }
                if let Some(has_ua) = case.expect.telemetry_has_ua {
                    assert_eq!(ev.user_agent.is_some(), has_ua, "case {} has_ua", case.id);
                }
                if let Some(exp_ip) = &case.expect.telemetry_client_ip {
                    assert_eq!(
                        ev.client_ip.as_deref(),
                        Some(exp_ip.as_str()),
                        "case {} client_ip",
                        case.id
                    );
                }
                if let Some(exp_reason) = &case.expect.telemetry_reason {
                    assert!(
                        ev.reasons.iter().any(|r| r == exp_reason),
                        "case {} missing telemetry reason {exp_reason}; got {:?}",
                        case.id,
                        ev.reasons
                    );
                }
                for exp_reason in &case.expect.telemetry_reasons {
                    assert!(
                        ev.reasons.iter().any(|r| r == exp_reason),
                        "case {} missing telemetry reason {exp_reason}; got {:?}",
                        case.id,
                        ev.reasons
                    );
                }
                if let Some(exp_c) = &case.expect.telemetry_conclusion {
                    assert_eq!(
                        ev.conclusion.as_str(),
                        exp_c,
                        "case {} telemetry conclusion",
                        case.id
                    );
                }
                if let Some(exp_ec) = &case.expect.telemetry_enforced_conclusion {
                    assert_eq!(
                        ev.enforced_conclusion.as_str(),
                        exp_ec,
                        "case {} telemetry enforced_conclusion",
                        case.id
                    );
                }
            }
            (expected, got) => {
                panic!("case {}: expected action {expected}, got {got:?}", case.id);
            }
        }
    }
}

#[test]
fn first_party_challenge_unseal_replay_and_l3_gate_end_to_end() {
    let secret = "test-first-party-secret-32-bytes!";
    let mut cfg = GatewayConfig {
        mode: Mode::Live,
        first_party: FirstPartyConfig {
            serve_endpoints: true,
            secret: Some(secret.to_string()),
            pre_html_l3_gate: true,
            ..FirstPartyConfig::default()
        },
        ..GatewayConfig::default()
    };
    cfg.proxy.trust_edge_headers = Some(true);
    let gw = Gateway::new(cfg).unwrap();
    gw.load_intelligence(IntelligenceData {
        hosting_asns: vec![14061],
        ..IntelligenceData::default()
    });

    let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
    let now_ms = 1_760_000_000_000i64;

    // 1. Unverified hosting browser hits HTML page -> L3 interstitial 403.
    let mut page_req = RawHttpRequest {
        method: "GET".to_string(),
        raw_path_and_query: "/articles/test".to_string(),
        host: Some("example.com".to_string()),
        peer_ip: Some("198.51.100.5".to_string()),
        is_tls: Some(true),
        headers: vec![
            ("User-Agent".into(), ua.into()),
            ("Accept".into(), "text/html".into()),
            ("Accept-Language".into(), "en-US,en;q=0.9".into()),
            ("Sec-Fetch-Site".into(), "none".into()),
            ("Sec-Fetch-Mode".into(), "navigate".into()),
            ("Sec-Fetch-Dest".into(), "document".into()),
        ],
        now_ms,
        entropy_hex: "11223344556677889900aabbccddeeff".to_string(),
        ..RawHttpRequest::default()
    };
    page_req.runtime.asn = Some(14061);
    match gw.handle_request(&page_req) {
        HttpAction::Respond {
            kind, status, body, ..
        } => {
            assert_eq!(kind, RespondKind::L3Interstitial);
            assert_eq!(status, 403);
            assert!(body.contains("/_uh/s.js"));
            assert!(body.contains("/_uh/interstitial.js"));
        }
        other => panic!("expected L3Interstitial, got {other:?}"),
    }

    // 2. GET /_uh/c -> RelayCloudSensor (endpoint = "c").
    let challenge_req = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/_uh/c".into(),
        host: Some("example.com".into()),
        peer_ip: Some("198.51.100.5".into()),
        headers: vec![("User-Agent".into(), ua.into())],
        now_ms,
        entropy_hex: "aabbccddeeff00112233445566778899".into(),
        ..RawHttpRequest::default()
    };
    match gw.handle_request(&challenge_req) {
        HttpAction::RelayCloudSensor {
            endpoint,
            method,
            visitor_host,
            ..
        } => {
            assert_eq!(endpoint, "c");
            assert_eq!(method, "GET");
            assert_eq!(visitor_host.as_deref(), Some("example.com"));
        }
        other => panic!("expected RelayCloudSensor for /_uh/c, got {other:?}"),
    }

    // 3. POST /_uh/t with valid same-origin CSRF -> RelayCloudSensor (endpoint = "t").
    let post_req = RawHttpRequest {
        method: "POST".into(),
        raw_path_and_query: "/_uh/t".into(),
        host: Some("example.com".into()),
        peer_ip: Some("198.51.100.5".into()),
        is_tls: Some(true),
        headers: vec![
            ("Host".into(), "example.com".into()),
            ("Origin".into(), "https://example.com".into()),
            ("Sec-Fetch-Site".into(), "same-origin".into()),
            ("Content-Type".into(), "application/json".into()),
            ("User-Agent".into(), ua.into()),
        ],
        now_ms,
        entropy_hex: "ffeeddccbbaa99887766554433221100".into(),
        ..RawHttpRequest::default()
    };
    match gw.handle_request(&post_req) {
        HttpAction::RelayCloudSensor {
            endpoint,
            method,
            max_body_bytes,
            visitor_host,
            secure_cookie,
            ..
        } => {
            assert_eq!(endpoint, "t");
            assert_eq!(method, "POST");
            assert_eq!(max_body_bytes, 8192);
            assert_eq!(visitor_host.as_deref(), Some("example.com"));
            assert!(secure_cookie);
        }
        other => panic!("expected RelayCloudSensor for /_uh/t, got {other:?}"),
    }

    // 4. Cross-site POST /_uh/t is rejected locally (403) before relaying to Cloud.
    let mut bad_csrf_req = post_req.clone();
    bad_csrf_req
        .headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("origin"));
    bad_csrf_req
        .headers
        .push(("Origin".into(), "https://evil.example".into()));
    match gw.handle_request(&bad_csrf_req) {
        HttpAction::Respond { status: 403, .. } => {}
        other => panic!("expected 403 CSRF rejection before relay, got {other:?}"),
    }

    // 5. Presenting a valid __uh_rt cookie passes straight through the L3 gate!
    let cookie_val = issue_opaque_hmac_token(
        secret.as_bytes(),
        "fp-clean",
        0,
        true,
        ua,
        Some("198.51.100.0/24"),
        now_ms / 1000,
        900,
    )
    .expect("mint clean token");
    page_req
        .headers
        .push(("Cookie".into(), format!("__uh_rt={cookie_val}")));
    match gw.handle_request(&page_req) {
        HttpAction::Forward { decision, .. } => {
            assert!(decision.allowed);
            assert_eq!(decision.client_kind.as_str(), "browser_verified");
        }
        other => panic!("expected Forward after valid __uh_rt, got {other:?}"),
    }
}

#[test]
fn fork_shares_engine_state_with_independent_config_and_auth_shields() {
    let mut parent_cfg = GatewayConfig {
        mode: Mode::Shadow,
        auth_shield: Some(AuthShieldConfig {
            max_failures: 2,
            key_check_per_block: Some(default_key_check_per_block()),
            ..AuthShieldConfig::default()
        }),
        ..GatewayConfig::default()
    };
    parent_cfg.acquire_slot = true;
    let parent = Gateway::new(parent_cfg.clone()).unwrap();

    let mut child_cfg = parent_cfg;
    child_cfg.mode = Mode::Live;
    child_cfg.response.debug_key = Some("child-only-key".into());
    let child = parent.fork(child_cfg).unwrap();

    // Parent stays shadow while child enforces live, sharing AuthShield state!
    let now_ms = 1_760_000_000_000i64;
    let v1 = parent.check_auth_shield(Some("198.51.100.88"), &[], now_ms, Some(1.0));
    assert!(!v1.blocked);
    parent.record_auth_outcome(&v1.shield_key, AuthOutcome::Failure, now_ms);
    parent.record_auth_outcome(&v1.shield_key, AuthOutcome::Failure, now_ms + 100);

    let v2 = child.check_auth_shield(Some("198.51.100.88"), &[], now_ms + 200, None);
    assert!(v2.blocked);
    assert_eq!(v2.blocked_scope, Some(BlockedScope::AuthCooldown));

    // Valkey stateless eval + external denial re-entry.
    let mut req = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/articles/a".into(),
        peer_ip: Some("198.51.100.12".into()),
        headers: vec![
            ("User-Agent".into(), "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36".into()),
            ("Accept".into(), "text/html".into()),
            ("Accept-Language".into(), "en-US,en;q=0.9".into()),
            ("Sec-Fetch-Site".into(), "none".into()),
            ("Sec-Fetch-Mode".into(), "navigate".into()),
            ("Sec-Fetch-Dest".into(), "document".into()),
        ],
        now_ms,
        entropy_hex: "0123456789abcdef0123456789abcdef".into(),
        ..RawHttpRequest::default()
    };
    let stateless = child.evaluate_stateless(&req);
    assert!(!stateless.bucket_specs.is_empty());
    if let HttpAction::Forward {
        slot_token: Some(tok),
        ..
    } = stateless.action
    {
        child.release_slot(tok);
    }
    req.overrides.external_bucket_denied = Some(ExternalBucketDenial {
        reason: "rate_limit_ip".into(),
        retry_after_ms: 4500,
    });
    match child.handle_request(&req) {
        HttpAction::Respond {
            kind: RespondKind::Blocked,
            status: 429,
            headers,
            ..
        } => {
            assert!(headers.iter().any(|(k, v)| k == "Retry-After" && v == "5"));
        }
        other => panic!("expected 429 external denial, got {other:?}"),
    }
}

#[test]
fn gateway_shadow_overlay_on_live_preserves_valkey_l3_and_denies_external_allow() {
    use std::collections::BTreeMap;
    use underhook_core::presets::Conclusion;
    use underhook_core::{PolicyOverlay, PolicyOverlayMode, RemoteBotAction};

    let now_ms = 1_760_000_000_000i64;
    let mut cfg = GatewayConfig {
        mode: Mode::Live,
        acquire_slot: true,
        ..GatewayConfig::default()
    };
    cfg.first_party.shadow_l3_header = Some("x-underhook-shadow-l3".into());
    cfg.first_party.pre_html_l3_gate = false;

    let gw = Gateway::new(cfg).expect("gateway");
    let mut policies = BTreeMap::new();
    policies.insert("gptbot".to_string(), RemoteBotAction::Block);
    policies.insert("mistralai-user".to_string(), RemoteBotAction::Allow);
    gw.load_intelligence(IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: None,
            mode: PolicyOverlayMode::Shadow,
            bot_policies: policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // 1. Shadow Block on Live SDK still emits Valkey bucket_specs, acquires admission slot,
    //    and reports telemetry.conclusion == Deny while keeping enforced_conclusion == Allow.
    let req = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/articles/1".into(),
        peer_ip: Some("203.0.113.40".into()),
        headers: vec![(
            "User-Agent".into(),
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.0)".into(),
        )],
        now_ms,
        entropy_hex: "0123456789abcdef0123456789abcdef".into(),
        ..RawHttpRequest::default()
    };
    let res = gw.evaluate_stateless(&req);
    assert!(
        !res.bucket_specs.is_empty(),
        "Shadow overlay on Live SDK must preserve Valkey bucket_specs"
    );
    match res.action {
        HttpAction::Forward {
            decision,
            slot_token,
            telemetry_event,
            ..
        } => {
            assert!(decision.allowed);
            assert_eq!(decision.conclusion, Conclusion::Allow);
            assert_eq!(decision.enforced_conclusion, Conclusion::Allow);
            assert!(
                slot_token.is_some(),
                "admission slot must still be acquired"
            );
            let ev = telemetry_event.expect("telemetry event");
            assert_eq!(ev.conclusion, Conclusion::Deny);
            assert_eq!(ev.enforced_conclusion, Conclusion::Allow);
            assert!(ev.reasons.iter().any(|r| r == "policy_remote_bot_block"));
            if let Some(tok) = slot_token {
                gw.release_slot(tok);
            }
        }
        other => panic!("expected Forward on Shadow overlay, got {other:?}"),
    }

    // 2. Enforce Allow on unverified bot must STILL respect external_bucket_denied (Valkey 429).
    let mut policies_enforce = BTreeMap::new();
    policies_enforce.insert("mistralai-user".to_string(), RemoteBotAction::Allow);
    policies_enforce.insert("gptbot".to_string(), RemoteBotAction::Block);
    gw.load_intelligence(IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 2,
            tenant_tag: None,
            mode: PolicyOverlayMode::Enforce,
            bot_policies: policies_enforce,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });
    let mut allow_req = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/articles/2".into(),
        peer_ip: Some("203.0.113.41".into()),
        headers: vec![("User-Agent".into(), "MistralAI-User/1.0".into())],
        now_ms,
        entropy_hex: "0123456789abcdef0123456789abcdef".into(),
        ..RawHttpRequest::default()
    };
    allow_req.overrides.external_bucket_denied = Some(ExternalBucketDenial {
        reason: "rate_limit_ip".into(),
        retry_after_ms: 2000,
    });
    match gw.handle_request(&allow_req) {
        HttpAction::Respond { status: 429, .. } => {}
        other => {
            panic!("Allow bot must still honor Valkey external_bucket_denied 429, got {other:?}")
        }
    }

    // 3. Enforce Block must NOT be downgraded to 429 by stale external_bucket_denied race.
    let mut block_req = req;
    block_req.overrides.external_bucket_denied = Some(ExternalBucketDenial {
        reason: "rate_limit_ip".into(),
        retry_after_ms: 2000,
    });
    match gw.handle_request(&block_req) {
        HttpAction::Respond { status: 403, .. } => {}
        other => {
            panic!("Enforce Block must stay 403 despite external_bucket_denied, got {other:?}")
        }
    }
}

#[test]
fn pageview_2_with_cookie_and_referer_never_triggers_wire_header_order_drift() {
    let gw = Gateway::new(GatewayConfig {
        mode: Mode::Live,
        ..GatewayConfig::default()
    })
    .expect("gateway init");
    let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
    let now_ms = 1_790_000_000_000i64;

    // Pageview #1: no Cookie, no Referer, no If-None-Match
    let pv1 = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/articles/1".into(),
        peer_ip: Some("198.51.100.12".into()),
        is_tls: Some(true),
        wire_header_order_preserved: true,
        headers: vec![
            ("Host".into(), "example.com".into()),
            ("User-Agent".into(), ua.into()),
            ("Accept".into(), "text/html".into()),
            ("Accept-Language".into(), "en-US,en;q=0.9".into()),
            ("Accept-Encoding".into(), "gzip, deflate, br, zstd".into()),
            ("Sec-Fetch-Site".into(), "none".into()),
            ("Sec-Fetch-Mode".into(), "navigate".into()),
            ("Sec-Fetch-Dest".into(), "document".into()),
        ],
        now_ms,
        entropy_hex: "11223344556677889900aabbccddeeff".into(),
        ..RawHttpRequest::default()
    };
    let d1 = match gw.handle_request(&pv1) {
        HttpAction::Forward { decision, .. } => decision,
        other => panic!("expected Forward on pv1, got {other:?}"),
    };
    assert!(!d1.reasons.iter().any(|r| r == "wire_header_order_drift"));

    // Pageview #2: same structural order, now with Cookie, Referer, Cache-Control, Priority, If-None-Match
    let pv2 = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/articles/2".into(),
        peer_ip: Some("198.51.100.12".into()),
        is_tls: Some(true),
        wire_header_order_preserved: true,
        headers: vec![
            ("Host".into(), "example.com".into()),
            ("Cache-Control".into(), "max-age=0".into()),
            ("Upgrade-Insecure-Requests".into(), "1".into()),
            ("User-Agent".into(), ua.into()),
            ("Accept".into(), "text/html".into()),
            ("Accept-Language".into(), "en-US,en;q=0.9".into()),
            ("Accept-Encoding".into(), "gzip, deflate, br, zstd".into()),
            ("Referer".into(), "https://example.com/articles/1".into()),
            ("Cookie".into(), "__uh_rt=tok; sid=abc".into()),
            ("If-None-Match".into(), "\"etag1\"".into()),
            ("Sec-Fetch-Site".into(), "same-origin".into()),
            ("Sec-Fetch-Mode".into(), "navigate".into()),
            ("Sec-Fetch-User".into(), "?1".into()),
            ("Sec-Fetch-Dest".into(), "document".into()),
            ("Priority".into(), "u=0, i".into()),
        ],
        now_ms: now_ms + 1_000,
        entropy_hex: "223344556677889900aabbccddeeff11".into(),
        ..RawHttpRequest::default()
    };
    let d2 = match gw.handle_request(&pv2) {
        HttpAction::Forward { decision, .. } => decision,
        other => panic!("expected Forward on pv2, got {other:?}"),
    };
    assert!(
        !d2.reasons.iter().any(|r| r == "wire_header_order_drift"),
        "pageview #2 with Cookie+Referer must NEVER trigger wire_header_order_drift: {:?}",
        d2.reasons
    );
}

#[test]
fn relay_cloud_sensor_wires_verified_transport_headers_and_ignores_forged_client_headers() {
    let mut cfg = GatewayConfig {
        mode: Mode::Live,
        ..GatewayConfig::default()
    };
    cfg.first_party.serve_endpoints = true;
    cfg.proxy.edge_provider = Some(underhook_core::presets::EdgeProvider::Cloudflare);
    cfg.proxy.trust_edge_headers = Some(true);
    cfg.proxy.trust_proxy_headers = Some(true);
    let gw = Gateway::new(cfg).expect("gateway init");

    let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
    let mut post_req = RawHttpRequest {
        method: "POST".into(),
        raw_path_and_query: "/_uh/t".into(),
        host: Some("example.com".into()),
        peer_ip: Some("10.0.0.1".into()),
        is_tls: Some(true),
        headers: vec![
            ("Host".into(), "example.com".into()),
            ("Origin".into(), "https://example.com".into()),
            ("Sec-Fetch-Site".into(), "same-origin".into()),
            ("Content-Type".into(), "application/json".into()),
            ("User-Agent".into(), ua.into()),
            ("Accept-Encoding".into(), "gzip".into()),
            ("CF-Ray".into(), "abc-ZRH".into()),
            (
                "CF-JA4".into(),
                "t13d1312h2_f57a46bbacb6_f50d94e863eb".into(),
            ),
            // Forged client headers must NEVER be trusted into RelayCloudSensor!
            ("X-JA4".into(), "t13d1516h2_forged_browser".into()),
            ("X-Underhook-H2-Pseudo".into(), "m,a,s,p".into()),
            ("X-Underhook-Wire-Order-Drift".into(), "1".into()),
        ],
        now_ms: 1_790_000_000_000,
        entropy_hex: "ffeeddccbbaa99887766554433221100".into(),
        ..RawHttpRequest::default()
    };
    post_req.runtime.h2_pseudo_order = Some("a,m,p,s".into());
    post_req.runtime.wire_header_order_drift = true;

    match gw.handle_request(&post_req) {
        HttpAction::RelayCloudSensor {
            endpoint,
            visitor_accept_encoding,
            visitor_ja4,
            visitor_h2_pseudo,
            wire_order_drift,
            visitor_plain_http,
            ..
        } => {
            assert_eq!(endpoint, "t");
            assert_eq!(visitor_accept_encoding.as_deref(), Some("gzip"));
            assert_eq!(
                visitor_ja4.as_deref(),
                Some("t13d1312h2_f57a46bbacb6_f50d94e863eb")
            );
            assert_eq!(visitor_h2_pseudo.as_deref(), Some("a,m,p,s"));
            assert!(wire_order_drift);
            assert!(!visitor_plain_http);
        }
        other => panic!("expected RelayCloudSensor, got {other:?}"),
    }

    // Verify req.runtime.ja4 is also forwarded into ProtectInput.ja4 on regular requests.
    let mut page_req = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/articles/test".into(),
        host: Some("example.com".into()),
        peer_ip: Some("10.0.0.1".into()),
        is_tls: Some(true),
        headers: vec![
            ("Host".into(), "example.com".into()),
            ("User-Agent".into(), ua.into()),
            ("Accept-Encoding".into(), "gzip".into()),
            ("Sec-Fetch-Site".into(), "none".into()),
            ("Sec-Fetch-Mode".into(), "navigate".into()),
            ("Sec-Fetch-Dest".into(), "document".into()),
        ],
        now_ms: 1_790_000_000_000,
        entropy_hex: "ffeeddccbbaa99887766554433221100".into(),
        ..RawHttpRequest::default()
    };
    page_req.runtime.ja4 = Some("t13d1312h2_f57a46bbacb6_f50d94e863eb".into());
    match gw.handle_request(&page_req) {
        HttpAction::Respond {
            decision: Some(d), ..
        }
        | HttpAction::Forward { decision: d, .. } => {
            assert!(
                d.reasons.iter().any(|r| r == "ja4_structural_mismatch"),
                "expected req.runtime.ja4 to fire ja4_structural_mismatch, got {:?}",
                d.reasons
            );
        }
        other => panic!("expected decision, got {other:?}"),
    }
}

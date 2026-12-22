use underhook_core::browser_token::issue_opaque_hmac_token;
use underhook_core::classify::IntelligenceData;
use underhook_core::presets::{Conclusion, Mode, Preset};
use underhook_gateway::Gateway;
use underhook_gateway::config::{GatewayConfig, MAX_ROUTINE_ALLOW_SAMPLE_RATE};
use underhook_gateway::types::{HttpAction, RawHttpRequest, RequestOverrides, RuntimeContext};

const HUMAN_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

fn browser_headers() -> Vec<(String, String)> {
    vec![
        ("user-agent".into(), HUMAN_UA.into()),
        ("accept".into(), "text/html,application/xhtml+xml".into()),
        ("accept-language".into(), "en-US,en;q=0.9".into()),
        ("sec-fetch-mode".into(), "navigate".into()),
        ("sec-fetch-site".into(), "none".into()),
        ("sec-fetch-dest".into(), "document".into()),
    ]
}

fn gateway_with_loaded_intel(sample_rate: u16) -> Gateway {
    let mut cfg = GatewayConfig {
        preset: Preset::Publisher,
        mode: Mode::Shadow,
        routine_allow_sample_rate: sample_rate,
        ..GatewayConfig::default()
    };
    cfg.response.debug_key = Some("super-secret-debug-key".into());
    cfg.first_party.secret = Some("0123456789abcdef0123456789abcdef".into());
    let gw = Gateway::new(cfg).expect("gateway");
    gw.load_intelligence(IntelligenceData {
        datacenter_cidrs: vec!["104.248.0.0/16".into()],
        ..IntelligenceData::default()
    });
    gw
}

fn make_req(path: &str, entropy_hex: &str) -> RawHttpRequest {
    RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: path.into(),
        host: Some("example.com".into()),
        peer_ip: Some("73.15.20.30".into()),
        is_tls: Some(true),
        headers: browser_headers(),
        wire_header_order_preserved: false,
        now_ms: 1_797_516_800_000,
        entropy_hex: entropy_hex.into(),
        runtime: RuntimeContext::default(),
        overrides: RequestOverrides::default(),
    }
}

#[test]
fn config_deserializer_clamps_null_zero_and_oversized_sample_rate() {
    let from_null: GatewayConfig =
        serde_json::from_str(r#"{"routine_allow_sample_rate": null}"#).expect("null parses");
    assert_eq!(from_null.effective_routine_allow_sample_rate(), 1);

    let from_zero: GatewayConfig =
        serde_json::from_str(r#"{"routine_allow_sample_rate": 0}"#).expect("zero parses");
    assert_eq!(from_zero.effective_routine_allow_sample_rate(), 1);

    let from_huge: GatewayConfig =
        serde_json::from_str(r#"{"routine_allow_sample_rate": 100000}"#).expect("u64 parses");
    assert_eq!(
        from_huge.effective_routine_allow_sample_rate(),
        MAX_ROUTINE_ALLOW_SAMPLE_RATE
    );
}

#[test]
fn routine_clean_human_allow_samples_deterministically_with_loaded_intel() {
    let gw = gateway_with_loaded_intel(10);
    let mut kept = 0usize;
    let total = 2_000usize;
    for i in 1..=total {
        let ent = format!("{i:032x}");
        let mut req = make_req("/articles/overview", &ent);
        req.peer_ip = Some(format!("73.{}.{}.10", (i / 250) + 1, (i % 250) + 1));
        req.now_ms = 1_797_516_800_000 + (i as i64) * 1_000;
        match gw.handle_request(&req) {
            HttpAction::Forward {
                telemetry_event: Some(ev),
                ..
            } => {
                assert_eq!(ev.sample_rate, 10);
                assert_eq!(ev.conclusion, Conclusion::Allow);
                kept += 1;
            }
            HttpAction::Forward {
                telemetry_event: None,
                ..
            } => {}
            other => panic!("expected Forward, got {other:?}"),
        }
    }
    // 2000 * 0.10 = 200 expected (SD ~13.4); generous deterministic range [150, 250].
    assert!(
        (150..=250).contains(&kept),
        "expected ~200 sampled events out of {total}, got {kept}"
    );
}

#[test]
fn cold_start_unverified_and_security_sensitive_requests_never_sample_out() {
    // 1. Cold-start gateway with NO loaded datacenter_cidrs must NEVER sample BrowserUnverified.
    let cold_cfg = GatewayConfig {
        preset: Preset::Publisher,
        mode: Mode::Shadow,
        routine_allow_sample_rate: 100,
        ..GatewayConfig::default()
    };
    let cold_gw = Gateway::new(cold_cfg).expect("cold gateway");
    for i in 0..50 {
        let req = make_req("/page", &format!("{:032x}", i + 1));
        match cold_gw.handle_request(&req) {
            HttpAction::Forward {
                telemetry_event: Some(ev),
                ..
            } => assert_eq!(ev.sample_rate, 1),
            other => panic!("cold-start BrowserUnverified must emit sample_rate=1, got {other:?}"),
        }
    }

    let gw = gateway_with_loaded_intel(100);
    // Find an entropy value that definitely drops for a normal routine request.
    let dropped_entropy = (1usize..500)
        .map(|i| format!("{i:032x}"))
        .find(|ent| {
            matches!(
                gw.handle_request(&make_req("/clean", ent)),
                HttpAction::Forward {
                    telemetry_event: None,
                    ..
                }
            )
        })
        .expect("should find a dropped entropy at 1-in-100");

    let assert_unsampled = |label: &str, req: RawHttpRequest| match gw.handle_request(&req) {
        HttpAction::Forward {
            telemetry_event: Some(ev),
            ..
        }
        | HttpAction::Respond {
            telemetry_event: Some(ev),
            ..
        } => {
            assert_eq!(ev.sample_rate, 1, "{label} must emit sample_rate=1");
        }
        other => panic!("{label} must NEVER be sampled out, got {other:?}"),
    };

    // 2. Operator debug trace
    let mut debug_req = make_req("/clean", &dropped_entropy);
    debug_req.headers.push((
        "x-underhook-debug-key".into(),
        "super-secret-debug-key".into(),
    ));
    assert_unsampled("debug_authorized", debug_req);

    // 3. Malformed / traversal path under default malformed_tier = "expensive"
    assert_unsampled(
        "malformed_path",
        make_req("/../../etc/passwd", &dropped_entropy),
    );

    // 4. MCP path (network checks bypassed in core)
    assert_unsampled("mcp_path", make_req("/mcp/tools", &dropped_entropy));

    // 5. Missing resolved client IP
    let mut no_ip = make_req("/clean", &dropped_entropy);
    no_ip.peer_ip = None;
    assert_unsampled("missing_ip", no_ip);

    // 6. GCP AS396982 (server-only intel)
    let mut gcp_req = make_req("/clean", &dropped_entropy);
    gcp_req.runtime.asn = Some(396982);
    assert_unsampled("gcp_asn_396982", gcp_req);

    // 7. policy_action = "challenge_l3" without shadow_l3_header
    let mut policy_l3 = make_req("/clean", &dropped_entropy);
    policy_l3.overrides.policy_action = Some("challenge_l3".into());
    assert_unsampled("policy_challenge_l3", policy_l3);

    // 8. Anonymizer privacy signal
    let mut anon_req = make_req("/clean", &dropped_entropy);
    anon_req.runtime.is_anonymizer = true;
    assert_unsampled("anonymizer", anon_req);

    // 9. Sub-threshold L3 anomaly (0 < l3_risk < 25)
    let sub_tok = issue_opaque_hmac_token(
        b"0123456789abcdef0123456789abcdef",
        "fp-sub",
        18,
        false,
        HUMAN_UA,
        Some("73.15.20.0/24"),
        1_797_516_800,
        900,
    )
    .expect("issue sub-threshold token");
    let mut sub_l3 = make_req("/clean", &dropped_entropy);
    sub_l3
        .headers
        .push(("cookie".into(), format!("__uh_rt={sub_tok}")));
    assert_unsampled("sub_threshold_l3_anomaly", sub_l3);

    // 10. Bot / curl request
    let mut bot_req = make_req("/clean", &dropped_entropy);
    bot_req.headers = vec![("user-agent".into(), "GPTBot/1.0".into())];
    assert_unsampled("bot_request", bot_req);

    // 11. BrowserVerified (l3_risk = 0) CAN sample even on a cold-start gateway without datacenter_cidrs
    let clean_tok = issue_opaque_hmac_token(
        b"0123456789abcdef0123456789abcdef",
        "fp-clean",
        0,
        true,
        HUMAN_UA,
        Some("73.15.20.0/24"),
        1_797_516_800,
        900,
    )
    .expect("issue clean token");
    let mut cold_verified_cfg = GatewayConfig {
        preset: Preset::Publisher,
        mode: Mode::Shadow,
        routine_allow_sample_rate: 100,
        ..GatewayConfig::default()
    };
    cold_verified_cfg.first_party.secret = Some("0123456789abcdef0123456789abcdef".into());
    let cold_verified_gw = Gateway::new(cold_verified_cfg).expect("cold verified gw");
    let mut verified_req = make_req("/clean", &dropped_entropy);
    verified_req
        .headers
        .push(("cookie".into(), format!("__uh_rt={clean_tok}")));
    assert!(matches!(
        cold_verified_gw.handle_request(&verified_req),
        HttpAction::Forward {
            telemetry_event: None,
            ..
        }
    ));
}

#[test]
fn recheck_context_preserves_sampling_decision_and_promotes_on_escalation() {
    let gw = gateway_with_loaded_intel(10);
    let mut kept_entropy = None;
    let mut dropped_entropy = None;
    for i in 1..200 {
        let ent = format!("{i:032x}");
        match gw.handle_request(&make_req("/page", &ent)) {
            HttpAction::Forward {
                telemetry_event: Some(_),
                ..
            } if kept_entropy.is_none() => {
                kept_entropy = Some(ent);
            }
            HttpAction::Forward {
                telemetry_event: None,
                ..
            } if dropped_entropy.is_none() => {
                dropped_entropy = Some(ent);
            }
            _ => {}
        }
        if kept_entropy.is_some() && dropped_entropy.is_some() {
            break;
        }
    }
    let kept_ent = kept_entropy.expect("kept entropy");
    let dropped_ent = dropped_entropy.expect("dropped entropy");

    // Outer dropped -> multi-dependency routine rechecks MUST stay dropped even with kept_ent!
    let HttpAction::Forward {
        telemetry_event: None,
        recheck_context: Some(rc1),
        ..
    } = gw.handle_request(&make_req("/page", &dropped_ent))
    else {
        panic!("expected dropped outer forward");
    };
    assert!(!rc1.telemetry_sampled_in);
    assert_eq!(rc1.telemetry_sample_rate, 10);

    let mut recheck1 = make_req("/page", &kept_ent);
    recheck1.overrides.recheck_context = Some(rc1);
    let HttpAction::Forward {
        telemetry_event: None,
        recheck_context: Some(rc2),
        ..
    } = gw.handle_request(&recheck1)
    else {
        panic!("routine recheck of dropped outer must stay dropped");
    };
    assert!(!rc2.telemetry_sampled_in);
    assert_eq!(rc2.telemetry_sample_rate, 10);

    // Second routine recheck also preserves rc2 (zero double-roll across chained dependencies).
    let mut recheck2 = make_req("/page", &kept_ent);
    recheck2.overrides.recheck_context = Some(rc2.clone());
    assert!(matches!(
        gw.handle_request(&recheck2),
        HttpAction::Forward {
            telemetry_event: None,
            ..
        }
    ));

    // Escalating a dropped outer request to a rate-limited verdict MUST emit sample_rate = 1.
    let mut escalated = make_req("/page", &kept_ent);
    escalated.overrides.recheck_context = Some(rc2);
    escalated.overrides.external_bucket_denied =
        Some(underhook_gateway::types::ExternalBucketDenial {
            reason: "rate_limited".into(),
            retry_after_ms: 5_000,
        });
    match gw.handle_request(&escalated) {
        HttpAction::Forward {
            telemetry_event: Some(ev),
            ..
        } => {
            assert_eq!(ev.conclusion, Conclusion::Throttle);
            assert_eq!(ev.sample_rate, 1);
        }
        other => panic!("escalated recheck must emit sample_rate=1, got {other:?}"),
    }
}

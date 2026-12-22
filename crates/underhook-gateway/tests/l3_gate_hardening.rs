//! Dedicated pre-HTML L3 gate hardening, ProxySeller gating, zero-FP guarded human,
//! and shadow counterfactual tests for `underhook-gateway`.

use underhook_core::browser_token::issue_opaque_hmac_token;
use underhook_core::classify::{ClientKind, EvidenceKind, IntelligenceData};
use underhook_core::presets::{Conclusion, Mode};
use underhook_gateway::Gateway;
use underhook_gateway::config::{FirstPartyConfig, GatewayConfig};
use underhook_gateway::types::{HttpAction, RawHttpRequest, RespondKind};

const TEST_SECRET: &str = "test-secret-000000";
const TEST_NOW_MS: i64 = 1_760_000_000_000;
const TEST_NOW_UNIX: i64 = TEST_NOW_MS / 1000;
const LINUX_CHROME_UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const MAC_CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const FIREFOX_WIN_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:151.0) Gecko/20100101 Firefox/151.0";

fn base_live_config() -> GatewayConfig {
    let mut cfg = GatewayConfig {
        mode: Mode::Live,
        first_party: FirstPartyConfig {
            serve_endpoints: true,
            secret: Some(TEST_SECRET.to_string()),
            pre_html_l3_gate: true,
            ..FirstPartyConfig::default()
        },
        ..GatewayConfig::default()
    };
    cfg.proxy.trust_edge_headers = Some(true);
    cfg
}

fn html_request(
    ip: &str,
    asn: Option<u32>,
    ua: &str,
    token: Option<&str>,
    policy_action: Option<&str>,
) -> RawHttpRequest {
    let mut headers = vec![
        ("User-Agent".into(), ua.into()),
        ("Accept".into(), "text/html,application/xhtml+xml".into()),
        ("Accept-Language".into(), "en-US,en;q=0.9".into()),
        ("Sec-Fetch-Site".into(), "none".into()),
        ("Sec-Fetch-Mode".into(), "navigate".into()),
        ("Sec-Fetch-Dest".into(), "document".into()),
    ];
    if let Some(tok) = token {
        headers.push(("Cookie".into(), format!("__uh_rt={tok}")));
    }
    let mut req = RawHttpRequest {
        method: "GET".into(),
        raw_path_and_query: "/articles/l3-gate-hardening".into(),
        host: Some("example.com".into()),
        peer_ip: Some(ip.into()),
        is_tls: Some(true),
        headers,
        now_ms: TEST_NOW_MS,
        entropy_hex: "0123456789abcdef0123456789abcdef".into(),
        ..RawHttpRequest::default()
    };
    req.runtime.asn = asn;
    req.overrides.policy_action = policy_action.map(str::to_string);
    req
}

#[test]
fn pre_html_l3_gate_hardening_blocks_non_protective_and_proxy_seller_preserves_humans() {
    let gw = Gateway::new(base_live_config()).expect("gateway init");
    gw.load_intelligence(IntelligenceData {
        hosting_asns: vec![14061],
        proxy_seller_asns: vec![398781],
        ..IntelligenceData::default()
    });

    // 1. Sub-threshold non-protective token (l3_risk=18, clean_browser_proof=false) on DigitalOcean ASN 14061 -> 403 Blocked + clears cookie.
    let do_tok = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-sub",
        18,
        false,
        LINUX_CHROME_UA,
        Some("138.197.43.0/24"),
        TEST_NOW_UNIX,
        900,
    )
    .expect("mint non-protective token");
    let do_req = html_request(
        "138.197.43.15",
        Some(14061),
        LINUX_CHROME_UA,
        Some(&do_tok),
        None,
    );
    match gw.handle_request(&do_req) {
        HttpAction::Respond {
            kind,
            status,
            headers,
            decision,
            telemetry_event,
            ..
        } => {
            assert_eq!(kind, RespondKind::Blocked);
            assert_eq!(status, 403);
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("set-cookie") && v.contains("Max-Age=0")),
                "expected Set-Cookie clearing __uh_rt, got {headers:?}"
            );
            let dec = decision.expect("decision");
            assert!(dec.reasons.iter().any(|r| r == "l3_gate_invalid_token"));
            assert!(
                dec.evidence
                    .iter()
                    .any(|e| e.code == "valid_browser_token" && e.kind == EvidenceKind::Context)
            );
            let ev = telemetry_event.expect("telemetry");
            assert_eq!(ev.enforced_conclusion, Conclusion::Deny);
            assert!(ev.reasons.iter().any(|r| r == "l3_gate_invalid_token"));
        }
        other => panic!("expected 403 Blocked on non-protective datacenter token, got {other:?}"),
    }

    // 2. Clean protective Firefox token on DigitalOcean ASN 14061 -> Forward (BrowserVerified + Protective).
    let ff_tok = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-ff",
        0,
        true,
        FIREFOX_WIN_UA,
        Some("138.197.43.0/24"),
        TEST_NOW_UNIX,
        900,
    )
    .expect("mint clean Firefox token");
    let ff_req = html_request(
        "138.197.43.91",
        Some(14061),
        FIREFOX_WIN_UA,
        Some(&ff_tok),
        None,
    );
    match gw.handle_request(&ff_req) {
        HttpAction::Forward { decision, .. } => {
            assert_eq!(decision.client_kind, ClientKind::BrowserVerified);
            assert!(
                decision
                    .evidence
                    .iter()
                    .any(|e| e.code == "valid_browser_token" && e.kind == EvidenceKind::Protective)
            );
        }
        other => panic!("expected Forward for clean Firefox human on VPN, got {other:?}"),
    }

    // 3. Clean protective Chrome token on DigitalOcean ASN 14061 -> Forward (BrowserVerified + Protective).
    let mac_tok = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-mac",
        0,
        true,
        MAC_CHROME_UA,
        Some("138.197.43.0/24"),
        TEST_NOW_UNIX,
        900,
    )
    .expect("mint clean desktop token");
    let mac_req = html_request(
        "138.197.43.92",
        Some(14061),
        MAC_CHROME_UA,
        Some(&mac_tok),
        None,
    );
    match gw.handle_request(&mac_req) {
        HttpAction::Forward { decision, .. } => {
            assert_eq!(decision.client_kind, ClientKind::BrowserVerified);
            assert!(
                decision
                    .evidence
                    .iter()
                    .any(|e| e.code == "valid_browser_token" && e.kind == EvidenceKind::Protective)
            );
        }
        other => panic!("expected Forward for clean Chrome human on VPN, got {other:?}"),
    }

    // 4. Non-protective sub-threshold token on residential IP (normal route AND policy_action="challenge_l3") -> Forward (0.00% residential FP).
    let res_tok = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-res",
        18,
        false,
        LINUX_CHROME_UA,
        Some("73.155.10.0/24"),
        TEST_NOW_UNIX,
        900,
    )
    .expect("mint residential token");
    for policy_action in [None, Some("challenge_l3")] {
        let res_req = html_request(
            "73.155.10.20",
            None,
            LINUX_CHROME_UA,
            Some(&res_tok),
            policy_action,
        );
        match gw.handle_request(&res_req) {
            HttpAction::Forward { decision, .. } => {
                assert_eq!(decision.client_kind, ClientKind::BrowserUnverified);
            }
            other => panic!(
                "expected residential sub-threshold Chrome to Forward (policy={policy_action:?}), got {other:?}"
            ),
        }
    }

    // 5. ProxySeller ASN (AS398781): unverified -> L3Interstitial; Context token -> 403 Blocked; Protective token -> Forward (ProxySeller preserved).
    let ps_unverified = html_request("198.51.100.10", Some(398781), MAC_CHROME_UA, None, None);
    match gw.handle_request(&ps_unverified) {
        HttpAction::Respond { kind, status, .. } => {
            assert_eq!(kind, RespondKind::L3Interstitial);
            assert_eq!(status, 403);
        }
        other => panic!("expected L3Interstitial for unverified ProxySeller, got {other:?}"),
    }

    let ps_context_tok = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-ps-ctx",
        18,
        false,
        LINUX_CHROME_UA,
        Some("198.51.100.0/24"),
        TEST_NOW_UNIX,
        900,
    )
    .expect("mint ProxySeller Context token");
    let ps_context_req = html_request(
        "198.51.100.11",
        Some(398781),
        LINUX_CHROME_UA,
        Some(&ps_context_tok),
        None,
    );
    match gw.handle_request(&ps_context_req) {
        HttpAction::Respond {
            kind,
            status,
            headers,
            decision,
            ..
        } => {
            assert_eq!(kind, RespondKind::Blocked);
            assert_eq!(status, 403);
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("set-cookie") && v.contains("Max-Age=0"))
            );
            assert!(
                decision
                    .expect("decision")
                    .reasons
                    .iter()
                    .any(|r| r == "l3_gate_invalid_token")
            );
        }
        other => panic!("expected 403 Blocked for ProxySeller Context token, got {other:?}"),
    }

    let ps_clean_tok = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-ps-clean",
        0,
        true,
        MAC_CHROME_UA,
        Some("198.51.100.0/24"),
        TEST_NOW_UNIX,
        900,
    )
    .expect("mint ProxySeller Protective token");
    let ps_clean_req = html_request(
        "198.51.100.12",
        Some(398781),
        MAC_CHROME_UA,
        Some(&ps_clean_tok),
        None,
    );
    match gw.handle_request(&ps_clean_req) {
        HttpAction::Forward { decision, .. } => {
            assert_eq!(decision.client_kind, ClientKind::ProxySeller);
            assert!(
                decision
                    .evidence
                    .iter()
                    .any(|e| e.code == "valid_browser_token" && e.kind == EvidenceKind::Protective)
            );
        }
        other => panic!("expected Forward for ProxySeller with Protective token, got {other:?}"),
    }

    // 6. Shadow-mode counterfactual: with secret configured -> would_deny + telemetry Deny/Allow + both reasons; without secret -> no would_deny header.
    let mut shadow_with_secret = GatewayConfig {
        mode: Mode::Shadow,
        first_party: FirstPartyConfig {
            secret: Some(TEST_SECRET.to_string()),
            pre_html_l3_gate: false,
            shadow_l3_header: Some("x-underhook-shadow-l3".into()),
            ..FirstPartyConfig::default()
        },
        ..GatewayConfig::default()
    };
    shadow_with_secret.proxy.trust_edge_headers = Some(true);
    let gw_shadow = Gateway::new(shadow_with_secret).expect("shadow gateway");
    gw_shadow.load_intelligence(IntelligenceData {
        hosting_asns: vec![14061],
        ..IntelligenceData::default()
    });
    match gw_shadow.handle_request(&do_req) {
        HttpAction::Forward {
            add_request_headers,
            telemetry_event,
            ..
        } => {
            assert!(
                add_request_headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("x-underhook-shadow-l3")
                        && v == "would_deny"),
                "expected would_deny shadow header, got {add_request_headers:?}"
            );
            let ev = telemetry_event.expect("shadow telemetry");
            assert_eq!(ev.conclusion, Conclusion::Deny);
            assert_eq!(ev.enforced_conclusion, Conclusion::Allow);
            assert!(ev.reasons.iter().any(|r| r == "l3_gate_shadow"));
            assert!(ev.reasons.iter().any(|r| r == "l3_gate_invalid_token"));
        }
        other => panic!("expected Forward with shadow would_deny, got {other:?}"),
    }

    let mut shadow_no_secret = GatewayConfig {
        mode: Mode::Shadow,
        first_party: FirstPartyConfig {
            secret: None,
            pre_html_l3_gate: false,
            shadow_l3_header: Some("x-underhook-shadow-l3".into()),
            ..FirstPartyConfig::default()
        },
        ..GatewayConfig::default()
    };
    shadow_no_secret.proxy.trust_edge_headers = Some(true);
    let gw_shadow_no_secret = Gateway::new(shadow_no_secret).expect("shadow no-secret gateway");
    gw_shadow_no_secret.load_intelligence(IntelligenceData {
        hosting_asns: vec![14061],
        ..IntelligenceData::default()
    });
    match gw_shadow_no_secret.handle_request(&do_req) {
        HttpAction::Forward {
            add_request_headers,
            telemetry_event,
            ..
        } => {
            assert!(
                !add_request_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("x-underhook-shadow-l3")),
                "opaque cookie without secret must not emit shadow L3 header: {add_request_headers:?}"
            );
            let ev = telemetry_event.expect("telemetry");
            assert_eq!(ev.conclusion, Conclusion::Allow);
            assert!(!ev.reasons.iter().any(|r| r == "l3_gate_shadow"));
        }
        other => panic!("expected clean Forward without secret, got {other:?}"),
    }
}

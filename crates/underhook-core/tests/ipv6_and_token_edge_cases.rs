use std::collections::HashMap;
use underhook_core::browser_token::issue_opaque_hmac_token;
use underhook_core::classify::{BotCidrRecord, BotVerification, ClientKind, IntelligenceData};
use underhook_core::ip::{canonicalize_network_bucket, resolve_network_bucket};
use underhook_core::presets::{Mode, Preset, UnderhookConfig};
use underhook_core::{ProtectInput, UnderhookEngine};

fn hdrs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn ipv4_mapped_ipv6_cidr_canonicalization_and_sensor_bucket() {
    assert_eq!(
        canonicalize_network_bucket("::ffff:203.0.113.5/120"),
        "203.0.113.0/24"
    );
    assert_eq!(
        canonicalize_network_bucket("[::ffff:203.0.113.99]/120"),
        "203.0.113.0/24"
    );
    assert_eq!(
        canonicalize_network_bucket("::ffff:203.0.113.5/112"),
        "203.0.0.0/16"
    );
    // Invalid IPv6 prefix < 96 on IPv4-mapped address must NOT silently become IPv4 /24.
    assert_ne!(
        canonicalize_network_bucket("::ffff:203.0.113.5/24"),
        "203.0.113.0/24"
    );
    assert_eq!(
        resolve_network_bucket(Some("::ffff:203.0.113.5/120")),
        Some("203.0.113.0/24".to_string())
    );
    assert_eq!(resolve_network_bucket(Some("::ffff:203.0.113.5/24")), None);
}

#[test]
fn valid_clean_cookie_survives_expired_header_token() {
    let secret = b"test-browser-token-secret-32bytes";
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.browser_token_secret = Some(String::from_utf8_lossy(secret).into_owned());
    let engine = UnderhookEngine::new(cfg);

    let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
    let now_s: i64 = 1_797_516_800;
    let expired_header_tok = issue_opaque_hmac_token(
        secret,
        "fp-clean",
        0,
        true,
        ua,
        Some("203.0.113.0/24"),
        now_s - 600,
        60,
    )
    .expect("mint expired header token");
    let fresh_cookie_tok = issue_opaque_hmac_token(
        secret,
        "fp-clean",
        0,
        true,
        ua,
        Some("203.0.113.0/24"),
        now_s,
        900,
    )
    .expect("mint fresh cookie token");

    let dec = engine.evaluate_stateless(&ProtectInput {
        path: "/articles/guide".into(),
        client_ip: Some("203.0.113.42".into()),
        now_ms: now_s * 1000,
        headers: hdrs(&[
            ("user-agent", ua),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("x-underhook-token", &expired_header_tok),
            ("cookie", &format!("__uh_rt={fresh_cookie_tok}")),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(
        dec.client_kind,
        ClientKind::BrowserVerified,
        "valid clean HttpOnly __uh_rt cookie must keep BrowserVerified even with expired header: {:?}",
        dec.reasons
    );
    assert!(
        !dec.reasons
            .iter()
            .any(|r| r.contains("invalid_browser_token")),
        "expired header paired with valid clean cookie must not add invalid_browser_token penalty: {:?}",
        dec.reasons
    );
}

#[test]
fn partial_bot_cidr_feeds_do_not_false_positive_disjoint_siblings() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "66.249.64.0/19".into(),
            bot_name: "Googlebot".into(),
            bot_category: "Search Engine Crawler".into(),
        }],
        ..IntelligenceData::default()
    });

    let gsc = engine.evaluate_stateless(&ProtectInput {
        path: "/docs".into(),
        client_ip: Some("198.51.100.51".into()),
        now_ms: 1_797_516_800_000,
        headers: hdrs(&[(
            "user-agent",
            "Mozilla/5.0 (compatible; Google-InspectionTool/1.0;)",
        )]),
        ..ProtectInput::default()
    });
    assert_ne!(
        gsc.bot_verification,
        BotVerification::SpoofedImposter,
        "Googlebot CIDRs alone must not flag Google-InspectionTool as SpoofedImposter"
    );

    let storebot = engine.evaluate_stateless(&ProtectInput {
        path: "/docs".into(),
        client_ip: Some("198.51.100.52".into()),
        now_ms: 1_797_516_800_000,
        headers: hdrs(&[(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64; Storebot-Google/1.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )]),
        ..ProtectInput::default()
    });
    assert_ne!(
        storebot.bot_verification,
        BotVerification::SpoofedImposter,
        "Googlebot CIDRs alone must not flag Storebot-Google as SpoofedImposter"
    );
}

#[test]
fn explicit_plain_http_exempts_non_localhost_human_browsers() {
    let engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

    let plain_staging = engine.evaluate_stateless(&ProtectInput {
        path: "/dashboard".into(),
        client_ip: Some("73.15.20.30".into()),
        now_ms: 1_797_516_800_000,
        is_plain_http: Some(true),
        headers: hdrs(&[("user-agent", ua), ("host", "staging.internal:8000")]),
        ..ProtectInput::default()
    });
    assert_eq!(plain_staging.client_kind, ClientKind::BrowserUnverified);
    assert!(plain_staging.allowed);
    assert!(
        !plain_staging
            .reasons
            .iter()
            .any(|r| r == "missing_fetch_metadata"),
        "non-localhost plain HTTP browser must not trigger missing_fetch_metadata: {:?}",
        plain_staging.reasons
    );

    // Localhost still requires Sec-Fetch-* (browsers treat localhost as potentially trustworthy).
    let plain_localhost = engine.evaluate_stateless(&ProtectInput {
        path: "/dashboard".into(),
        client_ip: Some("73.15.20.30".into()),
        now_ms: 1_797_516_800_000,
        is_plain_http: Some(true),
        headers: hdrs(&[("user-agent", ua), ("host", "localhost:8000")]),
        ..ProtectInput::default()
    });
    assert_eq!(plain_localhost.client_kind, ClientKind::SpoofedBrowser);
}

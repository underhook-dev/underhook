use super::*;
use crate::classify::{AsnRangeRecord, BotCidrRecord};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signer, SigningKey};

fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn privacy_browsers_have_zero_false_positives() {
    let mut engine = UnderhookEngine::with_preset(Preset::Ecommerce, Mode::Live);
    let profiles = vec![
        // Safari + iCloud Private Relay (Fastly AS54113, no Client Hints)
        headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("cf-connecting-ip", "172.224.226.10"),
            ("x-underhook-asn", "54113"),
        ]),
        // Firefox Resist Fingerprinting (no Client Hints, GPC enabled)
        headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-gpc", "1"),
            ("cf-connecting-ip", "198.51.100.22"),
        ]),
        // Brave Shields (macOS Chrome UA + Brave brand + GPC)
        headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
            ),
            ("sec-ch-ua", "\"Brave\";v=\"159\", \"Chromium\";v=\"159\""),
            ("sec-ch-ua-platform", "\"macOS\""),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-gpc", "1"),
            ("cf-connecting-ip", "198.51.100.23"),
        ]),
    ];

    for (i, hdrs) in profiles.into_iter().enumerate() {
        let dec = engine.protect(&ProtectInput {
            method: "GET".into(),
            path: "/product/123".into(),
            tier: "page".into(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: None,
            now_ms: 1_700_000_000_000 + i as i64,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: hdrs,
            ..ProtectInput::default()
        });
        assert!(
            dec.allowed,
            "privacy profile #{i} falsely blocked: {:?}",
            dec
        );
        assert_eq!(dec.conclusion, Conclusion::Allow);
        assert!(!dec.is_bot());
        assert!(!dec.privacy_signals.is_empty());
    }
}

#[test]
fn verified_googlebot_protected_by_search_engine_lock() {
    let mut engine = UnderhookEngine::with_preset(Preset::Ecommerce, Mode::Live);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "66.249.64.0/19".into(),
            bot_name: "Googlebot".into(),
            bot_category: "Search Engine Crawler".into(),
        }],
        ..IntelligenceData::default()
    });

    for i in 0..100 {
        let dec = engine.protect(&ProtectInput {
            method: "GET".into(),
            path: "/docs/1".into(),
            tier: "page".into(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some("66.249.66.4".into()),
            now_ms: 1_700_000_000_000 + i,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]),
            ..ProtectInput::default()
        });
        assert!(dec.allowed);
        assert_eq!(dec.client_kind, ClientKind::VerifiedSearchPrimary);
        assert_eq!(dec.bot_name.as_deref(), Some("Googlebot"));
    }

    // Spoofed Googlebot from a VPS IP is caught!
    let fake = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs/1".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.99".into()),
        now_ms: 1_700_000_000_500,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]),
        ..ProtectInput::default()
    });
    assert!(!fake.allowed);
    assert_eq!(fake.client_kind, ClientKind::SpoofedBrowser);
}

#[test]
fn proxy_seller_whole_asn_bucket_stops_rotating_ips() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    engine.load_intelligence(IntelligenceData {
        asn_ranges: vec![AsnRangeRecord {
            cidr: "208.196.120.0/22".into(),
            asn: 398781,
            org_name: Some("Oculus Networks".into()),
        }],
        proxy_seller_asns: vec![398781],
        ..IntelligenceData::default()
    });

    // Rotate across 100 completely different IPs in different /24s of AS398781 at the same timestamp.
    let mut throttled = 0;
    for i in 0..100u8 {
        let ip = format!("208.196.{}.{}", 120 + (i / 64), (i % 64) + 1);
        let dec = engine.protect(&ProtectInput {
            method: "GET".into(),
            path: "/posts/1".into(),
            tier: "page".into(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(ip),
            now_ms: 1_700_000_000_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: headers(&[
                ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
            ]),
            ..ProtectInput::default()
        });
        assert_eq!(dec.client_kind, ClientKind::ProxySeller);
        if !dec.allowed {
            throttled += 1;
        }
    }
    assert!(
        throttled > 90,
        "expected rotating-IP proxy seller to hit whole-ASN bucket"
    );
}

#[test]
fn shadow_mode_observes_without_blocking() {
    let mut engine = UnderhookEngine::with_preset(Preset::Ecommerce, Mode::Shadow);
    let dec = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.5".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[(
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0.0.0 Safari/537.36",
        )]),
        ..ProtectInput::default()
    });
    assert!(dec.allowed, "shadow mode must never block");
    assert_eq!(dec.enforced_conclusion, Conclusion::Allow);
    assert_eq!(dec.conclusion, Conclusion::Challenge);
    assert_eq!(
        dec.enrichment_headers
            .get("x-underhook-mode")
            .map(String::as_str),
        Some("shadow")
    );
    assert_eq!(
        dec.enrichment_headers
            .get("x-underhook-action")
            .map(String::as_str),
        Some("challenge")
    );
}

#[test]
fn pool_isolated_concurrency_sheds_unverified_browsers_without_touching_verified() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    // Saturate the 6-slot unverified_browser quarantine pool across distinct IPs.
    for i in 1..=6u8 {
        let dec = engine.protect(&ProtectInput {
            method: "GET".into(),
            path: "/page".into(),
            tier: "page".into(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(format!("198.51.100.{i}")),
            now_ms: 1_700_000_000_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: true,
            headers: headers(&[
                ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
            ]),
            ..ProtectInput::default()
        });
        assert!(dec.allowed);
        assert!(dec.slot_acquired);
    }

    // 7th unverified browser is shed with 503 Retry-After immediately!
    let shed = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/page".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.7".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: true,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert!(!shed.allowed);
    assert_eq!(shed.conclusion, Conclusion::Shed);
    assert_eq!(shed.retry_after_seconds, 30);

    // Verified browser (already ran /browser-signal) STILL gets in uninterrupted!
    let verified = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/page".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.8".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: true,
        web_bot_auth_agent: None,
        acquire_slot: true,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert!(verified.allowed);
    assert!(verified.slot_acquired);
    assert_eq!(verified.pool, Some(AdmissionPool::VerifiedBrowser));
}

#[test]
fn ed25519_signed_feed_and_rfc9421_web_bot_auth_verify_cleanly() {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let pub_bytes = verifying_key.to_bytes();

    // 1. Signed intelligence feed envelope
    let payload = serde_json::to_string(&IntelligenceData {
        hosting_asns: vec![24940, 51167],
        ..IntelligenceData::default()
    })
    .unwrap();
    let canonical = format!("uh-feed:v1\n1700000000000\n1700003600000\n{payload}");
    let sig = signing_key.sign(canonical.as_bytes());
    let env = SignedFeedEnvelope {
        schema_version: 1,
        key_id: None,
        version: 1,
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_003_600_000,
        payload_json: payload,
        signature_b64: BASE64_STANDARD.encode(sig.to_bytes()),
    };
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    engine
        .load_signed_feed(&env, &pub_bytes, 1_700_000_500_000)
        .expect("valid signed feed must load");

    // 2. RFC 9421 Web Bot Auth
    let params = "(\"@authority\" \"signature-agent\");created=1700000000;expires=1700000300;keyid=\"k1\";tag=\"web-bot-auth\"";
    let base = format!(
        "\"@authority\": example.com\n\"signature-agent\": \"https://bot.example.com\"\n\"@signature-params\": {params}"
    );
    let wba_sig = signing_key.sign(base.as_bytes());
    let hdrs = headers(&[
        ("signature-agent", "\"https://bot.example.com\""),
        ("signature-input", &format!("sig1={params}")),
        (
            "signature",
            &format!("sig1=:{}:", BASE64_STANDARD.encode(wba_sig.to_bytes())),
        ),
    ]);
    let verified = signal::verify_web_bot_auth(
        |k| hdrs.get(k).map(String::as_str),
        "example.com",
        "GET",
        "/docs",
        &pub_bytes,
        1_700_000_100,
    )
    .expect("RFC 9421 signature must verify");
    assert_eq!(verified.agent, "https://bot.example.com");
    assert_eq!(verified.key_id, "k1");

    // 3. Stateless HMAC /browser-signal round-trip
    let secret = b"daily-test-secret-key";
    let tok = signal::issue_browser_signal_token(
        secret,
        "2026-12-14",
        "198.51.100.0/24",
        "Mozilla/5.0 Chrome/159",
    );
    assert!(signal::verify_browser_signal_token(
        secret,
        "2026-12-14",
        "198.51.100.0/24",
        "Mozilla/5.0 Chrome/159",
        &tok
    ));
    assert!(!signal::verify_browser_signal_token(
        secret,
        "2026-12-15",
        "198.51.100.0/24",
        "Mozilla/5.0 Chrome/159",
        &tok
    ));
}

#[test]
fn shared_conformance_vectors_pass_in_rust() {
    let raw = include_str!("../../../spec/conformance.json");
    let suite: serde_json::Value = serde_json::from_str(raw).expect("valid conformance.json");
    let cases = suite["cases"].as_array().expect("cases array");
    assert!(cases.len() >= 10);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let config: UnderhookConfig = serde_json::from_value(case["config"].clone())
            .unwrap_or_else(|e| panic!("case {name} config: {e}"));
        let mut engine = UnderhookEngine::new(config);
        if let Some(intel_val) = case.get("intelligence")
            && !intel_val.is_null()
        {
            let intel: IntelligenceData = serde_json::from_value(intel_val.clone())
                .unwrap_or_else(|e| panic!("case {name} intelligence: {e}"));
            engine.load_intelligence(intel);
        }
        let input: ProtectInput = serde_json::from_value(case["input"].clone())
            .unwrap_or_else(|e| panic!("case {name} input: {e}"));
        let dec = engine.protect(&input);
        let exp = &case["expected"];
        assert_eq!(
            dec.allowed,
            exp["allowed"].as_bool().unwrap(),
            "case {name}: allowed"
        );
        assert_eq!(
            dec.conclusion.as_str(),
            exp["conclusion"].as_str().unwrap(),
            "case {name}: conclusion"
        );
        assert_eq!(
            dec.client_kind.as_str(),
            exp["client_kind"].as_str().unwrap(),
            "case {name}: client_kind"
        );
        if let Some(exp_bot) = exp.get("bot_name").and_then(|v| v.as_str()) {
            assert_eq!(
                dec.bot_name.as_deref(),
                Some(exp_bot),
                "case {name}: bot_name"
            );
        }
        if let Some(exp_cat) = exp.get("traffic_category").and_then(|v| v.as_str()) {
            assert_eq!(dec.traffic_category.as_str(), exp_cat, "case {name}: cat");
        }
        if let Some(exp_reasons) = exp.get("reasons_contain").and_then(|v| v.as_array()) {
            for r in exp_reasons.iter().filter_map(|v| v.as_str()) {
                assert!(dec.reasons.iter().any(|got| got == r), "case {name}: {r}");
            }
        }
        if let Some(exp_so) = exp.get("status_override").and_then(|v| v.as_u64()) {
            assert_eq!(
                dec.status_override,
                Some(exp_so as u16),
                "case {name}: status_override"
            );
        }
    }
}

#[test]
fn stage4_does_not_short_circuit_stage5_and_stage6_evidence() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Shadow);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    // Spoofed browser (missing Sec-Fetch-*) + stale Chrome/118 + pure cloud hosting ASN 132203
    let dec = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("43.130.10.5".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/118.0.0.0 Safari/537.36",
            ),
            ("x-underhook-asn", "132203"),
        ]),
        ..ProtectInput::default()
    });
    // Primary client_kind precedence stays SpoofedBrowser
    assert_eq!(dec.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(dec.risk_score, 100);
    // Corroborated by 3 independent signal categories -> High confidence
    assert_eq!(dec.confidence_band, ConfidenceBand::High);
    assert!(dec.confidence >= 85);
    assert!(dec.reasons.iter().any(|r| r == "missing_fetch_metadata"));
    assert!(
        dec.reasons
            .iter()
            .any(|r| r.starts_with("stale_chrome_major:"))
    );
    assert!(
        dec.reasons
            .iter()
            .any(|r| r == "hosting_asn_browser_ua:AS132203")
    );
    assert!(
        dec.evidence
            .iter()
            .any(|e| e.code == "missing_fetch_metadata")
    );
    assert!(dec.evidence.iter().any(|e| e.code == "stale_chrome_major"));
    assert!(
        dec.evidence
            .iter()
            .any(|e| e.code == "hosting_asn_browser_ua")
    );

    // Also verify proxy_seller_asn is collected alongside Stage 4 headless marker
    let proxy_dec = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("208.196.120.5".into()),
        now_ms: 1_700_000_000_001,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/143.0.0.0 Safari/537.36",
            ),
            ("x-underhook-asn", "398781"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(proxy_dec.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        proxy_dec
            .reasons
            .iter()
            .any(|r| r == "explicit_headless_ua")
    );
    assert!(
        proxy_dec
            .reasons
            .iter()
            .any(|r| r == "proxy_seller_asn:AS398781")
    );
    assert!(
        proxy_dec
            .evidence
            .iter()
            .any(|e| e.code == "proxy_seller_asn")
    );
}

#[test]
fn four_state_bot_verification_expands_spoofed_imposter_without_false_positives() {
    let mut engine = UnderhookEngine::with_preset(Preset::Ecommerce, Mode::Live);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![
            BotCidrRecord {
                cidr: "20.171.207.0/24".into(),
                bot_name: "GPTBot".into(),
                bot_category: "AI Crawler".into(),
            },
            BotCidrRecord {
                cidr: "17.58.0.0/16".into(),
                bot_name: "Applebot".into(),
                bot_category: "Search Engine Crawler".into(),
            },
        ],
        ..IntelligenceData::default()
    });

    // 1. Official GPTBot IP -> VerifiedOfficialIp + High confidence
    let legit_gpt = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("20.171.207.12".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; GPTBot/1.2)")]),
        ..ProtectInput::default()
    });
    assert_eq!(
        legit_gpt.bot_verification,
        BotVerification::VerifiedOfficialIp
    );
    assert_eq!(legit_gpt.confidence_band, ConfidenceBand::High);
    assert_eq!(legit_gpt.bot_name.as_deref(), Some("GPTBot"));

    // 2. Fake GPTBot from VPS IP -> SpoofedImposter (expanded beyond primary search!)
    let fake_gpt = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.99".into()),
        now_ms: 1_700_000_000_001,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; GPTBot/1.2)")]),
        ..ProtectInput::default()
    });
    assert_eq!(fake_gpt.bot_verification, BotVerification::SpoofedImposter);
    assert_eq!(fake_gpt.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(fake_gpt.confidence_band, ConfidenceBand::High);
    assert!(fake_gpt.reasons.iter().any(|r| r == "spoofed_verified_bot"));

    // 3. ClaudeBot when ONLY GPTBot & Applebot CIDRs are loaded -> UnverifiedClaim (no FP!)
    let unverified_claude = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.99".into()),
        now_ms: 1_700_000_000_002,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "ClaudeBot/1.0")]),
        ..ProtectInput::default()
    });
    assert_eq!(
        unverified_claude.bot_verification,
        BotVerification::UnverifiedClaim
    );
    assert_ne!(unverified_claude.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(unverified_claude.confidence_band, ConfidenceBand::Low);

    // 4. Bytespider (verifiable_by_ip == false) -> UnverifiedClaim (never SpoofedImposter)
    let bytespider = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.99".into()),
        now_ms: 1_700_000_000_003,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Bytespider)")]),
        ..ProtectInput::default()
    });
    assert_eq!(
        bytespider.bot_verification,
        BotVerification::UnverifiedClaim
    );
    assert_ne!(bytespider.client_kind, ClientKind::SpoofedBrowser);

    // 5. Real Applebot-Extended from Apple CIDR preserves Applebot-Extended identity
    let apple_ext = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("17.58.1.5".into()),
        now_ms: 1_700_000_000_004,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[(
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) Safari/605.1.15 (Applebot-Extended/0.1)",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(
        apple_ext.bot_verification,
        BotVerification::VerifiedOfficialIp
    );
    assert_eq!(apple_ext.bot_name.as_deref(), Some("Applebot-Extended"));
    assert_eq!(apple_ext.client_kind, ClientKind::VerifiedCrawler);

    // 6. Verified WBA -> VerifiedWba + High confidence
    let wba = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/mcp".into(),
        tier: "api".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.44".into()),
        now_ms: 1_700_000_000_005,
        browser_signal_verified: false,
        web_bot_auth_agent: Some("https://agent.openai.com".into()),
        acquire_slot: false,
        headers: headers(&[("user-agent", "OpenAI-Agent/1.0")]),
        ..ProtectInput::default()
    });
    assert_eq!(wba.bot_verification, BotVerification::VerifiedWba);
    assert_eq!(wba.confidence_band, ConfidenceBand::High);

    // 7. Single-heuristic hosting scraper -> Medium confidence (separate from risk_score!)
    let mut edge_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Shadow);
    edge_cfg.trust_edge_headers = true;
    let mut edge_engine = UnderhookEngine::new(edge_cfg);
    let single_heuristic = edge_engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("43.130.10.5".into()),
        now_ms: 1_700_000_000_006,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("x-underhook-asn", "132203"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(single_heuristic.client_kind, ClientKind::HostingScraper);
    assert_eq!(single_heuristic.confidence_band, ConfidenceBand::Medium);
    assert_eq!(
        single_heuristic.bot_verification,
        BotVerification::NotApplicable
    );
}

#[test]
fn unverified_bot_tokens_cannot_bypass_stage4b_stage5_stage6b_or_linux_chrome() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);

    // 1. Cloud-ASN scraper with stale Chrome/120, no Sec-Fetch-*, and " Diffbot" / " Bytespider"
    //    appended MUST still be caught across Stages 4b, 5, and 6b (never BrowserUnverified/Allow).
    for suffix in [" Diffbot", " Bytespider"] {
        let dec = engine.protect(&ProtectInput {
            method: "GET".into(),
            path: "/pricing".into(),
            tier: "page".into(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some("43.130.10.5".into()),
            now_ms: 1_700_000_000_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: headers(&[
                (
                    "user-agent",
                    &format!(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36{suffix}"
                    ),
                ),
                ("x-underhook-asn", "132203"),
            ]),
            ..ProtectInput::default()
        });
        assert!(
            dec.risk_score >= 60,
            "suffix {suffix} bypassed risk scoring: {:?}",
            dec
        );
        assert_eq!(
            dec.client_kind,
            ClientKind::SpoofedBrowser,
            "suffix {suffix} bypassed SpoofedBrowser: {:?}",
            dec
        );
        assert!(!dec.allowed, "suffix {suffix} bypassed Live enforcement");
        assert_ne!(dec.conclusion, Conclusion::Allow);
        assert!(dec.reasons.iter().any(|r| r == "missing_fetch_metadata"));
        assert!(
            dec.reasons
                .iter()
                .any(|r| r.starts_with("stale_chrome_major:"))
        );
        assert!(
            dec.reasons
                .iter()
                .any(|r| r == "hosting_asn_browser_ua:AS132203")
        );
    }

    // 2. Cloud-ASN scraper with fresh Chrome/159 + valid Sec-Fetch-* + " Diffbot" still hits Stage 6b.
    let hosting_diffbot = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("43.130.10.6".into()),
        now_ms: 1_700_000_000_001,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Diffbot",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("x-underhook-asn", "132203"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(hosting_diffbot.client_kind, ClientKind::HostingScraper);
    assert!(
        hosting_diffbot
            .reasons
            .iter()
            .any(|r| r == "hosting_asn_browser_ua:AS132203")
    );

    // 3. Residential stale Chrome/120 + valid Sec-Fetch-* + " Diffbot" still hits Stage 5.
    let stale_diffbot = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.77".into()),
        now_ms: 1_700_000_000_002,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Diffbot",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(stale_diffbot.client_kind, ClientKind::StaleBrowser);
    assert!(stale_diffbot.risk_score >= 60);
    assert!(!stale_diffbot.allowed);

    // 4. Desktop Linux Chrome/159 + valid Sec-Fetch-* + " Diffbot" still hits Linux-Chrome challenge.
    let linux_diffbot = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.78".into()),
        now_ms: 1_700_000_000_003,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Diffbot",
            ),
            ("sec-ch-ua", "\"Chromium\";v=\"159\""),
            ("sec-ch-ua-platform", "\"Linux\""),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert!(!linux_diffbot.allowed);
    assert_eq!(linux_diffbot.conclusion, Conclusion::Challenge);
    assert!(
        linux_diffbot
            .reasons
            .iter()
            .any(|r| r == "policy_desktop_linux_chrome_challenge")
    );

    // 5. Pure declared non-browser crawler classifies as Program / UnverifiedCrawler (never BrowserUnverified).
    let pure_bytespider = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.79".into()),
        now_ms: 1_700_000_000_004,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Bytespider")]),
        ..ProtectInput::default()
    });
    assert_eq!(pure_bytespider.client_kind, ClientKind::Program);
    assert_eq!(pure_bytespider.pool, Some(AdmissionPool::UnverifiedCrawler));
    assert_eq!(
        pure_bytespider.bot_verification,
        BotVerification::UnverifiedClaim
    );
}

#[test]
fn evidence_never_embeds_raw_client_ip_for_verified_or_spoofed_bots() {
    let mut engine = UnderhookEngine::with_preset(Preset::Ecommerce, Mode::Live);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![
            BotCidrRecord {
                cidr: "66.249.64.0/19".into(),
                bot_name: "Googlebot".into(),
                bot_category: "Search Engine Crawler".into(),
            },
            BotCidrRecord {
                cidr: "2001:4860:4801::/48".into(),
                bot_name: "Googlebot".into(),
                bot_category: "Search Engine Crawler".into(),
            },
        ],
        ..IntelligenceData::default()
    });

    // 1. Verified official IPv4 bot -> coarse /24 prefix only, never exact IP
    let verified_v4 = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("66.249.66.42".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]),
        ..ProtectInput::default()
    });
    assert_eq!(
        verified_v4.bot_verification,
        BotVerification::VerifiedOfficialIp
    );
    let verified_v4_json = serde_json::to_string(&verified_v4.evidence).unwrap();
    assert!(
        !verified_v4_json.contains("66.249.66.42"),
        "raw IPv4 leaked in verified_cidr_bot evidence: {verified_v4_json}"
    );
    assert!(
        verified_v4_json.contains("66.249.66.0/24"),
        "expected coarse /24 prefix in verified_cidr_bot evidence: {verified_v4_json}"
    );

    // 2. Spoofed IPv4 imposter -> coarse /24 prefix only, never exact IP
    let spoofed_v4 = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.42".into()),
        now_ms: 1_700_000_000_001,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]),
        ..ProtectInput::default()
    });
    assert_eq!(
        spoofed_v4.bot_verification,
        BotVerification::SpoofedImposter
    );
    let spoofed_v4_json = serde_json::to_string(&spoofed_v4.evidence).unwrap();
    assert!(
        !spoofed_v4_json.contains("203.0.113.42"),
        "raw IPv4 leaked in spoofed_verified_bot evidence: {spoofed_v4_json}"
    );
    assert!(
        spoofed_v4_json.contains("203.0.113.0/24"),
        "expected coarse /24 prefix in spoofed_verified_bot evidence: {spoofed_v4_json}"
    );

    // 3. Spoofed IPv6 imposter -> coarse /48 prefix only, never exact IP
    let spoofed_v6 = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("2001:db8:abcd::42".into()),
        now_ms: 1_700_000_000_002,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]),
        ..ProtectInput::default()
    });
    assert_eq!(
        spoofed_v6.bot_verification,
        BotVerification::SpoofedImposter
    );
    let spoofed_v6_json = serde_json::to_string(&spoofed_v6.evidence).unwrap();
    assert!(
        !spoofed_v6_json.contains("2001:db8:abcd::42"),
        "raw IPv6 leaked in spoofed_verified_bot evidence: {spoofed_v6_json}"
    );
    assert!(
        spoofed_v6_json.contains("2001:0db8:abcd::/48"),
        "expected coarse /48 prefix in spoofed_verified_bot evidence: {spoofed_v6_json}"
    );
}

#[test]
fn extra_verified_bot_headers_are_opt_in_and_edge_gated() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    cfg.extra_verified_bot_headers = vec!["x-custom-verified-bot".into()];
    let mut engine = UnderhookEngine::new(cfg);

    let trusted = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("66.249.66.1".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            ("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)"),
            ("cf-ray", "8f00000000000001-SJC"),
            ("x-custom-verified-bot", "Search Engine Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert!(trusted.allowed);
    assert_eq!(trusted.client_kind, ClientKind::VerifiedSearchPrimary);
    assert_eq!(trusted.bot_name.as_deref(), Some("Googlebot"));

    // Without cf-ray, custom header is ignored.
    let untrusted = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.2".into()),
        now_ms: 1_700_000_000_001,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            ("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)"),
            ("x-custom-verified-bot", "Search Engine Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_ne!(untrusted.client_kind, ClientKind::VerifiedSearchPrimary);
}

#[test]
fn self_declared_utility_bots_never_false_spoof_when_official_cidrs_loaded() {
    let mut engine = UnderhookEngine::with_preset(Preset::Ecommerce, Mode::Live);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![
            BotCidrRecord {
                cidr: "66.249.64.0/19".into(),
                bot_name: "Googlebot".into(),
                bot_category: "Search Engine Crawler".into(),
            },
            BotCidrRecord {
                cidr: "20.171.207.0/24".into(),
                bot_name: "GPTBot".into(),
                bot_category: "AI Crawler".into(),
            },
        ],
        ..IntelligenceData::default()
    });

    let utility_cases = [
        ("curl/8.5.0", "curl"),
        ("Alertmanager/0.34.2", "Alertmanager"),
        (
            "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
            "UptimeRobot",
        ),
        (
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            "Slackbot",
        ),
        (
            "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)",
            "SemrushBot",
        ),
        ("Stripe/1.0 (+https://stripe.com/docs/webhooks)", "Stripe"),
        ("python-httpx/0.28.1", "python-httpx"),
    ];

    for (i, (ua, expected_name)) in utility_cases.iter().enumerate() {
        let dec = engine.protect(&ProtectInput {
            method: "GET".into(),
            path: "/health".into(),
            tier: "page".into(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(format!("198.51.100.{}", 10 + i)),
            now_ms: 1_700_000_000_000 + i as i64,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: headers(&[("user-agent", ua)]),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.bot_name.as_deref(),
            Some(*expected_name),
            "unexpected bot_name for UA {ua}"
        );
        assert_eq!(
            dec.bot_verification,
            BotVerification::UnverifiedClaim,
            "utility bot {expected_name} must be UnverifiedClaim, not SpoofedImposter"
        );
        assert_eq!(dec.client_kind, ClientKind::Program);
        assert!(dec.allowed);
    }

    // Verified Googlebot-Image from official Googlebot CIDR resolves to Googlebot-Image.
    let g_img = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/hero.webp".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("66.249.66.15".into()),
        now_ms: 1_700_000_000_100,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[("user-agent", "Googlebot-Image/1.0")]),
        ..ProtectInput::default()
    });
    assert!(g_img.allowed);
    assert_eq!(g_img.bot_name.as_deref(), Some("Googlebot-Image"));
    assert_eq!(g_img.bot_verification, BotVerification::VerifiedOfficialIp);
    assert_eq!(g_img.client_kind, ClientKind::VerifiedSearch);
}

#[test]
fn evaluate_stateless_uses_live_intelligence_without_mutating_buckets_or_admission() {
    let mut engine = UnderhookEngine::with_preset(Preset::Ecommerce, Mode::Live);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "66.249.64.0/19".into(),
            bot_name: "Googlebot".into(),
            bot_category: "Search Engine Crawler".into(),
        }],
        hosting_asns: vec![132203],
        ..IntelligenceData::default()
    });

    // 1. Live loaded intelligence verifies Googlebot from official CIDR
    let verified = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("66.249.66.10".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: true,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]),
        ..ProtectInput::default()
    });
    assert!(verified.allowed);
    assert_eq!(verified.client_kind, ClientKind::VerifiedSearchPrimary);
    assert_eq!(verified.bot_name.as_deref(), Some("Googlebot"));
    assert!(!verified.slot_acquired);

    // 2. Spoofed Googlebot from non-official IP hits Stage 3 spoofed policy
    let spoofed = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.50".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: true,
        headers: headers(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]),
        ..ProtectInput::default()
    });
    assert_eq!(spoofed.client_kind, ClientKind::SpoofedBrowser);
    assert!(!spoofed.allowed);
    assert!(!spoofed.slot_acquired);

    // 3. Repeated stateless evaluations with extreme cost & acquire_slot=true never mutate buckets/admission
    let sample_ip = "198.51.100.77";
    let human_input = ProtectInput {
        method: "GET".into(),
        path: "/article/1".into(),
        tier: "page".into(),
        cost: 99_999.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some(sample_ip.into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: true,
        web_bot_auth_agent: None,
        acquire_slot: true,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    };
    for _ in 0..50 {
        let dec = engine.evaluate_stateless(&human_input);
        assert!(dec.allowed);
        assert_eq!(dec.conclusion, Conclusion::Allow);
        assert!(!dec.slot_acquired);
        assert_eq!(dec.remaining, None);
    }

    // Subsequent stateful protect() for the same IP still has untouched rate-limit bucket & admission slots
    let stateful = engine.protect(&ProtectInput {
        cost: 1.0,
        acquire_slot: true,
        ..human_input
    });
    assert!(stateful.allowed);
    assert_eq!(stateful.conclusion, Conclusion::Allow);
    assert!(stateful.slot_acquired);
    assert!(
        !stateful
            .reasons
            .iter()
            .any(|r| r.contains("rate_limit") || r.contains("admission_pool"))
    );

    // 4. Authenticated exempt matches Stage 2 without acquiring admission slots
    let authed = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/account".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: true,
        principal_id: Some("user-1".into()),
        client_ip: Some("203.0.113.99".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: true,
        headers: headers(&[("user-agent", "curl/8.7.1")]),
        ..ProtectInput::default()
    });
    assert!(authed.allowed);
    assert_eq!(authed.risk_score, 0);
    assert!(!authed.slot_acquired);
    assert!(authed.reasons.iter().any(|r| r == "authenticated_exempt"));
}

#[test]
fn cross_profile_network_buckets_do_not_poison_humans_on_shared_cgnat() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let now_ms = 1_797_516_800_000;

    let req = |ip: &str, ua: &str| ProtectInput {
        method: "GET".into(),
        path: "/docs/02023R1542".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some(ip.into()),
        now_ms,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            ("user-agent", ua),
            ("accept", "text/html"),
            ("accept-language", "en-US,en;q=0.9"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-dest", "document"),
        ]),
        ..ProtectInput::default()
    };

    let stale_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36";
    let fresh_ua = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";

    // Direction 1: stale Chrome arrives FIRST on shared /24; 10 humans in the same second MUST NOT inherit spoofed 3/s cap.
    let stale_dec = engine.protect(&req("73.60.1.1", stale_ua));
    assert_eq!(stale_dec.client_kind, ClientKind::StaleBrowser);

    for i in 2..=11 {
        let dec = engine.protect(&req(&format!("73.60.1.{i}"), fresh_ua));
        assert!(
            dec.allowed && dec.conclusion == Conclusion::Allow,
            "human 73.60.1.{i} poisoned by earlier stale_browser on same /24: {:?}",
            dec.reasons
        );
    }

    // Direction 2: human arrives FIRST on another /24, then stale arrives; subsequent humans MUST NOT have their bucket clamped to 3/s.
    let first_human = engine.protect(&req("73.60.2.1", fresh_ua));
    assert!(first_human.allowed);
    let mid_stale = engine.protect(&req("73.60.2.2", stale_ua));
    assert_eq!(mid_stale.client_kind, ClientKind::StaleBrowser);

    for i in 3..=12 {
        let dec = engine.protect(&req(&format!("73.60.2.{i}"), fresh_ua));
        assert!(
            dec.allowed && dec.conclusion == Conclusion::Allow,
            "human 73.60.2.{i} clamped by interleaved stale_browser on same /24: {:?}",
            dec.reasons
        );
    }
}

#[test]
fn signal_id_registry_has_unique_wire_ids_codes_and_disclosure_classes() {
    use crate::signals::{DisclosureClass, SignalId};
    use std::collections::HashSet;

    let mut wire_ids = HashSet::new();
    let mut codes = HashSet::new();
    for &sig in SignalId::ALL {
        assert!(
            wire_ids.insert(sig.wire_id()),
            "duplicate wire_id {} on {:?}",
            sig.wire_id(),
            sig
        );
        assert!(
            codes.insert(sig.code()),
            "duplicate code {} on {:?}",
            sig.code(),
            sig
        );
        assert!(!sig.label().is_empty());
        assert_eq!(SignalId::from_wire_id(sig.wire_id()), Some(sig));
        assert_eq!(SignalId::from_code(sig.code()), Some(sig));
    }
    assert_eq!(
        SignalId::L3BrowserAnomaly.disclosure_class(),
        DisclosureClass::Class2Private
    );
}

#[test]
fn enriched_cloud_cidr_anonymizer_self_declared_bot_and_bucket_keys() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);

    let chrome_hdrs = headers(&[
        (
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        ),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "none"),
    ]);

    // 1. Pre-enriched cloud CIDR elevates unverified browser to HostingScraper + EvasiveBot
    //    and emits hosting-profile-isolated bucket keys.
    let cloud_dec = engine.protect(&ProtectInput {
        client_ip: Some("192.0.2.10".into()),
        now_ms: 1_797_516_800_000,
        headers: chrome_hdrs.clone(),
        cloud_cidr_source: Some("aws".into()),
        ..ProtectInput::default()
    });
    assert_eq!(cloud_dec.client_kind, ClientKind::HostingScraper);
    assert_eq!(cloud_dec.traffic_category, TrafficCategory::EvasiveBot);
    assert!(
        cloud_dec
            .reasons
            .iter()
            .any(|r| r == "cloud_browser_unverified")
    );
    assert_eq!(cloud_dec.bucket_keys.len(), 2);
    assert_eq!(cloud_dec.bucket_keys[0].namespace, "ip");
    assert_eq!(cloud_dec.bucket_keys[0].allowance_profile, "hosting");
    assert_eq!(cloud_dec.bucket_keys[0].isolated_tier(), "page:hosting");
    assert_eq!(cloud_dec.bucket_keys[1].namespace, "net");
    assert_eq!(cloud_dec.bucket_keys[1].allowance_profile, "hosting");

    // 2. Anonymizer flag (Tor / Mullvad / consumer VPN) exempts human browser even on hosting ASN + cloud CIDR.
    let mut vpn_hdrs = chrome_hdrs.clone();
    vpn_hdrs.insert("x-underhook-asn".into(), "132203".into());
    let anon_dec = engine.protect(&ProtectInput {
        client_ip: Some("192.0.2.20".into()),
        now_ms: 1_797_516_800_001,
        headers: vpn_hdrs,
        cloud_cidr_source: Some("aws".into()),
        is_anonymizer: true,
        ..ProtectInput::default()
    });
    assert_eq!(anon_dec.client_kind, ClientKind::BrowserUnverified);
    assert_eq!(anon_dec.traffic_category, TrafficCategory::Human);
    assert_eq!(anon_dec.bucket_keys[0].allowance_profile, "default");
    assert_eq!(anon_dec.bucket_keys[0].isolated_tier(), "page");

    // 3. Self-declared uncatalogued bot on a hosting ASN + cloud CIDR classifies once as
    //    Program / UtilityBot (never BrowserUnverified or HostingScraper).
    let bot_dec = engine.protect(&ProtectInput {
        client_ip: Some("192.0.2.30".into()),
        now_ms: 1_797_516_800_002,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (compatible; FinseoBot/1.0; +https://finseo.ai/bot)",
            ),
            ("x-underhook-asn", "132203"),
        ]),
        cloud_cidr_source: Some("aws".into()),
        ..ProtectInput::default()
    });
    assert_eq!(bot_dec.client_kind, ClientKind::Program);
    assert_eq!(bot_dec.traffic_category, TrafficCategory::UtilityBot);
    assert_eq!(bot_dec.bot_name.as_deref(), Some("FinseoBot"));
    assert!(
        !bot_dec
            .reasons
            .iter()
            .any(|r| r == "cloud_browser_unverified" || r.starts_with("hosting_asn_browser_ua"))
    );
}

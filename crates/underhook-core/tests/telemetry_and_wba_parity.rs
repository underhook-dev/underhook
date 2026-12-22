//! Regression tests for browser-only sensor token gating, canonical policy bot naming,
//! stale-browser evasiveness, and WBA search-crawler anti-impersonation.

use std::collections::{BTreeMap, HashMap};

use underhook_core::browser_token::issue_opaque_hmac_token;
use underhook_core::classify::{
    BotVerification, ClientKind, IntelligenceData, resolve_traffic_category_with_reasons,
    stale_browser_is_evasive,
};
use underhook_core::facts::is_browser_only_ua;
use underhook_core::presets::{Conclusion, Mode, Preset, UnderhookConfig};
use underhook_core::remote_policy::{PolicyOverlay, PolicyOverlayMode, RemoteBotAction};
use underhook_core::taxonomy::TrafficCategory;
use underhook_core::{ProtectInput, UnderhookEngine};

#[test]
fn non_browser_and_headless_uas_cannot_mint_valid_browser_tokens() {
    let secret = b"test-sensor-token-hmac-secret-32b";
    let now_unix = 1_797_500_000i64;
    let now_ms = (now_unix + 5) * 1000;

    for ua in [
        "curl/8.7.1",
        "Scrapy/2.11.2 (+https://scrapy.org)",
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/145.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 CustomBot/1.0 (+https://bot.example)",
    ] {
        assert!(
            !is_browser_only_ua(ua),
            "expected non-browser UA to be rejected by is_browser_only_ua: {ua}"
        );
        let issued = issue_opaque_hmac_token(
            secret,
            "fp-bot-ua",
            0,
            true,
            ua,
            Some("198.51.100.0/24"),
            now_unix,
            900,
        )
        .expect("issue token");

        let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
        cfg.browser_token_secret = Some(String::from_utf8_lossy(secret).into_owned());
        let engine = UnderhookEngine::new(cfg);

        let dec = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some("198.51.100.42".to_string()),
            now_ms,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: HashMap::from([
                ("user-agent".to_string(), ua.to_string()),
                ("cookie".to_string(), format!("__uh_rt={issued}")),
            ]),
            ..ProtectInput::default()
        });

        assert!(
            !dec.reasons.iter().any(|r| r == "valid_browser_token"),
            "non-browser UA must never receive valid_browser_token: {ua} reasons={:?}",
            dec.reasons
        );
        assert!(
            !dec.evidence.iter().any(|e| e.code == "valid_browser_token"),
            "non-browser UA must never emit valid_browser_token evidence: {ua}"
        );
    }
}

#[test]
fn wba_cannot_impersonate_primary_or_non_ip_search_crawlers() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    let mut engine = UnderhookEngine::new(cfg.clone());
    engine.load_intelligence(IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: None,
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::from([
                ("yandexbot".to_string(), RemoteBotAction::Allow),
                ("google-extended".to_string(), RemoteBotAction::Block),
            ]),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // Uncatalogued WBA URL claiming YandexBot (non-IP-verifiable search crawler) must NOT
    // resolve as SearchCrawler or receive verified allow-policy elevation.
    let yandex_imposter = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: 1_797_500_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: Some("https://agent.attacker.example".to_string()),
        acquire_slot: false,
        headers: HashMap::from([(
            "user-agent".to_string(),
            "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)".to_string(),
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(
        yandex_imposter.traffic_category,
        TrafficCategory::AiAssistant
    );
    assert!(
        !yandex_imposter
            .reasons
            .iter()
            .any(|r| r == "policy_remote_bot_allow")
    );

    // Catalogued WBA agent Google-Extended sending Googlebot UA must stay blocked under
    // google-extended: block (never promoted to Googlebot via same-operator UA fallback).
    let google_ext = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: 1_797_500_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: Some("Google-Extended".to_string()),
        acquire_slot: false,
        headers: HashMap::from([(
            "user-agent".to_string(),
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)".to_string(),
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(google_ext.conclusion, Conclusion::Deny);
    assert_eq!(google_ext.bot_name.as_deref(), Some("Google-Extended"));
    assert_eq!(
        resolve_traffic_category_with_reasons(
            ClientKind::VerifiedAgent,
            None,
            None,
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            true,
            0,
            &[],
        ),
        TrafficCategory::AiAssistant
    );

    // ChatGPT-User WBA assistant matching remains intact.
    cfg.mode = Mode::Shadow;
    assert_eq!(
        resolve_traffic_category_with_reasons(
            ClientKind::VerifiedAgent,
            Some("https://agent.openai.com"),
            None,
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0",
            true,
            0,
            &[],
        ),
        TrafficCategory::AiAssistant
    );
}

#[test]
fn remote_policy_preserves_canonical_bounded_bot_name_and_strips_urls() {
    let mut engine =
        UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Live));
    engine.load_intelligence(IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 2,
            tenant_tag: None,
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::from([
                (
                    "https-agent.partner.example".to_string(),
                    RemoteBotAction::Block,
                ),
                ("scrapy".to_string(), RemoteBotAction::Challenge),
            ]),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // URL WBA agent matched by policy must emit the canonical slug (no "://").
    let blocked = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: 1_797_500_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: Some("https://agent.partner.example".to_string()),
        acquire_slot: false,
        headers: HashMap::from([("user-agent".to_string(), "PartnerAgent/1.0".to_string())]),
        ..ProtectInput::default()
    });
    assert_eq!(blocked.conclusion, Conclusion::Deny);
    assert_eq!(
        blocked.bot_name.as_deref(),
        Some("https-agent.partner.example")
    );
    assert!(!blocked.bot_name.as_deref().unwrap_or("").contains("://"));

    // >64-char hyphen-padded alias canonicalizing to "scrapy" must collapse to "scrapy".
    let padded_agent = format!("s{}crapy", "-".repeat(65));
    let challenged = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: 1_797_500_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: Some(padded_agent),
        acquire_slot: false,
        headers: HashMap::from([("user-agent".to_string(), "CustomClient/1.0".to_string())]),
        ..ProtectInput::default()
    });
    assert_eq!(challenged.conclusion, Conclusion::Challenge);
    assert_eq!(challenged.bot_name.as_deref(), Some("scrapy"));
    assert!(challenged.bot_name.as_deref().unwrap_or("").len() <= 64);
    assert_eq!(challenged.bot_verification, BotVerification::VerifiedWba);
}

#[test]
fn stale_browser_with_bot_name_or_remote_policy_reason_is_evasive() {
    let chrome_95 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/95.0.4638.69 Safari/537.36";
    assert!(!stale_browser_is_evasive(chrome_95, None, &[]));
    assert!(stale_browser_is_evasive(chrome_95, Some("CustomBot"), &[]));
    assert!(stale_browser_is_evasive(
        chrome_95,
        None,
        &["policy_remote_bot_block".to_string()]
    ));
    assert!(stale_browser_is_evasive(
        chrome_95,
        None,
        &["policy_remote_bot_challenge".to_string()]
    ));
}

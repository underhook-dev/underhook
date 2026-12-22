use std::collections::HashMap;

use underhook_core::classify::{
    BotCidrRecord, BotVerification, BrowserBaseline, ClientKind, IntelligenceData,
};
use underhook_core::presets::UnderhookConfig;
use underhook_core::taxonomy::{
    TrafficCategory, classify_cf_verified_category, is_assistant_or_link_preview_category,
};
use underhook_core::{ProtectInput, UnderhookEngine};

fn base_headers(ua: &str) -> HashMap<String, String> {
    HashMap::from([
        ("user-agent".to_string(), ua.to_string()),
        (
            "accept".to_string(),
            "text/html,application/xhtml+xml".to_string(),
        ),
        ("accept-language".to_string(), "en-US,en;q=0.9".to_string()),
        ("sec-fetch-mode".to_string(), "navigate".to_string()),
        ("sec-fetch-site".to_string(), "none".to_string()),
        ("sec-fetch-dest".to_string(), "document".to_string()),
        ("sec-ch-ua-platform".to_string(), "\"Windows\"".to_string()),
    ])
}

#[test]
fn solo_residential_stale_chrome_stays_human_while_datacenter_and_ancient_stay_evasive() {
    let mut engine = UnderhookEngine::new(UnderhookConfig::default());
    engine.load_intelligence(IntelligenceData {
        hosting_asns: vec![24940],
        browser_baseline: BrowserBaseline {
            chrome_stable_major: 160,
            firefox_stable_major: 162,
            max_major_behind: 15,
        },
        ..IntelligenceData::default()
    });

    // 1. Solo residential Windows Chrome 109 & 139 (clean Sec-Fetch, residential Comcast AS7922):
    //    keeps ClientKind::StaleBrowser for burst rate-limit protection, but routes to Human analytics.
    for ua in [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36",
    ] {
        let dec = engine.evaluate_stateless(&ProtectInput {
            method: "GET".into(),
            path: "/docs".into(),
            host: None,
            tier: "page".into(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some("73.50.61.71".into()),
            asn: Some(7922),
            now_ms: 1_766_000_000_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: base_headers(ua),
            cloud_cidr_source: None,
            is_anonymizer: false,
            mode_override: None,
            trust_edge_headers_override: None,
            edge_provider_override: None,
            is_plain_http: None,
            ..ProtectInput::default()
        });
        assert_eq!(dec.client_kind, ClientKind::StaleBrowser);
        assert_eq!(
            dec.traffic_category,
            TrafficCategory::Human,
            "solo residential Chrome >= 90 must NOT be classified as evasive_bot (ua={ua})"
        );
    }

    // 2. Datacenter Hetzner Chrome 126: HostingScraper must outrank StaleBrowser and stay EvasiveBot.
    let dc_dec = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        host: None,
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("88.198.10.20".into()),
        asn: Some(24940),
        now_ms: 1_766_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: base_headers(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        ),
        cloud_cidr_source: None,
        is_anonymizer: false,
        mode_override: None,
        trust_edge_headers_override: None,
        edge_provider_override: None,
        is_plain_http: None,
        ..ProtectInput::default()
    });
    assert_eq!(dc_dec.client_kind, ClientKind::HostingScraper);
    assert_eq!(dc_dec.traffic_category, TrafficCategory::EvasiveBot);

    // 3. Ancient Chrome 79 on residential ISP stays EvasiveBot.
    let ancient = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        host: None,
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("73.50.61.71".into()),
        asn: Some(7922),
        now_ms: 1_766_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: base_headers(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.88 Safari/537.36",
        ),
        cloud_cidr_source: None,
        is_anonymizer: false,
        mode_override: None,
        trust_edge_headers_override: None,
        edge_provider_override: None,
        is_plain_http: None,
        ..ProtectInput::default()
    });
    assert_eq!(ancient.client_kind, ClientKind::StaleBrowser);
    assert_eq!(ancient.traffic_category, TrafficCategory::EvasiveBot);
}

#[test]
fn openai_shared_prefix_verifies_gptbot_and_catches_external_imposter() {
    let mut engine = UnderhookEngine::new(UnderhookConfig::default());
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "20.171.207.0/24".into(),
            bot_name: "OAI-SearchBot".into(),
            bot_category: "AI Assistant".into(),
        }],
        ..IntelligenceData::default()
    });

    // Shared OpenAI prefix (labeled OAI-SearchBot in deduplicated bundle) must verify GPTBot.
    let real_gptbot = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        host: None,
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("20.171.207.42".into()),
        asn: Some(8075),
        now_ms: 1_766_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: HashMap::from([(
            "user-agent".into(),
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)".into(),
        )]),
        cloud_cidr_source: None,
        is_anonymizer: false,
        mode_override: None,
        trust_edge_headers_override: None,
        edge_provider_override: None,
        is_plain_http: None,
        ..ProtectInput::default()
    });
    assert_eq!(
        real_gptbot.bot_verification,
        BotVerification::VerifiedOfficialIp
    );
    assert_eq!(real_gptbot.bot_name.as_deref(), Some("GPTBot"));
    assert_eq!(real_gptbot.traffic_category, TrafficCategory::AiTraining);

    // Random external IP claiming GPTBot must STILL be flagged SpoofedImposter.
    let fake_gptbot = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        host: None,
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.99".into()),
        asn: Some(14061),
        now_ms: 1_766_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: HashMap::from([(
            "user-agent".into(),
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)".into(),
        )]),
        cloud_cidr_source: None,
        is_anonymizer: false,
        mode_override: None,
        trust_edge_headers_override: None,
        edge_provider_override: None,
        is_plain_http: None,
        ..ProtectInput::default()
    });
    assert_eq!(
        fake_gptbot.bot_verification,
        BotVerification::SpoofedImposter
    );
    assert_eq!(fake_gptbot.traffic_category, TrafficCategory::EvasiveBot);
}

#[test]
fn cf_snake_case_categories_and_ai_assistant_quirk_preserved() {
    assert_eq!(
        classify_cf_verified_category("search_engine_crawler"),
        TrafficCategory::SearchCrawler
    );
    assert!(is_assistant_or_link_preview_category("page_preview"));

    let cfg = UnderhookConfig {
        trust_edge_headers: true,
        ..UnderhookConfig::default()
    };
    let engine = UnderhookEngine::new(cfg);

    // Snake-case search_engine_crawler on Googlebot must yield VerifiedSearchPrimary + SearchCrawler.
    let google = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        host: None,
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("66.249.66.1".into()),
        asn: Some(15169),
        now_ms: 1_766_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: HashMap::from([
            ("cf-ray".into(), "test-ray".into()),
            (
                "x-underhook-verified-bot".into(),
                "search_engine_crawler".into(),
            ),
            (
                "user-agent".into(),
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)".into(),
            ),
        ]),
        cloud_cidr_source: None,
        is_anonymizer: false,
        mode_override: None,
        trust_edge_headers_override: None,
        edge_provider_override: None,
        is_plain_http: None,
        ..ProtectInput::default()
    });
    assert_eq!(google.client_kind, ClientKind::VerifiedSearchPrimary);
    assert_eq!(google.traffic_category, TrafficCategory::SearchCrawler);

    // Claude-User with coarse CF "AI Crawler" header must preserve Claude-User + AiAssistant.
    let claude_user = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        host: None,
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("160.79.106.5".into()),
        asn: Some(396982),
        now_ms: 1_766_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: HashMap::from([
            ("cf-ray".into(), "test-ray".into()),
            ("x-underhook-verified-bot".into(), "AI Crawler".into()),
            ("user-agent".into(), "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)".into()),
        ]),
        cloud_cidr_source: None,
        is_anonymizer: false,
        mode_override: None,
        trust_edge_headers_override: None,
        edge_provider_override: None,
        is_plain_http: None,
        ..ProtectInput::default()
    });
    assert_eq!(
        claude_user.bot_verification,
        BotVerification::VerifiedOfficialIp
    );
    assert_eq!(claude_user.bot_name.as_deref(), Some("Claude-User"));
    assert_eq!(claude_user.traffic_category, TrafficCategory::AiAssistant);
}

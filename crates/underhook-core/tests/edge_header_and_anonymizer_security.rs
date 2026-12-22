use std::collections::HashMap;

use underhook_core::classify::{
    AsnRangeRecord, BotCidrRecord, BotVerification, ClientKind, IntelligenceData,
};
use underhook_core::presets::{EdgeProvider, Mode, Preset, UnderhookConfig};
use underhook_core::taxonomy::TrafficCategory;
use underhook_core::{ProtectInput, UnderhookEngine};

fn hdrs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn client_x_underhook_asn_cannot_override_cdn_headers_or_bypass_datacenter_checks() {
    let now_ms = 1_797_650_000_000_i64;
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    cfg.edge_provider = Some(EdgeProvider::Cloudflare);
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        datacenter_cidrs: vec!["143.110.200.0/24".into()],
        ..IntelligenceData::default()
    });

    // Attacker on DigitalOcean behind Cloudflare injects X-Underhook-ASN: 13335 (WARP relay).
    let dec = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/articles".into(),
        tier: "page".into(),
        client_ip: Some("143.110.200.42".into()),
        now_ms,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("cf-ray", "9abc-FRA"),
            ("cf-ipasn", "14061"),
            ("x-underhook-asn", "13335"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(
        dec.asn,
        Some(14061),
        "authentic cf-ipasn must win over client-supplied x-underhook-asn"
    );
    assert_eq!(dec.client_kind, ClientKind::HostingScraper);
    assert_eq!(dec.traffic_category, TrafficCategory::EvasiveBot);
    assert!(
        !dec.privacy_signals
            .iter()
            .any(|s| s == "human_browsing_relay_asn")
    );

    // Auto-detect mode (edge_provider: None) with cf-ray present also ignores client x-underhook-asn.
    let mut auto_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    auto_cfg.trust_edge_headers = true;
    let auto_engine = UnderhookEngine::new(auto_cfg);
    let auto_dec = auto_engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/articles".into(),
        tier: "page".into(),
        client_ip: Some("143.110.200.42".into()),
        now_ms,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("cf-ray", "9abc-FRA"),
            ("cf-ipasn", "132203"),
            ("x-underhook-asn", "13335"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(auto_dec.asn, Some(132203));
    assert_eq!(auto_dec.client_kind, ClientKind::HostingScraper);
}

#[test]
fn adsbot_google_spoof_detected_when_special_crawlers_indexed_under_storebot_google() {
    let now_ms = 1_797_650_000_000_i64;
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    // Mirrors ip_intel_bundle::build_bot_cidr_records indexing google-special-crawlers under Storebot-Google.
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "66.249.64.0/19".into(),
            bot_name: "Storebot-Google".into(),
            bot_category: "Search Engine Crawler".into(),
        }],
        ..IntelligenceData::default()
    });

    let spoof = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        client_ip: Some("198.51.100.77".into()),
        now_ms,
        headers: hdrs(&[(
            "user-agent",
            "Mozilla/5.0 (Linux; Android 5.0; SM-G920A) AppleWebKit (KHTML, like Gecko) Chrome Mobile Safari (compatible; AdsBot-Google-Mobile; +http://www.google.com/mobile/adsbot.html)",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(spoof.bot_verification, BotVerification::SpoofedImposter);
    assert_eq!(spoof.traffic_category, TrafficCategory::EvasiveBot);
    assert!(!spoof.allowed);
}

#[test]
fn anonymizer_emits_privacy_signal_and_human_browser_fps_are_eliminated() {
    let now_ms = 1_797_650_000_000_i64;
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        asn_ranges: vec![AsnRangeRecord {
            cidr: "193.27.12.66/32".into(),
            asn: 0,
            org_name: Some("Mullvad VPN".into()),
        }],
        ..IntelligenceData::default()
    });

    // 1. Mullvad VPN human emits anonymizer_relay_exempt in privacy_signals so privacy-mode ingest preserves it.
    let vpn = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        tier: "page".into(),
        client_ip: Some("193.27.12.66".into()),
        now_ms,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(vpn.traffic_category, TrafficCategory::Human);
    assert!(
        vpn.privacy_signals
            .iter()
            .any(|s| s == "anonymizer_relay_exempt"),
        "Mullvad anonymizer exemption must emit anonymizer_relay_exempt: {:?}",
        vpn.privacy_signals
    );

    // 2. Unanchored iTMS / WhatsApp / Bluesky / Mastodon substrings inside real human UAs stay Human.
    let human_uas = [
        "Mozilla/5.0 (Linux; Android 14; ITMS-Tablet) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1 WhatsApp/2.25.1",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36 Bluesky/1.92",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1 Mastodon/2025.1",
    ];
    for ua in human_uas {
        let dec = engine.evaluate_stateless(&ProtectInput {
            method: "GET".into(),
            path: "/post".into(),
            tier: "page".into(),
            client_ip: Some("203.0.113.11".into()),
            now_ms,
            headers: hdrs(&[
                ("user-agent", ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "cross-site"),
            ]),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.traffic_category,
            TrafficCategory::Human,
            "human UA must not match bot substring: {ua} -> {:?} ({:?})",
            dec.client_kind,
            dec.bot_name
        );
    }

    // 3. Older Android WebView omitting Sec-Fetch-* stays Human (not flipped to EvasiveBot).
    let old_wv = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/story".into(),
        tier: "page".into(),
        client_ip: Some("203.0.113.12".into()),
        now_ms,
        headers: hdrs(&[(
            "user-agent",
            "Mozilla/5.0 (Linux; Android 11; Pixel 4; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.0.0 Mobile Safari/537.36 Instagram 320.0",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(old_wv.traffic_category, TrafficCategory::Human);
    assert!(!old_wv.is_bot());

    // 4. Opera Mini (Opera/9.80 ... Presto/...) classifies as Human browser, not Program/UtilityBot.
    let opera_mini = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/news".into(),
        tier: "page".into(),
        client_ip: Some("203.0.113.13".into()),
        now_ms,
        headers: hdrs(&[(
            "user-agent",
            "Opera/9.80 (Android; Opera Mini/36.2.2254/119.132; U; id) Presto/2.12.423 Version/12.16",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(opera_mini.traffic_category, TrafficCategory::Human);

    // 5. Desktop macOS Safari omitting Version/ and Sec-Fetch-* is caught as SpoofedBrowser/EvasiveBot.
    let fake_safari = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/catalog".into(),
        tier: "page".into(),
        client_ip: Some("203.0.113.14".into()),
        now_ms,
        headers: hdrs(&[(
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Safari/605.1.15",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(fake_safari.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(fake_safari.traffic_category, TrafficCategory::EvasiveBot);
}

#[test]
fn verified_edge_identity_and_firecrawl_taxonomy_parity() {
    let now_ms = 1_797_650_000_000_i64;
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let engine = UnderhookEngine::new(cfg);

    // 1. CF-verified OAI-SearchBot stamped "Search Engine Crawler" keeps bot_name and AiAssistant.
    let oai = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/docs".into(),
        tier: "page".into(),
        client_ip: Some("20.171.207.10".into()),
        now_ms,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot",
            ),
            ("cf-ray", "9abc-FRA"),
            ("cf-verified-bot-category", "Search Engine Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(oai.bot_name.as_deref(), Some("OAI-SearchBot"));
    assert_eq!(oai.traffic_category, TrafficCategory::AiAssistant);

    // 2. CF-verified Slackbot stamped "Aggregator" preserves bot_name="Slackbot".
    let slack = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/share".into(),
        tier: "page".into(),
        client_ip: Some("54.230.1.10".into()),
        now_ms,
        headers: hdrs(&[
            (
                "user-agent",
                "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            ),
            ("cf-ray", "9abc-FRA"),
            ("cf-verified-bot-category", "Aggregator"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(slack.bot_name.as_deref(), Some("Slackbot"));
    assert_eq!(slack.traffic_category, TrafficCategory::UtilityBot);

    // 3. FirecrawlAgent / firecrawl-search classifies as AiAssistant, not EvasiveBot scraper.
    let firecrawl = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/guide".into(),
        tier: "page".into(),
        client_ip: Some("203.0.113.55".into()),
        now_ms,
        headers: hdrs(&[(
            "user-agent",
            "firecrawl-search/1.0 (+https://www.firecrawl.dev)",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(firecrawl.bot_name.as_deref(), Some("FirecrawlAgent"));
    assert_eq!(firecrawl.traffic_category, TrafficCategory::AiAssistant);
}

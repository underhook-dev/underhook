use std::collections::HashMap;
use underhook_core::classify::{BotCidrRecord, ClientKind, IntelligenceData};
use underhook_core::presets::{Mode, Preset, UnderhookConfig};
use underhook_core::taxonomy::{TrafficCategory, extract_ua_identity, match_bot_from_ua};
use underhook_core::{ProtectInput, UnderhookEngine};

fn hdrs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn mobile_desktop_site_chromium_linux_webview_and_compatible_bots_have_zero_fp() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.trust_edge_headers = true;
    let engine = UnderhookEngine::new(cfg);

    // 1. Android Chrome "Desktop site" mode: X11; Linux + Sec-CH-UA-Platform: "Android".
    let android_desktop = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.10".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-ch-ua-platform", "\"Android\""),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(android_desktop.client_kind, ClientKind::BrowserUnverified);
    assert_eq!(android_desktop.traffic_category, TrafficCategory::Human);
    assert!(
        !android_desktop
            .reasons
            .iter()
            .any(|r| r == "client_hints_platform_mismatch")
    );

    // 2. Chromium Linux build omitting `Chrome/` token with Sec-CH-UA.
    let chromium_linux = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.11".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chromium/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-ch-ua", "\"Chromium\";v=\"158\""),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(chromium_linux.client_kind, ClientKind::BrowserUnverified);
    assert!(
        !chromium_linux
            .reasons
            .iter()
            .any(|r| r == "non_chromium_client_hints")
    );

    // 3. Android WebView (`; wv)`) missing Sec-Fetch-* and trailing 20 Chrome majors -> NOT SpoofedBrowser/StaleBrowser.
    let webview = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.12".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[(
            "user-agent",
            "Mozilla/5.0 (Linux; Android 13; Pixel 6; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/135.0.0.0 Mobile Safari/537.36",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(webview.client_kind, ClientKind::BrowserUnverified);
    assert_eq!(webview.traffic_category, TrafficCategory::Human);

    // 4. Self-declared `(compatible; meta-webindexer/1.1 ...)` and `(compatible; Bytespider; ...)`
    //    keep their canonical taxonomy category instead of becoming SpoofedBrowser/HostingScraper.
    let meta = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.13".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))",
            ),
            ("x-underhook-asn", "14061"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(meta.client_kind, ClientKind::Program);
    assert_eq!(meta.traffic_category, TrafficCategory::AiAssistant);
    assert_eq!(meta.bot_name.as_deref(), Some("meta-webindexer"));
}

#[test]
fn cidr_precedes_coarse_edge_header_and_taxonomy_fixes_hold() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![
            BotCidrRecord {
                cidr: "17.58.0.0/16".into(),
                bot_name: "Applebot".into(),
                bot_category: "Search Engine Crawler".into(),
            },
            BotCidrRecord {
                cidr: "20.15.240.0/24".into(),
                bot_name: "OAI-SearchBot".into(),
                bot_category: "AI Assistant".into(),
            },
        ],
        ..IntelligenceData::default()
    });

    // Applebot behind Cloudflare `AI Crawler` keeps exact identity & search_crawler category.
    let apple = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("17.58.10.5".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
            ),
            ("cf-ray", "9a1b2c3d-fra"),
            ("x-underhook-verified-bot", "AI Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(apple.bot_name.as_deref(), Some("Applebot"));
    assert_eq!(apple.traffic_category, TrafficCategory::SearchCrawler);
    assert_eq!(apple.client_kind, ClientKind::VerifiedSearch);

    // Verified AI Crawler spoofing UptimeRobot MUST NOT reclassify to UtilityBot.
    let spoofed_uptime = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.77".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[
            (
                "user-agent",
                "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
            ),
            ("cf-ray", "9a1b2c3d-fra"),
            ("x-underhook-verified-bot", "AI Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(spoofed_uptime.traffic_category, TrafficCategory::AiTraining);
    assert_eq!(spoofed_uptime.bot_name, None);

    // Consumer WebViews / Android Build IDs / SogouMobileBrowser never misclassify as bots.
    for human_ua in [
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Skyscanner/7.45",
        "Mozilla/5.0 (Linux; Android 13; SM-S918B Build/TP1A.220624.EU) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Mail.Ru/15.2",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36 SogouMobileBrowser/5.18.0",
    ] {
        assert_eq!(
            match_bot_from_ua(human_ua),
            None,
            "false taxonomy match for {human_ua}"
        );
        assert_eq!(
            extract_ua_identity(human_ua),
            None,
            "false ua_identity for {human_ua}"
        );
    }

    // New bots & bare URL probe parity & ancient EOL non-Chrome scraper UAs.
    assert_eq!(
        match_bot_from_ua(
            "Mozilla/5.0 (compatible; Google-CloudVertexBot; +https://cloud.google.com)"
        )
        .map(|d| (d.canonical_name, d.traffic_category)),
        Some(("Google-CloudVertexBot", TrafficCategory::AiTraining))
    );
    assert_eq!(
        match_bot_from_ua("Mozilla/5.0 (compatible; Amzn-User/1.0)")
            .map(|d| (d.canonical_name, d.traffic_category)),
        Some(("Amzn-User", TrafficCategory::AiAssistant))
    );
    assert_eq!(
        match_bot_from_ua("FacebookBot").map(|d| (d.canonical_name, d.traffic_category)),
        Some(("FacebookBot", TrafficCategory::AiTraining))
    );

    let probe = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.88".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[(
            "user-agent",
            "http://victim.example/wp-admin/install.php?step=1",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(probe.traffic_category, TrafficCategory::EvasiveBot);

    let ancient_ff = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.89".into()),
        now_ms: 1_797_000_000_000,
        headers: hdrs(&[(
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:78.0) Gecko/20100101 Firefox/78.0",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(ancient_ff.client_kind, ClientKind::StaleBrowser);
    assert_eq!(ancient_ff.traffic_category, TrafficCategory::EvasiveBot);
}

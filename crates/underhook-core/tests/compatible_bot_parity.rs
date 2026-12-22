use std::collections::HashMap;

use underhook_core::classify::{BotCidrRecord, ClientKind, IntelligenceData};
use underhook_core::presets::{Mode, Preset, UnderhookConfig};
use underhook_core::taxonomy::TrafficCategory;
use underhook_core::{ProtectInput, UnderhookEngine};

#[test]
fn declared_compatible_uncatalogued_bot_keeps_program_on_cloud_cidr() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Shadow);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            bot_name: "Googlebot".into(),
            bot_category: "search".into(),
            cidr: "66.249.64.0/19".into(),
        }],
        ..IntelligenceData::default()
    });

    // Live production UA: uncatalogued self-declared compatible bot running from AWS.
    let mut headers = HashMap::new();
    headers.insert(
        "user-agent".to_string(),
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ABEvalBot/0.1) Version/11.1.2 Safari/605.1.15".to_string(),
    );
    let dec = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        tier: "page".into(),
        client_ip: Some("52.14.10.20".into()),
        asn: Some(16509),
        cloud_cidr_source: Some("aws".into()),
        headers,
        ..ProtectInput::default()
    });
    assert_eq!(dec.client_kind, ClientKind::Program);
    assert_eq!(dec.traffic_category, TrafficCategory::UtilityBot);
    assert_eq!(dec.bot_name.as_deref(), Some("ABEvalBot"));
    assert!(
        !dec.reasons.iter().any(|r| r == "cloud_browser_unverified"),
        "self-declared compatible bot must not trigger cloud_browser_unverified: {:?}",
        dec.reasons
    );

    // Security check: HeadlessChrome or Scrapy hiding behind `compatible;` MUST stay evasive.
    for hostile_ua in [
        "Mozilla/5.0 (compatible; HeadlessChrome/131.0.0.0) Safari/537.36",
        "Mozilla/5.0 (compatible; Scrapy/2.11.0) Safari/537.36",
    ] {
        let mut hdrs = HashMap::new();
        hdrs.insert("user-agent".to_string(), hostile_ua.to_string());
        let d = engine.evaluate_stateless(&ProtectInput {
            method: "GET".into(),
            path: "/".into(),
            tier: "page".into(),
            client_ip: Some("52.14.10.20".into()),
            asn: Some(16509),
            cloud_cidr_source: Some("aws".into()),
            headers: hdrs,
            ..ProtectInput::default()
        });
        assert_eq!(
            d.traffic_category,
            TrafficCategory::EvasiveBot,
            "hostile UA {hostile_ua} must stay evasive_bot, got {:?}",
            d.client_kind
        );
    }

    // Security check: spoofed Googlebot from AWS outside Googlebot CIDRs stays SpoofedBrowser.
    let mut gbot_hdrs = HashMap::new();
    gbot_hdrs.insert(
        "user-agent".to_string(),
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)".to_string(),
    );
    let gdec = engine.evaluate_stateless(&ProtectInput {
        method: "GET".into(),
        path: "/".into(),
        tier: "page".into(),
        client_ip: Some("52.14.10.20".into()),
        asn: Some(16509),
        cloud_cidr_source: Some("aws".into()),
        headers: gbot_hdrs,
        ..ProtectInput::default()
    });
    assert_eq!(gdec.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(gdec.traffic_category, TrafficCategory::EvasiveBot);
}

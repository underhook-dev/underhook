use std::collections::HashMap;

use underhook_core::classify::{BotCidrRecord, BotVerification, ClientKind, IntelligenceData};
use underhook_core::presets::{Mode, Preset, UnderhookConfig};
use underhook_core::taxonomy::TrafficCategory;
use underhook_core::{ProtectInput, UnderhookEngine};

const NOW_MS: i64 = 1_797_500_010_000;

#[test]
fn claude_code_on_residential_ip_is_not_spoofed_imposter_while_claude_user_still_verifies() {
    let mut engine =
        UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Live));
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "160.79.104.0/21".to_string(),
            bot_name: "Claude-User".to_string(),
            bot_category: "AI Assistant".to_string(),
        }],
        ..IntelligenceData::default()
    });

    // Real developer running Claude Code CLI from a residential/university IP: must NOT be blocked!
    let cc = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/docs/api".to_string(),
        tier: "page".to_string(),
        client_ip: Some("81.153.245.10".to_string()),
        asn: Some(2856),
        now_ms: NOW_MS,
        headers: HashMap::from([(
            "user-agent".to_string(),
            "Claude-User (claude-code/2.1.347; +https://support.anthropic.com/)".to_string(),
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(cc.bot_name.as_deref(), Some("Claude Code"));
    assert_eq!(cc.traffic_category, TrafficCategory::AiAssistant);
    assert_ne!(cc.bot_verification, BotVerification::SpoofedImposter);
    assert_ne!(cc.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        cc.allowed,
        "Claude Code CLI must not be blocked: {:?}",
        cc.reasons
    );

    // Server-side Claude-User from an unverified non-Anthropic IP MUST still be caught as imposter!
    let imposter = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/docs/api".to_string(),
        tier: "page".to_string(),
        client_ip: Some("81.153.245.10".to_string()),
        asn: Some(2856),
        now_ms: NOW_MS,
        headers: HashMap::from([(
            "user-agent".to_string(),
            "Claude-User/1.0 (+https://anthropic.com)".to_string(),
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(imposter.bot_name.as_deref(), Some("Claude-User"));
    assert_eq!(imposter.bot_verification, BotVerification::SpoofedImposter);
    assert_eq!(imposter.client_kind, ClientKind::SpoofedBrowser);
}

#[test]
fn cloudflare_security_center_classifies_as_utility_bot_not_stale_or_spoofed() {
    let engine = UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Live));
    let dec = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        client_ip: Some("104.248.10.42".to_string()),
        asn: Some(14061),
        now_ms: NOW_MS,
        headers: HashMap::from([(
            "user-agent".to_string(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.107 Safari/537.36 (compatible; +https://developers.cloudflare.com/security-center/)".to_string(),
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(dec.bot_name.as_deref(), Some("Cloudflare Security Center"));
    assert_eq!(dec.traffic_category, TrafficCategory::UtilityBot);
    assert_ne!(dec.client_kind, ClientKind::StaleBrowser);
    assert_ne!(dec.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        !dec.reasons
            .iter()
            .any(|r| r.starts_with("stale_chrome_major") || r == "missing_fetch_metadata"),
        "Cloudflare Security Center must not emit browser spoof/stale reasons: {:?}",
        dec.reasons
    );
}

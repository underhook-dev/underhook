//! Exhaustive unit tests for sitemap protection path normalization, glob matching,
//! provenance authorization, and engine pipeline integration.

use std::collections::HashMap;

use crate::classify::{BotCidrRecord, BotVerification, ClientKind, IntelligenceData};
use crate::presets::{Conclusion, Mode, Preset, UnderhookConfig};
use crate::sitemap::{
    DEFAULT_SITEMAP_PATHS, MAX_SITEMAP_PATTERN_LEN, MAX_SITEMAP_WILDCARDS_PER_PATTERN,
    SitemapProtectionConfig, SitemapProtectionMode, glob_match_bytes, matches_sitemap_path,
    normalize_sitemap_pattern,
};
use crate::taxonomy::TrafficCategory;
use crate::{PolicyOverlay, PolicyOverlayMode, ProtectInput, RemoteBotAction, UnderhookEngine};

fn sitemap_cfg(mode: SitemapProtectionMode, status: u16) -> SitemapProtectionConfig {
    SitemapProtectionConfig {
        mode,
        paths: Vec::new(),
        status,
        allow_authenticated: false,
    }
}

fn engine_with_sitemap(
    mode: Mode,
    sitemap: SitemapProtectionConfig,
    trust_edge: bool,
) -> UnderhookEngine {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, mode);
    cfg.trust_edge_headers = trust_edge;
    cfg.sitemap_protection = sitemap;
    UnderhookEngine::new(cfg)
}

fn human_headers() -> HashMap<String, String> {
    HashMap::from([
        (
            "user-agent".to_string(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36".to_string(),
        ),
        ("sec-fetch-mode".to_string(), "navigate".to_string()),
        ("sec-fetch-site".to_string(), "none".to_string()),
    ])
}

#[test]
fn pattern_validation_rejects_lockouts_control_chars_overlong_and_excess_wildcards() {
    assert_eq!(normalize_sitemap_pattern(""), None);
    assert_eq!(normalize_sitemap_pattern("   "), None);
    assert_eq!(normalize_sitemap_pattern("sitemap.xml"), None);
    assert_eq!(normalize_sitemap_pattern("/"), None);
    assert_eq!(normalize_sitemap_pattern("/*"), None);
    assert_eq!(normalize_sitemap_pattern("/**"), None);
    assert_eq!(normalize_sitemap_pattern("/*/*"), None);
    assert_eq!(normalize_sitemap_pattern("/**/*"), None);
    assert_eq!(normalize_sitemap_pattern("/sitemap.xml?v=1"), None);
    assert_eq!(normalize_sitemap_pattern("/sitemap.xml#top"), None);
    assert_eq!(normalize_sitemap_pattern("/sitemap.xml\n"), None);
    assert_eq!(normalize_sitemap_pattern("/sitemap.xml\0"), None);
    assert_eq!(normalize_sitemap_pattern("/sitemap.xml\u{2028}"), None);

    // Overlong pattern is rejected (never truncated, zero UTF-8 panic risk).
    let overlong = format!("/{}", "é".repeat(MAX_SITEMAP_PATTERN_LEN));
    assert!(overlong.len() > MAX_SITEMAP_PATTERN_LEN);
    assert_eq!(normalize_sitemap_pattern(&overlong), None);

    // 8 non-consecutive wildcards allowed; 9 rejected (Cloudflare Wirefilter limit).
    let eight = "/a/*/b/*/c/*/d/*/e/*/f/*/g/*/h/*";
    assert_eq!(
        eight.bytes().filter(|&b| b == b'*').count(),
        MAX_SITEMAP_WILDCARDS_PER_PATTERN
    );
    assert_eq!(normalize_sitemap_pattern(eight), Some(eight.to_string()));
    let nine = "/a/*/b/*/c/*/d/*/e/*/f/*/g/*/h/*/i/*";
    assert_eq!(normalize_sitemap_pattern(nine), None);

    // Normalization collapses duplicate slashes, backslashes, consecutive stars, trailing slash, case.
    assert_eq!(
        normalize_sitemap_pattern("//Sitemap-**//*.XML/"),
        Some("/sitemap-*/*.xml".to_string())
    );
    assert_eq!(
        normalize_sitemap_pattern("\\SITEMAP\\**"),
        Some("/sitemap/*".to_string())
    );

    // All-invalid custom paths fall back safely to DEFAULT_SITEMAP_PATHS.
    let cfg = SitemapProtectionConfig {
        mode: SitemapProtectionMode::SearchEnginesOnly,
        paths: vec!["/*".to_string(), "/".to_string()],
        status: 403,
        allow_authenticated: false,
    };
    assert_eq!(cfg.effective_patterns().len(), DEFAULT_SITEMAP_PATHS.len());
}

#[test]
fn glob_match_handles_literal_asterisks_and_wildcards_cleanly() {
    assert!(glob_match_bytes(b"/sitemap-*.xml", b"/sitemap-0.xml"));
    assert!(glob_match_bytes(b"/sitemap-*.xml", b"/sitemap-*1.xml"));
    assert!(glob_match_bytes(b"/sitemap/*", b"/sitemap/*a"));
    assert!(glob_match_bytes(b"*", b"**"));
    assert!(glob_match_bytes(b"*", b""));
    assert!(!glob_match_bytes(b"/a*a", b"/a"));
    assert!(glob_match_bytes(b"/a*a", b"/aa"));
}

#[test]
fn evasion_paths_all_match_and_human_pages_never_false_positive() {
    let cfg = sitemap_cfg(SitemapProtectionMode::SearchEnginesOnly, 403);
    let evasions = [
        "/sitemap.xml",
        "/sitemap.xml.gz",
        "/sitemap-core.xml",
        "/sitemap_index.xml",
        "/sitemap/0.xml",
        "/sitemap/2026/01.xml",
        "/SITEMAP.XML",
        "/Sitemap-Core.XML",
        "//sitemap.xml",
        "/./sitemap.xml",
        "/foo/../sitemap.xml",
        "/%73itemap.xml",
        "/sitemap%2exml",
        "/%2573itemap.xml",
        "/%252573itemap.xml",
        "/a%2fb/../%73itemap.xml",
        "/a%5cb/../%73itemap.xml",
        "/a%2fb/%2e%2e/sitemap.xml",
        "/a%2fb/.%2e/sitemap.xml",
        "/a%2fb/%2e./sitemap.xml",
        "/a%2fb\\%2e%2e\\sitemap.xml",
        "/a%2fb/;v=1/%2e%2e/sitemap.xml",
        "/a%252fb/%3bv=1/%252e%252e/sitemap.xml",
        "/a%2fb/%2e%2e/b%252fc/%252e%252e/sitemap.xml",
        "/sitemap.xml/",
        "/sitemap.xml;v=1",
        "/sitemap.xml%00.png",
        "/sitemap.xml%3fv=1",
        "/sitemap.xml%23top",
        "/sitemap.xml ?v=1",
        "/\\sitemap.xml",
        "/sitemap/",
        "/sitemap/.",
        "/sitemap/a/..",
        "/sitemap\\",
        "/sitemap/;v=1",
        "/sitemap/%00",
        "/sitemap/a%2fb/%2e%2e",
        "/sitemap/a%2fb\\%2e%2e",
        "/sitemap-*1.xml",
        "https://example.com/sitemap.xml",
        "https://example.com\\sitemap.xml",
        "https://example.com/sitemap.xml ?v=1",
    ];
    for path in evasions {
        assert!(
            matches_sitemap_path(path, &cfg),
            "expected sitemap evasion path to match: {path}"
        );
    }

    let safe_human_paths = [
        "/",
        "/sitemap",
        "/sitemap;v=1",
        "/sitemap.html",
        "/sitemaps",
        "/sitemap-guide",
        "/blog/how-to-build-a-sitemap",
        "/docs/sitemap.xml",
        "https://example.com?redirect=/sitemap.xml",
        "https://example.com#section/sitemap.xml",
        "https://example.com\\?redirect=/sitemap.xml",
    ];
    for path in safe_human_paths {
        assert!(
            !matches_sitemap_path(path, &cfg),
            "expected safe human path NOT to match: {path}"
        );
    }

    // UTF-8 percent-encoded custom path parity.
    let utf8_cfg = SitemapProtectionConfig {
        mode: SitemapProtectionMode::SearchEnginesOnly,
        paths: vec!["/café/sitemap.xml".to_string()],
        status: 403,
        allow_authenticated: false,
    };
    assert!(matches_sitemap_path("/caf%c3%a9/sitemap.xml", &utf8_cfg));
    assert!(matches_sitemap_path("/café/sitemap.xml", &utf8_cfg));
}

#[test]
fn verified_search_and_ai_search_authorization_matrix_and_spoof_denials() {
    let intel = IntelligenceData {
        bot_cidrs: vec![
            BotCidrRecord {
                cidr: "66.249.66.0/24".to_string(),
                bot_name: "Googlebot".to_string(),
                bot_category: "Search Engine Crawler".to_string(),
            },
            BotCidrRecord {
                cidr: "20.171.207.0/24".to_string(),
                bot_name: "OAI-SearchBot".to_string(),
                bot_category: "AI Assistant".to_string(),
            },
            BotCidrRecord {
                cidr: "20.171.206.0/24".to_string(),
                bot_name: "GPTBot".to_string(),
                bot_category: "AI Crawler".to_string(),
            },
            BotCidrRecord {
                cidr: "198.51.100.0/24".to_string(),
                bot_name: "PartnerWebhook".to_string(),
                bot_category: "Webhooks".to_string(),
            },
        ],
        ..IntelligenceData::default()
    };

    let mut strict = engine_with_sitemap(
        Mode::Live,
        sitemap_cfg(SitemapProtectionMode::SearchEnginesOnly, 404),
        true,
    );
    strict.load_intelligence(intel.clone());

    let mut ai_allowed = engine_with_sitemap(
        Mode::Live,
        sitemap_cfg(SitemapProtectionMode::SearchAndAiSearch, 403),
        true,
    );
    ai_allowed.load_intelligence(intel);

    // 1. Official CIDR Googlebot allowed in both modes.
    let gbot = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("66.249.66.1".to_string()),
        headers: HashMap::from([(
            "user-agent".to_string(),
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)".to_string(),
        )]),
        ..ProtectInput::default()
    };
    let d_g_strict = strict.protect(&gbot);
    assert!(d_g_strict.allowed);
    assert_eq!(d_g_strict.status_override, None);
    assert_eq!(d_g_strict.effective_http_status(), 200);
    assert!(ai_allowed.protect(&gbot).allowed);

    // 2. Official CIDR OAI-SearchBot denied (404) in SearchEnginesOnly, allowed in SearchAndAiSearch.
    let oai = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("20.171.207.10".to_string()),
        headers: HashMap::from([("user-agent".to_string(), "OAI-SearchBot/1.0".to_string())]),
        ..ProtectInput::default()
    };
    let d_oai_strict = strict.protect(&oai);
    assert!(!d_oai_strict.allowed);
    assert_eq!(d_oai_strict.conclusion, Conclusion::Deny);
    assert_eq!(d_oai_strict.status_override, Some(404));
    assert_eq!(d_oai_strict.effective_http_status(), 404);
    assert!(
        d_oai_strict
            .reasons
            .iter()
            .any(|r| r == "policy_sitemap_protection")
    );
    assert!(ai_allowed.protect(&oai).allowed);

    // 3. Official CIDR GPTBot (AI Training) denied in BOTH modes.
    let gpt = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("20.171.206.10".to_string()),
        headers: HashMap::from([("user-agent".to_string(), "GPTBot/1.2".to_string())]),
        ..ProtectInput::default()
    };
    assert!(!strict.protect(&gpt).allowed);
    assert!(!ai_allowed.protect(&gpt).allowed);

    // 4. Uncatalogued PartnerWebhook CIDR spoofing OAI-SearchBot UA denied in BOTH modes!
    let partner_spoof = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("198.51.100.5".to_string()),
        headers: HashMap::from([("user-agent".to_string(), "OAI-SearchBot/1.0".to_string())]),
        ..ProtectInput::default()
    };
    let d_partner = ai_allowed.protect(&partner_spoof);
    assert!(!d_partner.allowed);
    assert_eq!(d_partner.traffic_category, TrafficCategory::UtilityBot);
    assert_eq!(d_partner.bot_name.as_deref(), Some("PartnerWebhook"));

    // 5. Legacy boolean edge header + UA Googlebot denied (closes boolean bypass).
    let bool_bypass = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("203.0.113.10".to_string()),
        headers: HashMap::from([
            (
                "user-agent".to_string(),
                "Mozilla/5.0 (compatible; Googlebot/2.1)".to_string(),
            ),
            ("cf-ray".to_string(), "8a1b2c3d-SJC".to_string()),
            ("x-underhook-verified-bot".to_string(), "true".to_string()),
        ]),
        ..ProtectInput::default()
    };
    assert!(!strict.protect(&bool_bypass).allowed);
    assert!(!ai_allowed.protect(&bool_bypass).allowed);

    // 6. Edge AI Crawler + UA Applebot (no CIDR) denied (closes AI Crawler quirk bypass).
    let cf_ai_apple = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("203.0.113.11".to_string()),
        headers: HashMap::from([
            ("user-agent".to_string(), "Applebot/0.1".to_string()),
            ("cf-ray".to_string(), "8a1b2c3d-SJC".to_string()),
            (
                "x-underhook-verified-bot".to_string(),
                "AI Crawler".to_string(),
            ),
        ]),
        ..ProtectInput::default()
    };
    assert!(!strict.protect(&cf_ai_apple).allowed);
    assert!(!ai_allowed.protect(&cf_ai_apple).allowed);

    // 7. Edge "AI Search Crawler" and edge "Search Engine Crawler" + OAI-SearchBot work in SearchAndAiSearch.
    for edge_cat in [
        "AI Search Crawler",
        "Search Engine Crawler",
        "AI Search",
        "AI Assistant",
    ] {
        let edge_oai = ProtectInput {
            path: "/sitemap.xml".to_string(),
            client_ip: Some("203.0.113.12".to_string()),
            headers: HashMap::from([
                ("user-agent".to_string(), "OAI-SearchBot/1.0".to_string()),
                ("cf-ray".to_string(), "8a1b2c3d-SJC".to_string()),
                ("x-underhook-verified-bot".to_string(), edge_cat.to_string()),
            ]),
            ..ProtectInput::default()
        };
        assert!(
            ai_allowed.protect(&edge_oai).allowed,
            "expected edge category {edge_cat} + OAI-SearchBot allowed in SearchAndAiSearch"
        );
        assert!(
            !strict.protect(&edge_oai).allowed,
            "expected edge category {edge_cat} + OAI-SearchBot denied in SearchEnginesOnly"
        );
    }

    // 8. Unknown WBA agent denied in BOTH modes; catalogued Googlebot WBA allowed; OAI-SearchBot WBA allowed only in SearchAndAiSearch.
    let unknown_wba = ProtectInput {
        path: "/sitemap.xml".to_string(),
        web_bot_auth_agent: Some("https://scraper.example.com".to_string()),
        ..ProtectInput::default()
    };
    assert!(!strict.protect(&unknown_wba).allowed);
    assert!(!ai_allowed.protect(&unknown_wba).allowed);

    let gbot_wba = ProtectInput {
        path: "/sitemap.xml".to_string(),
        web_bot_auth_agent: Some("Googlebot".to_string()),
        ..ProtectInput::default()
    };
    assert!(strict.protect(&gbot_wba).allowed);
    assert!(ai_allowed.protect(&gbot_wba).allowed);

    let oai_wba = ProtectInput {
        path: "/sitemap.xml".to_string(),
        web_bot_auth_agent: Some("OAI-SearchBot".to_string()),
        ..ProtectInput::default()
    };
    assert!(!strict.protect(&oai_wba).allowed);
    assert!(ai_allowed.protect(&oai_wba).allowed);

    // 9. Authenticated user denied by default (`allow_authenticated == false`), allowed when opted in.
    let authed_human = ProtectInput {
        path: "/sitemap.xml".to_string(),
        authenticated: true,
        client_ip: Some("73.15.20.30".to_string()),
        headers: human_headers(),
        ..ProtectInput::default()
    };
    assert!(!strict.protect(&authed_human).allowed);

    let mut allow_auth_engine = engine_with_sitemap(
        Mode::Live,
        SitemapProtectionConfig {
            mode: SitemapProtectionMode::SearchEnginesOnly,
            paths: Vec::new(),
            status: 404,
            allow_authenticated: true,
        },
        false,
    );
    assert!(allow_auth_engine.protect(&authed_human).allowed);

    // 10. Shadow mode preserves `allowed = true`, `effective_http_status() = 200`, while recording `status_override = Some(404)`.
    let mut shadow_engine = engine_with_sitemap(
        Mode::Shadow,
        sitemap_cfg(SitemapProtectionMode::SearchEnginesOnly, 404),
        false,
    );
    let d_shadow = shadow_engine.protect(&authed_human);
    assert!(d_shadow.allowed);
    assert_eq!(d_shadow.conclusion, Conclusion::Deny);
    assert_eq!(d_shadow.enforced_conclusion, Conclusion::Allow);
    assert_eq!(d_shadow.status_override, Some(404));
    assert_eq!(d_shadow.effective_http_status(), 200);
}

#[test]
fn verified_search_remote_block_still_applies_on_sitemap_and_utility_bots_keep_category() {
    let mut engine = engine_with_sitemap(
        Mode::Live,
        sitemap_cfg(SitemapProtectionMode::SearchEnginesOnly, 403),
        true,
    );
    engine.load_intelligence(IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            mode: PolicyOverlayMode::Enforce,
            bot_policies: [("yandexbot".to_string(), RemoteBotAction::Block)]
                .into_iter()
                .collect(),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // Verified YandexBot passes Step 0 (authorized search engine) and is still blocked by remote policy!
    let yandex = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("203.0.113.55".to_string()),
        headers: HashMap::from([
            (
                "user-agent".to_string(),
                "Mozilla/5.0 (compatible; YandexBot/3.0)".to_string(),
            ),
            ("cf-ray".to_string(), "8a1b2c3d-SJC".to_string()),
            (
                "x-underhook-verified-bot".to_string(),
                "Search Engine Crawler".to_string(),
            ),
        ]),
        ..ProtectInput::default()
    };
    let d_yandex = engine.protect(&yandex);
    assert!(!d_yandex.allowed);
    assert!(
        d_yandex
            .reasons
            .iter()
            .any(|r| r == "policy_remote_bot_block")
    );
    assert!(
        !d_yandex
            .reasons
            .iter()
            .any(|r| r == "policy_sitemap_protection")
    );

    // Programmatic client (`curl`) denied by sitemap protection keeps `UtilityBot` (not `EvasiveBot`).
    let curl = ProtectInput {
        path: "/sitemap.xml".to_string(),
        client_ip: Some("73.15.20.31".to_string()),
        headers: HashMap::from([("user-agent".to_string(), "curl/8.5.0".to_string())]),
        ..ProtectInput::default()
    };
    let d_curl = engine.protect(&curl);
    assert!(!d_curl.allowed);
    assert_eq!(d_curl.client_kind, ClientKind::Program);
    assert_eq!(d_curl.bot_verification, BotVerification::UnverifiedClaim);
    assert_eq!(d_curl.traffic_category, TrafficCategory::UtilityBot);
}

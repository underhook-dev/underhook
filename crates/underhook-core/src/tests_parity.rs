use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::bucket::{DualBucketSpec, DualBucketStore, TierAllowance};
use crate::classify::{BotCidrRecord, BrowserBaseline, ClientKind, IntelligenceData};
use crate::facts::is_mcp_path;
use crate::ip::{network_bucket, parse_ip};
use crate::presets::{Conclusion, Mode, Preset, UnderhookConfig};
use crate::{ProtectInput, UnderhookEngine};

fn hdrs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn fresh_chrome_headers(major: u32) -> HashMap<String, String> {
    hdrs(&[
        (
            "user-agent",
            &format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            ),
        ),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "none"),
        ("sec-ch-ua-platform", "\"macOS\""),
    ])
}

#[test]
fn rolling_browser_baseline_updates_chrome_stale_window_and_exempts_firefox_esr() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.stale_browser_action = Some(Conclusion::Throttle);
    let mut engine = UnderhookEngine::new(cfg);

    // Simulated future stable Chrome 165 with 8-version lag window (cutoff = 157):
    // Chrome 155 is now stale, Chrome 159 is fresh, and Firefox ESR 128/140 remain strictly exempt.
    let parsed_baseline: BrowserBaseline = serde_json::from_str(
        r#"{"chrome_stable_major":165,"firefox_stable_major":160,"max_chrome_lag":8}"#,
    )
    .expect("deserialize baseline with max_chrome_lag alias");
    assert_eq!(parsed_baseline.chrome_stable_major, 165);
    assert_eq!(parsed_baseline.firefox_stable_major, 160);
    assert_eq!(parsed_baseline.max_major_behind, 8);

    engine.load_intelligence(IntelligenceData {
        browser_baseline: parsed_baseline,
        ..IntelligenceData::default()
    });

    let stale_155 = engine.protect(&ProtectInput {
        client_ip: Some("198.51.100.10".into()),
        now_ms: 1_750_000_000_000,
        headers: fresh_chrome_headers(155),
        ..ProtectInput::default()
    });
    assert_eq!(stale_155.client_kind, ClientKind::StaleBrowser);
    assert!(
        stale_155
            .reasons
            .iter()
            .any(|r| r == "stale_chrome_major:155<157"),
        "expected stale_chrome_major:155<157, got {:?}",
        stale_155.reasons
    );

    let fresh_159 = engine.protect(&ProtectInput {
        client_ip: Some("198.51.100.11".into()),
        now_ms: 1_750_000_000_100,
        headers: fresh_chrome_headers(159),
        ..ProtectInput::default()
    });
    assert_eq!(fresh_159.client_kind, ClientKind::BrowserUnverified);
    assert!(fresh_159.allowed);

    for esr_major in [128u32, 140u32] {
        let ff_esr = engine.protect(&ProtectInput {
            client_ip: Some("198.51.100.12".into()),
            now_ms: 1_750_000_000_200,
            headers: hdrs(&[
                (
                    "user-agent",
                    &format!(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{esr_major}.0) Gecko/20100101 Firefox/{esr_major}.0"
                    ),
                ),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
            ]),
            ..ProtectInput::default()
        });
        assert_eq!(
            ff_esr.client_kind,
            ClientKind::BrowserUnverified,
            "Firefox ESR {esr_major} must never be flagged stale"
        );
        assert!(ff_esr.allowed);
    }
}

#[test]
fn unverified_browser_allowance_caps_unverified_networks_but_exempts_verified_and_relays() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    cfg.unverified_browser_allowance = Some(DualBucketSpec::new(2.0, 0.01, 2.0));
    let mut engine = UnderhookEngine::new(cfg);

    let headers = fresh_chrome_headers(155);

    // Two distinct IPs in the same /24 share the unverified_net ceiling (burst 2).
    let r1 = engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.10".into()),
        tier: "page".into(),
        now_ms: 1_750_000_000_000,
        headers: headers.clone(),
        ..ProtectInput::default()
    });
    assert!(r1.allowed);
    assert!(
        r1.bucket_keys
            .iter()
            .any(|k| k.namespace == "unverified_net" && k.allowance_profile == "unverified_browser")
    );

    // Tier-hopping from "page" to "api" still shares the same cross-tier unverified_net cap.
    let r2 = engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.11".into()),
        tier: "api".into(),
        now_ms: 1_750_000_000_050,
        headers: headers.clone(),
        ..ProtectInput::default()
    });
    assert!(r2.allowed);

    let r3 = engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.12".into()),
        tier: "page".into(),
        now_ms: 1_750_000_000_100,
        headers: headers.clone(),
        ..ProtectInput::default()
    });
    assert!(!r3.allowed);
    assert_eq!(r3.enforced_conclusion, Conclusion::Throttle);
    assert!(
        r3.reasons
            .iter()
            .any(|r| r == "rate_limit_unverified_browser_network"),
        "expected unverified browser network reason, got {:?}",
        r3.reasons
    );

    // A verified browser on the SAME /24 bypasses the unverified cap completely.
    let verified = engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.13".into()),
        tier: "page".into(),
        now_ms: 1_750_000_000_150,
        browser_signal_verified: true,
        headers: headers.clone(),
        ..ProtectInput::default()
    });
    assert!(verified.allowed);
    assert_eq!(verified.client_kind, ClientKind::BrowserVerified);
    assert!(
        !verified
            .bucket_keys
            .iter()
            .any(|k| k.namespace == "unverified_net")
    );

    // Apple iCloud Private Relay / Cloudflare WARP human relay ASNs are also exempt.
    let mut relay_headers = headers;
    relay_headers.insert("cf-ipasn".into(), "36183".into());
    relay_headers.insert("cf-ray".into(), "8abc-cdg".into());
    for i in 0..4 {
        let relay = engine.protect(&ProtectInput {
            client_ip: Some(format!("198.51.100.{}", 20 + i)),
            tier: "page".into(),
            now_ms: 1_750_000_000_200 + i * 10,
            headers: relay_headers.clone(),
            ..ProtectInput::default()
        });
        assert!(
            relay.allowed,
            "human relay request {i} must not hit unverified cap"
        );
        assert!(
            !relay
                .bucket_keys
                .iter()
                .any(|k| k.namespace == "unverified_net")
        );
    }
}

#[test]
fn assistant_allowance_isolates_assistants_and_link_previews_without_helping_imposters() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.spoofed_action = Some(Conclusion::Throttle);
    cfg.assistant_allowance = Some(TierAllowance {
        per_ip: DualBucketSpec::new(2.0, 0.01, 2.0),
        per_network: DualBucketSpec::new(4.0, 0.01, 4.0),
    });
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "23.102.140.112/28".into(),
            bot_name: "ChatGPT-User".into(),
            bot_category: "AI Assistant".into(),
        }],
        ..IntelligenceData::default()
    });

    // 1. Official ChatGPT-User uses the isolated "assistant" profile (burst 2), not verified_crawler.
    for i in 0..2 {
        let ok = engine.protect(&ProtectInput {
            client_ip: Some("23.102.140.115".into()),
            now_ms: 1_750_000_000_000 + i * 10,
            headers: hdrs(&[("user-agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot")]),
            ..ProtectInput::default()
        });
        assert!(ok.allowed);
        assert!(
            ok.bucket_keys
                .iter()
                .all(|k| k.allowance_profile == "assistant"),
            "expected assistant profile, got {:?}",
            ok.bucket_keys
        );
    }
    let throttled = engine.protect(&ProtectInput {
        client_ip: Some("23.102.140.115".into()),
        now_ms: 1_750_000_000_030,
        headers: hdrs(&[("user-agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot")]),
        ..ProtectInput::default()
    });
    assert!(!throttled.allowed);
    assert_eq!(throttled.enforced_conclusion, Conclusion::Throttle);

    // 2. Slackbot link previewer (no official CIDR list) also receives the isolated "assistant" profile.
    let slack = engine.protect(&ProtectInput {
        client_ip: Some("54.230.10.5".into()),
        now_ms: 1_750_000_000_100,
        headers: hdrs(&[(
            "user-agent",
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        )]),
        ..ProtectInput::default()
    });
    assert!(slack.allowed);
    assert!(
        slack
            .bucket_keys
            .iter()
            .all(|k| k.allowance_profile == "assistant")
    );

    // 3. Claude-User without loaded CIDR list still gets "assistant" profile.
    let claude = engine.protect(&ProtectInput {
        client_ip: Some("54.230.20.5".into()),
        now_ms: 1_750_000_000_120,
        headers: hdrs(&[("user-agent", "Claude-User/1.0 (+https://www.anthropic.com)")]),
        ..ProtectInput::default()
    });
    assert!(claude.allowed);
    assert!(
        claude
            .bucket_keys
            .iter()
            .all(|k| k.allowance_profile == "assistant")
    );

    // 4. Spoofed ChatGPT-User imposter from an unofficial IP MUST stay in "spoofed", never "assistant".
    let imposter = engine.protect(&ProtectInput {
        client_ip: Some("198.51.100.99".into()),
        now_ms: 1_750_000_000_200,
        headers: hdrs(&[("user-agent", "ChatGPT-User/1.0")]),
        ..ProtectInput::default()
    });
    assert_eq!(imposter.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        imposter
            .bucket_keys
            .iter()
            .all(|k| k.allowance_profile == "spoofed"),
        "imposter must not receive assistant profile: {:?}",
        imposter.bucket_keys
    );
}

#[test]
fn mcp_paths_bypass_cloud_and_proxy_seller_penalties_with_strict_boundaries() {
    let mcp = vec!["/mcp".to_string(), "/v1/mcp/".to_string()];
    assert!(is_mcp_path("/mcp", &mcp));
    assert!(is_mcp_path("/mcp/", &mcp));
    assert!(is_mcp_path("/mcp/tools", &mcp));
    assert!(is_mcp_path("/mcp/tools?cursor=1", &mcp));
    assert!(is_mcp_path("/v1/mcp/stream", &mcp));
    assert!(!is_mcp_path("/mcp-admin", &mcp));
    assert!(!is_mcp_path("/mcp/../search", &mcp));
    assert!(!is_mcp_path("/mcp/%2e%2e/search", &mcp));
    assert!(!is_mcp_path("/mcp/%252e%252e/search", &mcp));
    assert!(!is_mcp_path("/mcp/%ZZ", &mcp));
    assert!(!is_mcp_path("/mcp/%00", &mcp));
    assert!(!is_mcp_path("/mcp\\..\\admin", &mcp));

    let mut cfg = UnderhookConfig::for_preset(Preset::SaasApi, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);

    let mut proxy_headers = fresh_chrome_headers(155);
    proxy_headers.insert("cf-ipasn".into(), "398781".into());
    proxy_headers.insert("cf-ray".into(), "8abc-fra".into());

    // On /mcp/tools, cloud/proxy-seller ASN penalty is bypassed -> normal browser allowance.
    let on_mcp = engine.protect(&ProtectInput {
        method: "POST".into(),
        path: "/mcp/tools".into(),
        tier: "api".into(),
        client_ip: Some("43.130.10.5".into()),
        now_ms: 1_750_000_000_000,
        cloud_cidr_source: Some("aws".into()),
        headers: proxy_headers.clone(),
        ..ProtectInput::default()
    });
    assert!(on_mcp.allowed);
    assert_eq!(on_mcp.client_kind, ClientKind::BrowserUnverified);
    assert!(
        on_mcp
            .bucket_keys
            .iter()
            .all(|k| k.namespace != "asn" && k.allowance_profile == "default")
    );

    // On /mcp-admin or traversal /mcp/%2e%2e/search, proxy-seller ASN penalty MUST still apply.
    for bad_path in ["/mcp-admin", "/mcp/%2e%2e/search"] {
        let blocked_class = engine.protect(&ProtectInput {
            method: "GET".into(),
            path: bad_path.into(),
            tier: "api".into(),
            client_ip: Some("43.130.10.6".into()),
            now_ms: 1_750_000_000_100,
            cloud_cidr_source: Some("aws".into()),
            headers: proxy_headers.clone(),
            ..ProtectInput::default()
        });
        assert_eq!(
            blocked_class.client_kind,
            ClientKind::ProxySeller,
            "path {bad_path} must NOT bypass network penalties"
        );
    }
}

#[test]
fn process_share_and_fanout_multiplier_scale_allowances_accurately() {
    // 1. process_share divides buckets by 1/N while clamping burst >= 1.0.
    let mut share_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    share_cfg.tiers.insert(
        "page".into(),
        TierAllowance {
            per_ip: DualBucketSpec::new(8.0, 0.01, 2.0),
            per_network: DualBucketSpec::new(40.0, 0.01, 20.0),
        },
    );
    share_cfg.process_share = 4; // per_ip becomes long burst 2.0, short burst max(0.5, 1.0) = 1.0
    let mut share_engine = UnderhookEngine::new(share_cfg);
    let chrome = fresh_chrome_headers(155);

    let s1 = share_engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.50".into()),
        now_ms: 1_750_000_000_000,
        headers: chrome.clone(),
        ..ProtectInput::default()
    });
    assert!(s1.allowed);
    // Second request at same millisecond hits short cap (clamped to 1.0).
    let s2 = share_engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.50".into()),
        now_ms: 1_750_000_000_000,
        headers: chrome.clone(),
        ..ProtectInput::default()
    });
    assert!(!s2.allowed);
    // After 1 second, short refills to 1.0 and long has 1 token left (2.0 - 1.0) -> allowed!
    let s3 = share_engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.50".into()),
        now_ms: 1_750_000_002_500,
        headers: chrome.clone(),
        ..ProtectInput::default()
    });
    assert!(s3.allowed);
    // Third request exhausts divided long burst (2.0).
    let s4 = share_engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.50".into()),
        now_ms: 1_750_000_005_000,
        headers: chrome.clone(),
        ..ProtectInput::default()
    });
    assert!(!s4.allowed);

    // 2. fanout_multiplier scales normal human & verified-crawler allowances WITHOUT relaxing
    //    spoofed, hosting, or proxy-seller caps.
    let mut fanout_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    fanout_cfg.trust_edge_headers = true;
    fanout_cfg.spoofed_action = Some(Conclusion::Throttle);
    fanout_cfg.tiers.insert(
        "page".into(),
        TierAllowance {
            per_ip: DualBucketSpec::new(2.0, 0.01, 2.0),
            per_network: DualBucketSpec::new(10.0, 0.01, 10.0),
        },
    );
    fanout_cfg.spoofed_allowance = TierAllowance {
        per_ip: DualBucketSpec::new(2.0, 0.01, 2.0),
        per_network: DualBucketSpec::new(10.0, 0.01, 10.0),
    };
    fanout_cfg.hosting_allowance = TierAllowance {
        per_ip: DualBucketSpec::new(2.0, 0.01, 2.0),
        per_network: DualBucketSpec::new(10.0, 0.01, 10.0),
    };
    fanout_cfg.verified_crawler_allowance = TierAllowance {
        per_ip: DualBucketSpec::new(2.0, 0.01, 2.0),
        per_network: DualBucketSpec::new(10.0, 0.01, 10.0),
    };
    fanout_cfg.fanout_multiplier = 3.0; // Normal & verified_crawler become 6.0; spoofed/hosting stay 2.0
    let mut fanout_engine = UnderhookEngine::new(fanout_cfg);

    // Normal human gets 6 burst requests, blocked on #7.
    for i in 0..6 {
        let res = fanout_engine.protect(&ProtectInput {
            client_ip: Some("198.51.100.60".into()),
            now_ms: 1_750_000_000_000 + i,
            headers: chrome.clone(),
            ..ProtectInput::default()
        });
        assert!(
            res.allowed,
            "human request {i} should benefit from fanout_multiplier"
        );
    }
    assert!(
        !fanout_engine
            .protect(&ProtectInput {
                client_ip: Some("198.51.100.60".into()),
                now_ms: 1_750_000_000_010,
                headers: chrome.clone(),
                ..ProtectInput::default()
            })
            .allowed
    );

    // Verified crawler (non-search) also scales to 6 burst requests.
    let crawler_headers = hdrs(&[
        ("user-agent", "AhrefsBot/7.0"),
        ("x-underhook-verified-bot", "SEO"),
        ("cf-ray", "8abc-lhr"),
    ]);
    for i in 0..6 {
        let res = fanout_engine.protect(&ProtectInput {
            client_ip: Some("198.51.100.61".into()),
            now_ms: 1_750_000_000_000 + i,
            headers: crawler_headers.clone(),
            ..ProtectInput::default()
        });
        assert!(
            res.allowed,
            "verified crawler request {i} should benefit from fanout_multiplier"
        );
    }
    assert!(
        !fanout_engine
            .protect(&ProtectInput {
                client_ip: Some("198.51.100.61".into()),
                now_ms: 1_750_000_000_010,
                headers: crawler_headers,
                ..ProtectInput::default()
            })
            .allowed
    );

    // Spoofed browser MUST remain capped at burst 2 (NOT scaled to 6!).
    let spoofed_headers = hdrs(&[(
        "user-agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/155.0.0.0 Safari/537.36",
    )]);
    for i in 0..2 {
        assert!(
            fanout_engine
                .protect(&ProtectInput {
                    client_ip: Some("198.51.100.62".into()),
                    now_ms: 1_750_000_000_000 + i,
                    headers: spoofed_headers.clone(),
                    ..ProtectInput::default()
                })
                .allowed
        );
    }
    assert!(
        !fanout_engine
            .protect(&ProtectInput {
                client_ip: Some("198.51.100.62".into()),
                now_ms: 1_750_000_000_005,
                headers: spoofed_headers,
                ..ProtectInput::default()
            })
            .allowed
    );

    // Hosting scraper MUST also remain capped at burst 2.
    let mut hosting_headers = chrome;
    hosting_headers.insert("cf-ipasn".into(), "132203".into());
    hosting_headers.insert("cf-ray".into(), "8abc-sin".into());
    for i in 0..2 {
        assert!(
            fanout_engine
                .protect(&ProtectInput {
                    client_ip: Some("43.130.10.63".into()),
                    now_ms: 1_750_000_000_000 + i,
                    headers: hosting_headers.clone(),
                    ..ProtectInput::default()
                })
                .allowed
        );
    }
    assert!(
        !fanout_engine
            .protect(&ProtectInput {
                client_ip: Some("43.130.10.63".into()),
                now_ms: 1_750_000_000_005,
                headers: hosting_headers,
                ..ProtectInput::default()
            })
            .allowed
    );
}

#[test]
fn canonical_ip_normalization_and_bounded_lru_eviction_regression() {
    let expected_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    for raw in [
        "203.0.113.5",
        " 203.0.113.5:54321 ",
        "::ffff:203.0.113.5",
        "[::ffff:203.0.113.5]:8443",
        "0:0:0:0:0:ffff:203.0.113.5",
        "0000:0000:0000:0000:0000:ffff:203.0.113.5",
    ] {
        let parsed = parse_ip(raw).unwrap_or_else(|| panic!("failed to parse {raw}"));
        assert_eq!(parsed, expected_v4, "canonical mismatch for {raw}");
        assert_eq!(network_bucket(parsed), "203.0.113.0/24");
    }

    let expected_v6 = IpAddr::V6("2001:db8:abcd::1".parse::<Ipv6Addr>().expect("v6"));
    for raw in [
        "2001:db8:abcd::1",
        "[2001:db8:abcd::1]:443",
        "[2001:db8:abcd::1]",
    ] {
        let parsed = parse_ip(raw).unwrap_or_else(|| panic!("failed to parse {raw}"));
        assert_eq!(parsed, expected_v6, "canonical mismatch for {raw}");
        assert_eq!(network_bucket(parsed), "2001:0db8:abcd::/48");
    }

    assert!(parse_ip("203.0.113.5:notaport").is_none());
    assert!(parse_ip("").is_none());

    // O(1) bounded LRU eviction keeps map length strictly <= max_entries under 50k rotating IPs.
    let mut store = DualBucketStore::new(512);
    let spec = DualBucketSpec::new(10.0, 1.0, 5.0);
    for i in 0..50_000u32 {
        let key = format!(
            "ip:10.{}.{}.{}:page:default",
            (i >> 16) & 255,
            (i >> 8) & 255,
            i & 255
        );
        let out = store.check(&key, spec, 1.0, 1_750_000_000_000 + i64::from(i), true);
        assert!(out.allowed);
    }
    assert!(store.len() <= 512, "LRU exceeded bound: {}", store.len());
}

#[test]
fn backend_api_allowance_profile_parity_constants() {
    // Verifies full 1:1 parity with multi-tier backend API rate-limit tables:
    // - anonymous human per-IP: (240, 2.0, 24)
    // - hosting / proxy-seller: (60, 0.1, 5)
    // - assistants & link previews: (600, 1.0, 20)
    // - verified crawlers: (7200, 8.0, 80)
    // - unverified browsers per-network: (1000, 1000/3600, 20)
    let mut cfg = UnderhookConfig::for_preset(Preset::SaasApi, Mode::Live);
    cfg.trust_edge_headers = true;
    cfg.tiers.insert(
        "api".into(),
        TierAllowance {
            per_ip: DualBucketSpec::new(240.0, 2.0, 24.0),
            per_network: DualBucketSpec::new(1000.0, 1000.0 / 3600.0, 20.0),
        },
    );
    cfg.hosting_allowance = TierAllowance {
        per_ip: DualBucketSpec::new(60.0, 0.1, 5.0),
        per_network: DualBucketSpec::new(60.0, 0.1, 5.0),
    };
    cfg.proxy_seller_asn_bucket = DualBucketSpec::new(60.0, 0.1, 5.0);
    cfg.assistant_allowance = Some(TierAllowance {
        per_ip: DualBucketSpec::new(600.0, 1.0, 20.0),
        per_network: DualBucketSpec::new(600.0, 1.0, 20.0),
    });
    cfg.verified_crawler_allowance = TierAllowance {
        per_ip: DualBucketSpec::new(7200.0, 8.0, 80.0),
        per_network: DualBucketSpec::new(7200.0, 8.0, 80.0),
    };
    cfg.unverified_browser_allowance = Some(DualBucketSpec::new(1000.0, 1000.0 / 3600.0, 20.0));
    cfg.fanout_multiplier = 2.0;
    cfg.process_share = 2; // net multiplier 1.0 on human/crawler; 0.5 on hosting/assistant/unverified

    let mut engine = UnderhookEngine::new(cfg);

    // 1. Verified crawler gets remaining ~7199 (scaled by fanout 2 / share 2 = 1.0).
    let vc = engine.protect(&ProtectInput {
        tier: "api".into(),
        client_ip: Some("198.51.100.1".into()),
        now_ms: 1_750_000_000_000,
        headers: hdrs(&[
            ("user-agent", "AhrefsBot/7.0"),
            ("x-underhook-verified-bot", "SEO"),
            ("cf-ray", "8abc-cdg"),
        ]),
        ..ProtectInput::default()
    });
    assert!(vc.allowed);
    assert_eq!(vc.remaining, Some(7199));

    // 2. Assistant gets 600 / 2 = 300 burst (remaining 299).
    let asst = engine.protect(&ProtectInput {
        tier: "api".into(),
        client_ip: Some("198.51.100.2".into()),
        now_ms: 1_750_000_000_010,
        headers: hdrs(&[("user-agent", "Claude-User/1.0")]),
        ..ProtectInput::default()
    });
    assert!(asst.allowed);
    assert_eq!(asst.remaining, Some(299));

    // 3. Hosting scraper gets 60 / 2 = 30 burst (remaining 29).
    let mut host_hdrs = fresh_chrome_headers(155);
    host_hdrs.insert("cf-ipasn".into(), "132203".into());
    host_hdrs.insert("cf-ray".into(), "8abc-sin".into());
    let host = engine.protect(&ProtectInput {
        tier: "api".into(),
        client_ip: Some("43.130.10.2".into()),
        now_ms: 1_750_000_000_020,
        headers: host_hdrs,
        ..ProtectInput::default()
    });
    assert!(host.allowed);
    assert_eq!(host.remaining, Some(29));

    // 4. Verified human gets 240 * 2 / 2 = 240 burst (remaining 239).
    let human = engine.protect(&ProtectInput {
        tier: "api".into(),
        client_ip: Some("198.51.100.3".into()),
        now_ms: 1_750_000_000_030,
        browser_signal_verified: true,
        headers: fresh_chrome_headers(155),
        ..ProtectInput::default()
    });
    assert!(human.allowed);
    assert_eq!(human.remaining, Some(239));
}

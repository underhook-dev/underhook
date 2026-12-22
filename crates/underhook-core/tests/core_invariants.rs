use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use underhook_core::browser_token::{
    L3_RISK_THRESHOLD, issue_opaque_hmac_token, verify_request_token,
};
use underhook_core::bucket::{BucketSpec, DualBucketSpec, DualBucketStore};
use underhook_core::classify::{
    BotCidrRecord, BotVerification, ClientKind, IntelligenceData,
    resolve_traffic_category_with_reasons, stale_browser_is_evasive,
};
use underhook_core::ip::canonicalize_network_bucket;
use underhook_core::policy_ast::{PolicyAction, PolicyEvalContext, PolicyPredicate};
use underhook_core::pow::{
    issue_pow_challenge, solve_pow, verify_pow_clearance, verify_pow_solution_and_issue_clearance,
};
use underhook_core::presets::{Conclusion, Mode, Preset, UnderhookConfig};
use underhook_core::signal::verify_web_bot_auth;
use underhook_core::taxonomy::TrafficCategory;
use underhook_core::{ProtectInput, UnderhookEngine};

const TEST_SECRET: &str = "core-invariants-hmac-secret-32bytes";
const NOW_UNIX: i64 = 1_797_500_000;
const NOW_MS: i64 = (NOW_UNIX + 10) * 1000;

fn modern_headers(ua: &str) -> HashMap<String, String> {
    HashMap::from([
        ("user-agent".to_string(), ua.to_string()),
        ("sec-fetch-mode".to_string(), "navigate".to_string()),
        ("sec-fetch-site".to_string(), "none".to_string()),
        ("accept".to_string(), "text/html".to_string()),
        ("accept-language".to_string(), "en-US,en;q=0.9".to_string()),
    ])
}

#[test]
fn clean_browser_tokens_promote_to_browser_verified_on_vpn_and_reject_high_risk() {
    let uas = [
        (
            "linux_chrome_vpn",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
        ),
        (
            "windows_chrome_vpn",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
        ),
        (
            "safari_macos_vpn",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
        ),
    ];

    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.browser_token_secret = Some(TEST_SECRET.to_string());
    let engine = UnderhookEngine::new(cfg);

    for (label, ua) in uas {
        let token = issue_opaque_hmac_token(
            TEST_SECRET.as_bytes(),
            "fp-clean",
            0,
            true,
            ua,
            Some("104.248.10.0/24"),
            NOW_UNIX,
            900,
        )
        .expect("issue clean browser token");
        let verified = verify_request_token(
            TEST_SECRET.as_bytes(),
            &token,
            ua,
            Some("104.248.10.0/24"),
            NOW_UNIX + 5,
        );
        assert!(verified.valid, "{label} token must verify");
        assert!(
            verified.payload.as_ref().unwrap().clean_browser_proof,
            "{label} clean token must set clean_browser_proof=true"
        );

        let mut headers = modern_headers(ua);
        headers.insert("cookie".to_string(), format!("__uh_rt={token}"));
        let dec = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/checkout".to_string(),
            tier: "page".to_string(),
            client_ip: Some("104.248.10.42".to_string()),
            asn: Some(14061),
            now_ms: NOW_MS,
            headers,
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.client_kind,
            ClientKind::BrowserVerified,
            "{label} must promote to BrowserVerified instead of {:?} (reasons={:?})",
            dec.client_kind,
            dec.reasons
        );
        assert!(dec.allowed, "{label} must be allowed on Ecommerce preset");
    }

    // High-risk token (>= L3_RISK_THRESHOLD) must downgrade to SpoofedBrowser and block/challenge.
    let risky_ua = uas[0].1;
    let risky_tok = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-risky",
        L3_RISK_THRESHOLD,
        false,
        risky_ua,
        Some("104.248.10.0/24"),
        NOW_UNIX,
        900,
    )
    .expect("issue risky token");
    let mut headers = modern_headers(risky_ua);
    headers.insert("cookie".to_string(), format!("__uh_rt={risky_tok}"));
    let dec = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/checkout".to_string(),
        tier: "page".to_string(),
        client_ip: Some("104.248.10.42".to_string()),
        asn: Some(14061),
        now_ms: NOW_MS,
        headers,
        ..ProtectInput::default()
    });
    assert_eq!(dec.client_kind, ClientKind::SpoofedBrowser);
    assert!(!dec.allowed);
}

#[test]
fn declared_bots_with_embedded_chrome_do_not_flip_to_stale_browser() {
    let engine = UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Live));
    let bot_uas = [
        (
            "Chrome-Lighthouse",
            "Mozilla/5.0 (Linux; Android 11; moto g power (2022)) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Mobile Safari/537.36 Chrome-Lighthouse",
        ),
        (
            "Datadog",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36 Datadog/Synthetics",
        ),
        (
            "GTmetrix",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36 GTmetrix",
        ),
        (
            "WebPageTest",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36 PTST/240101 WebPageTest",
        ),
        (
            "Meta-WebIndexer",
            "Mozilla/5.0 (compatible; meta-webindexer/1.1; +https://developers.facebook.com/docs/sharing/webmasters/crawler) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36",
        ),
    ];

    for (expected_name, ua) in bot_uas {
        let dec = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/pricing".to_string(),
            tier: "page".to_string(),
            client_ip: Some("104.248.10.42".to_string()),
            asn: Some(14061),
            now_ms: NOW_MS,
            headers: HashMap::from([("user-agent".to_string(), ua.to_string())]),
            ..ProtectInput::default()
        });
        assert_ne!(
            dec.client_kind,
            ClientKind::StaleBrowser,
            "{expected_name} must not classify as StaleBrowser (reasons={:?})",
            dec.reasons
        );
        assert_ne!(
            dec.client_kind,
            ClientKind::SpoofedBrowser,
            "{expected_name} must not classify as SpoofedBrowser (reasons={:?})",
            dec.reasons
        );
        assert_ne!(
            dec.client_kind,
            ClientKind::HostingScraper,
            "{expected_name} must not classify as HostingScraper (reasons={:?})",
            dec.reasons
        );
        assert!(
            !dec.reasons
                .iter()
                .any(|r| r.starts_with("stale_chrome_major")),
            "{expected_name} must not emit stale_chrome_major (reasons={:?})",
            dec.reasons
        );
    }
}

#[test]
fn cloudflare_early_hints_stays_utility_bot_even_with_edge_verified_header() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let engine = UnderhookEngine::new(cfg);

    let dec = engine.evaluate_stateless(&ProtectInput {
        method: "HEAD".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        client_ip: Some("66.249.66.1".to_string()),
        now_ms: NOW_MS,
        headers: HashMap::from([
            (
                "user-agent".to_string(),
                "nginx-ssl early hints".to_string(),
            ),
            ("cf-ray".to_string(), "9a1b2c3d4e5f-LHR".to_string()),
            (
                "x-underhook-verified-bot".to_string(),
                "Search Engine Crawler".to_string(),
            ),
        ]),
        ..ProtectInput::default()
    });

    assert_ne!(dec.client_kind, ClientKind::VerifiedSearch);
    assert_ne!(dec.client_kind, ClientKind::VerifiedSearchPrimary);
    assert_eq!(dec.traffic_category, TrafficCategory::UtilityBot);
    assert_eq!(dec.bot_name.as_deref(), Some("Cloudflare Early Hints"));
}

#[test]
fn rfc9421_wba_supports_query_params_sf_and_dual_key_rotation() {
    let old_key = SigningKey::from_bytes(&[11u8; 32]);
    let new_key = SigningKey::from_bytes(&[22u8; 32]);
    let new_pub = new_key.verifying_key().to_bytes();

    let created = NOW_UNIX - 30;
    let expires = NOW_UNIX + 270;
    let sig1_params = format!(
        "(\"@authority\" \"signature-agent\";sf \"@method\" \"@path\" \"@query\");created={created};expires={expires};keyid=\"old-k1\";tag=\"web-bot-auth\""
    );
    let sig2_params = format!(
        "(\"@authority\" \"signature-agent\";sf \"@method\" \"@path\" \"@query\");created={created};expires={expires};keyid=\"new-k2\";tag=\"web-bot-auth\""
    );

    let base_prefix = "\"@authority\": example.com\n\"signature-agent\";sf: \"https://agent.example\"\n\"@method\": GET\n\"@path\": /articles/42\n\"@query\": ?lang=en&page=2\n";
    let base1 = format!("{base_prefix}\"@signature-params\": {sig1_params}");
    let base2 = format!("{base_prefix}\"@signature-params\": {sig2_params}");

    let sig1_b64 = BASE64_STANDARD.encode(old_key.sign(base1.as_bytes()).to_bytes());
    let sig2_b64 = BASE64_STANDARD.encode(new_key.sign(base2.as_bytes()).to_bytes());

    let headers = HashMap::from([
        (
            "signature-agent".to_string(),
            "\"https://agent.example\"".to_string(),
        ),
        (
            "signature-input".to_string(),
            format!("sig1={sig1_params}, sig2={sig2_params}"),
        ),
        (
            "signature".to_string(),
            format!("sig1=:{sig1_b64}:, sig2=:{sig2_b64}:"),
        ),
    ]);

    let verified = verify_web_bot_auth(
        |name| headers.get(name).map(String::as_str),
        "EXAMPLE.COM",
        "get",
        "/articles/42?lang=en&page=2",
        &new_pub,
        NOW_UNIX,
    )
    .expect("second rotated WBA signature with @path, @query, and ;sf must verify");
    assert_eq!(verified.key_id, "new-k2");
    assert_eq!(verified.agent, "https://agent.example");
}

#[test]
fn ipv6_bucket_canonicalization_matches_across_request_tokens_and_pow() {
    assert_eq!(
        canonicalize_network_bucket("2001:db8:f::/48"),
        "2001:0db8:000f::/48"
    );
    assert_eq!(
        canonicalize_network_bucket("2001:0DB8:000F::1234"),
        "2001:0db8:000f::/48"
    );
    assert_eq!(
        canonicalize_network_bucket("::ffff:203.0.113.42"),
        "203.0.113.0/24"
    );

    let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";

    // Issue with compressed IPv6 `/48`, verify with zero-padded `network_bucket()` form.
    let issued_rt = issue_opaque_hmac_token(
        TEST_SECRET.as_bytes(),
        "fp-ipv6",
        0,
        true,
        ua,
        Some("2001:db8:f::/48"),
        NOW_UNIX,
        900,
    )
    .expect("issue rt");
    let verified_rt = verify_request_token(
        TEST_SECRET.as_bytes(),
        &issued_rt,
        ua,
        Some("2001:0db8:000f::/48"),
        NOW_UNIX + 5,
    );
    assert!(
        verified_rt.valid,
        "uh_rt1 must verify across equivalent IPv6 /48 formats: {:?}",
        verified_rt.error
    );

    // Issue PoW challenge with compressed IPv6 `/48`, verify clearance with zero-padded form.
    let chal = issue_pow_challenge(
        TEST_SECRET.as_bytes(),
        "0123456789abcdef0123456789abcdef",
        8,
        ua,
        Some("2001:db8:f::/48"),
        NOW_UNIX,
        120,
    )
    .expect("issue pow");
    let nonce = solve_pow(&chal.salt, 8, 50_000).expect("solve 8-bit pow");
    let clr = verify_pow_solution_and_issue_clearance(
        TEST_SECRET.as_bytes(),
        &chal.challenge,
        nonce,
        ua,
        Some("2001:0DB8:000F::/48"),
        NOW_UNIX + 1,
        600,
    )
    .expect("issue clearance across IPv6 formats");
    let clr_verdict = verify_pow_clearance(
        TEST_SECRET.as_bytes(),
        &clr.clearance,
        ua,
        Some("2001:0db8:000f::/48"),
        NOW_UNIX + 2,
        8,
    );
    assert!(
        clr_verdict.valid,
        "uh_clr1 must verify across equivalent IPv6 /48 formats: {:?}",
        clr_verdict.reason
    );
}

#[test]
fn core_classification_parity_stale_rate_limit_and_utility_program() {
    let stale_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
    assert!(
        stale_browser_is_evasive(stale_ua, None, &["rate_limit_ip".to_string()]),
        "rate_limit_ip must escalate stale browser to evasive_bot"
    );
    assert!(
        !stale_browser_is_evasive(stale_ua, None, &["stale_chrome_major:120<140".to_string()]),
        "solo modern-era residential stale browser stays human"
    );

    // Rate-limited UptimeRobot / curl must remain utility_bot, not evasive_bot.
    assert_eq!(
        resolve_traffic_category_with_reasons(
            ClientKind::Program,
            Some("UptimeRobot"),
            None,
            "UptimeRobot/2.0",
            false,
            55,
            &[
                "rate_limit_ip".to_string(),
                "declared_program_ua".to_string()
            ],
        ),
        TrafficCategory::UtilityBot
    );
    assert_eq!(
        resolve_traffic_category_with_reasons(
            ClientKind::Program,
            None,
            None,
            "curl/8.5.0",
            false,
            55,
            &[
                "rate_limit_network".to_string(),
                "declared_program_ua".to_string()
            ],
        ),
        TrafficCategory::UtilityBot
    );
    // Boolean edge marker ("true") must not override VerifiedSearch fallback.
    assert_eq!(
        resolve_traffic_category_with_reasons(
            ClientKind::VerifiedSearch,
            None,
            Some("true"),
            "CustomSearchEngine/1.0",
            false,
            0,
            &[],
        ),
        TrafficCategory::SearchCrawler
    );
}

#[test]
fn spoofed_deny_takes_precedence_over_stale_challenge_without_duplicate_pow() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.spoofed_action = Some(Conclusion::Deny);
    cfg.stale_browser_action = Some(Conclusion::Challenge);
    let engine = UnderhookEngine::new(cfg);

    // Stale Chrome (Chrome/100) AND missing Sec-Fetch-* (SpoofedBrowser): must Deny, not Challenge!
    let stale_spoofed_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36";
    let dec = engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/article".to_string(),
        tier: "page".to_string(),
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: NOW_MS,
        headers: HashMap::from([("user-agent".to_string(), stale_spoofed_ua.to_string())]),
        ..ProtectInput::default()
    });
    assert_eq!(dec.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(
        dec.conclusion,
        Conclusion::Deny,
        "spoofed_action=Deny must not be downgraded to stale_browser_action=Challenge"
    );

    // When both actions are Challenge and a valid PoW clearance is presented,
    // `pow_clearance_verified` must appear at most once.
    let mut cfg2 = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg2.spoofed_action = Some(Conclusion::Challenge);
    cfg2.stale_browser_action = Some(Conclusion::Challenge);
    cfg2.pow_secret = Some(TEST_SECRET.to_string());
    cfg2.pow_min_difficulty = Some(8);
    let engine2 = UnderhookEngine::new(cfg2);
    let chal = issue_pow_challenge(
        TEST_SECRET.as_bytes(),
        "fedcba9876543210fedcba9876543210",
        8,
        stale_spoofed_ua,
        Some("198.51.100.0/24"),
        NOW_UNIX,
        120,
    )
    .expect("issue pow");
    let nonce = solve_pow(&chal.salt, 8, 50_000).expect("solve pow");
    let clr = verify_pow_solution_and_issue_clearance(
        TEST_SECRET.as_bytes(),
        &chal.challenge,
        nonce,
        stale_spoofed_ua,
        Some("198.51.100.0/24"),
        NOW_UNIX + 1,
        600,
    )
    .expect("clearance");
    let dec2 = engine2.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/article".to_string(),
        tier: "page".to_string(),
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: NOW_MS,
        headers: HashMap::from([
            ("user-agent".to_string(), stale_spoofed_ua.to_string()),
            ("cookie".to_string(), format!("__uh_pow={}", clr.clearance)),
        ]),
        ..ProtectInput::default()
    });
    assert!(dec2.allowed, "valid PoW clearance should clear challenge");
    let pow_count = dec2
        .reasons
        .iter()
        .filter(|r| r.as_str() == "pow_clearance_verified")
        .count();
    assert_eq!(
        pow_count, 1,
        "pow_clearance_verified must not be duplicated"
    );
}

#[test]
fn dual_bucket_remaining_cost_clamp_clock_jump_and_policy_predicate() {
    let mut store = DualBucketStore::new(16);
    let spec = DualBucketSpec {
        long: BucketSpec {
            burst: 60.0,
            refill_per_sec: 1.0,
        },
        short: BucketSpec {
            burst: 2.0,
            refill_per_sec: 1.0,
        },
    };
    let o1 = store.check("k", spec, 1.0, 10_000, true);
    assert!(o1.allowed);
    assert_eq!(o1.remaining, 59);
    let o2 = store.check("k", spec, 1.0, 10_000, true);
    assert!(o2.allowed);
    assert_eq!(o2.remaining, 58);
    // Short bucket denies even though long bucket has 58 tokens: remaining MUST be 0.
    let o3 = store.check("k", spec, 1.0, 10_000, true);
    assert!(!o3.allowed);
    assert_eq!(o3.remaining, 0);

    // Cost > short_burst is denied honestly with remaining=0 and bounded retry_after_ms.
    let o_heavy = store.check("heavy", spec, 10.0, 10_000, true);
    assert!(!o_heavy.allowed);
    assert_eq!(o_heavy.remaining, 0);
    assert_eq!(o_heavy.retry_after_ms, 60_000);

    // Anomalous future timestamp must not freeze refill permanently once normal clock resumes.
    let _future = store.check("clock", spec, 2.0, 10_000 + 3_600_000, true);
    let at_normal = store.check("clock", spec, 1.0, 10_000, true);
    assert!(!at_normal.allowed); // No free refill on backward jump
    let after_refill = store.check("clock", spec, 1.0, 12_000, true);
    assert!(
        after_refill.allowed,
        "bucket must resume normal refill after anomalous future timestamp"
    );

    // PolicyPredicate::matches_for_policy_action handles traversal safely for Allow vs Deny.
    let pred = PolicyPredicate {
        path_prefix: Some("/admin".to_string()),
        ..PolicyPredicate::default()
    };
    let ctx = PolicyEvalContext {
        path: "/public/../admin/users",
        tier: "page",
        authenticated: false,
        client_kind: ClientKind::BrowserUnverified,
        bot_verification: BotVerification::NotApplicable,
        signals: &[],
        is_desktop_linux_chrome: false,
    };
    assert!(
        !pred.matches_for_policy_action(&ctx, PolicyAction::Allow),
        "Allow exemption must fail closed on traversal"
    );
    assert!(
        pred.matches_for_policy_action(&ctx, PolicyAction::Deny),
        "Deny rule must normalize traversal to catch /admin bypass"
    );
}

#[test]
fn browser_embedding_legitimate_bots_and_android_webviews_avoid_false_403() {
    let engine = UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live));

    // 1. Real browser-embedding crawlers and uptime monitors without `compatible;` must not
    //    be falsely flagged as SpoofedBrowser / StaleBrowser / HostingScraper -> 403 on standalone OSS SDK.
    let legit_bots = [
        (
            "Applebot",
            "17.58.100.1",
            714u32,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1 (Applebot/0.1; +http://www.apple.com/go/applebot)",
        ),
        (
            "Storebot-Google",
            "66.249.66.1",
            15169u32,
            "Mozilla/5.0 (X11; Linux x86_64; Storebot-Google/1.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/81.0.4044.138 Safari/537.36",
        ),
        (
            "BingPreview",
            "40.77.167.1",
            8075u32,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0 BingPreview/1.0b",
        ),
        (
            "StatusCake",
            "104.248.10.42",
            14061u32,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.102 Safari/537.36 (StatusCake)",
        ),
        (
            "Pingdom",
            "104.248.10.42",
            14061u32,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/78.0.3904.108 Safari/537.36 PingdomPageSpeed/1.0",
        ),
        (
            "Mediapartners-Google",
            "66.249.66.2",
            15169u32,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko, Mediapartners-Google) Chrome/110.0.0.0 Safari/537.36",
        ),
        (
            "Manus-User",
            "104.248.10.42",
            14061u32,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36; Manus-User/1.0",
        ),
    ];

    for (expected_name, ip, asn, ua) in legit_bots {
        let dec = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/products/widget".to_string(),
            tier: "page".to_string(),
            client_ip: Some(ip.to_string()),
            asn: Some(asn),
            now_ms: NOW_MS,
            headers: HashMap::from([("user-agent".to_string(), ua.to_string())]),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.bot_name.as_deref(),
            Some(expected_name),
            "expected taxonomy match {expected_name} for UA {ua}"
        );
        assert_ne!(
            dec.client_kind,
            ClientKind::SpoofedBrowser,
            "{expected_name} must not classify as SpoofedBrowser (reasons={:?})",
            dec.reasons
        );
        assert_ne!(
            dec.client_kind,
            ClientKind::StaleBrowser,
            "{expected_name} must not classify as StaleBrowser (reasons={:?})",
            dec.reasons
        );
        assert_ne!(
            dec.client_kind,
            ClientKind::HostingScraper,
            "{expected_name} must not classify as HostingScraper (reasons={:?})",
            dec.reasons
        );
    }

    // 2. When official CIDRs ARE loaded, spoofed Storebot-Google / BingPreview / Applebot
    //    from a hosting IP must STILL be caught as SpoofedImposter -> Deny.
    let mut engine_with_cidrs =
        UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live));
    engine_with_cidrs.load_intelligence(IntelligenceData {
        bot_cidrs: vec![
            BotCidrRecord {
                cidr: "66.249.64.0/19".to_string(),
                bot_name: "Storebot-Google".to_string(),
                bot_category: "search_crawler".to_string(),
            },
            BotCidrRecord {
                cidr: "40.77.167.0/24".to_string(),
                bot_name: "BingPreview".to_string(),
                bot_category: "search_crawler".to_string(),
            },
        ],
        ..IntelligenceData::default()
    });
    for ua in [
        "Mozilla/5.0 (X11; Linux x86_64; Storebot-Google/1.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/81.0.4044.138 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0 BingPreview/1.0b",
    ] {
        let dec = engine_with_cidrs.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/products/widget".to_string(),
            tier: "page".to_string(),
            client_ip: Some("104.248.10.42".to_string()),
            asn: Some(14061),
            now_ms: NOW_MS,
            headers: HashMap::from([("user-agent".to_string(), ua.to_string())]),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.bot_verification,
            BotVerification::SpoofedImposter,
            "spoofed IP must still be caught when CIDRs are loaded for UA {ua}"
        );
    }

    // 3. Android WebViews (`; wv)`, `; wv;`, and DuckDuckGo Android `Version/4.0 Chrome/`)
    //    missing Sec-Fetch-* must NOT be hard-blocked as SpoofedBrowser.
    let webviews = [
        "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/UQ1A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/145.0.0.0 Mobile Safari/537.36 Instagram 320.0",
        "Mozilla/5.0 (Linux; Android 13; SM-S918B; wv; Build/TP1A) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/145.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/145.0.0.0 Mobile DuckDuckGo/5 Safari/537.36",
    ];
    for ua in webviews {
        let dec = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/clinics".to_string(),
            tier: "page".to_string(),
            client_ip: Some("198.51.100.77".to_string()),
            asn: Some(3320),
            now_ms: NOW_MS,
            headers: HashMap::from([
                ("user-agent".to_string(), ua.to_string()),
                ("accept".to_string(), "text/html".to_string()),
                ("accept-language".to_string(), "en-US,en;q=0.9".to_string()),
            ]),
            ..ProtectInput::default()
        });
        assert_ne!(
            dec.client_kind,
            ClientKind::SpoofedBrowser,
            "Android WebView must not classify as SpoofedBrowser: {ua} (reasons={:?})",
            dec.reasons
        );
        assert!(dec.allowed, "Android WebView must remain allowed: {ua}");
    }
}

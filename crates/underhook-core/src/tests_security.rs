use super::*;
use crate::classify::BotCidrRecord;

fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn direct_origin_defaults_reject_spoofed_edge_headers() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let mut intel = IntelligenceData::default();
    intel.bot_cidrs.push(BotCidrRecord {
        cidr: "66.249.64.0/19".into(),
        bot_name: "Googlebot".into(),
        bot_category: "Search Engine Crawler".into(),
    });
    engine.load_intelligence(intel);

    // Direct-to-origin caller spoofing CF-Connecting-IP=Googlebot, CF-IPASN=13335, CF-Ray, and X-Underhook-Verified-Bot.
    let dec = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/pricing".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: None,
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            ("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)"),
            ("cf-connecting-ip", "66.249.66.1"),
            ("cf-ipasn", "13335"),
            ("cf-ray", "fake-ray-123"),
            ("x-underhook-verified-bot", "Search Engine Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_ne!(dec.client_kind, ClientKind::VerifiedSearchPrimary);
    assert_eq!(dec.network_bucket, None);
    assert_eq!(dec.asn, None);
}

#[test]
fn zero_fp_for_plain_http_unknown_platform_and_extended_stable_chrome() {
    // 1a. Untrusted origin (default trust_edge_headers=false): spoofed X-Forwarded-Proto: http
    // MUST NOT bypass missing Sec-Fetch-* detection.
    let mut untrusted_engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let spoofed_untrusted = untrusted_engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/article".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.11".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36",
            ),
            ("host", "example.com"),
            ("x-forwarded-proto", "http"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(spoofed_untrusted.client_kind, ClientKind::SpoofedBrowser);

    // 1b. Trusted proxy (trust_edge_headers=true): genuine plain HTTP omits Sec-Fetch-* -> Allow,
    // while attacker-prepended `http, https` or spoofed `cf-visitor` alongside `x-forwarded-proto: https`
    // MUST NOT bypass Fetch Metadata checks.
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);

    let plain_http = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/article".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.11".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36",
            ),
            ("host", "example.com"),
            ("x-forwarded-proto", "http"),
        ]),
        ..ProtectInput::default()
    });
    assert!(plain_http.allowed);
    assert_eq!(plain_http.client_kind, ClientKind::BrowserUnverified);

    let xfp_chain_bypass = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/article".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.11".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36",
            ),
            ("host", "example.com"),
            ("x-forwarded-proto", "http, https"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(xfp_chain_bypass.client_kind, ClientKind::SpoofedBrowser);

    let cf_visitor_bypass = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/article".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.11".into()),
        now_ms: 1_700_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36",
            ),
            ("host", "example.com"),
            ("x-forwarded-proto", "https"),
            ("cf-visitor", "{\"scheme\":\"http\"}"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(cf_visitor_bypass.client_kind, ClientKind::SpoofedBrowser);

    // 2. Privacy browser sending Sec-CH-UA-Platform: "Unknown" + Extended Stable Chrome 145 -> Allow.
    let unknown_plat = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/article".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.12".into()),
        now_ms: 1_700_000_000_001,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36",
            ),
            ("sec-ch-ua-platform", "\"Unknown\""),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert!(unknown_plat.allowed);
    assert_eq!(unknown_plat.client_kind, ClientKind::BrowserUnverified);

    // 3. Publisher preset challenges SpoofedBrowser on req #1 while throttling (not challenging) StaleBrowser.
    let spoofed = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/article".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.13".into()),
        now_ms: 1_700_000_000_002,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[(
            "user-agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) HeadlessChrome/145.0.0.0 Safari/537.36",
        )]),
        ..ProtectInput::default()
    });
    assert!(!spoofed.allowed);
    assert_eq!(spoofed.conclusion, Conclusion::Challenge);
    assert_eq!(spoofed.client_kind, ClientKind::SpoofedBrowser);
}

#[test]
fn wba_enforces_required_components_expiry_and_multi_signature() {
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};

    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey = signing.verifying_key().to_bytes();
    let now = 1_700_000_100i64;

    // 1. Signature omitting `@authority` and `signature-agent` MUST be rejected.
    let bad_rhs = format!(
        "(\"@method\");created={now};expires={};keyid=\"k1\";tag=\"web-bot-auth\"",
        now + 60
    );
    let bad_base = format!("\"@method\": GET\n\"@signature-params\": {bad_rhs}");
    let bad_sig = base64::engine::general_purpose::STANDARD
        .encode(signing.sign(bad_base.as_bytes()).to_bytes());
    let bad_hdrs = headers(&[
        ("signature-agent", "\"https://bot.example\""),
        ("signature-input", &format!("sig1={bad_rhs}")),
        ("signature", &format!("sig1=:{bad_sig}:")),
    ]);
    assert_eq!(
        crate::signal::verify_web_bot_auth(
            |k| bad_hdrs.get(k).map(String::as_str),
            "underhook.dev",
            "GET",
            "/",
            &pubkey,
            now
        ),
        Err(SignatureError::MalformedInput)
    );

    // 2. Multi-signature header containing another signature + a valid `web-bot-auth` entry succeeds.
    let good_rhs = format!(
        "(\"@authority\" \"signature-agent\");created={now};expires={};keyid=\"k1\";tag=\"web-bot-auth\"",
        now + 120
    );
    let good_base = format!(
        "\"@authority\": underhook.dev\n\"signature-agent\": \"https://bot.example\"\n\"@signature-params\": {good_rhs}"
    );
    let good_sig = base64::engine::general_purpose::STANDARD
        .encode(signing.sign(good_base.as_bytes()).to_bytes());
    let multi_hdrs = headers(&[
        ("signature-agent", "\"https://bot.example\""),
        (
            "signature-input",
            &format!("other=(\"@method\");created={now};tag=\"other\", wba={good_rhs}"),
        ),
        ("signature", &format!("other=:AAAA:, wba=:{good_sig}:")),
    ]);
    let verified = crate::signal::verify_web_bot_auth(
        |k| multi_hdrs.get(k).map(String::as_str),
        "underhook.dev",
        "GET",
        "/",
        &pubkey,
        now + 30,
    )
    .expect("multi-signature WBA must pass");
    assert_eq!(verified.agent, "https://bot.example");

    // 3. Omitting `expires` fails once `created` is >300s old.
    let stale_rhs = format!(
        "(\"@authority\" \"signature-agent\");created={};keyid=\"k1\";tag=\"web-bot-auth\"",
        now - 600
    );
    let stale_base = format!(
        "\"@authority\": underhook.dev\n\"signature-agent\": \"https://bot.example\"\n\"@signature-params\": {stale_rhs}"
    );
    let stale_sig = base64::engine::general_purpose::STANDARD
        .encode(signing.sign(stale_base.as_bytes()).to_bytes());
    let stale_hdrs = headers(&[
        ("signature-agent", "\"https://bot.example\""),
        ("signature-input", &format!("sig1={stale_rhs}")),
        ("signature", &format!("sig1=:{stale_sig}:")),
    ]);
    assert_eq!(
        crate::signal::verify_web_bot_auth(
            |k| stale_hdrs.get(k).map(String::as_str),
            "underhook.dev",
            "GET",
            "/",
            &pubkey,
            now
        ),
        Err(SignatureError::Expired)
    );
}

#[test]
fn signed_feed_rejects_rollback_and_inverted_timestamps() {
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};

    let signing = SigningKey::from_bytes(&[9u8; 32]);
    let pubkey = signing.verifying_key().to_bytes();
    let payload_json = serde_json::to_string(&IntelligenceData::default()).unwrap();
    let sign = |version: u32, issued_at_ms: i64, expires_at_ms: i64| -> SignedFeedEnvelope {
        let canonical =
            format!("uh-feed:v{version}\n{issued_at_ms}\n{expires_at_ms}\n{payload_json}");
        let sig = signing.sign(canonical.as_bytes());
        SignedFeedEnvelope {
            schema_version: 1,
            key_id: None,
            version,
            issued_at_ms,
            expires_at_ms,
            payload_json: payload_json.clone(),
            signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
        }
    };

    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Shadow);
    // Inverted timestamps rejected.
    let inverted = sign(2, 2_000_000, 1_000_000);
    assert_eq!(
        engine.load_signed_feed(&inverted, &pubkey, 1_500_000),
        Err(SignatureError::MalformedInput)
    );
    // Valid v2 accepted.
    let v2 = sign(2, 1_700_000_000_000, 1_700_003_600_000);
    engine
        .load_signed_feed(&v2, &pubkey, 1_700_000_001_000)
        .expect("v2 feed must load");
    // Rollback to v1 (even unexpired) rejected.
    let v1 = sign(1, 1_700_000_000_000, 1_700_003_600_000);
    assert_eq!(
        engine.load_signed_feed(&v1, &pubkey, 1_700_000_002_000),
        Err(SignatureError::Expired)
    );
}

#[test]
fn bucket_guards_nan_zero_refill_backwards_clock_and_atomic_multi_bucket() {
    use crate::bucket::{DualBucketSpec, DualBucketStore};

    let mut store = DualBucketStore::new(64);
    let spec = DualBucketSpec::new(2.0, 0.0, 2.0);
    assert!(store.check("k", spec, f64::NAN, 1000, true).allowed);
    assert!(store.check("k", spec, 1.0, 1000, true).allowed);
    let _ = store.check("k", spec, 1.0, 500, true);
    let denied = store.check("k", spec, 1.0, 1000, true);
    assert!(!denied.allowed);
    assert_eq!(denied.retry_after_ms, 60_000);
}

#[test]
fn safari_reload_with_sec_fetch_site_none_and_same_host_referer_is_not_spoofed() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);

    let safari_reload = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/posts/example".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.42".into()),
        now_ms: 1_797_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6.3 Mobile/15E148 Safari/604.1",
            ),
            ("host", "blog.example.org"),
            ("referer", "https://blog.example.org/"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert!(
        safari_reload.allowed,
        "iOS Safari reload with Sec-Fetch-Site: none + same-host Referer must never be challenged: {:?}",
        safari_reload.reasons
    );
    assert_eq!(safari_reload.client_kind, ClientKind::BrowserUnverified);
    assert!(
        !safari_reload
            .reasons
            .iter()
            .any(|r| r == "same_host_referer_fetch_site_mismatch")
    );

    // Corporate SWG / proxy redirect (e.g. Zscaler) with fresh browser + Sec-Fetch-Site: cross-site
    // and same-host Referer records soft risk (+25 -> risk_score 35) without solo-challenging humans.
    let zscaler_proxy = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs/example".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.43".into()),
        now_ms: 1_797_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("host", "docs.example.com"),
            ("referer", "https://docs.example.com/"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "cross-site"),
        ]),
        ..ProtectInput::default()
    });
    assert!(
        zscaler_proxy.allowed,
        "fresh browser behind corporate SWG must not be solo-challenged on cross-site referer mismatch"
    );
    assert_eq!(zscaler_proxy.client_kind, ClientKind::BrowserUnverified);
    assert_eq!(zscaler_proxy.risk_score, 35);
    assert!(
        zscaler_proxy
            .reasons
            .iter()
            .any(|r| r == "same_host_referer_fetch_site_mismatch")
    );

    // Combined with a second anomaly (e.g. Client Hints platform lie), it still escalates cleanly.
    let combined_spoof = engine.protect(&ProtectInput {
        method: "GET".into(),
        path: "/docs/example".into(),
        tier: "page".into(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.44".into()),
        now_ms: 1_797_000_000_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("host", "docs.example.com"),
            ("referer", "https://docs.example.com/"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "cross-site"),
            ("sec-ch-ua-platform", "\"macOS\""),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(combined_spoof.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        combined_spoof
            .reasons
            .iter()
            .any(|r| r == "same_host_referer_fetch_site_mismatch")
    );
}

#[test]
fn bare_mozilla_stubs_are_not_humans_cf_visitor_https_wins_and_explicit_asn_honored() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let engine = UnderhookEngine::new(cfg);

    for stub in [
        "Mozilla/5.0",
        "Mozilla/5.0 (compatible)",
        "Mozilla/5.0 (X11; Linux x86_64)",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    ] {
        let dec = engine.evaluate_stateless(&ProtectInput {
            client_ip: Some("198.51.100.44".into()),
            now_ms: 1_797_000_000_000,
            headers: headers(&[("user-agent", stub)]),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.client_kind,
            ClientKind::Program,
            "bare scanner stub `{stub}` must not classify as human"
        );
        assert_ne!(
            dec.traffic_category,
            crate::taxonomy::TrafficCategory::Human
        );
    }

    // Cloudflare Early Hints (both nginx-ssl and FL2) are catalogued under utility_bot.
    for ua in ["nginx-ssl early hints", "fl2 early hints"] {
        let eh = engine.evaluate_stateless(&ProtectInput {
            client_ip: Some("198.51.100.44".into()),
            now_ms: 1_797_000_000_000,
            headers: headers(&[("user-agent", ua)]),
            ..ProtectInput::default()
        });
        assert_eq!(eh.bot_name.as_deref(), Some("Cloudflare Early Hints"));
        assert_eq!(
            eh.traffic_category,
            crate::taxonomy::TrafficCategory::UtilityBot
        );
    }

    // Live production crawlers:
    // - meta-webindexer (verified via Cloudflare edge or non-Chrome UA) -> ai_assistant
    // - ExaUser -> ai_assistant, ExaSearchBot -> search_crawler
    // - Chrome-Lighthouse (verified via edge) -> Chrome-Lighthouse / utility_bot (not generic "Utility Bot")
    for (hdrs, expected_name, expected_cat) in [
        (
            headers(&[
                (
                    "user-agent",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))",
                ),
                ("cf-ray", "9abc123-SJC"),
                ("x-underhook-verified-bot", "Page Preview"),
            ]),
            "meta-webindexer",
            crate::taxonomy::TrafficCategory::AiAssistant,
        ),
        (
            headers(&[(
                "user-agent",
                "meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            )]),
            "meta-webindexer",
            crate::taxonomy::TrafficCategory::AiAssistant,
        ),
        (
            headers(&[(
                "user-agent",
                "Mozilla/5.0 (compatible; ExaUser/1.0; +https://exauser.crawler.exa.ai)",
            )]),
            "ExaUser",
            crate::taxonomy::TrafficCategory::AiAssistant,
        ),
        (
            headers(&[(
                "user-agent",
                "Mozilla/5.0 (compatible; ExaSearchBot/1.0; +https://crawler.exa.ai/)",
            )]),
            "ExaSearchBot",
            crate::taxonomy::TrafficCategory::SearchCrawler,
        ),
        (
            headers(&[
                (
                    "user-agent",
                    "Mozilla/5.0 (Linux; Android 11; moto g power (2022)) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36 Chrome-Lighthouse",
                ),
                ("cf-ray", "9abc123-SJC"),
                ("x-underhook-verified-bot", "Page Preview"),
            ]),
            "Chrome-Lighthouse",
            crate::taxonomy::TrafficCategory::UtilityBot,
        ),
    ] {
        let dec = engine.evaluate_stateless(&ProtectInput {
            client_ip: Some("198.51.100.44".into()),
            now_ms: 1_797_000_000_000,
            headers: hdrs,
            ..ProtectInput::default()
        });
        assert_eq!(dec.bot_name.as_deref(), Some(expected_name));
        assert_eq!(dec.traffic_category, expected_cat);
    }

    // CF-Visitor {"scheme":"https"} + CF-Ray must NOT be downgraded by a proxy-synthesized x-forwarded-proto: http.
    let cf_https_spoof = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.44".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("host", "docs.example.com"),
            ("cf-ray", "9abc123-SJC"),
            ("cf-visitor", r#"{"scheme":"https"}"#),
            ("x-forwarded-proto", "http"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(cf_https_spoof.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        cf_https_spoof
            .reasons
            .iter()
            .any(|r| r == "missing_fetch_metadata"),
        "missing_fetch_metadata must fire when CF-Visitor confirms HTTPS"
    );

    // Explicit runtime-trusted ProtectInput.asn works even with trust_edge_headers: false.
    let mut strict_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    strict_cfg.trust_edge_headers = false;
    let mut strict_engine = UnderhookEngine::new(strict_cfg);
    strict_engine.load_intelligence(crate::classify::IntelligenceData {
        hosting_asns: vec![14061],
        ..crate::classify::IntelligenceData::default()
    });
    let explicit_asn_dec = strict_engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.44".into()),
        asn: Some(14061),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(explicit_asn_dec.asn, Some(14061));
    assert_eq!(explicit_asn_dec.client_kind, ClientKind::HostingScraper);
}

#[test]
fn ancient_chrome_below_80_cannot_bypass_stale_check_and_identity_guards_hold() {
    // 1. Chrome/79 and Chrome/60 without Sec-Fetch-* must trigger StaleChromeMajor instead of
    //    slipping through as 0-risk humans.
    let engine = UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Shadow));
    for ua in [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36",
        "Mozilla/5.0 (Linux; Android 7.0; SM-G892A Build/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/60.0.3112.107 Mobile Safari/537.36",
    ] {
        let dec = engine.evaluate_stateless(&ProtectInput {
            client_ip: Some("198.51.100.77".into()),
            now_ms: 1_797_000_000_000,
            headers: headers(&[("user-agent", ua)]),
            ..ProtectInput::default()
        });
        assert_eq!(dec.client_kind, ClientKind::StaleBrowser, "ua={ua}");
        assert!(
            dec.reasons
                .iter()
                .any(|r| r.starts_with("stale_chrome_major:")),
            "expected stale_chrome_major for {ua}, got {:?}",
            dec.reasons
        );
    }

    // 2. Title-Case `extra_verified_bot_headers` must match normalized headers.
    let mut title_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    title_cfg.trust_edge_headers = true;
    title_cfg.extra_verified_bot_headers = vec!["X-CF-Verified-Bot".into()];
    let title_engine = UnderhookEngine::new(title_cfg);
    let edge_dec = title_engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("66.249.66.1".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            ),
            ("cf-ray", "8f00000000000001-SJC"),
            ("X-CF-Verified-Bot", "Search Engine Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(edge_dec.client_kind, ClientKind::VerifiedSearchPrimary);

    // 3. Unrecognized custom `bot_cidrs` entry must NOT be UA-promoted to `VerifiedSearchPrimary`
    //    when sending `User-Agent: Googlebot`.
    let mut cidr_engine =
        UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Live));
    cidr_engine.load_intelligence(crate::classify::IntelligenceData {
        bot_cidrs: vec![crate::classify::BotCidrRecord {
            cidr: "198.51.100.0/24".into(),
            bot_name: "PartnerWebhook".into(),
            bot_category: "Webhook".into(),
        }],
        ..crate::classify::IntelligenceData::default()
    });
    let cidr_dec = cidr_engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.99".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[(
            "user-agent",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(cidr_dec.bot_name.as_deref(), Some("PartnerWebhook"));
    assert_ne!(
        cidr_dec.client_kind,
        ClientKind::VerifiedSearchPrimary,
        "custom partner CIDR must not be UA-promoted to VerifiedSearchPrimary"
    );
    assert_eq!(cidr_dec.client_kind, ClientKind::VerifiedCrawler);

    // 4. Shared-CIDR AI training bots (`ClaudeBot`, `Applebot-Extended`) must resolve their own
    //    `bot_category` ("AI Crawler") instead of inheriting `"AI Assistant"` or `"Search Engine Crawler"`
    //    from the first bot listed on the shared CIDR, and must NOT receive assistant rate limits.
    let mut shared_cidr_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    shared_cidr_cfg.verified_crawler_allowance = crate::bucket::TierAllowance {
        per_ip: crate::bucket::DualBucketSpec {
            long: crate::bucket::BucketSpec {
                burst: 1.0,
                refill_per_sec: 0.001,
            },
            short: crate::bucket::BucketSpec {
                burst: 1.0,
                refill_per_sec: 0.001,
            },
        },
        per_network: crate::bucket::DualBucketSpec {
            long: crate::bucket::BucketSpec {
                burst: 1.0,
                refill_per_sec: 0.001,
            },
            short: crate::bucket::BucketSpec {
                burst: 1.0,
                refill_per_sec: 0.001,
            },
        },
    };
    shared_cidr_cfg.assistant_allowance = Some(crate::bucket::TierAllowance {
        per_ip: crate::bucket::DualBucketSpec {
            long: crate::bucket::BucketSpec {
                burst: 50.0,
                refill_per_sec: 5.0,
            },
            short: crate::bucket::BucketSpec {
                burst: 50.0,
                refill_per_sec: 5.0,
            },
        },
        per_network: crate::bucket::DualBucketSpec {
            long: crate::bucket::BucketSpec {
                burst: 50.0,
                refill_per_sec: 5.0,
            },
            short: crate::bucket::BucketSpec {
                burst: 50.0,
                refill_per_sec: 5.0,
            },
        },
    });
    let mut shared_engine = UnderhookEngine::new(shared_cidr_cfg);
    shared_engine.load_intelligence(crate::classify::IntelligenceData {
        bot_cidrs: vec![
            crate::classify::BotCidrRecord {
                cidr: "160.79.104.0/23".into(),
                bot_name: "Claude-SearchBot".into(),
                bot_category: "AI Assistant".into(),
            },
            crate::classify::BotCidrRecord {
                cidr: "17.241.0.0/16".into(),
                bot_name: "Applebot".into(),
                bot_category: "Search Engine Crawler".into(),
            },
        ],
        ..crate::classify::IntelligenceData::default()
    });
    let claude_input = ProtectInput {
        client_ip: Some("160.79.104.10".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[(
            "user-agent",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
        )]),
        ..ProtectInput::default()
    };
    let claude_first = shared_engine.protect(&claude_input);
    assert_eq!(claude_first.bot_name.as_deref(), Some("ClaudeBot"));
    assert_eq!(claude_first.bot_category.as_deref(), Some("AI Crawler"));
    assert!(claude_first.allowed);
    // Second hit immediately exceeds verified_crawler burst=1 (proving ClaudeBot did NOT get assistant burst=50).
    let claude_second = shared_engine.protect(&claude_input);
    assert!(
        !claude_second.allowed,
        "ClaudeBot on shared Anthropic CIDR must use verified_crawler limits, not assistant limits"
    );

    let apple_ext = shared_engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("17.241.75.10".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[(
            "user-agent",
            "Mozilla/5.0 (compatible; Applebot-Extended/0.1; +http://www.apple.com/go/applebot)",
        )]),
        ..ProtectInput::default()
    });
    assert_eq!(apple_ext.bot_name.as_deref(), Some("Applebot-Extended"));
    assert_eq!(apple_ext.bot_category.as_deref(), Some("AI Crawler"));
}

#[test]
fn cross_cdn_asn_spoofing_and_stage2_verified_category_escalation_are_blocked() {
    // 1. Authoritative asn_table ALWAYS beats spoofed CF-IPASN / CloudFront-Viewer-ASN headers,
    //    and cross-CDN exclusivity ignores CloudFront-Viewer-ASN on Cloudflare (cf-ray present)
    //    and ignores CF-IPASN on CloudFront (x-amz-cf-id present).
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(crate::classify::IntelligenceData {
        asn_ranges: vec![crate::classify::AsnRangeRecord {
            cidr: "198.51.100.0/24".into(),
            asn: 14061,
            org_name: Some("DigitalOcean".into()),
        }],
        datacenter_cidrs: vec!["203.0.113.0/24".into()],
        hosting_asns: vec![14061],
        ..crate::classify::IntelligenceData::default()
    });

    // IP in asn_table (AS14061) sends spoofed CF-IPASN=13335 & CloudFront-Viewer-ASN=13335 -> stays AS14061 HostingScraper!
    let dec_table = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.42".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-dest", "document"),
            ("cf-ray", "9a1b2c3d-fra"),
            ("cf-ipasn", "13335"),
            ("cloudfront-viewer-asn", "13335"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(dec_table.asn, Some(14061));
    assert_eq!(dec_table.client_kind, ClientKind::HostingScraper);

    // Cloudflare request (cf-ray present) on synced datacenter IP (not in asn_table) sends
    // CloudFront-Viewer-ASN: 13335 -> ignored on Cloudflare, stays HostingScraper via datacenter_cidrs!
    let dec_cf = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("203.0.113.55".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-dest", "document"),
            ("cf-ray", "9a1b2c3d-fra"),
            ("cloudfront-viewer-asn", "13335"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(dec_cf.asn, None);
    assert_eq!(dec_cf.client_kind, ClientKind::HostingScraper);

    // CloudFront request (x-amz-cf-id present) sends genuine CloudFront-Viewer-ASN: 14061 + spoofed CF-IPASN: 13335
    // -> ignores CF-IPASN, uses CloudFront-Viewer-ASN: 14061 -> HostingScraper!
    let dec_aws = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("203.0.113.56".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-dest", "document"),
            ("x-amz-cf-id", "abcdef123456"),
            ("cf-ipasn", "13335"),
            ("cloudfront-viewer-asn", "14061"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(dec_aws.asn, Some(14061));
    assert_eq!(dec_aws.client_kind, ClientKind::HostingScraper);

    // 2. Stage 2 edge-verified non-search bots (AI Crawler, SEO, Webhooks, Monitoring) sending
    //    `User-Agent: Googlebot` MUST NOT escalate to VerifiedSearchPrimary / search_engine_protection_lock.
    for (edge_cat, expected_traffic_cat) in [
        ("AI Crawler", crate::taxonomy::TrafficCategory::AiTraining),
        (
            "Search Engine Optimization",
            crate::taxonomy::TrafficCategory::UtilityBot,
        ),
        ("Webhooks", crate::taxonomy::TrafficCategory::UtilityBot),
        (
            "Monitoring & Analytics",
            crate::taxonomy::TrafficCategory::UtilityBot,
        ),
    ] {
        let dec = engine.evaluate_stateless(&ProtectInput {
            client_ip: Some("198.51.100.99".into()),
            now_ms: 1_797_000_000_000,
            headers: headers(&[
                (
                    "user-agent",
                    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                ),
                ("cf-ray", "9a1b2c3d-fra"),
                ("x-underhook-verified-bot", edge_cat),
            ]),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.client_kind,
            ClientKind::VerifiedCrawler,
            "edge category {edge_cat} + Googlebot UA must NOT promote to VerifiedSearchPrimary"
        );
        assert_eq!(
            dec.traffic_category, expected_traffic_cat,
            "edge category {edge_cat} + Googlebot UA must keep edge TrafficCategory"
        );
        assert_eq!(
            dec.bot_name, None,
            "mismatched Googlebot UA claim must not pollute bot_name for {edge_cat}"
        );
    }

    // Legitimate Search Engine Crawler + Googlebot STILL resolves to VerifiedSearchPrimary.
    let legit_google = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("66.249.66.1".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            ),
            ("cf-ray", "9a1b2c3d-fra"),
            ("x-underhook-verified-bot", "Search Engine Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(legit_google.client_kind, ClientKind::VerifiedSearchPrimary);
    assert_eq!(legit_google.bot_name.as_deref(), Some("Googlebot"));
    assert_eq!(
        legit_google.traffic_category,
        crate::taxonomy::TrafficCategory::SearchCrawler
    );
}

#[test]
fn conflicting_cross_cdn_markers_fail_closed_for_asn_resolution() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(crate::classify::IntelligenceData {
        datacenter_cidrs: vec!["198.51.100.0/24".into()],
        ..crate::classify::IntelligenceData::default()
    });

    // Attacker behind CloudFront injects spoofed `CF-Ray` + `CF-IPASN: 36183` (Apple iCloud Relay)
    // alongside real `X-Amz-Cf-Id` + `CloudFront-Viewer-ASN: 14061`. Must fail closed (asn = None)
    // and NOT grant a human-relay exemption!
    let spoofed_cf_on_cloudfront = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.50".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("x-amz-cf-id", "real-cloudfront-dist-id"),
            ("cloudfront-viewer-asn", "14061"),
            ("cf-ray", "forged-ray-id"),
            ("cf-ipasn", "36183"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(
        spoofed_cf_on_cloudfront.asn, None,
        "conflicting cf-ray + x-amz-cf-id must fail closed on header ASN resolution"
    );
    assert!(
        !spoofed_cf_on_cloudfront
            .reasons
            .iter()
            .any(|r| r == "privacy_relay_exempt"),
        "spoofed cross-CDN human relay ASN must NEVER grant privacy_relay_exempt: {:?}",
        spoofed_cf_on_cloudfront.reasons
    );
    assert_eq!(
        spoofed_cf_on_cloudfront.client_kind,
        ClientKind::HostingScraper
    );

    // Same in reverse: behind Cloudflare Free/Pro (real `CF-Ray`, no `CF-IPASN`), attacker injects
    // `X-Amz-Cf-Id` + `CloudFront-Viewer-ASN: 36183`.
    let spoofed_cloudfront_on_cf = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.51".into()),
        now_ms: 1_797_000_000_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("cf-ray", "9123456789abcdef-SJC"),
            ("x-amz-cf-id", "forged-cf-id"),
            ("cloudfront-viewer-asn", "36183"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(spoofed_cloudfront_on_cf.asn, None);
    assert_eq!(
        spoofed_cloudfront_on_cf.client_kind,
        ClientKind::HostingScraper
    );
}

#[test]
fn pow_l3_bypass_absent_cdn_asn_xff_spoof_program_risk_and_wba_expires() {
    use crate::browser_token::issue_opaque_hmac_token;
    use crate::pow::{issue_pow_challenge, verify_pow_solution_and_issue_clearance};
    use crate::signal::{SignatureError, verify_web_bot_auth};

    let secret = "test-super-secret-key-32-bytes!!";
    let now_unix = 1_797_000_000i64;
    let now_ms = now_unix * 1000;
    let chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

    // 1. PoW clearance NEVER bypasses an L3-caught spoofed browser, even with valid PoW token.
    //    AND blank `pow_secret: Some("   ")` falls back to `browser_token_secret`.
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.browser_token_secret = Some(secret.to_string());
    cfg.pow_secret = Some("   ".to_string());
    cfg.pow_min_difficulty = Some(8);
    let engine = UnderhookEngine::new(cfg);

    let chal = issue_pow_challenge(
        secret.as_bytes(),
        "0123456789abcdef0123456789abcdef",
        8,
        chrome_ua,
        Some("198.51.100.0/24"),
        now_unix,
        120,
    )
    .expect("challenge");
    let mut nonce = 0u64;
    let clearance = loop {
        if let Ok(c) = verify_pow_solution_and_issue_clearance(
            secret.as_bytes(),
            &chal.challenge,
            nonce,
            chrome_ua,
            Some("198.51.100.0/24"),
            now_unix,
            600,
        ) {
            break c;
        }
        nonce += 1;
    };

    // Valid PoW clears non-L3 stale browser challenge using browser_token_secret fallback (blank pow_secret).
    let stale_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
    let stale_chal = issue_pow_challenge(
        secret.as_bytes(),
        "fedcba9876543210fedcba9876543210",
        8,
        stale_ua,
        Some("198.51.100.0/24"),
        now_unix,
        120,
    )
    .expect("stale challenge");
    let mut snonce = 0u64;
    let stale_clear = loop {
        if let Ok(c) = verify_pow_solution_and_issue_clearance(
            secret.as_bytes(),
            &stale_chal.challenge,
            snonce,
            stale_ua,
            Some("198.51.100.0/24"),
            now_unix,
            600,
        ) {
            break c;
        }
        snonce += 1;
    };
    let cleared_stale = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.11".into()),
        now_ms,
        headers: headers(&[
            ("user-agent", stale_ua),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("x-underhook-pow", &stale_clear.clearance),
        ]),
        ..ProtectInput::default()
    });
    assert!(
        cleared_stale.allowed,
        "blank pow_secret must fall back to browser_token_secret for non-L3 challenges"
    );

    // L3-caught spoofed browser token MUST NOT bypass via PoW!
    let bot_tok = issue_opaque_hmac_token(
        secret.as_bytes(),
        "fp-bot",
        80,
        false,
        chrome_ua,
        Some("198.51.100.0/24"),
        now_unix,
        900,
    )
    .expect("bot tok");
    let blocked_l3 = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.12".into()),
        now_ms,
        headers: headers(&[
            ("user-agent", chrome_ua),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("cookie", &format!("__uh_rt={bot_tok}")),
            ("x-underhook-pow", &clearance.clearance),
        ]),
        ..ProtectInput::default()
    });
    assert!(
        !blocked_l3.allowed,
        "valid PoW must NEVER bypass L3-caught spoofed browser"
    );
    assert_eq!(blocked_l3.client_kind, ClientKind::SpoofedBrowser);

    // 2. Absent CDN markers `(false, false)` fail closed on CF-IPASN / CloudFront-Viewer-ASN,
    //    and XFF without trusted_proxies rejects leftmost Googlebot spoofing while skipping private hops.
    let mut edge_cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    edge_cfg.trust_edge_headers = true;
    let mut edge_engine = UnderhookEngine::new(edge_cfg);
    edge_engine.load_intelligence(crate::classify::IntelligenceData {
        datacenter_cidrs: vec!["203.0.113.0/24".into()],
        ..crate::classify::IntelligenceData::default()
    });
    let forged_no_cdn = edge_engine.evaluate_stateless(&ProtectInput {
        now_ms,
        headers: headers(&[
            ("user-agent", chrome_ua),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("x-forwarded-for", "66.249.66.1, 203.0.113.55, 10.0.0.1"),
            ("cf-ipasn", "36183"),
            ("cloudfront-viewer-asn", "36183"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(
        forged_no_cdn.asn, None,
        "CF-IPASN / CloudFront-Viewer-ASN without CF-Ray or X-Amz-Cf-Id must fail closed"
    );
    assert_eq!(
        forged_no_cdn.network_bucket.as_deref(),
        Some("203.0.113.0/24"),
        "XFF right-to-left scan must skip private 10.0.0.1 and reject leftmost spoofed 66.249.66.1"
    );
    assert_eq!(forged_no_cdn.client_kind, ClientKind::HostingScraper);

    // 3. Program branch propagates accumulated batch risk (e.g. invalid browser token) instead of hardcoding 15.
    let prog = engine.evaluate_stateless(&ProtectInput {
        client_ip: Some("198.51.100.33".into()),
        now_ms,
        headers: headers(&[
            ("user-agent", "curl/8.7.1"),
            ("cookie", "__uh_rt=uh_rt1.tampered.sig"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(prog.client_kind, ClientKind::Program);
    assert!(
        prog.risk_score > 15,
        "Program risk_score must include accumulated risk, got {}",
        prog.risk_score
    );

    // 4. Web Bot Auth rejects malformed non-integer `expires` instead of treating it as None.
    let dummy_pk = [0u8; 32];
    let bad_exp_hdrs = headers(&[
        ("signature-agent", "\"https://bot.example\""),
        (
            "signature-input",
            "sig1=(\"@authority\" \"signature-agent\");created=1797000000;expires=notanumber;keyid=\"k;1\";tag=\"web-bot-auth\"",
        ),
        ("signature", "sig1=:AAAA:"),
    ]);
    let err = verify_web_bot_auth(
        |k| bad_exp_hdrs.get(k).map(String::as_str),
        "example.com",
        "GET",
        "/",
        &dummy_pk,
        now_unix,
    )
    .expect_err("malformed expires must fail with MalformedInput");
    assert_eq!(err, SignatureError::MalformedInput);
}

#[test]
fn cross_cdn_ip_spoof_empty_cf_ray_provider_pin_and_bot_cidr_aliases() {
    use crate::classify::{BotVerification, IntelligenceData};
    use crate::presets::EdgeProvider;

    let now_ms = 1_797_500_000_000i64;
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    cfg.extra_verified_bot_headers = vec!["x-custom-verified-bot".to_string()];
    let mut engine = UnderhookEngine::new(cfg.clone());
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![
            crate::classify::BotCidrRecord {
                cidr: "66.249.64.0/19".to_string(),
                bot_name: "Googlebot".to_string(),
                bot_category: "Search Engine Crawler".to_string(),
            },
            crate::classify::BotCidrRecord {
                cidr: "160.79.104.0/23".to_string(),
                bot_name: "Claude-SearchBot".to_string(),
                bot_category: "AI Assistant".to_string(),
            },
        ],
        ..IntelligenceData::default()
    });

    // 1. Behind CloudFront (`x-amz-cf-id`) or Vercel (`x-vercel-id`), forged `cf-ray` + `cf-connecting-ip: 66.249.66.1`
    //    must NOT spoof Googlebot IP; must resolve XFF (198.51.100.77) and flag SpoofedImposter.
    for (cdn_hdr, cdn_val) in [("x-amz-cf-id", "dist-123"), ("x-vercel-id", "iad1::abc")] {
        let dec = engine.evaluate_stateless(&ProtectInput {
            now_ms,
            headers: headers(&[
                (
                    "user-agent",
                    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                ),
                (cdn_hdr, cdn_val),
                ("cf-ray", "forged-ray"),
                ("cf-connecting-ip", "66.249.66.1"),
                ("x-forwarded-for", "198.51.100.77"),
            ]),
            ..ProtectInput::default()
        });
        assert_eq!(dec.network_bucket.as_deref(), Some("198.51.100.0/24"));
        assert_eq!(dec.bot_verification, BotVerification::SpoofedImposter);
    }

    // 2. Behind Nginx/Envoy/ALB (XFF present, no CF-Ray), forged `cf-connecting-ip: 66.249.66.1`
    //    must NOT override X-Forwarded-For.
    let nginx_dec = engine.evaluate_stateless(&ProtectInput {
        now_ms,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            ),
            ("cf-connecting-ip", "66.249.66.1"),
            ("x-forwarded-for", "198.51.100.88"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(nginx_dec.network_bucket.as_deref(), Some("198.51.100.0/24"));
    assert_eq!(nginx_dec.bot_verification, BotVerification::SpoofedImposter);

    // 3. Empty `cf-ray: ""` must NOT satisfy `require_edge_ray: true` or unlock `cf-ipasn`.
    let empty_ray = engine.evaluate_stateless(&ProtectInput {
        now_ms,
        client_ip: Some("198.51.100.50".into()),
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("cf-ray", "   "),
            ("cf-ipasn", "36183"),
            ("x-custom-verified-bot", "Search Engine Crawler"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(empty_ray.asn, None);
    assert_ne!(empty_ray.client_kind, ClientKind::VerifiedSearchPrimary);

    // 4. Explicit `edge_provider: Some(EdgeProvider::Cloudflare)` ignores rival `x-amz-cf-id` injection
    //    so authoritative `cf-ipasn` and `cf-connecting-ip` remain intact.
    let mut cf_cfg = cfg.clone();
    cf_cfg.edge_provider = Some(EdgeProvider::Cloudflare);
    let cf_engine = UnderhookEngine::new(cf_cfg);
    let cf_dec = cf_engine.evaluate_stateless(&ProtectInput {
        now_ms,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("cf-ray", "9a1234-FRA"),
            ("cf-connecting-ip", "198.51.100.90"),
            ("cf-ipasn", "398781"),
            ("x-amz-cf-id", "attacker-rival-marker"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(cf_dec.network_bucket.as_deref(), Some("198.51.100.0/24"));
    assert_eq!(cf_dec.asn, Some(398781));
    assert_eq!(cf_dec.client_kind, ClientKind::ProxySeller);

    // 5. Multi-token official CIDR feed aliases: Claude-SearchBot CIDRs also enforce SpoofedImposter
    //    for spoofed ClaudeBot / Claude-User, and Googlebot CIDRs enforce it for GoogleOther / Google-Extended.
    for ua in [
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GoogleOther)",
        "Mozilla/5.0 (compatible; Google-Extended)",
    ] {
        let fake = engine.evaluate_stateless(&ProtectInput {
            now_ms,
            client_ip: Some("198.51.100.22".into()),
            headers: headers(&[("user-agent", ua)]),
            ..ProtectInput::default()
        });
        assert_eq!(
            fake.bot_verification,
            BotVerification::SpoofedImposter,
            "spoofed UA {ua} must be flagged SpoofedImposter"
        );
    }
}

#[test]
fn empty_sec_fetch_early_hints_cf_edge_gate_and_l3_human_guards() {
    let now_ms = 1_797_516_800_000_i64;

    // 1. Empty `Sec-Fetch-Mode: ""` / `Sec-Fetch-Site: ""` must NOT bypass MissingFetchMetadata.
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.trust_edge_headers = true;
    cfg.edge_provider = Some(EdgeProvider::Cloudflare);
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "40.77.167.0/24".into(),
            bot_name: "Bingbot".into(),
            bot_category: "Search Engine Crawler".into(),
        }],
        ..IntelligenceData::default()
    });

    let empty_sec_fetch = engine.evaluate_stateless(&ProtectInput {
        now_ms,
        client_ip: Some("198.51.100.40".into()),
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "   "),
            ("sec-fetch-site", ""),
            ("sec-ch-ua", " "),
            ("cf-ray", "9a1234-FRA"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(empty_sec_fetch.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        empty_sec_fetch
            .reasons
            .iter()
            .any(|r| r == "missing_fetch_metadata")
    );

    // 2. Cloudflare Early Hints (`nginx-ssl early hints`) arriving on a verified Bingbot CIDR
    //    must keep its Cloudflare Early Hints utility identity rather than being overridden to Bingbot.
    let early_hints = engine.evaluate_stateless(&ProtectInput {
        now_ms,
        client_ip: Some("40.77.167.12".into()),
        headers: headers(&[
            ("user-agent", "nginx-ssl early hints"),
            ("cf-ray", "9a1234-FRA"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(
        early_hints.bot_name.as_deref(),
        Some("Cloudflare Early Hints")
    );
    assert_ne!(early_hints.client_kind, ClientKind::VerifiedSearchPrimary);

    // 3. Pinned Cloudflare + `require_edge_ray: true` without `cf-ray` fails closed on `x-underhook-asn`
    //    and `x-forwarded-proto: http` bypasses.
    let missing_ray = engine.evaluate_stateless(&ProtectInput {
        now_ms,
        client_ip: Some("198.51.100.41".into()),
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
            ),
            ("x-underhook-asn", "13335"),
            ("x-forwarded-proto", "http"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(missing_ray.asn, None);
    assert_eq!(missing_ray.client_kind, ClientKind::SpoofedBrowser);
}

//! Integration checks for forged browser User-Agent typo detection, Stage 4b/5/6 corroboration,
//! and primary-source verified bot taxonomy additions.

use std::collections::HashMap;
use std::net::IpAddr;

use underhook_core::classify::{
    ClassifyContext, ClientKind, IntelligenceStore, classify_request,
    resolve_traffic_category_with_reasons, stale_browser_is_evasive,
};
use underhook_core::facts::{FactSnapshot, is_browser_only_ua};
use underhook_core::signals::SignalId;
use underhook_core::taxonomy::TrafficCategory;

fn base_headers(ua: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), ua.to_string());
    headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    headers.insert("sec-fetch-site".to_string(), "none".to_string());
    headers.insert("sec-fetch-dest".to_string(), "document".to_string());
    headers
}

#[test]
fn forged_ua_emits_typo_signal_and_preserves_stage_4b_5_6_corroboration() {
    let store = IntelligenceStore::default();
    let do_ip: IpAddr = "159.89.10.20".parse().expect("valid IP");

    // 1. Live `Mozlila/5.0 ... Bulid/NRD90M ... Chrome/60 ... Moblie Safari` on DigitalOcean ASN.
    let mozlila_ua = "Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/60.0.3112.107 Moblie Safari/537.36";
    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), mozlila_ua.to_string());
    let ctx = ClassifyContext {
        headers: &headers,
        ip: Some(do_ip),
        explicit_asn: Some(14061),
        trust_edge_headers: false,
        require_edge_ray: false,
        edge_provider: None,
        browser_signal_verified: false,
        browser_token_secret: None,
        browser_token_cookie_name: None,
        web_bot_auth_agent: None,
        intelligence: &store,
        now_unix: 1_797_000_000,
        cloud_cidr_source: Some("digitalocean"),
        is_anonymizer: false,
        explicit_is_plain_http: Some(false),
        extra_verified_bot_headers: &[],
    };
    let facts =
        FactSnapshot::from_classify_context(&ctx, "GET", "/", "page", false, 1_797_000_000_000);
    assert!(!facts.is_browser_ua);
    assert!(!is_browser_only_ua(mozlila_ua));
    assert!(facts.claims_browser_for_hosting_check());
    assert!(!facts.is_declared_compatible_bot());

    let res = classify_request(&ctx);
    assert_eq!(res.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(res.traffic_category, TrafficCategory::EvasiveBot);
    assert!(
        res.confidence >= 85,
        "expected multi-category corroboration confidence >= 85, got {}",
        res.confidence
    );
    assert!(
        res.reasons
            .iter()
            .any(|r| r == SignalId::ForgedBrowserUaTypo.code())
    );
    assert!(
        res.reasons
            .iter()
            .any(|r| r.starts_with("stale_chrome_major")),
        "expected StaleChromeMajor corroboration on Mozlila Chrome/60, got {:?}",
        res.reasons
    );
    assert!(
        res.reasons
            .iter()
            .any(|r| r.starts_with("hosting_asn_browser_ua") || r == "cloud_browser_unverified"),
        "expected hosting/cloud corroboration on DigitalOcean ASN, got {:?}",
        res.reasons
    );

    // 2. Modern Chrome version on residential IP with valid Sec-Fetch-* still triggers ForgedBrowserUaTypo alone.
    let bulid_ua = "Mozilla/5.0 (Linux; Android 14; SM-G892A Bulid/NRD90M) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Moblie Safari/537.36";
    let res_headers = base_headers(bulid_ua);
    let res_ctx = ClassifyContext {
        headers: &res_headers,
        ip: Some("81.62.10.20".parse().expect("valid residential IP")),
        explicit_asn: Some(3303),
        cloud_cidr_source: None,
        ..ctx
    };
    let res_only = classify_request(&res_ctx);
    assert_eq!(res_only.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(res_only.traffic_category, TrafficCategory::EvasiveBot);
    assert!(res_only.risk_score >= 70);
    assert!(
        res_only
            .reasons
            .iter()
            .any(|r| r == "forged_browser_ua_typo")
    );

    // 3. Injecting `(compatible; ...)` alongside a forged typo cannot evade hosting/forged detection.
    let compat_evasion_ua = "Mozilla/5.0 (compatible; ExampleBot/1.0; SM-G892A Bulid/NRD90M) AppleWebKit/537.36 Chrome/145.0.0.0 Moblie Safari/537.36";
    let compat_headers = base_headers(compat_evasion_ua);
    let compat_ctx = ClassifyContext {
        headers: &compat_headers,
        ..ctx
    };
    let compat_facts = FactSnapshot::from_classify_context(
        &compat_ctx,
        "GET",
        "/",
        "page",
        false,
        1_797_000_000_000,
    );
    assert!(!compat_facts.is_declared_compatible_bot());
    let compat_res = classify_request(&compat_ctx);
    assert_eq!(compat_res.client_kind, ClientKind::SpoofedBrowser);
    assert_eq!(compat_res.traffic_category, TrafficCategory::EvasiveBot);

    // 4. `Mozlila/5.0 ... Chrome/130` without Sec-Fetch-* gets MissingFetchMetadata corroboration too.
    let mozlila_modern = "Mozlila/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
    let mut no_fetch_headers = HashMap::new();
    no_fetch_headers.insert("user-agent".to_string(), mozlila_modern.to_string());
    let no_fetch_ctx = ClassifyContext {
        headers: &no_fetch_headers,
        ip: Some("81.62.10.20".parse().expect("valid IP")),
        explicit_asn: Some(3303),
        cloud_cidr_source: None,
        ..ctx
    };
    let no_fetch_res = classify_request(&no_fetch_ctx);
    assert!(
        no_fetch_res
            .reasons
            .iter()
            .any(|r| r == "forged_browser_ua_typo")
    );
    assert!(
        no_fetch_res
            .reasons
            .iter()
            .any(|r| r == "missing_fetch_metadata")
    );
    assert!(no_fetch_res.confidence >= 85);

    // 4b. `Mozlila/5.0 ... Firefox/52.0` exercises Stage 5 ancient-EOL non-Chrome branch end-to-end.
    let mozlila_eol_ff = "Mozlila/5.0 (Windows NT 6.1; rv:52.0) Gecko/20100101 Firefox/52.0";
    let eol_headers = base_headers(mozlila_eol_ff);
    let eol_ctx = ClassifyContext {
        headers: &eol_headers,
        ip: Some("81.62.10.20".parse().expect("valid IP")),
        explicit_asn: Some(3303),
        cloud_cidr_source: None,
        ..ctx
    };
    let eol_res = classify_request(&eol_ctx);
    assert_eq!(eol_res.client_kind, ClientKind::SpoofedBrowser);
    assert!(
        eol_res
            .reasons
            .iter()
            .any(|r| r == "forged_browser_ua_typo")
    );
    assert!(
        eol_res
            .reasons
            .iter()
            .any(|r| r == "stale_chrome_major:Firefox<115"),
        "expected ancient EOL Firefox corroboration, got {:?}",
        eol_res.reasons
    );
    assert!(eol_res.confidence >= 85);

    // 5. Direct helper parity (`stale_browser_is_evasive` and `resolve_traffic_category_with_reasons`).
    assert!(stale_browser_is_evasive(bulid_ua, None, &[]));
    assert!(stale_browser_is_evasive(
        "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0 Safari/537.36",
        None,
        &["forged_browser_ua_typo".to_string()],
    ));
    assert_eq!(
        resolve_traffic_category_with_reasons(
            ClientKind::Program,
            Some("SERankingBacklinksBot"),
            None,
            "Mozilla/5.0 (compatible; SERankingBacklinksBot/1.0) SM-G892A Bulid/NRD90M",
            false,
            15,
            &[],
        ),
        TrafficCategory::EvasiveBot
    );
}

#[test]
fn new_primary_source_bots_avoid_hosting_false_positives_while_spoofed_chrome_stays_caught() {
    let store = IntelligenceStore::default();
    let hosting_ip: IpAddr = "159.89.10.20".parse().expect("valid IP");

    let compatible_cases = [
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OpenCode-User/1.0; +https://opencode.ai",
            "OpenCode-User",
            TrafficCategory::AiAssistant,
        ),
        (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; KeenableBot/1.0; +https://keenable.ai/bot)",
            "KeenableBot",
            TrafficCategory::AiAssistant,
        ),
        (
            "Mozilla/5.0 (compatible; SERankingBacklinksBot/1.0; +https://seranking.com/backlinks-bot.html)",
            "SERankingBacklinksBot",
            TrafficCategory::UtilityBot,
        ),
        (
            "Mozilla/5.0 (compatible; SEOJuice-SearchBot/1.0; +https://seojuice.io/bot)",
            "SEOJuice-SearchBot",
            TrafficCategory::UtilityBot,
        ),
        (
            "Mozilla/5.0 (compatible; HubSpot Crawler; +https://www.hubspot.com)",
            "HubSpot Crawler",
            TrafficCategory::UtilityBot,
        ),
        (
            "Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)",
            "CensysInspect",
            TrafficCategory::UtilityBot,
        ),
        (
            "Mozilla/5.0 (compatible; InternetMeasurement/1.0; +https://internet-measurement.com/)",
            "InternetMeasurement",
            TrafficCategory::UtilityBot,
        ),
    ];

    for (ua, expected_name, expected_cat) in compatible_cases {
        let mut headers = HashMap::new();
        headers.insert("user-agent".to_string(), ua.to_string());
        let ctx = ClassifyContext {
            headers: &headers,
            ip: Some(hosting_ip),
            explicit_asn: Some(14061),
            trust_edge_headers: false,
            require_edge_ray: false,
            edge_provider: None,
            browser_signal_verified: false,
            browser_token_secret: None,
            browser_token_cookie_name: None,
            web_bot_auth_agent: None,
            intelligence: &store,
            now_unix: 1_797_000_000,
            cloud_cidr_source: Some("digitalocean"),
            is_anonymizer: false,
            explicit_is_plain_http: Some(false),
            extra_verified_bot_headers: &[],
        };
        let facts =
            FactSnapshot::from_classify_context(&ctx, "GET", "/", "page", false, 1_797_000_000_000);
        assert!(
            facts.is_declared_compatible_bot(),
            "compatible-style bot must set is_declared_compatible_bot: {ua}"
        );
        assert!(
            !facts.claims_browser_for_hosting_check(),
            "compatible-style bot must not trigger hosting check: {ua}"
        );
        let res = classify_request(&ctx);
        assert_eq!(res.bot_name.as_deref(), Some(expected_name));
        assert_eq!(res.traffic_category, expected_cat);
        assert_ne!(res.client_kind, ClientKind::HostingScraper);
        assert_ne!(res.client_kind, ClientKind::StaleBrowser);
    }

    // Bare non-compatible non-browser UA: `is_declared_compatible_bot == false`, `claims_browser_for_hosting_check == false`.
    let bare_hubspot = "HubSpot Crawler 1.0 http://www.hubspot.com/";
    let mut bare_headers = HashMap::new();
    bare_headers.insert("user-agent".to_string(), bare_hubspot.to_string());
    let bare_ctx = ClassifyContext {
        headers: &bare_headers,
        ip: Some(hosting_ip),
        explicit_asn: Some(14061),
        trust_edge_headers: false,
        require_edge_ray: false,
        edge_provider: None,
        browser_signal_verified: false,
        browser_token_secret: None,
        browser_token_cookie_name: None,
        web_bot_auth_agent: None,
        intelligence: &store,
        now_unix: 1_797_000_000,
        cloud_cidr_source: Some("digitalocean"),
        is_anonymizer: false,
        explicit_is_plain_http: Some(false),
        extra_verified_bot_headers: &[],
    };
    let bare_facts = FactSnapshot::from_classify_context(
        &bare_ctx,
        "GET",
        "/",
        "page",
        false,
        1_797_000_000_000,
    );
    assert!(!bare_facts.is_declared_compatible_bot());
    assert!(!bare_facts.claims_browser_for_hosting_check());
    let bare_res = classify_request(&bare_ctx);
    assert_eq!(bare_res.bot_name.as_deref(), Some("HubSpot Crawler"));
    assert_eq!(bare_res.traffic_category, TrafficCategory::UtilityBot);
    assert_ne!(bare_res.client_kind, ClientKind::HostingScraper);

    // Spoofed Chrome UA merely appending `" HubSpot Crawler"` without `compatible;` stays caught as HostingScraper.
    let spoofed_hubspot = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 HubSpot Crawler";
    let spoofed_headers = base_headers(spoofed_hubspot);
    let spoofed_ctx = ClassifyContext {
        headers: &spoofed_headers,
        ..bare_ctx
    };
    let spoofed_res = classify_request(&spoofed_ctx);
    assert_eq!(spoofed_res.client_kind, ClientKind::HostingScraper);
    assert_eq!(spoofed_res.traffic_category, TrafficCategory::EvasiveBot);
}

//! Unified pinned-corpora ratchet tests for `underhook-core`.
//!
//! Enforces two open-core regression contracts directly inside `underhook-core`:
//! 1. User-Agent corpus (`spec/ua-corpus/`): zero real browsers named as bots and a monotonic
//!    `known-misses.txt` ratchet across 3,200+ crawler and browser User-Agents.
//! 2. Network / ASN / Privacy Relay corpus (`spec/network-corpus/corpus.json`): 0% FP on human
//!    privacy relays, 100% Cloudflare-free verification on official crawler CIDRs, 100% imposter
//!    refutation outside official CIDRs, and 100% datacenter/proxy-seller classification.

use std::collections::{BTreeSet, HashMap};

use serde::Deserialize;

use underhook_core::browser_token::L3_RISK_THRESHOLD;
use underhook_core::classify::{BotVerification, ClientKind, IntelligenceData};
use underhook_core::presets::{Conclusion, Mode, Preset, UnderhookConfig};
use underhook_core::taxonomy::{extract_ua_identity, match_bot_from_ua};
use underhook_core::{Decision, ProtectInput, UnderhookEngine};

// =============================================================================
// Corpus 1: User-Agent Classification Ratchet (`spec/ua-corpus/`)
// =============================================================================

macro_rules! ua_corpus {
    ($name:literal) => {
        include_str!(concat!("../../../spec/ua-corpus/", $name, ".txt"))
    };
}

const CRAWLERS: [&str; 3] = [
    ua_corpus!("crawler-user-agents"),
    ua_corpus!("isbot-crawlers"),
    ua_corpus!("live-bots"),
];
const BROWSERS: [&str; 2] = [ua_corpus!("isbot-browsers"), ua_corpus!("live-browsers")];
const KNOWN_MISSES: &str = ua_corpus!("known-misses");

fn corpus_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn evaluate_ua_in_core(engine: &UnderhookEngine, ua: &str) -> Decision {
    engine.evaluate_stateless(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: 1_797_465_600_000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: HashMap::from([
            ("user-agent".to_string(), ua.to_string()),
            ("sec-fetch-mode".to_string(), "navigate".to_string()),
            ("sec-fetch-site".to_string(), "same-origin".to_string()),
            ("host".to_string(), "example.com".to_string()),
        ]),
        ..ProtectInput::default()
    })
}

fn new_ua_corpus_engine() -> UnderhookEngine {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Shadow);
    cfg.trust_edge_headers = true;
    UnderhookEngine::new(cfg)
}

#[test]
fn ua_corpus_browsers_are_never_named_bots() {
    let engine = new_ua_corpus_engine();
    let mut checked = 0usize;
    let mut failures = Vec::new();

    for ua in BROWSERS.into_iter().flat_map(corpus_lines) {
        checked += 1;
        let identity = extract_ua_identity(ua);
        let taxonomy = match_bot_from_ua(ua).map(|def| def.canonical_name);
        let decision = evaluate_ua_in_core(&engine, ua);
        let browser_only = underhook_core::facts::is_browser_only_ua(ua);
        let browser_or_stale = matches!(
            decision.client_kind,
            ClientKind::BrowserUnverified | ClientKind::StaleBrowser
        );
        if identity.is_some() || taxonomy.is_some() || !browser_or_stale || !browser_only {
            failures.push(format!(
                "{ua}\n    identity={identity:?} taxonomy={taxonomy:?} browser_only={browser_only} kind={}",
                decision.client_kind.as_str(),
            ));
        }
    }

    assert!(
        checked >= 350,
        "expected >= 350 real browser UAs in corpus, checked {checked}"
    );
    assert!(
        failures.is_empty(),
        "{} of {checked} browser User-Agents were misclassified as bots:\n{}",
        failures.len(),
        failures.join("\n"),
    );
}

#[test]
fn ua_corpus_crawlers_match_monotonic_known_misses_ratchet() {
    let engine = new_ua_corpus_engine();
    let known: BTreeSet<&str> = corpus_lines(KNOWN_MISSES).collect();
    let mut total = 0usize;
    let mut still_person = BTreeSet::new();

    for ua in CRAWLERS.into_iter().flat_map(corpus_lines) {
        total += 1;
        let decision = evaluate_ua_in_core(&engine, ua);
        let counts_as_person = decision.client_kind == ClientKind::BrowserUnverified
            && match_bot_from_ua(ua).is_none()
            && extract_ua_identity(ua).is_none();
        if counts_as_person {
            still_person.insert(ua);
        }
    }

    assert!(
        total >= 2500,
        "expected >= 2,500 crawler UAs in corpus, checked {total}"
    );
    let new_misses: Vec<&str> = still_person.difference(&known).copied().collect();
    let now_caught: Vec<&str> = known.difference(&still_person).copied().collect();
    assert!(
        new_misses.is_empty() && now_caught.is_empty(),
        "{} of {total} crawler User-Agents still count as people.\n\
         Missed and not in known-misses.txt:\n{}\n\
         Caught now (remove from known-misses.txt):\n{}",
        still_person.len(),
        new_misses.join("\n"),
        now_caught.join("\n"),
    );
}

// =============================================================================
// Corpus 2: Pinned Network / ASN / Privacy Relay Corpus (`spec/network-corpus/`)
// =============================================================================

const NETWORK_CORPUS_JSON: &str = include_str!("../../../spec/network-corpus/corpus.json");
const MODERN_CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";

#[derive(Debug, Deserialize)]
struct NetworkCorpus {
    schema_version: u32,
    intelligence: IntelligenceData,
    human_relays: Vec<HumanRelayCase>,
    verified_crawlers: Vec<VerifiedCrawlerCase>,
    imposters: Vec<ImposterCase>,
    datacenter_unverified: Vec<DatacenterCase>,
    proxy_sellers: Vec<DatacenterCase>,
    verified_vpn_humans: Vec<DatacenterCase>,
    residential_humans: Vec<DatacenterCase>,
}

#[derive(Debug, Deserialize)]
struct HumanRelayCase {
    id: String,
    provider: String,
    ip: String,
    expected_asn: u32,
    expect_relay_signal: bool,
    ua: String,
}

#[derive(Debug, Deserialize)]
struct VerifiedCrawlerCase {
    id: String,
    ip: String,
    ua: String,
    expected_bot_name: String,
    expected_client_kind: String,
}

#[derive(Debug, Deserialize)]
struct ImposterCase {
    id: String,
    ip: String,
    ua: String,
    expected_bot_name: String,
}

#[derive(Debug, Deserialize)]
struct DatacenterCase {
    id: String,
    provider: String,
    ip: String,
    expected_asn: u32,
}

fn load_network_corpus() -> NetworkCorpus {
    let corpus: NetworkCorpus =
        serde_json::from_str(NETWORK_CORPUS_JSON).expect("valid network-corpus/corpus.json");
    assert_eq!(corpus.schema_version, 1);
    corpus
}

fn build_network_engine(intel: IntelligenceData, mode: Mode) -> UnderhookEngine {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, mode);
    // Explicitly disable edge-header trust so every verdict relies strictly on pinned CIDRs/ASNs.
    cfg.trust_edge_headers = false;
    cfg.require_edge_ray = true;
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(intel);
    engine
}

fn browser_headers(ua: &str) -> HashMap<String, String> {
    HashMap::from([
        ("user-agent".to_string(), ua.to_string()),
        ("sec-fetch-mode".to_string(), "navigate".to_string()),
        ("sec-fetch-site".to_string(), "none".to_string()),
        ("sec-fetch-dest".to_string(), "document".to_string()),
        ("host".to_string(), "example.com".to_string()),
    ])
}

#[test]
fn network_corpus_human_privacy_relays_zero_false_positives() {
    let corpus = load_network_corpus();
    assert!(!corpus.human_relays.is_empty());

    let engine = build_network_engine(corpus.intelligence.clone(), Mode::Live);
    for case in &corpus.human_relays {
        let decision = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: browser_headers(&case.ua),
            ..ProtectInput::default()
        });
        assert_eq!(
            decision.asn,
            Some(case.expected_asn),
            "{} ({}) ASN mismatch",
            case.id,
            case.provider
        );
        assert!(
            decision.allowed,
            "{} ({}) must be allowed, got {:?}",
            case.id, case.provider, decision.conclusion
        );
        assert_ne!(
            decision.client_kind,
            ClientKind::HostingScraper,
            "{} ({}) must never be flagged hosting_scraper",
            case.id,
            case.provider
        );
        assert_ne!(
            decision.client_kind,
            ClientKind::ProxySeller,
            "{} ({}) must never be flagged proxy_seller",
            case.id,
            case.provider
        );
        assert_eq!(
            decision.client_kind,
            ClientKind::BrowserUnverified,
            "{} ({}) unexpected client_kind",
            case.id,
            case.provider
        );
        assert!(
            decision.risk_score < L3_RISK_THRESHOLD,
            "{} ({}) risk_score {} >= {}",
            case.id,
            case.provider,
            decision.risk_score,
            L3_RISK_THRESHOLD
        );
        if case.expect_relay_signal {
            assert!(
                decision
                    .privacy_signals
                    .iter()
                    .any(|s| s == "human-browsing-relay-asn"),
                "{} ({}) missing human-browsing-relay-asn privacy signal",
                case.id,
                case.provider
            );
        }
    }

    // Defense-in-depth: even if an upstream feed erroneously inserts a human-relay ASN into
    // `hosting_asns`, `human_relay_asns` precedence must still exempt every relay case.
    let mut poisoned = corpus.intelligence;
    poisoned
        .hosting_asns
        .extend_from_slice(&[36183, 13335, 54113]);
    let guarded_engine = build_network_engine(poisoned, Mode::Live);
    for case in corpus.human_relays.iter().filter(|c| c.expect_relay_signal) {
        let decision = guarded_engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: browser_headers(&case.ua),
            ..ProtectInput::default()
        });
        assert_ne!(
            decision.client_kind,
            ClientKind::HostingScraper,
            "{} lost human-relay exemption when ASN also appeared in hosting_asns",
            case.id
        );
    }
}

#[test]
fn network_corpus_official_crawlers_verify_without_cloudflare_headers() {
    let corpus = load_network_corpus();
    assert!(corpus.verified_crawlers.len() >= 15);
    let engine = build_network_engine(corpus.intelligence, Mode::Live);

    for case in &corpus.verified_crawlers {
        let decision = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: HashMap::from([
                ("user-agent".to_string(), case.ua.clone()),
                ("host".to_string(), "example.com".to_string()),
            ]),
            ..ProtectInput::default()
        });
        assert!(decision.allowed, "{} must be allowed", case.id);
        assert_eq!(
            decision.bot_verification,
            BotVerification::VerifiedOfficialIp,
            "{} must verify via official CIDR without Cloudflare headers",
            case.id
        );
        assert_eq!(
            decision.bot_name.as_deref(),
            Some(case.expected_bot_name.as_str()),
            "{} bot_name mismatch",
            case.id
        );
        assert_eq!(
            decision.client_kind.as_str(),
            case.expected_client_kind.as_str(),
            "{} client_kind mismatch",
            case.id
        );
        assert_eq!(decision.risk_score, 0, "{} risk_score must be 0", case.id);
        assert!(
            decision.reasons.iter().any(|r| r == "verified_cidr_bot"),
            "{} missing verified_cidr_bot reason",
            case.id
        );
    }
}

#[test]
fn network_corpus_imposters_outside_official_cidrs_are_flagged_spoofed_imposter() {
    let corpus = load_network_corpus();
    assert!(corpus.imposters.len() >= 10);
    let engine = build_network_engine(corpus.intelligence, Mode::Live);

    for case in &corpus.imposters {
        let decision = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: HashMap::from([
                ("user-agent".to_string(), case.ua.clone()),
                ("host".to_string(), "example.com".to_string()),
            ]),
            ..ProtectInput::default()
        });
        assert_eq!(
            decision.bot_verification,
            BotVerification::SpoofedImposter,
            "{} must be flagged SpoofedImposter",
            case.id
        );
        assert_eq!(
            decision.client_kind,
            ClientKind::SpoofedBrowser,
            "{} must classify as SpoofedBrowser",
            case.id
        );
        assert_eq!(
            decision.bot_name.as_deref(),
            Some(case.expected_bot_name.as_str()),
            "{} bot_name mismatch",
            case.id
        );
        assert!(
            !decision.allowed,
            "{} must be blocked/challenged in Live mode",
            case.id
        );
        assert_eq!(decision.conclusion, Conclusion::Challenge);
        assert!(
            decision.reasons.iter().any(|r| r == "spoofed_verified_bot"),
            "{} missing spoofed_verified_bot reason",
            case.id
        );
    }
}

#[test]
fn network_corpus_datacenter_proxy_seller_and_vpn_humans() {
    let corpus = load_network_corpus();
    assert!(corpus.datacenter_unverified.len() >= 12);
    assert!(!corpus.proxy_sellers.is_empty());
    assert!(!corpus.verified_vpn_humans.is_empty());
    assert!(!corpus.residential_humans.is_empty());

    let engine = build_network_engine(corpus.intelligence, Mode::Live);

    for case in &corpus.datacenter_unverified {
        let decision = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: browser_headers(MODERN_CHROME_UA),
            ..ProtectInput::default()
        });
        assert_eq!(
            decision.asn,
            Some(case.expected_asn),
            "{} ({}) ASN mismatch",
            case.id,
            case.provider
        );
        assert_eq!(
            decision.client_kind,
            ClientKind::HostingScraper,
            "{} ({}) must classify as HostingScraper",
            case.id,
            case.provider
        );
        assert!(decision.risk_score >= 55, "{} risk too low", case.id);
    }

    for case in &corpus.proxy_sellers {
        let decision = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: browser_headers(MODERN_CHROME_UA),
            ..ProtectInput::default()
        });
        assert_eq!(decision.asn, Some(case.expected_asn));
        assert_eq!(
            decision.client_kind,
            ClientKind::ProxySeller,
            "{} ({}) must classify as ProxySeller",
            case.id,
            case.provider
        );
    }

    for case in &corpus.verified_vpn_humans {
        let decision = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: true,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: browser_headers(MODERN_CHROME_UA),
            ..ProtectInput::default()
        });
        assert_eq!(decision.asn, Some(case.expected_asn));
        assert_eq!(
            decision.client_kind,
            ClientKind::BrowserVerified,
            "{} ({}) verified VPN human must stay BrowserVerified",
            case.id,
            case.provider
        );
        assert_eq!(decision.risk_score, 0);
        assert!(decision.allowed);
    }

    for case in &corpus.residential_humans {
        let decision = engine.evaluate_stateless(&ProtectInput {
            method: "GET".to_string(),
            path: "/articles/guide".to_string(),
            tier: "page".to_string(),
            cost: 1.0,
            authenticated: false,
            principal_id: None,
            client_ip: Some(case.ip.clone()),
            now_ms: 1_797_465_600_000,
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            acquire_slot: false,
            headers: browser_headers(MODERN_CHROME_UA),
            ..ProtectInput::default()
        });
        assert_eq!(decision.asn, Some(case.expected_asn));
        assert_eq!(decision.client_kind, ClientKind::BrowserUnverified);
        assert!(decision.allowed);
        assert!(decision.risk_score < L3_RISK_THRESHOLD);
    }
}

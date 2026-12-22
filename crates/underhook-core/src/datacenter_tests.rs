use std::collections::HashMap;

use crate::classify::{AsnRangeRecord, BotCidrRecord, ClientKind, IntelligenceData};
use crate::presets::{Mode, Preset, UnderhookConfig};
use crate::taxonomy::TrafficCategory;
use crate::{Conclusion, ProtectInput, UnderhookEngine};

fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn synced_datacenter_cidrs_classify_without_cf_ipasn_while_preserving_relay_and_vpn_exemptions() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);

    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "66.249.64.0/19".into(),
            bot_name: "Googlebot".into(),
            bot_category: "Search Engine Crawler".into(),
        }],
        asn_ranges: vec![
            // Mullvad consumer VPN exit shipped with asn=0 inside a datacenter block
            AsnRangeRecord {
                cidr: "104.248.99.5/32".into(),
                asn: 0,
                org_name: Some("Mullvad VPN".into()),
            },
            // Human privacy relay (Akamai iCloud Private Relay AS36183)
            AsnRangeRecord {
                cidr: "172.224.224.0/20".into(),
                asn: 36183,
                org_name: Some("iCloud Private Relay".into()),
            },
        ],
        // Deliberately include both legitimate datacenter CIDRs and a poisoned relay CIDR
        // to prove human_relay_asns and asn=0 anonymizer exemptions always win.
        datacenter_cidrs: vec![
            "104.248.0.0/16".into(),
            "52.94.76.0/22".into(),
            "2604:a880:400::/48".into(),
            "172.224.224.0/20".into(),
        ],
        ..IntelligenceData::default()
    });

    let linux_chrome = headers(&[
        (
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        ),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "none"),
        ("sec-fetch-dest", "document"),
    ]);

    // 1. DigitalOcean IPv4 & IPv6 with NO CF-IPASN -> HostingScraper via synced datacenter_cidrs
    for ip in ["104.248.10.20", "52.94.76.12", "2604:a880:400::42"] {
        let mut h = linux_chrome.clone();
        h.insert("cf-connecting-ip".into(), ip.into());
        let dec = engine.evaluate_stateless(&ProtectInput {
            path: "/docs/guide".into(),
            now_ms: 1_797_516_800_000,
            headers: h,
            ..ProtectInput::default()
        });
        assert_eq!(dec.asn, None, "expected no ASN header for {ip}");
        assert_eq!(
            dec.client_kind,
            ClientKind::HostingScraper,
            "expected HostingScraper for datacenter IP {ip} without CF-IPASN"
        );
        assert_eq!(dec.traffic_category, TrafficCategory::EvasiveBot);
        assert!(dec.risk_score >= 55);
        assert!(dec.reasons.iter().any(|r| r == "datacenter_ip"));
    }

    // 2. Verified browser on a datacenter IP upgrades cleanly to BrowserVerified (VPN human passes L3)
    let mut verified_hdrs = linux_chrome.clone();
    verified_hdrs.insert("cf-connecting-ip".into(), "104.248.10.20".into());
    let verified = engine.evaluate_stateless(&ProtectInput {
        path: "/docs/guide".into(),
        now_ms: 1_797_516_800_001,
        browser_signal_verified: true,
        headers: verified_hdrs,
        ..ProtectInput::default()
    });
    assert_eq!(verified.client_kind, ClientKind::BrowserVerified);
    assert_eq!(verified.risk_score, 0);
    assert!(verified.allowed);

    // 3. Human privacy relay AS36183 / AS13335 / AS54113 stays BrowserUnverified even if
    //    upstream datacenter_cidrs erroneously overlaps the relay CIDR.
    let mut relay_hdrs = linux_chrome.clone();
    relay_hdrs.insert("cf-connecting-ip".into(), "172.224.226.15".into());
    let relay = engine.evaluate_stateless(&ProtectInput {
        path: "/docs/guide".into(),
        now_ms: 1_797_516_800_002,
        headers: relay_hdrs,
        ..ProtectInput::default()
    });
    assert_eq!(relay.client_kind, ClientKind::BrowserUnverified);
    assert_eq!(relay.traffic_category, TrafficCategory::Human);
    assert!(relay.allowed);
    assert!(
        relay
            .privacy_signals
            .iter()
            .any(|s| s == "human-browsing-relay-asn")
    );

    // Also test explicit CF-IPASN=13335 (Cloudflare WARP) & 54113 (Fastly iCloud) on overlapping IP
    for relay_asn in ["36183", "13335", "54113"] {
        let mut h = linux_chrome.clone();
        h.insert("cf-ray".into(), "8abc123-fra".into());
        h.insert("cf-connecting-ip".into(), "104.248.10.21".into());
        h.insert("cf-ipasn".into(), relay_asn.into());
        let dec = engine.evaluate_stateless(&ProtectInput {
            path: "/docs/guide".into(),
            now_ms: 1_797_516_800_003,
            headers: h,
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.client_kind,
            ClientKind::BrowserUnverified,
            "human relay AS{relay_asn} must stay exempt from datacenter_cidrs"
        );
    }

    // 4. Mullvad VPN exit (asn=0 in asn_ranges) stays exempt even inside datacenter_cidrs
    let mut mullvad_hdrs = linux_chrome.clone();
    mullvad_hdrs.insert("cf-connecting-ip".into(), "104.248.99.5".into());
    let mullvad = engine.evaluate_stateless(&ProtectInput {
        path: "/docs/guide".into(),
        now_ms: 1_797_516_800_004,
        headers: mullvad_hdrs,
        ..ProtectInput::default()
    });
    assert_eq!(mullvad.client_kind, ClientKind::BrowserUnverified);
    assert_eq!(mullvad.traffic_category, TrafficCategory::Human);
    assert!(mullvad.allowed);

    // 5. Residential IP outside datacenter_cidrs stays BrowserUnverified
    let mut res_hdrs = linux_chrome.clone();
    res_hdrs.insert("cf-connecting-ip".into(), "73.15.20.30".into());
    let res = engine.evaluate_stateless(&ProtectInput {
        path: "/docs/guide".into(),
        now_ms: 1_797_516_800_005,
        headers: res_hdrs,
        ..ProtectInput::default()
    });
    assert_eq!(res.client_kind, ClientKind::BrowserUnverified);
    assert!(res.allowed);
}

#[test]
fn desktop_linux_chrome_challenge_does_not_skip_hosting_scraper() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.trust_edge_headers = true;
    cfg.challenge_desktop_linux_chrome = Some(true);
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        datacenter_cidrs: vec!["104.248.0.0/16".into()],
        ..IntelligenceData::default()
    });

    let dec = engine.evaluate_stateless(&ProtectInput {
        path: "/checkout".into(),
        now_ms: 1_797_516_800_000,
        headers: headers(&[
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
            ),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "none"),
            ("sec-fetch-dest", "document"),
            ("cf-connecting-ip", "104.248.10.20"),
        ]),
        ..ProtectInput::default()
    });
    assert_eq!(dec.client_kind, ClientKind::HostingScraper);
    assert!(!dec.allowed);
    assert_eq!(dec.conclusion, Conclusion::Challenge);
    assert!(dec.risk_score >= 55);
    assert!(
        dec.reasons
            .iter()
            .any(|r| r == "policy_desktop_linux_chrome_challenge")
    );
    assert!(dec.reasons.iter().any(|r| r == "datacenter_ip"));
}

#[test]
fn loaded_intelligence_checks_datacenter_cidrs_and_l3_evidence_rejects_subthreshold_anomalies() {
    use crate::classify::{EvidenceItem, EvidenceKind, has_clean_l3_evidence};

    let mut engine =
        UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Shadow));
    assert!(
        !engine.has_loaded_intelligence(),
        "cold-start engine with empty datacenter_cidrs must report unloaded intelligence"
    );

    engine.load_intelligence(IntelligenceData {
        datacenter_cidrs: vec!["104.248.0.0/16".into()],
        ..IntelligenceData::default()
    });
    assert!(engine.has_loaded_intelligence());

    // Reloading empty intelligence clears datacenter_cidrs and must report unloaded again.
    engine.load_intelligence(IntelligenceData::default());
    assert!(!engine.has_loaded_intelligence());

    assert!(has_clean_l3_evidence(&[]));
    assert!(has_clean_l3_evidence(&[EvidenceItem {
        code: "valid_browser_token".into(),
        category: "browser_l3".into(),
        delta: -25,
        observed: "fp=abc123 l3_risk=0".into(),
        expected: "clean browser runtime".into(),
        kind: EvidenceKind::Protective,
    }]));

    // Sub-threshold L3 anomaly (0 < l3_risk < 25) uses Context kind and non-zero l3_risk.
    assert!(!has_clean_l3_evidence(&[EvidenceItem {
        code: "valid_browser_token".into(),
        category: "browser_l3".into(),
        delta: 0,
        observed: "fp=abc123 l3_risk=20".into(),
        expected: "clean browser runtime".into(),
        kind: EvidenceKind::Context,
    }]));

    // Positive-delta Context item must also fail clean evidence check.
    assert!(!has_clean_l3_evidence(&[EvidenceItem {
        code: "policy_remote_bot_challenge".into(),
        category: "policy".into(),
        delta: 45,
        observed: "challenge".into(),
        expected: "allow".into(),
        kind: EvidenceKind::Context,
    }]));

    // Any Risk item fails clean evidence check.
    assert!(!has_clean_l3_evidence(&[EvidenceItem {
        code: "datacenter_ip".into(),
        category: "network".into(),
        delta: 0,
        observed: "hosting".into(),
        expected: "residential".into(),
        kind: EvidenceKind::Risk,
    }]));
}

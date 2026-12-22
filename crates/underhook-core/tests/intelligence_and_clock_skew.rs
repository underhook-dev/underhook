use std::collections::HashMap;

use underhook_core::bucket::{BucketSpec, DualBucketSpec, TierAllowance};
use underhook_core::classify::{
    ClientKind, DEFAULT_HUMAN_RELAY_ASNS, DEFAULT_PROXY_SELLER_ASNS,
    DEFAULT_PURE_CLOUD_SCRAPER_ASNS, IntelligenceData,
};
use underhook_core::presets::{EdgeProvider, Mode, Preset, UnderhookConfig};
use underhook_core::taxonomy::TrafficCategory;
use underhook_core::{ProtectInput, UnderhookEngine};

#[test]
fn partial_intelligence_json_preserves_default_relay_hosting_and_proxy_asns() {
    let partial: IntelligenceData =
        serde_json::from_str(r#"{"datacenter_cidrs": ["172.224.0.0/16"]}"#)
            .expect("partial intelligence JSON parses");

    assert_eq!(partial.human_relay_asns, DEFAULT_HUMAN_RELAY_ASNS.to_vec());
    assert_eq!(
        partial.hosting_asns,
        DEFAULT_PURE_CLOUD_SCRAPER_ASNS.to_vec()
    );
    assert_eq!(
        partial.proxy_seller_asns,
        DEFAULT_PROXY_SELLER_ASNS.to_vec()
    );

    // Explicit empty array still clears defaults when intentional.
    let explicit_empty: IntelligenceData =
        serde_json::from_str(r#"{"human_relay_asns": []}"#).expect("explicit empty parses");
    assert!(explicit_empty.human_relay_asns.is_empty());

    // End-to-end: loading partial datacenter CIDRs overlapping Apple iCloud Private Relay
    // must keep AS36183 human instead of misclassifying as HostingScraper.
    let mut engine =
        UnderhookEngine::new(UnderhookConfig::for_preset(Preset::Publisher, Mode::Live));
    engine.load_intelligence(
        serde_json::from_str(r#"{"datacenter_cidrs": ["172.224.0.0/16"]}"#).unwrap(),
    );

    let mut headers = HashMap::new();
    headers.insert(
        "user-agent".to_string(),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15".to_string(),
    );
    headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    headers.insert("sec-fetch-site".to_string(), "none".to_string());
    headers.insert("sec-fetch-dest".to_string(), "document".to_string());

    let decision = engine.protect(&ProtectInput {
        client_ip: Some("172.224.10.5".to_string()),
        asn: Some(36183),
        headers,
        now_ms: 1_766_000_000_000,
        ..ProtectInput::default()
    });
    assert_eq!(decision.traffic_category, TrafficCategory::Human);
    assert_ne!(decision.client_kind, ClientKind::HostingScraper);
}

#[test]
fn dual_bucket_heals_future_clock_skew_on_protect_dry_run_denial() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.tiers.insert(
        "page".to_string(),
        TierAllowance {
            per_ip: DualBucketSpec {
                long: BucketSpec {
                    burst: 1.0,
                    refill_per_sec: 1.0,
                },
                short: BucketSpec {
                    burst: 1.0,
                    refill_per_sec: 1.0,
                },
            },
            per_network: DualBucketSpec {
                long: BucketSpec {
                    burst: 100.0,
                    refill_per_sec: 100.0,
                },
                short: BucketSpec {
                    burst: 100.0,
                    refill_per_sec: 100.0,
                },
            },
        },
    );
    let mut engine = UnderhookEngine::new(cfg);

    let make_req = |now_ms: i64| {
        let mut headers = HashMap::new();
        headers.insert(
            "user-agent".to_string(),
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36"
                .to_string(),
        );
        headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
        headers.insert("sec-fetch-site".to_string(), "none".to_string());
        headers.insert("sec-fetch-dest".to_string(), "document".to_string());
        ProtectInput {
            client_ip: Some("198.51.100.81".to_string()),
            headers,
            now_ms,
            ..ProtectInput::default()
        }
    };

    let base = 1_766_000_000_000;
    // 1. Future-skewed request (+120s) drains the 1-token bucket and records future last_ms.
    let future_first = engine.protect(&make_req(base + 120_000));
    assert!(future_first.allowed);

    // 2. Clock steps back to `base`: bucket is empty, so protect() denies on commit=false,
    //    AND heals `last_ms = base` instead of leaving refill frozen for 120 seconds.
    let healed_deny = engine.protect(&make_req(base));
    assert!(!healed_deny.allowed);

    // 3. 2 seconds later (`base + 2_000`), tokens have refilled and traffic recovers cleanly.
    let recovered = engine.protect(&make_req(base + 2_000));
    assert!(
        recovered.allowed,
        "bucket must recover after healing >60s future clock skew, got {:?}",
        recovered.conclusion
    );
}

#[test]
fn per_request_edge_overrides_do_not_mutate_shared_engine_config() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.trust_edge_headers = false;
    cfg.edge_provider = None;
    let mut engine = UnderhookEngine::new(cfg);

    let mut headers = HashMap::new();
    headers.insert("cf-connecting-ip".to_string(), "203.0.113.55".to_string());
    headers.insert("cf-ray".to_string(), "8f1234567890abcd-ORD".to_string());
    headers.insert("cf-ipasn".to_string(), "14061".to_string());
    headers.insert(
        "user-agent".to_string(),
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36"
            .to_string(),
    );
    headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    headers.insert("sec-fetch-site".to_string(), "none".to_string());
    headers.insert("sec-fetch-dest".to_string(), "document".to_string());

    // 1. Per-request Cloudflare override honors CF headers for this request.
    let with_override = engine.protect(&ProtectInput {
        headers: headers.clone(),
        now_ms: 1_766_000_000_000,
        trust_edge_headers_override: Some(true),
        edge_provider_override: Some(EdgeProvider::Cloudflare),
        ..ProtectInput::default()
    });
    assert_eq!(with_override.asn, Some(14061));
    assert_eq!(
        with_override.network_bucket.as_deref(),
        Some("203.0.113.0/24")
    );

    // 2. Subsequent request without overrides still sees shared trust_edge_headers=false.
    let without_override = engine.protect(&ProtectInput {
        client_ip: Some("198.51.100.77".to_string()),
        headers,
        now_ms: 1_766_000_000_100,
        ..ProtectInput::default()
    });
    assert_eq!(without_override.asn, None);
    assert_eq!(
        without_override.network_bucket.as_deref(),
        Some("198.51.100.0/24")
    );
}

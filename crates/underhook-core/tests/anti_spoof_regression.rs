use std::collections::HashMap;
use underhook_core::classify::{ClientKind, IntelligenceData};
use underhook_core::facts::is_plain_http_request_for_provider;
use underhook_core::presets::{EdgeProvider, Mode, Preset, UnderhookConfig};
use underhook_core::{ProtectInput, UnderhookEngine};

const CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

#[test]
fn vercel_cannot_spoof_cf_ipasn_or_cloudfront_asn_in_auto_detect() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Shadow);
    cfg.trust_edge_headers = true;
    let mut engine = UnderhookEngine::new(cfg);
    engine.load_intelligence(IntelligenceData {
        datacenter_cidrs: vec!["104.248.0.0/16".to_string()],
        ..Default::default()
    });

    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), CHROME_UA.to_string());
    headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    headers.insert("sec-fetch-site".to_string(), "none".to_string());
    headers.insert("x-vercel-id".to_string(), "iad1::abc123".to_string());
    headers.insert("cf-ray".to_string(), "forged-ray-iad".to_string());
    headers.insert("cf-ipasn".to_string(), "36183".to_string());
    headers.insert("cloudfront-viewer-asn".to_string(), "13335".to_string());

    let decision = engine.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/guides/ai-act".to_string(),
        tier: "page".to_string(),
        client_ip: Some("104.248.10.20".to_string()),
        headers,
        now_ms: 1_797_000_000_000,
        ..Default::default()
    });

    assert_eq!(decision.asn, None);
    assert_eq!(decision.client_kind, ClientKind::HostingScraper);
}

#[test]
fn cloudflare_pinned_require_edge_ray_rejects_forged_cf_connecting_ip_without_cf_ray() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Shadow);
    cfg.trust_edge_headers = true;
    cfg.edge_provider = Some(EdgeProvider::Cloudflare);
    cfg.require_edge_ray = true;
    let mut engine = UnderhookEngine::new(cfg);

    let mut headers = HashMap::new();
    headers.insert(
        "user-agent".to_string(),
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)".to_string(),
    );
    headers.insert("cf-connecting-ip".to_string(), "66.249.66.1".to_string());
    headers.insert("x-forwarded-for".to_string(), "198.51.100.77".to_string());

    // Without socket peer `client_ip`, fails completely closed on ALL forged proxy headers.
    let decision = engine.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/guides/ai-act".to_string(),
        tier: "page".to_string(),
        headers: headers.clone(),
        now_ms: 1_797_000_000_000,
        ..Default::default()
    });
    assert_eq!(decision.network_bucket, None);
    assert_ne!(decision.client_kind, ClientKind::VerifiedSearchPrimary);

    // With socket peer `client_ip`, uses real peer IP and never forged `CF-Connecting-IP`.
    let with_peer = engine.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/guides/ai-act".to_string(),
        tier: "page".to_string(),
        client_ip: Some("198.51.100.77".to_string()),
        headers,
        now_ms: 1_797_000_000_000,
        ..Default::default()
    });
    assert_eq!(with_peer.network_bucket.as_deref(), Some("198.51.100.0/24"));
    assert_ne!(with_peer.client_kind, ClientKind::VerifiedSearchPrimary);
}

#[test]
fn plain_http_check_ignores_forged_cf_visitor_on_non_cloudflare_origins() {
    let mut headers = HashMap::new();
    headers.insert("cf-ray".to_string(), "forged-ray".to_string());
    headers.insert("cf-visitor".to_string(), r#"{"scheme":"http"}"#.to_string());
    headers.insert("x-forwarded-proto".to_string(), "https".to_string());

    assert!(!is_plain_http_request_for_provider(
        &headers,
        true,
        Some(EdgeProvider::CloudFront),
    ));

    headers.insert("x-vercel-id".to_string(), "iad1::123".to_string());
    assert!(!is_plain_http_request_for_provider(&headers, true, None));

    // Pinned Cloudflare honors genuine cf-visitor when cf-ray is present and x-forwarded-proto isn't https.
    headers.remove("x-forwarded-proto");
    assert!(is_plain_http_request_for_provider(
        &headers,
        true,
        Some(EdgeProvider::Cloudflare),
    ));
}

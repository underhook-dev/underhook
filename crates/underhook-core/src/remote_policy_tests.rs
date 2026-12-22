use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::classify::{BotCidrRecord, BotVerification, ClientKind, IntelligenceData};
use crate::policy_ast::{PolicyAction, PolicyPredicate, PolicyRule};
use crate::presets::{Conclusion, Mode, Preset, UnderhookConfig};
use crate::remote_policy::{
    HostPolicyOverlay, POLICY_OVERLAY_SCHEMA_VERSION_V2, PolicyOverlay, PolicyOverlayMode,
    RemoteBotAction,
};
use crate::signal::{SignatureError, SignedFeedEnvelope};
use crate::sitemap::{SitemapProtectionConfig, SitemapProtectionMode};
use crate::taxonomy::{canonicalize_bot_family, is_valid_bot_family_key, sanitize_bot_family_slug};
use crate::{ProtectInput, UnderhookEngine};

fn sign_intel(
    signing_key: &SigningKey,
    intel: &IntelligenceData,
    issued_at_ms: i64,
    ttl_ms: i64,
) -> SignedFeedEnvelope {
    let payload_json = serde_json::to_string(intel).expect("serialize intel");
    let version = (issued_at_ms / 1000) as u32;
    let expires_at_ms = issued_at_ms + ttl_ms;
    let canonical = format!("uh-feed:v{version}\n{issued_at_ms}\n{expires_at_ms}\n{payload_json}");
    let sig = signing_key.sign(canonical.as_bytes());
    SignedFeedEnvelope {
        schema_version: 1,
        key_id: None,
        version,
        issued_at_ms,
        expires_at_ms,
        payload_json,
        signature_b64: BASE64_STANDARD.encode(sig.to_bytes()),
    }
}

fn hdrs(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn sample_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn tag_a() -> String {
    "0123456789abcdef0123456789abcdef".to_string()
}

fn tag_b() -> String {
    "fedcba9876543210fedcba9876543210".to_string()
}

#[test]
fn canonicalize_is_strict_and_sanitize_is_lossy() {
    assert_eq!(canonicalize_bot_family("GPTBot"), "gptbot");
    assert_eq!(
        canonicalize_bot_family("Headless Chrome"),
        "headless-chrome"
    );
    assert_eq!(
        canonicalize_bot_family("HeadlessBrowser"),
        "headless-chrome"
    );
    assert_eq!(canonicalize_bot_family("Scrapy"), "scrapy");
    // Strict helper preserves invalid chars so API returns 400.
    let bad = canonicalize_bot_family("foo<script>bar");
    assert!(!is_valid_bot_family_key(&bad));
    // Lossy helper cleans observed telemetry names (exact parity with allowed [a-z0-9._ -]).
    let sanitized = sanitize_bot_family_slug("AcmeBot/2.0 (+https://x)");
    assert!(is_valid_bot_family_key(&sanitized));
    assert_eq!(sanitized, "acmebot-2.0 -https-x");
}

#[test]
fn signed_feed_tenant_tag_pinning_and_anti_rollback_across_buckets() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);

    let mut rev2_policies = BTreeMap::new();
    rev2_policies.insert("gptbot".to_string(), RemoteBotAction::Block);
    let intel_rev2 = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 2,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: rev2_policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    let bucket1 = 1_760_000_100_000i64;
    let env_rev2 = sign_intel(&sk, &intel_rev2, bucket1, 7_200_000);
    engine
        .load_signed_feed(&env_rev2, &pk, bucket1 + 1_000)
        .expect("rev 2 loads");
    assert_eq!(engine.last_policy_revision(), 2);

    // Next bucket (bucket1 + 300_000) with zero-overlay global bundle MUST NOT wipe tenant A.
    let bucket2 = bucket1 + 300_000;
    let global_zero = sign_intel(&sk, &IntelligenceData::default(), bucket2, 7_200_000);
    assert_eq!(
        engine.load_signed_feed(&global_zero, &pk, bucket2 + 1_000),
        Err(SignatureError::SignatureMismatch)
    );

    // Tenant B's genuinely signed bundle at higher revision MUST be rejected.
    let intel_b = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 99,
            tenant_tag: Some(tag_b()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::new(),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    let env_b = sign_intel(&sk, &intel_b, bucket2, 7_200_000);
    assert_eq!(
        engine.load_signed_feed(&env_b, &pk, bucket2 + 1_000),
        Err(SignatureError::SignatureMismatch)
    );

    // Tenant A rollback rev 1 even at later bucket2 MUST be rejected unconditionally.
    let intel_rev1 = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::new(),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    let env_rev1 = sign_intel(&sk, &intel_rev1, bucket2, 7_200_000);
    assert_eq!(
        engine.load_signed_feed(&env_rev1, &pk, bucket2 + 1_000),
        Err(SignatureError::Expired)
    );

    // Same bucket rev 3 clearing all policies succeeds and clears gptbot block.
    let intel_rev3 = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 3,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::new(),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    let env_rev3 = sign_intel(&sk, &intel_rev3, bucket1, 7_200_000);
    engine
        .load_signed_feed(&env_rev3, &pk, bucket1 + 2_000)
        .expect("same-bucket rev 3 succeeds");
    assert_eq!(engine.last_policy_revision(), 3);

    // Advance engine to bucket2 at rev 3, then simulate HA pod B still at bucket1 serving rev 4.
    let env_rev3_b2 = sign_intel(&sk, &intel_rev3, bucket2, 7_200_000);
    engine
        .load_signed_feed(&env_rev3_b2, &pk, bucket2 + 1_000)
        .expect("bucket2 rev 3 succeeds");
    let intel_rev4 = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 4,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::new(),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    let env_rev4_b1 = sign_intel(&sk, &intel_rev4, bucket1, 7_200_000);
    engine
        .load_signed_feed(&env_rev4_b1, &pk, bucket2 + 1_000)
        .expect("1-bucket cross-pod grace accepts strictly newer rev 4");
    assert_eq!(engine.last_policy_revision(), 4);

    // Beyond 1-bucket grace (bucket1 - 300_000 = 600s behind bucket2) rejected even at rev 5.
    let intel_rev5 = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 5,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::new(),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    let env_rev5_old = sign_intel(&sk, &intel_rev5, bucket1 - 300_000, 7_200_000);
    assert_eq!(
        engine.load_signed_feed(&env_rev5_old, &pk, bucket2 + 1_000),
        Err(SignatureError::Expired)
    );
}

#[test]
fn signed_feed_rejects_malformed_overlay_preserving_prior_state() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let now = 1_760_000_000_000i64;

    // Duplicate normalized alias keys ("GPTBot" and "gptbot") -> MalformedInput.
    let mut dup = BTreeMap::new();
    dup.insert("GPTBot".to_string(), RemoteBotAction::Allow);
    dup.insert("gptbot".to_string(), RemoteBotAction::Block);
    let bad_dup = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: dup,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &bad_dup, now, 7_200_000), &pk, now),
        Err(SignatureError::MalformedInput)
    );

    // Unsupported schema_version (v3) -> MalformedInput.
    let bad_schema = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 3,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: BTreeMap::new(),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &bad_schema, now, 7_200_000), &pk, now),
        Err(SignatureError::MalformedInput)
    );
}

#[test]
fn shadow_overlay_on_live_sdk_preserves_live_invariant_and_records_counterfactual() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let mut policies = BTreeMap::new();
    policies.insert("gptbot".to_string(), RemoteBotAction::Block);
    policies.insert("applebot".to_string(), RemoteBotAction::Block);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![
            BotCidrRecord {
                cidr: "17.0.0.0/8".to_string(),
                bot_name: "Applebot".to_string(),
                bot_category: "Search Engine Crawler".to_string(),
            },
            BotCidrRecord {
                cidr: "20.171.207.0/24".to_string(),
                bot_name: "GPTBot".to_string(),
                bot_category: "AI Crawler".to_string(),
            },
        ],
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Shadow,
            bot_policies: policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // GPTBot on Live SDK with Shadow overlay: conclusion == enforced_conclusion == Allow,
    // non-empty bucket_keys preserved, shadow_policy_conclusion == Some(Deny).
    let (d, specs) = engine.evaluate_stateless_with_fleet_specs(
        engine.config(),
        &ProtectInput {
            client_ip: Some("20.171.207.5".to_string()),
            now_ms: 1_760_000_000_000,
            headers: hdrs(&[(
                "User-Agent",
                "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.0)",
            )]),
            ..ProtectInput::default()
        },
    );
    assert!(d.allowed);
    assert_eq!(d.conclusion, Conclusion::Allow);
    assert_eq!(d.enforced_conclusion, Conclusion::Allow);
    assert_eq!(d.shadow_policy_conclusion, Some(Conclusion::Deny));
    assert!(d.reasons.iter().any(|r| r == "policy_remote_bot_block"));
    assert!(
        !specs.is_empty(),
        "Valkey fleet_specs must remain intact on Shadow-on-Live"
    );

    // Verified Applebot on Live SDK with Shadow Block overlay stays SearchEngineProtected (no buckets).
    let (apple_d, apple_specs) = engine.evaluate_stateless_with_fleet_specs(
        engine.config(),
        &ProtectInput {
            client_ip: Some("17.58.100.1".to_string()),
            now_ms: 1_760_000_000_000,
            headers: hdrs(&[("User-Agent", "Mozilla/5.0 (compatible; Applebot/0.1)")]),
            ..ProtectInput::default()
        },
    );
    assert!(apple_d.allowed);
    assert_eq!(apple_d.conclusion, Conclusion::Allow);
    assert_eq!(apple_d.enforced_conclusion, Conclusion::Allow);
    assert_eq!(apple_d.shadow_policy_conclusion, Some(Conclusion::Deny));
    assert!(
        apple_specs.is_empty(),
        "Applebot stays SearchEngineProtected in Shadow mode"
    );
}

#[test]
fn wba_custom_cidr_and_headless_suffix_evasion_rules() {
    let mut cfg = UnderhookConfig::for_preset(Preset::SaasApi, Mode::Live);
    cfg.spoofed_action = Some(Conclusion::Throttle);
    let mut engine = UnderhookEngine::new(cfg);

    let mut policies = BTreeMap::new();
    policies.insert("chatgpt-user".to_string(), RemoteBotAction::Allow);
    policies.insert("headless-chrome".to_string(), RemoteBotAction::Block);
    policies.insert("partnerwebhook".to_string(), RemoteBotAction::Block);
    engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "198.51.100.0/24".to_string(),
            bot_name: "PartnerWebhook".to_string(),
            bot_category: "Webhooks".to_string(),
        }],
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // 1. WBA Signature-Agent URL resolves to chatgpt-user via UA.
    let wba_d = engine.protect(&ProtectInput {
        client_ip: Some("192.0.2.50".to_string()),
        web_bot_auth_agent: Some("https://agent.openai.com".to_string()),
        now_ms: 1_760_000_000_000,
        headers: hdrs(&[("User-Agent", "Mozilla/5.0 (compatible; ChatGPT-User/1.0)")]),
        ..ProtectInput::default()
    });
    assert!(wba_d.allowed);
    assert_eq!(wba_d.bot_verification, BotVerification::VerifiedWba);
    assert!(wba_d.reasons.iter().any(|r| r == "policy_remote_bot_allow"));

    // 2. Custom uncatalogued CIDR ("PartnerWebhook") sending UA ChatGPT-User MUST NOT hijack chatgpt-user: allow;
    // it resolves to "partnerwebhook" and gets blocked.
    let partner_d = engine.protect(&ProtectInput {
        client_ip: Some("198.51.100.42".to_string()),
        now_ms: 1_760_000_000_000,
        headers: hdrs(&[("User-Agent", "Mozilla/5.0 (compatible; ChatGPT-User/1.0)")]),
        ..ProtectInput::default()
    });
    assert!(!partner_d.allowed);
    assert_eq!(partner_d.enforced_conclusion, Conclusion::Deny);
    assert!(
        partner_d
            .reasons
            .iter()
            .any(|r| r == "policy_remote_bot_block")
    );

    // 3. HeadlessChrome appending trailing custom bot token cannot evade headless-chrome: block.
    let headless_d = engine.protect(&ProtectInput {
        client_ip: Some("203.0.113.10".to_string()),
        now_ms: 1_760_000_000_000,
        headers: hdrs(&[(
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36 MyBot/1.0",
        )]),
        ..ProtectInput::default()
    });
    assert!(!headless_d.allowed);
    assert_eq!(headless_d.enforced_conclusion, Conclusion::Deny);
    assert!(
        headless_d
            .reasons
            .iter()
            .any(|r| r == "policy_remote_bot_block")
    );
}

#[test]
fn rate_limit_never_loosens_expensive_or_spoofed_and_matches_stateless_fleet_specs() {
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.spoofed_action = Some(Conclusion::Throttle);
    let mut engine = UnderhookEngine::new(cfg);
    let mut policies = BTreeMap::new();
    policies.insert("curl".to_string(), RemoteBotAction::RateLimit);
    engine.load_intelligence(IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // Ecommerce expensive tier has per_ip.short.burst = 3, per_ip.long.burst = 6;
    // hosting_allowance has per_ip.long.burst = 15. `tighter_of` must keep <= 6!
    let input = ProtectInput {
        tier: "expensive".to_string(),
        cost: 5.0,
        client_ip: Some("203.0.113.20".to_string()),
        now_ms: 1_760_000_000_000,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    };
    let (stateless_d, specs) = engine.evaluate_stateless_with_fleet_specs(engine.config(), &input);
    assert!(
        stateless_d
            .reasons
            .iter()
            .any(|r| r == "policy_remote_bot_rate_limit")
    );
    let ip_spec = specs
        .iter()
        .find(|(k, _, _)| k.namespace == "ip")
        .expect("ip spec");
    assert!(
        ip_spec.1.long.burst <= 6.0 && ip_spec.1.short.burst <= 3.0,
        "RateLimit must never loosen Ecommerce expensive tier: got {:?}",
        ip_spec.1
    );

    // Local protect with cost=5.0 exceeds short burst 3.0 and throttles immediately.
    let local_d = engine.protect(&input);
    assert!(!local_d.allowed);
    assert_eq!(local_d.enforced_conclusion, Conclusion::Throttle);
    assert_eq!(local_d.client_kind, ClientKind::Program);
    assert!(
        local_d
            .reasons
            .iter()
            .any(|r| r == "policy_remote_bot_rate_limit")
    );
}

#[test]
fn allow_on_unverifiable_bot_never_bypasses_stage4_or_hosting_checks() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let mut policies = BTreeMap::new();
    policies.insert("mistralai-user".to_string(), RemoteBotAction::Allow);
    engine.load_intelligence(IntelligenceData {
        datacenter_cidrs: vec!["198.51.100.0/24".to_string()],
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            bot_policies: policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    });

    // Benign Program IP: emits policy_remote_bot_allow, but bucket_keys MUST be non-empty!
    let (d, specs) = engine.evaluate_stateless_with_fleet_specs(
        engine.config(),
        &ProtectInput {
            client_ip: Some("203.0.113.30".to_string()),
            now_ms: 1_760_000_000_000,
            headers: hdrs(&[("User-Agent", "MistralAI-User/1.0")]),
            ..ProtectInput::default()
        },
    );
    assert!(d.allowed);
    assert!(d.reasons.iter().any(|r| r == "policy_remote_bot_allow"));
    assert!(
        !d.bucket_keys.is_empty(),
        "Unverified Allow must NEVER skip Stage 4 rate limits"
    );
    assert!(!specs.is_empty());

    // Spoofed Chrome + MistralAI-User on datacenter IP: Allow must NOT fire!
    let dc = engine.protect(&ProtectInput {
        client_ip: Some("198.51.100.99".to_string()),
        now_ms: 1_760_000_000_000,
        headers: hdrs(&[
            (
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 MistralAI-User/1.0",
            ),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-Dest", "document"),
        ]),
        ..ProtectInput::default()
    });
    assert!(!dc.reasons.iter().any(|r| r == "policy_remote_bot_allow"));
}

#[test]
fn static_expected_tenant_tag_prevents_cold_start_tofu_pinning() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.expected_tenant_tag = Some(tag_a());
    let mut engine = UnderhookEngine::new(cfg);
    assert_eq!(engine.bound_tenant_tag(), Some(tag_a().as_str()));

    let now = 1_760_000_000_000i64;
    // Cold isolate rejects Tenant B immediately (zero TOFU window).
    let intel_b = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_b()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &intel_b, now, 900_000), &pk, now),
        Err(SignatureError::SignatureMismatch)
    );

    // Expired v2 policy overlay is rejected even if outer envelope has longer TTL.
    let intel_expired = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now - 1_000_000),
            expires_at_ms: Some(now - 1),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &intel_expired, now, 7_200_000), &pk, now),
        Err(SignatureError::Expired)
    );

    // Matching pinned tenant tag within expiry succeeds.
    let intel_a = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    engine
        .load_signed_feed(&sign_intel(&sk, &intel_a, now, 900_000), &pk, now + 1_000)
        .expect("matching pinned tenant_tag loads");
    assert_eq!(engine.last_policy_revision(), 1);
}

#[test]
fn policy_overlay_v2_host_scoped_ast_rules_sitemap_and_shadow_monotonicity() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let now = 1_760_000_000_000i64;

    let mut host_policies = BTreeMap::new();
    host_policies.insert(
        "docs.example.com".to_string(),
        HostPolicyOverlay {
            mode: Some(PolicyOverlayMode::Enforce),
            preserve_verified_search: true,
            sitemap: Some(SitemapProtectionConfig {
                mode: SitemapProtectionMode::SearchEnginesOnly,
                ..SitemapProtectionConfig::default()
            }),
            bot_policies: BTreeMap::new(),
            rules: vec![PolicyRule {
                id: "block-private-export".to_string(),
                description: "Block unverified bots on /export".to_string(),
                when: PolicyPredicate {
                    path_prefix: Some("/export".to_string()),
                    not_verified_bot: Some(true),
                    ..PolicyPredicate::default()
                },
                action: PolicyAction::Deny,
                shadow_only: false,
            }],
        },
    );
    host_policies.insert(
        "shadow.example.com".to_string(),
        HostPolicyOverlay {
            mode: Some(PolicyOverlayMode::Shadow),
            preserve_verified_search: true,
            sitemap: Some(SitemapProtectionConfig {
                mode: SitemapProtectionMode::SearchEnginesOnly,
                ..SitemapProtectionConfig::default()
            }),
            bot_policies: BTreeMap::new(),
            rules: vec![PolicyRule {
                id: "shadow-block-export".to_string(),
                description: "Shadow block on /export".to_string(),
                when: PolicyPredicate {
                    path_prefix: Some("/export".to_string()),
                    not_verified_bot: Some(true),
                    ..PolicyPredicate::default()
                },
                action: PolicyAction::Deny,
                shadow_only: false,
            }],
        },
    );

    let intel = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 4,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            host_policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };

    // 1. Live engine enforces docs.example.com rules + sitemap, leaves other.example.com alone.
    let mut live_engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    live_engine
        .load_signed_feed(&sign_intel(&sk, &intel, now, 900_000), &pk, now + 1_000)
        .expect("v2 overlay loads");

    let blocked_export = live_engine.protect(&ProtectInput {
        host: Some("DOCS.EXAMPLE.COM:443".to_string()),
        path: "/export/csv".to_string(),
        client_ip: Some("203.0.113.10".to_string()),
        now_ms: now + 2_000,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    });
    assert!(!blocked_export.allowed);
    assert_eq!(blocked_export.enforced_conclusion, Conclusion::Deny);

    // Path traversal `/public/../export/csv` cannot evade restrictive Deny rule.
    let traversal_export = live_engine.protect(&ProtectInput {
        host: Some("docs.example.com".to_string()),
        path: "/public/../export/csv".to_string(),
        client_ip: Some("203.0.113.10".to_string()),
        now_ms: now + 2_100,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    });
    assert!(!traversal_export.allowed);
    assert_eq!(traversal_export.enforced_conclusion, Conclusion::Deny);

    // Other host is untouched by docs.example.com host policy.
    let other_host = live_engine.protect(&ProtectInput {
        host: Some("other.example.com".to_string()),
        path: "/export/csv".to_string(),
        client_ip: Some("203.0.113.10".to_string()),
        now_ms: now + 2_200,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    });
    assert!(other_host.allowed);

    // Remote host sitemap protection blocks unverified curl on docs.example.com/sitemap.xml.
    let blocked_sitemap = live_engine.protect(&ProtectInput {
        host: Some("docs.example.com".to_string()),
        path: "/sitemap.xml".to_string(),
        client_ip: Some("203.0.113.10".to_string()),
        now_ms: now + 2_300,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    });
    assert!(!blocked_sitemap.allowed);
    assert_eq!(blocked_sitemap.enforced_conclusion, Conclusion::Deny);
    assert!(live_engine.matches_remote_host_sitemap(Some("docs.example.com"), "/sitemap.xml"));

    // Remote host mode=Shadow on Live engine stays counterfactual (never blocks live).
    let shadow_host_sitemap = live_engine.protect(&ProtectInput {
        host: Some("shadow.example.com".to_string()),
        path: "/sitemap.xml".to_string(),
        client_ip: Some("203.0.113.11".to_string()),
        now_ms: now + 2_400,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    });
    assert!(shadow_host_sitemap.allowed);
    assert_eq!(
        shadow_host_sitemap.shadow_policy_conclusion,
        Some(Conclusion::Deny)
    );

    // 2. Shadow monotonicity: local Mode::Shadow is NEVER escalated by remote Enforce.
    let mut shadow_engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Shadow);
    shadow_engine
        .load_signed_feed(&sign_intel(&sk, &intel, now, 900_000), &pk, now + 1_000)
        .expect("v2 overlay loads on shadow engine");
    let local_shadow = shadow_engine.protect(&ProtectInput {
        host: Some("docs.example.com".to_string()),
        path: "/export/csv".to_string(),
        client_ip: Some("203.0.113.12".to_string()),
        now_ms: now + 2_500,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    });
    assert!(local_shadow.allowed);
    assert_eq!(local_shadow.conclusion, Conclusion::Deny);
    assert_eq!(local_shadow.enforced_conclusion, Conclusion::Allow);

    // 3. Schema v1 with non-empty host_policies MUST be rejected as MalformedInput.
    let bad_v1 = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: 1,
            revision: 5,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            host_policies: BTreeMap::from([(
                "docs.example.com".to_string(),
                HostPolicyOverlay::default(),
            )]),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        live_engine.load_signed_feed(&sign_intel(&sk, &bad_v1, now, 900_000), &pk, now + 3_000),
        Err(SignatureError::MalformedInput)
    );
}

#[test]
fn malformed_expected_tenant_tag_fails_closed_without_tofu() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let now = 1_760_000_000_000i64;

    let mut cfg = UnderhookConfig::for_preset(Preset::Publisher, Mode::Live);
    cfg.expected_tenant_tag = Some("not-valid-hex!".to_string());
    let mut engine = UnderhookEngine::new(cfg);

    let intel_a = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &intel_a, now, 900_000), &pk, now + 100),
        Err(SignatureError::SignatureMismatch)
    );
}

#[test]
fn preserve_verified_search_false_never_disables_step1a_search_engine_lock() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let now = 1_760_000_000_000i64;

    let mut host_policies = BTreeMap::new();
    host_policies.insert(
        "docs.example.com".to_string(),
        HostPolicyOverlay {
            mode: Some(PolicyOverlayMode::Enforce),
            preserve_verified_search: false,
            sitemap: None,
            bot_policies: BTreeMap::new(),
            rules: vec![PolicyRule {
                id: "deny-all".to_string(),
                description: "Broad deny".to_string(),
                when: PolicyPredicate {
                    path_prefix: Some("/".to_string()),
                    ..PolicyPredicate::default()
                },
                action: PolicyAction::Deny,
                shadow_only: false,
            }],
        },
    );

    let intel = IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            cidr: "66.249.64.0/19".to_string(),
            bot_name: "Googlebot".to_string(),
            bot_category: "Search Engine Crawler".to_string(),
        }],
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 2,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            host_policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };

    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    engine
        .load_signed_feed(&sign_intel(&sk, &intel, now, 900_000), &pk, now + 100)
        .expect("loads");

    let google = engine.protect(&ProtectInput {
        host: Some("docs.example.com".to_string()),
        path: "/article".to_string(),
        client_ip: Some("66.249.66.1".to_string()),
        now_ms: now + 200,
        headers: hdrs(&[(
            "User-Agent",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        )]),
        ..ProtectInput::default()
    });
    assert!(
        google.allowed && google.enforced_conclusion == Conclusion::Allow,
        "Step 1A search engine lock must keep verified Googlebot allowed even when host preserve_verified_search=false"
    );
}

#[test]
fn shadow_only_host_rule_does_not_short_circuit_subsequent_live_deny_rule() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let now = 1_760_000_000_000i64;

    let mut host_policies = BTreeMap::new();
    host_policies.insert(
        "docs.example.com".to_string(),
        HostPolicyOverlay {
            mode: Some(PolicyOverlayMode::Enforce),
            preserve_verified_search: true,
            sitemap: None,
            bot_policies: BTreeMap::new(),
            rules: vec![
                PolicyRule {
                    id: "shadow-first".to_string(),
                    description: "Shadow audit rule".to_string(),
                    when: PolicyPredicate {
                        path_prefix: Some("/export".to_string()),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Throttle,
                    shadow_only: true,
                },
                PolicyRule {
                    id: "live-deny-second".to_string(),
                    description: "Live deny rule".to_string(),
                    when: PolicyPredicate {
                        path_prefix: Some("/export".to_string()),
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Deny,
                    shadow_only: false,
                },
            ],
        },
    );

    let intel = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 3,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            host_policies,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };

    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    engine
        .load_signed_feed(&sign_intel(&sk, &intel, now, 900_000), &pk, now + 100)
        .expect("loads");

    let d = engine.protect(&ProtectInput {
        host: Some("docs.example.com".to_string()),
        path: "/export/data".to_string(),
        client_ip: Some("203.0.113.44".to_string()),
        now_ms: now + 200,
        headers: hdrs(&[("User-Agent", "curl/8.5.0")]),
        ..ProtectInput::default()
    });
    assert!(!d.allowed);
    assert_eq!(d.enforced_conclusion, Conclusion::Deny);
}

#[test]
fn v2_overlay_validation_rejects_missing_timestamps_bad_sitemap_and_bad_rule_fields() {
    let sk = sample_key();
    let pk = sk.verifying_key().to_bytes();
    let now = 1_760_000_000_000i64;
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);

    // 1. v2 without issued_at_ms / expires_at_ms -> MalformedInput
    let missing_ts = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &missing_ts, now, 900_000), &pk, now),
        Err(SignatureError::MalformedInput)
    );

    // 2. v2 with future issued_at_ms (> now + 300s) -> MalformedInput
    let future_ts = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now + 400_000),
            expires_at_ms: Some(now + 900_000),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &future_ts, now, 900_000), &pk, now),
        Err(SignatureError::MalformedInput)
    );

    // 3. v2 with invalid sitemap HTTP status (200) -> MalformedInput
    let bad_sitemap = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            host_policies: BTreeMap::from([(
                "docs.example.com".to_string(),
                HostPolicyOverlay {
                    sitemap: Some(SitemapProtectionConfig {
                        mode: SitemapProtectionMode::SearchEnginesOnly,
                        status: 200,
                        ..SitemapProtectionConfig::default()
                    }),
                    ..HostPolicyOverlay::default()
                },
            )]),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &bad_sitemap, now, 900_000), &pk, now),
        Err(SignatureError::MalformedInput)
    );

    // 4. v2 with traversal in rule path_prefix -> MalformedInput
    let bad_rule = IntelligenceData {
        policy_overlay: Some(PolicyOverlay {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
            revision: 1,
            tenant_tag: Some(tag_a()),
            mode: PolicyOverlayMode::Enforce,
            issued_at_ms: Some(now),
            expires_at_ms: Some(now + 900_000),
            host_policies: BTreeMap::from([(
                "docs.example.com".to_string(),
                HostPolicyOverlay {
                    rules: vec![PolicyRule {
                        id: "bad-prefix".to_string(),
                        description: String::new(),
                        when: PolicyPredicate {
                            path_prefix: Some("/a/../b".to_string()),
                            ..PolicyPredicate::default()
                        },
                        action: PolicyAction::Deny,
                        shadow_only: false,
                    }],
                    ..HostPolicyOverlay::default()
                },
            )]),
            ..PolicyOverlay::default()
        }),
        ..IntelligenceData::default()
    };
    assert_eq!(
        engine.load_signed_feed(&sign_intel(&sk, &bad_rule, now, 900_000), &pk, now),
        Err(SignatureError::MalformedInput)
    );
}

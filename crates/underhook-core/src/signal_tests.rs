//! Unit tests for signed feed envelope schema versioning, key_id rotation, and keyring verification.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::UnderhookEngine;
use crate::classify::IntelligenceData;
use crate::presets::{Mode, Preset};
use crate::signal::{
    FEED_ENVELOPE_SCHEMA_VERSION_V1, FEED_ENVELOPE_SCHEMA_VERSION_V2, MAX_FEED_KEYRING_KEYS,
    SignatureError, SignedFeedEnvelope, build_feed_canonical_string, derive_feed_key_id,
    is_valid_key_id, verify_signed_feed_envelope, verify_signed_feed_envelope_with_keyring,
};

fn sign_envelope(
    signing_key: &SigningKey,
    schema_version: u32,
    key_id: Option<&str>,
    version: u32,
    issued_at_ms: i64,
    expires_at_ms: i64,
    payload_json: String,
) -> SignedFeedEnvelope {
    let mut env = SignedFeedEnvelope {
        schema_version,
        key_id: key_id.map(str::to_string),
        version,
        issued_at_ms,
        expires_at_ms,
        payload_json,
        signature_b64: String::new(),
    };
    let canonical = build_feed_canonical_string(&env).expect("canonical string");
    let sig = signing_key.sign(canonical.as_bytes());
    env.signature_b64 = BASE64_STANDARD.encode(sig.to_bytes());
    env
}

#[test]
fn derive_key_id_is_deterministic_and_valid() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let kid = derive_feed_key_id(&pk);
    assert_eq!(kid.len(), 20);
    assert!(kid.starts_with("uhk_"));
    assert!(is_valid_key_id(&kid));
    assert_eq!(kid, derive_feed_key_id(&pk));

    assert!(!is_valid_key_id(""));
    assert!(!is_valid_key_id("uhk_a\nb"));
    assert!(!is_valid_key_id("uhk a"));
    assert!(!is_valid_key_id(&"a".repeat(65)));
    assert!(is_valid_key_id(&"a".repeat(64)));
}

#[test]
fn legacy_v1_and_additive_unknown_fields_verify_across_single_and_keyring() {
    let sk1 = SigningKey::from_bytes(&[11u8; 32]);
    let sk2 = SigningKey::from_bytes(&[22u8; 32]);
    let pk1 = sk1.verifying_key().to_bytes();
    let pk2 = sk2.verifying_key().to_bytes();
    let now = 1_700_000_500_000i64;

    let payload_json = r#"{"hosting_asns":[24940],"ja4_hashes":["t13d1516h2_abc"],"disposable_email_domains":["example.invalid"],"signal_weights":{"example_future_signal":10}}"#.to_string();
    let v1 = sign_envelope(
        &sk1,
        FEED_ENVELOPE_SCHEMA_VERSION_V1,
        None,
        10,
        1_700_000_000_000,
        1_700_003_600_000,
        payload_json,
    );
    // Simulate legacy JSON omitting schema_version & key_id plus unknown top-level hint.
    let legacy_json = serde_json::json!({
        "version": v1.version,
        "issued_at_ms": v1.issued_at_ms,
        "expires_at_ms": v1.expires_at_ms,
        "payload_json": v1.payload_json,
        "signature_b64": v1.signature_b64,
        "future_envelope_hint": true,
    })
    .to_string();
    let parsed: SignedFeedEnvelope = serde_json::from_str(&legacy_json).expect("legacy parse");
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.key_id, None);

    verify_signed_feed_envelope(&parsed, &pk1, now).expect("single-key v1");
    let kid = verify_signed_feed_envelope_with_keyring(
        &parsed,
        &[("uhk_next", pk2), ("uhk_primary", pk1)],
        now,
    )
    .expect("keyring v1 fallback scan");
    assert_eq!(kid, "uhk_primary");
}

#[test]
fn v2_cryptographically_binds_key_id_and_rejects_downgrade_or_unknown_kid() {
    let sk1 = SigningKey::from_bytes(&[31u8; 32]);
    let sk2 = SigningKey::from_bytes(&[32u8; 32]);
    let pk1 = sk1.verifying_key().to_bytes();
    let pk2 = sk2.verifying_key().to_bytes();
    let now = 1_700_000_500_000i64;
    let payload = serde_json::to_string(&IntelligenceData::default()).unwrap();

    let v2 = sign_envelope(
        &sk2,
        FEED_ENVELOPE_SCHEMA_VERSION_V2,
        Some("uhk_next"),
        11,
        1_700_000_000_000,
        1_700_003_600_000,
        payload.clone(),
    );
    let verified_kid = verify_signed_feed_envelope_with_keyring(
        &v2,
        &[("uhk_primary", pk1), ("uhk_next", pk2)],
        now,
    )
    .expect("v2 keyring verify");
    assert_eq!(verified_kid, "uhk_next");

    // Unknown key_id must return UnknownKeyId and NEVER fall back to another key.
    let mut unknown = v2.clone();
    unknown.key_id = Some("uhk_unknown".to_string());
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(
            &unknown,
            &[("uhk_primary", pk1), ("uhk_next", pk2)],
            now,
        ),
        Err(SignatureError::UnknownKeyId)
    );

    // Tampered key_id on v2 with two aliases pointing to the SAME pubkey -> SignatureMismatch.
    let mut swapped = v2.clone();
    swapped.key_id = Some("uhk_alias".to_string());
    assert_eq!(
        verify_signed_feed_envelope(&swapped, &pk2, now),
        Err(SignatureError::SignatureMismatch)
    );
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(
            &swapped,
            &[("uhk_next", pk2), ("uhk_alias", pk2)],
            now,
        ),
        Err(SignatureError::SignatureMismatch)
    );

    // Cross-version downgrade (v2 -> v1) & upgrade (v1 with key_id -> v2) -> SignatureMismatch.
    let mut downgraded = v2.clone();
    downgraded.schema_version = 1;
    assert_eq!(
        verify_signed_feed_envelope(&downgraded, &pk2, now),
        Err(SignatureError::SignatureMismatch)
    );

    let v1_with_kid = sign_envelope(
        &sk1,
        FEED_ENVELOPE_SCHEMA_VERSION_V1,
        Some("uhk_primary"),
        12,
        1_700_000_000_000,
        1_700_003_600_000,
        payload,
    );
    let mut upgraded = v1_with_kid;
    upgraded.schema_version = 2;
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&upgraded, &[("uhk_primary", pk1)], now),
        Err(SignatureError::SignatureMismatch)
    );
}

#[test]
fn error_precedence_schema_version_timestamps_key_id_keyring_bounds() {
    let sk = SigningKey::from_bytes(&[41u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let now = 1_700_000_500_000i64;
    let payload = "{}".to_string();

    let mut env = sign_envelope(
        &sk,
        1,
        Some("uhk_a"),
        1,
        1_700_000_000_000,
        1_700_003_600_000,
        payload,
    );

    // schema_version 0 and 99 beat invalid/empty keyring.
    env.schema_version = 0;
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&env, &[], now),
        Err(SignatureError::UnsupportedSchemaVersion)
    );
    env.schema_version = 99;
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&env, &[], now),
        Err(SignatureError::UnsupportedSchemaVersion)
    );

    // v2 missing key_id -> MalformedInput.
    env.schema_version = 2;
    env.key_id = None;
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&env, &[("uhk_a", pk)], now),
        Err(SignatureError::MalformedInput)
    );

    // Invalid key_id syntax -> MalformedInput.
    env.schema_version = 1;
    env.key_id = Some(String::new());
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&env, &[("uhk_a", pk)], now),
        Err(SignatureError::MalformedInput)
    );
    env.key_id = Some("uhk_a\nb".to_string());
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&env, &[("uhk_a", pk)], now),
        Err(SignatureError::MalformedInput)
    );

    // Keyring cap > MAX_FEED_KEYRING_KEYS and duplicate key_ids -> InvalidPublicKey.
    env.key_id = Some("uhk_0".to_string());
    let labels: Vec<String> = (0..=MAX_FEED_KEYRING_KEYS)
        .map(|i| format!("uhk_{i}"))
        .collect();
    let too_many: Vec<(&str, [u8; 32])> = labels.iter().map(|s| (s.as_str(), pk)).collect();
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&env, &too_many, now),
        Err(SignatureError::InvalidPublicKey)
    );
    assert_eq!(
        verify_signed_feed_envelope_with_keyring(&env, &[("uhk_0", pk), ("uhk_0", pk)], now),
        Err(SignatureError::InvalidPublicKey)
    );

    // Engine keyring load applies intelligence & preserves anti-rollback.
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Shadow);
    let ok_v2 = sign_envelope(
        &sk,
        2,
        Some("uhk_rot"),
        100,
        1_700_000_000_000,
        1_700_003_600_000,
        serde_json::to_string(&IntelligenceData {
            datacenter_cidrs: vec!["198.51.100.0/24".to_string()],
            ..IntelligenceData::default()
        })
        .unwrap(),
    );
    let kid = engine
        .load_signed_feed_with_keyring(&ok_v2, &[("uhk_rot", pk)], now)
        .expect("load_signed_feed_with_keyring");
    assert_eq!(kid, "uhk_rot");
    assert!(engine.has_loaded_intelligence());
}

#[test]
fn load_signed_global_intel_preserves_tenant_overlay_and_rejects_embedded_overlay() {
    use crate::remote_policy::{
        HostPolicyOverlay, POLICY_OVERLAY_SCHEMA_VERSION_V2, PolicyOverlay, PolicyOverlayMode,
        RemoteBotAction,
    };
    use std::collections::BTreeMap;

    let sk = SigningKey::from_bytes(&[33u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let now = 1_700_000_500_000i64;
    let tenant_tag = "0123456789abcdef0123456789abcdef";

    let mut host_policies = BTreeMap::new();
    host_policies.insert(
        "app.example.com".to_string(),
        HostPolicyOverlay {
            bot_policies: BTreeMap::from([("gptbot".to_string(), RemoteBotAction::Block)]),
            ..HostPolicyOverlay::default()
        },
    );
    let tenant_overlay = PolicyOverlay {
        schema_version: POLICY_OVERLAY_SCHEMA_VERSION_V2,
        mode: PolicyOverlayMode::Enforce,
        revision: 5,
        tenant_tag: Some(tenant_tag.to_string()),
        issued_at_ms: Some(1_700_000_400_000),
        expires_at_ms: Some(1_700_001_300_000),
        bot_policies: BTreeMap::from([("claudebot".to_string(), RemoteBotAction::Block)]),
        host_policies,
    };
    let tenant_bundle = sign_envelope(
        &sk,
        FEED_ENVELOPE_SCHEMA_VERSION_V2,
        Some("uhk_primary"),
        20,
        1_700_000_400_000,
        1_700_001_300_000,
        serde_json::to_string(&IntelligenceData {
            datacenter_cidrs: vec!["198.51.100.0/24".to_string()],
            policy_overlay: Some(tenant_overlay.clone()),
            ..IntelligenceData::default()
        })
        .unwrap(),
    );

    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    engine
        .load_signed_feed(&tenant_bundle, &pk, now)
        .expect("tenant policy bundle loads");
    assert_eq!(engine.bound_tenant_tag(), Some(tenant_tag));
    assert_eq!(engine.last_policy_revision(), 5);

    // Loading a Global Intel bundle with an older 2h bucket timestamp succeeds independently
    // of the 15m tenant bundle timestamp and preserves tenant policy state.
    let global_bundle = sign_envelope(
        &sk,
        FEED_ENVELOPE_SCHEMA_VERSION_V2,
        Some("uhk_primary"),
        19,
        1_700_000_000_000,
        1_700_007_200_000,
        serde_json::to_string(&IntelligenceData {
            datacenter_cidrs: vec!["203.0.113.0/24".to_string()],
            hosting_asns: vec![24940, 14061],
            policy_overlay: None,
            ..IntelligenceData::default()
        })
        .unwrap(),
    );
    engine
        .load_signed_global_intel(&global_bundle, &pk, now)
        .expect("global intel bundle loads alongside tenant overlay");
    assert_eq!(engine.bound_tenant_tag(), Some(tenant_tag));
    assert_eq!(engine.last_policy_revision(), 5);
    assert_eq!(engine.last_intel_version(), 20);
    assert!(engine.has_loaded_intelligence());
    assert!(engine.intelligence.bot_policies.contains_key("claudebot"));
    assert!(
        engine
            .intelligence
            .host_policies
            .contains_key("app.example.com")
    );
    assert!(engine.intelligence.hosting_asns.contains(&24940));
    assert!(
        engine
            .intelligence
            .datacenter_cidrs
            .contains("203.0.113.42".parse().unwrap())
    );

    // Global Intel loader MUST reject any bundle carrying `policy_overlay`.
    assert_eq!(
        engine.load_signed_global_intel(&tenant_bundle, &pk, now),
        Err(SignatureError::MalformedInput)
    );

    // Anti-rollback on global intel rejects older version/timestamp.
    let older_global = sign_envelope(
        &sk,
        FEED_ENVELOPE_SCHEMA_VERSION_V2,
        Some("uhk_primary"),
        18,
        1_700_000_000_000,
        1_700_007_200_000,
        serde_json::to_string(&IntelligenceData {
            datacenter_cidrs: vec!["192.0.2.0/24".to_string()],
            policy_overlay: None,
            ..IntelligenceData::default()
        })
        .unwrap(),
    );
    assert_eq!(
        engine.load_signed_global_intel(&older_global, &pk, now),
        Err(SignatureError::Expired)
    );

    // Keyring variant advances global intel version and returns verified key_id.
    let newer_global = sign_envelope(
        &sk,
        FEED_ENVELOPE_SCHEMA_VERSION_V2,
        Some("uhk_primary"),
        25,
        1_700_000_100_000,
        1_700_007_300_000,
        serde_json::to_string(&IntelligenceData {
            datacenter_cidrs: vec!["192.0.2.0/24".to_string()],
            policy_overlay: None,
            ..IntelligenceData::default()
        })
        .unwrap(),
    );
    let verified = engine
        .load_signed_global_intel_with_keyring(&newer_global, &[("uhk_primary", pk)], now)
        .expect("keyring global intel load");
    assert_eq!(verified, "uhk_primary");
    assert_eq!(engine.last_intel_version(), 25);
    assert_eq!(engine.last_policy_revision(), 5);
    assert!(
        engine
            .intelligence
            .host_policies
            .contains_key("app.example.com")
    );

    // GlobalIntel-then-TenantBundle order: a subsequent tenant bundle with a lower intel version
    // updates policy_revision and host_policies without clobbering fresher GlobalIntel CIDRs.
    let mut updated_overlay = tenant_overlay;
    updated_overlay.revision = 6;
    updated_overlay.host_policies.insert(
        "second.example.com".to_string(),
        HostPolicyOverlay {
            bot_policies: BTreeMap::from([("claudebot".to_string(), RemoteBotAction::Block)]),
            ..HostPolicyOverlay::default()
        },
    );
    let lagging_tenant = sign_envelope(
        &sk,
        FEED_ENVELOPE_SCHEMA_VERSION_V2,
        Some("uhk_primary"),
        21,
        1_700_000_450_000,
        1_700_001_350_000,
        serde_json::to_string(&IntelligenceData {
            datacenter_cidrs: vec!["198.51.100.0/24".to_string()],
            policy_overlay: Some(updated_overlay),
            ..IntelligenceData::default()
        })
        .unwrap(),
    );
    engine
        .load_signed_feed(&lagging_tenant, &pk, now)
        .expect("lagging tenant bundle updates policy without clobbering fresher global intel");
    assert_eq!(engine.last_policy_revision(), 6);
    assert!(
        engine
            .intelligence
            .host_policies
            .contains_key("second.example.com")
    );
    assert!(
        engine
            .intelligence
            .datacenter_cidrs
            .contains("192.0.2.7".parse().unwrap()),
        "fresher GlobalIntel CIDRs must survive lagging TenantBundle load"
    );
}

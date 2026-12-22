//! Signed intelligence feed loading and Ed25519 keyring helpers for `underhook-gateway`.

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
    URL_SAFE as BASE64_URL_SAFE, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
};
use std::collections::BTreeMap;
use std::sync::Mutex;
use underhook_core::UnderhookEngine;
use underhook_core::signal::{
    FEED_ENVELOPE_SCHEMA_VERSION_V2, MAX_FEED_KEYRING_KEYS, SignatureError, SignedFeedEnvelope,
    is_valid_key_id, validate_feed_envelope_header,
};

use crate::types::FeedLoadResult;

fn err_result(err: SignatureError) -> FeedLoadResult {
    FeedLoadResult {
        ok: false,
        version: None,
        issued_at_ms: None,
        policy_revision: None,
        key_id: None,
        error: Some(format!("{err:?}")),
    }
}

/// Verify and load an Ed25519-signed intelligence bundle against a single pinned public key.
pub fn load_signed_feed_into_engine(
    engine: &Mutex<UnderhookEngine>,
    envelope: &SignedFeedEnvelope,
    public_key_b64: &str,
    now_ms: i64,
) -> FeedLoadResult {
    if let Err(err) = validate_feed_envelope_header(
        envelope.schema_version,
        envelope.key_id.as_deref().map(str::as_bytes),
        envelope.issued_at_ms,
        envelope.expires_at_ms,
        now_ms,
    ) {
        return err_result(err);
    }
    let Some(pubkey) = parse_public_key_b64(public_key_b64) else {
        return err_result(SignatureError::InvalidPublicKey);
    };
    let mut guard = match engine.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            engine.clear_poison();
            poisoned.into_inner()
        }
    };
    match guard.load_signed_feed(envelope, &pubkey, now_ms) {
        Ok(()) => FeedLoadResult {
            ok: true,
            version: Some(envelope.version),
            issued_at_ms: Some(envelope.issued_at_ms),
            policy_revision: Some(guard.last_policy_revision()),
            key_id: if envelope.schema_version >= FEED_ENVELOPE_SCHEMA_VERSION_V2 {
                envelope.key_id.clone()
            } else {
                None
            },
            error: None,
        },
        Err(err) => err_result(err),
    }
}

/// Verify and load an Ed25519-signed intelligence bundle against a multi-key keyring (`key_id -> b64`).
pub fn load_signed_feed_with_keyring_into_engine(
    engine: &Mutex<UnderhookEngine>,
    envelope: &SignedFeedEnvelope,
    public_keys: &BTreeMap<String, String>,
    now_ms: i64,
) -> FeedLoadResult {
    if let Err(err) = validate_feed_envelope_header(
        envelope.schema_version,
        envelope.key_id.as_deref().map(str::as_bytes),
        envelope.issued_at_ms,
        envelope.expires_at_ms,
        now_ms,
    ) {
        return err_result(err);
    }
    if public_keys.is_empty() || public_keys.len() > MAX_FEED_KEYRING_KEYS {
        return err_result(SignatureError::InvalidPublicKey);
    }
    let mut decoded: Vec<(&str, [u8; 32])> = Vec::with_capacity(public_keys.len());
    for (kid, key_b64) in public_keys {
        if !is_valid_key_id(kid) {
            return err_result(SignatureError::InvalidPublicKey);
        }
        let Some(key_bytes) = parse_public_key_b64(key_b64) else {
            return err_result(SignatureError::InvalidPublicKey);
        };
        decoded.push((kid.as_str(), key_bytes));
    }
    let mut guard = match engine.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            engine.clear_poison();
            poisoned.into_inner()
        }
    };
    match guard.load_signed_feed_with_keyring(envelope, &decoded, now_ms) {
        Ok(verified_kid) => FeedLoadResult {
            ok: true,
            version: Some(envelope.version),
            issued_at_ms: Some(envelope.issued_at_ms),
            policy_revision: Some(guard.last_policy_revision()),
            key_id: Some(verified_kid),
            error: None,
        },
        Err(err) => err_result(err),
    }
}

/// Verify and load an Ed25519-signed public Global Intel bundle against a single pinned public key
/// without modifying tenant `PolicyOverlay` state. Rejects bundles containing `policy_overlay`.
pub fn load_signed_global_intel_into_engine(
    engine: &Mutex<UnderhookEngine>,
    envelope: &SignedFeedEnvelope,
    public_key_b64: &str,
    now_ms: i64,
) -> FeedLoadResult {
    if let Err(err) = validate_feed_envelope_header(
        envelope.schema_version,
        envelope.key_id.as_deref().map(str::as_bytes),
        envelope.issued_at_ms,
        envelope.expires_at_ms,
        now_ms,
    ) {
        return err_result(err);
    }
    let Some(pubkey) = parse_public_key_b64(public_key_b64) else {
        return err_result(SignatureError::InvalidPublicKey);
    };
    let mut guard = match engine.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            engine.clear_poison();
            poisoned.into_inner()
        }
    };
    match guard.load_signed_global_intel(envelope, &pubkey, now_ms) {
        Ok(()) => FeedLoadResult {
            ok: true,
            version: Some(envelope.version),
            issued_at_ms: Some(envelope.issued_at_ms),
            policy_revision: Some(guard.last_policy_revision()),
            key_id: if envelope.schema_version >= FEED_ENVELOPE_SCHEMA_VERSION_V2 {
                envelope.key_id.clone()
            } else {
                None
            },
            error: None,
        },
        Err(err) => err_result(err),
    }
}

/// Verify and load an Ed25519-signed public Global Intel bundle against a multi-key keyring
/// without modifying tenant `PolicyOverlay` state. Rejects bundles containing `policy_overlay`.
pub fn load_signed_global_intel_with_keyring_into_engine(
    engine: &Mutex<UnderhookEngine>,
    envelope: &SignedFeedEnvelope,
    public_keys: &BTreeMap<String, String>,
    now_ms: i64,
) -> FeedLoadResult {
    if let Err(err) = validate_feed_envelope_header(
        envelope.schema_version,
        envelope.key_id.as_deref().map(str::as_bytes),
        envelope.issued_at_ms,
        envelope.expires_at_ms,
        now_ms,
    ) {
        return err_result(err);
    }
    if public_keys.is_empty() || public_keys.len() > MAX_FEED_KEYRING_KEYS {
        return err_result(SignatureError::InvalidPublicKey);
    }
    let mut decoded: Vec<(&str, [u8; 32])> = Vec::with_capacity(public_keys.len());
    for (kid, key_b64) in public_keys {
        if !is_valid_key_id(kid) {
            return err_result(SignatureError::InvalidPublicKey);
        }
        let Some(key_bytes) = parse_public_key_b64(key_b64) else {
            return err_result(SignatureError::InvalidPublicKey);
        };
        decoded.push((kid.as_str(), key_bytes));
    }
    let mut guard = match engine.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            engine.clear_poison();
            poisoned.into_inner()
        }
    };
    match guard.load_signed_global_intel_with_keyring(envelope, &decoded, now_ms) {
        Ok(verified_kid) => FeedLoadResult {
            ok: true,
            version: Some(envelope.version),
            issued_at_ms: Some(envelope.issued_at_ms),
            policy_revision: Some(guard.last_policy_revision()),
            key_id: Some(verified_kid),
            error: None,
        },
        Err(err) => err_result(err),
    }
}

pub(crate) fn parse_public_key_b64(public_key_b64: &str) -> Option<[u8; 32]> {
    let trimmed = public_key_b64.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = BASE64_STANDARD
        .decode(trimmed)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| BASE64_URL_SAFE.decode(trimmed))
        .or_else(|_| BASE64_STANDARD_NO_PAD.decode(trimmed))
        .ok()?;
    bytes.try_into().ok()
}

impl crate::Gateway {
    pub fn load_intelligence(&self, data: underhook_core::classify::IntelligenceData) {
        let mut engine = self.lock_engine();
        engine.load_intelligence(data);
    }

    pub fn load_signed_feed(
        &self,
        envelope: &SignedFeedEnvelope,
        public_key_b64: &str,
        now_ms: i64,
    ) -> FeedLoadResult {
        load_signed_feed_into_engine(&self.engine, envelope, public_key_b64, now_ms)
    }

    pub fn load_signed_feed_with_keyring(
        &self,
        envelope: &SignedFeedEnvelope,
        public_keys: &BTreeMap<String, String>,
        now_ms: i64,
    ) -> FeedLoadResult {
        load_signed_feed_with_keyring_into_engine(&self.engine, envelope, public_keys, now_ms)
    }

    pub fn load_signed_global_intel(
        &self,
        envelope: &SignedFeedEnvelope,
        public_key_b64: &str,
        now_ms: i64,
    ) -> FeedLoadResult {
        load_signed_global_intel_into_engine(&self.engine, envelope, public_key_b64, now_ms)
    }

    pub fn load_signed_global_intel_with_keyring(
        &self,
        envelope: &SignedFeedEnvelope,
        public_keys: &BTreeMap<String, String>,
        now_ms: i64,
    ) -> FeedLoadResult {
        load_signed_global_intel_with_keyring_into_engine(
            &self.engine,
            envelope,
            public_keys,
            now_ms,
        )
    }

    pub fn last_policy_revision(&self) -> u64 {
        self.lock_engine().last_policy_revision()
    }

    pub fn last_intel_version(&self) -> u32 {
        self.lock_engine().last_intel_version()
    }
}

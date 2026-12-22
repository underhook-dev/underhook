//! Signed intelligence feed verification and anti-rollback commit helpers for `UnderhookEngine`.

use crate::UnderhookEngine;
use crate::classify::IntelligenceData;
use crate::remote_policy::{
    is_valid_tenant_tag, resolve_host_policy_overlay, validate_policy_overlay,
};
use crate::signal::{
    SignatureError, SignedFeedEnvelope, verify_signed_feed_envelope,
    verify_signed_feed_envelope_with_keyring,
};

/// Fail-closed static tenant pinning: any non-empty malformed `expected_tenant_tag` binds an
/// unmatchable sentinel rather than silently degrading to cold-start TOFU.
pub(crate) fn resolve_pinned_tenant_tag(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim).filter(|t| !t.is_empty()).map(|t| {
        if is_valid_tenant_tag(t) {
            t.to_string()
        } else {
            "__invalid_expected_tenant_tag__".to_string()
        }
    })
}

impl UnderhookEngine {
    /// Pin or verify `expected_tenant_tag` on a shared engine (used by `Gateway::fork` and
    /// `Gateway::with_shared_engine`). Returns `Err` if the engine is already pinned to a
    /// different tag or if `tag` is invalid.
    pub fn pin_expected_tenant_tag(&mut self, raw_tag: &str) -> Result<(), String> {
        let trimmed = raw_tag.trim();
        if !is_valid_tenant_tag(trimmed) {
            return Err("invalid expected_tenant_tag: expected 32 lowercase hex characters".into());
        }
        if let Some(existing) = self.bound_tenant_tag.as_deref()
            && existing != trimmed
        {
            return Err("conflicting expected_tenant_tag on shared engine".into());
        }
        self.bound_tenant_tag = Some(trimmed.to_string());
        Ok(())
    }

    pub fn last_policy_revision(&self) -> u64 {
        self.last_policy_revision
    }

    pub fn last_feed_version(&self) -> u32 {
        self.last_feed_version
    }

    pub fn last_intel_version(&self) -> u32 {
        self.last_intel_version.max(self.last_feed_version)
    }

    pub fn bound_tenant_tag(&self) -> Option<&str> {
        self.bound_tenant_tag.as_deref()
    }

    /// True when a loaded `PolicyOverlay` v2 defines enabled sitemap protection for `raw_host`
    /// matching `path` (used by `underhook-gateway` so generic route exemptions cannot bypass it).
    pub fn matches_remote_host_sitemap(&self, raw_host: Option<&str>, path: &str) -> bool {
        let Some(host_ov) = resolve_host_policy_overlay(&self.intelligence.host_policies, raw_host)
        else {
            return false;
        };
        host_ov
            .sitemap
            .as_ref()
            .is_some_and(|s| s.is_enabled() && crate::sitemap::matches_sitemap_path(path, s))
    }

    pub fn has_loaded_intelligence(&self) -> bool {
        !self.intelligence.datacenter_cidrs.is_empty()
    }
    /// Verify an Ed25519-signed intelligence bundle against a single pinned public key
    /// and apply it atomically.
    pub fn load_signed_feed(
        &mut self,
        envelope: &SignedFeedEnvelope,
        public_key_bytes: &[u8; 32],
        now_ms: i64,
    ) -> Result<(), SignatureError> {
        verify_signed_feed_envelope(envelope, public_key_bytes, now_ms)?;
        self.commit_verified_feed(envelope, now_ms)?;
        self.add_token_verifying_key(*public_key_bytes);
        Ok(())
    }

    /// Verify an Ed25519-signed intelligence bundle against a multi-key keyring supporting
    /// zero-downtime key rotation and apply it atomically. Returns the verified key ID.
    pub fn load_signed_feed_with_keyring(
        &mut self,
        envelope: &SignedFeedEnvelope,
        keys: &[(&str, [u8; 32])],
        now_ms: i64,
    ) -> Result<String, SignatureError> {
        let verified_kid = verify_signed_feed_envelope_with_keyring(envelope, keys, now_ms)?;
        self.commit_verified_feed(envelope, now_ms)?;
        for (_, pk) in keys {
            self.add_token_verifying_key(*pk);
        }
        Ok(verified_kid)
    }

    /// Verify an Ed25519-signed public Global Intel bundle against a single pinned public key
    /// and update global intelligence tables without modifying tenant `PolicyOverlay` state.
    /// Rejects any bundle that carries a `policy_overlay` field.
    pub fn load_signed_global_intel(
        &mut self,
        envelope: &SignedFeedEnvelope,
        public_key_bytes: &[u8; 32],
        now_ms: i64,
    ) -> Result<(), SignatureError> {
        verify_signed_feed_envelope(envelope, public_key_bytes, now_ms)?;
        self.commit_verified_global_intel(envelope)?;
        self.add_token_verifying_key(*public_key_bytes);
        Ok(())
    }

    /// Verify an Ed25519-signed public Global Intel bundle against a multi-key keyring and
    /// update global intelligence tables without modifying tenant `PolicyOverlay` state.
    /// Rejects any bundle that carries a `policy_overlay` field.
    pub fn load_signed_global_intel_with_keyring(
        &mut self,
        envelope: &SignedFeedEnvelope,
        keys: &[(&str, [u8; 32])],
        now_ms: i64,
    ) -> Result<String, SignatureError> {
        let verified_kid = verify_signed_feed_envelope_with_keyring(envelope, keys, now_ms)?;
        self.commit_verified_global_intel(envelope)?;
        for (_, pk) in keys {
            self.add_token_verifying_key(*pk);
        }
        Ok(verified_kid)
    }

    fn commit_verified_global_intel(
        &mut self,
        envelope: &SignedFeedEnvelope,
    ) -> Result<(), SignatureError> {
        let data: IntelligenceData = serde_json::from_str(&envelope.payload_json)
            .map_err(|_| SignatureError::MalformedInput)?;
        if data.policy_overlay.is_some() {
            return Err(SignatureError::MalformedInput);
        }
        if envelope.version < self.last_intel_version
            || (envelope.version == self.last_intel_version
                && envelope.issued_at_ms < self.last_intel_issued_at_ms)
        {
            return Err(SignatureError::Expired);
        }
        self.intelligence.update_global_intel(data);
        self.last_intel_version = envelope.version;
        self.last_intel_issued_at_ms = envelope.issued_at_ms;
        Ok(())
    }

    fn commit_verified_feed(
        &mut self,
        envelope: &SignedFeedEnvelope,
        now_ms: i64,
    ) -> Result<(), SignatureError> {
        const CROSS_POD_BUCKET_GRACE_MS: i64 = 300_000;
        let data: IntelligenceData = serde_json::from_str(&envelope.payload_json)
            .map_err(|_| SignatureError::MalformedInput)?;
        if let Some(ref overlay) = data.policy_overlay {
            validate_policy_overlay(overlay)?;
            if let Some(issued) = overlay.issued_at_ms
                && issued > now_ms.saturating_add(CROSS_POD_BUCKET_GRACE_MS)
            {
                return Err(SignatureError::MalformedInput);
            }
            if let Some(exp) = overlay.expires_at_ms
                && now_ms > exp
            {
                return Err(SignatureError::Expired);
            }
        }
        let incoming_tag = data
            .policy_overlay
            .as_ref()
            .and_then(|o| o.tenant_tag.as_deref());
        if let Some(bound) = self.bound_tenant_tag.as_deref()
            && incoming_tag != Some(bound)
        {
            return Err(SignatureError::SignatureMismatch);
        }
        let incoming_rev = data
            .policy_overlay
            .as_ref()
            .map(|o| o.revision)
            .unwrap_or(0);
        if incoming_rev < self.last_policy_revision {
            return Err(SignatureError::Expired);
        }
        let (next_version, next_issued) = if incoming_rev > self.last_policy_revision {
            if envelope
                .issued_at_ms
                .saturating_add(CROSS_POD_BUCKET_GRACE_MS)
                < self.last_feed_issued_at_ms
            {
                return Err(SignatureError::Expired);
            }
            (
                self.last_feed_version.max(envelope.version),
                self.last_feed_issued_at_ms.max(envelope.issued_at_ms),
            )
        } else {
            if envelope.version < self.last_feed_version
                || (envelope.version == self.last_feed_version
                    && envelope.issued_at_ms < self.last_feed_issued_at_ms)
            {
                return Err(SignatureError::Expired);
            }
            (envelope.version, envelope.issued_at_ms)
        };
        if self.bound_tenant_tag.is_none() {
            self.bound_tenant_tag = incoming_tag.map(str::to_string);
        }
        let preserve_fresher_global_intel = self.last_intel_version > 0
            && (envelope.version < self.last_intel_version
                || (envelope.version == self.last_intel_version
                    && envelope.issued_at_ms < self.last_intel_issued_at_ms)
                || (data.datacenter_cidrs.is_empty()
                    && data.bot_cidrs.is_empty()
                    && !self.intelligence.datacenter_cidrs.is_empty()));
        if preserve_fresher_global_intel {
            self.intelligence
                .update_policy_overlay(data.policy_overlay.as_ref());
        } else {
            self.load_intelligence(data);
        }
        self.last_feed_version = next_version;
        self.last_feed_issued_at_ms = next_issued;
        self.last_policy_revision = incoming_rev;
        Ok(())
    }
}

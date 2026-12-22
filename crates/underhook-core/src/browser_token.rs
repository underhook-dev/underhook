//! Cryptographic browser request token verification (`uh_rt2` Ed25519 Cloud tokens and
//! `uh_rt1` HMAC-SHA256 tokens) plus safe HTTP `Cookie` extraction.
//!
//! Proprietary browser probe scoring runs strictly in Underhook Cloud; the open-source core
//! verifies signed opaque verdicts locally in sub-millisecond time without embedding detection
//! heuristics, signal weights, or false-positive guard tables.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Default first-party cookie name carrying the signed browser request token.
pub const DEFAULT_BROWSER_TOKEN_COOKIE: &str = "__uh_rt";

/// Client request header carrying the signed browser request token.
pub const BROWSER_TOKEN_HEADER: &str = "x-underhook-token";

/// Wire version prefix for HMAC-SHA256 browser request tokens.
pub const BROWSER_TOKEN_PREFIX: &str = "uh_rt1";

/// Wire version prefix for Ed25519-signed Cloud browser request tokens.
pub const BROWSER_TOKEN_V2_PREFIX: &str = "uh_rt2";

/// Minimum risk score in a verified browser token that elevates classification.
pub const L3_RISK_THRESHOLD: u8 = 25;

/// Default token lifetime in seconds when caller passes `0`.
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 900;

/// Maximum allowed token lifetime in seconds (24 hours).
pub const MAX_TOKEN_TTL_SECS: u64 = 86_400;

/// Minimum trimmed secret length in bytes for HMAC-SHA256 request tokens.
pub const MIN_TOKEN_SECRET_BYTES: usize = 16;

const TOKEN_HMAC_DOMAIN_PREFIX: &[u8] = b"underhook:request-token:v1\n";
const TOKEN_ED25519_DOMAIN_PREFIX: &[u8] = b"underhook:request-token:v2\n";

fn default_true_min_fields() -> bool {
    true
}

/// Non-PII opaque payload embedded inside a signed `uh_rt1` or `uh_rt2` browser request token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTokenPayload {
    pub v: u8,
    pub iat: i64,
    pub exp: i64,
    #[serde(default)]
    pub fp_hash: String,
    pub l3_risk: u8,
    pub ua_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_hash: Option<String>,
    #[serde(default)]
    pub clean_browser_proof: bool,
    #[serde(default = "default_true_min_fields")]
    pub has_min_fields: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_tag: Option<String>,
}

/// Deterministic reason why a browser request token failed issuance or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenInvalidReason {
    Malformed,
    EmptySecret,
    WeakSecret,
    InvalidSignature,
    Expired,
    FutureIssuedAt,
    UaMismatch,
    NetBucketMismatch,
    TenantMismatch,
}

impl TokenInvalidReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::EmptySecret => "empty_secret",
            Self::WeakSecret => "weak_secret",
            Self::InvalidSignature => "invalid_signature",
            Self::Expired => "expired",
            Self::FutureIssuedAt => "future_issued_at",
            Self::UaMismatch => "ua_mismatch",
            Self::NetBucketMismatch => "net_bucket_mismatch",
            Self::TenantMismatch => "tenant_mismatch",
        }
    }
}

/// Result returned by token verification helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTokenVerdict {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<TokenInvalidReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<RequestTokenPayload>,
}

fn hex_encode_8(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in bytes.iter().take(8) {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sha256_prefix16(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    hex_encode_8(&digest)
}

fn trim_secret(secret: &[u8]) -> &[u8] {
    let start = secret
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(secret.len());
    let end = secret
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &secret[start..end]
}

fn validate_secret(secret: &[u8]) -> Result<&[u8], TokenInvalidReason> {
    let trimmed = trim_secret(secret);
    if trimmed.is_empty() {
        return Err(TokenInvalidReason::EmptySecret);
    }
    if trimmed.len() < MIN_TOKEN_SECRET_BYTES {
        return Err(TokenInvalidReason::WeakSecret);
    }
    Ok(trimmed)
}

fn compute_token_mac(secret: &[u8], signing_input: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(TOKEN_HMAC_DOMAIN_PREFIX);
    mac.update(signing_input.as_bytes());
    mac.finalize().into_bytes().into()
}

fn verify_token_mac(secret: &[u8], signing_input: &str, provided_sig: &[u8]) -> bool {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(TOKEN_HMAC_DOMAIN_PREFIX);
    mac.update(signing_input.as_bytes());
    mac.verify_slice(provided_sig).is_ok()
}

fn invalid_verdict(error: TokenInvalidReason) -> RequestTokenVerdict {
    RequestTokenVerdict {
        valid: false,
        error: Some(error),
        payload: None,
    }
}

fn validate_payload_bindings(
    payload: RequestTokenPayload,
    expected_version: u8,
    http_ua: &str,
    ip_bucket: Option<&str>,
    expected_tenant_tag: Option<&str>,
    now_unix: i64,
) -> RequestTokenVerdict {
    if payload.v != expected_version
        || payload.iat <= 0
        || payload.exp <= payload.iat
        || payload.exp.saturating_sub(payload.iat) > MAX_TOKEN_TTL_SECS as i64
    {
        return invalid_verdict(TokenInvalidReason::Malformed);
    }
    if now_unix > payload.exp {
        return invalid_verdict(TokenInvalidReason::Expired);
    }
    if payload.iat > now_unix.saturating_add(300) {
        return invalid_verdict(TokenInvalidReason::FutureIssuedAt);
    }

    if let Some(expected_tag) = expected_tenant_tag
        && payload.tenant_tag.as_deref() != Some(expected_tag)
    {
        return invalid_verdict(TokenInvalidReason::TenantMismatch);
    }

    let actual_ua_hash = sha256_prefix16(http_ua.trim());
    if payload.ua_hash != actual_ua_hash {
        return invalid_verdict(TokenInvalidReason::UaMismatch);
    }

    let actual_bucket = ip_bucket
        .map(crate::ip::canonicalize_network_bucket)
        .filter(|s| !s.is_empty());
    match (payload.net_hash.as_deref(), actual_bucket.as_deref()) {
        (Some(expected_net), Some(actual)) => {
            if expected_net != sha256_prefix16(actual) {
                return invalid_verdict(TokenInvalidReason::NetBucketMismatch);
            }
        }
        (None, None) => {}
        (Some(_), None) | (None, Some(_)) => {
            return invalid_verdict(TokenInvalidReason::NetBucketMismatch);
        }
    }

    RequestTokenVerdict {
        valid: true,
        error: None,
        payload: Some(payload),
    }
}

/// Issue an HMAC-SHA256 signed opaque `uh_rt1` browser request token for custom self-hosted
/// verifiers or tests (contains zero embedded detection rules).
#[allow(clippy::too_many_arguments)]
pub fn issue_opaque_hmac_token(
    secret: &[u8],
    fp_hash: &str,
    l3_risk: u8,
    clean_browser_proof: bool,
    http_ua: &str,
    ip_bucket: Option<&str>,
    now_unix: i64,
    ttl_secs: u64,
) -> Result<String, TokenInvalidReason> {
    let trimmed_secret = validate_secret(secret)?;
    if now_unix <= 0 {
        return Err(TokenInvalidReason::Malformed);
    }
    let effective_ttl = if ttl_secs == 0 {
        DEFAULT_TOKEN_TTL_SECS
    } else {
        ttl_secs.clamp(1, MAX_TOKEN_TTL_SECS)
    };
    let ua_hash = sha256_prefix16(http_ua.trim());
    let net_hash = ip_bucket
        .map(crate::ip::canonicalize_network_bucket)
        .filter(|s| !s.is_empty())
        .map(|s| sha256_prefix16(&s));
    let exp = now_unix.saturating_add(i64::try_from(effective_ttl).unwrap_or(i64::MAX));
    let payload = RequestTokenPayload {
        v: 1,
        iat: now_unix,
        exp,
        fp_hash: fp_hash.trim().chars().take(32).collect(),
        l3_risk,
        ua_hash,
        net_hash,
        clean_browser_proof,
        has_min_fields: true,
        tenant_tag: None,
    };
    let payload_json = serde_json::to_vec(&payload).expect("RequestTokenPayload is serializable");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let signing_input = format!("{BROWSER_TOKEN_PREFIX}.{payload_b64}");
    let mac_bytes = compute_token_mac(trimmed_secret, &signing_input);
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac_bytes);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verify an HMAC-SHA256 signed `uh_rt1` request token using constant-time MAC verification.
pub fn verify_request_token(
    secret: &[u8],
    token: &str,
    http_ua: &str,
    ip_bucket: Option<&str>,
    now_unix: i64,
) -> RequestTokenVerdict {
    let trimmed_secret = match validate_secret(secret) {
        Ok(s) => s,
        Err(reason) => return invalid_verdict(reason),
    };
    if now_unix <= 0 {
        return invalid_verdict(TokenInvalidReason::Expired);
    }

    let trimmed = token.trim();
    let mut parts = trimmed.split('.');
    let (Some(prefix), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return invalid_verdict(TokenInvalidReason::Malformed);
    };
    if prefix != BROWSER_TOKEN_PREFIX || payload_b64.is_empty() || sig_b64.is_empty() {
        return invalid_verdict(TokenInvalidReason::Malformed);
    }

    let Ok(provided_sig) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return invalid_verdict(TokenInvalidReason::InvalidSignature);
    };
    let signing_input = format!("{prefix}.{payload_b64}");
    if !verify_token_mac(trimmed_secret, &signing_input, &provided_sig) {
        return invalid_verdict(TokenInvalidReason::InvalidSignature);
    }

    let Ok(payload_bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return invalid_verdict(TokenInvalidReason::Malformed);
    };
    let Ok(payload) = serde_json::from_slice::<RequestTokenPayload>(&payload_bytes) else {
        return invalid_verdict(TokenInvalidReason::Malformed);
    };
    validate_payload_bindings(payload, 1, http_ua, ip_bucket, None, now_unix)
}

/// Verify an Ed25519-signed opaque `uh_rt2` Cloud browser token against one or more pinned
/// Ed25519 public keys. Never panics on malformed, truncated, or tampered inputs.
pub fn verify_cloud_browser_token(
    public_keys: &[[u8; 32]],
    token: &str,
    http_ua: &str,
    ip_bucket: Option<&str>,
    now_unix: i64,
) -> RequestTokenVerdict {
    verify_cloud_browser_token_for_tenant(public_keys, token, http_ua, ip_bucket, None, now_unix)
}

/// Verify an Ed25519-signed opaque `uh_rt2` Cloud browser token against one or more pinned
/// Ed25519 public keys and an optional bound `tenant_tag` (fails closed with
/// [`TokenInvalidReason::TenantMismatch`] when `expected_tenant_tag` is `Some` and the token
/// omits or mismatches the tenant tag).
pub fn verify_cloud_browser_token_for_tenant(
    public_keys: &[[u8; 32]],
    token: &str,
    http_ua: &str,
    ip_bucket: Option<&str>,
    expected_tenant_tag: Option<&str>,
    now_unix: i64,
) -> RequestTokenVerdict {
    if public_keys.is_empty() {
        return invalid_verdict(TokenInvalidReason::InvalidSignature);
    }
    if now_unix <= 0 {
        return invalid_verdict(TokenInvalidReason::Expired);
    }

    let trimmed = token.trim();
    let mut parts = trimmed.split('.');
    let (Some(prefix), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return invalid_verdict(TokenInvalidReason::Malformed);
    };
    if prefix != BROWSER_TOKEN_V2_PREFIX || payload_b64.is_empty() || sig_b64.is_empty() {
        return invalid_verdict(TokenInvalidReason::Malformed);
    }

    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(sig_b64) else {
        return invalid_verdict(TokenInvalidReason::InvalidSignature);
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return invalid_verdict(TokenInvalidReason::InvalidSignature);
    };
    let signature = Signature::from_bytes(&sig_arr);

    let signing_input = format!("{prefix}.{payload_b64}");
    let mut msg = Vec::with_capacity(TOKEN_ED25519_DOMAIN_PREFIX.len() + signing_input.len());
    msg.extend_from_slice(TOKEN_ED25519_DOMAIN_PREFIX);
    msg.extend_from_slice(signing_input.as_bytes());

    let verified = public_keys.iter().any(|pk_bytes| {
        VerifyingKey::from_bytes(pk_bytes)
            .ok()
            .is_some_and(|vk| vk.verify(&msg, &signature).is_ok())
    });
    if !verified {
        return invalid_verdict(TokenInvalidReason::InvalidSignature);
    }

    let Ok(payload_bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return invalid_verdict(TokenInvalidReason::Malformed);
    };
    let Ok(payload) = serde_json::from_slice::<RequestTokenPayload>(&payload_bytes) else {
        return invalid_verdict(TokenInvalidReason::Malformed);
    };
    validate_payload_bindings(
        payload,
        2,
        http_ua,
        ip_bucket,
        expected_tenant_tag,
        now_unix,
    )
}

/// Extract all unique non-empty values for a named cookie from an HTTP `Cookie` header
/// in wire order without panicking.
pub fn extract_cookie_values<'a>(cookie_header: &'a str, cookie_name: &str) -> Vec<&'a str> {
    if cookie_name.is_empty() {
        return Vec::new();
    }
    let mut values: Vec<&'a str> = Vec::new();
    for pair in cookie_header.split(';') {
        let trimmed = pair.trim();
        let Some((name, val)) = trimmed.split_once('=') else {
            continue;
        };
        if name.trim() == cookie_name {
            let cleaned = val.trim().trim_matches('"').trim();
            if !cleaned.is_empty() && !values.contains(&cleaned) {
                values.push(cleaned);
            }
        }
    }
    values
}

/// Extract a named cookie value from an HTTP `Cookie` header without panicking.
pub fn extract_cookie_value<'a>(cookie_header: &'a str, cookie_name: &str) -> Option<&'a str> {
    if cookie_name.is_empty() {
        return None;
    }
    for pair in cookie_header.split(';') {
        let trimmed = pair.trim();
        let Some((name, val)) = trimmed.split_once('=') else {
            continue;
        };
        if name.trim() == cookie_name {
            let cleaned = val.trim().trim_matches('"').trim();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    #[test]
    fn hmac_opaque_token_roundtrips_and_enforces_bindings() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let ua =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15";
        let now = 1_766_000_000;
        let tok = issue_opaque_hmac_token(
            secret,
            "fp1234",
            0,
            true,
            ua,
            Some("198.51.100.0/24"),
            now,
            900,
        )
        .expect("issue hmac token");

        let ok = verify_request_token(secret, &tok, ua, Some("198.51.100.0/24"), now + 10);
        assert!(ok.valid);
        assert!(ok.payload.unwrap().clean_browser_proof);

        let wrong_ua =
            verify_request_token(secret, &tok, "curl/8.5", Some("198.51.100.0/24"), now + 10);
        assert_eq!(wrong_ua.error, Some(TokenInvalidReason::UaMismatch));

        let wrong_net = verify_request_token(secret, &tok, ua, Some("203.0.113.0/24"), now + 10);
        assert_eq!(wrong_net.error, Some(TokenInvalidReason::NetBucketMismatch));

        let expired = verify_request_token(secret, &tok, ua, Some("198.51.100.0/24"), now + 901);
        assert_eq!(expired.error, Some(TokenInvalidReason::Expired));
    }

    #[test]
    fn cloud_ed25519_token_roundtrips_and_rejects_wrong_key() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let other_pk = SigningKey::from_bytes(&[99u8; 32])
            .verifying_key()
            .to_bytes();
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/145.0.0.0 Safari/537.36";
        let now = 1_766_000_000;

        let payload = RequestTokenPayload {
            v: 2,
            iat: now,
            exp: now + 600,
            fp_hash: "abcd1234".to_string(),
            l3_risk: 40,
            ua_hash: sha256_prefix16(ua),
            net_hash: Some(sha256_prefix16("198.51.100.0/24")),
            clean_browser_proof: false,
            has_min_fields: true,
            tenant_tag: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
        };
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{BROWSER_TOKEN_V2_PREFIX}.{payload_b64}");
        let mut msg = Vec::new();
        msg.extend_from_slice(TOKEN_ED25519_DOMAIN_PREFIX);
        msg.extend_from_slice(signing_input.as_bytes());
        let sig = sk.sign(&msg);
        let tok = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let ok = verify_cloud_browser_token(&[pk], &tok, ua, Some("198.51.100.0/24"), now + 30);
        assert!(ok.valid);
        assert_eq!(ok.payload.unwrap().l3_risk, 40);

        let ok_tenant = verify_cloud_browser_token_for_tenant(
            &[pk],
            &tok,
            ua,
            Some("198.51.100.0/24"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            now + 30,
        );
        assert!(ok_tenant.valid);

        let wrong_tenant = verify_cloud_browser_token_for_tenant(
            &[pk],
            &tok,
            ua,
            Some("198.51.100.0/24"),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            now + 30,
        );
        assert!(!wrong_tenant.valid);
        assert_eq!(wrong_tenant.error, Some(TokenInvalidReason::TenantMismatch));

        // Missing tenant_tag on token fails closed when engine expects a bound tenant_tag.
        let untagged_payload = RequestTokenPayload {
            tenant_tag: None,
            ..payload
        };
        let untagged_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&untagged_payload).unwrap());
        let untagged_input = format!("{BROWSER_TOKEN_V2_PREFIX}.{untagged_b64}");
        let mut untagged_msg = Vec::new();
        untagged_msg.extend_from_slice(TOKEN_ED25519_DOMAIN_PREFIX);
        untagged_msg.extend_from_slice(untagged_input.as_bytes());
        let untagged_tok = format!(
            "{untagged_input}.{}",
            URL_SAFE_NO_PAD.encode(sk.sign(&untagged_msg).to_bytes())
        );
        let missing_tenant = verify_cloud_browser_token_for_tenant(
            &[pk],
            &untagged_tok,
            ua,
            Some("198.51.100.0/24"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            now + 30,
        );
        assert!(!missing_tenant.valid);
        assert_eq!(
            missing_tenant.error,
            Some(TokenInvalidReason::TenantMismatch)
        );

        let bad_key =
            verify_cloud_browser_token(&[other_pk], &tok, ua, Some("198.51.100.0/24"), now + 30);
        assert_eq!(bad_key.error, Some(TokenInvalidReason::InvalidSignature));
    }
}

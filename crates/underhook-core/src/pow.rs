use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::browser_token::{extract_cookie_value, extract_cookie_values};

type HmacSha256 = Hmac<Sha256>;

/// Default first-party cookie name carrying the HMAC-signed Proof-of-Work clearance token.
pub const DEFAULT_POW_COOKIE: &str = "__uh_pow";

/// Optional request header carrying the HMAC-signed Proof-of-Work clearance token.
pub const POW_CLEARANCE_HEADER: &str = "x-underhook-pow";

/// Wire version prefix for HMAC-signed Proof-of-Work challenge tokens.
pub const POW_CHALLENGE_PREFIX: &str = "uh_pow1";

/// Wire version prefix for HMAC-signed Proof-of-Work clearance tokens.
pub const POW_CLEARANCE_PREFIX: &str = "uh_clr1";

/// Minimum trimmed secret length in bytes for HMAC-SHA256 PoW challenges and clearances.
pub const MIN_POW_SECRET_BYTES: usize = 16;

/// Minimum supported leading-zero bit difficulty (8 bits = ~256 hashes, for fast deterministic tests).
pub const MIN_POW_DIFFICULTY: u8 = 8;

/// Default leading-zero bit difficulty (~65,536 hashes, ~50-150 ms in a browser Web Worker).
pub const DEFAULT_POW_DIFFICULTY: u8 = 16;

/// Maximum supported leading-zero bit difficulty (22 bits = ~4.2M hashes; caps client CPU work).
pub const MAX_POW_DIFFICULTY: u8 = 22;

/// Default challenge lifetime in seconds when caller passes `0`.
pub const DEFAULT_POW_CHALLENGE_TTL_SECS: u64 = 120;

/// Maximum allowed challenge lifetime in seconds (5 minutes).
pub const MAX_POW_CHALLENGE_TTL_SECS: u64 = 300;

/// Default clearance lifetime in seconds when caller passes `0` (15 minutes).
pub const DEFAULT_POW_CLEARANCE_TTL_SECS: u64 = 900;

/// Maximum allowed clearance lifetime in seconds (1 hour).
pub const MAX_POW_CLEARANCE_TTL_SECS: u64 = 3_600;

const MAX_CLOCK_SKEW_SECS: i64 = 60;
const MIN_SALT_HEX_LEN: usize = 32;
const MAX_SALT_HEX_LEN: usize = 128;

const POW_CHALLENGE_HMAC_DOMAIN: &[u8] = b"underhook:pow-challenge:v1\n";
const POW_CLEARANCE_HMAC_DOMAIN: &[u8] = b"underhook:pow-clearance:v1\n";
const POW_UA_HASH_DOMAIN: &[u8] = b"underhook:pow-ua:v1\n";
const POW_NET_HASH_DOMAIN: &[u8] = b"underhook:pow-net:v1\n";
const POW_CID_HASH_DOMAIN: &[u8] = b"underhook:pow-cid:v1\n";

/// Signed payload inside a `uh_pow1.<payload>.<sig>` challenge token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowChallengePayload {
    pub v: u8,
    /// Deterministic challenge identifier (32 lowercase hex chars) used by callers for single-use replay caches.
    pub cid: String,
    /// Caller-supplied random hex salt (`>= 32` lowercase hex chars).
    pub salt: String,
    /// Required number of leading zero bits in `SHA-256("{salt}:{nonce}")`.
    pub difficulty: u8,
    pub iat: i64,
    pub exp: i64,
    pub ua_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_hash: Option<String>,
}

/// Output of `issue_pow_challenge`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuedPowChallenge {
    pub challenge: String,
    pub cid: String,
    pub salt: String,
    pub difficulty: u8,
    pub expires_at: i64,
}

/// Signed payload inside a `uh_clr1.<payload>.<sig>` clearance token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowClearancePayload {
    pub v: u8,
    pub cid: String,
    pub difficulty: u8,
    pub iat: i64,
    pub exp: i64,
    pub ua_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_hash: Option<String>,
}

/// Output of `verify_pow_solution_and_issue_clearance`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuedPowClearance {
    pub clearance: String,
    pub cid: String,
    pub difficulty: u8,
    pub expires_at: i64,
}

/// Failure reasons returned when issuing or verifying Proof-of-Work tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowError {
    EmptySecret,
    WeakSecret,
    InvalidSalt,
    InvalidDifficulty,
    InvalidTimestamp,
    TtlOutOfRange,
    Malformed,
    UnsupportedVersion,
    BadSignature,
    Expired,
    NotYetValid,
    UaMismatch,
    NetMismatch,
    InsufficientWork,
    DifficultyTooLow,
}

impl PowError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmptySecret => "empty_secret",
            Self::WeakSecret => "weak_secret",
            Self::InvalidSalt => "invalid_salt",
            Self::InvalidDifficulty => "invalid_difficulty",
            Self::InvalidTimestamp => "invalid_timestamp",
            Self::TtlOutOfRange => "ttl_out_of_range",
            Self::Malformed => "malformed",
            Self::UnsupportedVersion => "unsupported_version",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::UaMismatch => "ua_mismatch",
            Self::NetMismatch => "net_mismatch",
            Self::InsufficientWork => "insufficient_work",
            Self::DifficultyTooLow => "difficulty_too_low",
        }
    }
}

/// Verification result for `verify_pow_clearance`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowClearanceVerdict {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<PowError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<PowClearancePayload>,
}

impl PowClearanceVerdict {
    fn invalid(reason: PowError) -> Self {
        Self {
            valid: false,
            reason: Some(reason),
            payload: None,
        }
    }
}

/// Map a request risk score (0..=100) to an adaptive leading-zero bit difficulty.
pub fn difficulty_for_risk(risk_score: u8) -> u8 {
    if risk_score >= 85 {
        20
    } else if risk_score >= 65 {
        18
    } else if risk_score >= 45 {
        16
    } else {
        15
    }
}

/// Count leading zero bits in a 32-byte SHA-256 digest (0..=256).
pub fn count_leading_zero_bits(digest: &[u8; 32]) -> u16 {
    let mut bits: u16 = 0;
    for &byte in digest {
        if byte == 0 {
            bits += 8;
        } else {
            bits += u16::from(byte.leading_zeros() as u8);
            break;
        }
    }
    bits
}

/// Verify whether `SHA-256("{salt}:{nonce}")` has at least `difficulty` leading zero bits.
pub fn verify_pow_hash(salt: &str, nonce: u64, difficulty: u8) -> bool {
    if !(MIN_POW_DIFFICULTY..=MAX_POW_DIFFICULTY).contains(&difficulty) {
        return false;
    }
    if salt.is_empty() || salt.len() > MAX_SALT_HEX_LEN {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.to_string().as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    count_leading_zero_bits(&digest) >= u16::from(difficulty)
}

/// Deterministic Proof-of-Work solver for unit/conformance tests and headless CLI clients.
/// Returns `None` if no valid nonce is found within `max_iterations`.
pub fn solve_pow(salt: &str, difficulty: u8, max_iterations: u64) -> Option<u64> {
    if !(MIN_POW_DIFFICULTY..=MAX_POW_DIFFICULTY).contains(&difficulty) {
        return None;
    }
    (0..max_iterations).find(|&nonce| verify_pow_hash(salt, nonce, difficulty))
}

fn trim_secret_bytes(secret: &[u8]) -> &[u8] {
    let start = secret
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(secret.len());
    let end = secret
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map(|idx| idx + 1)
        .unwrap_or(start);
    &secret[start..end]
}

fn validate_secret(secret: &[u8]) -> Result<&[u8], PowError> {
    let trimmed = trim_secret_bytes(secret);
    if trimmed.is_empty() {
        return Err(PowError::EmptySecret);
    }
    if trimmed.len() < MIN_POW_SECRET_BYTES {
        return Err(PowError::WeakSecret);
    }
    Ok(trimmed)
}

fn normalize_salt_hex(raw: &str) -> Result<String, PowError> {
    let trimmed = raw.trim();
    if trimmed.len() < MIN_SALT_HEX_LEN
        || trimmed.len() > MAX_SALT_HEX_LEN
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(PowError::InvalidSalt);
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn short_domain_hash(domain: &[u8], value: &str, hex_chars: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(value.trim().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(hex_chars);
    for b in digest.iter().take(hex_chars / 2) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn derive_cid(salt_hex: &str, iat: i64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(POW_CID_HASH_DOMAIN);
    hasher.update(salt_hex.as_bytes());
    hasher.update(b":");
    hasher.update(iat.to_string().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for b in digest.iter().take(16) {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn compute_hmac_tag(secret: &[u8], domain: &[u8], payload_b64: &str) -> Result<Vec<u8>, PowError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| PowError::EmptySecret)?;
    mac.update(domain);
    mac.update(payload_b64.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

fn verify_hmac_tag(
    secret: &[u8],
    domain: &[u8],
    payload_b64: &str,
    sig_b64: &str,
) -> Result<(), PowError> {
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| PowError::Malformed)?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| PowError::EmptySecret)?;
    mac.update(domain);
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| PowError::BadSignature)
}

fn resolve_ttl(ttl_secs: u64, default_ttl: u64, max_ttl: u64) -> Result<i64, PowError> {
    let effective = if ttl_secs == 0 { default_ttl } else { ttl_secs };
    if effective > max_ttl {
        return Err(PowError::TtlOutOfRange);
    }
    i64::try_from(effective).map_err(|_| PowError::TtlOutOfRange)
}

fn check_binding(
    expected_ua: &str,
    expected_net: Option<&str>,
    token_ua_hash: &str,
    token_net_hash: Option<&str>,
) -> Result<(), PowError> {
    let computed_ua = short_domain_hash(POW_UA_HASH_DOMAIN, expected_ua, 16);
    if token_ua_hash != computed_ua {
        return Err(PowError::UaMismatch);
    }
    let normalized_net = expected_net
        .map(crate::ip::canonicalize_network_bucket)
        .filter(|s| !s.is_empty());
    match (token_net_hash, normalized_net.as_deref()) {
        (Some(bound), Some(actual)) => {
            if bound != short_domain_hash(POW_NET_HASH_DOMAIN, actual, 16) {
                return Err(PowError::NetMismatch);
            }
        }
        (Some(_), None) | (None, Some(_)) => return Err(PowError::NetMismatch),
        (None, None) => {}
    }
    Ok(())
}

/// Issue a short-lived HMAC-SHA256 signed Proof-of-Work challenge bound to User-Agent and optional network bucket.
pub fn issue_pow_challenge(
    secret: &[u8],
    salt_hex: &str,
    difficulty: u8,
    http_ua: &str,
    ip_bucket: Option<&str>,
    now_unix: i64,
    ttl_secs: u64,
) -> Result<IssuedPowChallenge, PowError> {
    let trimmed_secret = validate_secret(secret)?;
    let salt = normalize_salt_hex(salt_hex)?;
    if !(MIN_POW_DIFFICULTY..=MAX_POW_DIFFICULTY).contains(&difficulty) {
        return Err(PowError::InvalidDifficulty);
    }
    if now_unix <= 0 {
        return Err(PowError::InvalidTimestamp);
    }
    let ttl = resolve_ttl(
        ttl_secs,
        DEFAULT_POW_CHALLENGE_TTL_SECS,
        MAX_POW_CHALLENGE_TTL_SECS,
    )?;
    let exp = now_unix
        .checked_add(ttl)
        .ok_or(PowError::InvalidTimestamp)?;
    let cid = derive_cid(&salt, now_unix);
    let ua_hash = short_domain_hash(POW_UA_HASH_DOMAIN, http_ua, 16);
    let net_hash = ip_bucket
        .map(crate::ip::canonicalize_network_bucket)
        .filter(|s| !s.is_empty())
        .map(|b| short_domain_hash(POW_NET_HASH_DOMAIN, &b, 16));

    let payload = PowChallengePayload {
        v: 1,
        cid: cid.clone(),
        salt: salt.clone(),
        difficulty,
        iat: now_unix,
        exp,
        ua_hash,
        net_hash,
    };
    let payload_json = serde_json::to_vec(&payload).map_err(|_| PowError::Malformed)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let sig_bytes = compute_hmac_tag(trimmed_secret, POW_CHALLENGE_HMAC_DOMAIN, &payload_b64)?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

    Ok(IssuedPowChallenge {
        challenge: format!("{POW_CHALLENGE_PREFIX}.{payload_b64}.{sig_b64}"),
        cid,
        salt,
        difficulty,
        expires_at: exp,
    })
}

/// Verify a signed Proof-of-Work challenge without checking a nonce (useful to inspect `cid` or validate wire structure).
pub fn verify_pow_challenge_token(
    secret: &[u8],
    challenge_token: &str,
    http_ua: &str,
    ip_bucket: Option<&str>,
    now_unix: i64,
) -> Result<PowChallengePayload, PowError> {
    let trimmed_secret = validate_secret(secret)?;
    if now_unix <= 0 {
        return Err(PowError::InvalidTimestamp);
    }
    let mut parts = challenge_token.trim().split('.');
    let (Some(prefix), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(PowError::Malformed);
    };
    if prefix != POW_CHALLENGE_PREFIX {
        return Err(PowError::UnsupportedVersion);
    }
    verify_hmac_tag(
        trimmed_secret,
        POW_CHALLENGE_HMAC_DOMAIN,
        payload_b64,
        sig_b64,
    )?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| PowError::Malformed)?;
    let payload: PowChallengePayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| PowError::Malformed)?;

    if payload.v != 1 {
        return Err(PowError::UnsupportedVersion);
    }
    if !(MIN_POW_DIFFICULTY..=MAX_POW_DIFFICULTY).contains(&payload.difficulty) {
        return Err(PowError::InvalidDifficulty);
    }
    if payload.iat <= 0
        || payload.exp <= payload.iat
        || (payload.exp - payload.iat) > MAX_POW_CHALLENGE_TTL_SECS as i64
    {
        return Err(PowError::TtlOutOfRange);
    }
    if payload.iat > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(PowError::NotYetValid);
    }
    if now_unix >= payload.exp {
        return Err(PowError::Expired);
    }
    let _ = normalize_salt_hex(&payload.salt)?;
    check_binding(
        http_ua,
        ip_bucket,
        &payload.ua_hash,
        payload.net_hash.as_deref(),
    )?;

    Ok(payload)
}

/// Verify a Proof-of-Work challenge + client `nonce`, and mint a short-lived signed clearance token (`uh_clr1.*`).
#[allow(clippy::too_many_arguments)]
pub fn verify_pow_solution_and_issue_clearance(
    secret: &[u8],
    challenge_token: &str,
    nonce: u64,
    http_ua: &str,
    ip_bucket: Option<&str>,
    now_unix: i64,
    clearance_ttl_secs: u64,
) -> Result<IssuedPowClearance, PowError> {
    let trimmed_secret = validate_secret(secret)?;
    let challenge = verify_pow_challenge_token(
        trimmed_secret,
        challenge_token,
        http_ua,
        ip_bucket,
        now_unix,
    )?;
    if !verify_pow_hash(&challenge.salt, nonce, challenge.difficulty) {
        return Err(PowError::InsufficientWork);
    }

    let ttl = resolve_ttl(
        clearance_ttl_secs,
        DEFAULT_POW_CLEARANCE_TTL_SECS,
        MAX_POW_CLEARANCE_TTL_SECS,
    )?;
    let exp = now_unix
        .checked_add(ttl)
        .ok_or(PowError::InvalidTimestamp)?;
    let clearance_payload = PowClearancePayload {
        v: 1,
        cid: challenge.cid.clone(),
        difficulty: challenge.difficulty,
        iat: now_unix,
        exp,
        ua_hash: challenge.ua_hash,
        net_hash: challenge.net_hash,
    };

    let payload_json = serde_json::to_vec(&clearance_payload).map_err(|_| PowError::Malformed)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let sig_bytes = compute_hmac_tag(trimmed_secret, POW_CLEARANCE_HMAC_DOMAIN, &payload_b64)?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

    Ok(IssuedPowClearance {
        clearance: format!("{POW_CLEARANCE_PREFIX}.{payload_b64}.{sig_b64}"),
        cid: clearance_payload.cid,
        difficulty: clearance_payload.difficulty,
        expires_at: exp,
    })
}

/// Verify an HMAC-signed Proof-of-Work clearance token (`uh_clr1.*`) against secret, UA, network bucket, TTL, and `min_difficulty`.
pub fn verify_pow_clearance(
    secret: &[u8],
    clearance_token: &str,
    http_ua: &str,
    ip_bucket: Option<&str>,
    now_unix: i64,
    min_difficulty: u8,
) -> PowClearanceVerdict {
    let trimmed_secret = match validate_secret(secret) {
        Ok(s) => s,
        Err(e) => return PowClearanceVerdict::invalid(e),
    };
    if now_unix <= 0 {
        return PowClearanceVerdict::invalid(PowError::InvalidTimestamp);
    }
    let mut parts = clearance_token.trim().split('.');
    let (Some(prefix), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return PowClearanceVerdict::invalid(PowError::Malformed);
    };
    if prefix != POW_CLEARANCE_PREFIX {
        return PowClearanceVerdict::invalid(PowError::UnsupportedVersion);
    }
    if let Err(e) = verify_hmac_tag(
        trimmed_secret,
        POW_CLEARANCE_HMAC_DOMAIN,
        payload_b64,
        sig_b64,
    ) {
        return PowClearanceVerdict::invalid(e);
    }

    let Ok(payload_bytes) = URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()) else {
        return PowClearanceVerdict::invalid(PowError::Malformed);
    };
    let Ok(payload) = serde_json::from_slice::<PowClearancePayload>(&payload_bytes) else {
        return PowClearanceVerdict::invalid(PowError::Malformed);
    };

    if payload.v != 1 {
        return PowClearanceVerdict::invalid(PowError::UnsupportedVersion);
    }
    if !(MIN_POW_DIFFICULTY..=MAX_POW_DIFFICULTY).contains(&payload.difficulty) {
        return PowClearanceVerdict::invalid(PowError::InvalidDifficulty);
    }
    if payload.iat <= 0
        || payload.exp <= payload.iat
        || (payload.exp - payload.iat) > MAX_POW_CLEARANCE_TTL_SECS as i64
    {
        return PowClearanceVerdict::invalid(PowError::TtlOutOfRange);
    }
    if payload.iat > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return PowClearanceVerdict::invalid(PowError::NotYetValid);
    }
    if now_unix >= payload.exp {
        return PowClearanceVerdict::invalid(PowError::Expired);
    }
    if let Err(e) = check_binding(
        http_ua,
        ip_bucket,
        &payload.ua_hash,
        payload.net_hash.as_deref(),
    ) {
        return PowClearanceVerdict::invalid(e);
    }
    if min_difficulty > 0 && payload.difficulty < min_difficulty {
        return PowClearanceVerdict::invalid(PowError::DifficultyTooLow);
    }

    PowClearanceVerdict {
        valid: true,
        reason: None,
        payload: Some(payload),
    }
}

const MAX_POW_CLEARANCE_CANDIDATES: usize = 16;

/// Extract a PoW clearance token from normalized (lowercase) headers, checking `x-underhook-pow` first,
/// then the configured cookie name (default `__uh_pow`).
pub fn extract_pow_clearance_from_headers<'a>(
    norm_headers: &'a std::collections::HashMap<String, String>,
    cookie_name: Option<&str>,
) -> Option<&'a str> {
    if let Some(hdr) = norm_headers
        .get(POW_CLEARANCE_HEADER)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(hdr);
    }
    let cname = cookie_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_POW_COOKIE);
    norm_headers
        .get("cookie")
        .and_then(|c| extract_cookie_value(c, cname))
}

/// Extract all unique PoW clearance candidates from `x-underhook-pow` and matching `Cookie`
/// entries so a stale subpath/subdomain `__uh_pow` cookie cannot shadow a valid `Path=/`
/// `HttpOnly` clearance cookie. Bounded to `MAX_POW_CLEARANCE_CANDIDATES` (keeping front and
/// back halves on overflow) so verification stays strictly O(1).
pub fn extract_pow_clearances_from_headers<'a>(
    norm_headers: &'a std::collections::HashMap<String, String>,
    cookie_name: Option<&str>,
) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    if let Some(hdr) = norm_headers
        .get(POW_CLEARANCE_HEADER)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push(hdr);
    }
    let cname = cookie_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_POW_COOKIE);
    if let Some(cookie_hdr) = norm_headers.get("cookie") {
        let mut cookie_vals = extract_cookie_values(cookie_hdr, cname);
        if cookie_vals.len() > MAX_POW_CLEARANCE_CANDIDATES {
            let prefix = format!("{POW_CLEARANCE_PREFIX}.");
            cookie_vals.retain(|v| v.starts_with(&prefix));
        }
        if cookie_vals.len() > MAX_POW_CLEARANCE_CANDIDATES {
            let half = MAX_POW_CLEARANCE_CANDIDATES / 2;
            let tail_start = cookie_vals.len() - half;
            let mut bounded = Vec::with_capacity(MAX_POW_CLEARANCE_CANDIDATES);
            bounded.extend_from_slice(&cookie_vals[..half]);
            bounded.extend_from_slice(&cookie_vals[tail_start..]);
            cookie_vals = bounded;
        }
        for val in cookie_vals {
            if !out.contains(&val) {
                out.push(val);
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "pow_tests.rs"]
mod tests;

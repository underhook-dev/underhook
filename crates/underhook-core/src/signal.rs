use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Derive a privacy-safe daily HMAC-SHA256 rate-limit key so raw visitor IPs are
/// never stored in Valkey, Redis, or Cloudflare D1.
pub fn hash_bucket_key(daily_secret: &[u8], namespace: &str, subject: &str, tier: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(daily_secret).expect("HMAC accepts any key length");
    mac.update(b"underhook:bucket:v1\n");
    mac.update(namespace.as_bytes());
    mac.update(b"\n");
    mac.update(subject.as_bytes());
    mac.update(b"\n");
    mac.update(tier.as_bytes());
    let digest = hex_encode(&mac.finalize().into_bytes());
    format!("uh:{}:{}:{}", namespace, &digest[..32], tier)
}

/// Issue a stateless daily HMAC-SHA256 `/browser-signal` proof-of-execution token
/// bound to `(utc_day, network_bucket, user_agent)`.
pub fn issue_browser_signal_token(
    daily_secret: &[u8],
    utc_day: &str,
    network_bucket: &str,
    user_agent: &str,
) -> String {
    let mut mac = HmacSha256::new_from_slice(daily_secret).expect("HMAC accepts any key length");
    mac.update(b"underhook:browser-signal:v1\n");
    mac.update(utc_day.as_bytes());
    mac.update(b"\n");
    mac.update(network_bucket.as_bytes());
    mac.update(b"\n");
    mac.update(user_agent.as_bytes());
    let tag = hex_encode(&mac.finalize().into_bytes());
    format!("uhs1.{}.{}", utc_day, &tag[..32])
}

/// Constant-time verification of a `/browser-signal` token.
pub fn verify_browser_signal_token(
    daily_secret: &[u8],
    expected_utc_day: &str,
    network_bucket: &str,
    user_agent: &str,
    token: &str,
) -> bool {
    let mut parts = token.trim().split('.');
    let (Some("uhs1"), Some(day), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if day != expected_utc_day || sig.len() != 32 {
        return false;
    }
    let expected =
        issue_browser_signal_token(daily_secret, expected_utc_day, network_bucket, user_agent);
    ct_eq(token.trim().as_bytes(), expected.as_bytes())
}

pub const FEED_ENVELOPE_SCHEMA_VERSION_V1: u32 = 1;
pub const FEED_ENVELOPE_SCHEMA_VERSION_V2: u32 = 2;
pub const MAX_SUPPORTED_FEED_SCHEMA_VERSION: u32 = 2;
pub const MAX_FEED_KEYRING_KEYS: usize = 16;
pub const MAX_FEED_KEY_ID_LEN: usize = 64;
const FEED_MAX_FUTURE_SKEW_MS: i64 = 300_000;

fn default_feed_schema_version() -> u32 {
    FEED_ENVELOPE_SCHEMA_VERSION_V1
}

/// Ed25519-signed intelligence feed envelope produced by Underhook Cloud (or self-signed in OSS).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedFeedEnvelope {
    #[serde(default = "default_feed_schema_version")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub version: u32,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub payload_json: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    Expired,
    InvalidPublicKey,
    InvalidSignatureEncoding,
    SignatureMismatch,
    MalformedInput,
    UnsupportedSchemaVersion,
    UnknownKeyId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySelection {
    Exact(usize),
    TryAll,
}

/// Strict ASCII key-ID validation (`[A-Za-z0-9._-]{1,64}`), preventing control/newline injection
/// into canonical v2 signing strings.
pub fn is_valid_key_id_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_FEED_KEY_ID_LEN {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            return false;
        }
        i += 1;
    }
    true
}

pub fn is_valid_key_id(s: &str) -> bool {
    is_valid_key_id_bytes(s.as_bytes())
}

/// Deterministic, collision-resistant key identifier derived from a 32-byte Ed25519 public key.
pub fn derive_feed_key_id(public_key_bytes: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key_bytes);
    format!("uhk_{}", hex_encode(&digest[..8]))
}

/// Pure, crypto-free header check shared across single-key, keyring, gateway, and Kani proofs.
pub fn validate_feed_envelope_header(
    schema_version: u32,
    key_id: Option<&[u8]>,
    issued_at_ms: i64,
    expires_at_ms: i64,
    now_ms: i64,
) -> Result<(), SignatureError> {
    if schema_version == 0 || schema_version > MAX_SUPPORTED_FEED_SCHEMA_VERSION {
        return Err(SignatureError::UnsupportedSchemaVersion);
    }
    if issued_at_ms > expires_at_ms || issued_at_ms > now_ms.saturating_add(FEED_MAX_FUTURE_SKEW_MS)
    {
        return Err(SignatureError::MalformedInput);
    }
    if now_ms > expires_at_ms {
        return Err(SignatureError::Expired);
    }
    match key_id {
        Some(kid) => {
            if !is_valid_key_id_bytes(kid) {
                return Err(SignatureError::MalformedInput);
            }
        }
        None => {
            if schema_version >= FEED_ENVELOPE_SCHEMA_VERSION_V2 {
                return Err(SignatureError::MalformedInput);
            }
        }
    }
    Ok(())
}

/// Pure, crypto-free keyring candidate selector enforcing non-fallback exact `key_id` matching.
pub fn select_keyring_candidate(
    envelope_key_id: Option<&[u8]>,
    keyring_ids: &[&[u8]],
) -> Result<KeySelection, SignatureError> {
    if keyring_ids.is_empty() || keyring_ids.len() > MAX_FEED_KEYRING_KEYS {
        return Err(SignatureError::InvalidPublicKey);
    }
    let mut i = 0;
    while i < keyring_ids.len() {
        let kid = keyring_ids[i];
        if !is_valid_key_id_bytes(kid) {
            return Err(SignatureError::InvalidPublicKey);
        }
        let mut j = i + 1;
        while j < keyring_ids.len() {
            if keyring_ids[j] == kid {
                return Err(SignatureError::InvalidPublicKey);
            }
            j += 1;
        }
        i += 1;
    }
    match envelope_key_id {
        Some(target) => {
            let mut idx = 0;
            while idx < keyring_ids.len() {
                if keyring_ids[idx] == target {
                    return Ok(KeySelection::Exact(idx));
                }
                idx += 1;
            }
            Err(SignatureError::UnknownKeyId)
        }
        None => Ok(KeySelection::TryAll),
    }
}

pub fn build_feed_canonical_string(
    envelope: &SignedFeedEnvelope,
) -> Result<String, SignatureError> {
    match envelope.schema_version {
        FEED_ENVELOPE_SCHEMA_VERSION_V1 => Ok(format!(
            "uh-feed:v{}\n{}\n{}\n{}",
            envelope.version, envelope.issued_at_ms, envelope.expires_at_ms, envelope.payload_json
        )),
        FEED_ENVELOPE_SCHEMA_VERSION_V2 => {
            let kid = envelope
                .key_id
                .as_deref()
                .ok_or(SignatureError::MalformedInput)?;
            if !is_valid_key_id(kid) {
                return Err(SignatureError::MalformedInput);
            }
            Ok(format!(
                "uh-feed:s2\n{kid}\nv{}\n{}\n{}\n{}",
                envelope.version,
                envelope.issued_at_ms,
                envelope.expires_at_ms,
                envelope.payload_json
            ))
        }
        _ => Err(SignatureError::UnsupportedSchemaVersion),
    }
}

fn decode_feed_signature(signature_b64: &str) -> Result<Signature, SignatureError> {
    let sig_bytes = BASE64_STANDARD
        .decode(signature_b64.trim())
        .map_err(|_| SignatureError::InvalidSignatureEncoding)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SignatureError::InvalidSignatureEncoding)?;
    Ok(Signature::from_bytes(&sig_arr))
}

/// Verify an Ed25519-signed feed envelope locally against a single pinned public key.
pub fn verify_signed_feed_envelope(
    envelope: &SignedFeedEnvelope,
    public_key_bytes: &[u8; 32],
    now_ms: i64,
) -> Result<(), SignatureError> {
    validate_feed_envelope_header(
        envelope.schema_version,
        envelope.key_id.as_deref().map(str::as_bytes),
        envelope.issued_at_ms,
        envelope.expires_at_ms,
        now_ms,
    )?;
    let key =
        VerifyingKey::from_bytes(public_key_bytes).map_err(|_| SignatureError::InvalidPublicKey)?;
    let sig = decode_feed_signature(&envelope.signature_b64)?;
    let canonical = build_feed_canonical_string(envelope)?;
    key.verify(canonical.as_bytes(), &sig)
        .map_err(|_| SignatureError::SignatureMismatch)
}

/// Verify an Ed25519-signed feed envelope against a multi-key keyring supporting zero-downtime
/// key rotation. Returns the verified key ID on success.
pub fn verify_signed_feed_envelope_with_keyring(
    envelope: &SignedFeedEnvelope,
    keys: &[(&str, [u8; 32])],
    now_ms: i64,
) -> Result<String, SignatureError> {
    validate_feed_envelope_header(
        envelope.schema_version,
        envelope.key_id.as_deref().map(str::as_bytes),
        envelope.issued_at_ms,
        envelope.expires_at_ms,
        now_ms,
    )?;
    if keys.is_empty() || keys.len() > MAX_FEED_KEYRING_KEYS {
        return Err(SignatureError::InvalidPublicKey);
    }
    let mut parsed: Vec<(&str, VerifyingKey)> = Vec::with_capacity(keys.len());
    for &(kid, ref raw_key) in keys {
        if !is_valid_key_id(kid) {
            return Err(SignatureError::InvalidPublicKey);
        }
        let vk = VerifyingKey::from_bytes(raw_key).map_err(|_| SignatureError::InvalidPublicKey)?;
        parsed.push((kid, vk));
    }
    parsed.sort_by(|a, b| a.0.cmp(b.0));
    let id_slices: Vec<&[u8]> = parsed.iter().map(|(kid, _)| kid.as_bytes()).collect();
    let selection =
        select_keyring_candidate(envelope.key_id.as_deref().map(str::as_bytes), &id_slices)?;
    let sig = decode_feed_signature(&envelope.signature_b64)?;
    let canonical = build_feed_canonical_string(envelope)?;
    match selection {
        KeySelection::Exact(idx) => {
            let (kid, ref vk) = parsed[idx];
            vk.verify(canonical.as_bytes(), &sig)
                .map_err(|_| SignatureError::SignatureMismatch)?;
            Ok(kid.to_string())
        }
        KeySelection::TryAll => {
            for (kid, vk) in &parsed {
                if vk.verify(canonical.as_bytes(), &sig).is_ok() {
                    return Ok((*kid).to_string());
                }
            }
            Err(SignatureError::SignatureMismatch)
        }
    }
}

/// Verified result of an IETF RFC 9421 Web Bot Auth (`Signature-Agent` + `Signature-Input` + `Signature`) check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWebBotAuth {
    pub agent: String,
    pub key_id: String,
    pub created: i64,
    pub expires: Option<i64>,
}

/// Extract a named RFC 8941 structured-field parameter value like `keyid="abc"` or
/// `created=1700000000`, splitting only on unquoted `;` delimiters and unescaping quoted values.
fn extract_sf_param(params: &str, key: &str) -> Option<String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in params.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            ';' => {
                parts.push(&params[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return None;
    }
    parts.push(&params[start..]);

    for part in parts {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix(key)
            && let Some(val) = rest.strip_prefix('=')
        {
            let v = val.trim();
            if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                let mut unescaped = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        let next = chars.next()?;
                        unescaped.push(next);
                    } else {
                        unescaped.push(c);
                    }
                }
                return Some(unescaped);
            }
            return Some(v.to_string());
        }
    }
    None
}

/// Split a structured-field Dictionary (`Signature-Input`) on top-level commas outside quotes/parens.
fn split_sf_dictionary(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut paren_depth = 0u32;
    for (idx, ch) in input.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            ',' if paren_depth == 0 => {
                let slice = input[start..idx].trim();
                if !slice.is_empty() {
                    out.push(slice);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Split a space-delimited RFC 9421 inner-list component string while respecting quoted params.
fn split_sf_components(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                out.push(&input[s..idx]);
            }
        } else {
            if start.is_none() {
                start = Some(idx);
            }
            if ch == '"' {
                in_quotes = true;
            }
        }
    }
    if let Some(s) = start {
        out.push(&input[s..]);
    }
    out
}

/// Find the closing `)` of an RFC 9421 inner list outside quoted strings.
fn find_sf_inner_list_close(rhs_raw: &str) -> Option<usize> {
    if !rhs_raw.starts_with('(') {
        return None;
    }
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in rhs_raw.char_indices().skip(1) {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            ')' => return Some(idx),
            _ => {}
        }
    }
    None
}

/// Parse an RFC 9421 component identifier `"<name>"[;params...]` into `(name, params)`.
fn parse_sf_component_item(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix('"')?;
    let end_quote = rest.find('"')?;
    let name = &rest[..end_quote];
    let params = &rest[end_quote + 1..];
    if name.is_empty() || (!params.is_empty() && !params.starts_with(';')) {
        return None;
    }
    Some((name, params))
}

fn error_rank(err: &SignatureError) -> u8 {
    match err {
        SignatureError::SignatureMismatch => 4,
        SignatureError::Expired => 3,
        SignatureError::InvalidSignatureEncoding => 2,
        SignatureError::MalformedInput
        | SignatureError::UnsupportedSchemaVersion
        | SignatureError::UnknownKeyId => 1,
        SignatureError::InvalidPublicKey => 5,
    }
}

/// Verify an RFC 9421 Web Bot Auth Ed25519 HTTP Message Signature locally.
///
/// Expects:
/// - `Signature-Agent`: e.g. `"https://crawler.example.com"` or `https://crawler.example.com`
/// - `Signature-Input`: e.g. `sig1=("@authority" "signature-agent");created=1700000000;expires=1700000300;keyid="k1";tag="web-bot-auth"`
/// - `Signature`: e.g. `sig1=:<base64>:`
///
/// Supports multi-signature key rotation (iterates all `tag="web-bot-auth"` entries),
/// component parameters (e.g. `"signature-agent";sf`), and RFC 9421 derived components
/// (`@authority`, `@method`, `@path`, `@query`, `@request-target`).
pub fn verify_web_bot_auth<'a, F>(
    get_header: F,
    authority: &str,
    method: &str,
    path: &str,
    public_key_bytes: &[u8; 32],
    now_sec: i64,
) -> Result<VerifiedWebBotAuth, SignatureError>
where
    F: Fn(&str) -> Option<&'a str>,
{
    const MAX_CLOCK_SKEW_SEC: i64 = 300;
    const DEFAULT_MAX_AGE_SEC: i64 = 300;
    const MAX_EXPIRES_LIFETIME_SEC: i64 = 86_400;

    let raw_agent = get_header("signature-agent").ok_or(SignatureError::MalformedInput)?;
    let sig_input = get_header("signature-input").ok_or(SignatureError::MalformedInput)?;
    let sig_header = get_header("signature").ok_or(SignatureError::MalformedInput)?;

    // Support multi-signature `Signature-Input` dictionaries (including dual-key rotation) by
    // collecting all `tag="web-bot-auth"` entries and verifying each against `public_key_bytes`.
    let mut candidates: Vec<(&str, &str, &str, &str)> = Vec::new();
    for entry in split_sf_dictionary(sig_input) {
        let Some((lbl, rhs_raw)) = entry.split_once('=') else {
            continue;
        };
        let lbl = lbl.trim();
        let rhs_raw = rhs_raw.trim();
        let Some(close) = find_sf_inner_list_close(rhs_raw) else {
            continue;
        };
        if lbl.is_empty() || close <= 1 {
            continue;
        }
        let comps = &rhs_raw[1..close];
        let params = &rhs_raw[close + 1..];
        if extract_sf_param(params, "tag").as_deref() == Some("web-bot-auth") {
            candidates.push((lbl, rhs_raw, comps, params));
        }
    }
    if candidates.is_empty() {
        return Err(SignatureError::MalformedInput);
    }

    let key =
        VerifyingKey::from_bytes(public_key_bytes).map_err(|_| SignatureError::InvalidPublicKey)?;
    let authority_norm = authority.trim().to_ascii_lowercase();
    let method_norm = method.trim().to_ascii_uppercase();
    let (path_only, query_only) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let query_norm = match query_only {
        Some(q) => format!("?{q}"),
        None => "?".to_string(),
    };
    let sig_entries: Vec<&str> = split_sf_dictionary(sig_header);

    let mut best_err: Option<SignatureError> = None;
    for (label, rhs, components_str, params_str) in candidates {
        let attempt = (|| -> Result<VerifiedWebBotAuth, SignatureError> {
            let key_id =
                extract_sf_param(params_str, "keyid").ok_or(SignatureError::MalformedInput)?;
            let created: i64 = extract_sf_param(params_str, "created")
                .and_then(|s| s.parse().ok())
                .ok_or(SignatureError::MalformedInput)?;
            let expires: Option<i64> = match extract_sf_param(params_str, "expires") {
                Some(raw) => Some(raw.parse().map_err(|_| SignatureError::MalformedInput)?),
                None => None,
            };
            if created > now_sec.saturating_add(MAX_CLOCK_SKEW_SEC) {
                return Err(SignatureError::MalformedInput);
            }
            match expires {
                Some(exp) => {
                    if exp < created || exp.saturating_sub(created) > MAX_EXPIRES_LIFETIME_SEC {
                        return Err(SignatureError::MalformedInput);
                    }
                    if now_sec > exp {
                        return Err(SignatureError::Expired);
                    }
                }
                None => {
                    if now_sec.saturating_sub(created) > DEFAULT_MAX_AGE_SEC {
                        return Err(SignatureError::Expired);
                    }
                }
            }

            // Parse `label=:<base64>:` from Signature header.
            let expected_prefix = format!("{label}=:");
            let sig_b64 = sig_entries
                .iter()
                .find_map(|entry| entry.strip_prefix(&expected_prefix))
                .and_then(|rest| rest.strip_suffix(':'))
                .ok_or(SignatureError::InvalidSignatureEncoding)?;

            let sig_bytes = BASE64_STANDARD
                .decode(sig_b64.trim())
                .map_err(|_| SignatureError::InvalidSignatureEncoding)?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| SignatureError::InvalidSignatureEncoding)?;
            let sig = Signature::from_bytes(&sig_arr);

            // Build canonical RFC 9421 signature base and require `@authority` + `signature-agent`
            // coverage so signatures cannot be replayed across hosts or paired with forged
            // `Signature-Agent` headers.
            let mut base = String::new();
            let mut covers_authority = false;
            let mut covers_signature_agent = false;
            for raw_comp in split_sf_components(components_str) {
                let (comp_name, comp_params) =
                    parse_sf_component_item(raw_comp).ok_or(SignatureError::MalformedInput)?;
                if comp_name == "@authority" {
                    covers_authority = true;
                } else if comp_name.eq_ignore_ascii_case("signature-agent") {
                    covers_signature_agent = true;
                }
                let value: &str = match comp_name {
                    "@authority" => authority_norm.as_str(),
                    "@method" => method_norm.as_str(),
                    "@path" => path_only,
                    "@query" => query_norm.as_str(),
                    "@request-target" => path,
                    header_name => {
                        let lower = header_name.to_ascii_lowercase();
                        get_header(header_name)
                            .or_else(|| get_header(&lower))
                            .ok_or(SignatureError::MalformedInput)?
                    }
                };
                base.push('"');
                base.push_str(comp_name);
                base.push('"');
                base.push_str(comp_params);
                base.push_str(": ");
                base.push_str(value.trim());
                base.push('\n');
            }
            if !covers_authority || !covers_signature_agent {
                return Err(SignatureError::MalformedInput);
            }
            base.push_str("\"@signature-params\": ");
            base.push_str(rhs);

            key.verify(base.as_bytes(), &sig)
                .map_err(|_| SignatureError::SignatureMismatch)?;

            Ok(VerifiedWebBotAuth {
                agent: raw_agent.trim().trim_matches('"').to_string(),
                key_id,
                created,
                expires,
            })
        })();

        match attempt {
            Ok(verified) => return Ok(verified),
            Err(err) => {
                if best_err
                    .as_ref()
                    .is_none_or(|prev| error_rank(&err) > error_rank(prev))
                {
                    best_err = Some(err);
                }
            }
        }
    }

    Err(best_err.unwrap_or(SignatureError::MalformedInput))
}

//! Stage 4.0 first-party HMAC-signed browser request token (`uh_rt1`) & L3 physics evaluator.

use crate::browser_token::{
    BROWSER_TOKEN_HEADER, BROWSER_TOKEN_PREFIX, BROWSER_TOKEN_V2_PREFIX,
    DEFAULT_BROWSER_TOKEN_COOKIE, L3_RISK_THRESHOLD, MIN_TOKEN_SECRET_BYTES, RequestTokenPayload,
    RequestTokenVerdict, TokenInvalidReason, extract_cookie_values,
    verify_cloud_browser_token_for_tenant, verify_request_token,
};
use crate::classify::EvidenceKind;
use crate::facts::FactSnapshot;
use crate::signals::{SignalBatch, SignalId};

/// Maximum number of unique HMAC-candidate `__uh_rt` cookie tokens verified per request.
/// When more than this many `uh_rt1.` cookies are stuffed into a single `Cookie` header,
/// both the front half and back half are inspected so RFC 6265 §5.4 shortest-path `Path=/`
/// `HttpOnly` cookies at the tail are always verified while keeping CPU strictly O(1).
const MAX_COOKIE_HMAC_CANDIDATES: usize = 32;

pub(crate) fn invalid_reason_rank(err: Option<TokenInvalidReason>) -> u8 {
    match err {
        Some(TokenInvalidReason::Expired) => 1,
        _ => 2,
    }
}

pub(crate) fn pick_stricter_invalid(
    a: Option<Option<TokenInvalidReason>>,
    b: Option<Option<TokenInvalidReason>>,
) -> Option<Option<TokenInvalidReason>> {
    match (a, b) {
        (None, other) | (other, None) => other,
        (Some(ea), Some(eb)) => {
            if invalid_reason_rank(eb) > invalid_reason_rank(ea) {
                Some(eb)
            } else {
                Some(ea)
            }
        }
    }
}

pub(crate) fn is_stricter_low_risk(
    candidate: &RequestTokenPayload,
    current: &RequestTokenPayload,
) -> bool {
    (!candidate.clean_browser_proof && current.clean_browser_proof)
        || (candidate.clean_browser_proof == current.clean_browser_proof
            && candidate.l3_risk > current.l3_risk)
}

#[derive(Default)]
pub(crate) struct VerifiedTokenSummary {
    pub(crate) high: Option<RequestTokenPayload>,
    pub(crate) low: Option<RequestTokenPayload>,
    pub(crate) invalid: Option<Option<TokenInvalidReason>>,
}

impl VerifiedTokenSummary {
    pub(crate) fn record_invalid(&mut self, err: Option<TokenInvalidReason>) {
        self.invalid = pick_stricter_invalid(self.invalid, Some(err));
    }

    pub(crate) fn record_payload(&mut self, payload: RequestTokenPayload) {
        if payload.l3_risk >= L3_RISK_THRESHOLD {
            let replace = self
                .high
                .as_ref()
                .is_none_or(|cur| payload.l3_risk > cur.l3_risk);
            if replace {
                self.high = Some(payload);
            }
        } else {
            let replace = self
                .low
                .as_ref()
                .is_none_or(|cur| is_stricter_low_risk(&payload, cur));
            if replace {
                self.low = Some(payload);
            }
        }
    }
}

pub(crate) fn select_token_verdict(
    header_summary: VerifiedTokenSummary,
    cookie_summary: VerifiedTokenSummary,
) -> (
    Option<RequestTokenPayload>,
    Option<Option<TokenInvalidReason>>,
) {
    let mut selected_valid: Option<RequestTokenPayload> = None;
    let mut selected_invalid: Option<Option<TokenInvalidReason>> = None;

    match (header_summary.high, cookie_summary.high) {
        (Some(hp), Some(cp)) => {
            selected_valid = Some(if cp.l3_risk > hp.l3_risk { cp } else { hp });
            selected_invalid =
                pick_stricter_invalid(header_summary.invalid, cookie_summary.invalid);
        }
        (Some(hp), None) => {
            selected_valid = Some(hp);
            selected_invalid = cookie_summary.invalid;
        }
        (None, Some(cp)) => {
            selected_valid = Some(cp);
            selected_invalid =
                pick_stricter_invalid(header_summary.invalid, cookie_summary.invalid);
        }
        (None, None) => {
            if let Some(h_err) = header_summary.invalid {
                if let Some(cp) = cookie_summary.low {
                    // Preserve valid clean HttpOnly `__uh_rt` cookie even if a background tab
                    // sent an expired `X-Underhook-Token` header; only record an invalid-token
                    // penalty when the header failed for a non-expiry reason (e.g. tampering).
                    selected_valid = Some(cp);
                    if h_err != Some(TokenInvalidReason::Expired) {
                        selected_invalid =
                            pick_stricter_invalid(Some(h_err), cookie_summary.invalid);
                    }
                } else {
                    selected_invalid = pick_stricter_invalid(Some(h_err), cookie_summary.invalid);
                }
            } else if let Some(hp) = header_summary.low {
                selected_valid = Some(match cookie_summary.low {
                    Some(cp) if is_stricter_low_risk(&cp, &hp) => cp,
                    _ => hp,
                });
            } else if let Some(cp) = cookie_summary.low {
                selected_valid = Some(cp);
            } else {
                selected_invalid = cookie_summary.invalid;
            }
        }
    }

    (selected_valid, selected_invalid)
}

fn verify_any_token(
    secret: Option<&str>,
    public_keys: &[[u8; 32]],
    token: &str,
    http_ua: &str,
    ip_bucket: Option<&str>,
    expected_tenant_tag: Option<&str>,
    now_unix: i64,
) -> RequestTokenVerdict {
    let trimmed = token.trim();
    if trimmed.starts_with("uh_rt2.") && !public_keys.is_empty() {
        return verify_cloud_browser_token_for_tenant(
            public_keys,
            trimmed,
            http_ua,
            ip_bucket,
            expected_tenant_tag,
            now_unix,
        );
    }
    if let Some(sec) = secret {
        return verify_request_token(sec.as_bytes(), trimmed, http_ua, ip_bucket, now_unix);
    }
    if !public_keys.is_empty() {
        return verify_cloud_browser_token_for_tenant(
            public_keys,
            trimmed,
            http_ua,
            ip_bucket,
            expected_tenant_tag,
            now_unix,
        );
    }
    RequestTokenVerdict {
        valid: false,
        error: Some(TokenInvalidReason::InvalidSignature),
        payload: None,
    }
}

/// Evaluate first-party `x-underhook-token` header and all `__uh_rt` cookie tokens
/// (`uh_rt2` Ed25519 Cloud tokens and/or `uh_rt1` HMAC tokens).
///
/// Inspects every unique matching cookie value alongside `X-Underhook-Token` so neither a
/// client-supplied header nor a duplicate subpath/subdomain cookie (`document.cookie =
/// "__uh_rt=...; Path=/sub"`, ordered ahead of `Path=/; HttpOnly` by RFC 6265 §5.4) can
/// shadow a higher-risk `HttpOnly` cookie.
pub fn evaluate_l3_browser_token(
    facts: &FactSnapshot,
    browser_token_secret: Option<&str>,
    browser_token_public_keys: &[[u8; 32]],
    browser_token_cookie_name: Option<&str>,
    expected_tenant_tag: Option<&str>,
    batch: &mut SignalBatch,
) {
    let secret = browser_token_secret
        .map(str::trim)
        .filter(|s| s.len() >= MIN_TOKEN_SECRET_BYTES);
    if secret.is_none() && browser_token_public_keys.is_empty() {
        return;
    }

    let cookie_name = browser_token_cookie_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BROWSER_TOKEN_COOKIE);
    let header_token = facts
        .headers
        .get(BROWSER_TOKEN_HEADER)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let cookie_tokens = facts
        .headers
        .get("cookie")
        .map(|hdr| extract_cookie_values(hdr, cookie_name))
        .unwrap_or_default();

    if header_token.is_none() && cookie_tokens.is_empty() {
        return;
    }

    let ip_bucket = facts.network_bucket.as_deref();
    let token_prefix_v1 = format!("{BROWSER_TOKEN_PREFIX}.");
    let token_prefix_v2 = format!("{BROWSER_TOKEN_V2_PREFIX}.");

    let mut header_summary = VerifiedTokenSummary::default();
    if let Some(h_tok) = header_token {
        let verdict = verify_any_token(
            secret,
            browser_token_public_keys,
            h_tok,
            &facts.ua,
            ip_bucket,
            expected_tenant_tag,
            facts.now_unix,
        );
        if verdict.valid {
            if let Some(payload) = verdict.payload {
                header_summary.record_payload(payload);
            }
        } else {
            header_summary.record_invalid(verdict.error);
        }
    }

    let mut cookie_summary = VerifiedTokenSummary::default();
    if let (Some(h_tok), [c_tok]) = (header_token, cookie_tokens.as_slice())
        && h_tok == *c_tok
    {
        cookie_summary.high = header_summary.high.clone();
        cookie_summary.low = header_summary.low.clone();
        cookie_summary.invalid = header_summary.invalid;
    } else if !cookie_tokens.is_empty() {
        let to_verify: Vec<&str> = if cookie_tokens.len() <= MAX_COOKIE_HMAC_CANDIDATES {
            cookie_tokens
        } else {
            let mut prefixed: Vec<&str> = Vec::new();
            let mut saw_non_prefixed = false;
            for tok in cookie_tokens {
                if tok.starts_with(&token_prefix_v1) || tok.starts_with(&token_prefix_v2) {
                    prefixed.push(tok);
                } else {
                    saw_non_prefixed = true;
                }
            }
            if saw_non_prefixed {
                let err = if facts.now_unix <= 0 {
                    Some(TokenInvalidReason::Expired)
                } else {
                    Some(TokenInvalidReason::Malformed)
                };
                cookie_summary.record_invalid(err);
            }
            if prefixed.len() <= MAX_COOKIE_HMAC_CANDIDATES {
                prefixed
            } else {
                cookie_summary.record_invalid(Some(TokenInvalidReason::Malformed));
                let half = MAX_COOKIE_HMAC_CANDIDATES / 2;
                let mut bounded = Vec::with_capacity(MAX_COOKIE_HMAC_CANDIDATES);
                bounded.extend_from_slice(&prefixed[..half]);
                bounded.extend_from_slice(&prefixed[prefixed.len() - half..]);
                bounded
            }
        };

        for c_tok in to_verify {
            let verdict = verify_any_token(
                secret,
                browser_token_public_keys,
                c_tok,
                &facts.ua,
                ip_bucket,
                expected_tenant_tag,
                facts.now_unix,
            );
            if verdict.valid {
                if let Some(payload) = verdict.payload {
                    cookie_summary.record_payload(payload);
                }
            } else {
                cookie_summary.record_invalid(verdict.error);
            }
        }
    }

    let (selected_valid, selected_invalid) = select_token_verdict(header_summary, cookie_summary);

    let browser_only =
        facts.is_browser_ua && !facts.is_scraper_framework && !facts.has_explicit_headless_marker;

    if let Some(payload) = selected_valid {
        if browser_only && payload.clean_browser_proof && payload.l3_risk < L3_RISK_THRESHOLD {
            let sig = SignalId::ValidBrowserToken;
            batch.token_verified_clean = true;
            batch.reasons.push(sig.code().to_string());
            batch.record_evidence(
                sig,
                0,
                format!("fp={} l3_risk={}", payload.fp_hash, payload.l3_risk),
                "verified browser request token".to_string(),
                EvidenceKind::Protective,
            );
        } else if payload.l3_risk >= L3_RISK_THRESHOLD {
            batch.spoofed = true;
            batch.risk = batch.risk.saturating_add(u16::from(payload.l3_risk));
            batch.signal_categories.insert("browser_l3");
            let sig = SignalId::L3BrowserAnomaly;
            batch.reasons.push(sig.code().to_string());
            batch.record_evidence(
                sig,
                i16::from(payload.l3_risk),
                format!("fp={} l3_risk={}", payload.fp_hash, payload.l3_risk),
                "consistent browser runtime integrity".to_string(),
                sig.evidence_kind(),
            );
        } else if browser_only && payload.has_min_fields && payload.l3_risk > 0 {
            let sig = SignalId::ValidBrowserToken;
            batch.record_evidence(
                sig,
                0,
                format!("fp={} l3_risk={}", payload.fp_hash, payload.l3_risk),
                "verified browser request token".to_string(),
                EvidenceKind::Context,
            );
        }
    }

    if let Some(error) = selected_invalid {
        let sig = SignalId::InvalidBrowserToken;
        let err_code = error.map(TokenInvalidReason::as_str).unwrap_or("malformed");
        let delta: i16 = if error == Some(TokenInvalidReason::Expired) {
            5
        } else {
            i16::from(sig.default_weight())
        };
        batch.invalid_token_risk = batch.invalid_token_risk.saturating_add(delta as u16);
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            delta,
            err_code.to_string(),
            "valid HMAC-signed browser request token".to_string(),
            sig.evidence_kind(),
        );
    }
}

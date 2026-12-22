//! Canonical Class 1 cross-layer structural coherence extractor shared by live edges and the Lab.
//!
//! Scores structural protocol contradictions across TLS (JA4), HTTP/2 pseudo-headers,
//! HTTP headers (`Accept-Encoding`), and temporal header-order drift without exact-browser
//! blocklists. Missing transport telemetry leaves its bit unset (exact `0` evidence).

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

use crate::bayesian::{
    CoherenceBits, CoherenceModel, CoherenceScore, FeatureWeight, InteractionWeight,
    evaluate_static_model,
};
use crate::facts::FactSnapshot;
use crate::signals::{SignalBatch, SignalId};

/// Evaluation channel shared between live production (`Stable`) and Lab trials (`Experimental`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalChannel {
    #[default]
    Stable,
    Experimental,
}

// Class 1 structural coherence feature bits (`0..=63`).
pub const BIT_CHROME_HTTPS_NO_BR: u8 = 0;
pub const BIT_JA4_STRUCTURAL_MISMATCH: u8 = 1;
pub const BIT_H2_PSEUDO_ORDER_MISMATCH: u8 = 2;
pub const BIT_WIRE_HEADER_ORDER_DRIFT: u8 = 3;
pub const BIT_MISSING_FETCH_METADATA: u8 = 4;
pub const BIT_INVALID_FETCH_METADATA: u8 = 5;
pub const BIT_CH_PLATFORM_MISMATCH: u8 = 6;
pub const BIT_NON_CHROMIUM_CH: u8 = 7;
pub const BIT_STALE_CHROME: u8 = 8;
pub const BIT_HOSTING_ASN_BROWSER: u8 = 9;
pub const BIT_PROXY_SELLER_ASN: u8 = 10;
pub const BIT_EXPLICIT_HEADLESS_UA: u8 = 11;
pub const BIT_FORGED_UA_TYPO: u8 = 12;

/// Class 1 default Bayesian prior (`-4.0` nats = `~1.8%` base prior).
pub const CLASS1_DEFAULT_PRIOR_Q8: i16 = -1024;
/// Posterior probability threshold (`50.00%` / logit >= 0) to flag cross-layer spoofing.
pub const CLASS1_CHALLENGE_THRESHOLD_BPS: u16 = 5000;
/// Posterior probability threshold (`85.00%`) for high-confidence cross-layer spoofing.
pub const CLASS1_BLOCK_THRESHOLD_BPS: u16 = 8500;

/// Zero-allocation static Class 1 baseline weights.
///
/// Calibration invariant (proved with Kani): every single soft transport quirk (`0..=3`) alone
/// produces a strictly negative logit (`p_bot_bps < 5000`), so a real human with a corporate
/// TLS proxy, stripped `Accept-Encoding`, or single header anomaly is never solo-challenged.
/// Two or more independent cross-layer contradictions sum across the threshold cleanly.
pub const CLASS1_STATIC_WEIGHTS: &[FeatureWeight] = &[
    FeatureWeight {
        bit: BIT_CHROME_HTTPS_NO_BR,
        weight_q8: 512, // +2.00 nats -> solo logit -512 (~11.9%)
    },
    FeatureWeight {
        bit: BIT_JA4_STRUCTURAL_MISMATCH,
        weight_q8: 768, // +3.00 nats -> solo logit -256 (~26.9%)
    },
    FeatureWeight {
        bit: BIT_H2_PSEUDO_ORDER_MISMATCH,
        weight_q8: 640, // +2.50 nats -> solo logit -384 (~18.2%)
    },
    FeatureWeight {
        bit: BIT_WIRE_HEADER_ORDER_DRIFT,
        weight_q8: 576, // +2.25 nats -> solo logit -448 (~14.8%)
    },
    FeatureWeight {
        bit: BIT_MISSING_FETCH_METADATA,
        weight_q8: 1152,
    },
    FeatureWeight {
        bit: BIT_INVALID_FETCH_METADATA,
        weight_q8: 1152,
    },
    FeatureWeight {
        bit: BIT_CH_PLATFORM_MISMATCH,
        weight_q8: 1088,
    },
    FeatureWeight {
        bit: BIT_NON_CHROMIUM_CH,
        weight_q8: 1088,
    },
    FeatureWeight {
        bit: BIT_STALE_CHROME,
        weight_q8: 1024,
    },
    FeatureWeight {
        bit: BIT_HOSTING_ASN_BROWSER,
        weight_q8: 1024,
    },
    FeatureWeight {
        bit: BIT_PROXY_SELLER_ASN,
        weight_q8: 1280,
    },
    FeatureWeight {
        bit: BIT_EXPLICIT_HEADLESS_UA,
        weight_q8: 1536,
    },
    FeatureWeight {
        bit: BIT_FORGED_UA_TYPO,
        weight_q8: 1536,
    },
];

/// Pairwise cross-layer interaction bonuses capturing joint protocol impossibilities.
pub const CLASS1_STATIC_INTERACTIONS: &[InteractionWeight] = &[
    // Claiming HTTPS Chrome without Brotli AND non-browser TLS JA4 structure.
    InteractionWeight {
        bit_a: BIT_CHROME_HTTPS_NO_BR,
        bit_b: BIT_JA4_STRUCTURAL_MISMATCH,
        weight_q8: 256,
    },
    // Non-browser TLS JA4 AND non-Chrome H2 pseudo-header order.
    InteractionWeight {
        bit_a: BIT_JA4_STRUCTURAL_MISMATCH,
        bit_b: BIT_H2_PSEUDO_ORDER_MISMATCH,
        weight_q8: 320,
    },
    // Claiming HTTPS Chrome without Brotli AND randomized header wire order.
    InteractionWeight {
        bit_a: BIT_CHROME_HTTPS_NO_BR,
        bit_b: BIT_WIRE_HEADER_ORDER_DRIFT,
        weight_q8: 256,
    },
    // Claiming HTTPS Chrome without Brotli AND non-Chrome H2 pseudo-header order.
    InteractionWeight {
        bit_a: BIT_CHROME_HTTPS_NO_BR,
        bit_b: BIT_H2_PSEUDO_ORDER_MISMATCH,
        weight_q8: 256,
    },
];

/// Materialize the default Class 1 [`CoherenceModel`] (for inspection, testing, or calibration).
pub fn default_class1_model() -> CoherenceModel {
    CoherenceModel {
        model_version: 1,
        prior_q8: CLASS1_DEFAULT_PRIOR_Q8,
        challenge_threshold_bps: CLASS1_CHALLENGE_THRESHOLD_BPS,
        block_threshold_bps: CLASS1_BLOCK_THRESHOLD_BPS,
        shadow_only: false,
        weights: CLASS1_STATIC_WEIGHTS.to_vec(),
        interactions: CLASS1_STATIC_INTERACTIONS.to_vec(),
    }
}

/// Evaluate Class 1 [`CoherenceBits`] using zero-allocation static baseline weights.
#[inline]
pub const fn evaluate_class1_coherence(bits: CoherenceBits) -> CoherenceScore {
    evaluate_static_model(
        bits,
        CLASS1_DEFAULT_PRIOR_Q8,
        CLASS1_CHALLENGE_THRESHOLD_BPS,
        CLASS1_BLOCK_THRESHOLD_BPS,
        CLASS1_STATIC_WEIGHTS,
        CLASS1_STATIC_INTERACTIONS,
    )
}

/// Parsed structural components of the `JA4_a` prefix (`<proto><ver><sni><ciphers><exts><alpn>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedJa4A {
    pub proto: u8,
    pub tls_version: u8, // 13 for TLS 1.3, 12 for TLS 1.2, 0 otherwise
    pub has_sni: bool,
    pub cipher_count: u8,
    pub extension_count: u8,
    pub alpn: [u8; 2],
}

#[inline]
const fn parse_two_digits(a: u8, b: u8) -> Option<u8> {
    if a.is_ascii_digit() && b.is_ascii_digit() {
        Some((a - b'0') * 10 + (b - b'0'))
    } else {
        None
    }
}

/// Parse the 10-byte `JA4_a` header of a standard JA4 string (`t13d1516h2_...`). Zero alloc.
pub fn parse_ja4_a(raw: &str) -> Option<ParsedJa4A> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    let proto = bytes[0];
    if !matches!(proto, b't' | b'q' | b'd') {
        return None;
    }
    let tls_version = parse_two_digits(bytes[1], bytes[2]).unwrap_or(0);
    let has_sni = bytes[3] == b'd';
    if !matches!(bytes[3], b'd' | b'i') {
        return None;
    }
    let cipher_count = parse_two_digits(bytes[4], bytes[5])?;
    let extension_count = parse_two_digits(bytes[6], bytes[7])?;
    Some(ParsedJa4A {
        proto,
        tls_version,
        has_sni,
        cipher_count,
        extension_count,
        alpn: [bytes[8], bytes[9]],
    })
}

/// True when `Accept-Encoding` advertises Brotli (`br`) with a non-zero q-value. Zero alloc.
pub fn accept_encoding_has_brotli(raw: &str) -> bool {
    for part in raw.split(',') {
        let mut segs = part.split(';');
        let coding = segs.next().map(str::trim).unwrap_or("");
        if !coding.eq_ignore_ascii_case("br") {
            continue;
        }
        let mut zero_q = false;
        for param in segs {
            let trimmed = param.trim();
            if let Some(q) = trimmed
                .strip_prefix("q=")
                .or_else(|| trimmed.strip_prefix("Q="))
                && q.trim().bytes().all(|b| b == b'0' || b == b'.')
                && !q.trim().is_empty()
            {
                zero_q = true;
            }
        }
        if !zero_q {
            return true;
        }
    }
    false
}

/// True when a modern HTTPS Chrome request omits `br` from `Accept-Encoding`.
pub fn is_chrome_https_missing_brotli(facts: &FactSnapshot) -> bool {
    if facts.is_plain_http
        || !facts.is_tls_transport
        || facts.is_human_relay
        || facts.is_anonymizer
        || facts.is_android_webview
        || facts.is_samsung_browser
        || facts.is_catalogued_browser_embedding_bot()
    {
        return false;
    }
    let Some(major) = facts.chrome_major else {
        return false;
    };
    if major < 90 || !facts.is_browser_ua {
        return false;
    }
    let Some(ae) = facts
        .accept_encoding
        .as_deref()
        .or_else(|| facts.headers.get("accept-encoding").map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    !accept_encoding_has_brotli(ae)
}

/// True when a trusted `JA4_a` prefix structurally contradicts a claimed modern browser family.
///
/// Modern desktop/mobile Chrome (BoringSSL, `15+` ciphers / `15+` extensions), Firefox (NSS,
/// `17` ciphers / `15` extensions), and Safari (`20` ciphers / `14+` extensions) negotiate `h2`
/// or `h3` over TLS 1.3 with broad browser extension sets. Non-browser TLS stacks (Go stdlib
/// `t13d1312h2`, Python/OpenSSL/libcurl `h1` or narrow `<=14/<=13` extension sets) fail this
/// structural invariant without maintaining any exact-tool hash blocklist.
pub fn is_ja4_structural_browser_mismatch(facts: &FactSnapshot) -> bool {
    if facts.is_human_relay
        || facts.is_anonymizer
        || facts.is_catalogued_browser_embedding_bot()
        || !facts.is_browser_ua
    {
        return false;
    }
    let Some(raw_ja4) = facts.trusted_ja4.as_deref() else {
        return false;
    };
    let Some(parsed) = parse_ja4_a(raw_ja4) else {
        return false;
    };
    let is_modern_chrome = facts.chrome_major.is_some_and(|m| m >= 100);
    let is_modern_browser = is_modern_chrome || facts.claims_firefox_or_safari;
    if !is_modern_browser {
        return false;
    }
    // Real Chrome/Firefox/Safari over QUIC/HTTP3 (`proto == b'q'`, e.g. `q13d0312h3_...`)
    // legitimately offer 3 TLS 1.3 ciphers and 10-13 extensions. Restrict structural narrow
    // TLS checks strictly to TCP TLS (`proto == b't'`).
    if parsed.proto != b't' {
        return false;
    }
    // Narrow non-browser TCP TLS handshake (e.g. Go crypto/tls 13/12, tiny OpenSSL/reqwest stacks).
    let narrow_non_browser = parsed.cipher_count <= 14 && parsed.extension_count <= 13;
    // Modern Chrome/Firefox/Safari over TCP TLS ALPN `h1` with narrow handshake.
    let h1_narrow = parsed.alpn == *b"h1" && parsed.extension_count <= 14;
    narrow_non_browser || h1_narrow
}

/// True when trusted HTTP/2 pseudo-header order disagrees with claimed modern Chrome (`m,a,s,p`).
pub fn is_h2_pseudo_order_mismatch(facts: &FactSnapshot) -> bool {
    if facts.is_human_relay
        || facts.is_anonymizer
        || facts.is_catalogued_browser_embedding_bot()
        || !facts.is_browser_ua
    {
        return false;
    }
    let Some(major) = facts.chrome_major else {
        return false;
    };
    if major < 90 {
        return false;
    }
    let Some(order) = facts
        .trusted_h2_pseudo_order
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    !order.eq_ignore_ascii_case("m,a,s,p")
}

/// Extract canonical Class 1 [`CoherenceBits`] from a normalized [`FactSnapshot`].
pub fn extract_class1_coherence_bits(facts: &FactSnapshot) -> CoherenceBits {
    let mut bits = CoherenceBits::EMPTY;
    if is_chrome_https_missing_brotli(facts) {
        bits.set(BIT_CHROME_HTTPS_NO_BR);
    }
    if is_ja4_structural_browser_mismatch(facts) {
        bits.set(BIT_JA4_STRUCTURAL_MISMATCH);
    }
    if is_h2_pseudo_order_mismatch(facts) {
        bits.set(BIT_H2_PSEUDO_ORDER_MISMATCH);
    }
    if facts.wire_header_order_drift
        && facts.is_browser_ua
        && !facts.is_human_relay
        && !facts.is_anonymizer
        && !facts.is_catalogued_browser_embedding_bot()
    {
        bits.set(BIT_WIRE_HEADER_ORDER_DRIFT);
    }
    bits
}

/// Evaluate Class 1 cross-layer coherence signals and fold them into [`SignalBatch`].
///
/// Any single soft transport quirk alone logs supporting context without elevating `batch.spoofed`;
/// once the Bayesian posterior crosses `CLASS1_CHALLENGE_THRESHOLD_BPS` (2+ corroborating
/// cross-layer contradictions), the client is elevated to `SpoofedBrowser` with calibrated risk.
pub fn evaluate_coherence_signals(facts: &FactSnapshot, batch: &mut SignalBatch) -> CoherenceScore {
    let mut bits = extract_class1_coherence_bits(facts);
    for &sig in &batch.signals {
        match sig {
            SignalId::MissingFetchMetadata => bits.set(BIT_MISSING_FETCH_METADATA),
            SignalId::InvalidFetchMetadata => bits.set(BIT_INVALID_FETCH_METADATA),
            SignalId::ClientHintsPlatformMismatch => bits.set(BIT_CH_PLATFORM_MISMATCH),
            SignalId::NonChromiumClientHints => bits.set(BIT_NON_CHROMIUM_CH),
            SignalId::StaleChromeMajor => bits.set(BIT_STALE_CHROME),
            SignalId::HostingAsnBrowserUa
            | SignalId::CloudBrowserUnverified
            | SignalId::DatacenterIpBrowserUa => bits.set(BIT_HOSTING_ASN_BROWSER),
            SignalId::ProxySellerAsn => bits.set(BIT_PROXY_SELLER_ASN),
            SignalId::ExplicitHeadlessUa => bits.set(BIT_EXPLICIT_HEADLESS_UA),
            SignalId::ForgedBrowserUaTypo => bits.set(BIT_FORGED_UA_TYPO),
            _ => {}
        }
    }

    let score = evaluate_class1_coherence(bits);
    let new_transport_bits = bits.0
        & ((1u128 << BIT_CHROME_HTTPS_NO_BR)
            | (1u128 << BIT_JA4_STRUCTURAL_MISMATCH)
            | (1u128 << BIT_H2_PSEUDO_ORDER_MISMATCH)
            | (1u128 << BIT_WIRE_HEADER_ORDER_DRIFT));
    if new_transport_bits == 0 {
        return score;
    }

    let record_bit = |batch: &mut SignalBatch, sig: SignalId, observed: String, expected: &str| {
        let w = sig.default_weight();
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(w),
            observed,
            expected.to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    };

    if bits.has(BIT_CHROME_HTTPS_NO_BR) {
        let obs = facts
            .accept_encoding
            .as_deref()
            .or_else(|| facts.headers.get("accept-encoding").map(String::as_str))
            .unwrap_or("missing")
            .chars()
            .take(64)
            .collect();
        record_bit(
            batch,
            SignalId::ChromeHttpsNoBrotli,
            obs,
            "Accept-Encoding including br on HTTPS Chrome",
        );
    }
    if bits.has(BIT_JA4_STRUCTURAL_MISMATCH) {
        let obs = facts
            .trusted_ja4
            .as_deref()
            .unwrap_or("unverified")
            .chars()
            .take(40)
            .collect();
        record_bit(
            batch,
            SignalId::Ja4StructuralMismatch,
            obs,
            "browser-coherent TLS ClientHello structure",
        );
    }
    if bits.has(BIT_H2_PSEUDO_ORDER_MISMATCH) {
        let obs = facts
            .trusted_h2_pseudo_order
            .as_deref()
            .unwrap_or("unknown")
            .chars()
            .take(24)
            .collect();
        record_bit(
            batch,
            SignalId::H2PseudoOrderMismatch,
            obs,
            "Chrome HTTP/2 pseudo-header order m,a,s,p",
        );
    }
    if bits.has(BIT_WIRE_HEADER_ORDER_DRIFT) {
        record_bit(
            batch,
            SignalId::WireHeaderOrderDrift,
            "mutating wire header order across repeated requests".to_string(),
            "deterministic browser header serialization",
        );
    }

    // Fuse calibrated Bayesian risk only when the posterior actually crosses challenge threshold
    // AND transport contradictions genuinely confirm spoofing (2+ transport contradictions, or
    // strong TLS/H2/wire contradiction paired with another risk signal). A hosting/stale browser
    // with ONLY `chrome_https_no_brotli` stays in its native `HostingScraper`/`StaleBrowser` flow
    // so the L3 interstitial can cleanly verify real VPN humans while blocking headless bots.
    let strong_transport = bits.has(BIT_JA4_STRUCTURAL_MISMATCH)
        || bits.has(BIT_H2_PSEUDO_ORDER_MISMATCH)
        || bits.has(BIT_WIRE_HEADER_ORDER_DRIFT);
    let promotes_to_spoofed =
        score.exceeds_challenge && (new_transport_bits.count_ones() >= 2 || strong_transport);
    if promotes_to_spoofed {
        batch.spoofed = true;
        batch.risk = batch.risk.max(u16::from(score.risk_score).max(55));
    } else {
        batch.risk = batch.risk.max(u16::from(score.risk_score).min(20));
    }

    score
}

/// Bounded in-memory temporal sketch detecting randomized HTTP header serialization per
/// `(network_bucket, ua_hash, route_class)` with zero PII retention and O(1) lookup.
///
/// Requires `>= 2` distinct structural drift transitions (3+ distinct structural order hashes)
/// before reporting drift so two legitimate users behind one `/24` NAT or a single header
/// variation never permanently latch drift, and decays back to clean on sustained stable traffic.
#[derive(Debug, Clone, Copy)]
struct HeaderOrderSlot {
    client_key: u64,
    last_hash: u64,
    seen_hashes: [u64; 2],
    seen_len: u8,
    drift_transitions: u8,
    stable_streak: u8,
}

impl HeaderOrderSlot {
    #[inline]
    const fn is_drifting(&self) -> bool {
        self.drift_transitions >= DRIFT_TRANSITION_THRESHOLD
    }
}

#[derive(Debug, Default)]
pub struct HeaderOrderSketch {
    max_entries: usize,
    entries: std::collections::HashMap<u64, HeaderOrderSlot>,
    drifting_clients: std::collections::HashMap<u64, u32>,
    order: VecDeque<u64>,
}

const DEFAULT_HEADER_SKETCH_CAPACITY: usize = 1024;
const DRIFT_TRANSITION_THRESHOLD: u8 = 2;
const MAX_DRIFT_TRANSITIONS: u8 = 6;
const STABLE_STREAK_DECAY_STEPS: u8 = 4;

#[inline]
fn fnv1a_64(parts: &[&[u8]]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in *part {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

impl HeaderOrderSketch {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(64),
            entries: std::collections::HashMap::new(),
            drifting_clients: std::collections::HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_HEADER_SKETCH_CAPACITY)
    }

    fn bump_drifting_client(&mut self, client_key: u64) {
        *self.drifting_clients.entry(client_key).or_insert(0) += 1;
    }

    fn drop_drifting_client(&mut self, client_key: u64) {
        if let Some(count) = self.drifting_clients.get_mut(&client_key) {
            if *count <= 1 {
                self.drifting_clients.remove(&client_key);
            } else {
                *count -= 1;
            }
        }
    }

    /// Return `true` iff any active `(method, tier)` slot for `(network_bucket, ua)` is currently
    /// exhibiting sustained structural wire header-order drift. O(1) lookup, zero PII.
    pub fn client_has_drift(&self, network_bucket: &str, ua: &str) -> bool {
        if network_bucket.is_empty() || ua.is_empty() {
            return false;
        }
        let client_key = fnv1a_64(&[network_bucket.as_bytes(), ua.as_bytes()]);
        self.drifting_clients.get(&client_key).copied().unwrap_or(0) > 0
    }

    /// Observe `(network_bucket, ua, method, tier, wire_header_order_hash)` and return `true`
    /// iff this client cohort has exhibited `>= 2` distinct structural wire header-order
    /// transitions (`3+` distinct structural hashes) in the current rolling window.
    pub fn observe_and_detect_drift(
        &mut self,
        network_bucket: &str,
        ua: &str,
        method: &str,
        tier: &str,
        wire_order_hash: &str,
    ) -> bool {
        if network_bucket.is_empty() || ua.is_empty() || wire_order_hash.is_empty() {
            return false;
        }
        let client_key = fnv1a_64(&[network_bucket.as_bytes(), ua.as_bytes()]);
        let key = fnv1a_64(&[
            network_bucket.as_bytes(),
            ua.as_bytes(),
            method.as_bytes(),
            tier.as_bytes(),
        ]);
        let val_hash = fnv1a_64(&[wire_order_hash.as_bytes()]);
        if let Some(slot) = self.entries.get_mut(&key) {
            let was_drifting = slot.is_drifting();
            if val_hash == slot.last_hash {
                slot.stable_streak = slot.stable_streak.saturating_add(1);
                if slot.stable_streak >= STABLE_STREAK_DECAY_STEPS {
                    slot.stable_streak = 0;
                    slot.drift_transitions = slot.drift_transitions.saturating_sub(1);
                    if slot.drift_transitions == 0 {
                        slot.seen_hashes = [val_hash, 0];
                        slot.seen_len = 1;
                    }
                }
            } else {
                slot.stable_streak = 0;
                slot.last_hash = val_hash;
                let already_seen = (slot.seen_len >= 1 && slot.seen_hashes[0] == val_hash)
                    || (slot.seen_len >= 2 && slot.seen_hashes[1] == val_hash);
                if !already_seen {
                    slot.drift_transitions = slot
                        .drift_transitions
                        .saturating_add(1)
                        .min(MAX_DRIFT_TRANSITIONS);
                    if slot.seen_len == 0 {
                        slot.seen_hashes = [val_hash, 0];
                        slot.seen_len = 1;
                    } else if slot.seen_len == 1 {
                        slot.seen_hashes[1] = val_hash;
                        slot.seen_len = 2;
                    } else {
                        slot.seen_hashes = [slot.seen_hashes[1], val_hash];
                    }
                }
            }
            let now_drifting = slot.is_drifting();
            let ck = slot.client_key;
            if !was_drifting && now_drifting {
                self.bump_drifting_client(ck);
            } else if was_drifting && !now_drifting {
                self.drop_drifting_client(ck);
            }
            return now_drifting;
        }
        if self.entries.len() >= self.max_entries
            && let Some(old) = self.order.pop_front()
            && let Some(evicted) = self.entries.remove(&old)
            && evicted.is_drifting()
        {
            self.drop_drifting_client(evicted.client_key);
        }
        self.entries.insert(
            key,
            HeaderOrderSlot {
                client_key,
                last_hash: val_hash,
                seen_hashes: [val_hash, 0],
                seen_len: 1,
                drift_transitions: 0,
                stable_streak: 0,
            },
        );
        self.order.push_back(key);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_browser_and_non_browser_ja4_prefixes() {
        let chrome = parse_ja4_a("t13d1516h2_8daaf6152771_e5627efa2ab1").unwrap();
        assert_eq!(chrome.proto, b't');
        assert_eq!(chrome.tls_version, 13);
        assert!(chrome.has_sni);
        assert_eq!(chrome.cipher_count, 15);
        assert_eq!(chrome.extension_count, 16);
        assert_eq!(chrome.alpn, *b"h2");

        let go_tls = parse_ja4_a("t13d1312h2_f57a46bbacb6_f50d94e863eb").unwrap();
        assert_eq!(go_tls.cipher_count, 13);
        assert_eq!(go_tls.extension_count, 12);
    }

    #[test]
    fn accept_encoding_brotli_check_handles_q_zero() {
        assert!(accept_encoding_has_brotli("gzip, deflate, br, zstd"));
        assert!(accept_encoding_has_brotli("br;q=1.0, gzip;q=0.8"));
        assert!(!accept_encoding_has_brotli("gzip"));
        assert!(!accept_encoding_has_brotli("gzip, br;q=0"));
        assert!(!accept_encoding_has_brotli("gzip, br;q=0.000"));
    }

    #[test]
    fn single_soft_quirk_never_exceeds_challenge_but_pair_does() {
        for bit in [
            BIT_CHROME_HTTPS_NO_BR,
            BIT_JA4_STRUCTURAL_MISMATCH,
            BIT_H2_PSEUDO_ORDER_MISMATCH,
            BIT_WIRE_HEADER_ORDER_DRIFT,
        ] {
            let s = evaluate_class1_coherence(CoherenceBits::EMPTY.with(bit));
            assert!(
                !s.exceeds_challenge,
                "single soft bit {bit} must never solo-challenge (got {} bps)",
                s.p_bot_bps
            );
        }

        // Cross-layer pair (Go TLS JA4 + H2 a,m,p,s + gzip-only) crosses block cleanly.
        let combo = CoherenceBits::EMPTY
            .with(BIT_CHROME_HTTPS_NO_BR)
            .with(BIT_JA4_STRUCTURAL_MISMATCH)
            .with(BIT_H2_PSEUDO_ORDER_MISMATCH);
        let score = evaluate_class1_coherence(combo);
        assert!(score.exceeds_challenge);
        assert!(score.exceeds_block);
        assert!(score.p_bot_bps > 9000);
    }

    #[test]
    fn header_order_sketch_detects_randomization_without_flagging_two_hashes_or_latching_forever() {
        let mut sketch = HeaderOrderSketch::new(64);
        assert!(!sketch.observe_and_detect_drift(
            "203.0.113.0/24",
            "Chrome/159",
            "GET",
            "page",
            "aaa111"
        ));
        assert!(!sketch.observe_and_detect_drift(
            "203.0.113.0/24",
            "Chrome/159",
            "GET",
            "page",
            "aaa111"
        ));
        // A second distinct hash (e.g. a sibling user behind the same /24 NAT) must NOT latch drift.
        assert!(!sketch.observe_and_detect_drift(
            "203.0.113.0/24",
            "Chrome/159",
            "GET",
            "page",
            "bbb222"
        ));
        assert!(!sketch.observe_and_detect_drift(
            "203.0.113.0/24",
            "Chrome/159",
            "GET",
            "page",
            "aaa111"
        ));
        assert!(!sketch.client_has_drift("203.0.113.0/24", "Chrome/159"));

        // A third distinct structural order (active header randomization) triggers drift.
        assert!(sketch.observe_and_detect_drift(
            "203.0.113.0/24",
            "Chrome/159",
            "GET",
            "page",
            "ccc333"
        ));
        assert!(sketch.client_has_drift("203.0.113.0/24", "Chrome/159"));

        // Sustained stable requests decay drift back to clean (no permanent /24 poisoning).
        let mut still_drifting = true;
        for _ in 0..8 {
            still_drifting = sketch.observe_and_detect_drift(
                "203.0.113.0/24",
                "Chrome/159",
                "GET",
                "page",
                "ccc333",
            );
        }
        assert!(!still_drifting);
        assert!(!sketch.client_has_drift("203.0.113.0/24", "Chrome/159"));
    }

    #[test]
    fn quic_http3_browsers_never_false_positive_ja4_structural_mismatch() {
        use crate::classify::{ClassifyContext, IntelligenceStore};
        use std::collections::HashMap;

        let store = IntelligenceStore::default();
        let quic_ja4 = "q13d0312h3_55b375c5d22e_0976f57d83b9";
        let browser_uas = [
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15",
        ];
        for ua in browser_uas {
            let mut headers = HashMap::new();
            headers.insert("user-agent".to_string(), ua.to_string());
            headers.insert(
                "accept-encoding".to_string(),
                "gzip, deflate, br, zstd".to_string(),
            );
            let ctx = ClassifyContext {
                headers: &headers,
                ip: Some("198.51.100.10".parse().unwrap()),
                explicit_asn: None,
                require_edge_ray: false,
                trust_edge_headers: true,
                edge_provider: None,
                extra_verified_bot_headers: &[],
                browser_signal_verified: false,
                web_bot_auth_agent: None,
                browser_token_secret: None,
                browser_token_cookie_name: None,
                now_unix: 1_797_000_000,
                intelligence: &store,
                cloud_cidr_source: None,
                is_anonymizer: false,
                explicit_is_plain_http: None,
            };
            let mut facts = FactSnapshot::from_classify_context(
                &ctx,
                "GET",
                "/articles/1",
                "page",
                false,
                1_797_000_000_000,
            );
            facts.trusted_ja4 = Some(quic_ja4.to_string());
            let bits = extract_class1_coherence_bits(&facts);
            assert!(
                !bits.has(BIT_JA4_STRUCTURAL_MISMATCH),
                "QUIC HTTP/3 JA4 must not fire BIT_JA4_STRUCTURAL_MISMATCH for UA: {ua}"
            );
        }

        // Control: narrow TCP TLS Go stack MUST still fire BIT_JA4_STRUCTURAL_MISMATCH.
        let mut headers = HashMap::new();
        headers.insert("user-agent".to_string(), browser_uas[0].to_string());
        let ctx = ClassifyContext {
            headers: &headers,
            ip: Some("198.51.100.10".parse().unwrap()),
            explicit_asn: None,
            require_edge_ray: false,
            trust_edge_headers: true,
            edge_provider: None,
            extra_verified_bot_headers: &[],
            browser_signal_verified: false,
            web_bot_auth_agent: None,
            browser_token_secret: None,
            browser_token_cookie_name: None,
            now_unix: 1_797_000_000,
            intelligence: &store,
            cloud_cidr_source: None,
            is_anonymizer: false,
            explicit_is_plain_http: None,
        };
        let mut facts = FactSnapshot::from_classify_context(
            &ctx,
            "GET",
            "/articles/1",
            "page",
            false,
            1_797_000_000_000,
        );
        facts.trusted_ja4 = Some("t13d1312h2_f57a46bbacb6_f50d94e863eb".to_string());
        let bits = extract_class1_coherence_bits(&facts);
        assert!(bits.has(BIT_JA4_STRUCTURAL_MISMATCH));
    }
}

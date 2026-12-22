//! Fixed-point Q8.8 Bayesian log-odds coherence evaluator.
//!
//! Computes calibrated posterior bot probabilities (`p_bot_bps` in `0..=10000`) from a
//! compact 128-bit feature bitset (`CoherenceBits`) using integer-only arithmetic and a
//! 257-entry sigmoid lookup table. Zero heap allocations, zero floating-point instructions,
//! bit-identical across native x86-64/ARM64 and WebAssembly, and formally verifiable with Kani.

use serde::{Deserialize, Serialize};

/// 128-bit structural contradiction feature vector shared across L1, L2, L2.5, and L3 layers.
/// Bits `0..=63` are reserved for Class 1 protocol invariants; bits `64..=127` are reserved
/// for Class 2 private runtime physics and cross-layer telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CoherenceBits(pub u128);

impl CoherenceBits {
    pub const EMPTY: Self = Self(0);

    #[inline]
    pub const fn bit_mask(bit: u8) -> u128 {
        if bit < 128 { 1u128 << bit } else { 0 }
    }

    #[inline]
    pub const fn set(&mut self, bit: u8) {
        if bit < 128 {
            self.0 |= 1u128 << bit;
        }
    }

    #[inline]
    pub const fn with(self, bit: u8) -> Self {
        if bit < 128 {
            Self(self.0 | (1u128 << bit))
        } else {
            self
        }
    }

    #[inline]
    pub const fn has(self, bit: u8) -> bool {
        bit < 128 && (self.0 & (1u128 << bit)) != 0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn count(self) -> u32 {
        self.0.count_ones()
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Maximum permitted Q8.8 weight per feature or interaction (`+8.0` nats).
pub const MAX_WEIGHT_Q8: i16 = 2048;

/// Minimum permitted Q8.8 prior (`-8.0` nats).
pub const MIN_PRIOR_Q8: i16 = -2048;

/// Maximum number of active feature weights or pairwise interaction entries accepted by validator.
pub const MAX_MODEL_WEIGHTS: usize = 128;
pub const MAX_MODEL_INTERACTIONS: usize = 64;

/// Single feature log-odds weight in Q8.8 fixed-point (`256 == 1.0` nat).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureWeight {
    pub bit: u8,
    pub weight_q8: i16,
}

/// Pairwise cross-layer interaction log-odds bonus applied only when both `bit_a` and `bit_b` fire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionWeight {
    pub bit_a: u8,
    pub bit_b: u8,
    pub weight_q8: i16,
}

/// Compact calibrated Bayesian log-odds model.
///
/// Missing/unobserved telemetry leaves its contradiction bit unset (`0`), contributing exact `0`
/// log-odds so partial-visibility deployments degrade gracefully without penalizing humans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoherenceModel {
    pub model_version: u32,
    pub prior_q8: i16,
    pub challenge_threshold_bps: u16,
    pub block_threshold_bps: u16,
    #[serde(default)]
    pub shadow_only: bool,
    pub weights: Vec<FeatureWeight>,
    #[serde(default)]
    pub interactions: Vec<InteractionWeight>,
}

/// Deterministic output of evaluating a [`CoherenceBits`] vector under a [`CoherenceModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoherenceScore {
    pub logit_q8: i32,
    pub p_bot_bps: u16,
    pub risk_score: u8,
    pub active_bits: CoherenceBits,
    pub exceeds_challenge: bool,
    pub exceeds_block: bool,
}

/// Validation errors for externally supplied or calibrated [`CoherenceModel`] definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelValidationError {
    PriorOutOfRange,
    InvalidThresholds,
    TooManyWeights,
    TooManyInteractions,
    BitOutOfRange,
    NonMonotonicWeight,
    WeightOutOfRange,
    DuplicateBit,
    DegenerateInteraction,
    DuplicateInteraction,
}

/// Precomputed 257-entry sigmoid LUT mapping `logit_q8` in `[-2048, +2048]` (`step = 16`, i.e.,
/// `1/16` nat) to posterior probability in basis points (`0..=10000`). Strictly non-decreasing.
const SIGMOID_LUT_BPS: [u16; 257] = [
    3, 4, 4, 4, 4, 5, 5, 5, 6, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 12, 12, 13, 14, 15, 16, 17, 18,
    19, 21, 22, 23, 25, 26, 28, 30, 32, 34, 36, 38, 41, 43, 46, 49, 52, 56, 59, 63, 67, 71, 76, 81,
    86, 91, 97, 103, 110, 117, 124, 132, 141, 150, 159, 169, 180, 191, 203, 216, 230, 244, 260,
    276, 293, 311, 331, 351, 373, 396, 421, 447, 474, 503, 534, 567, 601, 637, 675, 716, 759, 804,
    851, 901, 953, 1009, 1067, 1128, 1192, 1259, 1330, 1403, 1480, 1561, 1645, 1733, 1824, 1919,
    2018, 2121, 2227, 2337, 2451, 2568, 2689, 2814, 2942, 3074, 3208, 3346, 3486, 3630, 3775, 3923,
    4073, 4225, 4378, 4533, 4688, 4844, 5000, 5156, 5312, 5467, 5622, 5775, 5927, 6077, 6225, 6370,
    6514, 6654, 6792, 6926, 7058, 7186, 7311, 7432, 7549, 7663, 7773, 7879, 7982, 8081, 8176, 8267,
    8355, 8439, 8520, 8597, 8670, 8741, 8808, 8872, 8933, 8991, 9047, 9099, 9149, 9196, 9241, 9284,
    9325, 9363, 9399, 9433, 9466, 9497, 9526, 9553, 9579, 9604, 9627, 9649, 9669, 9689, 9707, 9724,
    9740, 9756, 9770, 9784, 9797, 9809, 9820, 9831, 9841, 9850, 9859, 9868, 9876, 9883, 9890, 9897,
    9903, 9909, 9914, 9919, 9924, 9929, 9933, 9937, 9941, 9944, 9948, 9951, 9954, 9957, 9959, 9962,
    9964, 9966, 9968, 9970, 9972, 9974, 9975, 9977, 9978, 9979, 9981, 9982, 9983, 9984, 9985, 9986,
    9987, 9988, 9988, 9989, 9990, 9990, 9991, 9991, 9992, 9992, 9993, 9993, 9994, 9994, 9994, 9995,
    9995, 9995, 9996, 9996, 9996, 9996, 9997,
];

/// Map a Q8.8 log-odds value to a calibrated probability in basis points (`0..=10000`) using
/// integer linear interpolation over [`SIGMOID_LUT_BPS`]. Strictly monotonic, overflow-free.
#[inline]
pub const fn sigmoid_q8_to_bps(logit_q8: i32) -> u16 {
    if logit_q8 <= -2048 {
        return 0;
    }
    if logit_q8 >= 2048 {
        return 10_000;
    }
    let shifted = (logit_q8 + 2048) as u32; // 0..=4096
    let idx = (shifted >> 4) as usize; // 0..=256
    let rem = shifted & 15; // 0..=15
    if idx >= 256 || rem == 0 {
        return SIGMOID_LUT_BPS[idx];
    }
    let lo = SIGMOID_LUT_BPS[idx] as u32;
    let hi = SIGMOID_LUT_BPS[idx + 1] as u32;
    (lo + (((hi - lo) * rem) >> 4)) as u16
}

/// Validate a [`CoherenceModel`] enforcing monotonic non-negative contradiction weights,
/// bounded ranges, unique feature bits, and ordered thresholds.
pub fn validate_coherence_model(model: &CoherenceModel) -> Result<(), ModelValidationError> {
    if model.prior_q8 < MIN_PRIOR_Q8 || model.prior_q8 > 0 {
        return Err(ModelValidationError::PriorOutOfRange);
    }
    if model.challenge_threshold_bps == 0
        || model.challenge_threshold_bps > model.block_threshold_bps
        || model.block_threshold_bps > 10_000
    {
        return Err(ModelValidationError::InvalidThresholds);
    }
    if model.weights.len() > MAX_MODEL_WEIGHTS {
        return Err(ModelValidationError::TooManyWeights);
    }
    if model.interactions.len() > MAX_MODEL_INTERACTIONS {
        return Err(ModelValidationError::TooManyInteractions);
    }
    let mut seen = CoherenceBits::EMPTY;
    for fw in &model.weights {
        if fw.bit >= 128 {
            return Err(ModelValidationError::BitOutOfRange);
        }
        if fw.weight_q8 < 0 {
            return Err(ModelValidationError::NonMonotonicWeight);
        }
        if fw.weight_q8 > MAX_WEIGHT_Q8 {
            return Err(ModelValidationError::WeightOutOfRange);
        }
        if seen.has(fw.bit) {
            return Err(ModelValidationError::DuplicateBit);
        }
        seen.set(fw.bit);
    }
    for (idx, iw) in model.interactions.iter().enumerate() {
        if iw.bit_a >= 128 || iw.bit_b >= 128 {
            return Err(ModelValidationError::BitOutOfRange);
        }
        if iw.bit_a == iw.bit_b {
            return Err(ModelValidationError::DegenerateInteraction);
        }
        if iw.weight_q8 < 0 {
            return Err(ModelValidationError::NonMonotonicWeight);
        }
        if iw.weight_q8 > MAX_WEIGHT_Q8 {
            return Err(ModelValidationError::WeightOutOfRange);
        }
        let pair = (iw.bit_a.min(iw.bit_b), iw.bit_a.max(iw.bit_b));
        for prev in &model.interactions[..idx] {
            let prev_pair = (prev.bit_a.min(prev.bit_b), prev.bit_a.max(prev.bit_b));
            if pair == prev_pair {
                return Err(ModelValidationError::DuplicateInteraction);
            }
        }
    }
    Ok(())
}

/// Evaluate a [`CoherenceBits`] feature vector against a validated [`CoherenceModel`] in
/// constant-bounded time with zero heap allocations and zero floating-point instructions.
#[inline]
pub fn evaluate_coherence_model(bits: CoherenceBits, model: &CoherenceModel) -> CoherenceScore {
    let mut logit: i32 = i32::from(model.prior_q8);
    if !bits.is_empty() {
        for fw in &model.weights {
            if bits.has(fw.bit) {
                logit = logit.saturating_add(i32::from(fw.weight_q8));
            }
        }
        for iw in &model.interactions {
            if bits.has(iw.bit_a) && bits.has(iw.bit_b) {
                logit = logit.saturating_add(i32::from(iw.weight_q8));
            }
        }
    }
    let p_bot_bps = sigmoid_q8_to_bps(logit);
    let risk_score = if bits.is_empty() {
        0
    } else {
        (p_bot_bps / 100).min(100) as u8
    };
    CoherenceScore {
        logit_q8: logit,
        p_bot_bps,
        risk_score,
        active_bits: bits,
        exceeds_challenge: p_bot_bps >= model.challenge_threshold_bps,
        exceeds_block: p_bot_bps >= model.block_threshold_bps,
    }
}

/// Evaluate a compiled static Class 1 baseline slice without allocating a [`CoherenceModel`].
#[inline]
pub const fn evaluate_static_model(
    bits: CoherenceBits,
    prior_q8: i16,
    challenge_threshold_bps: u16,
    block_threshold_bps: u16,
    weights: &[FeatureWeight],
    interactions: &[InteractionWeight],
) -> CoherenceScore {
    let mut logit: i32 = prior_q8 as i32;
    if bits.0 != 0 {
        let mut i = 0;
        while i < weights.len() {
            let fw = weights[i];
            if bits.has(fw.bit) {
                logit = logit.saturating_add(fw.weight_q8 as i32);
            }
            i += 1;
        }
        let mut j = 0;
        while j < interactions.len() {
            let iw = interactions[j];
            if bits.has(iw.bit_a) && bits.has(iw.bit_b) {
                logit = logit.saturating_add(iw.weight_q8 as i32);
            }
            j += 1;
        }
    }
    let p_bot_bps = sigmoid_q8_to_bps(logit);
    let risk_score = if bits.0 == 0 {
        0
    } else {
        let scaled = p_bot_bps / 100;
        if scaled > 100 { 100 } else { scaled as u8 }
    };
    CoherenceScore {
        logit_q8: logit,
        p_bot_bps,
        risk_score,
        active_bits: bits,
        exceeds_challenge: p_bot_bps >= challenge_threshold_bps,
        exceeds_block: p_bot_bps >= block_threshold_bps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigmoid_lut_is_monotonic_and_centered() {
        assert_eq!(sigmoid_q8_to_bps(-2048), 0);
        assert_eq!(sigmoid_q8_to_bps(0), 5000);
        assert_eq!(sigmoid_q8_to_bps(2048), 10_000);
        let mut prev = 0u16;
        for x in -2050..=2050 {
            let cur = sigmoid_q8_to_bps(x);
            assert!(cur >= prev, "non-monotonic at x={x}: {cur} < {prev}");
            prev = cur;
        }
    }

    #[test]
    fn validator_rejects_negative_weights_and_duplicates() {
        let bad_neg = CoherenceModel {
            model_version: 1,
            prior_q8: -1024,
            challenge_threshold_bps: 5000,
            block_threshold_bps: 8500,
            shadow_only: false,
            weights: vec![FeatureWeight {
                bit: 0,
                weight_q8: -10,
            }],
            interactions: vec![],
        };
        assert_eq!(
            validate_coherence_model(&bad_neg),
            Err(ModelValidationError::NonMonotonicWeight)
        );

        let bad_dup = CoherenceModel {
            weights: vec![
                FeatureWeight {
                    bit: 2,
                    weight_q8: 256,
                },
                FeatureWeight {
                    bit: 2,
                    weight_q8: 128,
                },
            ],
            ..bad_neg
        };
        assert_eq!(
            validate_coherence_model(&bad_dup),
            Err(ModelValidationError::DuplicateBit)
        );

        let bad_dup_interaction = CoherenceModel {
            weights: vec![],
            interactions: vec![
                InteractionWeight {
                    bit_a: 0,
                    bit_b: 1,
                    weight_q8: 256,
                },
                InteractionWeight {
                    bit_a: 0,
                    bit_b: 1,
                    weight_q8: 128,
                },
            ],
            ..bad_dup.clone()
        };
        assert_eq!(
            validate_coherence_model(&bad_dup_interaction),
            Err(ModelValidationError::DuplicateInteraction)
        );

        let bad_sym_interaction = CoherenceModel {
            weights: vec![],
            interactions: vec![
                InteractionWeight {
                    bit_a: 0,
                    bit_b: 1,
                    weight_q8: 256,
                },
                InteractionWeight {
                    bit_a: 1,
                    bit_b: 0,
                    weight_q8: 128,
                },
            ],
            ..bad_dup
        };
        assert_eq!(
            validate_coherence_model(&bad_sym_interaction),
            Err(ModelValidationError::DuplicateInteraction)
        );
    }

    #[test]
    fn missing_bits_contribute_zero_evidence_and_interactions_only_fire_on_pairs() {
        let model = CoherenceModel {
            model_version: 1,
            prior_q8: -1024, // -4.0 nats (~1.8%)
            challenge_threshold_bps: 5000,
            block_threshold_bps: 8500,
            shadow_only: false,
            weights: vec![
                FeatureWeight {
                    bit: 0,
                    weight_q8: 512,
                },
                FeatureWeight {
                    bit: 1,
                    weight_q8: 768,
                },
            ],
            interactions: vec![InteractionWeight {
                bit_a: 0,
                bit_b: 1,
                weight_q8: 256,
            }],
        };
        assert!(validate_coherence_model(&model).is_ok());
        let empty = evaluate_coherence_model(CoherenceBits::EMPTY, &model);
        assert_eq!(empty.risk_score, 0);
        assert!(!empty.exceeds_challenge);

        let single_a = evaluate_coherence_model(CoherenceBits::EMPTY.with(0), &model);
        assert!(!single_a.exceeds_challenge);
        let single_b = evaluate_coherence_model(CoherenceBits::EMPTY.with(1), &model);
        assert!(!single_b.exceeds_challenge);

        let both = evaluate_coherence_model(CoherenceBits::EMPTY.with(0).with(1), &model);
        assert_eq!(both.logit_q8, -1024 + 512 + 768 + 256);
        assert!(both.exceeds_challenge);
        assert!(both.p_bot_bps > 8500);
        assert!(both.exceeds_block);
    }
}

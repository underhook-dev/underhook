use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Single token bucket specification: burst reserve + steady refill rate (tokens/sec).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BucketSpec {
    pub burst: f64,
    pub refill_per_sec: f64,
}

#[inline]
fn sanitize_non_neg_finite(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[inline]
fn clamp_finite_product(a: f64, b: f64) -> f64 {
    let prod = a * b;
    if prod.is_finite() && prod > 0.0 {
        prod
    } else if prod.is_sign_positive() && prod.is_infinite() {
        f64::MAX
    } else {
        0.0
    }
}

impl BucketSpec {
    /// Scale burst and refill rate by `multiplier`, sanitizing non-finite or negative inputs
    /// and clamping non-zero burst to `>= 1.0` so a valid request of cost 1.0 can never become
    /// permanently unservable.
    pub fn scaled(self, multiplier: f64) -> Self {
        let factor = if multiplier.is_finite() && multiplier > 0.0 {
            multiplier
        } else {
            1.0
        };
        let base_burst = sanitize_non_neg_finite(self.burst);
        let base_refill = sanitize_non_neg_finite(self.refill_per_sec);
        let burst = if base_burst > 0.0 {
            clamp_finite_product(base_burst, factor).max(1.0)
        } else {
            0.0
        };
        let refill_per_sec = if base_refill > 0.0 {
            clamp_finite_product(base_refill, factor)
        } else {
            0.0
        };
        Self {
            burst,
            refill_per_sec,
        }
    }

    /// Divide this bucket across `process_share` independent in-memory replicas (`>= 1`),
    /// sanitizing invalid inputs and clamping non-zero burst to `>= 1.0`.
    pub fn scaled_for_process_share(self, process_share: u16) -> Self {
        let share = process_share.max(1);
        self.scaled(1.0 / f64::from(share))
    }

    pub fn tighter_of(a: Self, b: Self) -> Self {
        let a_burst = sanitize_non_neg_finite(a.burst);
        let b_burst = sanitize_non_neg_finite(b.burst);
        let a_refill = sanitize_non_neg_finite(a.refill_per_sec);
        let b_refill = sanitize_non_neg_finite(b.refill_per_sec);
        Self {
            burst: a_burst.min(b_burst),
            refill_per_sec: a_refill.min(b_refill),
        }
    }

    pub fn looser_of(a: Self, b: Self) -> Self {
        let a_burst = sanitize_non_neg_finite(a.burst);
        let b_burst = sanitize_non_neg_finite(b.burst);
        let a_refill = sanitize_non_neg_finite(a.refill_per_sec);
        let b_refill = sanitize_non_neg_finite(b.refill_per_sec);
        Self {
            burst: a_burst.max(b_burst),
            refill_per_sec: a_refill.max(b_refill),
        }
    }
}

/// Dual token bucket: request must fit BOTH the long-window reserve and short per-second cap.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DualBucketSpec {
    pub long: BucketSpec,
    pub short: BucketSpec,
}

impl DualBucketSpec {
    pub const fn new(long_burst: f64, long_rate: f64, short_cap: f64) -> Self {
        Self {
            long: BucketSpec {
                burst: long_burst,
                refill_per_sec: long_rate,
            },
            short: BucketSpec {
                burst: short_cap,
                refill_per_sec: short_cap,
            },
        }
    }

    pub fn scaled(self, multiplier: f64) -> Self {
        Self {
            long: self.long.scaled(multiplier),
            short: self.short.scaled(multiplier),
        }
    }

    pub fn scaled_for_process_share(self, process_share: u16) -> Self {
        Self {
            long: self.long.scaled_for_process_share(process_share),
            short: self.short.scaled_for_process_share(process_share),
        }
    }

    pub fn tighter_of(a: Self, b: Self) -> Self {
        Self {
            long: BucketSpec::tighter_of(a.long, b.long),
            short: BucketSpec::tighter_of(a.short, b.short),
        }
    }

    pub fn looser_of(a: Self, b: Self) -> Self {
        Self {
            long: BucketSpec::looser_of(a.long, b.long),
            short: BucketSpec::looser_of(a.short, b.short),
        }
    }
}

/// Layered allowances for a route tier (exact IP + /24 or /48 network block).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TierAllowance {
    pub per_ip: DualBucketSpec,
    pub per_network: DualBucketSpec,
}

impl TierAllowance {
    pub fn scaled(self, multiplier: f64) -> Self {
        Self {
            per_ip: self.per_ip.scaled(multiplier),
            per_network: self.per_network.scaled(multiplier),
        }
    }

    pub fn scaled_for_process_share(self, process_share: u16) -> Self {
        Self {
            per_ip: self.per_ip.scaled_for_process_share(process_share),
            per_network: self.per_network.scaled_for_process_share(process_share),
        }
    }

    pub fn scaled_for_fanout_and_share(self, fanout_multiplier: f64, process_share: u16) -> Self {
        let share = process_share.max(1);
        let fanout = if fanout_multiplier.is_finite() {
            fanout_multiplier.clamp(0.1, 20.0)
        } else {
            1.0
        };
        self.scaled(fanout / f64::from(share))
    }

    pub fn tighter_of(a: Self, b: Self) -> Self {
        Self {
            per_ip: DualBucketSpec::tighter_of(a.per_ip, b.per_ip),
            per_network: DualBucketSpec::tighter_of(a.per_network, b.per_network),
        }
    }

    pub fn looser_of(a: Self, b: Self) -> Self {
        Self {
            per_ip: DualBucketSpec::looser_of(a.per_ip, b.per_ip),
            per_network: DualBucketSpec::looser_of(a.per_network, b.per_network),
        }
    }
}

/// Canonical rate-limit bucket key specification emitted by `underhook-core`.
///
/// Every SDK wrapper (Rust, TypeScript) and distributed backend (Valkey/Redis, D1)
/// consumes these exact key specs so allowance-profile isolation (e.g. preventing a stale or
/// hosting client on shared CG-NAT `/24` from poisoning human buckets) stays identical everywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketKeySpec {
    pub namespace: String,
    pub subject: String,
    pub tier: String,
    pub allowance_profile: String,
}

impl BucketKeySpec {
    /// Canonical in-process map key matching `DualBucketStore`.
    pub fn in_process_key(&self) -> String {
        if self.namespace == "asn" {
            format!("{}:{}:{}", self.namespace, self.subject, self.tier)
        } else {
            format!(
                "{}:{}:{}:{}",
                self.namespace, self.subject, self.tier, self.allowance_profile
            )
        }
    }

    /// Profile-isolated tier segment for distributed stores (`hash_bucket_key`).
    /// Keeps `"default"` and `"asn"` keys compatible with bare `tier` while isolating
    /// `"spoofed"`, `"hosting"`, and `"verified_crawler"` buckets on shared subnets.
    pub fn isolated_tier(&self) -> String {
        if self.namespace == "asn" || self.allowance_profile == "default" {
            self.tier.clone()
        } else {
            format!("{}:{}", self.tier, self.allowance_profile)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketOutcome {
    pub allowed: bool,
    pub remaining: u64,
    pub retry_after_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct BucketState {
    pub(crate) long_tokens: f64,
    pub(crate) short_tokens: f64,
    pub(crate) last_ms: i64,
    pub(crate) generation: u64,
}

/// Pure single-key dual-bucket transition shared by [`DualBucketStore::check`] and formal proofs.
///
/// Returns `(outcome, next_state)` where `next_state` is `Some` when the store must write back
/// a new/updated entry, or `None` when dry-run (`commit == false`) leaves the entry untouched.
pub(crate) fn evaluate_bucket_step(
    existing: Option<BucketState>,
    spec: DualBucketSpec,
    cost: f64,
    now_ms: i64,
    commit: bool,
    next_generation: u64,
) -> (BucketOutcome, Option<BucketState>) {
    let cost = if cost.is_finite() { cost } else { 1.0 };
    if cost <= 0.0 {
        let burst = if spec.long.burst.is_finite() {
            spec.long.burst.max(0.0)
        } else {
            0.0
        };
        return (
            BucketOutcome {
                allowed: true,
                remaining: burst.floor() as u64,
                retry_after_ms: 0,
            },
            None,
        );
    }

    let long_burst = if spec.long.burst.is_finite() {
        spec.long.burst.max(0.0)
    } else {
        0.0
    };
    let short_burst = if spec.short.burst.is_finite() {
        spec.short.burst.max(0.0)
    } else {
        0.0
    };
    let long_rate = if spec.long.refill_per_sec.is_finite() {
        spec.long.refill_per_sec.max(0.0)
    } else {
        0.0
    };
    let short_rate = if spec.short.refill_per_sec.is_finite() {
        spec.short.refill_per_sec.max(0.0)
    } else {
        0.0
    };

    let (mut long_tokens, mut short_tokens, prev_last_ms) = match existing {
        Some(state) => {
            let elapsed_sec = ((now_ms.saturating_sub(state.last_ms)).max(0) as f64) / 1000.0;
            let lt = (state.long_tokens + elapsed_sec * long_rate).min(long_burst);
            let st = (state.short_tokens + elapsed_sec * short_rate).min(short_burst);
            (lt, st, state.last_ms)
        }
        None => (long_burst, short_burst, now_ms),
    };

    let wait_long_ms = if long_tokens < cost {
        if long_rate <= 0.0 || cost > long_burst {
            60_000
        } else {
            (((cost - long_tokens) / long_rate) * 1000.0)
                .ceil()
                .clamp(1.0, 3_600_000.0) as u64
        }
    } else {
        0
    };
    let wait_short_ms = if short_tokens < cost {
        if short_rate <= 0.0 || cost > short_burst {
            60_000
        } else {
            (((cost - short_tokens) / short_rate) * 1000.0)
                .ceil()
                .clamp(1.0, 3_600_000.0) as u64
        }
    } else {
        0
    };
    let retry_after_ms = wait_long_ms.max(wait_short_ms);
    let allowed = retry_after_ms == 0;

    let updated_state = if commit {
        if allowed {
            long_tokens = (long_tokens - cost).max(0.0);
            short_tokens = (short_tokens - cost).max(0.0);
        }
        // Guard against small backward NTP/async jitter (<= 60s) without allowing a single
        // anomalous future timestamp to freeze bucket refill indefinitely.
        let next_last_ms = if prev_last_ms > now_ms && prev_last_ms.saturating_sub(now_ms) > 60_000
        {
            now_ms
        } else {
            prev_last_ms.max(now_ms)
        };
        Some(BucketState {
            long_tokens,
            short_tokens,
            last_ms: next_last_ms,
            generation: next_generation,
        })
    } else {
        if allowed {
            long_tokens = (long_tokens - cost).max(0.0);
        }
        // Heal anomalous >60s future timestamps even on dry-run (`commit == false`) checks
        // so `UnderhookEngine::protect()`'s dry-run-then-commit path never leaves an IP or
        // network permanently locked out with 429s after a backward NTP/VM clock step.
        if let Some(mut state) = existing
            && prev_last_ms > now_ms
            && prev_last_ms.saturating_sub(now_ms) > 60_000
        {
            state.last_ms = now_ms;
            Some(state)
        } else {
            None
        }
    };

    let outcome = BucketOutcome {
        allowed,
        remaining: if allowed {
            long_tokens.floor().max(0.0) as u64
        } else {
            0
        },
        retry_after_ms,
    };
    (outcome, updated_state)
}

/// Bounded-memory in-process dual token-bucket store with amortized O(1) LRU eviction.
/// Keeps memory strictly capped even under rotating-IP floods.
#[derive(Debug)]
pub struct DualBucketStore {
    max_entries: usize,
    seq: u64,
    entries: HashMap<String, BucketState>,
    lru: VecDeque<(String, u64)>,
}

impl DualBucketStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(64),
            seq: 0,
            entries: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evaluate and (if allowed and `commit == true`) deduct `cost` tokens from both buckets.
    pub fn check(
        &mut self,
        key: &str,
        spec: DualBucketSpec,
        cost: f64,
        now_ms: i64,
        commit: bool,
    ) -> BucketOutcome {
        let existing = self.entries.get(key).copied();
        let next_generation = self.seq.wrapping_add(1);
        let (outcome, updated) =
            evaluate_bucket_step(existing, spec, cost, now_ms, commit, next_generation);
        if let Some(next_state) = updated {
            if commit {
                self.seq = next_generation;
                self.entries.insert(key.to_string(), next_state);
                self.lru.push_back((key.to_string(), next_generation));
                self.evict_if_needed();
            } else if let Some(slot) = self.entries.get_mut(key) {
                slot.last_ms = next_state.last_ms;
            }
        }
        outcome
    }

    fn evict_if_needed(&mut self) {
        while self.entries.len() > self.max_entries {
            let Some((oldest_key, oldest_gen)) = self.lru.pop_front() else {
                break;
            };
            if let Some(state) = self.entries.get(&oldest_key)
                && state.generation == oldest_gen
            {
                self.entries.remove(&oldest_key);
            }
        }
        // Compact stale queue entries if queue grows > 3x active entries.
        if self.lru.len() > self.max_entries.saturating_mul(3) {
            let entries = &self.entries;
            self.lru.retain(|(k, g)| {
                entries
                    .get(k)
                    .map(|state| state.generation == *g)
                    .unwrap_or(false)
            });
        }
    }
}

#[cfg(test)]
mod non_finite_cost_tests {
    use super::*;

    #[test]
    fn non_finite_cost_coerces_to_one_instead_of_bypassing_bucket() {
        let mut store = DualBucketStore::new(16);
        let spec = DualBucketSpec {
            long: BucketSpec {
                burst: 2.0,
                refill_per_sec: 0.0,
            },
            short: BucketSpec {
                burst: 2.0,
                refill_per_sec: 0.0,
            },
        };
        let o1 = store.check("k", spec, f64::NAN, 1_000, true);
        assert!(o1.allowed);
        assert_eq!(o1.remaining, 1);

        let o2 = store.check("k", spec, f64::INFINITY, 1_000, true);
        assert!(o2.allowed);
        assert_eq!(o2.remaining, 0);

        let o3 = store.check("k", spec, f64::NEG_INFINITY, 1_000, true);
        assert!(
            !o3.allowed,
            "third non-finite cost request must exhaust burst=2 bucket instead of bypassing"
        );
    }

    #[test]
    fn kani_regression_bucket_scaling_and_combinators_sanitize_nan_neg_and_overflow() {
        let bad = BucketSpec {
            burst: f64::NAN,
            refill_per_sec: -5.0,
        };
        let s1 = bad.scaled(1.0);
        assert_eq!(s1.burst, 0.0);
        assert_eq!(s1.refill_per_sec, 0.0);

        let s_share1 = bad.scaled_for_process_share(1);
        assert_eq!(s_share1.burst, 0.0);
        assert_eq!(s_share1.refill_per_sec, 0.0);

        let sub_unit = BucketSpec {
            burst: 0.25,
            refill_per_sec: 0.5,
        };
        assert_eq!(sub_unit.scaled(1.0).burst, 1.0);
        assert_eq!(sub_unit.scaled_for_process_share(1).burst, 1.0);

        let huge = BucketSpec {
            burst: f64::MAX,
            refill_per_sec: f64::MAX,
        };
        let scaled_huge = huge.scaled(2.0);
        assert!(scaled_huge.burst.is_finite() && scaled_huge.burst >= 1.0);
        assert!(scaled_huge.refill_per_sec.is_finite() && scaled_huge.refill_per_sec >= 0.0);

        let t = BucketSpec::tighter_of(
            bad,
            BucketSpec {
                burst: f64::INFINITY,
                refill_per_sec: f64::NAN,
            },
        );
        let l = BucketSpec::looser_of(
            bad,
            BucketSpec {
                burst: f64::INFINITY,
                refill_per_sec: f64::NAN,
            },
        );
        assert_eq!(t.burst, 0.0);
        assert_eq!(t.refill_per_sec, 0.0);
        assert_eq!(l.burst, 0.0);
        assert_eq!(l.refill_per_sec, 0.0);
    }
}

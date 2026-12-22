use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use underhook_core::bucket::{DualBucketSpec, DualBucketStore};
use underhook_core::ip::{network_bucket, parse_ip};

use crate::config::AuthShieldConfig;
use crate::proxy::NormalizedHeaders;
use crate::types::{AuthOutcome, AuthShieldVerdict, BlockedScope};

#[derive(Debug, Clone)]
struct FailureEntry {
    count: u32,
    window_start_ms: i64,
}

#[derive(Debug)]
pub struct AuthShieldState {
    failures: HashMap<String, FailureEntry>,
    failure_order: VecDeque<String>,
    key_check_blocks: DualBucketStore,
    key_check_global: DualBucketStore,
}

impl AuthShieldState {
    pub fn new(max_block_entries: usize) -> Self {
        Self {
            failures: HashMap::new(),
            failure_order: VecDeque::new(),
            key_check_blocks: DualBucketStore::new(max_block_entries.max(64)),
            key_check_global: DualBucketStore::new(16),
        }
    }

    pub fn normalize_shield_key(ip: Option<IpAddr>) -> String {
        let Some(ip) = ip else {
            return String::new();
        };
        match ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    v4.to_string()
                } else {
                    network_bucket(ip)
                }
            }
            IpAddr::V4(v4) => v4.to_string(),
        }
    }

    pub fn total_cookie_bytes(raw_headers: &[(String, String)]) -> usize {
        let mut total = 0usize;
        let mut count = 0usize;
        for (k, v) in raw_headers {
            if k.trim().eq_ignore_ascii_case("cookie") {
                if count > 0 {
                    total += 2; // "; " separator when joined
                }
                total += v.len();
                count += 1;
            }
        }
        total
    }

    pub fn is_verified_search_bot_from_headers(
        norm: &NormalizedHeaders,
        allow_proxy: bool,
        extra_verified_bot_headers: &[String],
    ) -> bool {
        if !allow_proxy {
            return false;
        }
        let check_val = |v: &str| {
            let l = v.trim().to_ascii_lowercase();
            l == "search_engine" || l == "search engine crawler" || l == "verified_search"
        };
        if let Some(cat) = norm.map.get("x-verified-bot-category")
            && check_val(cat)
        {
            return true;
        }
        for hdr in extra_verified_bot_headers {
            let lower = hdr.trim().to_ascii_lowercase();
            if let Some(val) = norm.map.get(&lower)
                && check_val(val)
            {
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &mut self,
        cfg: Option<&AuthShieldConfig>,
        process_share: u16,
        raw_headers: &[(String, String)],
        norm: &NormalizedHeaders,
        allow_proxy: bool,
        extra_verified_bot_headers: &[String],
        trusted_ip: Option<IpAddr>,
        now_ms: i64,
        key_check_cost: Option<f64>,
    ) -> AuthShieldVerdict {
        let shield_key = Self::normalize_shield_key(trusted_ip);
        let is_verified_search_bot = Self::is_verified_search_bot_from_headers(
            norm,
            allow_proxy,
            extra_verified_bot_headers,
        );
        let trusted_client_ip = trusted_ip.map(crate::proxy::format_ipv4_or_v6);

        let default_cfg = AuthShieldConfig::default();
        let scfg = cfg.unwrap_or(&default_cfg);
        let max_cookie_bytes = scfg.max_cookie_bytes.max(256);
        let cookie_bytes = Self::total_cookie_bytes(raw_headers);
        if cookie_bytes > max_cookie_bytes {
            return AuthShieldVerdict {
                blocked: true,
                blocked_scope: Some(BlockedScope::CookieOversized),
                cookie_oversized: true,
                retry_after_seconds: 0,
                trusted_client_ip,
                shield_key,
                is_verified_search_bot,
            };
        }

        let window_ms = i64::from(scfg.failure_window_s.max(1)) * 1_000;
        let max_failures = scfg.max_failures.max(1);
        if !shield_key.is_empty()
            && let Some(entry) = self.failures.get(&shield_key).cloned()
        {
            let elapsed = (now_ms - entry.window_start_ms).max(0);
            if elapsed >= window_ms {
                self.failures.remove(&shield_key);
            } else if entry.count >= max_failures {
                let remaining_ms = (window_ms - elapsed).max(1) as u64;
                return AuthShieldVerdict {
                    blocked: true,
                    blocked_scope: Some(BlockedScope::AuthCooldown),
                    cookie_oversized: false,
                    retry_after_seconds: remaining_ms.div_ceil(1000).max(1) as u32,
                    trusted_client_ip,
                    shield_key,
                    is_verified_search_bot,
                };
            }
        }

        // Optional atomic per-block + global PreAuthKeyCheckShield.
        if let Some(cost) = key_check_cost
            && cost.is_finite()
            && cost > 0.0
            && (scfg.key_check_per_block.is_some() || scfg.key_check_global.is_some())
        {
            let share = process_share.max(1);
            let block_key = trusted_ip.map(network_bucket);
            let block_spec = scfg
                .key_check_per_block
                .map(|s| s.scaled_for_process_share(share));
            let global_spec = scfg
                .key_check_global
                .map(|s| s.scaled_for_process_share(share));

            // Dry-run both before committing either.
            if let (Some(bk), Some(bs)) = (block_key.as_deref(), block_spec) {
                let out = self.key_check_blocks.check(bk, bs, cost, now_ms, false);
                if !out.allowed {
                    return AuthShieldVerdict {
                        blocked: true,
                        blocked_scope: Some(BlockedScope::KeyCheckPerBlock),
                        cookie_oversized: false,
                        retry_after_seconds: out.retry_after_ms.div_ceil(1000).max(1) as u32,
                        trusted_client_ip,
                        shield_key,
                        is_verified_search_bot,
                    };
                }
            }
            if let Some(gs) = global_spec {
                let out = self
                    .key_check_global
                    .check("__global__", gs, cost, now_ms, false);
                if !out.allowed {
                    return AuthShieldVerdict {
                        blocked: true,
                        blocked_scope: Some(BlockedScope::KeyCheckGlobal),
                        cookie_oversized: false,
                        retry_after_seconds: out.retry_after_ms.div_ceil(1000).max(1) as u32,
                        trusted_client_ip,
                        shield_key,
                        is_verified_search_bot,
                    };
                }
            }
            // Commit atomically.
            if let (Some(bk), Some(bs)) = (block_key.as_deref(), block_spec) {
                let _ = self.key_check_blocks.check(bk, bs, cost, now_ms, true);
            }
            if let Some(gs) = global_spec {
                let _ = self
                    .key_check_global
                    .check("__global__", gs, cost, now_ms, true);
            }
        }

        AuthShieldVerdict {
            blocked: false,
            blocked_scope: None,
            cookie_oversized: false,
            retry_after_seconds: 0,
            trusted_client_ip,
            shield_key,
            is_verified_search_bot,
        }
    }

    pub fn record_outcome(
        &mut self,
        cfg: Option<&AuthShieldConfig>,
        raw_shield_key: &str,
        outcome: AuthOutcome,
        now_ms: i64,
    ) {
        let trimmed = raw_shield_key.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = if let Some(ip) = parse_ip(trimmed) {
            Self::normalize_shield_key(Some(ip))
        } else {
            trimmed.to_string()
        };
        match outcome {
            AuthOutcome::Success => {
                self.failures.remove(&key);
            }
            AuthOutcome::Failure => {
                let default_cfg = AuthShieldConfig::default();
                let scfg = cfg.unwrap_or(&default_cfg);
                let window_ms = i64::from(scfg.failure_window_s.max(1)) * 1_000;
                let max_entries = scfg.max_entries.max(64);
                let next = match self.failures.get(&key) {
                    Some(prev) if now_ms - prev.window_start_ms < window_ms => FailureEntry {
                        count: prev.count.saturating_add(1),
                        window_start_ms: prev.window_start_ms,
                    },
                    _ => FailureEntry {
                        count: 1,
                        window_start_ms: now_ms,
                    },
                };
                self.failures.insert(key.clone(), next);
                self.failure_order.push_back(key);
                while self.failures.len() > max_entries {
                    if let Some(oldest) = self.failure_order.pop_front() {
                        if let Some(e) = self.failures.get(&oldest)
                            && (now_ms - e.window_start_ms >= window_ms
                                || self.failures.len() > max_entries)
                        {
                            self.failures.remove(&oldest);
                        }
                    } else {
                        break;
                    }
                }
                if self.failure_order.len() > max_entries * 4 {
                    self.failure_order.retain(|k| self.failures.contains_key(k));
                }
            }
        }
    }
}

pub fn default_key_check_per_block() -> DualBucketSpec {
    DualBucketSpec {
        long: underhook_core::bucket::BucketSpec {
            burst: 1200.0,
            refill_per_sec: 1200.0 / 60.0,
        },
        short: underhook_core::bucket::BucketSpec {
            burst: 320.0,
            refill_per_sec: 320.0 / 10.0,
        },
    }
}

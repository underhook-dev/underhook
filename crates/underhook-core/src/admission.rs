use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Canonical concurrency isolation pools separating verified search, browsers, and unverified crawlers.
/// Guarantees scraper floods fail fast with `503 Retry-After` instead of starving real humans or Googlebot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionPool {
    VerifiedSearchPrimary,
    VerifiedSearch,
    VerifiedCrawler,
    VerifiedBrowser,
    UnverifiedBrowser,
    UnverifiedCrawler,
}

impl AdmissionPool {
    pub const COUNT: usize = 6;
    pub const ALL: [Self; Self::COUNT] = [
        Self::VerifiedSearchPrimary,
        Self::VerifiedSearch,
        Self::VerifiedCrawler,
        Self::VerifiedBrowser,
        Self::UnverifiedBrowser,
        Self::UnverifiedCrawler,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::VerifiedSearchPrimary => 0,
            Self::VerifiedSearch => 1,
            Self::VerifiedCrawler => 2,
            Self::VerifiedBrowser => 3,
            Self::UnverifiedBrowser => 4,
            Self::UnverifiedCrawler => 5,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedSearchPrimary => "verified_search_primary",
            Self::VerifiedSearch => "verified_search",
            Self::VerifiedCrawler => "verified_crawler",
            Self::VerifiedBrowser => "verified_browser",
            Self::UnverifiedBrowser => "unverified_browser",
            Self::UnverifiedCrawler => "unverified_crawler",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionConfig {
    pub total_slots: u32,
    pub retry_after_seconds: u32,
    pub pool_limits: HashMap<AdmissionPool, u32>,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        let mut pool_limits = HashMap::new();
        pool_limits.insert(AdmissionPool::VerifiedSearchPrimary, 24);
        pool_limits.insert(AdmissionPool::VerifiedSearch, 16);
        pool_limits.insert(AdmissionPool::VerifiedCrawler, 12);
        pool_limits.insert(AdmissionPool::VerifiedBrowser, 32);
        pool_limits.insert(AdmissionPool::UnverifiedBrowser, 6);
        pool_limits.insert(AdmissionPool::UnverifiedCrawler, 6);
        Self {
            total_slots: 40,
            retry_after_seconds: 30,
            pool_limits,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdmissionController {
    total_slots: u32,
    retry_after_seconds: u32,
    pool_limits: [u32; AdmissionPool::COUNT],
    total_held: u32,
    held_by_pool: [u32; AdmissionPool::COUNT],
}

impl AdmissionController {
    pub fn new(config: AdmissionConfig) -> Self {
        let mut pool_limits = [config.total_slots; AdmissionPool::COUNT];
        for pool in AdmissionPool::ALL {
            if let Some(&limit) = config.pool_limits.get(&pool) {
                pool_limits[pool.index()] = limit;
            }
        }
        Self {
            total_slots: config.total_slots,
            retry_after_seconds: config.retry_after_seconds,
            pool_limits,
            total_held: 0,
            held_by_pool: [0; AdmissionPool::COUNT],
        }
    }

    #[cfg(kani)]
    pub(crate) const fn from_limits_and_state(
        total_slots: u32,
        retry_after_seconds: u32,
        pool_limits: [u32; AdmissionPool::COUNT],
        total_held: u32,
        held_by_pool: [u32; AdmissionPool::COUNT],
    ) -> Self {
        Self {
            total_slots,
            retry_after_seconds,
            pool_limits,
            total_held,
            held_by_pool,
        }
    }

    pub fn retry_after_seconds(&self) -> u32 {
        self.retry_after_seconds
    }

    pub fn total_held(&self) -> u32 {
        self.total_held
    }

    pub fn pool_held(&self, pool: AdmissionPool) -> u32 {
        self.held_by_pool[pool.index()]
    }

    /// Try to acquire a slot in `pool` (and total capacity).
    /// When `commit == false` (Shadow Mode), checks availability without holding a slot.
    pub fn try_acquire(&mut self, pool: AdmissionPool, commit: bool) -> bool {
        let pool_limit = self.pool_limits[pool.index()];
        self.try_acquire_with_limits(self.total_slots, pool_limit, pool, commit)
    }

    /// Try to acquire a slot using an explicit `AdmissionConfig` (used by forked gateways
    /// sharing one `UnderhookEngine` with independent per-layer admission caps).
    pub fn try_acquire_with_config(
        &mut self,
        cfg: &AdmissionConfig,
        pool: AdmissionPool,
        commit: bool,
    ) -> bool {
        let pool_limit = cfg
            .pool_limits
            .get(&pool)
            .copied()
            .unwrap_or(cfg.total_slots);
        self.try_acquire_with_limits(cfg.total_slots, pool_limit, pool, commit)
    }

    pub(crate) fn try_acquire_with_limits(
        &mut self,
        total_slots: u32,
        pool_limit: u32,
        pool: AdmissionPool,
        commit: bool,
    ) -> bool {
        let idx = pool.index();
        let pool_current = self.held_by_pool[idx];

        if pool_current >= pool_limit || self.total_held >= total_slots {
            return false;
        }
        if commit {
            self.total_held += 1;
            self.held_by_pool[idx] += 1;
        }
        true
    }

    /// Release a previously acquired slot in `pool`.
    /// Duplicate or mismatched pool releases are ignored so `total_held` always stays
    /// strictly equal to `sum(held_by_pool)`.
    pub fn release(&mut self, pool: AdmissionPool) {
        let idx = pool.index();
        if self.held_by_pool[idx] > 0 {
            self.held_by_pool[idx] -= 1;
            self.total_held = self.total_held.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_or_mismatched_release_never_corrupts_total_held() {
        let mut cfg = AdmissionConfig {
            total_slots: 2,
            retry_after_seconds: 5,
            pool_limits: HashMap::from([
                (AdmissionPool::VerifiedBrowser, 2),
                (AdmissionPool::UnverifiedBrowser, 2),
            ]),
        };
        cfg.pool_limits.insert(AdmissionPool::VerifiedCrawler, 2);
        let mut ctl = AdmissionController::new(cfg);

        assert!(ctl.try_acquire(AdmissionPool::VerifiedBrowser, true));
        assert_eq!(ctl.total_held(), 1);

        // Mismatched pool releases must NOT decrement total_held.
        ctl.release(AdmissionPool::UnverifiedBrowser);
        ctl.release(AdmissionPool::VerifiedCrawler);
        assert_eq!(ctl.total_held(), 1);
        assert_eq!(ctl.pool_held(AdmissionPool::VerifiedBrowser), 1);

        // Second slot fills total_slots; third must shed.
        assert!(ctl.try_acquire(AdmissionPool::UnverifiedBrowser, true));
        assert!(!ctl.try_acquire(AdmissionPool::VerifiedBrowser, true));

        // Duplicate release on VerifiedBrowser only decrements once.
        ctl.release(AdmissionPool::VerifiedBrowser);
        ctl.release(AdmissionPool::VerifiedBrowser);
        assert_eq!(ctl.total_held(), 1);
        assert_eq!(ctl.pool_held(AdmissionPool::VerifiedBrowser), 0);
        assert_eq!(ctl.pool_held(AdmissionPool::UnverifiedBrowser), 1);
    }
}

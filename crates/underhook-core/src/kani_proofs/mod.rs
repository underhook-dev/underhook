//! Kani formal verification harnesses for `underhook-core` mathematical, security, and
//! zero-false-positive invariants.
//!
//! Compiled strictly under `#[cfg(kani)]` (zero runtime dependencies, zero WASM footprint).
//! Run with: `cargo kani -p underhook-core --jobs --output-format=terse`

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::admission::{AdmissionController, AdmissionPool};
use crate::bucket::{BucketSpec, BucketState, DualBucketSpec, TierAllowance, evaluate_bucket_step};
use crate::classify::{BotVerification, ClientKind};
use crate::engine_types::effective_http_status_for;
use crate::ip::{CidrPrefix, is_internal_proxy_hop, normalize_ip};
use crate::presets::Conclusion;
use crate::remote_policy::{
    MAX_HOST_POLICY_ENTRIES, MAX_POLICY_OVERLAY_ENTRIES, POLICY_OVERLAY_SCHEMA_VERSION,
    POLICY_OVERLAY_SCHEMA_VERSION_V2, is_valid_tenant_tag_bytes, validate_policy_overlay_header,
};
use crate::signal::SignatureError;
use crate::sitemap::{
    MAX_SITEMAP_WILDCARDS_PER_PATTERN, SitemapAuthProvenance, SitemapProtectionConfig,
    SitemapProtectionMode, glob_match_bytes, is_authorized_sitemap_reader_core,
    is_safe_sitemap_pattern_bytes, normalize_sitemap_bytes_into, percent_decode_lenient_into,
};
use crate::taxonomy::TrafficCategory;

// ============================================================================
// 1. IP / CIDR & ::ffff: IPv4-mapped IPv6 bypass immunity
// ============================================================================

#[kani::proof]
fn prove_cidr_v4_bounds_mapped_immunity_and_edge_prefixes() {
    let net_bits: u32 = kani::any();
    let query_bits: u32 = kani::any();
    let prefix_len: u32 = kani::any();

    let net = Ipv4Addr::from(net_bits);
    let query = Ipv4Addr::from(query_bits);
    let query_mapped = IpAddr::V6(query.to_ipv6_mapped());

    let parsed = CidrPrefix::from_v4(net, prefix_len);
    if prefix_len > 32 {
        assert!(parsed.is_none());
        return;
    }

    let prefix = parsed.expect("prefix_len <= 32 must parse");
    // Base address is always contained in its own prefix.
    assert!(prefix.contains(IpAddr::V4(net)));
    assert!(prefix.contains(IpAddr::V6(net.to_ipv6_mapped())));

    // Exact ::ffff:a.b.c.d bypass immunity: raw IPv4 and IPv4-mapped IPv6 match identically.
    assert_eq!(
        prefix.contains(IpAddr::V4(query)),
        prefix.contains(query_mapped)
    );

    // IPv4-mapped CIDR parsing (/96..=/128) produces the identical CidrPrefix.
    assert_eq!(
        CidrPrefix::from_v6(net.to_ipv6_mapped(), 96 + prefix_len),
        Some(prefix.clone())
    );

    // /0 matches every IPv4 and ::ffff: IPv4-mapped address.
    if prefix_len == 0 {
        assert!(prefix.contains(IpAddr::V4(query)));
        assert!(prefix.contains(query_mapped));
    }

    // /32 matches ONLY the exact host (and its ::ffff: mapped equivalent).
    if prefix_len == 32 {
        assert_eq!(prefix.contains(IpAddr::V4(query)), query == net);
        assert_eq!(prefix.contains(query_mapped), query == net);
    }
}

#[kani::proof]
fn prove_cidr_v6_bounds_mapped_immunity_and_edge_prefixes() {
    let net_bits: u128 = kani::any();
    let query_v6_bits: u128 = kani::any();
    let query_v4_bits: u32 = kani::any();
    let prefix_len: u32 = kani::any();

    let net = Ipv6Addr::from(net_bits);
    let query_v6 = Ipv6Addr::from(query_v6_bits);
    let query_v4 = Ipv4Addr::from(query_v4_bits);

    let parsed = CidrPrefix::from_v6(net, prefix_len);
    if prefix_len > 128 {
        assert!(parsed.is_none());
        return;
    }

    if let Some(net_v4) = net.to_ipv4_mapped() {
        if prefix_len < 96 {
            assert!(parsed.is_none());
        } else {
            assert_eq!(parsed, CidrPrefix::from_v4(net_v4, prefix_len - 96));
        }
        return;
    }

    let prefix = parsed.expect("non-mapped IPv6 with prefix_len <= 128 must parse");
    assert!(prefix.contains(IpAddr::V6(net)));

    // Native IPv6 prefixes treat a.b.c.d and ::ffff:a.b.c.d identically (neither matches).
    assert!(!prefix.contains(IpAddr::V4(query_v4)));
    assert!(!prefix.contains(IpAddr::V6(query_v4.to_ipv6_mapped())));

    if query_v6.to_ipv4_mapped().is_none() {
        if prefix_len == 0 {
            assert!(prefix.contains(IpAddr::V6(query_v6)));
        }
        if prefix_len == 128 {
            assert_eq!(prefix.contains(IpAddr::V6(query_v6)), query_v6 == net);
        }
    }
}

#[kani::proof]
fn prove_internal_proxy_hop_and_normalize_ip_mapped_parity() {
    let bits: u32 = kani::any();
    let v4 = Ipv4Addr::from(bits);
    let raw = IpAddr::V4(v4);
    let mapped = IpAddr::V6(v4.to_ipv6_mapped());

    assert_eq!(normalize_ip(mapped), raw);
    assert_eq!(is_internal_proxy_hop(raw), is_internal_proxy_hop(mapped));

    let [a, b, _, _] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    if v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || is_cgnat
    {
        assert!(is_internal_proxy_hop(raw));
        assert!(is_internal_proxy_hop(mapped));
    }
}

// ============================================================================
// 2. Admission pool accounting (base sequence + unbounded inductive step)
// ============================================================================

fn any_admission_pool() -> AdmissionPool {
    let idx: u8 = kani::any();
    kani::assume((idx as usize) < AdmissionPool::COUNT);
    AdmissionPool::ALL[idx as usize]
}

fn sum_pools_u64(ctl: &AdmissionController) -> u64 {
    let mut sum = 0u64;
    let mut i = 0;
    while i < AdmissionPool::COUNT {
        sum += u64::from(ctl.pool_held(AdmissionPool::ALL[i]));
        i += 1;
    }
    sum
}

#[kani::proof]
#[kani::unwind(9)]
fn prove_admission_arbitrary_sequence_invariants() {
    let total_slots: u32 = kani::any();
    let pool_limits: [u32; AdmissionPool::COUNT] = kani::any();
    let mut ctl = AdmissionController::from_limits_and_state(
        total_slots,
        30,
        pool_limits,
        0,
        [0; AdmissionPool::COUNT],
    );

    let mut step = 0usize;
    while step < 6 {
        let pool = any_admission_pool();
        let op: u8 = kani::any();
        kani::assume(op < 3);

        let before_total = ctl.total_held();
        let before_pools = [
            ctl.pool_held(AdmissionPool::ALL[0]),
            ctl.pool_held(AdmissionPool::ALL[1]),
            ctl.pool_held(AdmissionPool::ALL[2]),
            ctl.pool_held(AdmissionPool::ALL[3]),
            ctl.pool_held(AdmissionPool::ALL[4]),
            ctl.pool_held(AdmissionPool::ALL[5]),
        ];

        match op {
            0 => {
                // Live acquire (commit = true)
                let _ = ctl.try_acquire(pool, true);
            }
            1 => {
                // Shadow acquire (commit = false): must never mutate state
                let _ = ctl.try_acquire(pool, false);
                assert_eq!(ctl.total_held(), before_total);
                let mut j = 0;
                while j < AdmissionPool::COUNT {
                    assert_eq!(ctl.pool_held(AdmissionPool::ALL[j]), before_pools[j]);
                    j += 1;
                }
            }
            _ => {
                // Release (including duplicate or mismatched pool releases)
                ctl.release(pool);
            }
        }

        // Core accounting invariants hold after every transition.
        assert_eq!(u64::from(ctl.total_held()), sum_pools_u64(&ctl));
        assert!(ctl.total_held() <= total_slots);
        let mut j = 0;
        while j < AdmissionPool::COUNT {
            assert!(ctl.pool_held(AdmissionPool::ALL[j]) <= pool_limits[j]);
            j += 1;
        }

        step += 1;
    }
}

/// Inductive proof across ALL reachable states up to `u32::MAX`:
/// assumes any valid state satisfying the invariants and proves every single
/// `try_acquire(commit=true/false)` or `release` preserves them with zero overflow.
#[kani::proof]
fn prove_admission_inductive_step_at_u32_max() {
    let total_slots: u32 = kani::any();
    let pool_limits: [u32; AdmissionPool::COUNT] = kani::any();
    let held: [u32; AdmissionPool::COUNT] = kani::any();

    let sum64 = u64::from(held[0])
        + u64::from(held[1])
        + u64::from(held[2])
        + u64::from(held[3])
        + u64::from(held[4])
        + u64::from(held[5]);
    kani::assume(sum64 <= u64::from(total_slots));
    kani::assume(held[0] <= pool_limits[0]);
    kani::assume(held[1] <= pool_limits[1]);
    kani::assume(held[2] <= pool_limits[2]);
    kani::assume(held[3] <= pool_limits[3]);
    kani::assume(held[4] <= pool_limits[4]);
    kani::assume(held[5] <= pool_limits[5]);

    let initial_total = sum64 as u32;
    let mut ctl = AdmissionController::from_limits_and_state(
        total_slots,
        30,
        pool_limits,
        initial_total,
        held,
    );

    let pool = any_admission_pool();
    let op: u8 = kani::any();
    kani::assume(op < 3);

    match op {
        0 => {
            let acquired = ctl.try_acquire(pool, true);
            if acquired {
                assert_eq!(ctl.total_held(), initial_total + 1);
                assert_eq!(ctl.pool_held(pool), held[pool.index()] + 1);
            } else {
                assert_eq!(ctl.total_held(), initial_total);
                assert_eq!(ctl.pool_held(pool), held[pool.index()]);
            }
        }
        1 => {
            let _ = ctl.try_acquire(pool, false);
            assert_eq!(ctl.total_held(), initial_total);
            assert_eq!(ctl.pool_held(pool), held[pool.index()]);
        }
        _ => {
            ctl.release(pool);
            if held[pool.index()] > 0 {
                assert_eq!(ctl.total_held(), initial_total - 1);
                assert_eq!(ctl.pool_held(pool), held[pool.index()] - 1);
            } else {
                assert_eq!(ctl.total_held(), initial_total);
                assert_eq!(ctl.pool_held(pool), 0);
            }
        }
    }

    assert_eq!(u64::from(ctl.total_held()), sum_pools_u64(&ctl));
    assert!(ctl.total_held() <= total_slots);
    assert!(ctl.pool_held(pool) <= pool_limits[pool.index()]);
}

// ============================================================================
// 3. Rate-limit bucket math (scaling, NaN/±inf, process_share, clock jumps)
// ============================================================================

#[kani::proof]
fn prove_bucket_spec_scaling_invariants() {
    let spec = BucketSpec {
        burst: kani::any(),
        refill_per_sec: kani::any(),
    };
    let multiplier: f64 = kani::any();
    let process_share: u16 = kani::any();

    let scaled = spec.scaled(multiplier);
    assert!(scaled.burst.is_finite() && scaled.burst >= 0.0);
    assert!(scaled.refill_per_sec.is_finite() && scaled.refill_per_sec >= 0.0);
    if spec.burst.is_finite() && spec.burst > 0.0 {
        assert!(scaled.burst >= 1.0);
    } else {
        assert!(scaled.burst == 0.0);
    }

    let shared = spec.scaled_for_process_share(process_share);
    assert!(shared.burst.is_finite() && shared.burst >= 0.0);
    assert!(shared.refill_per_sec.is_finite() && shared.refill_per_sec >= 0.0);
    if spec.burst.is_finite() && spec.burst > 0.0 {
        assert!(shared.burst >= 1.0);
    } else {
        assert!(shared.burst == 0.0);
    }
}

#[kani::proof]
fn prove_tier_allowance_fanout_and_monotonic_combinators() {
    let a = BucketSpec {
        burst: kani::any(),
        refill_per_sec: kani::any(),
    };
    let b = BucketSpec {
        burst: kani::any(),
        refill_per_sec: kani::any(),
    };
    let fanout: f64 = kani::any();
    let share: u16 = kani::any();

    let tighter = BucketSpec::tighter_of(a, b);
    assert!(tighter.burst.is_finite() && tighter.burst >= 0.0);
    assert!(tighter.refill_per_sec.is_finite() && tighter.refill_per_sec >= 0.0);

    let looser = BucketSpec::looser_of(a, b);
    assert!(looser.burst.is_finite() && looser.burst >= 0.0);
    assert!(looser.refill_per_sec.is_finite() && looser.refill_per_sec >= 0.0);
    assert!(tighter.burst <= looser.burst);
    assert!(tighter.refill_per_sec <= looser.refill_per_sec);

    let tier = TierAllowance {
        per_ip: DualBucketSpec { long: a, short: b },
        per_network: DualBucketSpec { long: b, short: a },
    };
    let scaled = tier.scaled_for_fanout_and_share(fanout, share);
    assert!(scaled.per_ip.long.burst.is_finite() && scaled.per_ip.long.burst >= 0.0);
    assert!(
        scaled.per_ip.long.refill_per_sec.is_finite() && scaled.per_ip.long.refill_per_sec >= 0.0
    );
    if a.burst.is_finite() && a.burst > 0.0 {
        assert!(scaled.per_ip.long.burst >= 1.0);
    }
}

#[kani::proof]
fn prove_bucket_evaluate_step_clock_jumps_and_dry_run() {
    let spec = DualBucketSpec {
        long: BucketSpec {
            burst: kani::any(),
            refill_per_sec: kani::any(),
        },
        short: BucketSpec {
            burst: kani::any(),
            refill_per_sec: kani::any(),
        },
    };
    let cost: f64 = kani::any();
    let now_ms: i64 = kani::any();
    let commit: bool = kani::any();
    let has_existing: bool = kani::any();

    let existing = if has_existing {
        let lt: f64 = kani::any();
        let st: f64 = kani::any();
        kani::assume(lt.is_finite() && lt >= 0.0);
        kani::assume(st.is_finite() && st >= 0.0);
        Some(BucketState {
            long_tokens: lt,
            short_tokens: st,
            last_ms: kani::any(),
            generation: kani::any(),
        })
    } else {
        None
    };

    let (outcome, next_state) = evaluate_bucket_step(existing, spec, cost, now_ms, commit, 1);

    // Core outcome consistency across all NaN/±inf/extreme clock jumps.
    assert_eq!(outcome.allowed, outcome.retry_after_ms == 0);
    if !outcome.allowed {
        assert_eq!(outcome.remaining, 0);
        assert!(outcome.retry_after_ms >= 1);
    }

    if let Some(ns) = next_state {
        assert!(ns.long_tokens.is_finite() && ns.long_tokens >= 0.0);
        assert!(ns.short_tokens.is_finite() && ns.short_tokens >= 0.0);
    }

    // Dry-run (`commit == false`) non-mutation invariant:
    // - Never creates an entry when absent.
    // - Never mutates tokens or generation.
    // - Leaves state completely untouched (`None`) except healing an anomalous >60s future timestamp.
    if !commit {
        match existing {
            None => {
                assert!(next_state.is_none());
            }
            Some(prev) => {
                let anomalous_future =
                    prev.last_ms > now_ms && prev.last_ms.saturating_sub(now_ms) > 60_000;
                let effective_cost = if cost.is_finite() { cost } else { 1.0 };
                if !anomalous_future || effective_cost <= 0.0 {
                    assert!(next_state.is_none());
                } else {
                    let healed = next_state.expect("anomalous future timestamp heals last_ms");
                    assert_eq!(healed.long_tokens.to_bits(), prev.long_tokens.to_bits());
                    assert_eq!(healed.short_tokens.to_bits(), prev.short_tokens.to_bits());
                    assert_eq!(healed.generation, prev.generation);
                    assert_eq!(healed.last_ms, now_ms);
                }
            }
        }
    }
}

mod feed_proofs;

// ============================================================================
// 5. Remote Policy Overlay Validation Invariants
// ============================================================================

#[kani::proof]
fn prove_tenant_tag_validator_is_exact_32_lowercase_hex() {
    let raw: [u8; 32] = kani::any();
    let expected = raw.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    assert_eq!(is_valid_tenant_tag_bytes(&raw), expected);
    // Non-32 lengths always fail.
    assert!(!is_valid_tenant_tag_bytes(&raw[..31]));
    let mut longer = [b'a'; 33];
    longer[0] = raw[0];
    assert!(!is_valid_tenant_tag_bytes(&longer));
}

#[kani::proof]
fn prove_validate_policy_overlay_header_bounds() {
    let schema_version: u32 = kani::any();
    let policy_count: usize = kani::any();
    let host_count: usize = kani::any();
    let tag_case: u8 = kani::any();
    kani::assume(tag_case < 4);

    let (tag_opt, tag_ok): (Option<&[u8]>, bool) = match tag_case {
        0 => (None, true),
        1 => (Some(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), true),
        2 => (Some(b"AAAAAAAAAAAAAAAAaaaaaaaaaaaaaaaa"), false),
        _ => (Some(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), false),
    };

    let res = validate_policy_overlay_header(schema_version, policy_count, host_count, tag_opt);
    let version_ok = (schema_version == POLICY_OVERLAY_SCHEMA_VERSION && host_count == 0)
        || (schema_version == POLICY_OVERLAY_SCHEMA_VERSION_V2
            && host_count <= MAX_HOST_POLICY_ENTRIES);
    let expected_ok = version_ok && policy_count <= MAX_POLICY_OVERLAY_ENTRIES && tag_ok;
    assert_eq!(res.is_ok(), expected_ok);
    if !expected_ok {
        assert_eq!(res, Err(SignatureError::MalformedInput));
    }
}

// ============================================================================
// 6. Sitemap Protection Primitive Invariants (5 harnesses)
// ============================================================================

fn any_conclusion() -> Conclusion {
    let idx: u8 = kani::any();
    kani::assume(idx < 5);
    match idx {
        0 => Conclusion::Allow,
        1 => Conclusion::Throttle,
        2 => Conclusion::Shed,
        3 => Conclusion::Challenge,
        _ => Conclusion::Deny,
    }
}

fn any_sitemap_mode() -> SitemapProtectionMode {
    let idx: u8 = kani::any();
    kani::assume(idx < 3);
    match idx {
        0 => SitemapProtectionMode::Off,
        1 => SitemapProtectionMode::SearchEnginesOnly,
        _ => SitemapProtectionMode::SearchAndAiSearch,
    }
}

fn any_sitemap_provenance() -> SitemapAuthProvenance {
    let idx: u8 = kani::any();
    kani::assume(idx < 6);
    match idx {
        0 => SitemapAuthProvenance::Unverified,
        1 => SitemapAuthProvenance::OfficialCidr,
        2 => SitemapAuthProvenance::EdgeCategorySearch,
        3 => SitemapAuthProvenance::EdgeCategoryAiSearchOrAssistant,
        4 => SitemapAuthProvenance::EdgeCategoryOtherOrLegacyBoolean,
        _ => SitemapAuthProvenance::WebBotAuth,
    }
}

fn any_client_kind() -> ClientKind {
    let idx: u8 = kani::any();
    kani::assume(idx < 11);
    match idx {
        0 => ClientKind::VerifiedSearchPrimary,
        1 => ClientKind::VerifiedSearch,
        2 => ClientKind::VerifiedCrawler,
        3 => ClientKind::VerifiedAgent,
        4 => ClientKind::SpoofedBrowser,
        5 => ClientKind::StaleBrowser,
        6 => ClientKind::HostingScraper,
        7 => ClientKind::ProxySeller,
        8 => ClientKind::BrowserVerified,
        9 => ClientKind::BrowserUnverified,
        _ => ClientKind::Program,
    }
}

fn any_traffic_category() -> TrafficCategory {
    let idx: u8 = kani::any();
    kani::assume(idx < 6);
    match idx {
        0 => TrafficCategory::Human,
        1 => TrafficCategory::SearchCrawler,
        2 => TrafficCategory::AiAssistant,
        3 => TrafficCategory::AiTraining,
        4 => TrafficCategory::UtilityBot,
        _ => TrafficCategory::EvasiveBot,
    }
}

fn any_bot_verification() -> BotVerification {
    let idx: u8 = kani::any();
    kani::assume(idx < 5);
    match idx {
        0 => BotVerification::VerifiedWba,
        1 => BotVerification::VerifiedOfficialIp,
        2 => BotVerification::UnverifiedClaim,
        3 => BotVerification::SpoofedImposter,
        _ => BotVerification::NotApplicable,
    }
}

#[kani::proof]
fn prove_sitemap_status_clamping_and_decision_http_status() {
    let status_cfg: u16 = kani::any();
    let clamped = SitemapProtectionConfig::effective_status_for(status_cfg);
    assert_eq!(clamped, if status_cfg == 404 { 404 } else { 403 });

    let conclusion = any_conclusion();
    let has_override: bool = kani::any();
    let override_code: u16 = kani::any();
    let status_override = has_override.then_some(override_code);

    let effective = effective_http_status_for(conclusion, status_override);
    if matches!(conclusion, Conclusion::Allow) {
        assert_eq!(effective, 200);
    } else {
        assert!((400..=599).contains(&effective));
    }
}

#[kani::proof]
#[kani::unwind(52)]
fn prove_sitemap_glob_matcher_bounded_soundness() {
    let pat_buf: [u8; 6] = kani::any();
    let txt_buf: [u8; 6] = kani::any();
    let pat_len: usize = kani::any();
    let txt_len: usize = kani::any();
    kani::assume(pat_len <= 6 && txt_len <= 6);

    let pat = &pat_buf[..pat_len];
    let txt = &txt_buf[..txt_len];

    let matched = glob_match_bytes(pat, txt);

    let mut has_star = false;
    let mut i = 0;
    while i < pat.len() {
        if pat[i] == b'*' {
            has_star = true;
        }
        i += 1;
    }
    if !has_star {
        assert_eq!(matched, pat == txt);
    }

    // Single wildcard "*" matches every text (including literal "*" / "**").
    assert!(glob_match_bytes(b"*", txt));
}

#[kani::proof]
#[kani::unwind(13)]
fn prove_sitemap_pattern_lockout_immunity() {
    let buf: [u8; 11] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 11);
    let slice = &buf[..len];

    let safe = is_safe_sitemap_pattern_bytes(slice);

    // Explicit site-wide lockout shapes are never accepted.
    assert!(!is_safe_sitemap_pattern_bytes(b""));
    assert!(!is_safe_sitemap_pattern_bytes(b"/"));
    assert!(!is_safe_sitemap_pattern_bytes(b"/*"));
    assert!(!is_safe_sitemap_pattern_bytes(b"/**"));
    assert!(!is_safe_sitemap_pattern_bytes(b"/*/*"));

    let mut all_slash_or_star = true;
    let mut star_count = 0usize;
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == b'*' {
            star_count += 1;
        } else if slice[i] != b'/' {
            all_slash_or_star = false;
        }
        i += 1;
    }
    if slice.is_empty()
        || slice[0] != b'/'
        || all_slash_or_star
        || star_count > MAX_SITEMAP_WILDCARDS_PER_PATTERN
    {
        assert!(!safe);
    }
}

#[kani::proof]
fn prove_sitemap_authorization_core_invariants() {
    let mode = any_sitemap_mode();
    let provenance = any_sitemap_provenance();
    let client_kind = any_client_kind();
    let traffic_category = any_traffic_category();
    let bot_verification = any_bot_verification();
    let is_excluded_bot: bool = kani::any();
    let wba_known_search: bool = kani::any();
    let wba_known_ai_search: bool = kani::any();
    let allow_authenticated: bool = kani::any();
    let authenticated: bool = kani::any();

    let allowed = is_authorized_sitemap_reader_core(
        mode,
        provenance,
        client_kind,
        traffic_category,
        bot_verification,
        is_excluded_bot,
        wba_known_search,
        wba_known_ai_search,
        allow_authenticated,
        authenticated,
    );

    // Search Engine Protection Lock for verified primary search engines.
    if matches!(
        provenance,
        SitemapAuthProvenance::OfficialCidr | SitemapAuthProvenance::EdgeCategorySearch
    ) && matches!(client_kind, ClientKind::VerifiedSearchPrimary)
        && matches!(traffic_category, TrafficCategory::SearchCrawler)
        && matches!(bot_verification, BotVerification::VerifiedOfficialIp)
        && !is_excluded_bot
    {
        assert!(allowed);
    }

    // Fail-closed zero-spoof & zero-unverified invariants whenever active & not auth-bypassed.
    if !matches!(mode, SitemapProtectionMode::Off) && !(allow_authenticated && authenticated) {
        if matches!(
            bot_verification,
            BotVerification::SpoofedImposter
                | BotVerification::UnverifiedClaim
                | BotVerification::NotApplicable
        ) {
            assert!(!allowed);
        }
        if matches!(
            provenance,
            SitemapAuthProvenance::Unverified
                | SitemapAuthProvenance::EdgeCategoryOtherOrLegacyBoolean
        ) {
            assert!(!allowed);
        }
        if is_excluded_bot {
            assert!(!allowed);
        }
        if matches!(
            traffic_category,
            TrafficCategory::AiTraining
                | TrafficCategory::UtilityBot
                | TrafficCategory::EvasiveBot
                | TrafficCategory::Human
        ) {
            assert!(!allowed);
        }
        if matches!(mode, SitemapProtectionMode::SearchEnginesOnly)
            && (matches!(traffic_category, TrafficCategory::AiAssistant)
                || matches!(
                    provenance,
                    SitemapAuthProvenance::EdgeCategoryAiSearchOrAssistant
                ))
        {
            assert!(!allowed);
        }
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn prove_sitemap_normalization_byte_core_invariants() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let input = &raw[..len];

    // (A) Lenient byte percent-decoding never panics and never grows length.
    let mut dec_buf = [0u8; 8];
    let dec_len = percent_decode_lenient_into(input, &mut dec_buf);
    assert!(dec_len <= input.len());

    // (B) Normalization over ANY arbitrary byte slice of length <= 8 satisfies all canonical
    // invariants. Together with (A) (`dec_len <= len <= 8`), this transitively proves
    // `normalize_sitemap_bytes(&percent_decode_lenient_bytes(input))` as well.
    let mut out_buf = [0u8; 9];
    let mut seg_buf = [0usize; 4];
    let (canon_len, _is_dir) = normalize_sitemap_bytes_into(input, &mut out_buf, &mut seg_buf);
    assert!(canon_len >= 1);
    assert!(canon_len <= input.len() + 1);
    let canon = &out_buf[..canon_len];
    assert_eq!(canon[0], b'/');

    let mut i = 0usize;
    let mut seg_start = 1usize;
    while i < canon.len() {
        let b = canon[i];
        assert_ne!(b, b'\\');
        assert_ne!(b, 0);
        assert_ne!(b, b';');
        assert!(!b.is_ascii_uppercase());
        if i > 0 && b == b'/' {
            assert_ne!(canon[i - 1], b'/');
            let seg_len = i - seg_start;
            assert!(!(seg_len == 1 && canon[seg_start] == b'.'));
            assert!(!(seg_len == 2 && canon[seg_start] == b'.' && canon[seg_start + 1] == b'.'));
            seg_start = i + 1;
        }
        i += 1;
    }
    if seg_start <= canon.len() {
        let seg_len = canon.len() - seg_start;
        assert!(!(seg_len == 1 && canon[seg_start] == b'.'));
        assert!(!(seg_len == 2 && canon[seg_start] == b'.' && canon[seg_start + 1] == b'.'));
    }
}

#[kani::proof]
fn prove_bayesian_sigmoid_lut_monotonic_and_bounded() {
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    kani::assume(a <= b);
    let pa = crate::bayesian::sigmoid_q8_to_bps(a);
    let pb = crate::bayesian::sigmoid_q8_to_bps(b);
    assert!(pa <= 10_000);
    assert!(pb <= 10_000);
    assert!(pa <= pb);
}

#[kani::proof]
#[kani::unwind(16)]
fn prove_class1_bayesian_monotonic_and_single_soft_quirk_zero_fp() {
    use crate::bayesian::CoherenceBits;
    use crate::coherence::{
        BIT_CHROME_HTTPS_NO_BR, BIT_H2_PSEUDO_ORDER_MISMATCH, BIT_JA4_STRUCTURAL_MISMATCH,
        BIT_WIRE_HEADER_ORDER_DRIFT, evaluate_class1_coherence,
    };

    // 1. Any arbitrary subset of Class 1 bits is overflow-free, bounded, and strictly monotonic.
    let raw_a: u16 = kani::any();
    let raw_add: u16 = kani::any();
    let bits_a = CoherenceBits(u128::from(raw_a));
    let bits_b = CoherenceBits(u128::from(raw_a | raw_add));
    let score_a = evaluate_class1_coherence(bits_a);
    let score_b = evaluate_class1_coherence(bits_b);
    assert!(score_a.p_bot_bps <= 10_000);
    assert!(score_b.p_bot_bps <= 10_000);
    assert!(score_a.risk_score <= 100);
    assert!(score_b.risk_score <= 100);
    assert!(score_a.p_bot_bps <= score_b.p_bot_bps);

    // 2. Single soft transport quirk alone can NEVER reach Challenge or Block (zero solo-FP).
    let quirk_idx: u8 = kani::any();
    kani::assume(quirk_idx < 4);
    let bit = match quirk_idx {
        0 => BIT_CHROME_HTTPS_NO_BR,
        1 => BIT_JA4_STRUCTURAL_MISMATCH,
        2 => BIT_H2_PSEUDO_ORDER_MISMATCH,
        _ => BIT_WIRE_HEADER_ORDER_DRIFT,
    };
    let solo = evaluate_class1_coherence(CoherenceBits::EMPTY.with(bit));
    assert!(!solo.exceeds_challenge);
    assert!(!solo.exceeds_block);
}

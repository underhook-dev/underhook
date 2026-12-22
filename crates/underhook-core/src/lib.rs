pub mod admission;
pub mod bayesian;
pub mod browser_token;
pub mod bucket;
pub mod classify;
pub mod coherence;
mod engine_protect;
mod engine_types;
pub mod facts;
mod feed_load;
mod host_policy_eval;
pub mod ip;
#[cfg(kani)]
mod kani_proofs;
pub mod local_block;
pub mod policy_ast;
pub mod pow;
pub mod presets;
pub mod remote_policy;
pub mod signal;
#[cfg(test)]
mod signal_tests;
pub mod signals;
pub mod sitemap;
pub mod taxonomy;
pub mod ua_scan;

pub use crate::engine_types::{
    Decision, ProtectInput, build_bucket_key_specs, effective_http_status_for,
    resolve_allowance_profile, resolve_allowance_profile_for_request,
};
pub use crate::remote_policy::{
    HostPolicyOverlay, POLICY_OVERLAY_SCHEMA_VERSION_V2, PolicyOverlay, PolicyOverlayMode,
    RemoteBotAction, normalize_policy_host, validate_policy_overlay,
};
pub use crate::sitemap::{SitemapProtectionConfig, SitemapProtectionMode};

#[cfg(test)]
use crate::signal::{SignatureError, SignedFeedEnvelope};
#[cfg(test)]
use crate::taxonomy::TrafficCategory;
#[cfg(test)]
use std::collections::HashMap;
use std::net::IpAddr;

use crate::admission::{AdmissionConfig, AdmissionController, AdmissionPool};
use crate::bucket::{BucketKeySpec, DualBucketSpec, DualBucketStore, TierAllowance};
use crate::classify::{
    BotVerification, ClassificationResult, ClassifyContext, ClientKind, ConfidenceBand,
    EvidenceItem, EvidenceKind, IntelligenceData, IntelligenceStore, classify_facts,
};
use crate::engine_types::{
    build_bucket_key_specs_with_options, build_decision, pool_for_client_kind,
    resolve_bucket_spec_and_reason,
};
use crate::facts::{FactSnapshot, is_mcp_path, normalize_headers, resolve_client_ip_with_provider};
use crate::presets::{Conclusion, EdgeProvider, Mode, Preset, UnderhookConfig};
use crate::remote_policy::{
    canonicalize_policy_bot_name, has_l3_headless_signal, resolve_request_bot_family,
};
use crate::signals::SignalId;
use crate::taxonomy::{is_assistant_or_link_preview_category, resolve_bot};

struct EvalStageContext {
    ip: Option<IpAddr>,
    net_bucket: Option<String>,
    class: ClassificationResult,
    is_assistant: bool,
    is_human_relay: bool,
    is_anonymizer: bool,
    is_mcp_path: bool,
    pool: AdmissionPool,
    reasons: Vec<String>,
    evidence: Vec<EvidenceItem>,
    remote_rate_limit: bool,
    remote_policy_allow_verified: bool,
    shadow_policy_conclusion: Option<Conclusion>,
}

fn resolve_allowance_profile_for_ctx(
    config: &UnderhookConfig,
    ctx: &EvalStageContext,
    tier: &str,
) -> (&'static str, TierAllowance) {
    resolve_allowance_profile_for_ctx_with_share(config, ctx, tier, None)
}

fn resolve_allowance_profile_for_ctx_with_share(
    config: &UnderhookConfig,
    ctx: &EvalStageContext,
    tier: &str,
    process_share_override: Option<u16>,
) -> (&'static str, TierAllowance) {
    let share = process_share_override
        .map(|s| s.max(1))
        .unwrap_or_else(|| config.effective_process_share());
    let fanout = config.effective_fanout_multiplier();
    let (base_profile, base_allowance) = if ctx.remote_rate_limit
        && ctx.class.client_kind == ClientKind::VerifiedSearch
    {
        (
            "verified_crawler",
            config
                .verified_crawler_allowance
                .scaled_for_fanout_and_share(fanout, share),
        )
    } else {
        resolve_allowance_profile_for_request(config, ctx.class.client_kind, ctx.is_assistant, tier)
    };

    if ctx.remote_policy_allow_verified {
        let crawler = config
            .verified_crawler_allowance
            .scaled_for_fanout_and_share(fanout, share);
        return (
            "verified_crawler",
            TierAllowance::looser_of(base_allowance, crawler),
        );
    }

    if ctx.remote_rate_limit {
        let hosting = config.hosting_allowance.scaled_for_process_share(share);
        let tight = TierAllowance::tighter_of(base_allowance, hosting);
        let profile = match ctx.class.client_kind {
            ClientKind::SpoofedBrowser | ClientKind::StaleBrowser => "spoofed",
            ClientKind::HostingScraper | ClientKind::ProxySeller => "hosting",
            _ => "remote_rate_limit",
        };
        return (profile, tight);
    }

    (base_profile, base_allowance)
}

enum PreStatefulOutcome {
    SearchEngineProtected(Box<EvalStageContext>),
    AuthenticatedExempt(Box<EvalStageContext>),
    Decided(Box<Decision>),
    PassedPolicy(Box<EvalStageContext>),
}

/// Main stateful Rust engine shared natively by Rust (`underhook-proxy`) and WebAssembly (`@underhook/sdk`).
pub struct UnderhookEngine {
    config: UnderhookConfig,
    intelligence: IntelligenceStore,
    buckets: DualBucketStore,
    admission: AdmissionController,
    header_order_sketch: crate::coherence::HeaderOrderSketch,
    last_feed_version: u32,
    last_feed_issued_at_ms: i64,
    last_intel_version: u32,
    last_intel_issued_at_ms: i64,
    last_policy_revision: u64,
    bound_tenant_tag: Option<String>,
}

fn normalize_pow_min_difficulty(raw: Option<u8>) -> Option<u8> {
    match raw {
        None | Some(0) => None,
        Some(d) => Some(d.clamp(pow::MIN_POW_DIFFICULTY, pow::MAX_POW_DIFFICULTY)),
    }
}

impl UnderhookEngine {
    pub fn new(mut config: UnderhookConfig) -> Self {
        if config.tiers.is_empty() {
            config.tiers = crate::presets::default_tiers_for_preset(config.preset);
        }
        config.process_share = config.effective_process_share();
        config.fanout_multiplier = config.effective_fanout_multiplier();
        config.pow_min_difficulty = normalize_pow_min_difficulty(config.pow_min_difficulty);
        let max_entries = config.max_bucket_entries;
        let admission_cfg = config.admission.clone();
        let pinned_tag =
            feed_load::resolve_pinned_tenant_tag(config.expected_tenant_tag.as_deref());
        Self {
            config,
            intelligence: IntelligenceStore::default(),
            buckets: DualBucketStore::new(max_entries),
            admission: AdmissionController::new(admission_cfg),
            header_order_sketch: crate::coherence::HeaderOrderSketch::with_default_capacity(),
            last_feed_version: 0,
            last_feed_issued_at_ms: 0,
            last_intel_version: 0,
            last_intel_issued_at_ms: 0,
            last_policy_revision: 0,
            bound_tenant_tag: pinned_tag,
        }
    }

    pub fn config(&self) -> &UnderhookConfig {
        &self.config
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.config.mode = mode;
    }

    pub fn set_trust_edge_headers(&mut self, trust: bool) {
        self.config.trust_edge_headers = trust;
    }

    pub fn set_edge_provider(&mut self, provider: Option<EdgeProvider>) {
        self.config.edge_provider = provider;
    }

    pub fn with_preset(preset: Preset, mode: Mode) -> Self {
        Self::new(UnderhookConfig::for_preset(preset, mode))
    }

    pub fn load_intelligence(&mut self, data: IntelligenceData) {
        let preserved_keys = self.intelligence.token_verifying_keys.clone();
        self.intelligence = IntelligenceStore::from_data(data);
        self.intelligence.token_verifying_keys = preserved_keys;
    }

    pub fn add_token_verifying_key(&mut self, public_key: [u8; 32]) {
        if !self.intelligence.token_verifying_keys.contains(&public_key) {
            self.intelligence.token_verifying_keys.push(public_key);
        }
    }

    pub fn try_acquire_slot(&mut self, pool: AdmissionPool) -> bool {
        self.admission.try_acquire(pool, true)
    }

    pub fn try_acquire_slot_with_config(
        &mut self,
        cfg: &AdmissionConfig,
        pool: AdmissionPool,
        commit: bool,
    ) -> bool {
        self.admission.try_acquire_with_config(cfg, pool, commit)
    }

    pub fn release_slot(&mut self, pool: AdmissionPool) {
        self.admission.release(pool);
    }

    /// Return `true` iff the engine's temporal header-order sketch currently detects sustained
    /// structural wire header-order drift for `(client_ip, ua)`.
    pub fn has_wire_header_order_drift(&self, client_ip: Option<&str>, ua: &str) -> bool {
        let Some(bucket) = client_ip
            .and_then(crate::ip::parse_ip)
            .map(crate::ip::network_bucket)
        else {
            return false;
        };
        self.header_order_sketch.client_has_drift(&bucket, ua)
    }

    /// Evaluate Stages 1-3 (classification, verified search protection lock, authenticated
    /// bypass, PoW clearance, and stale/spoofed/desktop-Linux policy) using `&self.intelligence`
    /// WITHOUT mutating `self.buckets` or `self.admission`.
    pub fn evaluate_stateless(&self, input: &ProtectInput) -> Decision {
        self.evaluate_stateless_with_config(&self.config, input)
    }

    /// Stateless evaluation using an explicit `UnderhookConfig` (used by forked gateways
    /// sharing one `UnderhookEngine` with independent per-wrapper configs).
    pub fn evaluate_stateless_with_config(
        &self,
        cfg: &UnderhookConfig,
        input: &ProtectInput,
    ) -> Decision {
        self.evaluate_stateless_with_fleet_specs(cfg, input).0
    }

    /// Stateless evaluation returning both the `Decision` and the fleet-wide (un-divided by
    /// `process_share`) `(BucketKeySpec, DualBucketSpec, reason_code)` specs for external
    /// distributed rate-limit stores (Valkey / Redis / D1).
    pub fn evaluate_stateless_with_fleet_specs(
        &self,
        cfg: &UnderhookConfig,
        input: &ProtectInput,
    ) -> (Decision, Vec<(BucketKeySpec, DualBucketSpec, String)>) {
        let tier = if input.tier.is_empty() {
            "page"
        } else {
            input.tier.as_str()
        };
        let effective_mode = input.mode_override.unwrap_or(cfg.mode);
        match self.evaluate_stages_1_to_3(cfg, input) {
            PreStatefulOutcome::SearchEngineProtected(ctx) => {
                let mut decision = build_decision(
                    effective_mode,
                    Conclusion::Allow,
                    ctx.class.risk_score,
                    ctx.class.confidence,
                    ctx.class.confidence_band,
                    ctx.class.bot_verification,
                    ctx.class.client_kind,
                    ctx.class.traffic_category,
                    ctx.class.bot_name,
                    ctx.class.bot_category,
                    ctx.class.asn,
                    ctx.net_bucket,
                    Vec::new(),
                    Some(ctx.pool),
                    false,
                    0,
                    None,
                    ctx.reasons,
                    ctx.class.privacy_signals,
                    ctx.evidence,
                );
                decision.shadow_policy_conclusion = ctx.shadow_policy_conclusion;
                (decision, Vec::new())
            }
            PreStatefulOutcome::AuthenticatedExempt(ctx) => (
                build_decision(
                    effective_mode,
                    Conclusion::Allow,
                    0,
                    ctx.class.confidence.max(90),
                    ConfidenceBand::from_score(ctx.class.confidence.max(90)),
                    ctx.class.bot_verification,
                    ctx.class.client_kind,
                    ctx.class.traffic_category,
                    ctx.class.bot_name,
                    ctx.class.bot_category,
                    ctx.class.asn,
                    ctx.net_bucket,
                    Vec::new(),
                    Some(AdmissionPool::VerifiedBrowser),
                    false,
                    0,
                    None,
                    ctx.reasons,
                    ctx.class.privacy_signals,
                    ctx.evidence,
                ),
                Vec::new(),
            ),
            PreStatefulOutcome::Decided(decision) => (*decision, Vec::new()),
            PreStatefulOutcome::PassedPolicy(ctx) => {
                let (allowance_profile, fleet_allowance) =
                    resolve_allowance_profile_for_ctx_with_share(cfg, &ctx, tier, Some(1));
                let include_unverified_browser_net = cfg.unverified_browser_allowance.is_some()
                    && ctx.class.client_kind == ClientKind::BrowserUnverified
                    && !ctx.is_human_relay
                    && !ctx.is_anonymizer
                    && !ctx.is_mcp_path;
                let bucket_keys = build_bucket_key_specs_with_options(
                    ctx.class.client_kind,
                    ctx.class.asn,
                    input.principal_id.as_deref(),
                    ctx.ip,
                    ctx.net_bucket.as_deref(),
                    tier,
                    allowance_profile,
                    include_unverified_browser_net,
                );
                let fleet_specs = bucket_keys
                    .iter()
                    .map(|key_spec| {
                        let (spec, sig) = resolve_bucket_spec_and_reason(
                            cfg,
                            &fleet_allowance,
                            ctx.class.client_kind,
                            1,
                            key_spec,
                        );
                        (key_spec.clone(), spec, sig.code().to_string())
                    })
                    .collect();
                let mut decision = build_decision(
                    effective_mode,
                    Conclusion::Allow,
                    ctx.class.risk_score,
                    ctx.class.confidence,
                    ctx.class.confidence_band,
                    ctx.class.bot_verification,
                    ctx.class.client_kind,
                    ctx.class.traffic_category,
                    ctx.class.bot_name,
                    ctx.class.bot_category,
                    ctx.class.asn,
                    ctx.net_bucket,
                    bucket_keys,
                    Some(ctx.pool),
                    false,
                    0,
                    None,
                    ctx.reasons,
                    ctx.class.privacy_signals,
                    ctx.evidence,
                );
                decision.shadow_policy_conclusion = ctx.shadow_policy_conclusion;
                (decision, fleet_specs)
            }
        }
    }

    fn evaluate_stages_1_to_3(
        &self,
        cfg: &UnderhookConfig,
        input: &ProtectInput,
    ) -> PreStatefulOutcome {
        self.evaluate_stages_1_to_3_with_drift(cfg, input, false)
    }

    fn evaluate_stages_1_to_3_with_drift(
        &self,
        cfg: &UnderhookConfig,
        input: &ProtectInput,
        sketch_header_drift: bool,
    ) -> PreStatefulOutcome {
        let effective_mode = input.mode_override.unwrap_or(cfg.mode);
        let effective_edge_provider = input.edge_provider_override.or(cfg.edge_provider);
        let effective_trust_edge = input
            .trust_edge_headers_override
            .unwrap_or(cfg.trust_edge_headers || input.edge_provider_override.is_some());
        let norm_headers = normalize_headers(&input.headers);
        let has_cf_ray = facts::has_non_empty_header(&norm_headers, "cf-ray");
        // When explicitly pinned to Cloudflare with `require_edge_ray: true`, a missing `cf-ray`
        // indicates a direct-to-origin bypass: fail closed on proxy/edge IP headers too so an
        // attacker cannot spoof `CF-Connecting-IP` as a Googlebot CIDR address.
        let proxy_headers_trusted = effective_trust_edge
            && !(effective_edge_provider == Some(EdgeProvider::Cloudflare)
                && cfg.require_edge_ray
                && !has_cf_ray);
        let ip = resolve_client_ip_with_provider(
            input.client_ip.as_deref(),
            &norm_headers,
            proxy_headers_trusted,
            effective_edge_provider,
        );
        let tier = if input.tier.is_empty() {
            "page"
        } else {
            input.tier.as_str()
        };

        let ctx = ClassifyContext {
            headers: &norm_headers,
            ip,
            explicit_asn: input.asn,
            require_edge_ray: cfg.require_edge_ray,
            trust_edge_headers: effective_trust_edge,
            edge_provider: effective_edge_provider,
            extra_verified_bot_headers: &cfg.extra_verified_bot_headers,
            browser_signal_verified: input.browser_signal_verified,
            web_bot_auth_agent: input.web_bot_auth_agent.as_deref(),
            browser_token_secret: cfg.browser_token_secret.as_deref(),
            browser_token_cookie_name: cfg.browser_token_cookie_name.as_deref(),
            now_unix: input.now_ms / 1000,
            intelligence: &self.intelligence,
            cloud_cidr_source: input.cloud_cidr_source.as_deref(),
            is_anonymizer: input.is_anonymizer,
            explicit_is_plain_http: input.is_plain_http,
        };
        let mut facts = FactSnapshot::from_classify_context_no_header_clone(
            &ctx,
            &input.method,
            &input.path,
            tier,
            input.authenticated,
            input.now_ms,
        );
        facts.headers = norm_headers;
        facts.is_mcp_path = is_mcp_path(&facts.path, &cfg.mcp_paths);
        if let Some(ref ja4) = input.ja4
            && !ja4.trim().is_empty()
        {
            facts.trusted_ja4 = Some(ja4.trim().to_string());
        }
        if let Some(ref h2) = input.h2_pseudo_order
            && !h2.trim().is_empty()
        {
            facts.trusted_h2_pseudo_order = Some(h2.trim().to_string());
        }
        facts.wire_header_order_hash = input.wire_header_order_hash.clone();
        facts.wire_header_order_drift = input.wire_header_order_drift || sketch_header_drift;
        facts.eval_channel = input.eval_channel;
        facts.expected_tenant_tag = self.bound_tenant_tag.clone();
        let net_bucket = facts.network_bucket.clone();

        let mut class = classify_facts(
            &facts,
            &cfg.extra_verified_bot_headers,
            cfg.browser_token_secret.as_deref(),
            cfg.browser_token_cookie_name.as_deref(),
            &self.intelligence,
        );

        let is_assistant = match class.bot_name.as_deref() {
            Some(name) => resolve_bot(&facts.ua, Some(name))
                .is_some_and(|def| def.is_assistant_or_link_preview()),
            None if class.bot_verification == BotVerification::NotApplicable => {
                facts
                    .claimed_bot
                    .is_some_and(|def| def.is_assistant_or_link_preview())
                    || class
                        .bot_category
                        .as_deref()
                        .is_some_and(is_assistant_or_link_preview_category)
            }
            None => class
                .bot_category
                .as_deref()
                .is_some_and(is_assistant_or_link_preview_category),
        };
        let is_human_relay = facts.is_human_relay;
        let is_anonymizer = facts.is_anonymizer;
        let is_mcp_request = facts.is_mcp_path;

        let pool = pool_for_client_kind(class.client_kind);
        let mut reasons = std::mem::take(&mut class.reasons);
        let mut evidence = std::mem::take(&mut class.evidence);

        let host_overlay = crate::remote_policy::resolve_host_policy_overlay(
            &self.intelligence.host_policies,
            input.host.as_deref(),
        );
        let effective_overlay_mode = host_overlay
            .and_then(|h| h.mode)
            .unwrap_or(self.intelligence.policy_overlay_mode);
        let overlay_enforcing =
            effective_mode == Mode::Live && effective_overlay_mode == PolicyOverlayMode::Enforce;
        let overlay_shadow_on_live = effective_mode == Mode::Live && !overlay_enforcing;
        let has_l3_spoof = class.signals.iter().any(|s| s.category() == "browser_l3");
        let l3_headless = has_l3_headless_signal(&class.signals);
        let has_any_bot_policies = !cfg.local_block.is_empty()
            || !self.intelligence.bot_policies.is_empty()
            || host_overlay.is_some_and(|h| !h.bot_policies.is_empty());
        let (bot_family, resolved_def) = if !has_any_bot_policies {
            (None, None)
        } else {
            resolve_request_bot_family(&facts, &class, l3_headless)
        };
        let matched_remote = bot_family.as_deref().and_then(|fam| {
            host_overlay
                .and_then(|h| h.bot_policies.get(fam))
                .or_else(|| self.intelligence.bot_policies.get(fam))
                .map(|&act| (fam, act))
        });
        let is_verified_identity = matches!(
            class.bot_verification,
            BotVerification::VerifiedWba | BotVerification::VerifiedOfficialIp
        );
        let is_spoofed_or_l3 = class.bot_verification == BotVerification::SpoofedImposter
            || class.client_kind == ClientKind::SpoofedBrowser
            || has_l3_spoof;

        let mut shadow_policy_conclusion: Option<Conclusion> = None;
        let mut remote_rate_limit = false;
        let mut remote_policy_allow_verified = false;
        let mut skip_desktop_linux_chrome = false;

        let push_policy_signal = host_policy_eval::push_policy_signal;

        let stamp_policy_bot = |bot_name: &mut Option<String>, family: &str| {
            *bot_name = Some(canonicalize_policy_bot_name(
                bot_name.as_deref(),
                resolved_def,
                family,
            ));
        };

        let local_target = resolved_def.filter(|d| cfg.local_block.matches(d));
        // A shadow sitemap decision would otherwise short-circuit an explicit live block.
        // In live mode retain the configured sitemap response, including a stealth 404.
        if local_target.is_none() || effective_mode == Mode::Live {
            // 0. Sitemap Protection Gate (runs before Step 1A/1B locks, authenticated_exempt, and
            // remote policies so unverified/spoofed callers, legacy boolean markers, and non-search
            // bots cannot enumerate sitemaps; verified search crawlers continue untouched to 1A/1B).
            if let Some(decision) = crate::sitemap::evaluate_sitemap_gate(
                &cfg.sitemap_protection,
                &input.path,
                effective_mode,
                input.authenticated,
                &class,
                net_bucket.clone(),
                pool,
                &mut reasons,
                &mut evidence,
            ) {
                return PreStatefulOutcome::Decided(Box::new(decision));
            }

            // 0B. Remote host-scoped sitemap protection (from signed `PolicyOverlay` v2), respecting
            // Shadow monotonicity: remote `Shadow` on local `Live` records counterfactual shadow only.
            match host_policy_eval::evaluate_remote_host_sitemap(
                host_overlay,
                &input.path,
                effective_mode,
                input.authenticated,
                overlay_enforcing,
                overlay_shadow_on_live,
                &class,
                net_bucket.clone(),
                pool,
                &mut reasons,
                &mut evidence,
            ) {
                host_policy_eval::HostSitemapOutcome::Continue => {}
                host_policy_eval::HostSitemapOutcome::Decided(d) => {
                    return PreStatefulOutcome::Decided(d);
                }
                host_policy_eval::HostSitemapOutcome::ShadowDeny => {
                    shadow_policy_conclusion = Some(Conclusion::Deny);
                }
            }
        }

        // 1A. Primary Search Engine Protection Lock: verified Googlebot/Bingbot are NEVER denied,
        // throttled, or challenged by local or remote host overlays (only concurrency-isolated).
        if cfg.search_engine_protection_lock
            && class.client_kind == ClientKind::VerifiedSearchPrimary
        {
            return PreStatefulOutcome::SearchEngineProtected(Box::new(EvalStageContext {
                ip,
                net_bucket,
                class,
                is_assistant,
                is_human_relay,
                is_anonymizer,
                is_mcp_path: is_mcp_request,
                pool,
                reasons,
                evidence,
                remote_rate_limit: false,
                remote_policy_allow_verified: false,
                shadow_policy_conclusion: None,
            }));
        }

        // 1B. VerifiedSearch protection lock: stays locked when no remote restriction is
        // actively enforced (zero-regression for empty overlays, Shadow overlays, and Allow).
        if cfg.search_engine_protection_lock
            && class.client_kind == ClientKind::VerifiedSearch
            && (!overlay_enforcing
                || matched_remote.is_none()
                || matches!(matched_remote, Some((_, RemoteBotAction::Allow))))
        {
            if let Some((family, action)) = matched_remote {
                match action {
                    RemoteBotAction::Allow => {
                        push_policy_signal(
                            SignalId::PolicyRemoteBotAllow,
                            family,
                            "allowed by workspace policy",
                            0,
                            EvidenceKind::Protective,
                            &mut reasons,
                            &mut evidence,
                        );
                    }
                    RemoteBotAction::RateLimit => {
                        push_policy_signal(
                            SignalId::PolicyRemoteBotRateLimit,
                            family,
                            "rate-limited by workspace policy",
                            0,
                            EvidenceKind::Context,
                            &mut reasons,
                            &mut evidence,
                        );
                    }
                    RemoteBotAction::Challenge => {
                        let weight = SignalId::PolicyRemoteBotChallenge.default_weight();
                        stamp_policy_bot(&mut class.bot_name, family);
                        push_policy_signal(
                            SignalId::PolicyRemoteBotChallenge,
                            family,
                            "challenged by workspace policy",
                            if overlay_shadow_on_live {
                                0
                            } else {
                                i16::from(weight)
                            },
                            EvidenceKind::Context,
                            &mut reasons,
                            &mut evidence,
                        );
                        if effective_mode == Mode::Shadow {
                            return PreStatefulOutcome::Decided(Box::new(build_decision(
                                Mode::Shadow,
                                Conclusion::Challenge,
                                class.risk_score.max(weight),
                                class.confidence,
                                class.confidence_band,
                                class.bot_verification,
                                class.client_kind,
                                class.traffic_category,
                                class.bot_name,
                                class.bot_category,
                                class.asn,
                                net_bucket,
                                Vec::new(),
                                Some(pool),
                                false,
                                0,
                                None,
                                reasons,
                                class.privacy_signals,
                                evidence,
                            )));
                        }
                        shadow_policy_conclusion = Some(Conclusion::Challenge);
                    }
                    RemoteBotAction::Block => {
                        let weight = SignalId::PolicyRemoteBotBlock.default_weight();
                        stamp_policy_bot(&mut class.bot_name, family);
                        push_policy_signal(
                            SignalId::PolicyRemoteBotBlock,
                            family,
                            "blocked by workspace policy",
                            if overlay_shadow_on_live {
                                0
                            } else {
                                i16::from(weight)
                            },
                            EvidenceKind::Risk,
                            &mut reasons,
                            &mut evidence,
                        );
                        if effective_mode == Mode::Shadow {
                            return PreStatefulOutcome::Decided(Box::new(build_decision(
                                Mode::Shadow,
                                Conclusion::Deny,
                                class.risk_score.max(weight),
                                class.confidence,
                                class.confidence_band,
                                class.bot_verification,
                                class.client_kind,
                                class.traffic_category,
                                class.bot_name,
                                class.bot_category,
                                class.asn,
                                net_bucket,
                                Vec::new(),
                                Some(pool),
                                false,
                                0,
                                None,
                                reasons,
                                class.privacy_signals,
                                evidence,
                            )));
                        }
                        shadow_policy_conclusion = Some(Conclusion::Deny);
                    }
                }
            }
            return PreStatefulOutcome::SearchEngineProtected(Box::new(EvalStageContext {
                ip,
                net_bucket,
                class,
                is_assistant,
                is_human_relay,
                is_anonymizer,
                is_mcp_path: is_mcp_request,
                pool,
                reasons,
                evidence,
                remote_rate_limit: false,
                remote_policy_allow_verified: false,
                shadow_policy_conclusion,
            }));
        }

        // 2. Authenticated principal bypass (apps verify sessions/API keys before calling protect).
        if input.authenticated && cfg.exempt_authenticated {
            let sig = SignalId::AuthenticatedExempt;
            reasons.push(sig.code().to_string());
            evidence.push(EvidenceItem {
                code: sig.code().to_string(),
                category: sig.category().to_string(),
                delta: 0,
                observed: "authenticated session".to_string(),
                expected: "exempt authenticated principal".to_string(),
                kind: EvidenceKind::Protective,
            });
            return PreStatefulOutcome::AuthenticatedExempt(Box::new(EvalStageContext {
                ip,
                net_bucket,
                class,
                is_assistant,
                is_human_relay,
                is_anonymizer,
                is_mcp_path: is_mcp_request,
                pool,
                reasons,
                evidence,
                remote_rate_limit: false,
                remote_policy_allow_verified: false,
                shadow_policy_conclusion: None,
            }));
        }

        // An explicit local denial precedes cloud allow rules. It does not promote the
        // rest of the preset, and respects per-request mode changes and the locks above.
        if let Some(def) = local_target {
            return PreStatefulOutcome::Decided(Box::new(local_block::deny(
                input.mode_override.unwrap_or(cfg.local_block.mode),
                def,
                class,
                net_bucket,
                pool,
                reasons,
                evidence,
            )));
        }

        let ua = facts.ua.as_str();
        let now_unix = facts.now_unix;

        // Helper closure: checks whether a valid Proof-of-Work clearance token satisfies a Challenge
        // gate. Hard denies, verified-bot imposters, and L3-caught spoofed browsers NEVER bypass
        // via PoW, and cleared requests still pass through Step 4 rate limiting and Step 5 admission.
        let check_pow_clearance = |risk_score: u8,
                                   bot_verification: BotVerification,
                                   reasons: &mut Vec<String>,
                                   evidence: &mut Vec<EvidenceItem>|
         -> bool {
            if bot_verification == BotVerification::SpoofedImposter || has_l3_spoof {
                return false;
            }
            let Some(secret) = cfg
                .pow_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    cfg.browser_token_secret
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
            else {
                return false;
            };
            let candidates = pow::extract_pow_clearances_from_headers(
                &facts.headers,
                cfg.pow_cookie_name.as_deref(),
            );
            if candidates.is_empty() {
                return false;
            }
            let min_difficulty = normalize_pow_min_difficulty(cfg.pow_min_difficulty)
                .unwrap_or_else(|| pow::difficulty_for_risk(risk_score));
            for token in candidates {
                let verdict = pow::verify_pow_clearance(
                    secret.as_bytes(),
                    token,
                    ua,
                    net_bucket.as_deref(),
                    now_unix,
                    min_difficulty,
                );
                if verdict.valid {
                    let solved_bits = verdict
                        .payload
                        .as_ref()
                        .map(|p| p.difficulty)
                        .unwrap_or(min_difficulty);
                    let sig = SignalId::PowClearanceVerified;
                    if !reasons.iter().any(|r| r == sig.code()) {
                        reasons.push(sig.code().to_string());
                        evidence.push(EvidenceItem {
                            code: sig.code().to_string(),
                            category: sig.category().to_string(),
                            delta: 0,
                            observed: format!("verified PoW clearance ({solved_bits}-bit)"),
                            expected: format!(">= {min_difficulty}-bit proof of work"),
                            kind: EvidenceKind::Protective,
                        });
                    }
                    return true;
                }
            }
            false
        };

        // 3A. Remote bot-family Block (highest-priority restrictive override).
        if let Some((family, RemoteBotAction::Block)) = matched_remote {
            let weight = SignalId::PolicyRemoteBotBlock.default_weight();
            stamp_policy_bot(&mut class.bot_name, family);
            push_policy_signal(
                SignalId::PolicyRemoteBotBlock,
                family,
                "blocked by workspace policy",
                if overlay_shadow_on_live {
                    0
                } else {
                    i16::from(weight)
                },
                EvidenceKind::Risk,
                &mut reasons,
                &mut evidence,
            );
            if overlay_enforcing || effective_mode == Mode::Shadow {
                return PreStatefulOutcome::Decided(Box::new(build_decision(
                    effective_mode,
                    Conclusion::Deny,
                    class.risk_score.max(weight),
                    class.confidence,
                    class.confidence_band,
                    class.bot_verification,
                    class.client_kind,
                    class.traffic_category,
                    class.bot_name,
                    class.bot_category,
                    class.asn,
                    net_bucket,
                    Vec::new(),
                    Some(pool),
                    false,
                    0,
                    None,
                    reasons,
                    class.privacy_signals,
                    evidence,
                )));
            }
            shadow_policy_conclusion = Some(Conclusion::Deny);
        }

        // 3B. Spoofed browser enforcement (always precedes Allow / Challenge / RateLimit so no
        // remote policy or PoW clearance can weaken `spoofed_action = Deny` / `Challenge`).
        let spoofed_action = cfg.effective_spoofed_action();
        if class.client_kind == ClientKind::SpoofedBrowser
            && matches!(spoofed_action, Conclusion::Challenge | Conclusion::Deny)
        {
            let cleared = spoofed_action == Conclusion::Challenge
                && check_pow_clearance(
                    class.risk_score,
                    class.bot_verification,
                    &mut reasons,
                    &mut evidence,
                );
            if !cleared {
                reasons.push(SignalId::PolicySpoofedBrowser.code().to_string());
                return PreStatefulOutcome::Decided(Box::new(build_decision(
                    effective_mode,
                    spoofed_action,
                    class.risk_score,
                    class.confidence,
                    class.confidence_band,
                    class.bot_verification,
                    class.client_kind,
                    class.traffic_category,
                    class.bot_name,
                    class.bot_category,
                    class.asn,
                    net_bucket,
                    Vec::new(),
                    Some(pool),
                    false,
                    0,
                    None,
                    reasons,
                    class.privacy_signals,
                    evidence,
                )));
            }
        }

        // 3C. Remote bot-family Allow (strictly split on verified identity; never skips Stage 4).
        if let Some((family, RemoteBotAction::Allow)) = matched_remote {
            if is_verified_identity && !is_spoofed_or_l3 {
                push_policy_signal(
                    SignalId::PolicyRemoteBotAllow,
                    family,
                    "allowed verified bot by workspace policy",
                    0,
                    EvidenceKind::Protective,
                    &mut reasons,
                    &mut evidence,
                );
                if overlay_enforcing {
                    remote_policy_allow_verified = true;
                }
            } else if !is_verified_identity
                && !is_spoofed_or_l3
                && !resolved_def.is_some_and(|d| d.verifiable_by_ip)
                && !matches!(
                    class.client_kind,
                    ClientKind::SpoofedBrowser
                        | ClientKind::StaleBrowser
                        | ClientKind::HostingScraper
                        | ClientKind::ProxySeller
                )
                && !facts.claims_browser_for_hosting_check()
                && !class.signals.contains(&SignalId::InvalidBrowserToken)
            {
                push_policy_signal(
                    SignalId::PolicyRemoteBotAllow,
                    family,
                    "allowed unverified bot by workspace policy (rate limits still apply)",
                    0,
                    EvidenceKind::Protective,
                    &mut reasons,
                    &mut evidence,
                );
                if overlay_enforcing {
                    skip_desktop_linux_chrome = true;
                }
            }
        }

        let stale_action = cfg.effective_stale_browser_action();
        let has_stale_signal = class.client_kind == ClientKind::StaleBrowser
            || class.signals.contains(&SignalId::StaleChromeMajor);

        // 3D. Remote bot-family Challenge (skips futile PoW when stale_action == Deny; PoW
        // clearance continues through remaining Stage 3 + Stage 4/5).
        if let Some((family, RemoteBotAction::Challenge)) = matched_remote
            && !(has_stale_signal && stale_action == Conclusion::Deny)
        {
            let sig = SignalId::PolicyRemoteBotChallenge;
            let weight = sig.default_weight();
            let challenge_risk = class.risk_score.max(weight);
            if overlay_enforcing {
                let cleared = check_pow_clearance(
                    challenge_risk,
                    class.bot_verification,
                    &mut reasons,
                    &mut evidence,
                );
                if !cleared {
                    stamp_policy_bot(&mut class.bot_name, family);
                    push_policy_signal(
                        sig,
                        family,
                        "challenged by workspace policy",
                        i16::from(weight),
                        EvidenceKind::Context,
                        &mut reasons,
                        &mut evidence,
                    );
                    return PreStatefulOutcome::Decided(Box::new(build_decision(
                        Mode::Live,
                        Conclusion::Challenge,
                        challenge_risk,
                        class.confidence,
                        class.confidence_band,
                        class.bot_verification,
                        class.client_kind,
                        class.traffic_category,
                        class.bot_name,
                        class.bot_category,
                        class.asn,
                        net_bucket,
                        Vec::new(),
                        Some(pool),
                        false,
                        0,
                        None,
                        reasons,
                        class.privacy_signals,
                        evidence,
                    )));
                }
            } else if effective_mode == Mode::Shadow {
                stamp_policy_bot(&mut class.bot_name, family);
                push_policy_signal(
                    sig,
                    family,
                    "challenged by workspace policy",
                    i16::from(weight),
                    EvidenceKind::Context,
                    &mut reasons,
                    &mut evidence,
                );
                return PreStatefulOutcome::Decided(Box::new(build_decision(
                    Mode::Shadow,
                    Conclusion::Challenge,
                    challenge_risk,
                    class.confidence,
                    class.confidence_band,
                    class.bot_verification,
                    class.client_kind,
                    class.traffic_category,
                    class.bot_name,
                    class.bot_category,
                    class.asn,
                    net_bucket,
                    Vec::new(),
                    Some(pool),
                    false,
                    0,
                    None,
                    reasons,
                    class.privacy_signals,
                    evidence,
                )));
            } else {
                stamp_policy_bot(&mut class.bot_name, family);
                push_policy_signal(
                    sig,
                    family,
                    "challenged by workspace policy",
                    0,
                    EvidenceKind::Context,
                    &mut reasons,
                    &mut evidence,
                );
                shadow_policy_conclusion = Some(Conclusion::Challenge);
            }
        }

        // 3E. Remote bot-family RateLimit (tightens Stage 4 via TierAllowance::tighter_of).
        if let Some((family, RemoteBotAction::RateLimit)) = matched_remote {
            push_policy_signal(
                SignalId::PolicyRemoteBotRateLimit,
                family,
                "rate-limited by workspace policy",
                0,
                EvidenceKind::Context,
                &mut reasons,
                &mut evidence,
            );
            if overlay_enforcing {
                remote_rate_limit = true;
            }
        }

        // 3E-host. Host-scoped typed `PolicyAst` rules from `PolicyOverlay` v2.
        if let Some(host_ov) = host_overlay {
            let host_fx = host_policy_eval::evaluate_host_policy_rules(
                &host_policy_eval::HostRulesInput {
                    host_overlay: host_ov,
                    facts: &facts,
                    class: &class,
                    resolved_def,
                    effective_mode,
                    overlay_enforcing,
                    is_verified_identity,
                    is_spoofed_or_l3,
                    net_bucket: net_bucket.clone(),
                    pool,
                },
                &mut reasons,
                &mut evidence,
                check_pow_clearance,
            );
            if let Some(decided) = host_fx.decided {
                return PreStatefulOutcome::Decided(decided);
            }
            if let Some(sc) = host_fx.shadow_policy_conclusion {
                shadow_policy_conclusion = shadow_policy_conclusion.or(Some(sc));
            }
            if host_fx.remote_rate_limit {
                remote_rate_limit = true;
            }
            if host_fx.remote_policy_allow_verified {
                remote_policy_allow_verified = true;
            }
            if host_fx.skip_desktop_linux_chrome {
                skip_desktop_linux_chrome = true;
            }
        }

        // 3F. Remaining Stage 3 checks (stale browser + desktop Linux Chrome).
        if !remote_policy_allow_verified
            && has_stale_signal
            && matches!(stale_action, Conclusion::Challenge | Conclusion::Deny)
        {
            let cleared = stale_action == Conclusion::Challenge
                && check_pow_clearance(
                    class.risk_score,
                    class.bot_verification,
                    &mut reasons,
                    &mut evidence,
                );
            if !cleared {
                reasons.push(SignalId::PolicyStaleBrowser.code().to_string());
                return PreStatefulOutcome::Decided(Box::new(build_decision(
                    effective_mode,
                    stale_action,
                    class.risk_score,
                    class.confidence,
                    class.confidence_band,
                    class.bot_verification,
                    class.client_kind,
                    class.traffic_category,
                    class.bot_name,
                    class.bot_category,
                    class.asn,
                    net_bucket,
                    Vec::new(),
                    Some(pool),
                    false,
                    0,
                    None,
                    reasons,
                    class.privacy_signals,
                    evidence,
                )));
            }
        }

        if !remote_policy_allow_verified
            && !skip_desktop_linux_chrome
            && cfg.effective_challenge_desktop_linux_chrome()
            && class.is_desktop_linux_chrome
            && matches!(
                class.client_kind,
                ClientKind::BrowserUnverified | ClientKind::HostingScraper | ClientKind::Program
            )
        {
            let sig = SignalId::PolicyDesktopLinuxChromeChallenge;
            let challenge_risk = class.risk_score.max(sig.default_weight());
            let cleared = check_pow_clearance(
                challenge_risk,
                class.bot_verification,
                &mut reasons,
                &mut evidence,
            );
            if !cleared {
                reasons.push(sig.code().to_string());
                return PreStatefulOutcome::Decided(Box::new(build_decision(
                    effective_mode,
                    Conclusion::Challenge,
                    challenge_risk,
                    class.confidence,
                    class.confidence_band,
                    class.bot_verification,
                    class.client_kind,
                    class.traffic_category,
                    class.bot_name,
                    class.bot_category,
                    class.asn,
                    net_bucket,
                    Vec::new(),
                    Some(pool),
                    false,
                    0,
                    None,
                    reasons,
                    class.privacy_signals,
                    evidence,
                )));
            }
        }

        PreStatefulOutcome::PassedPolicy(Box::new(EvalStageContext {
            ip,
            net_bucket,
            class,
            is_assistant,
            is_human_relay,
            is_anonymizer,
            is_mcp_path: is_mcp_request,
            pool,
            reasons,
            evidence,
            remote_rate_limit,
            remote_policy_allow_verified,
            shadow_policy_conclusion,
        }))
    }
}

#[cfg(test)]
mod datacenter_tests;
#[cfg(test)]
mod remote_policy_tests;
#[cfg(test)]
mod sitemap_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_parity;
#[cfg(test)]
mod tests_security;

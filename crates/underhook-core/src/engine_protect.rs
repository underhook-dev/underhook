use crate::admission::AdmissionPool;
use crate::classify::{ClientKind, ConfidenceBand};
use crate::engine_types::{
    Decision, ProtectInput, build_bucket_key_specs_with_options, build_decision,
    resolve_bucket_spec_and_reason, retry_after_seconds,
};
use crate::presets::{Conclusion, Mode, UnderhookConfig};
use crate::signals::SignalId;
use crate::{
    EvalStageContext, PreStatefulOutcome, UnderhookEngine, resolve_allowance_profile_for_ctx,
};

impl UnderhookEngine {
    pub fn protect(&mut self, input: &ProtectInput) -> Decision {
        let cfg = self.config.clone();
        self.protect_with_config(&cfg, input)
    }

    /// Stateful protection using an explicit `UnderhookConfig` (used by forked gateways
    /// sharing one `UnderhookEngine` with independent per-wrapper configs and admission caps).
    pub fn protect_with_config(&mut self, cfg: &UnderhookConfig, input: &ProtectInput) -> Decision {
        let effective_mode = input.mode_override.unwrap_or(cfg.mode);
        let is_live = effective_mode == Mode::Live;

        // Track temporal wire header-order drift in bounded sketch before Stage 1-3 evaluation.
        let mut sketch_drift = false;
        if let Some(ref wire_hash) = input.wire_header_order_hash
            && !wire_hash.is_empty()
        {
            let ua = input
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            let ip_key = input
                .client_ip
                .as_deref()
                .and_then(crate::ip::parse_ip)
                .map(crate::ip::network_bucket)
                .unwrap_or_default();
            let tier = if input.tier.is_empty() {
                "page"
            } else {
                input.tier.as_str()
            };
            sketch_drift = self.header_order_sketch.observe_and_detect_drift(
                &ip_key,
                ua,
                &input.method,
                tier,
                wire_hash,
            );
        }

        let ctx = match self.evaluate_stages_1_to_3_with_drift(cfg, input, sketch_drift) {
            PreStatefulOutcome::SearchEngineProtected(mut ctx) => {
                let mut slot_acquired = false;
                let mut conclusion = Conclusion::Allow;
                let mut retry_after = 0;
                if input.acquire_slot {
                    if self
                        .admission
                        .try_acquire_with_config(&cfg.admission, ctx.pool, is_live)
                    {
                        slot_acquired = is_live;
                    } else {
                        conclusion = Conclusion::Shed;
                        retry_after = cfg.admission.retry_after_seconds;
                        ctx.reasons
                            .push(SignalId::AdmissionPoolSaturated.code().to_string());
                    }
                }
                let mut decision = build_decision(
                    effective_mode,
                    conclusion,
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
                    slot_acquired,
                    retry_after,
                    None,
                    ctx.reasons,
                    ctx.class.privacy_signals,
                    ctx.evidence,
                );
                if decision.enforced_conclusion == Conclusion::Allow {
                    decision.shadow_policy_conclusion = ctx.shadow_policy_conclusion;
                }
                return decision;
            }
            PreStatefulOutcome::AuthenticatedExempt(ctx) => {
                let mut slot_acquired = false;
                if input.acquire_slot
                    && self.admission.try_acquire_with_config(
                        &cfg.admission,
                        AdmissionPool::VerifiedBrowser,
                        is_live,
                    )
                {
                    slot_acquired = is_live;
                }
                return build_decision(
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
                    slot_acquired,
                    0,
                    None,
                    ctx.reasons,
                    ctx.class.privacy_signals,
                    ctx.evidence,
                );
            }
            PreStatefulOutcome::Decided(decision) => return *decision,
            PreStatefulOutcome::PassedPolicy(ctx) => *ctx,
        };

        let tier = if input.tier.is_empty() {
            "page"
        } else {
            input.tier.as_str()
        };
        let share = cfg.effective_process_share();
        let (allowance_profile, allowance) = resolve_allowance_profile_for_ctx(cfg, &ctx, tier);
        let EvalStageContext {
            ip,
            net_bucket,
            class,
            is_assistant: _,
            is_human_relay,
            is_anonymizer,
            is_mcp_path: is_mcp_request,
            pool,
            mut reasons,
            evidence,
            remote_rate_limit: _,
            remote_policy_allow_verified: _,
            shadow_policy_conclusion,
        } = ctx;
        let include_unverified_browser_net = cfg.unverified_browser_allowance.is_some()
            && class.client_kind == ClientKind::BrowserUnverified
            && !is_human_relay
            && !is_anonymizer
            && !is_mcp_request;
        let bucket_keys = build_bucket_key_specs_with_options(
            class.client_kind,
            class.asn,
            input.principal_id.as_deref(),
            ip,
            net_bucket.as_deref(),
            tier,
            allowance_profile,
            include_unverified_browser_net,
        );

        // Atomic multi-bucket + admission check: evaluate every bucket with `commit = false`
        // first so a denial on the network bucket or admission pool never leaks tokens from
        // earlier buckets.
        let mut remaining: Option<u64> = None;

        for key_spec in &bucket_keys {
            let (bucket_spec, reason_sig) =
                resolve_bucket_spec_and_reason(cfg, &allowance, class.client_kind, share, key_spec);
            let map_key = key_spec.in_process_key();
            let out = self
                .buckets
                .check(&map_key, bucket_spec, input.cost, input.now_ms, false);
            remaining = Some(remaining.map_or(out.remaining, |r| r.min(out.remaining)));
            if !out.allowed {
                reasons.push(reason_sig.code().to_string());
                return build_decision(
                    effective_mode,
                    Conclusion::Throttle,
                    class.risk_score.max(reason_sig.default_weight()),
                    class.confidence,
                    class.confidence_band,
                    class.bot_verification,
                    class.client_kind,
                    class.traffic_category,
                    class.bot_name,
                    class.bot_category,
                    class.asn,
                    net_bucket,
                    bucket_keys,
                    Some(pool),
                    false,
                    retry_after_seconds(out.retry_after_ms),
                    Some(out.remaining),
                    reasons,
                    class.privacy_signals,
                    evidence,
                );
            }
        }

        // 5. Pool-isolated concurrency admission control (stops residential-proxy 502 outages).
        let mut slot_acquired = false;
        if input.acquire_slot {
            if self
                .admission
                .try_acquire_with_config(&cfg.admission, pool, is_live)
            {
                slot_acquired = is_live;
            } else {
                let sig = SignalId::AdmissionPoolSaturated;
                reasons.push(sig.code().to_string());
                return build_decision(
                    effective_mode,
                    Conclusion::Shed,
                    class.risk_score.max(sig.default_weight()),
                    class.confidence,
                    class.confidence_band,
                    class.bot_verification,
                    class.client_kind,
                    class.traffic_category,
                    class.bot_name,
                    class.bot_category,
                    class.asn,
                    net_bucket,
                    bucket_keys,
                    Some(pool),
                    false,
                    cfg.admission.retry_after_seconds,
                    remaining,
                    reasons,
                    class.privacy_signals,
                    evidence,
                );
            }
        }

        // All rate-limit and admission checks passed; commit bucket deductions atomically.
        remaining = None;
        for key_spec in &bucket_keys {
            let (bucket_spec, _) =
                resolve_bucket_spec_and_reason(cfg, &allowance, class.client_kind, share, key_spec);
            let map_key = key_spec.in_process_key();
            let out = self
                .buckets
                .check(&map_key, bucket_spec, input.cost, input.now_ms, true);
            remaining = Some(remaining.map_or(out.remaining, |r| r.min(out.remaining)));
        }

        let mut decision = build_decision(
            effective_mode,
            Conclusion::Allow,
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
            bucket_keys,
            Some(pool),
            slot_acquired,
            0,
            remaining,
            reasons,
            class.privacy_signals,
            evidence,
        );
        if decision.enforced_conclusion == Conclusion::Allow {
            decision.shadow_policy_conclusion = shadow_policy_conclusion;
        }
        decision
    }
}

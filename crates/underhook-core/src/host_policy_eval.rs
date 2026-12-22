//! Evaluation of host-scoped `PolicyOverlay` v2 rules (sitemap protection and typed `PolicyAst`).

use crate::admission::AdmissionPool;
use crate::classify::{
    BotVerification, ClassificationResult, ClientKind, EvidenceItem, EvidenceKind,
};
use crate::engine_types::{Decision, build_decision};
use crate::facts::FactSnapshot;
use crate::policy_ast::{PolicyAction, PolicyEvalContext};
use crate::presets::{Conclusion, Mode};
use crate::remote_policy::{
    HostPolicyOverlay, conclusion_for_host_shadow, match_host_policy_rule,
    signal_for_host_policy_action,
};
use crate::signals::SignalId;
use crate::sitemap;
use crate::taxonomy::BotDefinition;

/// Outcome of evaluating a remote host-scoped sitemap protection overlay.
pub(crate) enum HostSitemapOutcome {
    Continue,
    Decided(Box<Decision>),
    ShadowDeny,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_remote_host_sitemap(
    host_overlay: Option<&HostPolicyOverlay>,
    path: &str,
    effective_mode: Mode,
    authenticated: bool,
    overlay_enforcing: bool,
    overlay_shadow_on_live: bool,
    class: &ClassificationResult,
    net_bucket: Option<String>,
    pool: AdmissionPool,
    reasons: &mut Vec<String>,
    evidence: &mut Vec<EvidenceItem>,
) -> HostSitemapOutcome {
    let Some(remote_sitemap) = host_overlay.and_then(|h| h.sitemap.as_ref()) else {
        return HostSitemapOutcome::Continue;
    };
    if !remote_sitemap.is_enabled() {
        return HostSitemapOutcome::Continue;
    }
    if overlay_enforcing || effective_mode == Mode::Shadow {
        if let Some(decision) = sitemap::evaluate_sitemap_gate(
            remote_sitemap,
            path,
            effective_mode,
            authenticated,
            class,
            net_bucket,
            pool,
            reasons,
            evidence,
        ) {
            return HostSitemapOutcome::Decided(Box::new(decision));
        }
        return HostSitemapOutcome::Continue;
    }
    if overlay_shadow_on_live {
        let mut shadow_reasons = Vec::new();
        let mut shadow_evidence = Vec::new();
        if sitemap::evaluate_sitemap_gate(
            remote_sitemap,
            path,
            Mode::Shadow,
            authenticated,
            class,
            net_bucket,
            pool,
            &mut shadow_reasons,
            &mut shadow_evidence,
        )
        .is_some()
        {
            for r in shadow_reasons {
                if !reasons.iter().any(|existing| existing == &r) {
                    reasons.push(r);
                }
            }
            for mut ev in shadow_evidence {
                ev.delta = 0;
                ev.kind = EvidenceKind::Context;
                evidence.push(ev);
            }
            return HostSitemapOutcome::ShadowDeny;
        }
    }
    HostSitemapOutcome::Continue
}

/// Inputs bundled for Stage `3E-host` remote host-scoped `PolicyAst` rule evaluation.
pub(crate) struct HostRulesInput<'a> {
    pub host_overlay: &'a HostPolicyOverlay,
    pub facts: &'a FactSnapshot,
    pub class: &'a ClassificationResult,
    pub resolved_def: Option<&'static BotDefinition>,
    pub effective_mode: Mode,
    pub overlay_enforcing: bool,
    pub is_verified_identity: bool,
    pub is_spoofed_or_l3: bool,
    pub net_bucket: Option<String>,
    pub pool: AdmissionPool,
}

/// Mutations applied back to the calling evaluation stage when no immediate decision terminates.
#[derive(Default)]
pub(crate) struct HostRulesEffects {
    pub decided: Option<Box<Decision>>,
    pub shadow_policy_conclusion: Option<Conclusion>,
    pub remote_rate_limit: bool,
    pub remote_policy_allow_verified: bool,
    pub skip_desktop_linux_chrome: bool,
}

fn push_reason_once(reasons: &mut Vec<String>, code: &str) {
    if !reasons.iter().any(|r| r == code) {
        reasons.push(code.to_string());
    }
}

pub(crate) fn push_policy_signal(
    sig: SignalId,
    family: &str,
    expected: &str,
    delta: i16,
    kind: EvidenceKind,
    reasons: &mut Vec<String>,
    evidence: &mut Vec<EvidenceItem>,
) {
    push_reason_once(reasons, sig.code());
    evidence.push(EvidenceItem {
        code: sig.code().to_string(),
        category: sig.category().to_string(),
        delta,
        observed: format!("bot family {family}"),
        expected: expected.to_string(),
        kind,
    });
}

fn build_host_decision(
    input: &HostRulesInput<'_>,
    conclusion: Conclusion,
    risk_score: u8,
    reasons: Vec<String>,
    evidence: Vec<EvidenceItem>,
) -> Box<Decision> {
    Box::new(build_decision(
        input.effective_mode,
        conclusion,
        risk_score,
        input.class.confidence,
        input.class.confidence_band,
        input.class.bot_verification,
        input.class.client_kind,
        input.class.traffic_category,
        input.class.bot_name.clone(),
        input.class.bot_category.clone(),
        input.class.asn,
        input.net_bucket.clone(),
        Vec::new(),
        Some(input.pool),
        false,
        0,
        None,
        reasons,
        input.class.privacy_signals.clone(),
        evidence,
    ))
}

pub(crate) fn evaluate_host_policy_rules<F>(
    input: &HostRulesInput<'_>,
    reasons: &mut Vec<String>,
    evidence: &mut Vec<EvidenceItem>,
    check_pow_clearance: F,
) -> HostRulesEffects
where
    F: FnOnce(u8, BotVerification, &mut Vec<String>, &mut Vec<EvidenceItem>) -> bool,
{
    let mut effects = HostRulesEffects::default();
    let skip_for_verified_search = input.host_overlay.preserve_verified_search
        && matches!(
            input.class.client_kind,
            ClientKind::VerifiedSearchPrimary | ClientKind::VerifiedSearch
        );
    if input.host_overlay.rules.is_empty() || skip_for_verified_search {
        return effects;
    }

    let policy_ctx = PolicyEvalContext::from_snapshot(
        input.facts,
        input.class.client_kind,
        input.class.bot_verification,
        &input.class.signals,
    );
    let rule_match = match_host_policy_rule(&input.host_overlay.rules, &policy_ctx);

    if let Some(shadow_hit) = rule_match.shadow_only {
        let sig = signal_for_host_policy_action(shadow_hit.action);
        push_reason_once(reasons, sig.code());
        evidence.push(EvidenceItem {
            code: sig.code().to_string(),
            category: sig.category().to_string(),
            delta: 0,
            observed: format!("host shadow rule {}", shadow_hit.rule_id),
            expected: format!("shadow host action {:?}", shadow_hit.action),
            kind: EvidenceKind::Context,
        });
        effects.shadow_policy_conclusion = conclusion_for_host_shadow(shadow_hit.action);
    }

    let Some(matched_rule) = rule_match.active else {
        return effects;
    };
    let sig = signal_for_host_policy_action(matched_rule.action);
    let rule_enforcing = input.overlay_enforcing;
    let rule_shadow_on_live = input.effective_mode == Mode::Live && !rule_enforcing;
    let weight = sig.default_weight();
    let kind = match matched_rule.action {
        PolicyAction::Allow => EvidenceKind::Protective,
        PolicyAction::Deny => EvidenceKind::Risk,
        _ => EvidenceKind::Context,
    };

    match matched_rule.action {
        PolicyAction::Allow => {
            let safe_unverified_allow = !input.is_verified_identity
                && !input.is_spoofed_or_l3
                && !input.resolved_def.is_some_and(|d| d.verifiable_by_ip)
                && !matches!(
                    input.class.client_kind,
                    ClientKind::SpoofedBrowser
                        | ClientKind::StaleBrowser
                        | ClientKind::HostingScraper
                        | ClientKind::ProxySeller
                )
                && !input.facts.claims_browser_for_hosting_check()
                && !input.class.signals.contains(&SignalId::InvalidBrowserToken);
            if (input.is_verified_identity && !input.is_spoofed_or_l3) || safe_unverified_allow {
                push_reason_once(reasons, sig.code());
                evidence.push(EvidenceItem {
                    code: sig.code().to_string(),
                    category: sig.category().to_string(),
                    delta: 0,
                    observed: format!("host rule {}", matched_rule.rule_id),
                    expected: "allowed by host policy".to_string(),
                    kind,
                });
                if rule_enforcing {
                    if input.is_verified_identity {
                        effects.remote_policy_allow_verified = true;
                    } else {
                        effects.skip_desktop_linux_chrome = true;
                    }
                }
            }
        }
        PolicyAction::Throttle => {
            push_reason_once(reasons, sig.code());
            evidence.push(EvidenceItem {
                code: sig.code().to_string(),
                category: sig.category().to_string(),
                delta: 0,
                observed: format!("host rule {}", matched_rule.rule_id),
                expected: "rate-limited by host policy".to_string(),
                kind,
            });
            if rule_enforcing {
                effects.remote_rate_limit = true;
            } else if rule_shadow_on_live {
                effects.shadow_policy_conclusion = effects
                    .shadow_policy_conclusion
                    .or(Some(Conclusion::Throttle));
            }
        }
        PolicyAction::ChallengePow | PolicyAction::ChallengeL3 => {
            let challenge_risk = input.class.risk_score.max(weight);
            let cleared = matched_rule.action == PolicyAction::ChallengePow
                && rule_enforcing
                && check_pow_clearance(
                    challenge_risk,
                    input.class.bot_verification,
                    reasons,
                    evidence,
                );
            if !cleared {
                push_reason_once(reasons, sig.code());
                evidence.push(EvidenceItem {
                    code: sig.code().to_string(),
                    category: sig.category().to_string(),
                    delta: if rule_shadow_on_live {
                        0
                    } else {
                        i16::from(weight)
                    },
                    observed: format!("host rule {}", matched_rule.rule_id),
                    expected: format!("host policy action {:?}", matched_rule.action),
                    kind,
                });
                if rule_enforcing || input.effective_mode == Mode::Shadow {
                    effects.decided = Some(build_host_decision(
                        input,
                        Conclusion::Challenge,
                        challenge_risk,
                        std::mem::take(reasons),
                        std::mem::take(evidence),
                    ));
                } else {
                    effects.shadow_policy_conclusion = effects
                        .shadow_policy_conclusion
                        .or(Some(Conclusion::Challenge));
                }
            }
        }
        PolicyAction::Deny => {
            push_reason_once(reasons, sig.code());
            evidence.push(EvidenceItem {
                code: sig.code().to_string(),
                category: sig.category().to_string(),
                delta: if rule_shadow_on_live {
                    0
                } else {
                    i16::from(weight)
                },
                observed: format!("host rule {}", matched_rule.rule_id),
                expected: "blocked by host policy".to_string(),
                kind,
            });
            if rule_enforcing || input.effective_mode == Mode::Shadow {
                effects.decided = Some(build_host_decision(
                    input,
                    Conclusion::Deny,
                    input.class.risk_score.max(weight),
                    std::mem::take(reasons),
                    std::mem::take(evidence),
                ));
            } else {
                effects.shadow_policy_conclusion = Some(Conclusion::Deny);
            }
        }
    }
    effects
}

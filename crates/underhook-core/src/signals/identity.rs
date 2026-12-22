//! Identity, cryptographic verification, privacy posture, and bot imposter signal evaluators.

use crate::classify::{
    BotVerification, ClientKind, EvidenceItem, EvidenceKind, IntelligenceStore, VERIFIED_BOT_HEADER,
};
use crate::facts::{FactSnapshot, truncate_snippet};
use crate::ip::{BotCidrIndex, network_bucket};
use crate::signals::{SignalBatch, SignalId};
use crate::taxonomy::{BotDefinition, resolve_bot};

/// Outcome of Stages 1-3 verified identity checks (RFC 9421 WBA, trusted edge, official CIDR).
#[derive(Debug, Clone)]
pub struct VerifiedIdentityMatch {
    pub client_kind: ClientKind,
    pub bot_name: Option<String>,
    pub bot_category: Option<String>,
    pub confidence: u8,
    pub bot_verification: BotVerification,
    pub signal: SignalId,
    pub evidence: EvidenceItem,
}

pub fn verified_kind_for_bot(def: Option<&BotDefinition>, fallback_category: &str) -> ClientKind {
    if let Some(d) = def {
        if d.is_primary_search {
            ClientKind::VerifiedSearchPrimary
        } else if d.is_search_crawler {
            ClientKind::VerifiedSearch
        } else {
            ClientKind::VerifiedCrawler
        }
    } else if crate::taxonomy::classify_cf_verified_category(fallback_category)
        == crate::taxonomy::TrafficCategory::SearchCrawler
    {
        ClientKind::VerifiedSearch
    } else {
        ClientKind::VerifiedCrawler
    }
}

fn has_loaded_cidrs_for_bot(index: &BotCidrIndex, def: &BotDefinition) -> bool {
    def.cidr_aliases.iter().any(|alias| index.has_bot(alias))
}

/// Collect protective privacy browser posture and relay exemption signals.
pub fn collect_privacy_posture(facts: &FactSnapshot) -> (Vec<String>, Vec<EvidenceItem>) {
    let mut signals = Vec::new();
    let mut evidence = Vec::new();

    let mut push_privacy = |sig: SignalId, observed: String, expected: &str| {
        signals.push(sig.code().to_string());
        evidence.push(EvidenceItem {
            code: sig.code().to_string(),
            category: sig.category().to_string(),
            delta: 0,
            observed,
            expected: expected.to_string(),
            kind: EvidenceKind::Protective,
        });
    };

    if facts.headers.get("sec-gpc").map(String::as_str) == Some("1") {
        push_privacy(
            SignalId::GlobalPrivacyControl,
            SignalId::GlobalPrivacyControl.code().to_string(),
            "privacy-preserving browser signal",
        );
    }
    if let Some(ch) = facts.headers.get("sec-ch-ua")
        && ch.to_ascii_lowercase().contains("brave")
    {
        push_privacy(
            SignalId::BraveShields,
            SignalId::BraveShields.code().to_string(),
            "privacy-preserving browser signal",
        );
    }
    if facts.ua.contains("Firefox/") && !facts.headers.contains_key("sec-ch-ua") {
        push_privacy(
            SignalId::FirefoxNoClientHints,
            SignalId::FirefoxNoClientHints.code().to_string(),
            "privacy-preserving browser signal",
        );
    }
    if facts.ua.contains("Safari/")
        && !facts.ua.contains("Chrome/")
        && !facts.ua.contains("Chromium/")
        && !facts.headers.contains_key("sec-ch-ua")
    {
        push_privacy(
            SignalId::SafariNoClientHints,
            SignalId::SafariNoClientHints.code().to_string(),
            "privacy-preserving browser signal",
        );
    }
    if facts.is_human_relay
        && let Some(a) = facts.asn
    {
        push_privacy(
            SignalId::HumanBrowsingRelayAsn,
            format!("AS{a}"),
            "consumer privacy relay ASN (exempt from datacenter penalty)",
        );
    }
    if facts.is_anonymizer {
        push_privacy(
            SignalId::AnonymizerRelayExempt,
            SignalId::AnonymizerRelayExempt.code().to_string(),
            "known consumer VPN/anonymizer exit (exempt from datacenter scraper penalty)",
        );
    }

    (signals, evidence)
}

fn bot_category_for_definition(def: &crate::taxonomy::BotDefinition) -> &'static str {
    match def.traffic_category {
        crate::taxonomy::TrafficCategory::SearchCrawler => "Search Engine Crawler",
        crate::taxonomy::TrafficCategory::AiAssistant => "AI Assistant",
        crate::taxonomy::TrafficCategory::AiTraining => "AI Crawler",
        crate::taxonomy::TrafficCategory::UtilityBot => "Utility Bot",
        crate::taxonomy::TrafficCategory::EvasiveBot => "Evasive Bot",
        crate::taxonomy::TrafficCategory::Human => "Human",
    }
}

/// Evaluate Stages 1-3 verified identity checks: RFC 9421 WBA, trusted edge headers, official CIDRs.
pub fn evaluate_verified_identity(
    facts: &FactSnapshot,
    extra_verified_bot_headers: &[String],
    intelligence: &IntelligenceStore,
) -> Option<VerifiedIdentityMatch> {
    // 1. Cryptographically verified RFC 9421 Web Bot Auth agent.
    if let Some(agent) = facts.web_bot_auth_agent.as_deref() {
        let sig = SignalId::VerifiedWebBotAuth;
        return Some(VerifiedIdentityMatch {
            client_kind: ClientKind::VerifiedAgent,
            bot_name: Some(agent.to_string()),
            bot_category: Some("Web Bot Auth".to_string()),
            confidence: 98,
            bot_verification: BotVerification::VerifiedWba,
            signal: sig,
            evidence: EvidenceItem {
                code: sig.code().to_string(),
                category: sig.category().to_string(),
                delta: 0,
                observed: truncate_snippet(agent, 128),
                expected: "valid RFC 9421 Ed25519 signature".to_string(),
                kind: sig.evidence_kind(),
            },
        });
    }

    // 2. Direct verified-bot CIDR match runs BEFORE coarse edge verified-bot category headers
    //    so authoritative first-party per-bot CIDRs (Applebot, OAI-SearchBot, PerplexityBot,
    //    Claude-SearchBot, etc.) preserve their exact identity and `search_engine_protection_lock`
    //    even when Cloudflare stamps a coarse category like `AI Crawler`.
    //    Only allow the User-Agent to refine a catalogued CIDR identity within the same
    //    operator; an unrecognized custom partner/webhook CIDR must never be UA-promoted
    //    into `VerifiedSearchPrimary` by sending `User-Agent: Googlebot`.
    //    Also never override Cloudflare's internal Early Hints prefetch (`nginx-ssl early hints`),
    //    which carries the triggering visitor's IP while explicitly declaring itself Early Hints.
    let is_cf_early_hints = facts
        .claimed_bot
        .is_some_and(|d| d.family == "cloudflare-early-hints");
    if !is_cf_early_hints
        && let Some(ip) = facts.ip
        && let Some((cidr_bot_name, cidr_bot_category)) = intelligence.bot_cidrs.lookup(ip)
    {
        let cidr_tax = crate::taxonomy::lookup_bot_by_name(cidr_bot_name);
        let tax = cidr_tax.and_then(|_| resolve_bot(&facts.ua, Some(cidr_bot_name)));
        let resolved_name = tax
            .map(|d| d.canonical_name.to_string())
            .unwrap_or_else(|| cidr_bot_name.to_string());
        let kind = verified_kind_for_bot(tax, cidr_bot_category);
        let resolved_category = tax
            .map(bot_category_for_definition)
            .unwrap_or(cidr_bot_category);
        let sig = SignalId::VerifiedCidrBot;
        return Some(VerifiedIdentityMatch {
            client_kind: kind,
            bot_name: Some(resolved_name.clone()),
            bot_category: Some(resolved_category.to_string()),
            confidence: 96,
            bot_verification: BotVerification::VerifiedOfficialIp,
            signal: sig,
            evidence: EvidenceItem {
                code: sig.code().to_string(),
                category: sig.category().to_string(),
                delta: 0,
                observed: network_bucket(ip),
                expected: format!("official {resolved_name} CIDR"),
                kind: sig.evidence_kind(),
            },
        });
    }

    // 3. Edge-stamped verified bot header (requires explicit `trust_edge_headers` opt-in
    //    AND `cf-ray` when `require_edge_ray` is true).
    if !is_cf_early_hints && facts.edge_trusted {
        let mut header_names: Vec<String> =
            Vec::with_capacity(1 + extra_verified_bot_headers.len());
        header_names.push(VERIFIED_BOT_HEADER.to_string());
        for extra in extra_verified_bot_headers {
            let norm = extra.trim().to_ascii_lowercase();
            if !norm.is_empty() && norm != VERIFIED_BOT_HEADER {
                header_names.push(norm);
            }
        }
        for h in &header_names {
            if let Some(cat) = facts
                .headers
                .get(h.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                // Guard against cross-category UA spoofing: a verified non-search bot (e.g.
                // AI Crawler, SEO, Webhooks, Monitoring) sending `User-Agent: Googlebot` or
                // `User-Agent: UptimeRobot` MUST NOT reclassify itself into another category.
                // Exception: Cloudflare's known quirk of labeling Applebot Search as `AI Crawler`.
                let is_boolean_marker = matches!(
                    cat.to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes" | "verified"
                );
                let edge_traffic_cat = if is_boolean_marker {
                    None
                } else {
                    Some(crate::taxonomy::classify_cf_verified_category(cat))
                };
                let edge_is_assistant_or_preview =
                    crate::taxonomy::is_assistant_or_link_preview_category(cat);
                let matched_def = facts.claimed_bot.filter(|def| match edge_traffic_cat {
                    None => true,
                    Some(expected_cat) => {
                        let is_applebot_cf_ai_quirk =
                            def.canonical_name.eq_ignore_ascii_case("Applebot")
                                && expected_cat == crate::taxonomy::TrafficCategory::AiTraining;
                        let is_cf_ai_assistant_quirk = def.traffic_category
                            == crate::taxonomy::TrafficCategory::AiAssistant
                            && matches!(
                                expected_cat,
                                crate::taxonomy::TrafficCategory::AiTraining
                                    | crate::taxonomy::TrafficCategory::SearchCrawler
                            );
                        let is_cf_link_preview_utility_quirk = def.directory_category
                            == "link_previews"
                            && expected_cat == crate::taxonomy::TrafficCategory::UtilityBot;
                        if is_applebot_cf_ai_quirk
                            || is_cf_ai_assistant_quirk
                            || is_cf_link_preview_utility_quirk
                        {
                            return true;
                        }
                        if expected_cat == crate::taxonomy::TrafficCategory::UtilityBot
                            && def.traffic_category == crate::taxonomy::TrafficCategory::AiTraining
                        {
                            return false;
                        }
                        if expected_cat != crate::taxonomy::TrafficCategory::SearchCrawler
                            && (def.is_primary_search || def.is_search_crawler)
                        {
                            return false;
                        }
                        if !edge_is_assistant_or_preview && def.is_assistant_or_link_preview() {
                            return false;
                        }
                        if expected_cat != crate::taxonomy::TrafficCategory::UtilityBot
                            && def.traffic_category == crate::taxonomy::TrafficCategory::UtilityBot
                        {
                            return false;
                        }
                        true
                    }
                });
                let bot_name = matched_def.map(|d| d.canonical_name.to_string());
                let kind = verified_kind_for_bot(matched_def, cat);
                let sig = SignalId::VerifiedEdgeBot;
                return Some(VerifiedIdentityMatch {
                    client_kind: kind,
                    bot_name: bot_name.clone(),
                    bot_category: Some(cat.to_string()),
                    confidence: 95,
                    bot_verification: BotVerification::VerifiedOfficialIp,
                    signal: sig,
                    evidence: EvidenceItem {
                        code: sig.code().to_string(),
                        category: sig.category().to_string(),
                        delta: 0,
                        observed: format!(
                            "{} ({cat})",
                            bot_name.as_deref().unwrap_or("edge-verified-bot")
                        ),
                        expected: "edge-verified official bot".to_string(),
                        kind: sig.evidence_kind(),
                    },
                });
            }
        }
    }

    None
}

/// Evaluate Stage 4e spoofed-imposter check across all `verifiable_by_ip` bots when official
/// CIDRs are loaded for that bot, falling back to `UnverifiedClaim` with zero false positives.
pub fn evaluate_bot_claim(
    facts: &FactSnapshot,
    intelligence: &IntelligenceStore,
    batch: &mut SignalBatch,
) -> BotVerification {
    let Some(bot_def) = facts.claimed_bot else {
        return BotVerification::NotApplicable;
    };

    if bot_def.verifiable_by_ip
        && let Some(ip) = facts.ip
        && has_loaded_cidrs_for_bot(&intelligence.bot_cidrs, bot_def)
    {
        let sig = SignalId::SpoofedVerifiedBot;
        let weight = sig.default_weight();
        batch.spoofed = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(weight),
            format!(
                "{} claimed from {}",
                bot_def.canonical_name,
                network_bucket(ip)
            ),
            format!("official {} CIDR range", bot_def.canonical_name),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
        BotVerification::SpoofedImposter
    } else {
        let sig = SignalId::UnverifiedBotClaim;
        batch.record_evidence(
            sig,
            0,
            bot_def.canonical_name.to_string(),
            if bot_def.verifiable_by_ip {
                "official CIDR range not loaded or client IP unavailable".to_string()
            } else {
                "operator does not publish verifiable IP ranges".to_string()
            },
            sig.evidence_kind(),
        );
        BotVerification::UnverifiedClaim
    }
}

//! Local crawler selection shares the registry and identity resolution used by signed policies.
use crate::admission::AdmissionPool;
use crate::classify::{ClassificationResult, EvidenceItem, EvidenceKind};
use crate::engine_types::{Decision, build_decision};
use crate::host_policy_eval::push_policy_signal;
use crate::presets::{Conclusion, Mode};
use crate::signals::SignalId;
use crate::taxonomy::{BotDefinition, TrafficCategory, lookup_bot_by_name};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LocalBlock {
    #[serde(default)]
    pub mode: Mode,
    #[serde(deserialize_with = "deserialize_targets")]
    targets: BTreeSet<String>,
}

fn deserialize_targets<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<String>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|raw| {
            let name = raw.trim();
            if name.eq_ignore_ascii_case("ai-training") {
                return Ok(String::from("ai-training"));
            }
            lookup_bot_by_name(name)
                .map(|def| def.family.to_owned())
                .ok_or_else(|| serde::de::Error::custom("unknown local crawler target"))
        })
        .collect()
}

impl LocalBlock {
    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    pub(crate) fn matches(&self, def: &BotDefinition) -> bool {
        self.targets.contains(def.family)
            || (def.traffic_category == TrafficCategory::AiTraining
                && self.targets.contains("ai-training"))
    }
}

pub(crate) fn deny(
    mode: Mode,
    def: &BotDefinition,
    class: ClassificationResult,
    net_bucket: Option<String>,
    pool: AdmissionPool,
    mut reasons: Vec<String>,
    mut evidence: Vec<EvidenceItem>,
) -> Decision {
    // Blocking is a preference, not evidence of malicious traffic.
    push_policy_signal(
        SignalId::PolicyLocalBotBlock,
        def.family,
        "blocked by local crawler policy",
        0,
        EvidenceKind::Context,
        &mut reasons,
        &mut evidence,
    );
    build_decision(
        mode,
        Conclusion::Deny,
        class.risk_score,
        class.confidence,
        class.confidence_band,
        class.bot_verification,
        class.client_kind,
        class.traffic_category,
        Some(def.canonical_name.to_owned()),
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
    )
}

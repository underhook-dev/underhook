//! Hybrid JSON Policy AST evaluator (zero freeform text DSL parser).
//!
//! Developers compose ergonomic typed rules in code or Cloud overrides, and every surface
//! compiles into ONE serializable [`PolicyAst`] evaluated purely against typed facts and
//! [`SignalId`] values (never raw User-Agent or header parsing inside policy rules).

use serde::{Deserialize, Serialize};

use crate::classify::{BotVerification, ClientKind};
use crate::facts::FactSnapshot;
use crate::presets::{Conclusion, Preset};
use crate::signals::SignalId;

const POLICY_AST_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    POLICY_AST_SCHEMA_VERSION
}

/// Typed enforcement action emitted by a matched [`PolicyRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    Throttle,
    ChallengePow,
    ChallengeL3,
    Deny,
}

impl PolicyAction {
    /// Map a policy action onto the core wire [`Conclusion`].
    pub const fn to_conclusion(self) -> Conclusion {
        match self {
            Self::Allow => Conclusion::Allow,
            Self::Throttle => Conclusion::Throttle,
            Self::ChallengePow | Self::ChallengeL3 => Conclusion::Challenge,
            Self::Deny => Conclusion::Deny,
        }
    }
}

/// Strongly typed conjunction of match clauses (logical AND across all set fields).
///
/// No freeform text expressions: every predicate field is statically typed and
/// JSON-serializable for SDK rules, Cloud overrides, and offline counterfactual replay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyPredicate {
    /// Boundary-safe URL path prefix (e.g. `"/api/"`, `"/mcp"`, `"/docs/"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Route rate-limit tier (e.g. `"page"`, `"api"`, `"expensive"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// Matches if ANY of these signals fired during detection.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals_any: Vec<SignalId>,
    /// Matches if the classified [`ClientKind`] is in this list.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub client_kinds: Vec<ClientKind>,
    /// When `Some(true)`, matches only traffic that is NOT a cryptographically or CIDR-verified bot.
    /// When `Some(false)`, matches only verified bots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_verified_bot: Option<bool>,
    /// Matches authentication state (`Some(true)` for authenticated principals, `Some(false)` for anonymous).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    /// Optional match on desktop Linux Chrome UA posture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desktop_linux_chrome: Option<bool>,
}

fn path_matches_prefix(path: &str, prefix: &str, fail_closed_on_traversal: bool) -> bool {
    let effective_prefix = if prefix.is_empty() { "/" } else { prefix };
    crate::facts::path_matches_policy_prefix(path, effective_prefix, fail_closed_on_traversal)
}

impl PolicyPredicate {
    /// Pure predicate match against [`PolicyEvalContext`] (strict traversal fail-closed mode,
    /// appropriate for [`PolicyAction::Allow`] exemptions).
    pub fn matches(&self, ctx: &PolicyEvalContext<'_>) -> bool {
        self.matches_for_action(ctx, true)
    }

    /// Evaluate the predicate using traversal semantics appropriate for `action`:
    /// - [`PolicyAction::Allow`] fails closed on dot-segment / traversal paths so attackers
    ///   cannot smuggle `/public/../admin` into an allow exemption.
    /// - Restrictive actions (`Deny`, `ChallengePow`, `ChallengeL3`, `Throttle`) normalize dot
    ///   segments so attackers cannot evade `/admin` blocks via `/public/../admin`.
    pub fn matches_for_policy_action(
        &self,
        ctx: &PolicyEvalContext<'_>,
        action: PolicyAction,
    ) -> bool {
        self.matches_for_action(ctx, matches!(action, PolicyAction::Allow))
    }

    pub(crate) fn matches_for_action(
        &self,
        ctx: &PolicyEvalContext<'_>,
        fail_closed_on_traversal: bool,
    ) -> bool {
        if let Some(prefix) = self.path_prefix.as_deref()
            && !path_matches_prefix(ctx.path, prefix, fail_closed_on_traversal)
        {
            return false;
        }
        if let Some(expected_tier) = self.tier.as_deref()
            && ctx.tier != expected_tier
        {
            return false;
        }
        if !self.signals_any.is_empty() && !self.signals_any.iter().any(|s| ctx.signals.contains(s))
        {
            return false;
        }
        if !self.client_kinds.is_empty() && !self.client_kinds.contains(&ctx.client_kind) {
            return false;
        }
        if let Some(require_not_verified) = self.not_verified_bot {
            let is_verified = matches!(
                ctx.client_kind,
                ClientKind::VerifiedSearchPrimary
                    | ClientKind::VerifiedSearch
                    | ClientKind::VerifiedCrawler
                    | ClientKind::VerifiedAgent
            ) || matches!(
                ctx.bot_verification,
                BotVerification::VerifiedWba | BotVerification::VerifiedOfficialIp
            );
            if require_not_verified == is_verified {
                return false;
            }
        }
        if let Some(expected_auth) = self.authenticated
            && ctx.authenticated != expected_auth
        {
            return false;
        }
        if let Some(expected_linux_chrome) = self.desktop_linux_chrome
            && ctx.is_desktop_linux_chrome != expected_linux_chrome
        {
            return false;
        }
        true
    }
}

/// Single ordered policy rule evaluated top-to-bottom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub when: PolicyPredicate,
    pub action: PolicyAction,
    #[serde(default)]
    pub shadow_only: bool,
}

/// Serializable ordered policy rule table compiled from presets, SDK builders, or Cloud overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAst {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl Default for PolicyAst {
    fn default() -> Self {
        Self::for_preset(Preset::Publisher)
    }
}

impl PolicyAst {
    /// Compile one of Underhook's built-in ICP presets into an ordered [`PolicyAst`].
    pub fn for_preset(preset: Preset) -> Self {
        let mut rules = vec![
            PolicyRule {
                id: "search_engine_protection_lock".to_string(),
                description: "Never challenge or block verified primary search crawlers"
                    .to_string(),
                when: PolicyPredicate {
                    client_kinds: vec![
                        ClientKind::VerifiedSearchPrimary,
                        ClientKind::VerifiedSearch,
                    ],
                    not_verified_bot: Some(false),
                    ..PolicyPredicate::default()
                },
                action: PolicyAction::Allow,
                shadow_only: false,
            },
            PolicyRule {
                id: "exempt_authenticated".to_string(),
                description: "Exempt verified authenticated principals".to_string(),
                when: PolicyPredicate {
                    authenticated: Some(true),
                    ..PolicyPredicate::default()
                },
                action: PolicyAction::Allow,
                shadow_only: false,
            },
        ];

        match preset {
            Preset::Publisher => {
                rules.push(PolicyRule {
                    id: "publisher_spoofed_challenge".to_string(),
                    description: "Challenge spoofed browsers with PoW".to_string(),
                    when: PolicyPredicate {
                        client_kinds: vec![ClientKind::SpoofedBrowser],
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::ChallengePow,
                    shadow_only: false,
                });
                rules.push(PolicyRule {
                    id: "publisher_stale_throttle".to_string(),
                    description: "Throttle stale browsers without challenging".to_string(),
                    when: PolicyPredicate {
                        client_kinds: vec![ClientKind::StaleBrowser],
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Throttle,
                    shadow_only: false,
                });
            }
            Preset::SaasApi => {
                rules.push(PolicyRule {
                    id: "saas_api_spoofed_throttle".to_string(),
                    description: "Throttle spoofed browsers on API surfaces".to_string(),
                    when: PolicyPredicate {
                        client_kinds: vec![ClientKind::SpoofedBrowser],
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Throttle,
                    shadow_only: false,
                });
                rules.push(PolicyRule {
                    id: "saas_api_stale_throttle".to_string(),
                    description: "Throttle stale browsers on API surfaces".to_string(),
                    when: PolicyPredicate {
                        client_kinds: vec![ClientKind::StaleBrowser],
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Throttle,
                    shadow_only: false,
                });
            }
            Preset::Ecommerce => {
                rules.push(PolicyRule {
                    id: "ecommerce_spoofed_challenge".to_string(),
                    description: "Challenge spoofed browsers on storefront routes".to_string(),
                    when: PolicyPredicate {
                        client_kinds: vec![ClientKind::SpoofedBrowser],
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::ChallengePow,
                    shadow_only: false,
                });
                rules.push(PolicyRule {
                    id: "ecommerce_stale_challenge".to_string(),
                    description: "Challenge stale browsers on storefront routes".to_string(),
                    when: PolicyPredicate {
                        client_kinds: vec![ClientKind::StaleBrowser],
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::ChallengePow,
                    shadow_only: false,
                });
                rules.push(PolicyRule {
                    id: "ecommerce_desktop_linux_chrome_challenge".to_string(),
                    description: "Challenge unverified desktop Linux Chrome containers".to_string(),
                    when: PolicyPredicate {
                        client_kinds: vec![
                            ClientKind::BrowserUnverified,
                            ClientKind::HostingScraper,
                            ClientKind::Program,
                        ],
                        not_verified_bot: Some(true),
                        desktop_linux_chrome: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::ChallengePow,
                    shadow_only: false,
                });
            }
        }

        Self {
            schema_version: POLICY_AST_SCHEMA_VERSION,
            rules,
        }
    }
}

/// Pure typed policy input context (zero raw UA or header parsing).
#[derive(Debug, Clone)]
pub struct PolicyEvalContext<'a> {
    pub path: &'a str,
    pub tier: &'a str,
    pub authenticated: bool,
    pub client_kind: ClientKind,
    pub bot_verification: BotVerification,
    pub signals: &'a [SignalId],
    pub is_desktop_linux_chrome: bool,
}

impl<'a> PolicyEvalContext<'a> {
    pub fn from_snapshot(
        facts: &'a FactSnapshot,
        client_kind: ClientKind,
        bot_verification: BotVerification,
        signals: &'a [SignalId],
    ) -> Self {
        Self {
            path: &facts.path,
            tier: &facts.tier,
            authenticated: facts.authenticated,
            client_kind,
            bot_verification,
            signals,
            is_desktop_linux_chrome: facts.is_desktop_linux_chrome,
        }
    }
}

/// Matched rule outcome returned by [`evaluate_policy_ast`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMatch {
    pub rule_id: String,
    pub action: PolicyAction,
    pub conclusion: Conclusion,
    pub shadow_only: bool,
}

/// Evaluate an ordered [`PolicyAst`] purely against typed facts and signals.
/// Returns the first matching non-shadow rule, or `None` when default rate-limit / allow posture applies.
pub fn evaluate_policy_ast(ast: &PolicyAst, ctx: &PolicyEvalContext<'_>) -> Option<PolicyMatch> {
    for rule in &ast.rules {
        if rule.shadow_only {
            continue;
        }
        if rule.when.matches_for_policy_action(ctx, rule.action) {
            return Some(PolicyMatch {
                rule_id: rule.id.clone(),
                action: rule.action,
                conclusion: rule.action.to_conclusion(),
                shadow_only: rule.shadow_only,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_ast_roundtrips_json_and_matches_expected_actions() {
        for preset in [Preset::Publisher, Preset::SaasApi, Preset::Ecommerce] {
            let ast = PolicyAst::for_preset(preset);
            let encoded = serde_json::to_string(&ast).expect("serialize PolicyAst");
            let decoded: PolicyAst = serde_json::from_str(&encoded).expect("deserialize PolicyAst");
            assert_eq!(decoded, ast);
        }

        let publisher = PolicyAst::for_preset(Preset::Publisher);
        let spoofed_ctx = PolicyEvalContext {
            path: "/article/1",
            tier: "page",
            authenticated: false,
            client_kind: ClientKind::SpoofedBrowser,
            bot_verification: BotVerification::NotApplicable,
            signals: &[SignalId::MissingFetchMetadata],
            is_desktop_linux_chrome: false,
        };
        let m = evaluate_policy_ast(&publisher, &spoofed_ctx).expect("match spoofed");
        assert_eq!(m.action, PolicyAction::ChallengePow);
        assert_eq!(m.conclusion, Conclusion::Challenge);

        let stale_ctx = PolicyEvalContext {
            client_kind: ClientKind::StaleBrowser,
            signals: &[SignalId::StaleChromeMajor],
            ..spoofed_ctx.clone()
        };
        assert_eq!(
            evaluate_policy_ast(&publisher, &stale_ctx).map(|m| m.action),
            Some(PolicyAction::Throttle)
        );

        let ecommerce = PolicyAst::for_preset(Preset::Ecommerce);
        assert_eq!(
            evaluate_policy_ast(&ecommerce, &stale_ctx).map(|m| m.action),
            Some(PolicyAction::ChallengePow)
        );
        let linux_chrome_ctx = PolicyEvalContext {
            client_kind: ClientKind::BrowserUnverified,
            signals: &[],
            is_desktop_linux_chrome: true,
            ..spoofed_ctx
        };
        assert_eq!(
            evaluate_policy_ast(&ecommerce, &linux_chrome_ctx).map(|m| m.action),
            Some(PolicyAction::ChallengePow)
        );
    }

    #[test]
    fn route_api_and_mcp_exemptions_respect_path_boundaries_and_datacenter_l3_gate() {
        let ast = PolicyAst {
            schema_version: 1,
            rules: vec![
                // 1. Verified primary search always passes.
                PolicyRule {
                    id: "allow_verified_search".into(),
                    description: "Search engine protection".into(),
                    when: PolicyPredicate {
                        client_kinds: vec![
                            ClientKind::VerifiedSearchPrimary,
                            ClientKind::VerifiedSearch,
                        ],
                        not_verified_bot: Some(false),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Allow,
                    shadow_only: false,
                },
                // 2. Authenticated /api/ and /mcp endpoints pass through without HTML L3 gate.
                PolicyRule {
                    id: "exempt_auth_api".into(),
                    description: "Paid API key pass-through".into(),
                    when: PolicyPredicate {
                        path_prefix: Some("/api/".into()),
                        tier: Some("api".into()),
                        authenticated: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Allow,
                    shadow_only: false,
                },
                PolicyRule {
                    id: "exempt_mcp".into(),
                    description: "MCP endpoint pass-through".into(),
                    when: PolicyPredicate {
                        path_prefix: Some("/mcp".into()),
                        authenticated: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Allow,
                    shadow_only: false,
                },
                // 3. Datacenter/cloud browser traffic on /docs/* hits pre-HTML L3 gate.
                PolicyRule {
                    id: "datacenter_docs_l3_gate".into(),
                    description: "Require L3 browser proof for unverified cloud scrapers".into(),
                    when: PolicyPredicate {
                        path_prefix: Some("/docs/".into()),
                        signals_any: vec![
                            SignalId::HostingAsnBrowserUa,
                            SignalId::CloudBrowserUnverified,
                        ],
                        not_verified_bot: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::ChallengeL3,
                    shadow_only: false,
                },
                // 4. Hard-deny spoofed verified bot imposters everywhere.
                PolicyRule {
                    id: "deny_imposters".into(),
                    description: "Block verified bot imposters".into(),
                    when: PolicyPredicate {
                        signals_any: vec![SignalId::SpoofedVerifiedBot],
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Deny,
                    shadow_only: false,
                },
            ],
        };

        // Paid /api/ request is allowed.
        let api_ctx = PolicyEvalContext {
            path: "/api/v1/documents",
            tier: "api",
            authenticated: true,
            client_kind: ClientKind::Program,
            bot_verification: BotVerification::NotApplicable,
            signals: &[SignalId::DeclaredProgramUa],
            is_desktop_linux_chrome: false,
        };
        assert_eq!(
            evaluate_policy_ast(&ast, &api_ctx).map(|m| (m.rule_id, m.action)),
            Some(("exempt_auth_api".into(), PolicyAction::Allow))
        );

        // /mcp and /mcp/tools match `/mcp`, while `/mcp-public` does NOT match `/mcp`.
        let mcp_ctx = PolicyEvalContext {
            path: "/mcp/tools",
            tier: "api",
            authenticated: true,
            client_kind: ClientKind::Program,
            bot_verification: BotVerification::NotApplicable,
            signals: &[],
            is_desktop_linux_chrome: false,
        };
        assert_eq!(
            evaluate_policy_ast(&ast, &mcp_ctx).map(|m| m.rule_id),
            Some("exempt_mcp".into())
        );
        let mcp_public_ctx = PolicyEvalContext {
            path: "/mcp-public",
            ..mcp_ctx
        };
        assert_eq!(evaluate_policy_ast(&ast, &mcp_public_ctx), None);

        // Unverified cloud browser on /docs/* triggers ChallengeL3.
        let cloud_docs_ctx = PolicyEvalContext {
            path: "/docs/guide-1",
            tier: "page",
            authenticated: false,
            client_kind: ClientKind::HostingScraper,
            bot_verification: BotVerification::NotApplicable,
            signals: &[SignalId::CloudBrowserUnverified],
            is_desktop_linux_chrome: false,
        };
        let l3_match = evaluate_policy_ast(&ast, &cloud_docs_ctx).expect("match L3 gate");
        assert_eq!(l3_match.rule_id, "datacenter_docs_l3_gate");
        assert_eq!(l3_match.action, PolicyAction::ChallengeL3);
        assert_eq!(l3_match.conclusion, Conclusion::Challenge);

        // Verified Googlebot on /docs/* is allowed (not gated by datacenter rule).
        let googlebot_ctx = PolicyEvalContext {
            path: "/docs/guide-1",
            tier: "page",
            authenticated: false,
            client_kind: ClientKind::VerifiedSearchPrimary,
            bot_verification: BotVerification::VerifiedOfficialIp,
            signals: &[SignalId::VerifiedCidrBot],
            is_desktop_linux_chrome: false,
        };
        assert_eq!(
            evaluate_policy_ast(&ast, &googlebot_ctx).map(|m| (m.rule_id, m.action)),
            Some(("allow_verified_search".into(), PolicyAction::Allow))
        );

        // Spoofed Googlebot imposter gets hard Deny.
        let imposter_ctx = PolicyEvalContext {
            path: "/about",
            tier: "page",
            authenticated: false,
            client_kind: ClientKind::SpoofedBrowser,
            bot_verification: BotVerification::SpoofedImposter,
            signals: &[SignalId::SpoofedVerifiedBot],
            is_desktop_linux_chrome: false,
        };
        assert_eq!(
            evaluate_policy_ast(&ast, &imposter_ctx).map(|m| m.action),
            Some(PolicyAction::Deny)
        );

        // Query strings on /mcp?session=1 STILL match Allow /mcp exemption, while traversal
        // `/api/../admin` and `/api/%2e%2e/admin` NEVER match Allow `/api/`.
        let mcp_query_ctx = PolicyEvalContext {
            path: "/mcp?session=1",
            tier: "api",
            authenticated: true,
            client_kind: ClientKind::HostingScraper,
            bot_verification: BotVerification::NotApplicable,
            signals: &[SignalId::CloudBrowserUnverified],
            is_desktop_linux_chrome: false,
        };
        assert_eq!(
            evaluate_policy_ast(&ast, &mcp_query_ctx).map(|m| (m.rule_id, m.action)),
            Some(("exempt_mcp".to_string(), PolicyAction::Allow))
        );

        for traversal_path in [
            "/api/../admin",
            "/api/%2e%2e/admin",
            "/api/%252e%252e/admin",
        ] {
            let trav_ctx = PolicyEvalContext {
                path: traversal_path,
                tier: "api",
                authenticated: true,
                client_kind: ClientKind::HostingScraper,
                bot_verification: BotVerification::NotApplicable,
                signals: &[SignalId::CloudBrowserUnverified],
                is_desktop_linux_chrome: false,
            };
            assert_ne!(
                evaluate_policy_ast(&ast, &trav_ctx).map(|m| m.rule_id),
                Some("exempt_auth_api".to_string()),
                "traversal path {traversal_path} must not match Allow /api/ rule"
            );
        }

        // Percent-encoded and dot-segment obfuscated paths MUST still trigger restrictive /docs/ L3 gate.
        for evasive_path in [
            "/%64ocs/guide-1",
            "/a/../docs/guide-1",
            "/docs/guide-1?lang=en",
        ] {
            let evasive_ctx = PolicyEvalContext {
                path: evasive_path,
                tier: "page",
                authenticated: false,
                client_kind: ClientKind::HostingScraper,
                bot_verification: BotVerification::NotApplicable,
                signals: &[SignalId::CloudBrowserUnverified],
                is_desktop_linux_chrome: false,
            };
            assert_eq!(
                evaluate_policy_ast(&ast, &evasive_ctx).map(|m| m.action),
                Some(PolicyAction::ChallengeL3),
                "obfuscated path {evasive_path} must not bypass restrictive /docs/ rule"
            );
        }
    }

    #[test]
    fn empty_path_prefix_enforces_traversal_and_shadow_only_does_not_short_circuit() {
        let ast = PolicyAst {
            schema_version: POLICY_AST_SCHEMA_VERSION,
            rules: vec![
                PolicyRule {
                    id: "shadow_observe_all".into(),
                    description: "shadow rule".into(),
                    when: PolicyPredicate::default(),
                    action: PolicyAction::ChallengeL3,
                    shadow_only: true,
                },
                PolicyRule {
                    id: "allow_root_empty_prefix".into(),
                    description: "allow empty prefix".into(),
                    when: PolicyPredicate {
                        path_prefix: Some(String::new()),
                        authenticated: Some(true),
                        ..PolicyPredicate::default()
                    },
                    action: PolicyAction::Allow,
                    shadow_only: false,
                },
                PolicyRule {
                    id: "deny_fallback".into(),
                    description: "deny fallback".into(),
                    when: PolicyPredicate::default(),
                    action: PolicyAction::Deny,
                    shadow_only: false,
                },
            ],
        };

        // Normal authenticated path skips shadow_only rule and hits Allow rule.
        let clean_ctx = PolicyEvalContext {
            path: "/docs/overview",
            tier: "page",
            authenticated: true,
            client_kind: ClientKind::BrowserVerified,
            bot_verification: BotVerification::NotApplicable,
            signals: &[],
            is_desktop_linux_chrome: false,
        };
        assert_eq!(
            evaluate_policy_ast(&ast, &clean_ctx).map(|m| (m.rule_id, m.action)),
            Some(("allow_root_empty_prefix".into(), PolicyAction::Allow))
        );

        // Traversal path must NOT match Allow with path_prefix: Some(""), so it falls through to Deny!
        for trav in ["/../admin", "/%2e%2e/admin", "/a/../admin"] {
            let trav_ctx = PolicyEvalContext {
                path: trav,
                tier: "page",
                authenticated: true,
                client_kind: ClientKind::BrowserVerified,
                bot_verification: BotVerification::NotApplicable,
                signals: &[],
                is_desktop_linux_chrome: false,
            };
            assert_eq!(
                evaluate_policy_ast(&ast, &trav_ctx).map(|m| (m.rule_id, m.action)),
                Some(("deny_fallback".into(), PolicyAction::Deny)),
                "traversal path {trav} must not match empty-prefix Allow rule"
            );
        }
    }
}

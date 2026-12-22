//! Signed remote bot-family policy overlays evaluated inside `UnderhookEngine`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::classify::{BotVerification, ClassificationResult};
use crate::facts::FactSnapshot;
use crate::policy_ast::{PolicyAction, PolicyEvalContext, PolicyMatch, PolicyRule};
use crate::presets::Conclusion;
use crate::signal::SignatureError;
use crate::signals::SignalId;
use crate::sitemap::{MAX_SITEMAP_PATTERNS, SitemapProtectionConfig, normalize_sitemap_pattern};
use crate::taxonomy::{
    BotDefinition, canonicalize_bot_family, extract_ua_identity, is_valid_bot_family_key,
    lookup_bot_by_name, resolve_bot, sanitize_bot_family_slug,
};

pub const POLICY_OVERLAY_SCHEMA_VERSION: u32 = 1;
pub const POLICY_OVERLAY_SCHEMA_VERSION_V2: u32 = 2;
pub const MAX_POLICY_OVERLAY_ENTRIES: usize = 500;
pub const MAX_HOST_POLICY_ENTRIES: usize = 64;
pub const MAX_HOST_POLICY_RULES: usize = 64;
pub const MAX_HOST_POLICY_BOT_ENTRIES: usize = 128;
pub const MAX_POLICY_RULE_ID_BYTES: usize = 64;
pub const MAX_POLICY_RULE_DESC_BYTES: usize = 256;
pub const MAX_POLICY_RULE_TIER_BYTES: usize = 32;
pub const MAX_POLICY_RULE_SIGNALS: usize = 32;
pub const MAX_POLICY_RULE_CLIENT_KINDS: usize = 16;
pub const MAX_POLICY_OVERLAY_V2_TTL_MS: i64 = 24 * 60 * 60 * 1000;

const fn default_overlay_schema_version() -> u32 {
    POLICY_OVERLAY_SCHEMA_VERSION
}

const fn default_preserve_verified_search() -> bool {
    true
}

/// Remote per-bot policy action delivered inside a signed intelligence bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteBotAction {
    Allow,
    RateLimit,
    Challenge,
    Block,
}

/// Enforcement posture for a signed remote policy overlay.
///
/// Remote mode can only downgrade enforcement to `Shadow`; it never promotes a
/// local `Mode::Shadow` SDK into live blocking.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOverlayMode {
    #[default]
    Shadow,
    Enforce,
}

/// Per-host desired-state policy overlay (`PolicyOverlay` schema v2).
///
/// Reuses [`PolicyRule`] (`policy_ast`) and [`SitemapProtectionConfig`] (`sitemap`) so Cloud
/// overrides, SDK builders, and offline counterfactual replay share one typed JSON AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPolicyOverlay {
    /// Optional per-host mode override (strictly monotonic: remote `Shadow` downgrades local
    /// `Mode::Live` to counterfactual shadow; remote `Enforce` never escalates local `Mode::Shadow`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<PolicyOverlayMode>,
    /// Keep verified search crawlers protected against generic host rules (default `true`).
    #[serde(default = "default_preserve_verified_search")]
    pub preserve_verified_search: bool,
    /// Optional host-scoped sitemap protection configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sitemap: Option<SitemapProtectionConfig>,
    /// Optional per-host bot-family overrides taking precedence over workspace `bot_policies`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bot_policies: BTreeMap<String, RemoteBotAction>,
    /// Ordered typed `PolicyAst` rules evaluated top-to-bottom for this host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<PolicyRule>,
}

impl Default for HostPolicyOverlay {
    fn default() -> Self {
        Self {
            mode: None,
            preserve_verified_search: true,
            sitemap: None,
            bot_policies: BTreeMap::new(),
            rules: Vec::new(),
        }
    }
}

/// Signed remote policy overlay carried inside `IntelligenceData`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOverlay {
    #[serde(default = "default_overlay_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_tag: Option<String>,
    #[serde(default)]
    pub mode: PolicyOverlayMode,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bot_policies: BTreeMap<String, RemoteBotAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub host_policies: BTreeMap<String, HostPolicyOverlay>,
}

impl Default for PolicyOverlay {
    fn default() -> Self {
        Self {
            schema_version: POLICY_OVERLAY_SCHEMA_VERSION,
            revision: 0,
            tenant_tag: None,
            mode: PolicyOverlayMode::Shadow,
            bot_policies: BTreeMap::new(),
            issued_at_ms: None,
            expires_at_ms: None,
            host_policies: BTreeMap::new(),
        }
    }
}

/// Normalize a request or policy hostname into a canonical lowercase DNS name (strips optional
/// `:port` and trailing `.`). Returns `None` for empty, IPv6-bracketed, or invalid DNS names.
pub fn normalize_policy_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    let without_port = match trimmed.split_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => trimmed,
    };
    let host = without_port.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    if !host.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    }) {
        return None;
    }
    Some(host)
}

/// True when `bytes` is an exact 32-byte lowercase ASCII hexadecimal workspace tag.
pub(crate) fn is_valid_tenant_tag_bytes(bytes: &[u8]) -> bool {
    if bytes.len() != 32 {
        return false;
    }
    let mut i = 0;
    while i < 32 {
        if !matches!(bytes[i], b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        i += 1;
    }
    true
}

/// True when `tag` is an exact 32-char lowercase ASCII hexadecimal workspace tag.
pub fn is_valid_tenant_tag(tag: &str) -> bool {
    is_valid_tenant_tag_bytes(tag.as_bytes())
}

/// Validate overlay header invariants (schema version v1 or v2, entry count caps, and optional
/// tenant tag) prior to allocating or canonicalizing policy entries.
pub(crate) fn validate_policy_overlay_header(
    schema_version: u32,
    policy_count: usize,
    host_count: usize,
    tenant_tag: Option<&[u8]>,
) -> Result<(), SignatureError> {
    match schema_version {
        POLICY_OVERLAY_SCHEMA_VERSION => {
            if host_count != 0 {
                return Err(SignatureError::MalformedInput);
            }
        }
        POLICY_OVERLAY_SCHEMA_VERSION_V2 => {
            if host_count > MAX_HOST_POLICY_ENTRIES {
                return Err(SignatureError::MalformedInput);
            }
        }
        _ => return Err(SignatureError::MalformedInput),
    }
    if policy_count > MAX_POLICY_OVERLAY_ENTRIES {
        return Err(SignatureError::MalformedInput);
    }
    if let Some(tag) = tenant_tag
        && !is_valid_tenant_tag_bytes(tag)
    {
        return Err(SignatureError::MalformedInput);
    }
    Ok(())
}

fn validate_policy_rule(rule: &PolicyRule) -> Result<(), SignatureError> {
    let id = rule.id.trim();
    if id.is_empty()
        || id.len() > MAX_POLICY_RULE_ID_BYTES
        || !id.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return Err(SignatureError::MalformedInput);
    }
    if rule.description.len() > MAX_POLICY_RULE_DESC_BYTES {
        return Err(SignatureError::MalformedInput);
    }
    if let Some(tier) = rule.when.tier.as_deref()
        && (tier.is_empty() || tier.len() > MAX_POLICY_RULE_TIER_BYTES)
    {
        return Err(SignatureError::MalformedInput);
    }
    if rule.when.signals_any.len() > MAX_POLICY_RULE_SIGNALS
        || rule.when.client_kinds.len() > MAX_POLICY_RULE_CLIENT_KINDS
    {
        return Err(SignatureError::MalformedInput);
    }
    if let Some(prefix) = rule.when.path_prefix.as_deref() {
        let bad = prefix.is_empty()
            || !prefix.starts_with('/')
            || prefix.len() > 256
            || prefix.contains('?')
            || prefix.contains('#')
            || prefix.contains('\\')
            || prefix.contains("..")
            || prefix.bytes().any(|b| b < 0x20 || b == 0x7F);
        if bad {
            return Err(SignatureError::MalformedInput);
        }
    }
    Ok(())
}

fn validate_sitemap_config(cfg: &SitemapProtectionConfig) -> Result<(), SignatureError> {
    if cfg.paths.len() > MAX_SITEMAP_PATTERNS {
        return Err(SignatureError::MalformedInput);
    }
    if cfg.is_enabled() && cfg.status != 403 && cfg.status != 404 {
        return Err(SignatureError::MalformedInput);
    }
    for raw in &cfg.paths {
        if normalize_sitemap_pattern(raw).is_none() {
            return Err(SignatureError::MalformedInput);
        }
    }
    Ok(())
}

/// Strict validation used by `UnderhookEngine::load_signed_feed` before mutating state.
pub fn validate_policy_overlay(
    overlay: &PolicyOverlay,
) -> Result<BTreeMap<String, RemoteBotAction>, SignatureError> {
    validate_policy_overlay_header(
        overlay.schema_version,
        overlay.bot_policies.len(),
        overlay.host_policies.len(),
        overlay.tenant_tag.as_deref().map(str::as_bytes),
    )?;
    match overlay.schema_version {
        POLICY_OVERLAY_SCHEMA_VERSION => {
            if overlay.issued_at_ms.is_some() || overlay.expires_at_ms.is_some() {
                return Err(SignatureError::MalformedInput);
            }
        }
        POLICY_OVERLAY_SCHEMA_VERSION_V2 => {
            let (Some(issued), Some(expires)) = (overlay.issued_at_ms, overlay.expires_at_ms)
            else {
                return Err(SignatureError::MalformedInput);
            };
            if issued <= 0
                || expires < issued
                || expires.saturating_sub(issued) > MAX_POLICY_OVERLAY_V2_TTL_MS
            {
                return Err(SignatureError::MalformedInput);
            }
        }
        _ => return Err(SignatureError::MalformedInput),
    }

    let mut normalized = BTreeMap::new();
    for (raw_key, &action) in &overlay.bot_policies {
        let canonical = canonicalize_bot_family(raw_key);
        if !is_valid_bot_family_key(&canonical) {
            return Err(SignatureError::MalformedInput);
        }
        if normalized.insert(canonical, action).is_some() {
            return Err(SignatureError::MalformedInput);
        }
    }

    let mut seen_hosts = std::collections::HashSet::new();
    for (raw_host, host_ov) in &overlay.host_policies {
        let Some(norm_host) = normalize_policy_host(raw_host) else {
            return Err(SignatureError::MalformedInput);
        };
        if !seen_hosts.insert(norm_host) {
            return Err(SignatureError::MalformedInput);
        }
        if host_ov.rules.len() > MAX_HOST_POLICY_RULES
            || host_ov.bot_policies.len() > MAX_HOST_POLICY_BOT_ENTRIES
        {
            return Err(SignatureError::MalformedInput);
        }
        if let Some(ref sm) = host_ov.sitemap {
            validate_sitemap_config(sm)?;
        }
        let mut host_bots = BTreeMap::new();
        for (raw_key, &action) in &host_ov.bot_policies {
            let canonical = canonicalize_bot_family(raw_key);
            if !is_valid_bot_family_key(&canonical) {
                return Err(SignatureError::MalformedInput);
            }
            if host_bots.insert(canonical, action).is_some() {
                return Err(SignatureError::MalformedInput);
            }
        }
        for rule in &host_ov.rules {
            validate_policy_rule(rule)?;
        }
    }

    Ok(normalized)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SanitizedPolicyOverlay {
    pub bot_policies: BTreeMap<String, RemoteBotAction>,
    pub mode: PolicyOverlayMode,
    pub revision: u64,
    pub tenant_tag: Option<String>,
    pub host_policies: BTreeMap<String, HostPolicyOverlay>,
}

/// Infallible bounded sanitization used by `IntelligenceStore::from_data` (`load_intelligence`).
pub(crate) fn sanitize_policy_overlay_infallible(
    overlay: Option<&PolicyOverlay>,
) -> SanitizedPolicyOverlay {
    let Some(ov) = overlay else {
        return SanitizedPolicyOverlay::default();
    };
    if !matches!(
        ov.schema_version,
        POLICY_OVERLAY_SCHEMA_VERSION | POLICY_OVERLAY_SCHEMA_VERSION_V2
    ) {
        return SanitizedPolicyOverlay::default();
    }
    let tenant_tag = ov
        .tenant_tag
        .as_deref()
        .filter(|t| is_valid_tenant_tag(t))
        .map(str::to_string);
    let mut normalized = BTreeMap::new();
    for (raw_key, &action) in &ov.bot_policies {
        if normalized.len() >= MAX_POLICY_OVERLAY_ENTRIES {
            break;
        }
        let canonical = canonicalize_bot_family(raw_key);
        if is_valid_bot_family_key(&canonical) {
            normalized.entry(canonical).or_insert(action);
        }
    }

    let mut host_policies = BTreeMap::new();
    if ov.schema_version == POLICY_OVERLAY_SCHEMA_VERSION_V2 {
        for (raw_host, host_ov) in &ov.host_policies {
            if host_policies.len() >= MAX_HOST_POLICY_ENTRIES {
                break;
            }
            let Some(norm_host) = normalize_policy_host(raw_host) else {
                continue;
            };
            let mut norm_bots = BTreeMap::new();
            for (raw_key, &action) in &host_ov.bot_policies {
                if norm_bots.len() >= MAX_HOST_POLICY_BOT_ENTRIES {
                    break;
                }
                let canonical = canonicalize_bot_family(raw_key);
                if is_valid_bot_family_key(&canonical) {
                    norm_bots.entry(canonical).or_insert(action);
                }
            }
            let rules: Vec<PolicyRule> = host_ov
                .rules
                .iter()
                .filter(|r| validate_policy_rule(r).is_ok())
                .take(MAX_HOST_POLICY_RULES)
                .cloned()
                .collect();
            let sitemap = host_ov
                .sitemap
                .as_ref()
                .filter(|sm| validate_sitemap_config(sm).is_ok())
                .cloned();
            host_policies.entry(norm_host).or_insert(HostPolicyOverlay {
                mode: host_ov.mode,
                preserve_verified_search: host_ov.preserve_verified_search,
                sitemap,
                bot_policies: norm_bots,
                rules,
            });
        }
    }

    SanitizedPolicyOverlay {
        bot_policies: normalized,
        mode: ov.mode,
        revision: ov.revision,
        tenant_tag,
        host_policies,
    }
}

/// Resolve the host-specific policy overlay for an incoming request hostname.
pub(crate) fn resolve_host_policy_overlay<'a>(
    host_policies: &'a BTreeMap<String, HostPolicyOverlay>,
    raw_host: Option<&str>,
) -> Option<&'a HostPolicyOverlay> {
    if host_policies.is_empty() {
        return None;
    }
    let norm = normalize_policy_host(raw_host?)?;
    host_policies.get(&norm)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HostRuleMatchResult {
    pub active: Option<PolicyMatch>,
    pub shadow_only: Option<PolicyMatch>,
}

/// Evaluate ordered host `PolicyRule` entries against the typed [`PolicyEvalContext`].
/// `shadow_only` matches are recorded without short-circuiting subsequent enforcing rules.
pub(crate) fn match_host_policy_rule(
    rules: &[PolicyRule],
    ctx: &PolicyEvalContext<'_>,
) -> HostRuleMatchResult {
    let mut out = HostRuleMatchResult::default();
    for rule in rules {
        if !rule.when.matches_for_policy_action(ctx, rule.action) {
            continue;
        }
        let matched = PolicyMatch {
            rule_id: rule.id.clone(),
            action: rule.action,
            conclusion: rule.action.to_conclusion(),
            shadow_only: rule.shadow_only,
        };
        if rule.shadow_only {
            if out.shadow_only.is_none() {
                out.shadow_only = Some(matched);
            }
            continue;
        }
        out.active = Some(matched);
        break;
    }
    out
}

/// Map a matched [`PolicyAction`] to the corresponding canonical Class 1 signal.
pub(crate) const fn signal_for_host_policy_action(action: PolicyAction) -> SignalId {
    match action {
        PolicyAction::Allow => SignalId::PolicyRemoteBotAllow,
        PolicyAction::Throttle => SignalId::PolicyRemoteBotRateLimit,
        PolicyAction::ChallengePow | PolicyAction::ChallengeL3 => {
            SignalId::PolicyRemoteBotChallenge
        }
        PolicyAction::Deny => SignalId::PolicyRemoteBotBlock,
    }
}

pub(crate) const fn conclusion_for_host_shadow(action: PolicyAction) -> Option<Conclusion> {
    match action {
        PolicyAction::Allow => None,
        PolicyAction::Throttle => Some(Conclusion::Throttle),
        PolicyAction::ChallengePow | PolicyAction::ChallengeL3 => Some(Conclusion::Challenge),
        PolicyAction::Deny => Some(Conclusion::Deny),
    }
}

pub(crate) fn has_l3_headless_signal(signals: &[SignalId]) -> bool {
    signals
        .iter()
        .any(|s| matches!(s, SignalId::L3BrowserAnomaly))
}

/// Resolve the canonical bot-family slug and optional taxonomy definition for an evaluated request.
///
/// Security invariants:
/// - Case A (`class.bot_name == Some`): consults `facts.ua` via `resolve_bot` ONLY for RFC 9421
///   WBA agents (where `bot_name` is a `Signature-Agent` URL) or names already present in
///   `BOT_TAXONOMY`. Uncatalogued custom official CIDRs never fall back to untrusted `facts.ua`.
/// - Case B (`class.bot_name == None && is_verified_identity`): never calls `resolve_bot(&facts.ua)`
///   when an edge verifier withheld `bot_name` due to cross-category UA spoofing.
/// - Case C (`class.bot_name == None && !is_verified_identity`): resolves taxonomy first, then
///   explicit/L3 headless markers before `extract_ua_identity` so headless browsers cannot evade
///   `headless-chrome` policies by appending a custom trailing bot token.
pub(crate) fn resolve_request_bot_family(
    facts: &FactSnapshot,
    class: &ClassificationResult,
    l3_headless: bool,
) -> (Option<String>, Option<&'static BotDefinition>) {
    let is_verified_identity = matches!(
        class.bot_verification,
        BotVerification::VerifiedWba | BotVerification::VerifiedOfficialIp
    );

    if let Some(name) = class.bot_name.as_deref() {
        if class.bot_verification == BotVerification::VerifiedWba {
            if let Some(def) = lookup_bot_by_name(name) {
                return (Some(def.family.to_string()), Some(def));
            }
            if let Some(def) = resolve_bot(&facts.ua, Some(name)).filter(|d| {
                !d.is_primary_search
                    && d.traffic_category != crate::taxonomy::TrafficCategory::SearchCrawler
            }) {
                return (Some(def.family.to_string()), Some(def));
            }
        } else if lookup_bot_by_name(name).is_some()
            && let Some(def) = resolve_bot(&facts.ua, Some(name))
        {
            return (Some(def.family.to_string()), Some(def));
        }
        let slug = sanitize_bot_family_slug(name);
        return (if slug.is_empty() { None } else { Some(slug) }, None);
    }

    if is_verified_identity {
        if facts.claimed_bot.is_none()
            && let Some(ident) = extract_ua_identity(&facts.ua)
        {
            let slug = sanitize_bot_family_slug(&ident);
            if !slug.is_empty() {
                return (Some(slug), None);
            }
        }
        return (None, None);
    }

    if let Some(def) = resolve_bot(&facts.ua, None) {
        return (Some(def.family.to_string()), Some(def));
    }
    if facts.has_explicit_headless_marker || l3_headless {
        return (Some("headless-chrome".to_string()), None);
    }
    if let Some(ident) = extract_ua_identity(&facts.ua) {
        let fam = sanitize_bot_family_slug(&ident);
        if !fam.is_empty() {
            return (Some(fam.clone()), lookup_bot_by_name(&fam));
        }
    }
    (None, None)
}

/// Canonicalizes `class.bot_name` whenever a remote `Block` or `Challenge` policy matches,
/// ensuring downstream analytics always receive a bounded (`<= 64`-char, non-URL) family
/// identifier that matches the configured workspace policy even if telemetry truncates `User-Agent`.
pub(crate) fn canonicalize_policy_bot_name(
    current_bot_name: Option<&str>,
    resolved_def: Option<&'static BotDefinition>,
    family: &str,
) -> String {
    resolved_def
        .map(|d| d.canonical_name.to_string())
        .or_else(|| {
            current_bot_name
                .filter(|n| {
                    n.chars().count() <= 64
                        && !n.contains("://")
                        && crate::taxonomy::canonicalize_bot_family(n) == family
                })
                .map(str::to_string)
        })
        .unwrap_or_else(|| family.to_string())
}

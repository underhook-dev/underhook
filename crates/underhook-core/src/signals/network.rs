//! Network reputation, proxy-seller ASN, hosting ASN, and cloud CIDR signal evaluators.

use crate::classify::IntelligenceStore;
use crate::facts::FactSnapshot;
use crate::signals::{SignalBatch, SignalId};

/// Evaluate Stage 6 network reputation signals while honoring zero-FP exemptions for:
/// - Human privacy relays (Apple iCloud Private Relay, Cloudflare WARP, Fastly),
/// - Anonymizers (Tor exits, Mullvad, consumer VPN exits),
/// - Configured MCP endpoint prefixes (`mcp_paths`, so programmatic MCP agents hosted on
///   cloud servers receive standard API/human allowances),
/// - Verified human browsers (`browser_signal_verified` or clean HMAC `uh_rt1` token),
/// - Self-declared uncatalogued bots (`!claims_browser_for_hosting_check()`).
pub fn evaluate_network_signals(
    facts: &FactSnapshot,
    intelligence: &IntelligenceStore,
    batch: &mut SignalBatch,
) {
    if facts.is_human_relay || facts.is_anonymizer || facts.is_mcp_path {
        return;
    }

    let browser_verified = facts.browser_signal_verified || batch.token_verified_clean;

    if let Some(a) = facts.asn {
        if intelligence.proxy_seller_asns.contains(&a) {
            let sig = SignalId::ProxySellerAsn;
            let weight = sig.default_weight();
            batch.proxy_seller = true;
            batch.risk = batch.risk.saturating_add(u16::from(weight));
            batch.reasons.push(format!("{}:AS{a}", sig.code()));
            batch.record_evidence(
                sig,
                i16::from(weight),
                format!("AS{a}"),
                "non-proxy-seller network".to_string(),
                sig.evidence_kind(),
            );
            batch.signal_categories.insert(sig.category());
            return;
        }

        if intelligence.hosting_asns.contains(&a)
            && facts.claims_browser_for_hosting_check()
            && !browser_verified
        {
            let sig = SignalId::HostingAsnBrowserUa;
            let weight = sig.default_weight();
            batch.hosting_scraper = true;
            batch.risk = batch.risk.saturating_add(u16::from(weight));
            batch.reasons.push(format!("{}:AS{a}", sig.code()));
            batch.record_evidence(
                sig,
                i16::from(weight),
                format!("AS{a} with browser UA"),
                "consumer ISP or verified crawler range".to_string(),
                sig.evidence_kind(),
            );
            batch.signal_categories.insert(sig.category());
            return;
        }
    }

    // Pre-enriched official cloud range or cloud provider ASN (fed into FactSnapshot before
    // evaluation so cloud/hosting classification runs once inside `underhook-core`).
    // Use `claims_browser_for_hosting_check()` so self-declared bots like
    // `Mozilla/5.0 (compatible; FinseoBot/1.0; +https://...)` never trigger cloud-browser alerts.
    if let Some(source) = facts.cloud_cidr_source.as_deref()
        && facts.claims_browser_for_hosting_check()
        && !browser_verified
    {
        let sig = SignalId::CloudBrowserUnverified;
        let weight = sig.default_weight();
        batch.hosting_scraper = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(weight),
            format!("{source} cloud range"),
            "consumer ISP, privacy relay or verified browser".to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
        return;
    }

    // Synced datacenter/cloud CIDR prefix match: works directly from the client IP even when
    // edge ASN headers (such as CF-IPASN) are absent.
    if let Some(ip) = facts.ip
        && intelligence.datacenter_cidrs.contains(ip)
        && facts.claims_browser_for_hosting_check()
        && !browser_verified
    {
        let sig = SignalId::DatacenterIpBrowserUa;
        let weight = sig.default_weight();
        batch.hosting_scraper = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(weight),
            "datacenter IP with browser UA".to_string(),
            "consumer ISP, privacy relay or verified browser".to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    }
}

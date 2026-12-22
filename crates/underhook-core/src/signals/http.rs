//! Deterministic HTTP, Fetch Metadata, Client Hints, and stale-browser signal evaluators.

use crate::classify::BrowserBaseline;
use crate::facts::{
    FactSnapshot, extract_host_from_referer, has_explicit_headless_client_hints,
    has_explicit_headless_marker, is_ancient_eol_non_chrome_browser, parse_ch_platform,
    truncate_snippet,
};
use crate::signals::{SignalBatch, SignalId};

/// Detect impossible or out-of-spec W3C Fetch Metadata (`Sec-Fetch-*`) header values and
/// cross-header contradictions while remaining forward-compatible with future `Sec-Fetch-Dest`
/// tokens and browser extensions.
fn detect_invalid_fetch_metadata(
    mode: &str,
    site: &str,
    dest: Option<&str>,
    user: Option<&str>,
) -> Option<String> {
    if !matches!(site, "cross-site" | "same-origin" | "same-site" | "none") {
        return Some(format!(
            "invalid sec-fetch-site={}",
            truncate_snippet(site, 32)
        ));
    }
    if !matches!(
        mode,
        "cors" | "navigate" | "no-cors" | "same-origin" | "websocket" | "nested-navigate"
    ) {
        return Some(format!(
            "invalid sec-fetch-mode={}",
            truncate_snippet(mode, 32)
        ));
    }
    let is_navigation_mode = matches!(mode, "navigate" | "nested-navigate");
    if is_navigation_mode
        && let Some(d) = dest
        && matches!(
            d,
            "empty"
                | "script"
                | "style"
                | "image"
                | "font"
                | "audio"
                | "video"
                | "worker"
                | "sharedworker"
                | "serviceworker"
                | "audioworklet"
                | "paintworklet"
                | "manifest"
                | "report"
                | "track"
                | "json"
        )
    {
        return Some(format!(
            "sec-fetch-mode={mode} with non-navigation sec-fetch-dest={d}"
        ));
    }
    if let Some(u) = user {
        if u != "?1" {
            return Some(format!(
                "invalid sec-fetch-user={}",
                truncate_snippet(u, 32)
            ));
        }
        if !is_navigation_mode {
            return Some(format!(
                "sec-fetch-user=?1 with non-navigation sec-fetch-mode={mode}"
            ));
        }
    }
    None
}

/// Evaluate Stages 4a-4d (headless UA, Fetch Metadata, Client Hints) and Stage 5 (stale Chrome).
/// Non-short-circuiting: all independent checks accumulate evidence and risk cleanly.
pub fn evaluate_http_signals(
    facts: &FactSnapshot,
    baseline: BrowserBaseline,
    batch: &mut SignalBatch,
) {
    // 4a. Explicit headless browser markers (User-Agent or Chromium Client Hints brand leak).
    if facts.has_explicit_headless_marker {
        let sig = SignalId::ExplicitHeadlessUa;
        let weight = sig.default_weight();
        let observed = if has_explicit_headless_marker(&facts.ua) {
            truncate_snippet(&facts.ua, 128)
        } else if let Some(hdr_name) = has_explicit_headless_client_hints(&facts.headers) {
            let val = facts
                .headers
                .get(hdr_name)
                .map(String::as_str)
                .unwrap_or("");
            format!("{hdr_name}: {}", truncate_snippet(val, 128))
        } else {
            truncate_snippet(&facts.ua, 128)
        };
        batch.spoofed = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(weight),
            observed,
            "standard browser User-Agent and Client Hints".to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    }

    // 4a-bis. Deterministic forged browser User-Agent typos (e.g. `Mozlila/`, `Bulid/`, `Moblie `).
    if let Some(typo) = facts.forged_browser_ua_typo {
        let sig = SignalId::ForgedBrowserUaTypo;
        let weight = sig.default_weight();
        batch.spoofed = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(weight),
            typo.to_string(),
            "valid browser User-Agent token".to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    }

    // 4b. Fetch Metadata coherence (only on HTTPS / trustworthy origins; real browsers omit
    //     `Sec-Fetch-*` on plain non-localhost HTTP, and self-declared `(compatible; ...)`
    //     catalogued bots embedding `Chrome/`/`Safari/` legitimately omit `Sec-Fetch-*`,
    //     whereas scrapers merely appending `" Diffbot"` to a Chrome UA remain caught).
    if !facts.is_catalogued_browser_embedding_bot()
        && facts.is_browser_sending_fetch_metadata
        && !facts.is_plain_http
    {
        let fetch_mode = facts
            .headers
            .get("sec-fetch-mode")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let fetch_site = facts
            .headers
            .get("sec-fetch-site")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if fetch_mode.is_none() || fetch_site.is_none() {
            let sig = SignalId::MissingFetchMetadata;
            // Android System WebView (`; wv)`) in in-app browsers (Instagram, WeChat, LinkedIn)
            // can legitimately omit `Sec-Fetch-*` when custom URL interceptors run: record as a
            // supporting signal (+25) without solo-challenging as a spoofed browser.
            let weight = if facts.is_android_webview {
                25
            } else {
                batch.spoofed = true;
                sig.default_weight()
            };
            batch.risk = batch.risk.saturating_add(u16::from(weight));
            batch.reasons.push(sig.code().to_string());
            batch.record_evidence(
                sig,
                i16::from(weight),
                "missing Sec-Fetch-Mode or Sec-Fetch-Site".to_string(),
                "Sec-Fetch-* headers on modern browser UA".to_string(),
                sig.evidence_kind(),
            );
            batch.signal_categories.insert(sig.category());
        } else if let (Some(mode), Some(site)) = (fetch_mode.as_deref(), fetch_site.as_deref()) {
            let fetch_dest = facts
                .headers
                .get("sec-fetch-dest")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let fetch_user = facts
                .headers
                .get("sec-fetch-user")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if let Some(observed) = detect_invalid_fetch_metadata(
                mode,
                site,
                fetch_dest.as_deref(),
                fetch_user.as_deref(),
            ) {
                let sig = SignalId::InvalidFetchMetadata;
                let weight = sig.default_weight();
                batch.spoofed = true;
                batch.risk = batch.risk.saturating_add(u16::from(weight));
                batch.reasons.push(sig.code().to_string());
                batch.record_evidence(
                    sig,
                    i16::from(weight),
                    observed,
                    "valid W3C Sec-Fetch-* header combination".to_string(),
                    sig.evidence_kind(),
                );
                batch.signal_categories.insert(sig.category());
            }

            if let (Some(referer), Some(host)) = (
                facts.headers.get("referer").map(String::as_str),
                facts.headers.get("host").map(String::as_str),
            ) && let Some(ref_host) = extract_host_from_referer(referer)
                && ref_host.eq_ignore_ascii_case(host)
                && site == "cross-site"
            {
                // Browsers legitimately emit `Sec-Fetch-Site: none` alongside a same-host `Referer`
                // on user-initiated reloads, history navigation, and tab restores. Even `cross-site`
                // can occur behind corporate Secure Web Gateways or redirect hops, so record it as a
                // supporting risk signal (+25) without solo-challenging fresh browsers.
                let sig = SignalId::SameHostRefererFetchSiteMismatch;
                let weight = sig.default_weight();
                batch.risk = batch.risk.saturating_add(u16::from(weight));
                batch.reasons.push(sig.code().to_string());
                batch.record_evidence(
                    sig,
                    i16::from(weight),
                    format!("sec-fetch-site={site} with same-host referer"),
                    "same-origin or same-site".to_string(),
                    sig.evidence_kind(),
                );
                batch.signal_categories.insert(sig.category());
            }
        }
    }

    // 4c. Client Hints coherence: only check when Sec-CH-UA-Platform is actually sent
    //     (Safari and Firefox legitimately omit Client Hints).
    //     Permit Android "Desktop site" mode (UA says `X11; Linux x86_64`, CH says `Android`)
    //     and ChromiumOS (`Chrome OS` vs `Chromium OS`).
    if let (Some(ch_plat), Some(ua_plat)) = (
        facts
            .headers
            .get("sec-ch-ua-platform")
            .map(|s| parse_ch_platform(s)),
        facts.expected_ua_platform,
    ) && !ch_plat.is_empty()
        && !ch_plat.eq_ignore_ascii_case("unknown")
        && !ch_plat.eq_ignore_ascii_case(ua_plat)
        && !(ua_plat.eq_ignore_ascii_case("Linux") && ch_plat.eq_ignore_ascii_case("Android"))
        && !(ua_plat.eq_ignore_ascii_case("Chrome OS")
            && ch_plat.eq_ignore_ascii_case("Chromium OS"))
    {
        let sig = SignalId::ClientHintsPlatformMismatch;
        let weight = sig.default_weight();
        batch.spoofed = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(weight),
            ch_plat.to_string(),
            ua_plat.to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    }

    // 4d. Non-Chromium browser sending Chromium-only Sec-CH-UA header.
    if facts.claims_firefox_or_safari
        && facts
            .headers
            .get("sec-ch-ua")
            .is_some_and(|v| !v.trim().is_empty())
    {
        let sig = SignalId::NonChromiumClientHints;
        let weight = sig.default_weight();
        batch.spoofed = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(sig.code().to_string());
        batch.record_evidence(
            sig,
            i16::from(weight),
            "sec-ch-ua present on Firefox/Safari UA".to_string(),
            "no Sec-CH-UA header".to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    }

    // 5. Dynamic stale browser detection (continues running even when Stage 4 fired;
    //    gives Android System WebView and Samsung Internet a wider 2x lag window so real older
    //    Android handsets don't false-positive while ancient Chrome/60 scrapers stay caught,
    //    and also catches ancient EOL non-Chrome scraper UAs like Firefox < 115, Safari < 15,
    //    and IE Trident/).
    let effective_lag = if facts.is_android_webview || facts.is_samsung_browser {
        baseline.max_major_behind.saturating_mul(2)
    } else {
        baseline.max_major_behind
    };
    if facts.claims_browser_for_hosting_check()
        && !facts.is_catalogued_browser_embedding_bot()
        && let Some(chrome_major) = facts.chrome_major
        && chrome_major >= 1
        && baseline.chrome_stable_major > effective_lag
        && chrome_major < baseline.chrome_stable_major - effective_lag
    {
        let sig = SignalId::StaleChromeMajor;
        let weight = sig.default_weight();
        let min_major = baseline.chrome_stable_major - effective_lag;
        batch.stale = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch
            .reasons
            .push(format!("{}:{chrome_major}<{min_major}", sig.code()));
        batch.record_evidence(
            sig,
            i16::from(weight),
            format!("Chrome/{chrome_major}"),
            format!(
                "Chrome >= {min_major} (stable {})",
                baseline.chrome_stable_major
            ),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    } else if (facts.is_browser_ua || facts.forged_browser_ua_typo.is_some())
        && let Some(eol_tag) = is_ancient_eol_non_chrome_browser(&facts.ua)
    {
        let sig = SignalId::StaleChromeMajor;
        let weight = sig.default_weight();
        batch.stale = true;
        batch.risk = batch.risk.saturating_add(u16::from(weight));
        batch.reasons.push(format!("{}:{eol_tag}", sig.code()));
        batch.record_evidence(
            sig,
            i16::from(weight),
            eol_tag.to_string(),
            "modern supported browser engine".to_string(),
            sig.evidence_kind(),
        );
        batch.signal_categories.insert(sig.category());
    }
}

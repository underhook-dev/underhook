use std::collections::HashMap;
use underhook_core::classify::ClientKind;
use underhook_core::presets::{Conclusion, Mode, Preset};
use underhook_core::{ProtectInput, UnderhookEngine};

fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn residential_low_and_slow_headless_ch_and_invalid_fetch_metadata() {
    let mut engine = UnderhookEngine::with_preset(Preset::Publisher, Mode::Live);
    let clean_chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
    let base_now_ms = 1_797_600_000_000_i64;

    // 1. Low-and-slow rotating clean residential IPs (1 req/30s): Headless Chromium overriding
    //    User-Agent to strip `HeadlessChrome` while still leaking it in `Sec-CH-UA` or
    //    `Sec-CH-UA-Full-Version-List` must be caught as `SpoofedBrowser` on Request #1.
    for (idx, (hdr_name, hdr_val)) in [
        (
            "sec-ch-ua",
            "\"HeadlessChrome\";v=\"159\", \"Chromium\";v=\"159\", \"Not-A.Brand\";v=\"99\"",
        ),
        (
            "sec-ch-ua-full-version-list",
            "\"HeadlessChrome\";v=\"159.0.7000.0\", \"Chromium\";v=\"159.0.7000.0\"",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let dec = engine.protect(&ProtectInput {
            now_ms: base_now_ms + (idx as i64) * 30_000,
            client_ip: Some(format!("73.{}.10.5", 20 + idx)),
            headers: headers(&[
                ("user-agent", clean_chrome_ua),
                (hdr_name, hdr_val),
                ("sec-ch-ua-platform", "\"macOS\""),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "document"),
            ]),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.client_kind,
            ClientKind::SpoofedBrowser,
            "HeadlessChrome leaked in {hdr_name} must be caught as SpoofedBrowser"
        );
        assert_eq!(dec.conclusion, Conclusion::Challenge);
        assert!(
            dec.reasons.iter().any(|r| r == "explicit_headless_ua"),
            "expected explicit_headless_ua reason, got {:?}",
            dec.reasons
        );
    }

    // 2. Low-and-slow rotating residential proxy crawler injecting bogus or contradictory
    //    W3C Fetch Metadata headers must be caught as `SpoofedBrowser` with `invalid_fetch_metadata`.
    let invalid_fetch_cases: &[(&str, &[(&str, &str)])] = &[
        (
            "out-of-spec sec-fetch-site",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "direct"),
                ("sec-fetch-dest", "document"),
            ],
        ),
        (
            "out-of-spec sec-fetch-mode",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "fetch"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "empty"),
            ],
        ),
        (
            "navigate mode with non-navigation empty dest",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "empty"),
            ],
        ),
        (
            "navigate mode with non-navigation script dest",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "script"),
            ],
        ),
        (
            "sec-fetch-user=?1 on cors mode",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "empty"),
                ("sec-fetch-user", "?1"),
            ],
        ),
        (
            "invalid sec-fetch-user=?0",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-user", "?0"),
            ],
        ),
        (
            "invalid sec-fetch-user=true",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-user", "true"),
            ],
        ),
    ];

    for (idx, (label, hdrs)) in invalid_fetch_cases.iter().enumerate() {
        let dec = engine.protect(&ProtectInput {
            now_ms: base_now_ms + ((idx + 10) as i64) * 30_000,
            client_ip: Some(format!("84.{}.20.5", 40 + idx)),
            headers: headers(hdrs),
            ..ProtectInput::default()
        });
        assert_eq!(
            dec.client_kind,
            ClientKind::SpoofedBrowser,
            "{label} must be caught as SpoofedBrowser"
        );
        assert_eq!(
            dec.conclusion,
            Conclusion::Challenge,
            "{label} must trigger Challenge"
        );
        assert!(
            dec.reasons.iter().any(|r| r == "invalid_fetch_metadata"),
            "{label} must emit invalid_fetch_metadata, got {:?}",
            dec.reasons
        );
    }

    // 3. Zero-FP controls: real browser navigations, subresource/CORS fetches, extensions
    //    sending `sec-fetch-site: none` on `empty`, forward-compatible unknown `sec-fetch-dest`
    //    tokens on `navigate`, legacy `nested-navigate`, Firefox/Safari, and verified bots all pass.
    let benign_cases: &[(&str, &[(&str, &str)])] = &[
        (
            "chrome top-level document nav with user activation",
            &[
                ("user-agent", clean_chrome_ua),
                (
                    "sec-ch-ua",
                    "\"Google Chrome\";v=\"159\", \"Chromium\";v=\"159\"",
                ),
                ("sec-ch-ua-platform", "\"macOS\""),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-user", "?1"),
            ],
        ),
        (
            "chrome cors api fetch with empty dest",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "empty"),
            ],
        ),
        (
            "chrome extension fetch with sec-fetch-site: none and empty dest",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "empty"),
            ],
        ),
        (
            "iframe navigate with iframe dest",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "iframe"),
            ],
        ),
        (
            "forward-compatible future sec-fetch-dest on navigate",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "portal"),
            ],
        ),
        (
            "legacy chrome nested-navigate mode",
            &[
                ("user-agent", clean_chrome_ua),
                ("sec-fetch-mode", "nested-navigate"),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "iframe"),
            ],
        ),
        (
            "firefox clean navigation without client hints",
            &[
                (
                    "user-agent",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:151.0) Gecko/20100101 Firefox/151.0",
                ),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-user", "?1"),
            ],
        ),
        (
            "safari clean navigation without client hints",
            &[
                (
                    "user-agent",
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
                ),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "document"),
            ],
        ),
        (
            "non-browser curl client stays Program",
            &[
                ("user-agent", "curl/8.7.1"),
                ("sec-fetch-mode", "bogus"),
                ("sec-fetch-site", "bogus"),
            ],
        ),
    ];

    for (idx, (label, hdrs)) in benign_cases.iter().enumerate() {
        let dec = engine.protect(&ProtectInput {
            now_ms: base_now_ms + ((idx + 50) as i64) * 30_000,
            client_ip: Some(format!("99.{}.30.5", 10 + idx)),
            headers: headers(hdrs),
            ..ProtectInput::default()
        });
        assert!(dec.allowed, "{label} must stay allowed (zero FP)");
        assert_eq!(dec.conclusion, Conclusion::Allow, "{label} must Allow");
        assert_ne!(
            dec.client_kind,
            ClientKind::SpoofedBrowser,
            "{label} must never be misclassified as SpoofedBrowser"
        );
    }
}

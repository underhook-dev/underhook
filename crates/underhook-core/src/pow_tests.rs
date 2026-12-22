use super::*;

const TEST_SECRET: &[u8] = b"underhook-pow-test-secret-32bytes";
const TEST_SALT: &str = "0123456789abcdef0123456789abcdef";
const TEST_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";
const TEST_NET: &str = "203.0.113.0/24";
const NOW: i64 = 1_770_000_000;

#[test]
fn leading_zero_bits_counts_exact_boundaries() {
    assert_eq!(count_leading_zero_bits(&[0u8; 32]), 256);
    let mut d = [0u8; 32];
    d[0] = 0x80;
    assert_eq!(count_leading_zero_bits(&d), 0);
    d[0] = 0x01;
    assert_eq!(count_leading_zero_bits(&d), 7);
    d[0] = 0x00;
    d[1] = 0x0F;
    assert_eq!(count_leading_zero_bits(&d), 12);
    d[1] = 0x00;
    d[2] = 0x10;
    assert_eq!(count_leading_zero_bits(&d), 19);
}

#[test]
fn adaptive_difficulty_scales_with_risk() {
    assert_eq!(difficulty_for_risk(0), 15);
    assert_eq!(difficulty_for_risk(44), 15);
    assert_eq!(difficulty_for_risk(45), 16);
    assert_eq!(difficulty_for_risk(65), 18);
    assert_eq!(difficulty_for_risk(85), 20);
    assert_eq!(difficulty_for_risk(100), 20);
}

#[test]
fn issue_solve_verify_roundtrip_succeeds() {
    let issued = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        10,
        TEST_UA,
        Some(TEST_NET),
        NOW,
        120,
    )
    .expect("challenge should issue");
    assert!(issued.challenge.starts_with("uh_pow1."));
    assert_eq!(issued.difficulty, 10);
    assert_eq!(issued.expires_at, NOW + 120);

    let nonce = solve_pow(&issued.salt, issued.difficulty, 50_000).expect("must find nonce");
    assert!(verify_pow_hash(&issued.salt, nonce, issued.difficulty));

    let clearance = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued.challenge,
        nonce,
        TEST_UA,
        Some(TEST_NET),
        NOW + 2,
        900,
    )
    .expect("valid nonce must mint clearance");
    assert!(clearance.clearance.starts_with("uh_clr1."));
    assert_eq!(clearance.cid, issued.cid);
    assert_eq!(clearance.difficulty, 10);

    let verdict = verify_pow_clearance(
        TEST_SECRET,
        &clearance.clearance,
        TEST_UA,
        Some(TEST_NET),
        NOW + 10,
        10,
    );
    assert!(verdict.valid);
    assert_eq!(verdict.reason, None);
    assert_eq!(verdict.payload.unwrap().cid, issued.cid);
}

#[test]
fn rejects_wrong_nonce_tampered_sig_and_cross_domain_tokens() {
    let issued = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        10,
        TEST_UA,
        Some(TEST_NET),
        NOW,
        120,
    )
    .expect("issue");
    let valid_nonce = solve_pow(&issued.salt, 10, 50_000).expect("solve");
    // Find a definitely invalid nonce
    let bad_nonce = (0..10_000u64)
        .find(|&n| !verify_pow_hash(&issued.salt, n, 10))
        .expect("bad nonce");

    let err = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued.challenge,
        bad_nonce,
        TEST_UA,
        Some(TEST_NET),
        NOW + 1,
        900,
    )
    .unwrap_err();
    assert_eq!(err, PowError::InsufficientWork);

    // Tamper signature byte
    let mut tampered = issued.challenge.clone();
    let replacement = if tampered.ends_with('A') { 'B' } else { 'A' };
    tampered.pop();
    tampered.push(replacement);
    let err = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &tampered,
        valid_nonce,
        TEST_UA,
        Some(TEST_NET),
        NOW + 1,
        900,
    )
    .unwrap_err();
    assert_eq!(err, PowError::BadSignature);

    // Cross-domain: a challenge token cannot be presented as a clearance token even with prefix swap
    let swapped = issued.challenge.replacen("uh_pow1.", "uh_clr1.", 1);
    let v = verify_pow_clearance(TEST_SECRET, &swapped, TEST_UA, Some(TEST_NET), NOW + 1, 8);
    assert!(!v.valid);
    assert_eq!(v.reason, Some(PowError::BadSignature));
}

#[test]
fn enforces_secret_floor_salt_ttl_expiry_and_bindings() {
    assert_eq!(
        issue_pow_challenge(b"   ", TEST_SALT, 12, TEST_UA, None, NOW, 120).unwrap_err(),
        PowError::EmptySecret
    );
    assert_eq!(
        issue_pow_challenge(b"short-15-bytes!", TEST_SALT, 12, TEST_UA, None, NOW, 120)
            .unwrap_err(),
        PowError::WeakSecret
    );
    assert_eq!(
        issue_pow_challenge(TEST_SECRET, "short", 12, TEST_UA, None, NOW, 120).unwrap_err(),
        PowError::InvalidSalt
    );
    assert_eq!(
        issue_pow_challenge(TEST_SECRET, TEST_SALT, 7, TEST_UA, None, NOW, 120).unwrap_err(),
        PowError::InvalidDifficulty
    );
    assert_eq!(
        issue_pow_challenge(TEST_SECRET, TEST_SALT, 23, TEST_UA, None, NOW, 120).unwrap_err(),
        PowError::InvalidDifficulty
    );
    assert_eq!(
        issue_pow_challenge(TEST_SECRET, TEST_SALT, 12, TEST_UA, None, 0, 120).unwrap_err(),
        PowError::InvalidTimestamp
    );
    assert_eq!(
        issue_pow_challenge(TEST_SECRET, TEST_SALT, 12, TEST_UA, None, NOW, 301).unwrap_err(),
        PowError::TtlOutOfRange
    );

    // Secret whitespace trimming consistency
    let padded_secret = b"  underhook-pow-test-secret-32bytes  ";
    let issued = issue_pow_challenge(
        padded_secret,
        TEST_SALT,
        10,
        TEST_UA,
        Some(TEST_NET),
        NOW,
        60,
    )
    .expect("padded secret");
    let nonce = solve_pow(&issued.salt, 10, 50_000).expect("solve");
    let clr = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued.challenge,
        nonce,
        TEST_UA,
        Some(TEST_NET),
        NOW + 1,
        600,
    )
    .expect("trimmed secret matches");

    // Expired
    let expired = verify_pow_clearance(
        TEST_SECRET,
        &clr.clearance,
        TEST_UA,
        Some(TEST_NET),
        NOW + 601,
        10,
    );
    assert!(!expired.valid);
    assert_eq!(expired.reason, Some(PowError::Expired));

    // UA mismatch
    let bad_ua = verify_pow_clearance(
        TEST_SECRET,
        &clr.clearance,
        "OtherUA/1.0",
        Some(TEST_NET),
        NOW + 5,
        10,
    );
    assert!(!bad_ua.valid);
    assert_eq!(bad_ua.reason, Some(PowError::UaMismatch));

    // Net mismatch (both wrong net AND missing net must fail closed!)
    let bad_net = verify_pow_clearance(
        TEST_SECRET,
        &clr.clearance,
        TEST_UA,
        Some("198.51.100.0/24"),
        NOW + 5,
        10,
    );
    assert!(!bad_net.valid);
    assert_eq!(bad_net.reason, Some(PowError::NetMismatch));

    let missing_net = verify_pow_clearance(TEST_SECRET, &clr.clearance, TEST_UA, None, NOW + 5, 10);
    assert!(!missing_net.valid);
    assert_eq!(missing_net.reason, Some(PowError::NetMismatch));

    // Difficulty too low
    let low_diff = verify_pow_clearance(
        TEST_SECRET,
        &clr.clearance,
        TEST_UA,
        Some(TEST_NET),
        NOW + 5,
        16,
    );
    assert!(!low_diff.valid);
    assert_eq!(low_diff.reason, Some(PowError::DifficultyTooLow));

    // Non-positive now_unix fails closed
    let zero_now =
        verify_pow_clearance(TEST_SECRET, &clr.clearance, TEST_UA, Some(TEST_NET), 0, 10);
    assert!(!zero_now.valid);
    assert_eq!(zero_now.reason, Some(PowError::InvalidTimestamp));
}

#[test]
fn engine_clears_challenge_with_valid_pow_but_never_bypasses_deny_or_imposter() {
    use crate::classify::{BotCidrRecord, IntelligenceData};
    use crate::presets::{Conclusion, Mode, Preset, UnderhookConfig};
    use crate::{ProtectInput, UnderhookEngine};
    use std::collections::HashMap;

    let secret_str = std::str::from_utf8(TEST_SECRET).unwrap().to_string();
    let linux_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";

    // 1. Ecommerce preset challenges desktop Linux Chrome -> valid PoW clears to Allow!
    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.require_edge_ray = false;
    cfg.pow_secret = Some(secret_str.clone());
    cfg.pow_min_difficulty = Some(10);
    let mut engine = UnderhookEngine::new(cfg);

    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), linux_ua.to_string());
    headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    headers.insert("sec-fetch-site".to_string(), "none".to_string());
    headers.insert("accept".to_string(), "text/html".to_string());
    headers.insert("accept-language".to_string(), "en-US,en;q=0.9".to_string());

    let input_no_pow = ProtectInput {
        method: "GET".to_string(),
        path: "/products".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: NOW * 1000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: headers.clone(),
        ..ProtectInput::default()
    };
    let d1 = engine.protect(&input_no_pow);
    assert_eq!(d1.enforced_conclusion, Conclusion::Challenge);
    assert!(!d1.allowed);

    // Solve PoW and attach __uh_pow cookie
    let issued = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        10,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW,
        120,
    )
    .expect("issue");
    let nonce = solve_pow(&issued.salt, 10, 50_000).expect("solve");
    let clr = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued.challenge,
        nonce,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW + 1,
        900,
    )
    .expect("clearance");

    let mut headers_with_pow = headers.clone();
    headers_with_pow.insert("cookie".to_string(), format!("__uh_pow={}", clr.clearance));
    let mut input_with_pow = input_no_pow.clone();
    input_with_pow.now_ms = (NOW + 2) * 1000;
    input_with_pow.headers = headers_with_pow;
    let d2 = engine.protect(&input_with_pow);
    assert_eq!(d2.enforced_conclusion, Conclusion::Allow);
    assert!(d2.allowed);
    assert!(d2.reasons.iter().any(|r| r == "pow_clearance_verified"));

    // 2. Hard Deny MUST NEVER be bypassed by PoW!
    let mut deny_cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    deny_cfg.require_edge_ray = false;
    deny_cfg.spoofed_action = Some(Conclusion::Deny);
    deny_cfg.pow_secret = Some(secret_str.clone());
    deny_cfg.pow_min_difficulty = Some(10);
    let mut deny_engine = UnderhookEngine::new(deny_cfg);

    let headless_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/134.0.0.0 Safari/537.36";
    let issued_deny = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        10,
        headless_ua,
        Some("203.0.113.0/24"),
        NOW,
        120,
    )
    .expect("issue");
    let nonce_deny = solve_pow(&issued_deny.salt, 10, 50_000).expect("solve");
    let clr_deny = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued_deny.challenge,
        nonce_deny,
        headless_ua,
        Some("203.0.113.0/24"),
        NOW + 1,
        900,
    )
    .expect("clr");
    let mut deny_headers = HashMap::new();
    deny_headers.insert("user-agent".to_string(), headless_ua.to_string());
    deny_headers.insert(
        "cookie".to_string(),
        format!("__uh_pow={}", clr_deny.clearance),
    );
    let d3 = deny_engine.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: (NOW + 2) * 1000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: deny_headers,
        ..ProtectInput::default()
    });
    assert_eq!(d3.enforced_conclusion, Conclusion::Deny);
    assert!(!d3.allowed);

    // 3. Verified-bot Imposter MUST NEVER be bypassed by PoW even if spoofed_action == Challenge!
    let mut imp_cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    imp_cfg.require_edge_ray = false;
    imp_cfg.spoofed_action = Some(Conclusion::Challenge);
    imp_cfg.pow_secret = Some(secret_str);
    imp_cfg.pow_min_difficulty = Some(10);
    let mut imp_engine = UnderhookEngine::new(imp_cfg);
    imp_engine.load_intelligence(IntelligenceData {
        bot_cidrs: vec![BotCidrRecord {
            bot_name: "googlebot".to_string(),
            bot_category: "search_engine".to_string(),
            cidr: "66.249.64.0/19".to_string(),
        }],
        ..IntelligenceData::default()
    });
    let gbot_ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    let issued_imp = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        10,
        gbot_ua,
        Some("203.0.113.0/24"),
        NOW,
        120,
    )
    .expect("issue");
    let nonce_imp = solve_pow(&issued_imp.salt, 10, 50_000).expect("solve");
    let clr_imp = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued_imp.challenge,
        nonce_imp,
        gbot_ua,
        Some("203.0.113.0/24"),
        NOW + 1,
        900,
    )
    .expect("clr");
    let mut imp_headers = HashMap::new();
    imp_headers.insert("user-agent".to_string(), gbot_ua.to_string());
    imp_headers.insert(
        "cookie".to_string(),
        format!("__uh_pow={}", clr_imp.clearance),
    );
    let d4 = imp_engine.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: (NOW + 2) * 1000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: imp_headers,
        ..ProtectInput::default()
    });
    assert_eq!(d4.enforced_conclusion, Conclusion::Challenge);
    assert!(!d4.allowed);
    assert!(!d4.reasons.iter().any(|r| r == "pow_clearance_verified"));
}

#[test]
fn pow_min_difficulty_zero_uses_adaptive_floor_and_high_clamps_to_22() {
    use crate::presets::{Conclusion, Mode, Preset, UnderhookConfig};
    use crate::{ProtectInput, UnderhookEngine};
    use std::collections::HashMap;

    let secret_str = std::str::from_utf8(TEST_SECRET).unwrap().to_string();
    let linux_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";

    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), linux_ua.to_string());
    headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    headers.insert("sec-fetch-site".to_string(), "none".to_string());
    headers.insert("accept".to_string(), "text/html".to_string());

    // 1. Some(0) normalizes to None -> falls back to adaptive difficulty_for_risk(45) == 16.
    let mut cfg_zero = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg_zero.require_edge_ray = false;
    cfg_zero.pow_secret = Some(secret_str.clone());
    cfg_zero.pow_min_difficulty = Some(0);
    let mut engine_zero = UnderhookEngine::new(cfg_zero);
    assert_eq!(engine_zero.config().pow_min_difficulty, None);

    let issued_10 = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        10,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW,
        120,
    )
    .expect("issue 10");
    let nonce_10 = solve_pow(&issued_10.salt, 10, 50_000).expect("solve 10");
    let clr_10 = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued_10.challenge,
        nonce_10,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW + 1,
        900,
    )
    .expect("clr 10");

    let mut hdrs_10 = headers.clone();
    hdrs_10.insert(
        "cookie".to_string(),
        format!("__uh_pow={}", clr_10.clearance),
    );
    let dec_10 = engine_zero.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/products".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: (NOW + 2) * 1000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: hdrs_10,
        ..ProtectInput::default()
    });
    assert_eq!(dec_10.enforced_conclusion, Conclusion::Challenge);
    assert!(!dec_10.allowed);

    let issued_16 = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        16,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW,
        120,
    )
    .expect("issue 16");
    let nonce_16 = solve_pow(&issued_16.salt, 16, 1_000_000).expect("solve 16");
    let clr_16 = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued_16.challenge,
        nonce_16,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW + 1,
        900,
    )
    .expect("clr 16");
    let mut hdrs_16 = headers.clone();
    hdrs_16.insert(
        "cookie".to_string(),
        format!("__uh_pow={}", clr_16.clearance),
    );
    let dec_16 = engine_zero.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/products".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: (NOW + 2) * 1000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: hdrs_16,
        ..ProtectInput::default()
    });
    assert_eq!(dec_16.enforced_conclusion, Conclusion::Allow);
    assert!(dec_16.allowed);

    // 2. Some(99) clamps to MAX_POW_DIFFICULTY (22), and Some(3) clamps to MIN_POW_DIFFICULTY (8).
    let mut cfg_low = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg_low.pow_min_difficulty = Some(3);
    assert_eq!(
        UnderhookEngine::new(cfg_low).config().pow_min_difficulty,
        Some(MIN_POW_DIFFICULTY)
    );

    let mut cfg_high = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg_high.require_edge_ray = false;
    cfg_high.pow_secret = Some(secret_str);
    cfg_high.pow_min_difficulty = Some(99);
    let mut engine_high = UnderhookEngine::new(cfg_high);
    assert_eq!(
        engine_high.config().pow_min_difficulty,
        Some(MAX_POW_DIFFICULTY)
    );

    // Pre-computed salt whose ":0" SHA-256 digest has >= 22 leading zero bits.
    let fast_22_salt = "000000000000000000000000007b8201";
    let issued_22 = issue_pow_challenge(
        TEST_SECRET,
        fast_22_salt,
        22,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW,
        120,
    )
    .expect("issue 22");
    let nonce_22 = solve_pow(&issued_22.salt, 22, 10).expect("solve 22 at nonce 0");
    let clr_22 = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &issued_22.challenge,
        nonce_22,
        linux_ua,
        Some("203.0.113.0/24"),
        NOW + 1,
        900,
    )
    .expect("clr 22");
    let mut hdrs_22 = headers;
    hdrs_22.insert(
        "cookie".to_string(),
        format!("__uh_pow={}", clr_22.clearance),
    );
    let dec_22 = engine_high.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/products".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        authenticated: false,
        principal_id: None,
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: (NOW + 2) * 1000,
        browser_signal_verified: false,
        web_bot_auth_agent: None,
        acquire_slot: false,
        headers: hdrs_22,
        ..ProtectInput::default()
    });
    assert_eq!(dec_22.enforced_conclusion, Conclusion::Allow);
    assert!(dec_22.allowed);
}

#[test]
fn stale_duplicate_pow_cookie_does_not_shadow_fresh_valid_pow_clearance() {
    use crate::presets::{Conclusion, Mode, Preset, UnderhookConfig};
    use crate::{ProtectInput, UnderhookEngine};
    use std::collections::HashMap;

    let secret_str = std::str::from_utf8(TEST_SECRET).unwrap().to_string();
    let linux_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";

    let mut cfg = UnderhookConfig::for_preset(Preset::Ecommerce, Mode::Live);
    cfg.require_edge_ray = false;
    cfg.pow_secret = Some(secret_str);
    cfg.pow_min_difficulty = Some(10);
    let mut engine = UnderhookEngine::new(cfg);

    let expired_ch = issue_pow_challenge(
        TEST_SECRET,
        TEST_SALT,
        10,
        linux_ua,
        Some(TEST_NET),
        NOW - 1_200,
        120,
    )
    .expect("expired challenge");
    let expired_nonce = solve_pow(&expired_ch.salt, 10, 50_000).expect("solve expired");
    let expired_clr = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &expired_ch.challenge,
        expired_nonce,
        linux_ua,
        Some(TEST_NET),
        NOW - 1_190,
        600,
    )
    .expect("expired clearance");

    let fresh_ch = issue_pow_challenge(
        TEST_SECRET,
        "fedcba9876543210fedcba9876543210",
        10,
        linux_ua,
        Some(TEST_NET),
        NOW,
        120,
    )
    .expect("fresh challenge");
    let fresh_nonce = solve_pow(&fresh_ch.salt, 10, 50_000).expect("solve fresh");
    let fresh_clr = verify_pow_solution_and_issue_clearance(
        TEST_SECRET,
        &fresh_ch.challenge,
        fresh_nonce,
        linux_ua,
        Some(TEST_NET),
        NOW + 1,
        900,
    )
    .expect("fresh clearance");

    let mut headers = HashMap::new();
    headers.insert("user-agent".to_string(), linux_ua.to_string());
    headers.insert("sec-fetch-mode".to_string(), "navigate".to_string());
    headers.insert("sec-fetch-site".to_string(), "same-origin".to_string());
    headers.insert("accept".to_string(), "text/html".to_string());
    headers.insert(
        "cookie".to_string(),
        format!(
            "__uh_pow={}; __uh_pow={}",
            expired_clr.clearance, fresh_clr.clearance
        ),
    );

    let dec = engine.protect(&ProtectInput {
        method: "GET".to_string(),
        path: "/products".to_string(),
        tier: "page".to_string(),
        cost: 1.0,
        client_ip: Some("203.0.113.42".to_string()),
        now_ms: (NOW + 5) * 1000,
        headers,
        ..ProtectInput::default()
    });
    assert_eq!(dec.enforced_conclusion, Conclusion::Allow);
    assert!(dec.allowed);
    assert!(dec.reasons.iter().any(|r| r == "pow_clearance_verified"));
}

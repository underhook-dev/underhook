//! Signed feed schema versioning, Ed25519 key_id rotation, and forward-compat conformance runner.

use serde::Deserialize;
use std::collections::BTreeMap;
use underhook_core::signal::SignedFeedEnvelope;
use underhook_gateway::Gateway;
use underhook_gateway::config::GatewayConfig;

#[derive(Deserialize)]
struct ConformanceDoc {
    cases: Vec<FeedCase>,
}

#[derive(Deserialize)]
struct FeedCase {
    id: String,
    now_ms: i64,
    #[serde(default)]
    public_key_b64: Option<String>,
    #[serde(default)]
    public_keys: Option<BTreeMap<String, String>>,
    envelope: serde_json::Value,
    expect: FeedExpect,
}

#[derive(Deserialize)]
struct FeedExpect {
    ok: bool,
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    key_id: Option<Option<String>>,
    #[serde(default)]
    error: Option<String>,
}

#[test]
fn gateway_passes_signed_feed_conformance_suite() {
    let raw = include_str!("../../../spec/signed-feed-conformance.json");
    let doc: ConformanceDoc = serde_json::from_str(raw).expect("parse signed-feed-conformance");
    assert!(doc.cases.len() >= 15);

    for case in doc.cases {
        let gw = Gateway::new(GatewayConfig::default()).expect("default gateway");
        let envelope: SignedFeedEnvelope =
            serde_json::from_value(case.envelope).expect("deserialize SignedFeedEnvelope");

        let res = if let Some(ref map) = case.public_keys {
            gw.load_signed_feed_with_keyring(&envelope, map, case.now_ms)
        } else {
            gw.load_signed_feed(
                &envelope,
                case.public_key_b64.as_deref().unwrap_or(""),
                case.now_ms,
            )
        };

        assert_eq!(
            res.ok, case.expect.ok,
            "[{}] ok mismatch: got {:?}",
            case.id, res
        );
        if let Some(ver) = case.expect.version {
            assert_eq!(res.version, Some(ver), "[{}] version mismatch", case.id);
        }
        if let Some(expected_kid) = case.expect.key_id {
            assert_eq!(res.key_id, expected_kid, "[{}] key_id mismatch", case.id);
        }
        if let Some(expected_err) = case.expect.error {
            assert_eq!(
                res.error.as_deref(),
                Some(expected_err.as_str()),
                "[{}] error mismatch: got {:?}",
                case.id,
                res.error
            );
        }
    }
}

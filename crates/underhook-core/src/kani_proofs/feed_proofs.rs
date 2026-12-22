//! Kani formal proofs for signed feed envelope header validation, key ID syntax,
//! and non-fallback keyring selection invariants.

use crate::signal::{
    FEED_ENVELOPE_SCHEMA_VERSION_V2, KeySelection, MAX_FEED_KEY_ID_LEN,
    MAX_SUPPORTED_FEED_SCHEMA_VERSION, SignatureError, is_valid_key_id_bytes,
    select_keyring_candidate, validate_feed_envelope_header,
};

#[kani::proof]
#[kani::unwind(8)]
fn prove_feed_key_id_syntax_rejects_control_whitespace_empty_and_oversized() {
    assert!(!is_valid_key_id_bytes(&[]));
    let oversized = [b'a'; MAX_FEED_KEY_ID_LEN + 1];
    assert!(!is_valid_key_id_bytes(&oversized));

    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let sample = [b0, b1, b2];
    let ok = is_valid_key_id_bytes(&sample);
    if ok {
        let mut i = 0;
        while i < 3 {
            let c = sample[i];
            assert_ne!(c, b'\n');
            assert_ne!(c, b'\r');
            assert_ne!(c, b' ');
            assert_ne!(c, 0);
            assert!(c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
            i += 1;
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn prove_feed_envelope_header_bounds_and_v2_key_id_requirement() {
    let schema_version: u32 = kani::any();
    let issued_at_ms: i64 = kani::any();
    let expires_at_ms: i64 = kani::any();
    let now_ms: i64 = kani::any();
    let has_kid: bool = kani::any();
    let kid_byte: u8 = kani::any();
    let kid_buf = [kid_byte];
    let key_id = if has_kid {
        Some(kid_buf.as_slice())
    } else {
        None
    };

    let res =
        validate_feed_envelope_header(schema_version, key_id, issued_at_ms, expires_at_ms, now_ms);

    if schema_version == 0 || schema_version > MAX_SUPPORTED_FEED_SCHEMA_VERSION {
        assert_eq!(res, Err(SignatureError::UnsupportedSchemaVersion));
        return;
    }
    if issued_at_ms > expires_at_ms || issued_at_ms > now_ms.saturating_add(300_000) {
        assert_eq!(res, Err(SignatureError::MalformedInput));
        return;
    }
    if now_ms > expires_at_ms {
        assert_eq!(res, Err(SignatureError::Expired));
        return;
    }
    if schema_version >= FEED_ENVELOPE_SCHEMA_VERSION_V2 && !has_kid {
        assert_eq!(res, Err(SignatureError::MalformedInput));
        return;
    }
    if has_kid && !is_valid_key_id_bytes(&kid_buf) {
        assert_eq!(res, Err(SignatureError::MalformedInput));
        return;
    }
    assert_eq!(res, Ok(()));
}

#[kani::proof]
#[kani::unwind(8)]
fn prove_keyring_selection_never_falls_back_when_key_id_is_present() {
    let k0: u8 = kani::any();
    let k1: u8 = kani::any();
    let target: u8 = kani::any();
    let b0 = [b'k', k0];
    let b1 = [b'k', k1];
    let t = [b'k', target];

    let ids: [&[u8]; 2] = [&b0, &b1];
    let res = select_keyring_candidate(Some(&t), &ids);
    match res {
        Ok(KeySelection::Exact(idx)) => {
            assert!(idx < 2);
            assert!(ids[idx] == t.as_slice());
            assert!(is_valid_key_id_bytes(ids[0]));
            assert!(is_valid_key_id_bytes(ids[1]));
            assert!(ids[0] != ids[1]);
        }
        Ok(KeySelection::TryAll) => {
            panic!("explicit key_id must never return TryAll");
        }
        Err(SignatureError::UnknownKeyId) => {
            assert!(ids[0] != t.as_slice() && ids[1] != t.as_slice());
        }
        Err(SignatureError::InvalidPublicKey) => {
            assert!(
                !is_valid_key_id_bytes(ids[0])
                    || !is_valid_key_id_bytes(ids[1])
                    || ids[0] == ids[1]
            );
        }
        Err(_) => panic!("unexpected error variant"),
    }
}

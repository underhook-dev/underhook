//! Unified 9+2 Sans-I/O Gateway WebAssembly C-ABI exports (`underhook-gateway`).
//!
//! Runs identically inside Cloudflare Workers, Next.js, Hono, Express, Fastify, Bun, Node,
//! Deno, and Cloudflare Workers.

use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;
use underhook_core::classify::IntelligenceData;
use underhook_core::signal::SignedFeedEnvelope;
use underhook_gateway::Gateway;
use underhook_gateway::config::GatewayConfig;
use underhook_gateway::types::{AuthOutcome, BodyReadOutcome, RawHttpRequest};

use crate::{ErrorResponse, OkResponse, read_utf8, write_json};

#[unsafe(no_mangle)]
pub extern "C" fn uh_gateway_new(cfg_ptr: *const u8, cfg_len: usize) -> usize {
    let config = if cfg_ptr.is_null() || cfg_len == 0 {
        GatewayConfig::default()
    } else {
        let Some(json) = read_utf8(cfg_ptr, cfg_len) else {
            return 0;
        };
        let Ok(cfg) = serde_json::from_str::<GatewayConfig>(json) else {
            return 0;
        };
        cfg
    };
    let Ok(gw) = Gateway::new(config) else {
        return 0;
    };
    Box::into_raw(Box::new(gw)) as usize
}

/// # Safety
/// `handle` must be a valid pointer returned by `uh_gateway_new` or `uh_gateway_fork`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_free(handle: usize) {
    if handle == 0 {
        return;
    }
    // SAFETY: allocated with `Box::into_raw`.
    unsafe {
        drop(Box::from_raw(handle as *mut Gateway));
    }
}

/// # Safety
/// `handle` must be a live gateway pointer from `uh_gateway_new` or `uh_gateway_fork`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_fork(
    handle: usize,
    cfg_ptr: *const u8,
    cfg_len: usize,
) -> usize {
    if handle == 0 {
        return 0;
    }
    let config = if cfg_ptr.is_null() || cfg_len == 0 {
        GatewayConfig::default()
    } else {
        let Some(json) = read_utf8(cfg_ptr, cfg_len) else {
            return 0;
        };
        let Ok(cfg) = serde_json::from_str::<GatewayConfig>(json) else {
            return 0;
        };
        cfg
    };
    // SAFETY: live gateway handle in single-threaded WASM.
    let parent = unsafe { &*(handle as *const Gateway) };
    let Ok(forked) = parent.fork(config) else {
        return 0;
    };
    Box::into_raw(Box::new(forked)) as usize
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_handle_request(
    handle: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    if handle == 0 {
        return write_json(&ErrorResponse {
            ok: false,
            error: "null gateway handle".into(),
        });
    }
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return write_json(&ErrorResponse {
            ok: false,
            error: "invalid utf-8 request".into(),
        });
    };
    let req: RawHttpRequest = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return write_json(&ErrorResponse {
                ok: false,
                error: format!("invalid raw http request: {e}"),
            });
        }
    };
    // SAFETY: live gateway handle in single-threaded WASM.
    let gw = unsafe { &*(handle as *const Gateway) };
    let action = gw.handle_request(&req);
    write_json(&action)
}

#[derive(Deserialize)]
struct CompleteFirstPartyPostRequest {
    request: RawHttpRequest,
    outcome: BodyReadOutcome,
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_complete_first_party_post(
    handle: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    if handle == 0 {
        return write_json(&ErrorResponse {
            ok: false,
            error: "null gateway handle".into(),
        });
    }
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return write_json(&ErrorResponse {
            ok: false,
            error: "invalid utf-8 payload".into(),
        });
    };
    let payload: CompleteFirstPartyPostRequest = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return write_json(&ErrorResponse {
                ok: false,
                error: format!("invalid complete_first_party_post payload: {e}"),
            });
        }
    };
    // SAFETY: live gateway handle.
    let gw = unsafe { &*(handle as *const Gateway) };
    let action = gw.complete_first_party_post(&payload.request, &payload.outcome);
    write_json(&action)
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_release_slot(handle: usize, slot_token: u64) {
    if handle == 0 || slot_token == 0 {
        return;
    }
    // SAFETY: live gateway handle.
    let gw = unsafe { &*(handle as *const Gateway) };
    gw.release_slot(slot_token);
}

fn deserialize_double_option_keyring<'de, D>(
    deserializer: D,
) -> Result<Option<Option<BTreeMap<String, String>>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(Option::<BTreeMap<String, String>>::deserialize(
        deserializer,
    )?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayLoadSignedFeedRequest {
    #[serde(default)]
    envelope: Option<SignedFeedEnvelope>,
    #[serde(default)]
    envelope_json: Option<String>,
    #[serde(default)]
    public_key_b64: String,
    #[serde(default, deserialize_with = "deserialize_double_option_keyring")]
    public_keys: Option<Option<BTreeMap<String, String>>>,
    now_ms: i64,
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_load_signed_feed(
    handle: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    if handle == 0 {
        return write_json(&ErrorResponse {
            ok: false,
            error: "null gateway handle".into(),
        });
    }
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return write_json(&ErrorResponse {
            ok: false,
            error: "invalid utf-8 feed payload".into(),
        });
    };
    let req: GatewayLoadSignedFeedRequest = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return write_json(&ErrorResponse {
                ok: false,
                error: format!("invalid signed feed request: {e}"),
            });
        }
    };
    let envelope = match (req.envelope, req.envelope_json) {
        (Some(env), None) => env,
        (None, Some(raw)) => match serde_json::from_str::<SignedFeedEnvelope>(&raw) {
            Ok(env) => env,
            Err(e) => {
                return write_json(&ErrorResponse {
                    ok: false,
                    error: format!("invalid signed feed envelope json: {e}"),
                });
            }
        },
        _ => {
            return write_json(&ErrorResponse {
                ok: false,
                error: "signed feed request must specify exactly one of envelope or envelope_json"
                    .into(),
            });
        }
    };
    // SAFETY: live gateway handle.
    let gw = unsafe { &*(handle as *const Gateway) };
    let res = match req.public_keys {
        Some(Some(map)) => gw.load_signed_feed_with_keyring(&envelope, &map, req.now_ms),
        Some(None) => {
            let empty = BTreeMap::new();
            gw.load_signed_feed_with_keyring(&envelope, &empty, req.now_ms)
        }
        None => gw.load_signed_feed(&envelope, &req.public_key_b64, req.now_ms),
    };
    write_json(&res)
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_load_intelligence(
    handle: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    if handle == 0 {
        return write_json(&ErrorResponse {
            ok: false,
            error: "null gateway handle".into(),
        });
    }
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return write_json(&ErrorResponse {
            ok: false,
            error: "invalid utf-8 intelligence payload".into(),
        });
    };
    let data: IntelligenceData = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return write_json(&ErrorResponse {
                ok: false,
                error: format!("invalid intelligence json: {e}"),
            });
        }
    };
    // SAFETY: live gateway handle.
    let gw = unsafe { &*(handle as *const Gateway) };
    gw.load_intelligence(data);
    write_json(&OkResponse { ok: true })
}

#[derive(Deserialize)]
struct CheckAuthShieldRequest {
    #[serde(default)]
    peer_ip: Option<String>,
    #[serde(default)]
    headers: Vec<(String, String)>,
    now_ms: i64,
    #[serde(default)]
    key_check_cost: Option<f64>,
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_check_auth_shield(
    handle: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    if handle == 0 {
        return write_json(&ErrorResponse {
            ok: false,
            error: "null gateway handle".into(),
        });
    }
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return write_json(&ErrorResponse {
            ok: false,
            error: "invalid utf-8 auth shield payload".into(),
        });
    };
    let req: CheckAuthShieldRequest = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return write_json(&ErrorResponse {
                ok: false,
                error: format!("invalid auth shield request: {e}"),
            });
        }
    };
    // SAFETY: live gateway handle.
    let gw = unsafe { &*(handle as *const Gateway) };
    let verdict = gw.check_auth_shield(
        req.peer_ip.as_deref(),
        &req.headers,
        req.now_ms,
        req.key_check_cost,
    );
    write_json(&verdict)
}

#[derive(Deserialize)]
struct RecordAuthOutcomeRequest {
    shield_key: String,
    outcome: AuthOutcome,
    now_ms: i64,
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_record_auth_outcome(
    handle: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    if handle == 0 {
        return write_json(&ErrorResponse {
            ok: false,
            error: "null gateway handle".into(),
        });
    }
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return write_json(&ErrorResponse {
            ok: false,
            error: "invalid utf-8 auth outcome payload".into(),
        });
    };
    let req: RecordAuthOutcomeRequest = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return write_json(&ErrorResponse {
                ok: false,
                error: format!("invalid auth outcome request: {e}"),
            });
        }
    };
    // SAFETY: live gateway handle.
    let gw = unsafe { &*(handle as *const Gateway) };
    gw.record_auth_outcome(&req.shield_key, req.outcome, req.now_ms);
    write_json(&OkResponse { ok: true })
}

/// # Safety
/// `handle` must be a live gateway pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_gateway_evaluate_stateless(
    handle: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    if handle == 0 {
        return write_json(&ErrorResponse {
            ok: false,
            error: "null gateway handle".into(),
        });
    }
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return write_json(&ErrorResponse {
            ok: false,
            error: "invalid utf-8 request".into(),
        });
    };
    let req: RawHttpRequest = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            return write_json(&ErrorResponse {
                ok: false,
                error: format!("invalid raw http request: {e}"),
            });
        }
    };
    // SAFETY: live gateway handle.
    let gw = unsafe { &*(handle as *const Gateway) };
    let res = gw.evaluate_stateless(&req);
    write_json(&res)
}

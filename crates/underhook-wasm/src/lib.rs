//! Zero-`wasm-bindgen` linear-memory WebAssembly ABI for `underhook-gateway`.
//!
//! Runs identically inside Cloudflare Workers, Next.js Edge, Bun, Node,
//! and Deno with zero external JS glue generator.
//!
//! Exposes strictly the 9+2 unified gateway ABI (`mod gateway_abi` + `uh_hash_bucket_key`)
//! plus `uh_alloc` / `uh_dealloc`.

mod gateway_abi;

use serde::{Deserialize, Serialize};
use std::alloc::{Layout, alloc, dealloc};
use std::slice;

#[unsafe(no_mangle)]
pub extern "C" fn uh_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return std::ptr::null_mut();
    };
    // SAFETY: layout has non-zero size and alignment 1.
    unsafe { alloc(layout) }
}

/// # Safety
/// `ptr` must have been allocated by `uh_alloc` with the exact same `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uh_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        // SAFETY: caller upholds allocation contract.
        unsafe { dealloc(ptr, layout) };
    }
}

pub(crate) fn read_utf8<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    // SAFETY: host wrote valid UTF-8 bytes of length `len` into WASM linear memory.
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).ok()
}

pub(crate) fn write_json<T: Serialize>(value: &T) -> u64 {
    let Ok(bytes) = serde_json::to_vec(value) else {
        return 0;
    };
    let len = bytes.len();
    let out_ptr = uh_alloc(len);
    if out_ptr.is_null() {
        return 0;
    }
    // SAFETY: out_ptr points to `len` writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, len);
    }
    ((out_ptr as u64) << 32) | (len as u64)
}

#[derive(Serialize)]
pub(crate) struct ErrorResponse {
    pub(crate) ok: bool,
    pub(crate) error: String,
}

#[derive(Serialize)]
pub(crate) struct OkResponse {
    pub(crate) ok: bool,
}

#[derive(Deserialize)]
struct HashKeyRequest {
    secret: String,
    namespace: String,
    subject: String,
    tier: String,
}

#[derive(Serialize)]
struct HashKeyResponse {
    key: String,
}

#[unsafe(no_mangle)]
pub extern "C" fn uh_hash_bucket_key(req_ptr: *const u8, req_len: usize) -> u64 {
    let Some(json) = read_utf8(req_ptr, req_len) else {
        return 0;
    };
    let Ok(req) = serde_json::from_str::<HashKeyRequest>(json) else {
        return 0;
    };
    let key = underhook_gateway::hash_bucket_key(
        req.secret.as_bytes(),
        &req.namespace,
        &req.subject,
        &req.tier,
    );
    write_json(&HashKeyResponse { key })
}

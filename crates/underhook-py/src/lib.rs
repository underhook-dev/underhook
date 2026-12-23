//! Native PyO3 bindings for `underhook-gateway`, compiled as `underhook._core`.
//!
//! Exposes the exact 9+2 unified gateway ABI (`NativeGateway` + `hash_bucket_key`),
//! matching `underhook-wasm` byte-for-byte while releasing the Python GIL via
//! `py.detach(...)` across all Rust work.

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use underhook_core::classify::IntelligenceData;
use underhook_core::signal::SignedFeedEnvelope;
use underhook_gateway::Gateway;
use underhook_gateway::config::GatewayConfig;
use underhook_gateway::types::{AuthOutcome, BodyReadOutcome, RawHttpRequest};

fn parse_gateway_config(config_json: Option<&str>) -> PyResult<GatewayConfig> {
    match config_json {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str::<GatewayConfig>(raw)
            .map_err(|e| PyValueError::new_err(format!("invalid gateway config JSON: {e}"))),
        _ => Ok(GatewayConfig::default()),
    }
}

/// Run without the GIL. A panic would reach Python as a `BaseException`, which the middleware's
/// fail-open path does not catch, so it becomes an ordinary error here.
fn run_engine<T: Send>(py: Python<'_>, work: impl FnOnce() -> PyResult<T> + Send) -> PyResult<T> {
    py.detach(|| catch_unwind(AssertUnwindSafe(work)))
        .unwrap_or_else(|_| Err(PyRuntimeError::new_err("the Underhook engine failed")))
}

fn parse_auth_outcome(outcome: &str) -> PyResult<AuthOutcome> {
    match outcome.trim().to_ascii_lowercase().as_str() {
        "success" => Ok(AuthOutcome::Success),
        "failure" => Ok(AuthOutcome::Failure),
        other => Err(PyValueError::new_err(format!(
            "unknown auth outcome: {other}"
        ))),
    }
}

/// Thread-safe native Rust Underhook gateway shared across Python threads and asyncio tasks.
#[pyclass(module = "underhook._core")]
pub struct NativeGateway {
    inner: Arc<Gateway>,
}

#[pymethods]
impl NativeGateway {
    #[new]
    #[pyo3(signature = (config_json=None))]
    fn new(config_json: Option<&str>) -> PyResult<Self> {
        let cfg = parse_gateway_config(config_json)?;
        let gw = Gateway::new(cfg).map_err(PyValueError::new_err)?;
        Ok(Self {
            inner: Arc::new(gw),
        })
    }

    #[pyo3(signature = (config_json=None))]
    fn fork(&self, config_json: Option<&str>) -> PyResult<Self> {
        let cfg = parse_gateway_config(config_json)?;
        let forked = self.inner.fork(cfg).map_err(PyValueError::new_err)?;
        Ok(Self {
            inner: Arc::new(forked),
        })
    }

    fn config_json(&self) -> PyResult<String> {
        serde_json::to_string(self.inner.config())
            .map_err(|e| PyRuntimeError::new_err(format!("failed to serialize config: {e}")))
    }

    fn handle_request_json(&self, py: Python<'_>, raw_http_json: &str) -> PyResult<String> {
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            let req: RawHttpRequest = serde_json::from_str(raw_http_json).map_err(|e| {
                PyValueError::new_err(format!("invalid raw http request JSON: {e}"))
            })?;
            let action = gw.handle_request(&req);
            serde_json::to_string(&action)
                .map_err(|e| PyRuntimeError::new_err(format!("failed to serialize action: {e}")))
        })
    }

    fn complete_first_party_post_json(
        &self,
        py: Python<'_>,
        raw_http_json: &str,
        outcome_json: &str,
    ) -> PyResult<String> {
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            let req: RawHttpRequest = serde_json::from_str(raw_http_json).map_err(|e| {
                PyValueError::new_err(format!("invalid raw http request JSON: {e}"))
            })?;
            let outcome: BodyReadOutcome = serde_json::from_str(outcome_json)
                .map_err(|e| PyValueError::new_err(format!("invalid body outcome JSON: {e}")))?;
            let action = gw.complete_first_party_post(&req, &outcome);
            serde_json::to_string(&action)
                .map_err(|e| PyRuntimeError::new_err(format!("failed to serialize action: {e}")))
        })
    }

    fn release_slot(&self, py: Python<'_>, slot_token: u64) -> PyResult<()> {
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            gw.release_slot(slot_token);
            Ok(())
        })
    }

    #[pyo3(signature = (envelope_json, public_key_b64, now_ms, public_keys_json=None))]
    fn load_signed_feed_json(
        &self,
        py: Python<'_>,
        envelope_json: &str,
        public_key_b64: Option<&str>,
        now_ms: i64,
        public_keys_json: Option<&str>,
    ) -> PyResult<String> {
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            let envelope: SignedFeedEnvelope = serde_json::from_str(envelope_json)
                .map_err(|e| PyValueError::new_err(format!("invalid signed feed JSON: {e}")))?;
            let res = if let Some(raw_keys) = public_keys_json {
                let map: BTreeMap<String, String> = serde_json::from_str(raw_keys)
                    .map_err(|e| PyValueError::new_err(format!("invalid public_keys JSON: {e}")))?;
                gw.load_signed_feed_with_keyring(&envelope, &map, now_ms)
            } else {
                gw.load_signed_feed(&envelope, public_key_b64.unwrap_or(""), now_ms)
            };
            serde_json::to_string(&res).map_err(|e| {
                PyRuntimeError::new_err(format!("failed to serialize feed result: {e}"))
            })
        })
    }

    fn load_intelligence_json(&self, py: Python<'_>, intel_json: &str) -> PyResult<()> {
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            let data: IntelligenceData = serde_json::from_str(intel_json)
                .map_err(|e| PyValueError::new_err(format!("invalid intelligence JSON: {e}")))?;
            gw.load_intelligence(data);
            Ok(())
        })
    }

    #[pyo3(signature = (peer_ip, headers_json, now_ms, key_check_cost=None))]
    fn check_auth_shield_json(
        &self,
        py: Python<'_>,
        peer_ip: Option<&str>,
        headers_json: &str,
        now_ms: i64,
        key_check_cost: Option<f64>,
    ) -> PyResult<String> {
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            let headers: Vec<(String, String)> = serde_json::from_str(headers_json)
                .map_err(|e| PyValueError::new_err(format!("invalid headers JSON: {e}")))?;
            let verdict = gw.check_auth_shield(peer_ip, &headers, now_ms, key_check_cost);
            serde_json::to_string(&verdict).map_err(|e| {
                PyRuntimeError::new_err(format!("failed to serialize auth verdict: {e}"))
            })
        })
    }

    fn record_auth_outcome(
        &self,
        py: Python<'_>,
        shield_key: &str,
        outcome: &str,
        now_ms: i64,
    ) -> PyResult<()> {
        let parsed = parse_auth_outcome(outcome)?;
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            gw.record_auth_outcome(shield_key, parsed, now_ms);
            Ok(())
        })
    }

    fn evaluate_stateless_json(&self, py: Python<'_>, raw_http_json: &str) -> PyResult<String> {
        let gw = Arc::clone(&self.inner);
        run_engine(py, move || {
            let req: RawHttpRequest = serde_json::from_str(raw_http_json).map_err(|e| {
                PyValueError::new_err(format!("invalid raw http request JSON: {e}"))
            })?;
            let res = gw.evaluate_stateless(&req);
            serde_json::to_string(&res).map_err(|e| {
                PyRuntimeError::new_err(format!("failed to serialize stateless result: {e}"))
            })
        })
    }
}

#[pyfunction]
fn hash_bucket_key(
    secret: &Bound<'_, PyAny>,
    namespace: &str,
    subject: &str,
    tier: &str,
) -> PyResult<String> {
    let bytes: Vec<u8> = if let Ok(b) = secret.extract::<&[u8]>() {
        b.to_vec()
    } else if let Ok(s) = secret.extract::<&str>() {
        s.as_bytes().to_vec()
    } else {
        return Err(PyTypeError::new_err("secret must be bytes or str"));
    };
    Ok(underhook_gateway::hash_bucket_key(
        &bytes, namespace, subject, tier,
    ))
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<NativeGateway>()?;
    m.add_function(wrap_pyfunction!(hash_bucket_key, m)?)?;
    Ok(())
}

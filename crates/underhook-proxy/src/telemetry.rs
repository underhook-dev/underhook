use std::time::Duration;

use serde::Serialize;
use tokio::sync::mpsc;
use underhook_gateway::Gateway;
use underhook_gateway::types::TelemetryEvent;

use crate::config::ProxyAppConfig;

pub const SDK_NAME: &str = "underhook-proxy";
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL_VERSION: u16 = 1;
const TELEMETRY_QUEUE_CAPACITY: usize = 4_096;
const TELEMETRY_MAX_BATCH_SIZE: usize = 100;
const TELEMETRY_FLUSH_INTERVAL: Duration = Duration::from_secs(5);
const TELEMETRY_POST_TIMEOUT: Duration = Duration::from_secs(5);
const TELEMETRY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Serialize)]
struct TelemetrySdkEnvelope<'a> {
    name: &'static str,
    version: &'static str,
    core_version: &'static str,
    runtime: &'static str,
    protocol_version: u16,
    privacy_mode: &'a str,
    policy_revision: u64,
    intel_version: u32,
    mode: &'a str,
}

#[derive(Debug, Serialize)]
struct TelemetryBatchPayload<'a> {
    sdk: TelemetrySdkEnvelope<'a>,
    events: Vec<TelemetryEvent>,
}

#[derive(Clone)]
pub struct TelemetrySender {
    tx: mpsc::Sender<TelemetryEvent>,
}

impl TelemetrySender {
    pub fn try_enqueue(&self, event: TelemetryEvent) {
        let _ = self.tx.try_send(event);
    }
}

pub struct TelemetryHandle {
    sender: TelemetrySender,
    join_handle: tokio::task::JoinHandle<()>,
}

impl TelemetryHandle {
    pub fn sender(&self) -> TelemetrySender {
        self.sender.clone()
    }

    pub async fn shutdown(self) {
        drop(self.sender);
        let _ = tokio::time::timeout(TELEMETRY_SHUTDOWN_TIMEOUT, self.join_handle).await;
    }
}

pub fn user_agent_header() -> String {
    format!("{SDK_NAME}/{SDK_VERSION} (rust; core/{SDK_VERSION})")
}

pub fn sdk_header() -> String {
    format!("{SDK_NAME}/{SDK_VERSION}")
}

pub fn spawn_telemetry_batcher(
    cfg: &ProxyAppConfig,
    gateway: Gateway,
) -> Result<Option<TelemetryHandle>, String> {
    if !cfg.telemetry_enabled {
        return Ok(None);
    }
    let Some(endpoint) = cfg.cloud_endpoint.clone() else {
        return Ok(None);
    };
    let Some(api_key) = cfg.api_key.clone() else {
        return Ok(None);
    };

    let client = reqwest::Client::builder()
        .timeout(TELEMETRY_POST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("failed to build telemetry HTTP client: {err}"))?;

    let (tx, mut rx) = mpsc::channel::<TelemetryEvent>(TELEMETRY_QUEUE_CAPACITY);
    let ingest_url = format!("{endpoint}/v1/events");
    let mode_str = cfg.mode_str();
    let privacy_mode_str = cfg.privacy_mode_str();

    let join_handle = tokio::spawn(async move {
        let mut buffer: Vec<TelemetryEvent> = Vec::with_capacity(TELEMETRY_MAX_BATCH_SIZE);
        let mut ticker = tokio::time::interval(TELEMETRY_FLUSH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                maybe_ev = rx.recv() => {
                    match maybe_ev {
                        Some(ev) => {
                            buffer.push(ev);
                            if buffer.len() >= TELEMETRY_MAX_BATCH_SIZE {
                                let batch = std::mem::take(&mut buffer);
                                flush_batch(&client, &ingest_url, &api_key, &gateway, mode_str, privacy_mode_str, batch).await;
                            }
                        }
                        None => {
                            if !buffer.is_empty() {
                                let batch = std::mem::take(&mut buffer);
                                flush_batch(&client, &ingest_url, &api_key, &gateway, mode_str, privacy_mode_str, batch).await;
                            }
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if !buffer.is_empty() {
                        let batch = std::mem::take(&mut buffer);
                        flush_batch(&client, &ingest_url, &api_key, &gateway, mode_str, privacy_mode_str, batch).await;
                    }
                }
            }
        }
    });

    Ok(Some(TelemetryHandle {
        sender: TelemetrySender { tx },
        join_handle,
    }))
}

async fn flush_batch(
    client: &reqwest::Client,
    ingest_url: &str,
    api_key: &str,
    gateway: &Gateway,
    mode_str: &'static str,
    privacy_mode_str: &'static str,
    events: Vec<TelemetryEvent>,
) {
    let payload = TelemetryBatchPayload {
        sdk: TelemetrySdkEnvelope {
            name: SDK_NAME,
            version: SDK_VERSION,
            core_version: SDK_VERSION,
            runtime: "rust",
            protocol_version: PROTOCOL_VERSION,
            privacy_mode: privacy_mode_str,
            policy_revision: gateway.last_policy_revision(),
            intel_version: gateway.last_intel_version(),
            mode: mode_str,
        },
        events,
    };

    let res = client
        .post(ingest_url)
        .header("Authorization", format!("Bearer {api_key}"))
        .header("User-Agent", user_agent_header())
        .header("X-Underhook-Sdk", sdk_header())
        .header("X-Underhook-Protocol", PROTOCOL_VERSION.to_string())
        .json(&payload)
        .send()
        .await;

    match res {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            tracing::warn!(
                status = resp.status().as_u16(),
                "telemetry batch upload rejected by control plane (fail-open)"
            );
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "telemetry batch upload failed (fail-open)"
            );
        }
    }
}

use std::io::Read as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use futures_util::StreamExt as _;
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, ETAG, IF_NONE_MATCH};
use tokio::sync::watch;
use underhook_core::signal::SignedFeedEnvelope;
use underhook_gateway::Gateway;
use url::Url;

use crate::config::ProxyAppConfig;
use crate::telemetry::{PROTOCOL_VERSION, sdk_header, user_agent_header};

pub const MAX_COMPRESSED_FEED_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_DECOMPRESSED_FEED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const FEED_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedKind {
    TenantBundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    Updated {
        etag: Option<String>,
        version: Option<u32>,
        policy_revision: Option<u64>,
    },
    NotModified,
}

pub fn build_feed_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FEED_FETCH_TIMEOUT)
        .build()
        .map_err(|err| format!("failed to build feed HTTP client: {err}"))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn decode_feed_bytes(raw: Vec<u8>, is_gzip: bool) -> Result<SignedFeedEnvelope, String> {
    let json_bytes = if is_gzip {
        let mut decoder =
            GzDecoder::new(raw.as_slice()).take((MAX_DECOMPRESSED_FEED_BYTES + 1) as u64);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|err| format!("gzip decompression failed: {err}"))?;
        if out.len() > MAX_DECOMPRESSED_FEED_BYTES {
            return Err("decompressed feed exceeds 16 MiB safety cap".to_string());
        }
        out
    } else {
        if raw.len() > MAX_DECOMPRESSED_FEED_BYTES {
            return Err("feed exceeds 16 MiB safety cap".to_string());
        }
        raw
    };
    serde_json::from_slice(&json_bytes).map_err(|err| format!("invalid signed feed JSON: {err}"))
}

fn sanitize_url_for_log(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Err(_) => raw.split('?').next().unwrap_or(raw).to_string(),
    }
}

/// Fetch the authenticated signed tenant feed bundle (`/v1/feeds/bundle`), verify its Ed25519
/// signature against `public_key_b64` inside `spawn_blocking`, and commit it into `gateway`.
pub async fn sync_once(
    client: &reqwest::Client,
    gateway: &Gateway,
    kind: FeedKind,
    url: &str,
    api_key: Option<&str>,
    public_key_b64: &str,
    cached_etag: Option<&str>,
) -> Result<SyncOutcome, String> {
    let safe_url = sanitize_url_for_log(url);
    let key = api_key
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| "UNDERHOOK_API_KEY is required for authenticated feed sync".to_string())?;
    let mut req = client
        .get(url)
        .header(ACCEPT_ENCODING, "gzip")
        .header("User-Agent", user_agent_header())
        .header("X-Underhook-Sdk", sdk_header())
        .header("X-Underhook-Protocol", PROTOCOL_VERSION.to_string())
        .header("Authorization", format!("Bearer {key}"));
    if let Some(etag) = cached_etag {
        req = req.header(IF_NONE_MATCH, etag);
    }

    let resp = req
        .send()
        .await
        .map_err(|err| format!("feed fetch failed for {safe_url}: {}", err.without_url()))?;

    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(SyncOutcome::NotModified);
    }
    if !resp.status().is_success() {
        return Err(format!(
            "feed fetch {safe_url} returned HTTP {}",
            resp.status()
        ));
    }

    let next_etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let is_gzip = resp
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"))
        || Url::parse(url)
            .ok()
            .is_some_and(|u| u.path().ends_with(".gz"));

    let max_wire_bytes = if is_gzip {
        MAX_COMPRESSED_FEED_BYTES
    } else {
        MAX_DECOMPRESSED_FEED_BYTES
    };
    let mut raw = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|err| format!("feed body read error: {}", err.without_url()))?;
        if raw.len().saturating_add(bytes.len()) > max_wire_bytes {
            return Err(format!(
                "feed response exceeds {} byte safety cap",
                max_wire_bytes
            ));
        }
        raw.extend_from_slice(&bytes);
    }

    let gw = gateway.clone();
    let pubkey = public_key_b64.to_string();
    let ts_ms = now_ms();
    let load_result = tokio::task::spawn_blocking(move || {
        let envelope = decode_feed_bytes(raw, is_gzip)?;
        let res = match kind {
            FeedKind::TenantBundle => gw.load_signed_feed(&envelope, &pubkey, ts_ms),
        };
        if res.ok {
            Ok((res.version, res.policy_revision))
        } else {
            Err(format!(
                "signed feed verification failed: {}",
                res.error.unwrap_or_else(|| "unknown error".to_string())
            ))
        }
    })
    .await
    .map_err(|err| format!("feed verification task panicked: {err}"))??;

    Ok(SyncOutcome::Updated {
        etag: next_etag,
        version: load_result.0,
        policy_revision: load_result.1,
    })
}

pub fn spawn_feed_sync_tasks(
    cfg: &ProxyAppConfig,
    gateway: Gateway,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    let mut handles = Vec::new();
    if !cfg.has_tenant_feed_sync() {
        return Ok(handles);
    }

    let client = build_feed_http_client()?;
    let Some(public_key_b64) = cfg.feed_public_key.clone() else {
        return Ok(handles);
    };

    if cfg.has_tenant_feed_sync()
        && let (Some(endpoint), Some(api_key)) = (cfg.cloud_endpoint.clone(), cfg.api_key.clone())
    {
        let bundle_url = format!("{endpoint}/v1/feeds/bundle");
        let interval = cfg.feed_poll_interval;
        let mut rx = shutdown_rx;
        handles.push(tokio::spawn(async move {
            let mut etag: Option<String> = None;
            loop {
                match sync_once(
                    &client,
                    &gateway,
                    FeedKind::TenantBundle,
                    &bundle_url,
                    Some(&api_key),
                    &public_key_b64,
                    etag.as_deref(),
                )
                .await
                {
                    Ok(SyncOutcome::Updated {
                        etag: next_etag,
                        version,
                        policy_revision,
                    }) => {
                        etag = next_etag;
                        tracing::info!(
                            feed_version = ?version,
                            policy_revision = ?policy_revision,
                            "loaded signed tenant policy bundle"
                        );
                    }
                    Ok(SyncOutcome::NotModified) => {}
                    Err(err) => {
                        tracing::warn!(error = %err, "tenant policy bundle sync failed (fail-open)");
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }));
    }

    Ok(handles)
}

use std::net::SocketAddr;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use underhook_gateway::Gateway;

use underhook_proxy::config::ProxyAppConfig;
use underhook_proxy::feed_sync::spawn_feed_sync_tasks;
use underhook_proxy::proxy::{ProxyState, build_router};
use underhook_proxy::telemetry::spawn_telemetry_batcher;

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(false)
        .with_span_list(false)
        .flatten_event(true)
        .init();
}

async fn wait_for_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging();

    let cfg = ProxyAppConfig::from_env().map_err(|err| {
        tracing::error!(error = %err, "invalid underhook-proxy configuration");
        err
    })?;

    let gateway = Gateway::new(cfg.build_gateway_config()).map_err(|err| {
        tracing::error!(error = %err, "failed to initialize underhook gateway");
        err
    })?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let sync_handles = spawn_feed_sync_tasks(&cfg, gateway.clone(), shutdown_rx.clone())?;
    let telemetry_handle = spawn_telemetry_batcher(&cfg, gateway.clone())?;
    let telemetry_sender = telemetry_handle.as_ref().map(|h| h.sender());

    let state = ProxyState::new(cfg.clone(), gateway, telemetry_sender)?;
    let app = build_router(state);

    let listener = TcpListener::bind(cfg.listen_addr).await?;
    tracing::info!(
        listen = %cfg.listen_addr,
        upstream = %cfg.upstream_base,
        mode = cfg.mode_str(),
        telemetry_enabled = cfg.telemetry_enabled,
        tenant_feed_sync = cfg.has_tenant_feed_sync(),
        "underhook-proxy listening"
    );

    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        tracing::info!("shutdown signal received; draining underhook-proxy");
        let _ = sig_tx.send(true);
    });

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;

    let _ = shutdown_tx.send(true);
    for handle in sync_handles {
        handle.abort();
    }
    if let Some(th) = telemetry_handle {
        th.shutdown().await;
    }

    tracing::info!("underhook-proxy stopped cleanly");
    Ok(())
}

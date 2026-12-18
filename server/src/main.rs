use aimes_plugin_mirror::config::{CliArgs, Config};
use aimes_plugin_mirror::crypto::MirrorSigner;
use aimes_plugin_mirror::http::build_router;
use aimes_plugin_mirror::sync::MirrorState;
use clap::Parser;
use std::process::ExitCode;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = CliArgs::parse();

    let config = match Config::from_cli(&cli) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if cli.print_pubkey {
        let Some(key_file) = &config.signing_key_file else {
            eprintln!(
                "error: --print-pubkey requires --signing-key-file / AIMES_MIRROR_SIGNING_KEY_FILE (or signing_key_file in --config)"
            );
            return ExitCode::FAILURE;
        };
        match MirrorSigner::from_key_file(key_file) {
            Ok(signer) => {
                println!("{}", signer.pubkey_hex());
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("aimes_plugin_mirror=info,tower_http=info")),
        )
        .init();

    if let Err(err) = config.validate() {
        tracing::error!("configuration error: {err}");
        return ExitCode::FAILURE;
    }

    let listen_addr = config.listen.clone();
    let app_ids: Vec<String> = config.apps.iter().map(|a| a.id.clone()).collect();
    let default_app = config.default_app.clone();

    let state = match MirrorState::new(config) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!("failed to initialize mirror state: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(signer) = &state.signer {
        tracing::info!(pubkey = %signer.pubkey_hex(), "Ed25519 signing enabled");
    } else {
        tracing::warn!("running without Ed25519 signing key (signing_key_file not set)");
    }

    let sync_handles = state.spawn_sync_loops();
    let app = build_router(state);

    let listener = match TcpListener::bind(&listen_addr).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(listen = %listen_addr, error = %err, "failed to bind TCP listener");
            for h in sync_handles {
                h.abort();
            }
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        listen = %listen_addr,
        apps = ?app_ids,
        default_app = ?default_app,
        "aimes-plugin-mirror listening"
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!("HTTP server exited with error: {err}");
        for h in sync_handles {
            h.abort();
        }
        return ExitCode::FAILURE;
    }

    for h in sync_handles {
        h.abort();
    }
    tracing::info!("aimes-plugin-mirror shut down cleanly");
    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

//! Monica Cloud server binary: configuration, storage, background jobs and the
//! HTTP listener. Everything else lives in the library crate.

use std::{net::SocketAddr, process::exit};

use tracing_subscriber::EnvFilter;

use monica_cloud::{
    AppState, CONFIG, VERSION, api, auth, db, jobs,
    mailer::SmtpMailer,
    ratelimit::Limits,
    storage::Storage,
};

#[tokio::main]
async fn main() {
    let env_file = std::env::var("ENV_FILE").unwrap_or_else(|_| ".env".into());
    let env_loaded = dotenvy::from_path(&env_file).is_ok();

    tracing_subscriber::fmt()
        // Plain output in containers and log files; colors only on an interactive terminal.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(
            EnvFilter::try_from_env("LOG_LEVEL")
                .unwrap_or_else(|_| EnvFilter::new(format!("{},tower_http=warn", CONFIG.log_level))),
        )
        .init();

    tracing::info!("Monica Cloud {VERSION} starting");
    if env_loaded {
        tracing::info!("loaded environment from {env_file}");
    }

    if let Err(e) = std::fs::create_dir_all(&CONFIG.data_folder) {
        fail(format!("cannot create data folder {}: {e}", CONFIG.data_folder.display()));
    }
    let signing = match auth::SigningKeys::load() {
        Ok(keys) => keys,
        Err(e) => fail(format!("cannot load the token signing key: {e}")),
    };
    let db = db::Db::connect(&CONFIG.database_url).unwrap_or_else(|e| fail(e));
    if let Err(e) = db.run(db::models::ServerSettings::load).await {
        fail(format!("cannot load settings: {e}"));
    }
    let storage = Storage::new(CONFIG.blobs_folder(), CONFIG.tmp_folder())
        .unwrap_or_else(|e| fail(format!("cannot prepare blob storage: {e}")));
    let mailer = match &CONFIG.smtp {
        Some(config) => match SmtpMailer::new(config) {
            Ok(mailer) => {
                tracing::info!("sending email through {}:{}", config.host, config.port);
                Some(std::sync::Arc::new(mailer) as std::sync::Arc<dyn monica_cloud::mailer::Mailer>)
            }
            Err(e) => fail(format!("cannot configure SMTP: {e}")),
        },
        None => None,
    };

    let state = AppState::new(db, storage, std::sync::Arc::new(signing), Limits::from_config(), mailer);
    jobs::spawn(state.clone());

    let addr = format!("{}:{}", CONFIG.address, CONFIG.port);
    let listener =
        tokio::net::TcpListener::bind(&addr).await.unwrap_or_else(|e| fail(format!("cannot listen on {addr}: {e}")));
    tracing::info!("listening on http://{addr}");
    if !CONFIG.web_vault_folder.join("index.html").exists() {
        tracing::warn!("WebUI not found in {}; only the API is served", CONFIG.web_vault_folder.display());
    }

    let app = api::router(state).into_make_service_with_connect_info::<SocketAddr>();
    if let Err(e) = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await {
        fail(format!("server error: {e}"));
    }
    tracing::info!("shut down cleanly");
}

fn fail(message: impl std::fmt::Display) -> ! {
    tracing::error!("{message}");
    eprintln!("Error: {message}");
    exit(1)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

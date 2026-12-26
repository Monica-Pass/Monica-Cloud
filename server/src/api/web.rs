//! Serves the WebUI build (`WEB_VAULT_FOLDER`) as a single-page app, like
//! vaultwarden serves the Bitwarden web vault, plus the operational endpoints:
//! liveness (`/alive`), readiness (`/ready`) and Prometheus metrics (`/metrics`).

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde_json::json;
use subtle::ConstantTimeEq;
use tower_http::services::{ServeDir, ServeFile};

use super::AppState;
use crate::{CONFIG, VERSION, db::models::User, error::Error, metrics::Gauge, util::fmt_date};

const CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; \
                   img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; \
                   frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

pub fn routes() -> Router<AppState> {
    let router = Router::new().route("/alive", get(alive)).route("/ready", get(ready)).route("/metrics", get(metrics));
    let index = CONFIG.web_vault_folder.join("index.html");
    if CONFIG.web_vault_enabled && index.exists() {
        // Build assets are served without SPA fallback so missing files return 404 instead of
        // caching index.html as immutable. Unknown SPA routes fall back to index.html.
        let assets = ServeDir::new(CONFIG.web_vault_folder.join("assets"));
        let spa = ServeDir::new(&CONFIG.web_vault_folder).fallback(ServeFile::new(index));
        router.nest_service("/assets", assets).fallback_service(spa).layer(middleware::from_fn(web_headers))
    } else {
        router.fallback(missing_web_vault)
    }
}

async fn alive() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "time": fmt_date(&crate::util::now()) }))
}

/// Readiness for orchestrators and load balancers: the database answers and blob storage is usable.
async fn ready(State(state): State<AppState>) -> Response {
    let database = state.db.read(User::count).await;
    let storage = state.storage.check().await;
    let ready = database.is_ok() && storage.is_ok();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    if !ready {
        if let Err(e) = &database {
            tracing::warn!("readiness: database unavailable: {e}");
        }
        if let Err(e) = &storage {
            tracing::warn!("readiness: blob storage unavailable: {e}");
        }
    }
    (
        status,
        Json(json!({ "status": if ready { "ready" } else { "unavailable" }, "database": database.is_ok(), "storage": storage.is_ok() })),
    )
        .into_response()
}

async fn metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !CONFIG.metrics_enabled {
        return Error::NotFound("not found".into()).into_response();
    }
    if let Some(expected) = &CONFIG.metrics_token
        && !bearer_matches(&headers, expected)
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer realm=\"Monica Cloud metrics\""))],
        )
            .into_response();
    }
    let (connections, idle) = state.db.pool_stats();
    let text = state.metrics.render(&[
        Gauge::new("monica_cloud_build_info", "Build information.", 1.0).label("version", VERSION),
        Gauge::new(
            "monica_cloud_uptime_seconds",
            "Seconds since the server started.",
            state.started_at.elapsed().as_secs_f64(),
        ),
        Gauge::new("monica_cloud_db_connections", "Open database pool connections, by state.", idle as f64)
            .label("state", "idle"),
        Gauge::new(
            "monica_cloud_db_connections",
            "Open database pool connections, by state.",
            (connections - idle) as f64,
        )
        .label("state", "in_use"),
    ]);
    ([(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"))], text)
        .into_response()
}

fn bearer_matches(headers: &HeaderMap, expected: &str) -> bool {
    let Some(presented) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
    else {
        return false;
    };
    bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
}

async fn missing_web_vault() -> impl IntoResponse {
    let folder = CONFIG.web_vault_folder.to_string_lossy().into_owned();
    Html(format!(
        "<!doctype html><meta charset=utf-8><title>Monica Cloud</title>\
         <p>Monica Cloud API is running. The WebUI was not found in <code>{}</code>; \
         build it with <code>npm run build</code> in <code>webui/</code> and point <code>WEB_VAULT_FOLDER</code> at <code>webui/dist</code>.</p>",
        html_escape(&folder)
    ))
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Hashed build assets are immutable; everything else (index.html) must revalidate.
async fn web_headers(request: Request, next: Next) -> Response {
    let asset = request.uri().path().starts_with("/assets/");
    let mut response = next.run(request).await;
    let ok = response.status().is_success();
    let headers = response.headers_mut();
    let cache = if asset && ok {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    response
}

mod admin;
mod core;
mod identity;
mod web;

use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    Router,
    extract::{DefaultBodyLimit, MatchedPath, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, header},
    middleware::{self, Next},
    response::Response,
};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{
    CONFIG,
    auth::SigningKeys,
    db::Db,
    error::Error,
    mailer::{Mailer, OutgoingEmail},
    metrics::Metrics,
    ratelimit::Limits,
    storage::Storage,
};

pub use self::core::purge_expired_sends;

/// Shared handler state. Everything here is identical across the replicas of a deployment
/// except `started_at` and the metrics.
#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub storage: Storage,
    pub signing: Arc<SigningKeys>,
    pub limits: Limits,
    pub metrics: Arc<Metrics>,
    /// Sends verification and sign-in emails; `None` when SMTP is not configured, which turns
    /// every email feature off.
    pub mailer: Option<Arc<dyn Mailer>>,
    pub started_at: Instant,
}

impl AppState {
    pub fn new(
        db: Db,
        storage: Storage,
        signing: Arc<SigningKeys>,
        limits: Limits,
        mailer: Option<Arc<dyn Mailer>>,
    ) -> Self {
        Self {
            db,
            storage,
            signing,
            limits,
            metrics: Arc::default(),
            mailer,
            started_at: Instant::now(),
        }
    }

    /// Queues `email` for background delivery, if email is configured.
    pub fn send_email(&self, email: OutgoingEmail) {
        crate::mailer::spawn(self.mailer.clone(), email);
    }
}

/// Filled in by extractors while a request is handled (the authenticated user, if any) and read by
/// the logging middleware afterwards.
#[derive(Default)]
pub struct RequestContext {
    pub user: Mutex<Option<String>>,
}

const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
/// Label for requests that matched no route (static files, unknown API paths).
const UNMATCHED: &str = "<unmatched>";
/// Probes and scrapes would otherwise flood the access log.
const QUIET_PATHS: [&str; 3] = ["/alive", "/ready", "/metrics"];

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .merge(identity::routes())
        .merge(core::routes())
        .merge(admin::routes())
        .fallback(|| async { Error::NotFound("unknown API endpoint".into()) })
        // JSON bodies only; blob uploads stream through `Body` and enforce their own limits.
        .layer(DefaultBodyLimit::max(CONFIG.json_limit_mb * 1024 * 1024));

    Router::new()
        .nest("/api/v1", api)
        .merge(web::routes())
        .layer(middleware::from_fn_with_state(state.clone(), observe))
        .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::if_not_present(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY, HeaderValue::from_static("same-origin")))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        ))
        .with_state(state)
}

/// Records every request in the metrics, echoes a request id and writes the access log line.
async fn observe(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| UNMATCHED.to_string(), |matched| matched.as_str().to_string());
    let request_id =
        incoming_request_id(request.headers()).unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let context = Arc::new(RequestContext::default());
    request.extensions_mut().insert(Arc::clone(&context));

    let mut response = next.run(request).await;
    let status = response.status().as_u16();
    let elapsed = start.elapsed();
    state.metrics.record(&method, &route, status, elapsed);
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(REQUEST_ID, value);
    }
    if CONFIG.access_log && !QUIET_PATHS.contains(&path.as_str()) {
        let user = context.user.lock().unwrap_or_else(|e| e.into_inner());
        tracing::info!(
            method,
            route,
            status,
            elapsed_ms = elapsed.as_millis() as u64,
            user = user.as_deref().unwrap_or("-"),
            "request"
        );
    }
    response
}

/// Accepts a client-supplied request id when it is short and printable; anything else is replaced.
fn incoming_request_id(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(REQUEST_ID)?.to_str().ok()?;
    (value.len() <= 128 && value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')).then(|| value.to_string())
}

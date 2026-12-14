//! Shared harness for the integration tests: a server with its own database and
//! blob store, driven through the real router.

use std::{
    future::Future,
    path::Path,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use monica_cloud::{
    api::{AppState, router},
    auth::SigningKeys,
    db::Db,
    ratelimit::Limits,
    storage::Storage,
};
use serde_json::{Value, json};
use tower::ServiceExt;

/// base64 of 32 zero bytes: the shape of an authHash.
pub const PASSWORD_HASH: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
/// The smallest valid v1 EncString: 12-byte IV, 16-byte ciphertext.
pub const KEY: &str = "1.AAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA==";
const BODY_LIMIT: usize = 16 * 1024 * 1024;

pub struct Api {
    pub router: Router,
    pub db: Db,
    _data: tempfile::TempDir,
}

impl Api {
    /// A server with an empty database, a fresh blob store and the given login limit per minute.
    pub fn new(login_per_minute: u32) -> Self {
        let data = tempfile::tempdir().unwrap();
        let db = Db::connect(&test_database_url(data.path())).unwrap();
        let storage = Storage::new(data.path().join("blobs"), data.path().join("tmp")).unwrap();
        let state = AppState::new(
            db,
            storage,
            Arc::new(SigningKeys::new(&[7u8; 32])),
            Limits {
                login_per_minute,
            },
        );
        Self {
            router: router(state),
            db,
            _data: data,
        }
    }

    /// Registers `email` and returns the access token of its first device session.
    pub async fn register_and_login(&self, email: &str) -> String {
        let (status, body) = self
            .post_json(
                "/api/v1/accounts/register",
                json!({ "email": email, "name": "Test", "authHash": PASSWORD_HASH, "kdf": 0, "kdfIterations": 100_000, "protectedUserKey": KEY }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = self
            .post_json(
                "/api/v1/auth/token",
                json!({ "grantType": "password", "email": email, "authHash": PASSWORD_HASH, "device": { "identifier": format!("device-{email}"), "name": "Test", "type": "cli" } }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["accessToken"].as_str().unwrap().to_string()
    }

    pub fn post_json(&self, uri: &str, body: Value) -> Pending<'_> {
        self.json(Method::POST, uri, body)
    }

    pub fn put_json(&self, uri: &str, body: Value) -> Pending<'_> {
        self.json(Method::PUT, uri, body)
    }

    pub fn patch_json(&self, uri: &str, body: Value) -> Pending<'_> {
        self.json(Method::PATCH, uri, body)
    }

    fn json(&self, method: Method, uri: &str, body: Value) -> Pending<'_> {
        Pending {
            app: self,
            request: Request::builder()
                .method(method)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
            token: None,
        }
    }

    pub async fn get_json(&self, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
        let (status, _, body) = self.get(uri, token).await;
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    pub async fn get(&self, uri: &str, token: Option<&str>) -> (StatusCode, HeaderMap, String) {
        let (status, headers, bytes) = self.send(authorized(Request::get(uri).empty(), token)).await;
        (status, headers, String::from_utf8_lossy(&bytes).into_owned())
    }

    pub async fn get_bytes(&self, uri: &str, token: Option<&str>) -> (StatusCode, Vec<u8>) {
        let (status, _, bytes) = self.send(authorized(Request::get(uri).empty(), token)).await;
        (status, bytes)
    }

    /// Uploads raw ciphertext (`PUT` with an octet-stream body).
    pub async fn put_raw(&self, uri: &str, content: Vec<u8>, token: Option<&str>) -> (StatusCode, Value) {
        let request = Request::put(uri)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(content))
            .unwrap();
        let (status, _, bytes) = self.send(authorized(request, token)).await;
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    pub async fn delete(&self, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
        let (status, _, bytes) = self.send(authorized(Request::delete(uri).empty(), token)).await;
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), BODY_LIMIT).await.unwrap();
        (status, headers, bytes.to_vec())
    }
}

/// A throw-away database for one test: a SQLite file inside `data`, or a newly created
/// PostgreSQL database when `MONICA_TEST_DATABASE_URL` names a server.
fn test_database_url(data: &Path) -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let admin = std::env::var("MONICA_TEST_DATABASE_URL").unwrap_or_default();
    if admin.is_empty() {
        return data.join("test.sqlite3").to_string_lossy().into_owned();
    }
    let name = format!("monica_test_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut connection = diesel::PgConnection::establish(&admin).expect("MONICA_TEST_DATABASE_URL must be reachable");
    diesel::sql_query(format!("CREATE DATABASE {name}"))
        .execute(&mut connection)
        .expect("creating a test database needs CREATE privileges");
    let (base, _) = admin.rsplit_once('/').unwrap();
    format!("{base}/{name}")
}

/// A request builder for a bodyless request.
trait Empty {
    fn empty(self) -> Request<Body>;
}

impl Empty for axum::http::request::Builder {
    fn empty(self) -> Request<Body> {
        self.body(Body::empty()).unwrap()
    }
}

fn authorized(mut request: Request<Body>, token: Option<&str>) -> Request<Body> {
    if let Some(token) = token {
        request.headers_mut().insert(header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    }
    request
}

/// A request built by `Api` that still awaits its token; `await` sends it and parses the JSON reply.
pub struct Pending<'a> {
    app: &'a Api,
    request: Request<Body>,
    token: Option<String>,
}

impl<'a> Pending<'a> {
    pub fn token(mut self, token: &str) -> Self {
        self.token = Some(token.to_string());
        self
    }

    async fn send(self) -> (StatusCode, Value) {
        let (status, _, bytes) = self.app.send(authorized(self.request, self.token.as_deref())).await;
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

impl<'a> IntoFuture for Pending<'a> {
    type Output = (StatusCode, Value);
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + 'a>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.send())
    }
}

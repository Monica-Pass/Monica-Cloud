//! Monica Cloud — zero-knowledge sync server for Monica Pass.
//!
//! Layout follows vaultwarden: `config` (env), `db` (diesel models and
//! migrations), `auth` (tokens and guards), `api` (identity, core, admin, web).
//!
//! The crate is a library so integration tests can drive the real router; the
//! binary in `main.rs` only wires configuration, storage and the listener.

pub mod api;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod jobs;
pub mod mailer;
pub mod metrics;
pub mod ratelimit;
pub mod storage;
pub mod totp;
pub mod util;

pub use api::AppState;
pub use config::CONFIG;

/// Server version, also reported by `/api/v1/config` and `/metrics`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

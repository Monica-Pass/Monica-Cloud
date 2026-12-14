//! Rate limiting for login-style endpoints (login, registration, public Send access).
//!
//! Counters live in the database, so every replica of a deployment sees the same
//! counts and limits cannot be escaped by connecting to another instance.
//! Checks run inside a write transaction; writers are serialised, so the
//! read-modify-write below cannot race.

use diesel::prelude::*;

use crate::{
    db::{Conn, models::RateLimit},
    error::{ApiResult, Error},
    util::now,
};

/// Length of the fixed counting window.
pub const WINDOW_SECS: i64 = 60;

/// Attempt limits applied by this instance. Values come from the environment at startup.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Attempts per minute per key (client IP and, for logins, per account). 0 disables the limit.
    pub login_per_minute: u32,
}

impl Limits {
    pub fn from_config() -> Self {
        Self {
            login_per_minute: crate::CONFIG.login_ratelimit_per_minute,
        }
    }

    /// Count one attempt against `key` and fail with [`Error::RateLimited`] once the window is used up.
    pub fn check(&self, conn: &mut Conn, key: &str) -> ApiResult<()> {
        check(conn, key, self.login_per_minute)
    }
}

/// Key for attempts on a single login (account), whichever IP they come from.
pub fn account_key(email: &str) -> String {
    format!("login-account:{email}")
}

/// Key for attempts from one client IP.
pub fn ip_key(purpose: &str, ip: &str) -> String {
    format!("{purpose}-ip:{ip}")
}

pub fn check(conn: &mut Conn, key: &str, per_minute: u32) -> ApiResult<()> {
    if per_minute == 0 {
        return Ok(());
    }
    let now = now();
    let window_start = now - chrono::Duration::seconds(WINDOW_SECS);
    match RateLimit::find(conn, key)? {
        Some(row) if row.window_start > window_start => {
            if row.hits >= per_minute as i32 {
                return Err(Error::RateLimited);
            }
            RateLimit::bump(conn, key)?;
        }
        Some(_) => RateLimit::reset(conn, key, now)?,
        None => RateLimit::insert(conn, key, now)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_namespaced() {
        assert_eq!(ip_key("login", "10.0.0.1"), "login-ip:10.0.0.1");
        assert_eq!(account_key("Me@Example.com"), "login-account:Me@Example.com");
        assert_ne!(ip_key("login", "10.0.0.1"), ip_key("register", "10.0.0.1"));
    }
}

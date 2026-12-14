use chrono::NaiveDateTime;
use diesel::prelude::*;

use crate::{
    db::{Conn, schema::rate_limits},
    error::ApiResult,
    util::now,
};

/// One counter of the login-style rate limiter (see `ratelimit.rs`).
#[derive(Debug, Clone, Queryable, Selectable, Insertable, Identifiable)]
#[diesel(table_name = rate_limits, primary_key(key), check_for_backend(diesel::sqlite::Sqlite))]
pub struct RateLimit {
    pub key: String,
    pub window_start: NaiveDateTime,
    pub hits: i32,
}

impl RateLimit {
    pub fn find(conn: &mut Conn, key: &str) -> ApiResult<Option<Self>> {
        Ok(rate_limits::table.find(key).select(RateLimit::as_select()).first(conn).optional()?)
    }

    pub fn insert(conn: &mut Conn, key: &str, window_start: NaiveDateTime) -> ApiResult<()> {
        let row = Self {
            key: key.into(),
            window_start,
            hits: 1,
        };
        diesel::insert_into(rate_limits::table).values(&row).execute(conn)?;
        Ok(())
    }

    pub fn bump(conn: &mut Conn, key: &str) -> ApiResult<()> {
        diesel::update(rate_limits::table.find(key))
            .set(rate_limits::hits.eq(rate_limits::hits + 1))
            .execute(conn)?;
        Ok(())
    }

    pub fn reset(conn: &mut Conn, key: &str, window_start: NaiveDateTime) -> ApiResult<()> {
        diesel::update(rate_limits::table.find(key))
            .set((rate_limits::window_start.eq(window_start), rate_limits::hits.eq(1)))
            .execute(conn)?;
        Ok(())
    }

    /// Forget counters whose window ended before `cutoff`.
    pub fn purge_older_than(conn: &mut Conn, cutoff: NaiveDateTime) -> ApiResult<usize> {
        Ok(diesel::delete(rate_limits::table.filter(rate_limits::window_start.lt(cutoff))).execute(conn)?)
    }
}

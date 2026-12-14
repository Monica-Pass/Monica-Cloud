use chrono::NaiveDateTime;
use diesel::prelude::*;

use crate::{
    db::{Conn, schema::job_locks},
    error::ApiResult,
    util::now,
};

/// Lease that lets exactly one server instance run a periodic maintenance job
/// (see `jobs.rs`). The holder renews it on every run; a lease whose holder
/// died expires by itself.
#[derive(Debug, Clone, Queryable, Selectable, Insertable, Identifiable)]
#[diesel(table_name = job_locks, primary_key(name), check_for_backend(diesel::sqlite::Sqlite))]
pub struct JobLock {
    pub name: String,
    pub locked_until: NaiveDateTime,
}

impl JobLock {
    /// Take the lease on `name` until `until`. Returns false when another holder's lease is still valid.
    pub fn acquire(conn: &mut Conn, name: &str, until: NaiveDateTime) -> ApiResult<bool> {
        let renewed =
            diesel::update(job_locks::table.filter(job_locks::name.eq(name)).filter(job_locks::locked_until.lt(now())))
                .set(job_locks::locked_until.eq(until))
                .execute(conn)?;
        if renewed > 0 {
            return Ok(true);
        }
        let inserted = diesel::insert_into(job_locks::table)
            .values(Self {
                name: name.into(),
                locked_until: until,
            })
            .on_conflict(job_locks::name)
            .do_nothing()
            .execute(conn)?;
        Ok(inserted > 0)
    }
}

use chrono::NaiveDateTime;
use diesel::prelude::*;
use serde_json::{Value, json};

pub use crate::config::KDF_ARGON2ID;

use crate::{
    config::{KDF_ITERATIONS_MAX, KDF_ITERATIONS_MIN, KDF_PBKDF2},
    db::{
        Conn,
        schema::{attachments, sends, users},
    },
    error::{ApiResult, Error},
    util::{fmt_date, fmt_opt_date, new_uuid, now},
};

pub const ROLE_OWNER: &str = "owner";
pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_USER: &str = "user";

/// Argon2id parameters accepted by the server (Bitwarden's ranges).
pub const KDF_ARGON2_ITERATIONS_MIN: i32 = 1;
pub const KDF_ARGON2_ITERATIONS_MAX: i32 = 10;
pub const KDF_MEMORY_MIN_KIB: i32 = 64 * 1024;
pub const KDF_MEMORY_MAX_KIB: i32 = 1024 * 1024;
pub const KDF_PARALLELISM_MIN: i32 = 1;
pub const KDF_PARALLELISM_MAX: i32 = 16;

/// Key derivation settings of an account. Clients derive their keys with them before anything
/// leaves the device; the server only stores them and returns them at prelogin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kdf {
    /// `0` PBKDF2-SHA256 or `1` Argon2id.
    pub kdf_type: i32,
    /// PBKDF2 iterations, or Argon2id passes.
    pub iterations: i32,
    /// Argon2id memory in KiB; `None` for PBKDF2.
    pub memory_kib: Option<i32>,
    /// Argon2id parallelism; `None` for PBKDF2.
    pub parallelism: Option<i32>,
}

impl Kdf {
    pub fn pbkdf2(iterations: i32) -> Self {
        Self {
            kdf_type: KDF_PBKDF2,
            iterations,
            memory_kib: None,
            parallelism: None,
        }
    }

    /// Reject settings a client could not use or that would be reckless to store.
    pub fn validate(self) -> ApiResult<()> {
        match self.kdf_type {
            KDF_PBKDF2 => {
                if !(KDF_ITERATIONS_MIN..=KDF_ITERATIONS_MAX).contains(&self.iterations) {
                    return Err(Error::BadRequest(format!(
                        "kdfIterations must be between {KDF_ITERATIONS_MIN} and {KDF_ITERATIONS_MAX}"
                    )));
                }
            }
            KDF_ARGON2ID => {
                if !(KDF_ARGON2_ITERATIONS_MIN..=KDF_ARGON2_ITERATIONS_MAX).contains(&self.iterations)
                    || !(KDF_MEMORY_MIN_KIB..=KDF_MEMORY_MAX_KIB).contains(&self.memory_kib.unwrap_or(0))
                    || !(KDF_PARALLELISM_MIN..=KDF_PARALLELISM_MAX).contains(&self.parallelism.unwrap_or(0))
                {
                    return Err(Error::BadRequest(format!(
                        "Argon2id needs kdfIterations {KDF_ARGON2_ITERATIONS_MIN}-{KDF_ARGON2_ITERATIONS_MAX}, kdfMemoryKib {KDF_MEMORY_MIN_KIB}-{KDF_MEMORY_MAX_KIB} and kdfParallelism {KDF_PARALLELISM_MIN}-{KDF_PARALLELISM_MAX}"
                    )));
                }
            }
            other => {
                return Err(Error::BadRequest(format!(
                    "unsupported kdf {other}; protocol v1 supports PBKDF2-SHA256 (0) and Argon2id (1)"
                )));
            }
        }
        Ok(())
    }

    /// Wire format shared by prelogin, the token response and the profile.
    pub fn to_json(self) -> Value {
        json!({
            "kdf": self.kdf_type,
            "kdfIterations": self.iterations,
            "kdfMemoryKib": self.memory_kib,
            "kdfParallelism": self.parallelism,
        })
    }
}

#[derive(Debug, Clone, Queryable, Selectable, Insertable, AsChangeset, Identifiable)]
#[diesel(table_name = users, primary_key(uuid), treat_none_as_null = true)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
pub struct User {
    pub uuid: String,
    pub email: String,
    pub name: String,
    pub role: String,
    pub enabled: bool,
    pub password_hash: String,
    pub kdf_type: i32,
    pub kdf_iterations: i32,
    pub kdf_memory: Option<i32>,
    pub kdf_parallelism: Option<i32>,
    pub akey: String,
    pub security_stamp: String,
    pub revision_date: NaiveDateTime,
    pub quota_bytes: Option<i64>,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub last_login_at: Option<NaiveDateTime>,
    /// Accounts of servers with SMTP may have to confirm their address before signing in.
    pub email_verified: bool,
    /// sha256 of the outstanding verification token.
    pub email_verification_hash: Option<String>,
    pub email_verification_sent_at: Option<NaiveDateTime>,
    /// Authenticator-app secret, sealed with the server's signing key.
    pub totp_secret: Option<String>,
}

impl User {
    pub fn new(
        email: String,
        name: String,
        password_hash: String,
        kdf: Kdf,
        akey: String,
        email_verified: bool,
    ) -> Self {
        let now = now();
        Self {
            uuid: new_uuid(),
            email,
            name,
            role: ROLE_USER.into(),
            enabled: true,
            password_hash,
            kdf_type: kdf.kdf_type,
            kdf_iterations: kdf.iterations,
            kdf_memory: kdf.memory_kib,
            kdf_parallelism: kdf.parallelism,
            akey,
            security_stamp: new_uuid(),
            revision_date: now,
            quota_bytes: None,
            created_at: now,
            updated_at: now,
            last_login_at: None,
            email_verified,
            email_verification_hash: None,
            email_verification_sent_at: None,
            totp_secret: None,
        }
    }

    pub fn is_admin(&self) -> bool {
        self.role == ROLE_OWNER || self.role == ROLE_ADMIN
    }

    pub fn kdf(&self) -> Kdf {
        Kdf {
            kdf_type: self.kdf_type,
            iterations: self.kdf_iterations,
            memory_kib: self.kdf_memory,
            parallelism: self.kdf_parallelism,
        }
    }

    pub fn two_factor_enabled(&self) -> bool {
        self.totp_secret.is_some()
    }

    /// Invalidates every access token issued so far.
    pub fn rotate_security_stamp(&mut self) {
        self.security_stamp = new_uuid();
    }

    /// The owner's view of the account. Key derivation settings are public: they only tell a
    /// client how to derive keys, never anything that unlocks them on their own.
    pub fn profile_json(&self) -> Value {
        let mut profile = json!({
            "id": self.uuid,
            "email": self.email,
            "name": self.name,
            "role": self.role,
            "emailVerified": self.email_verified,
            "twoFactorEnabled": self.two_factor_enabled(),
            "creationDate": fmt_date(&self.created_at),
            "revisionDate": fmt_date(&self.revision_date),
            "lastLoginDate": fmt_opt_date(&self.last_login_at),
        });
        for (key, value) in self.kdf().to_json().as_object().expect("kdf json is an object") {
            profile[key] = value.clone();
        }
        profile
    }

    pub fn account_json(&self) -> Value {
        json!({ "id": self.uuid, "email": self.email, "name": self.name, "role": self.role })
    }

    pub fn insert(&self, conn: &mut Conn) -> ApiResult<()> {
        diesel::insert_into(users::table).values(self).execute(conn)?;
        Ok(())
    }

    /// Writes the whole row. Only call with a row loaded inside the current write transaction,
    /// otherwise concurrent updates to other columns would be rolled back.
    pub fn save(&mut self, conn: &mut Conn) -> ApiResult<()> {
        self.updated_at = now();
        diesel::update(users::table.find(&self.uuid)).set(&*self).execute(conn)?;
        Ok(())
    }

    pub fn touch_login(conn: &mut Conn, uuid: &str) -> ApiResult<()> {
        let ts = now();
        diesel::update(users::table.find(uuid))
            .set((users::last_login_at.eq(Some(ts)), users::updated_at.eq(ts)))
            .execute(conn)?;
        Ok(())
    }

    pub fn set_name(conn: &mut Conn, uuid: &str, name: &str) -> ApiResult<()> {
        diesel::update(users::table.find(uuid))
            .set((users::name.eq(name), users::updated_at.eq(now())))
            .execute(conn)?;
        Ok(())
    }

    pub fn find(conn: &mut Conn, uuid: &str) -> ApiResult<Option<Self>> {
        Ok(users::table.find(uuid).select(User::as_select()).first(conn).optional()?)
    }

    pub fn find_by_email(conn: &mut Conn, email: &str) -> ApiResult<Option<Self>> {
        Ok(users::table.filter(users::email.eq(email)).select(User::as_select()).first(conn).optional()?)
    }

    pub fn find_by_verification_hash(conn: &mut Conn, hash: &str) -> ApiResult<Option<Self>> {
        Ok(users::table
            .filter(users::email_verification_hash.eq(hash))
            .select(User::as_select())
            .first(conn)
            .optional()?)
    }

    pub fn all(conn: &mut Conn) -> ApiResult<Vec<Self>> {
        Ok(users::table.order(users::created_at.asc()).select(User::as_select()).load(conn)?)
    }

    pub fn count(conn: &mut Conn) -> ApiResult<i64> {
        Ok(users::table.count().get_result(conn)?)
    }

    pub fn count_owners(conn: &mut Conn) -> ApiResult<i64> {
        Ok(users::table.filter(users::role.eq(ROLE_OWNER)).count().get_result(conn)?)
    }

    pub fn delete(conn: &mut Conn, uuid: &str) -> ApiResult<()> {
        diesel::delete(users::table.find(uuid)).execute(conn)?;
        Ok(())
    }

    /// Allocate the next account revision. Revisions are strictly increasing per
    /// user, and every object written in one transaction shares the same value,
    /// which is what makes `GET /sync?since=` lossless.
    pub fn next_revision(conn: &mut Conn, uuid: &str) -> ApiResult<NaiveDateTime> {
        let previous: NaiveDateTime = users::table.find(uuid).select(users::revision_date).first(conn)?;
        let mut next = now();
        if next <= previous {
            next = previous + chrono::Duration::microseconds(1);
        }
        diesel::update(users::table.find(uuid)).set(users::revision_date.eq(next)).execute(conn)?;
        Ok(next)
    }

    /// Bytes of uploaded blobs (attachments + Send files) owned by the user.
    pub fn storage_used(conn: &mut Conn, uuid: &str) -> ApiResult<i64> {
        use diesel::{dsl::sql, sql_types::BigInt};
        // SUM() of a BIGINT is NUMERIC on PostgreSQL; the cast keeps it a 64-bit integer on both backends.
        let attachments: i64 = attachments::table
            .filter(attachments::user_uuid.eq(uuid))
            .select(sql::<BigInt>("CAST(COALESCE(SUM(size), 0) AS BIGINT)"))
            .first(conn)?;
        let sends: i64 = sends::table
            .filter(sends::user_uuid.eq(uuid))
            .select(sql::<BigInt>("CAST(COALESCE(SUM(size_bytes), 0) AS BIGINT)"))
            .first(conn)?;
        Ok(attachments + sends)
    }

    /// Effective quota: per-user override, else the server default. `None` = unlimited.
    pub fn effective_quota(&self) -> Option<i64> {
        self.quota_bytes.or(crate::config::RuntimeSettings::current().default_quota_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_validation() {
        assert!(Kdf::pbkdf2(600_000).validate().is_ok());
        assert!(Kdf::pbkdf2(1).validate().is_err());
        let argon2id = Kdf {
            kdf_type: KDF_ARGON2ID,
            iterations: 3,
            memory_kib: Some(65_536),
            parallelism: Some(4),
        };
        assert!(argon2id.validate().is_ok());
        let mut too_much_memory = argon2id;
        too_much_memory.memory_kib = Some(2 * 1024 * 1024);
        assert!(too_much_memory.validate().is_err());
        let mut missing_memory = argon2id;
        missing_memory.memory_kib = None;
        assert!(missing_memory.validate().is_err());
    }
}

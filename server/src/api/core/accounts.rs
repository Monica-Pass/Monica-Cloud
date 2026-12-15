use axum::{
    Json, Router,
    extract::{Query, State},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    api::AppState,
    auth::{Auth, ClientIp},
    config::KDF_ARGON2ID,
    crypto,
    db::models::{Attachment, Device, Event, Item, KDF_MEMORY_MIN_KIB, Kdf, ROLE_OWNER, Send, User},
    err,
    error::{ApiJson, ApiResult, Error, JsonResult},
    mailer::{self, verification_required},
    ratelimit, totp,
    util::{fmt_date, is_enc_string, is_valid_email, normalize_email, now, parse_date},
};

/// Verification tokens expire after this many hours.
const VERIFICATION_HOURS: i64 = 24;
/// Minimum pause between two verification emails for one account.
const RESEND_SECONDS: i64 = 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/accounts/profile", get(get_profile).put(put_profile))
        .route("/accounts/password", post(change_password))
        .route("/accounts/email", post(change_email))
        .route("/accounts/email/verify", post(verify_email))
        .route("/accounts/email/resend", post(resend_verification))
        .route("/accounts/two-factor/setup", post(setup_two_factor))
        .route("/accounts/two-factor/enable", post(enable_two_factor))
        .route("/accounts/two-factor/disable", post(disable_two_factor))
        .route("/accounts/delete", post(delete_account))
        .route("/accounts/revision-date", get(revision_date))
        .route("/accounts/stats", get(stats))
        .route("/events", get(events))
}

async fn get_profile(auth: Auth) -> JsonResult {
    Ok(Json(auth.user.profile_json()))
}

#[derive(Deserialize)]
struct ProfileData {
    name: String,
}

async fn put_profile(State(state): State<AppState>, auth: Auth, ApiJson(data): ApiJson<ProfileData>) -> JsonResult {
    let name = data.name.trim().to_string();
    if name.chars().count() > 100 {
        err!(BadRequest, "name is too long");
    }
    let user = state
        .db
        .write(move |conn| {
            let mut user = auth.user;
            user.name = name;
            user.save(conn)?;
            Ok(user)
        })
        .await?;
    Ok(Json(user.profile_json()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordData {
    auth_hash: String,
    new_auth_hash: String,
    new_protected_user_key: String,
    /// New key derivation settings; omitted values keep the current ones.
    kdf: Option<i32>,
    kdf_iterations: Option<i32>,
    kdf_memory_kib: Option<i32>,
    kdf_parallelism: Option<i32>,
}

/// Verify the caller's current authHash off the async runtime.
async fn verify_current(user: &User, auth_hash: String) -> ApiResult<()> {
    let phc = user.password_hash.clone();
    let ok = tokio::task::spawn_blocking(move || crypto::verify_password(&auth_hash, &phc)).await?;
    if !ok {
        err!(BadRequest, "master password is incorrect");
    }
    Ok(())
}

async fn change_password(
    State(state): State<AppState>,
    auth: Auth,
    ApiJson(data): ApiJson<PasswordData>,
) -> JsonResult {
    // Omitted settings keep their current values.
    let mut kdf = auth.user.kdf();
    if let Some(kdf_type) = data.kdf {
        kdf.kdf_type = kdf_type;
    }
    if let Some(iterations) = data.kdf_iterations {
        kdf.iterations = iterations;
    }
    if kdf.kdf_type == KDF_ARGON2ID {
        if data.kdf_memory_kib.is_some() {
            kdf.memory_kib = data.kdf_memory_kib;
        }
        if data.kdf_parallelism.is_some() {
            kdf.parallelism = data.kdf_parallelism;
        }
        // Switching from PBKDF2 without explicit parameters gets the recommended defaults.
        if auth.user.kdf_type != KDF_ARGON2ID && kdf.memory_kib.is_none() {
            kdf.memory_kib = Some(KDF_MEMORY_MIN_KIB);
            kdf.parallelism = Some(4);
        }
    } else {
        kdf.memory_kib = None;
        kdf.parallelism = None;
    }
    kdf.validate()?;
    if !crypto::is_valid_auth_hash(&data.new_auth_hash) {
        err!(BadRequest, "newAuthHash must be base64 of 32 bytes");
    }
    if !is_enc_string(&data.new_protected_user_key, 512) {
        err!(BadRequest, "newProtectedUserKey is not a v1 EncString");
    }
    let authenticated_stamp = auth.user.security_stamp.clone();
    verify_current(&auth.user, data.auth_hash).await?;

    let new_hash = tokio::task::spawn_blocking(move || crypto::hash_password(&data.new_auth_hash)).await?;
    let Auth {
        user,
        ip,
        device_name,
        ..
    } = auth;
    state
        .db
        .write(move |conn| {
            let current =
                User::find(conn, &user.uuid)?.ok_or(Error::Unauthorized("account no longer exists".into()))?;
            if current.security_stamp != authenticated_stamp {
                err!(Unauthorized, "account changed during password change; please try again");
            }
            let mut user = user;
            user.password_hash = new_hash;
            user.akey = data.new_protected_user_key;
            user.kdf_type = kdf.kdf_type;
            user.kdf_iterations = kdf.iterations;
            user.kdf_memory = kdf.memory_kib;
            user.kdf_parallelism = kdf.parallelism;
            // Every session, including this one, must log in again with the new password.
            user.rotate_security_stamp();
            user.save(conn)?;
            Device::delete_all_for_user(conn, &user.uuid)?;
            Event::new(Some(&user.uuid), &user.email, "account.password_change", &user.uuid, &ip)
                .device(&device_name)
                .insert(conn)?;
            Ok(())
        })
        .await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailData {
    auth_hash: String,
    /// Required with `code` when two-factor authentication is enabled.
    two_factor_token: Option<String>,
    new_email: String,
    /// The client re-derives its keys with the new address as salt (protocol §1.1) and sends
    /// the resulting values.
    new_auth_hash: String,
    new_protected_user_key: String,
}

async fn change_email(State(state): State<AppState>, auth: Auth, ApiJson(data): ApiJson<EmailData>) -> JsonResult {
    verify_current(&auth.user, data.auth_hash).await?;
    if let Some(sealed) = auth.user.totp_secret.as_deref() {
        let Some(secret) = state.signing.open(sealed) else {
            return Err(Error::Internal("the second factor of this account cannot be read".into()));
        };
        let Some(code) = data.two_factor_token.as_deref() else {
            return Err(Error::TwoFactorRequired);
        };
        if !totp::verify(&secret, code, unix_now()) {
            return Err(Error::BadRequest("invalid two-factor token".into()));
        }
    }
    let new_email = normalize_email(&data.new_email);
    if !is_valid_email(&new_email) {
        err!(BadRequest, "invalid email address");
    }
    if !crypto::is_valid_auth_hash(&data.new_auth_hash) {
        err!(BadRequest, "newAuthHash must be base64 of 32 bytes");
    }
    if !is_enc_string(&data.new_protected_user_key, 512) {
        err!(BadRequest, "newProtectedUserKey is not a v1 EncString");
    }
    let new_hash = tokio::task::spawn_blocking(move || crypto::hash_password(&data.new_auth_hash)).await?;

    let verification_token = verification_required(state.mailer.clone()).then(|| crypto::random_token::<32>());
    let verification_hash = verification_token.as_ref().map(|token| crypto::sha256_hex(token.as_bytes()));
    let email_verified = verification_hash.is_none();
    let authenticated_stamp = auth.user.security_stamp.clone();
    let authenticated_totp = auth.user.totp_secret.clone();
    let Auth {
        user,
        ip,
        device_name,
        ..
    } = auth;
    let old_email = user.email.clone();
    // The closure below takes ownership; the notices sent afterwards need the address too.
    let previous_email = old_email.clone();
    let user = state
        .db
        .write(move |conn| {
            let current =
                User::find(conn, &user.uuid)?.ok_or(Error::Unauthorized("account no longer exists".into()))?;
            if current.security_stamp != authenticated_stamp || current.totp_secret != authenticated_totp {
                err!(Unauthorized, "account changed during email change; please try again");
            }
            if new_email != user.email && User::find_by_email(conn, &new_email)?.is_some() {
                err!(BadRequest, "an account with this email already exists");
            }
            let mut user = user;
            user.email = new_email;
            user.password_hash = new_hash;
            user.akey = data.new_protected_user_key;
            user.email_verified = email_verified;
            user.email_verification_hash = verification_hash;
            user.email_verification_sent_at = if email_verified {
                None
            } else {
                Some(now())
            };
            // Keys are derived from the address, so every other device must log in again.
            user.rotate_security_stamp();
            user.save(conn)?;
            Device::delete_all_for_user(conn, &user.uuid)?;
            Event::new(Some(&user.uuid), &user.email, "account.email_change", &previous_email, &ip)
                .device(&device_name)
                .insert(conn)?;
            Ok(user)
        })
        .await?;

    if let Some(token) = verification_token {
        state.send_email(mailer::verification(&user.email, &token, VERIFICATION_HOURS));
    }
    state.send_email(mailer::email_changed(&old_email, &user.email, &fmt_date(&now())));
    Ok(Json(user.profile_json()))
}

#[derive(Deserialize, Default)]
struct VerificationData {
    token: Option<String>,
}

/// Public: confirms an address with the token from the verification email.
async fn verify_email(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(data): ApiJson<VerificationData>,
) -> JsonResult {
    let Some(token) = data.token else {
        err!(BadRequest, "token is required");
    };
    let key = ratelimit::ip_key("verify-email", &ip);
    let limits = state.limits;
    let hash = crypto::sha256_hex(token.trim().as_bytes());
    let user = state
        .db
        .write(move |conn| {
            limits.check(conn, &key)?;
            let mut user = User::find_by_verification_hash(conn, &hash)?
                .ok_or_else(|| Error::BadRequest("the verification link is invalid".into()))?;
            let sent = user.email_verification_sent_at.unwrap_or_default();
            if now() - sent > chrono::Duration::hours(VERIFICATION_HOURS) {
                err!(BadRequest, "the verification link expired; request a new one");
            }
            user.email_verified = true;
            user.email_verification_hash = None;
            user.email_verification_sent_at = None;
            user.save(conn)?;
            Event::new(Some(&user.uuid), &user.email, "account.email_verify", &user.email, &ip).insert(conn)?;
            Ok(json!({ "email": user.email }))
        })
        .await?;
    Ok(Json(user))
}

#[derive(Deserialize, Default)]
struct ResendData {
    email: Option<String>,
}

/// Public: sends a fresh verification email. Always answers `ok`, whether or not the address
/// belongs to an account.
async fn resend_verification(State(state): State<AppState>, ClientIp(ip): ClientIp, body: bytes::Bytes) -> JsonResult {
    let data: ResendData = if body.iter().all(u8::is_ascii_whitespace) {
        ResendData::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| Error::BadRequest(format!("invalid JSON: {e}")))?
    };
    let Some(email) = data.email else {
        err!(BadRequest, "email is required");
    };
    let email = normalize_email(&email);
    let keys = [ratelimit::ip_key("resend-verify", &ip), ratelimit::account_key_for("resend-verify", &email)];
    let limits = state.limits;
    let token = crypto::random_token::<32>();
    let hash = crypto::sha256_hex(token.as_bytes());
    let user = state
        .db
        .write(move |conn| {
            for key in keys {
                limits.check(conn, &key)?;
            }
            let Some(mut user) = User::find_by_email(conn, &email)? else {
                return Ok(None);
            };
            if user.email_verified {
                return Ok(None);
            }
            let sent = user.email_verification_sent_at.unwrap_or_default();
            if now() - sent < chrono::Duration::seconds(RESEND_SECONDS) {
                err!(RateLimited);
            }
            user.email_verification_hash = Some(hash);
            user.email_verification_sent_at = Some(now());
            user.save(conn)?;
            Ok(Some(user.email))
        })
        .await?;
    if let Some(email) = user {
        state.send_email(mailer::verification(&email, &token, VERIFICATION_HOURS));
    }
    Ok(Json(json!({})))
}

/// Starts enrolment: returns a fresh secret for an authenticator app. Nothing is stored until
/// [`enable_two_factor`] confirms it with a valid code.
async fn setup_two_factor(auth: Auth) -> JsonResult {
    if auth.user.two_factor_enabled() {
        err!(BadRequest, "two-factor authentication is already enabled");
    }
    let secret = totp::new_secret();
    Ok(Json(json!({
        "secret": totp::encode_secret(&secret),
        "uri": totp::otpauth_uri(&secret, &auth.user.email, "Monica Cloud"),
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TwoFactorData {
    /// Require current password confirmation before enabling a new authenticator.
    auth_hash: String,
    secret: String,
    code: String,
}

async fn enable_two_factor(
    State(state): State<AppState>,
    auth: Auth,
    ApiJson(data): ApiJson<TwoFactorData>,
) -> JsonResult {
    verify_current(&auth.user, data.auth_hash).await?;
    let authenticated_stamp = auth.user.security_stamp.clone();
    let secret =
        totp::decode_secret(&data.secret).ok_or_else(|| Error::BadRequest("secret is not valid base32".into()))?;
    if secret.len() < 10 {
        err!(BadRequest, "secret is too short");
    }
    if !totp::verify(&secret, &data.code, unix_now()) {
        return Err(Error::BadRequest("the code does not match the secret; check the device clock".into()));
    }
    let sealed = state.signing.seal(&secret);
    let Auth {
        mut user,
        ip,
        device_name,
        ..
    } = auth;
    let user = state
        .db
        .write(move |conn| {
            let current =
                User::find(conn, &user.uuid)?.ok_or(Error::Unauthorized("account no longer exists".into()))?;
            if current.security_stamp != authenticated_stamp || current.two_factor_enabled() {
                err!(Unauthorized, "account changed during two-factor setup; please try again");
            }
            user.totp_secret = Some(sealed);
            user.save(conn)?;
            Event::new(Some(&user.uuid), &user.email, "account.two_factor_enable", &user.uuid, &ip)
                .device(&device_name)
                .insert(conn)?;
            Ok(user)
        })
        .await?;
    Ok(Json(user.profile_json()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DisableTwoFactorData {
    /// The master password is required so a hijacked session cannot remove the second factor.
    auth_hash: String,
    code: String,
}

async fn disable_two_factor(
    State(state): State<AppState>,
    auth: Auth,
    ApiJson(data): ApiJson<DisableTwoFactorData>,
) -> JsonResult {
    verify_current(&auth.user, data.auth_hash).await?;
    let authenticated_stamp = auth.user.security_stamp.clone();
    let sealed_secret = auth.user.totp_secret.clone();
    let Some(secret) = sealed_secret.as_deref().and_then(|sealed| state.signing.open(sealed)) else {
        err!(BadRequest, "two-factor authentication is not enabled");
    };
    if !totp::verify(&secret, &data.code, unix_now()) {
        return Err(Error::BadRequest("the code does not match; check the device clock".into()));
    }
    let Auth {
        mut user,
        ip,
        device_name,
        ..
    } = auth;
    let user = state
        .db
        .write(move |conn| {
            let current =
                User::find(conn, &user.uuid)?.ok_or(Error::Unauthorized("account no longer exists".into()))?;
            if current.security_stamp != authenticated_stamp || current.totp_secret != sealed_secret {
                err!(Unauthorized, "account changed during two-factor change; please try again");
            }
            user.totp_secret = None;
            user.save(conn)?;
            Event::new(Some(&user.uuid), &user.email, "account.two_factor_disable", &user.uuid, &ip)
                .device(&device_name)
                .insert(conn)?;
            Ok(user)
        })
        .await?;
    Ok(Json(user.profile_json()))
}

fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteData {
    auth_hash: String,
}

async fn delete_account(State(state): State<AppState>, auth: Auth, ApiJson(data): ApiJson<DeleteData>) -> JsonResult {
    let authenticated_stamp = auth.user.security_stamp.clone();
    verify_current(&auth.user, data.auth_hash).await?;
    let Auth {
        user,
        ip,
        ..
    } = auth;
    let blobs = state
        .db
        .write(move |conn| {
            let current =
                User::find(conn, &user.uuid)?.ok_or(Error::Unauthorized("account no longer exists".into()))?;
            if current.security_stamp != authenticated_stamp {
                err!(Unauthorized, "account changed during deletion; please try again");
            }
            if user.role == ROLE_OWNER && User::count_owners(conn)? == 1 && User::count(conn)? > 1 {
                err!(Forbidden, "you are the only owner; promote another owner before deleting this account");
            }
            let mut blobs = Attachment::blob_ids_for_user(conn, &user.uuid)?;
            blobs.extend(Send::blob_ids_for_user(conn, &user.uuid)?);
            User::delete(conn, &user.uuid)?;
            Event::new(None, &user.email, "account.delete", &user.uuid, &ip).insert(conn)?;
            Ok(blobs)
        })
        .await?;
    state.storage.delete_many(blobs).await;
    Ok(Json(json!({})))
}

/// Cheap poll target: clients skip `/sync` while this value is unchanged.
async fn revision_date(auth: Auth) -> JsonResult {
    Ok(Json(json!({ "revisionDate": fmt_date(&auth.user.revision_date) })))
}

async fn stats(State(state): State<AppState>, auth: Auth) -> JsonResult {
    let quota = auth.user.effective_quota();
    let uuid = auth.user.uuid.clone();
    let (types, used, devices) = state
        .db
        .read(move |conn| {
            Ok((
                Item::type_counts(conn, &uuid)?,
                User::storage_used(conn, &uuid)?,
                Device::count_for_user(conn, &uuid)?,
            ))
        })
        .await?;
    let total: i64 = types.iter().map(|(_, c)| c).sum();
    Ok(Json(json!({
        "items": total,
        "itemsByType": types.into_iter().map(|(t, c)| json!({ "type": t, "count": c })).collect::<Vec<_>>(),
        "storageUsedBytes": used,
        "storageQuotaBytes": quota,
        "devices": devices,
        "revisionDate": fmt_date(&auth.user.revision_date),
    })))
}

#[derive(Deserialize)]
pub struct EventQuery {
    pub limit: Option<i64>,
    pub before: Option<String>,
}

impl EventQuery {
    pub fn parse(&self) -> ApiResult<(i64, Option<chrono::NaiveDateTime>)> {
        let limit = self.limit.unwrap_or(100).clamp(1, 500);
        let before = match &self.before {
            Some(raw) => Some(parse_date(raw).ok_or_else(|| crate::error::Error::BadRequest("invalid before".into()))?),
            None => None,
        };
        Ok((limit, before))
    }
}

async fn events(State(state): State<AppState>, auth: Auth, Query(query): Query<EventQuery>) -> JsonResult {
    let (limit, before) = query.parse()?;
    let uuid = auth.user.uuid;
    let events = state.db.run(move |conn| Event::page(conn, Some(&uuid), before, limit)).await?;
    Ok(Json(json!({ "data": events.iter().map(Event::to_json).collect::<Vec<_>>() })))
}

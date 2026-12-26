//! Discovery, registration and token endpoints (protocol §4.1).

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;
use crate::{
    CONFIG, VERSION,
    auth::{self, Auth, ClientIp},
    config::{KDF_PBKDF2, RuntimeSettings},
    crypto,
    db::models::{DEVICE_TYPES, Device, Event, Kdf, ROLE_OWNER, User},
    err,
    error::{ApiJson, Error, JsonResult},
    mailer::{self, verification_required},
    ratelimit, totp,
    util::{fmt_date, is_enc_string, is_valid_email, normalize_email, now},
};

/// Verification tokens expire after this many hours.
const VERIFICATION_HOURS: i64 = 24;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/config", get(config))
        .route("/accounts/prelogin", post(prelogin))
        .route("/accounts/register", post(register))
        .route("/auth/token", post(token))
        .route("/auth/logout", post(logout))
}

async fn config(State(state): State<AppState>) -> JsonResult {
    let settings = RuntimeSettings::current();
    let users = state.db.run(User::count).await?;
    Ok(Json(json!({
        "name": "Monica Cloud",
        "version": VERSION,
        "protocolVersion": 1,
        "domain": CONFIG.domain,
        "initialized": users > 0,
        // The very first account can always be created; it becomes the owner.
        "signupsAllowed": settings.signups_allowed || users == 0,
        "sendsAllowed": settings.sends_allowed,
        "kdf": KDF_PBKDF2,
        "kdfIterations": CONFIG.kdf_iterations_default,
        "attachmentMaxBytes": CONFIG.attachment_max_bytes(),
        "emailVerificationRequired": verification_required(state.mailer.clone()),
        "emailEnabled": state.mailer.is_some(),
        "features": [
            "items",
            "folders",
            "attachments",
            "sends",
            "incremental-sync",
            "two-factor-totp",
            "argon2id-kdf",
        ],
    })))
}

#[derive(Deserialize)]
struct PreloginData {
    email: String,
}

async fn prelogin(State(state): State<AppState>, ApiJson(data): ApiJson<PreloginData>) -> JsonResult {
    let email = normalize_email(&data.email);
    let user = state.db.run(move |conn| User::find_by_email(conn, &email)).await?;
    // Unknown accounts get the defaults so prelogin cannot be used to enumerate users.
    let kdf = user.map(|user| user.kdf()).unwrap_or_else(|| Kdf::pbkdf2(CONFIG.kdf_iterations_default));
    let mut response = kdf.to_json();
    response["kdfIterations"] = json!(kdf.iterations);
    Ok(Json(response))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterData {
    email: String,
    name: Option<String>,
    auth_hash: String,
    kdf: i32,
    kdf_iterations: i32,
    kdf_memory_kib: Option<i32>,
    kdf_parallelism: Option<i32>,
    protected_user_key: String,
}

impl RegisterData {
    fn kdf(&self) -> Kdf {
        Kdf {
            kdf_type: self.kdf,
            iterations: self.kdf_iterations,
            memory_kib: self.kdf_memory_kib,
            parallelism: self.kdf_parallelism,
        }
    }
}

async fn register(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ApiJson(data): ApiJson<RegisterData>,
) -> JsonResult {
    let registration_key = ratelimit::ip_key("register", &ip);
    let limits = state.limits;
    state.db.write(move |conn| limits.check(conn, &registration_key)).await?;

    // Read the whole request before any field is moved out of it below.
    let kdf = data.kdf();
    kdf.validate()?;

    let email = normalize_email(&data.email);
    if !is_valid_email(&email) {
        err!(BadRequest, "invalid email address");
    }
    let name = data.name.unwrap_or_default().trim().to_string();
    if name.chars().count() > 100 {
        err!(BadRequest, "name is too long");
    }
    if !crypto::is_valid_auth_hash(&data.auth_hash) {
        err!(BadRequest, "authHash must be base64 of 32 bytes");
    }
    if !is_enc_string(&data.protected_user_key, 512) {
        err!(BadRequest, "protectedUserKey is not a v1 EncString");
    }

    // Reject closed signups, disallowed domains and duplicate emails before burning Argon2id CPU.
    {
        let email = email.clone();
        state
            .db
            .run(move |conn| {
                let existing = User::count(conn)?;
                check_signup_allowed(existing, &email)?;
                if User::find_by_email(conn, &email)?.is_some() {
                    err!(BadRequest, "an account with this email already exists");
                }
                Ok(())
            })
            .await?;
    }

    // Servers that can send mail hold the account back until the address is confirmed.
    let verification_token = verification_required(state.mailer.clone()).then(crypto::random_token::<32>);
    let verification_hash = verification_token.as_ref().map(|token| crypto::sha256_hex(token.as_bytes()));
    let email_verified = verification_hash.is_none();
    let password_hash = crypto::hash_secret(data.auth_hash).await?;
    let mut user = User::new(email, name, password_hash, kdf, data.protected_user_key, email_verified);
    user.email_verification_hash = verification_hash;
    user.email_verification_sent_at = if email_verified {
        None
    } else {
        Some(now())
    };

    let user = state
        .db
        .write(move |conn| {
            let mut user = user;
            let existing = User::count(conn)?;
            if existing == 0 {
                user.role = ROLE_OWNER.into();
            } else {
                check_signup_allowed(existing, &user.email)?;
            }
            if User::find_by_email(conn, &user.email)?.is_some() {
                err!(BadRequest, "an account with this email already exists");
            }
            user.insert(conn)?;
            Event::new(Some(&user.uuid), &user.email, "account.register", &user.uuid, &ip).insert(conn)?;
            Ok(user)
        })
        .await?;

    let email_verification_required = !user.email_verified;
    if let Some(token) = verification_token {
        state.send_email(mailer::verification(&user.email, &token, VERIFICATION_HOURS));
    }
    Ok(Json(json!({
        "id": user.uuid,
        "email": user.email,
        "role": user.role,
        "emailVerificationRequired": email_verification_required,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenData {
    grant_type: String,
    email: Option<String>,
    auth_hash: Option<String>,
    /// Authenticator-app code; required when the account has a second factor.
    two_factor_token: Option<String>,
    refresh_token: Option<String>,
    device: Option<DeviceData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceData {
    identifier: String,
    name: String,
    #[serde(rename = "type")]
    dtype: String,
    app_version: Option<String>,
}

fn token_response(keys: &auth::SigningKeys, user: &User, device: &Device, refresh_token: String) -> Json<Value> {
    Json(json!({
        "accessToken": auth::issue_access_token(keys, user, device),
        "expiresIn": CONFIG.access_token_ttl_secs,
        "tokenType": "Bearer",
        "refreshToken": refresh_token,
        "protectedUserKey": user.akey,
        "kdf": user.kdf_type,
        "kdfIterations": user.kdf_iterations,
        "kdfMemoryKib": user.kdf_memory,
        "kdfParallelism": user.kdf_parallelism,
        "account": user.account_json(),
        "deviceId": device.uuid,
    }))
}

async fn token(State(state): State<AppState>, ClientIp(ip): ClientIp, ApiJson(data): ApiJson<TokenData>) -> JsonResult {
    match data.grant_type.as_str() {
        "password" => password_grant(state, ip, data).await,
        "refresh_token" => refresh_grant(state, ip, data).await,
        _ => err!(BadRequest, "grantType must be \"password\" or \"refresh_token\""),
    }
}

async fn password_grant(state: AppState, ip: String, data: TokenData) -> JsonResult {
    let (Some(email), Some(auth_hash), Some(device)) = (data.email, data.auth_hash, data.device) else {
        err!(BadRequest, "email, authHash and device are required");
    };
    let email = normalize_email(&email);
    // Per IP and per account, so a password cannot be guessed from many addresses at once.
    let ip_key = ratelimit::ip_key("login", &ip);
    let account_key = ratelimit::account_key(&email);
    let limits = state.limits;
    state
        .db
        .write(move |conn| {
            limits.check(conn, &ip_key)?;
            limits.check(conn, &account_key)
        })
        .await?;
    let identifier = device.identifier.trim().to_string();
    let device_name = device.name.trim().chars().take(128).collect::<String>();
    let dtype = device.dtype.trim().to_lowercase();
    if identifier.is_empty() || identifier.len() > 128 {
        err!(BadRequest, "device.identifier must be 1-128 characters");
    }
    if !DEVICE_TYPES.contains(&dtype.as_str()) {
        err!(BadRequest, format!("device.type must be one of {}", DEVICE_TYPES.join(", ")));
    }
    let app_version = device.app_version.unwrap_or_default().chars().take(64).collect::<String>();

    // Release the pooled DB connection before running Argon2id so concurrent logins do not
    // exhaust the database pool.
    let found = state.db.run(move |conn| User::find_by_email(conn, &email)).await?;
    let user = match found {
        Some(user) => {
            if !crypto::verify_secret(auth_hash, user.password_hash.clone()).await? {
                err!(Unauthorized, "invalid email or master password");
            }
            user
        }
        None => {
            crypto::dummy_verify().await?;
            err!(Unauthorized, "invalid email or master password");
        }
    };
    if !user.enabled {
        err!(Forbidden, "account is disabled");
    }
    if !user.email_verified {
        return Err(Error::EmailNotVerified);
    }
    if user.two_factor_enabled() {
        let Some(code) = data.two_factor_token.as_deref() else {
            return Err(Error::TwoFactorRequired);
        };
        let Some(secret) = user.totp_secret.as_deref().and_then(|sealed| state.signing.open(sealed)) else {
            return Err(Error::Internal("the second factor of this account cannot be read".into()));
        };
        if !totp::verify(&secret, code, unix_now()) {
            err!(Unauthorized, "invalid two-factor token");
        }
    }

    let (user, device, refresh_token, new_device) = state
        .db
        .write({
            let ip = ip.clone();
            let authenticated_user = user;
            move |conn| {
                // Re-read under the writer lock; password, email, account status or TOTP may have
                // changed after the hash/code was verified outside this short transaction.
                let Some(user) = User::find(conn, &authenticated_user.uuid)? else {
                    err!(Unauthorized, "account no longer exists");
                };
                if !user.enabled {
                    err!(Forbidden, "account is disabled");
                }
                if !user.email_verified {
                    return Err(Error::EmailNotVerified);
                }
                if user.security_stamp != authenticated_user.security_stamp
                    || user.password_hash != authenticated_user.password_hash
                    || user.totp_secret != authenticated_user.totp_secret
                {
                    err!(Unauthorized, "account changed during login; please try again");
                }
                let existing = Device::find_by_identifier(conn, &user.uuid, &identifier)?;
                let new_device = existing.is_none();
                let mut device = existing.unwrap_or_else(|| Device::new(user.uuid.clone(), identifier));
                device.name = if device_name.is_empty() {
                    dtype.clone()
                } else {
                    device_name
                };
                device.dtype = dtype;
                device.app_version = app_version;
                device.last_seen_at = now();
                device.last_ip = ip.clone();
                let refresh_token = device.rotate_refresh_token();
                device.upsert(conn)?;

                User::touch_login(conn, &user.uuid)?;
                Event::new(Some(&user.uuid), &user.email, "auth.login", &device.uuid, &ip)
                    .device(&device.name)
                    .insert(conn)?;
                Ok((user, device, refresh_token, new_device))
            }
        })
        .await?;

    if new_device {
        state.send_email(mailer::new_sign_in(&user.email, &device.name, &ip, &fmt_date(&now())));
    }
    Ok(token_response(&state.signing, &user, &device, refresh_token))
}

fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn check_signup_allowed(existing_users: i64, email: &str) -> Result<(), Error> {
    if existing_users == 0 {
        return Ok(());
    }
    let settings = RuntimeSettings::current();
    if !settings.signups_allowed {
        err!(Forbidden, "registration is disabled on this server");
    }
    let domain = email.rsplit('@').next().unwrap_or_default();
    if !CONFIG.signups_domains_whitelist.is_empty() && !CONFIG.signups_domains_whitelist.iter().any(|d| d == domain) {
        err!(Forbidden, "this email domain is not allowed to register");
    }
    Ok(())
}

async fn refresh_grant(state: AppState, ip: String, data: TokenData) -> JsonResult {
    let Some(presented) = data.refresh_token else {
        err!(BadRequest, "refreshToken is required");
    };
    let (user, device, refresh_token) = state
        .db
        .write(move |conn| {
            let Some(mut device) = Device::find_by_refresh_token(conn, presented.trim())? else {
                err!(Unauthorized, "refresh token is invalid or was already used");
            };
            let Some(user) = User::find(conn, &device.user_uuid)? else {
                err!(Unauthorized, "account no longer exists");
            };
            if !user.enabled {
                err!(Forbidden, "account is disabled");
            }
            let idle = now() - device.last_seen_at;
            if idle > chrono::Duration::days(CONFIG.refresh_token_days) {
                Device::delete(conn, &device.uuid)?;
                err!(Unauthorized, "session expired after inactivity, please log in again");
            }
            device.last_seen_at = now();
            device.last_ip = ip;
            let refresh_token = device.rotate_refresh_token();
            device.upsert(conn)?;
            Ok((user, device, refresh_token))
        })
        .await?;

    Ok(token_response(&state.signing, &user, &device, refresh_token))
}

async fn logout(State(state): State<AppState>, auth: Auth) -> JsonResult {
    let Auth {
        user,
        device_uuid,
        ip,
        ..
    } = auth;
    state
        .db
        .write(move |conn| {
            Device::delete(conn, &device_uuid)?;
            Event::new(Some(&user.uuid), &user.email, "auth.logout", &device_uuid, &ip).insert(conn)?;
            Ok(())
        })
        .await?;
    Ok(Json(json!({})))
}

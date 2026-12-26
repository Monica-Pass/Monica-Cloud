//! Token issuing and request guards (vaultwarden's `auth.rs` counterpart).

use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, header, request::Parts},
};
use data_encoding::BASE64;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    CONFIG,
    api::{AppState, RequestContext},
    config::TrustedProxies,
    db::models::{Device, User},
    err,
    error::{ApiResult, Error},
    util::parse_forwarded_ip,
};

const ISSUER: &str = "monica-cloud";
const TYP_ACCESS: &str = "access";
const TYP_SEND_FILE: &str = "send-file";
const SEND_FILE_TOKEN_SECS: i64 = 300;
const MIN_SECRET_BYTES: usize = 32;

/// HMAC key pair used to sign and verify tokens. It lives in [`AppState`] so every replica of a
/// deployment verifies the tokens issued by the others.
#[derive(Clone)]
pub struct SigningKeys {
    encoding: EncodingKey,
    decoding: DecodingKey,
    /// Encrypts data the server must read back later (second-factor secrets) at rest.
    sealing: Aes256Gcm,
}

impl SigningKeys {
    pub fn new(secret: &[u8]) -> Self {
        // Derive a separate key so the token key never encrypts anything directly.
        let mut material = secret.to_vec();
        material.extend_from_slice(b"monica-cloud/v1/seal");
        let sealing = Aes256Gcm::new_from_slice(&Sha256::digest(&material)).expect("SHA-256 yields a 32-byte key");
        Self {
            encoding: EncodingKey::from_secret(secret),
            decoding: DecodingKey::from_secret(secret),
            sealing,
        }
    }

    /// Encrypts `plaintext` with AES-256-GCM; the result is `base64(nonce).base64(ciphertext)`.
    #[allow(deprecated)]
    pub fn seal(&self, plaintext: &[u8]) -> String {
        let nonce = crate::crypto::random_bytes::<12>();
        let ciphertext = self
            .sealing
            .encrypt(&Nonce::try_from(nonce.as_slice()).expect("nonce is 12 bytes"), plaintext)
            .expect("AES-GCM encryption cannot fail");
        format!("{}.{}", BASE64.encode(&nonce), BASE64.encode(&ciphertext))
    }

    /// Reverses [`Self::seal`]; `None` when the value was tampered with or keyed differently.
    #[allow(deprecated)]
    pub fn open(&self, sealed: &str) -> Option<Vec<u8>> {
        let (nonce, ciphertext) = sealed.split_once('.')?;
        let nonce = BASE64.decode(nonce.as_bytes()).ok()?;
        let ciphertext = BASE64.decode(ciphertext.as_bytes()).ok()?;
        self.sealing.decrypt(&Nonce::try_from(nonce.as_slice()).ok()?, ciphertext.as_slice()).ok()
    }

    /// `JWT_SECRET` when configured, else `DATA_FOLDER/jwt.key`, which is created with a random
    /// key on first start. A key file that exists but is unusable is an error rather than being
    /// silently replaced: replacing it would invalidate every issued token.
    pub fn load() -> std::io::Result<Self> {
        if let Some(secret) = &CONFIG.jwt_secret {
            if secret.len() < MIN_SECRET_BYTES {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("JWT_SECRET must be at least {MIN_SECRET_BYTES} bytes"),
                ));
            }
            return Ok(Self::new(secret.as_bytes()));
        }

        let path = CONFIG.data_folder.join("jwt.key");
        let bytes = match std::fs::read(&path) {
            Ok(bytes) if bytes.len() >= MIN_SECRET_BYTES => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let bytes = data_encoding::HEXLOWER.encode(&crate::crypto::random_bytes::<64>()).into_bytes();
                write_private(&path, &bytes)?;
                bytes
            }
            Err(e) => return Err(e),
            Ok(_) => {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "{} is shorter than {MIN_SECRET_BYTES} bytes; move it away to generate a new key",
                        path.display()
                    ),
                ));
            }
        };
        Ok(Self::new(&bytes))
    }

    fn encode<T: Serialize>(&self, claims: &T) -> String {
        encode(&Header::new(Algorithm::HS256), claims, &self.encoding).expect("HS256 signing cannot fail")
    }

    fn decode<T: for<'de> Deserialize<'de>>(&self, token: &str) -> Result<T, Error> {
        decode::<T>(token, &self.decoding, &validation())
            .map(|data| data.claims)
            .map_err(|_| Error::Unauthorized("invalid or expired token".into()))
    }
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn validation() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[ISSUER]);
    validation.leeway = 30;
    validation
}

#[derive(Debug, Serialize, Deserialize)]
struct AccessClaims {
    iss: String,
    typ: String,
    sub: String,
    dev: String,
    stamp: String,
    iat: i64,
    exp: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SendFileClaims {
    iss: String,
    typ: String,
    sub: String,
    iat: i64,
    exp: i64,
}

pub fn issue_access_token(keys: &SigningKeys, user: &User, device: &Device) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = AccessClaims {
        iss: ISSUER.into(),
        typ: TYP_ACCESS.into(),
        sub: user.uuid.clone(),
        dev: device.uuid.clone(),
        stamp: user.security_stamp.clone(),
        iat: now,
        exp: now + CONFIG.access_token_ttl_secs,
    };
    keys.encode(&claims)
}

pub fn issue_send_file_token(keys: &SigningKeys, send_uuid: &str) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = SendFileClaims {
        iss: ISSUER.into(),
        typ: TYP_SEND_FILE.into(),
        sub: send_uuid.into(),
        iat: now,
        exp: now + SEND_FILE_TOKEN_SECS,
    };
    keys.encode(&claims)
}

/// Returns the Send id the download token was issued for.
pub fn verify_send_file_token(keys: &SigningKeys, token: &str) -> ApiResult<String> {
    let claims: SendFileClaims = keys.decode(token)?;
    if claims.typ != TYP_SEND_FILE {
        err!(Unauthorized, "invalid download token");
    }
    Ok(claims.sub)
}

/// The caller's IP (see [`client_ip`]); empty when unknown.
pub struct ClientIp(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(addr)| addr.ip());
        let ip = client_ip(peer, &parts.headers, CONFIG.ip_header.as_deref(), &CONFIG.trusted_proxies);
        Ok(ClientIp(ip.map(|ip| ip.to_string()).unwrap_or_default()))
    }
}

/// The address a request came from. Only a trusted reverse proxy may report the client in
/// `header`; for anyone else the socket address counts, so a client cannot choose its own
/// address (and rate-limit bucket) by sending the header itself.
///
/// Proxies append the address they received the request from (`X-Forwarded-For`) or replace
/// the value (`X-Real-IP`). The list is read from the right, skipping trusted proxies; the first
/// other address is the client. Entries left of it were supplied by the client and are ignored.
fn client_ip(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    header: Option<&str>,
    trusted: &TrustedProxies,
) -> Option<IpAddr> {
    let peer = peer?.to_canonical();
    let Some(name) = header else {
        return Some(peer);
    };
    let mut client = peer;
    if !trusted.contains(client) {
        return Some(client);
    }
    let values: Vec<&str> = headers.get_all(name).iter().filter_map(|v| v.to_str().ok()).collect();
    for entry in values.iter().rev().flat_map(|value| value.rsplit(',')) {
        let Some(ip) = parse_forwarded_ip(entry) else {
            break;
        };
        client = ip;
        if !trusted.contains(ip) {
            break;
        }
    }
    Some(client)
}

/// An authenticated user with a live device session.
pub struct Auth {
    pub user: User,
    pub device_uuid: String,
    pub device_name: String,
    pub ip: String,
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ClientIp(ip) = ClientIp::from_request_parts(parts, state).await?;
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| Error::Unauthorized("missing bearer token".into()))?
            .trim()
            .to_string();

        let claims: AccessClaims = state.signing.decode(&token)?;
        if claims.typ != TYP_ACCESS {
            err!(Unauthorized, "invalid token type");
        }

        let (user, device_name) = state
            .db
            .run(move |conn| {
                let user = User::find(conn, &claims.sub)?;
                let device = Device::find(conn, &claims.dev, &claims.sub)?;
                Ok((user.map(|u| (u, claims.stamp, claims.dev)), device.map(|d| d.name)))
            })
            .await?;

        let Some((user, stamp, device_uuid)) = user else {
            err!(Unauthorized, "account no longer exists");
        };
        let Some(device_name) = device_name.filter(|_| user.security_stamp == stamp) else {
            err!(Unauthorized, "session was revoked, please log in again");
        };
        if !user.enabled {
            err!(Forbidden, "account is disabled");
        }
        // Record the caller for the access log and metrics.
        if let Some(context) = parts.extensions.get::<Arc<RequestContext>>() {
            *context.user.lock().unwrap_or_else(|e| e.into_inner()) = Some(user.uuid.clone());
        }
        Ok(Auth {
            user,
            device_uuid,
            device_name,
            ip,
        })
    }
}

/// An authenticated owner or admin.
pub struct AdminAuth(pub Auth);

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let auth = Auth::from_request_parts(parts, state).await?;
        if !auth.user.is_admin() {
            err!(Forbidden, "administrator role required");
        }
        Ok(AdminAuth(auth))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_verify_only_with_the_signing_key() {
        let keys = SigningKeys::new(&[7u8; 32]);
        let token = issue_send_file_token(&keys, "send-1");
        assert_eq!(verify_send_file_token(&keys, &token).unwrap(), "send-1");
        assert!(verify_send_file_token(&SigningKeys::new(&[8u8; 32]), &token).is_err());
        assert!(verify_send_file_token(&keys, "not-a-token").is_err());
    }

    #[test]
    fn client_ip_trusts_the_header_from_proxies_only() {
        use axum::http::HeaderValue;
        let trusted = TrustedProxies::parse(None);
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let stranger: IpAddr = "203.0.113.5".parse().unwrap();
        let real: IpAddr = "198.51.100.7".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4, 198.51.100.7, 10.0.0.2"));
        assert_eq!(client_ip(Some(proxy), &headers, Some("x-forwarded-for"), &trusted), Some(real));
        assert_eq!(client_ip(Some(stranger), &headers, Some("x-forwarded-for"), &trusted), Some(stranger));
        assert_eq!(client_ip(Some(proxy), &headers, None, &trusted), Some(proxy));
        assert_eq!(
            client_ip(Some(stranger), &headers, Some("x-forwarded-for"), &TrustedProxies::Any),
            Some("1.2.3.4".parse().unwrap())
        );
    }
}

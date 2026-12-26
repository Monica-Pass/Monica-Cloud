//! Router-level integration tests. Every test gets its own database: a temporary SQLite file, or
//! a freshly created PostgreSQL database when `MONICA_TEST_DATABASE_URL` points at a server.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use data_encoding::BASE64;
use monica_cloud::{
    db::models::{Item, JobLock, RateLimit, Tombstone},
    ratelimit,
    util::{fmt_date, now},
};
use serde_json::{Value, json};
use tower::ServiceExt;
use util::{Api, KEY, PASSWORD_HASH};

mod util;

fn device(name: &str) -> Value {
    json!({ "identifier": name, "name": "Test device", "type": "cli" })
}

fn login(email: &str, auth_hash: &str) -> Value {
    json!({ "grantType": "password", "email": email, "authHash": auth_hash, "device": device("device-1") })
}

#[tokio::test]
async fn health_metrics_and_request_id() {
    let app = Api::new(10);
    let (status, body) = app.get_json("/alive", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");

    let (status, body) = app.get_json("/ready", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");

    let (status, headers, text) = app.get("/metrics", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers["content-type"].to_str().unwrap().starts_with("text/plain"));
    assert!(text.contains("monica_cloud_http_requests_total{method=\"GET\",route=\"/ready\",status=\"200\"} 1"));
    assert!(text.contains("monica_cloud_build_info{version="));

    let response = app
        .router
        .clone()
        .oneshot(Request::builder().uri("/alive").header("x-request-id", "client-trace-1").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()["x-request-id"], "client-trace-1");
    let generated = app.router.clone().oneshot(Request::get("/alive").body(Body::empty()).unwrap()).await.unwrap();
    assert!(!generated.headers()["x-request-id"].to_str().unwrap().is_empty());
}

#[tokio::test]
async fn register_login_refresh_logout() {
    let app = Api::new(100);
    let (status, body) = app
        .post_json(
            "/api/v1/accounts/register",
            json!({ "email": "Owner@Example.com", "name": "Owner", "authHash": PASSWORD_HASH, "kdf": 0, "kdfIterations": 600_000, "protectedUserKey": KEY }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["role"], "owner");

    let (status, body) = app.post_json("/api/v1/accounts/prelogin", json!({ "email": "owner@example.com" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["kdfIterations"], 600_000);
    // Unknown accounts get the defaults, so prelogin cannot enumerate users.
    let (_, unknown) = app.post_json("/api/v1/accounts/prelogin", json!({ "email": "ghost@example.com" })).await;
    assert_eq!(unknown, body);

    let (status, body) = app.post_json("/api/v1/auth/token", login("owner@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access = body["accessToken"].as_str().unwrap().to_string();
    let refresh = body["refreshToken"].as_str().unwrap().to_string();

    let (status, body) = app.get_json("/api/v1/sync", Some(&access)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["full"], true);
    assert_eq!(body["items"], json!([]));

    let (status, body) =
        app.post_json("/api/v1/auth/token", json!({ "grantType": "refresh_token", "refreshToken": refresh })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rotated = body["refreshToken"].as_str().unwrap().to_string();
    assert_ne!(rotated, refresh);

    let (status, body) =
        app.post_json("/api/v1/auth/token", json!({ "grantType": "refresh_token", "refreshToken": refresh })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a used refresh token must be rejected: {body}");

    let (status, _) = app.post_json("/api/v1/auth/logout", json!({})).token(&access).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = app.get_json("/api/v1/accounts/profile", Some(&access)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn login_rate_limit() {
    let app = Api::new(2);
    let attempt = login("nobody@example.com", PASSWORD_HASH);
    for _ in 0..2 {
        let (status, _) = app.post_json("/api/v1/auth/token", attempt.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, body) = app.post_json("/api/v1/auth/token", attempt).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "rate_limited");
}

#[tokio::test]
async fn items_sync_and_conflict() {
    let app = Api::new(100);
    let access = app.register_and_login("user@example.com").await;

    let (status, body) =
        app.post_json("/api/v1/items", json!({ "type": 1, "key": KEY, "data": KEY })).token(&access).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["id"].as_str().unwrap().to_string();
    let revision = body["revisionDate"].as_str().unwrap().to_string();

    let (status, body) = app.get_json("/api/v1/sync", Some(&access)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);

    // A stale update is rejected and carries the server's copy.
    let (status, body) = app
        .put_json(
            &format!("/api/v1/items/{id}"),
            json!({ "type": 1, "key": KEY, "data": KEY, "lastKnownRevisionDate": "2020-01-01T00:00:00Z" }),
        )
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["current"]["id"], id.as_str());

    let (status, body) = app
        .put_json(
            &format!("/api/v1/items/{id}"),
            json!({ "type": 1, "key": KEY, "data": KEY, "lastKnownRevisionDate": revision }),
        )
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let updated = body["revisionDate"].as_str().unwrap().to_string();

    let (_status, body) = app.get_json(&format!("/api/v1/sync?since={revision}"), Some(&access)).await;
    assert_eq!(body["full"], false);
    assert_eq!(body["items"][0]["id"], id.as_str());

    let (status, _) = app.delete(&format!("/api/v1/items/{id}"), Some(&access)).await;
    assert_eq!(status, StatusCode::OK);
    let (_status, body) = app.get_json(&format!("/api/v1/sync?since={updated}"), Some(&access)).await;
    assert_eq!(body["deleted"][0]["id"], id.as_str());
    let (status, _) = app.get_json(&format!("/api/v1/items/{id}"), Some(&access)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn attachment_round_trip() {
    let app = Api::new(100);
    let access = app.register_and_login("user@example.com").await;
    let (status, body) =
        app.post_json("/api/v1/items", json!({ "type": 1, "key": KEY, "data": KEY })).token(&access).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let item = body["id"].as_str().unwrap().to_string();

    let (status, body) = app
        .post_json(&format!("/api/v1/items/{item}/attachments"), json!({ "fileName": KEY, "key": KEY, "size": 36 }))
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let attachment = body["id"].as_str().unwrap().to_string();
    let content = [42u8; 36];

    // Pending attachments are not downloadable and do not appear in sync.
    let (status, _) = app.get_bytes(&format!("/api/v1/items/{item}/attachments/{attachment}"), Some(&access)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body) = app.get_json("/api/v1/sync", Some(&access)).await;
    assert_eq!(body["items"][0]["attachments"], json!([]));

    let (status, _) =
        app.put_raw(&format!("/api/v1/items/{item}/attachments/{attachment}"), content.to_vec(), Some(&access)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, bytes) = app.get_bytes(&format!("/api/v1/items/{item}/attachments/{attachment}"), Some(&access)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, content);
    let (_, body) = app.get_json("/api/v1/sync", Some(&access)).await;
    assert_eq!(body["items"][0]["attachments"][0]["id"], attachment.as_str());

    // An upload must match the size declared at registration.
    let (status, body) = app
        .post_json(&format!("/api/v1/items/{item}/attachments"), json!({ "fileName": KEY, "key": KEY, "size": 36 }))
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let second = body["id"].as_str().unwrap().to_string();
    let (status, _) =
        app.put_raw(&format!("/api/v1/items/{item}/attachments/{second}"), vec![1u8; 10], Some(&access)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = app.get_bytes(&format!("/api/v1/items/{item}/attachments/{second}"), Some(&access)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = app.delete(&format!("/api/v1/items/{item}"), Some(&access)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = app.get_bytes(&format!("/api/v1/items/{item}/attachments/{attachment}"), Some(&access)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn public_send_with_password_and_limit() {
    let app = Api::new(100);
    let access = app.register_and_login("user@example.com").await;
    let password_hash = BASE64.encode(&[9u8; 32]);
    let deletion_date = fmt_date(&(now() + chrono::Duration::days(30)));
    let send = json!({
        "type": 0,
        "key": KEY,
        "name": KEY,
        "notes": KEY,
        "text": KEY,
        "passwordHash": password_hash,
        "maxAccessCount": 1,
        "deletionDate": deletion_date,
    });
    let (status, body) = app.post_json("/api/v1/sends", send).token(&access).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access_id = body["accessId"].as_str().unwrap().to_string();

    let wrong = BASE64.encode(&[8u8; 32]);
    let (status, _) =
        app.post_json(&format!("/api/v1/public/sends/{access_id}"), json!({ "passwordHash": wrong })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = app.post_json(&format!("/api/v1/public/sends/{access_id}"), json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) =
        app.post_json(&format!("/api/v1/public/sends/{access_id}"), json!({ "passwordHash": password_hash })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], KEY);
    assert!(body.get("notes").is_none(), "owner notes stay private");
    let (status, _) =
        app.post_json(&format!("/api/v1/public/sends/{access_id}"), json!({ "passwordHash": password_hash })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the access limit must be enforced");
}

#[tokio::test]
async fn admin_endpoints_require_the_admin_role() {
    let app = Api::new(100);
    let owner = app.register_and_login("owner@example.com").await;
    let member = app.register_and_login("member@example.com").await;

    let (status, body) = app.get_json("/api/v1/admin/users", Some(&member)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = app.get_json("/api/v1/admin/users", Some(&owner)).await;
    assert_eq!(status, StatusCode::OK);
    let rows = body["data"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let member_id =
        rows.iter().find(|row| row["email"] == "member@example.com").unwrap()["id"].as_str().unwrap().to_string();

    let (status, _) =
        app.patch_json(&format!("/api/v1/admin/users/{member_id}"), json!({ "enabled": false })).token(&owner).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = app.get_json("/api/v1/accounts/profile", Some(&member)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An admin cannot force an owner to sign out.
    let (status, _) = app
        .patch_json(&format!("/api/v1/admin/users/{member_id}"), json!({ "enabled": true, "role": "admin" }))
        .token(&owner)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = app.post_json("/api/v1/auth/token", login("member@example.com", PASSWORD_HASH)).await;
    let admin = body["accessToken"].as_str().unwrap().to_string();
    let owner_id =
        rows.iter().find(|row| row["email"] == "owner@example.com").unwrap()["id"].as_str().unwrap().to_string();
    let (status, _) = app.post_json(&format!("/api/v1/admin/users/{owner_id}/deauth"), json!({})).token(&admin).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn maintenance_helpers() {
    let app = Api::new(100);
    let access = app.register_and_login("user@example.com").await;
    let (_, profile) = app.get_json("/api/v1/accounts/profile", Some(&access)).await;
    let user_id = profile["id"].as_str().unwrap().to_string();
    let (status, body) =
        app.post_json("/api/v1/items", json!({ "type": 1, "key": KEY, "data": KEY })).token(&access).await;
    assert_eq!(status, StatusCode::OK);
    let id = body["id"].as_str().unwrap().to_string();
    let cutoff_before_trash = now();
    let (status, _) = app.post_json(&format!("/api/v1/items/{id}/trash"), json!({})).token(&access).await;
    assert_eq!(status, StatusCode::OK);

    // Nothing is purged before the cutoff, everything after it.
    let (purged, _) = app.db.write(move |conn| Item::purge_trashed(conn, cutoff_before_trash)).await.unwrap();
    assert_eq!(purged, 0);
    let (purged, blobs) =
        app.db.write(|conn| Item::purge_trashed(conn, now() + chrono::Duration::seconds(1))).await.unwrap();
    assert_eq!(purged, 1);
    assert!(blobs.is_empty());
    let tombstones = app
        .db
        .read({
            let user_id = user_id.clone();
            move |conn| Tombstone::since(conn, &user_id, chrono::DateTime::UNIX_EPOCH.naive_utc())
        })
        .await
        .unwrap();
    assert_eq!(tombstones.len(), 1);

    let lease = now() + chrono::Duration::seconds(60);
    assert!(app.db.write(move |conn| JobLock::acquire(conn, "test", lease)).await.unwrap());
    assert!(!app.db.write(move |conn| JobLock::acquire(conn, "test", lease)).await.unwrap());
    assert!(
        !app.db
            .write(move |conn| JobLock::acquire(conn, "test", now() + chrono::Duration::seconds(120)))
            .await
            .unwrap()
    );
    // Once the holder's lease is in the past, another instance can take it.
    app.db
        .write(|conn| {
            use diesel::prelude::*;
            diesel::update(monica_cloud::db::schema::job_locks::table.find("test"))
                .set(monica_cloud::db::schema::job_locks::locked_until.eq(now() - chrono::Duration::seconds(1)))
                .execute(conn)?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(app.db.write(move |conn| JobLock::acquire(conn, "test", lease)).await.unwrap());

    let key = ratelimit::ip_key("login", "10.0.0.1");
    for _ in 0..2 {
        app.db
            .write({
                let key = key.clone();
                move |conn| ratelimit::check(conn, &key, 2)
            })
            .await
            .unwrap();
    }
    assert!(
        app.db
            .write({
                let key = key.clone();
                move |conn| ratelimit::check(conn, &key, 2)
            })
            .await
            .is_err()
    );
    // Once the window has passed the counter starts over.
    app.db
        .write({
            let key = key.clone();
            move |conn| RateLimit::reset(conn, &key, now() - chrono::Duration::seconds(120))
        })
        .await
        .unwrap();
    app.db
        .write({
            let key = key.clone();
            move |conn| ratelimit::check(conn, &key, 2)
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn email_verification_before_sign_in() {
    let app = Api::with_mailer(100);
    let mailbox = app.mailbox.clone().unwrap();
    let (status, body) = app
        .post_json(
            "/api/v1/accounts/register",
            json!({ "email": "new@example.com", "name": "New", "authHash": PASSWORD_HASH, "kdf": 0, "kdfIterations": 100_000, "protectedUserKey": KEY }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["emailVerificationRequired"], true);

    let (status, body) = app.post_json("/api/v1/auth/token", login("new@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "email_not_verified");

    let too_long = "a".repeat(255);
    let (status, body) = app.post_json("/api/v1/accounts/email/resend", json!({ "email": too_long })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let oversized = "a".repeat(2048);
    let (status, body) = app.post_json("/api/v1/accounts/email/resend", json!({ "email": oversized })).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");

    // A second request inside the resend pause is silently ignored, so real and unknown
    // addresses return the same response.
    let (status, _) = app.post_json("/api/v1/accounts/email/resend", json!({ "email": "new@example.com" })).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = app.post_json("/api/v1/accounts/email/resend", json!({ "email": "ghost@example.com" })).await;
    assert_eq!(status, StatusCode::OK);

    let sent = mailbox.wait_for(1).await;
    assert_eq!(mailbox.sent.lock().unwrap().len(), 1);
    assert_eq!(sent[0].subject, "Verify your email address for Monica Cloud");
    let token = sent[0].text.split("enter this token:\n\n").nth(1).unwrap().lines().next().unwrap().to_string();
    assert!(token.len() >= 40);

    let (status, _) = app.post_json("/api/v1/accounts/email/verify", json!({ "token": "bogus" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = app.post_json("/api/v1/accounts/email/verify", json!({ "token": token })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["email"], "new@example.com");

    let (status, body) = app.post_json("/api/v1/auth/token", login("new@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn sign_in_notice_for_new_devices_only() {
    let app = Api::with_mailer(100);
    let mailbox = app.mailbox.clone().unwrap();
    let (status, body) = app
        .post_json(
            "/api/v1/accounts/register",
            json!({ "email": "user@example.com", "name": "Test", "authHash": PASSWORD_HASH, "kdf": 0, "kdfIterations": 100_000, "protectedUserKey": KEY }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let verification = mailbox.wait_for(1).await;
    let token = verification[0].text.split("enter this token:\n\n").nth(1).unwrap().lines().next().unwrap();
    let (status, body) = app.post_json("/api/v1/accounts/email/verify", json!({ "token": token })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = app.post_json("/api/v1/auth/token", login("user@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Verification precedes the new-device notice.
    let sent = mailbox.wait_for(2).await;
    assert!(sent[1].subject.contains("New sign-in"), "{}", sent[1].subject);
    assert!(sent[1].text.contains("Device: Test device\n"));

    // The same device identifier again is not a new device.
    let (status, body) = app.post_json("/api/v1/auth/token", login("user@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(mailbox.sent.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn two_factor_login() {
    let app = Api::new(100);
    let access = app.register_and_login("user@example.com").await;
    let (status, body) = app
        .post_json("/api/v1/accounts/two-factor/setup", json!({ "account": "user@example.com" }))
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let encoded = body["secret"].as_str().unwrap().to_string();
    let secret = monica_cloud::totp::decode_secret(&encoded).unwrap();
    assert!(body["uri"].as_str().unwrap().starts_with("otpauth://totp/Monica%20Cloud:user%40example.com?secret="));
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let code = monica_cloud::totp::code(&secret, now);

    // The enrolment code must match the secret that is being enrolled.
    let (status, _) = app
        .post_json(
            "/api/v1/accounts/two-factor/enable",
            json!({ "authHash": PASSWORD_HASH, "secret": "JBSWY3DPEHPK3PXP", "code": code }),
        )
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = app
        .post_json(
            "/api/v1/accounts/two-factor/enable",
            json!({ "authHash": PASSWORD_HASH, "secret": encoded, "code": code }),
        )
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["twoFactorEnabled"], true);

    // A new device now needs an authenticator code in addition to the password.
    let mut attempt = login("user@example.com", PASSWORD_HASH);
    let (status, body) = app.post_json("/api/v1/auth/token", attempt.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "two_factor_required");
    assert_eq!(body["twoFactorProviders"], json!(["totp"]));
    attempt["twoFactorToken"] = json!(monica_cloud::totp::code(b"another secret", now));
    let (status, _) = app.post_json("/api/v1/auth/token", attempt.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    attempt["twoFactorToken"] = json!(code);
    let (status, _) = app.post_json("/api/v1/auth/token", attempt).await;
    assert_eq!(status, StatusCode::OK);

    // Disabling needs the master password and a valid code.
    let (status, _) = app
        .post_json(
            "/api/v1/accounts/two-factor/disable",
            json!({ "authHash": PASSWORD_HASH, "code": monica_cloud::totp::code(b"another secret", now) }),
        )
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = app
        .post_json("/api/v1/accounts/two-factor/disable", json!({ "authHash": PASSWORD_HASH, "code": code }))
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["twoFactorEnabled"], false);
    let (status, _) = app.post_json("/api/v1/auth/token", login("user@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn argon2id_kdf_round_trip() {
    let app = Api::new(100);
    let (status, body) = app
        .post_json(
            "/api/v1/accounts/register",
            json!({ "email": "argon@example.com", "name": "Argon", "authHash": PASSWORD_HASH, "kdf": 1, "kdfIterations": 3, "kdfMemoryKib": 65_536, "kdfParallelism": 4, "protectedUserKey": KEY }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = app.post_json("/api/v1/accounts/prelogin", json!({ "email": "argon@example.com" })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "kdf": 1, "kdfIterations": 3, "kdfMemoryKib": 65_536, "kdfParallelism": 4 }));

    // Parameters outside the accepted ranges are rejected.
    let (status, _) = app
        .post_json(
            "/api/v1/accounts/register",
            json!({ "email": "weak@example.com", "authHash": PASSWORD_HASH, "kdf": 1, "kdfIterations": 3, "kdfMemoryKib": 1024, "protectedUserKey": KEY }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A password change can switch the key derivation.
    let (status, body) = app.post_json("/api/v1/auth/token", login("argon@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access = body["accessToken"].as_str().unwrap().to_string();
    let (status, body) = app
        .post_json(
            "/api/v1/accounts/password",
            json!({ "authHash": PASSWORD_HASH, "newAuthHash": PASSWORD_HASH, "newProtectedUserKey": KEY, "kdf": 0, "kdfIterations": 100_000 }),
        )
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = app.post_json("/api/v1/accounts/prelogin", json!({ "email": "argon@example.com" })).await;
    assert_eq!(body, json!({ "kdf": 0, "kdfIterations": 100_000, "kdfMemoryKib": null, "kdfParallelism": null }));
}

#[tokio::test]
async fn change_email() {
    let app = Api::new(100);
    let access = app.register_and_login("old@example.com").await;
    let request = json!({ "authHash": PASSWORD_HASH, "newEmail": "New@Example.com", "newAuthHash": PASSWORD_HASH, "newProtectedUserKey": KEY });
    let (status, _) = app
        .post_json("/api/v1/accounts/email", json!({ "authHash": "not-the-hash", "newEmail": "new@example.com", "newAuthHash": PASSWORD_HASH, "newProtectedUserKey": KEY }))
        .token(&access)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = app.post_json("/api/v1/accounts/email", request).token(&access).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["email"], "new@example.com");

    // Every other session was revoked and only the new address signs in.
    let (status, _) = app.get_json("/api/v1/accounts/profile", Some(&access)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = app.post_json("/api/v1/auth/token", login("old@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = app.post_json("/api/v1/auth/token", login("new@example.com", PASSWORD_HASH)).await;
    assert_eq!(status, StatusCode::OK);
}

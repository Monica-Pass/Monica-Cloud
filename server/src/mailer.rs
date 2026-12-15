//! Transactional email: address verification and sign-in notices. Email is sent in the
//! background; a delivery failure is logged and never fails the request that caused it.

use std::{future::Future, pin::Pin, sync::Arc};

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, MultiPart, SinglePart},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
    },
};

use crate::{
    CONFIG,
    config::{SmtpConfig, SmtpSecurity},
    error::Error,
};

/// One outgoing email, as plain text and HTML.
#[derive(Debug, Clone)]
pub struct OutgoingEmail {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Delivers email. Tests install a recorder instead of a real SMTP client.
pub trait Mailer: Send + Sync {
    fn send(&self, email: &OutgoingEmail) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + '_>>;
}

/// SMTP client built from the `SMTP_*` settings.
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    pub fn new(config: &SmtpConfig) -> Result<Self, Error> {
        let tls_parameters =
            || TlsParameters::new(config.host.clone()).map_err(|e| Error::Internal(format!("smtp TLS settings: {e}")));
        let builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host).port(config.port);
        let builder = match config.security {
            SmtpSecurity::None => builder.tls(Tls::None),
            SmtpSecurity::StartTls => builder.tls(Tls::Opportunistic(tls_parameters()?)),
            SmtpSecurity::Tls => builder.tls(Tls::Required(tls_parameters()?)),
        };
        let builder = match config.username.is_empty() {
            true => builder,
            false => builder.credentials(Credentials::new(config.username.clone(), config.password.clone())),
        };
        let from: Mailbox = config
            .from
            .parse()
            .map_err(|_| Error::Internal(format!("SMTP_FROM {:?} is not a valid address", config.from)))?;
        Ok(Self {
            transport: builder.build(),
            from,
        })
    }
}

impl Mailer for SmtpMailer {
    fn send(&self, email: &OutgoingEmail) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + '_>> {
        let to: Mailbox = match email.to.parse() {
            Ok(to) => to,
            Err(_) => return Box::pin(async { Err(Error::Internal("invalid recipient address".into())) }),
        };
        let message = match Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(&email.subject)
            .multipart(
                MultiPart::alternative()
                    .singlepart(SinglePart::plain(email.text.clone()))
                    .singlepart(SinglePart::html(email.html.clone())),
            ) {
            Ok(message) => message,
            Err(e) => return Box::pin(async move { Err(Error::Internal(format!("email: {e}"))) }),
        };
        Box::pin(async move {
            self.transport.send(message).await.map(|_| ()).map_err(|e| Error::Internal(format!("smtp: {e}")))
        })
    }
}

/// Sends `email` in the background when a mailer is configured; does nothing otherwise.
pub fn spawn(mailer: Option<Arc<dyn Mailer>>, email: OutgoingEmail) {
    let Some(mailer) = mailer else {
        return;
    };
    tokio::spawn(async move {
        if let Err(e) = mailer.send(&email).await {
            tracing::warn!("could not send email to {}: {e}", email.to);
        }
    });
}

/// Whether accounts must verify their address before the first sign-in.
pub fn verification_required(mailer: Option<Arc<dyn Mailer>>) -> bool {
    mailer.is_some() && crate::config::RuntimeSettings::current().require_email_verification
}

/// Where the user opens a verification link: the WebUI route for pasting a token.
fn verification_url(token: &str) -> String {
    if CONFIG.domain.is_empty() {
        format!("/#/verify-email?token={token}")
    } else {
        format!("{}/#/verify-email?token={token}", CONFIG.domain)
    }
}

pub fn verification(to: &str, token: &str, expires_hours: i64) -> OutgoingEmail {
    let url = verification_url(token);
    let link = if CONFIG.domain.is_empty() {
        String::new()
    } else {
        format!("<p><a href=\"{url}\">Verify email address</a></p>")
    };
    OutgoingEmail {
        to: to.into(),
        subject: "Verify your email address for Monica Cloud".into(),
        text: format!(
            "Welcome to Monica Cloud.\n\nOpen the link below to verify this email address. It expires in {expires_hours} hours.\n\n{url}\n\nIf the link does not work, open Monica Cloud, choose \"Verify email\" and enter this token:\n\n{token}\n\nYou did not create an account? Ignore this email; nothing will happen."
        ),
        html: format!(
            "<p>Welcome to Monica Cloud.</p>{link}<p>The link expires in {expires_hours} hours. If it does not work, open Monica Cloud, choose \"Verify email\" and enter this token:</p><p><code>{token}</code></p><p>You did not create an account? Ignore this email; nothing will happen.</p>"
        ),
    }
}

pub fn new_sign_in(to: &str, device: &str, ip: &str, time: &str) -> OutgoingEmail {
    let device = html_escape(device);
    OutgoingEmail {
        to: to.into(),
        subject: "New sign-in to your Monica Cloud account".into(),
        text: format!(
            "A new device signed in to your Monica Cloud account.\n\nDevice: {device}\nIP address: {ip}\nTime: {time}\n\nThis was you: everything is in order. It was not you: change your master password and revoke unknown devices under Settings → Devices."
        ),
        html: format!(
            "<p>A new device signed in to your Monica Cloud account.</p><p>Device: {device}<br>IP address: {ip}<br>Time: {time}</p><p>This was you: everything is in order. It was not you: change your master password and revoke unknown devices under Settings → Devices.</p>"
        ),
    }
}

pub fn email_changed(to: &str, new_email: &str, time: &str) -> OutgoingEmail {
    let old_html = html_escape(to);
    let new_html = html_escape(new_email);
    let time_html = html_escape(time);
    OutgoingEmail {
        to: to.into(),
        subject: "The sign-in email of your Monica Cloud account changed".into(),
        text: format!(
            "The sign-in email of your Monica Cloud account was changed from {to} to {new_email} at {time}.\n\nYou did not do this? Sign in with the old address if it still works, or ask the server administrator for help."
        ),
        html: format!(
            "<p>The sign-in email of your Monica Cloud account was changed from {old_html} to {new_html} at {time_html}.</p><p>You did not do this? Sign in with the old address if it still works, or ask the server administrator for help.</p>"
        ),
    }
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

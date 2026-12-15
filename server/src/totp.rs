//! Authenticator-app codes: HMAC-SHA1, 30-second steps, 6 digits (RFC 6238).

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

pub const STEP_SECS: u64 = 30;
pub const DIGITS: u32 = 6;
/// Accepted clock drift in either direction, in steps.
const SKEW: u64 = 1;

/// A fresh 160-bit secret, the length of most authenticator apps' defaults.
pub fn new_secret() -> Vec<u8> {
    crate::crypto::random_bytes::<20>().to_vec()
}

/// Base32 without padding, the encoding authenticator apps show and scan.
pub fn encode_secret(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

pub fn decode_secret(encoded: &str) -> Option<Vec<u8>> {
    let normalized = encoded.trim().replace([' ', '-'], "").to_ascii_uppercase();
    BASE32_NOPAD.decode(normalized.as_bytes()).ok()
}

/// The code for `time` (seconds since the Unix epoch).
pub fn code(secret: &[u8], time: u64) -> String {
    let counter = time / STEP_SECS;
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary =
        u32::from_be_bytes([digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]])
            % 10u32.pow(DIGITS);
    format!("{binary:06}")
}

/// Whether `token` is a valid code around `time`; one step of clock drift is allowed either way.
pub fn verify(secret: &[u8], token: &str, time: u64) -> bool {
    let token = token.trim();
    if token.len() != DIGITS as usize || !token.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let current = time / STEP_SECS;
    (current.saturating_sub(SKEW)..=current + SKEW)
        .any(|counter| bool::from(code(secret, counter * STEP_SECS).as_bytes().ct_eq(token.as_bytes())))
}

/// `otpauth://` URI for authenticator apps to scan.
pub fn otpauth_uri(secret: &[u8], account: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        percent_encode(issuer),
        percent_encode(account),
        encode_secret(secret),
        percent_encode(issuer)
    )
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn matches_rfc_6238_appendix_b() {
        assert_eq!(code(SECRET, 59), "287082");
        assert_eq!(code(SECRET, 1_111_111_109), "081804");
        assert_eq!(code(SECRET, 2_000_000_000), "659849");
    }

    #[test]
    fn verification_allows_one_step_of_drift() {
        let now = 1_700_000_000;
        assert!(verify(SECRET, &code(SECRET, now), now));
        assert!(verify(SECRET, &code(SECRET, now - STEP_SECS), now));
        assert!(!verify(SECRET, &code(SECRET, now - 5 * STEP_SECS), now));
        assert!(!verify(SECRET, "000000", now));
        assert!(!verify(SECRET, "28708", now));
    }

    #[test]
    fn secret_round_trip_and_uri() {
        let secret = new_secret();
        let encoded = encode_secret(&secret);
        assert_eq!(decode_secret(&encoded).unwrap(), secret);
        assert_eq!(decode_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap().len(), 20);
        let uri = otpauth_uri(&secret, "me@example.com", "Monica Cloud");
        assert!(uri.starts_with("otpauth://totp/Monica%20Cloud:me%40example.com?secret="));
        assert!(uri.contains("&issuer=Monica%20Cloud&algorithm=SHA1&digits=6&period=30"));
    }
}

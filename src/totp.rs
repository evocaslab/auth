//! TOTP (RFC 6238): 6 digits, 30 s, SHA-1 (what every authenticator app handles), one step of skew.
//!
//! [`Secret::check`] returns the matching step; refusing a step at or below the last accepted one is
//! replay protection, and [`Secret::check_after`] does it given the stored value. Persist the new
//! step with one conditional `UPDATE` so a concurrent duplicate loses. Encrypt the secret at rest with
//! a key kept outside the database.

use sha1::Sha1;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};
use crate::hmac::hmac;

/// Step length in seconds.
pub const STEP_SECONDS: u64 = 30;
/// Code length.
pub const DIGITS: usize = 6;
/// Steps accepted each side of "now".
pub const SKEW: u64 = 1;
/// Secret length in bytes (160 bits, the RFC 4226 recommendation).
pub const SECRET_LEN: usize = 20;

/// A raw TOTP secret; zeroized on drop. `Debug` hides it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret(Vec<u8>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Secret {
    /// A fresh random secret.
    #[must_use]
    pub fn generate() -> Self {
        Self(crate::random::bytes::<SECRET_LEN>().to_vec())
    }

    /// Wrap stored bytes (after decryption).
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The raw bytes (to encrypt).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encrypt the secret for storage under `key`'s subkey for `label`, bound to `owner` (the user id
    /// bytes), so a sealed seed copied to another user's row does not open. Store the result as is.
    #[must_use]
    pub fn seal(&self, key: &crate::secret::Key, label: &str, owner: &[u8]) -> Vec<u8> {
        key.encrypt(label, &self.0, owner)
    }

    /// Open what [`Secret::seal`] stored, with the same `label` and `owner`.
    ///
    /// # Errors
    /// [`Error::Decrypt`]: another key, label or owner, or the stored bytes were changed.
    pub fn open(
        key: &crate::secret::Key,
        label: &str,
        sealed: &[u8],
        owner: &[u8],
    ) -> Result<Self> {
        key.decrypt(label, sealed, owner).map(Self)
    }

    /// Base32 (RFC 4648, no padding) for manual entry in an authenticator app.
    #[must_use]
    pub fn to_base32(&self) -> String {
        base32(&self.0)
    }

    /// The code for the step containing `at_unix` (seconds since the epoch).
    #[must_use]
    pub fn code_at(&self, at_unix: u64) -> String {
        code_for_step(&self.0, at_unix / STEP_SECONDS)
    }

    /// The step whose code matches `code`, if valid within the skew window around `at_unix`.
    ///
    /// Whitespace and dashes in `code` are ignored; any other character refuses it
    /// ([`looks_like_code`]). All steps of the window are compared in constant time. Replay
    /// protection is the caller's job, see [`Secret::check_after`].
    #[must_use]
    pub fn check(&self, code: &str, at_unix: u64) -> Option<u64> {
        if !looks_like_code(code) {
            return None;
        }
        let typed = normalize_code(code);
        let now_step = at_unix / STEP_SECONDS;
        let mut found = None;
        for step in now_step.saturating_sub(SKEW)..=now_step + SKEW {
            let expected = code_for_step(&self.0, step);
            if crate::constant_time_eq(expected.as_bytes(), typed.as_bytes()) {
                found = Some(step);
            }
        }
        found
    }

    /// Like [`Secret::check`], but a step at or below `last_accepted` is refused (a code is accepted
    /// once).
    #[must_use]
    pub fn check_after(&self, code: &str, at_unix: u64, last_accepted: Option<u64>) -> Option<u64> {
        self.check(code, at_unix)
            .filter(|step| last_accepted.is_none_or(|last| *step > last))
    }

    /// The `otpauth://` URL an authenticator app scans.
    ///
    /// # Errors
    /// [`Error::Label`]: `issuer` or `account` is empty or contains a colon.
    pub fn otpauth_url(&self, issuer: &str, account: &str) -> Result<String> {
        for label in [issuer, account] {
            if label.is_empty() {
                return Err(Error::Label("empty"));
            }
            if label.contains(':') {
                return Err(Error::Label("contains a colon"));
            }
        }
        let (issuer, account) = (percent_encode(issuer), percent_encode(account));
        Ok(format!(
            "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
            self.to_base32()
        ))
    }
}

/// HOTP (RFC 4226) of the step counter, `DIGITS` digits, zero-padded.
fn code_for_step(secret: &[u8], step: u64) -> String {
    let mac = hmac::<Sha1>(secret, &step.to_be_bytes());
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    let truncated = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);
    format!("{:06}", truncated % 1_000_000)
}

/// Keep the digits only (people type spaces).
#[must_use]
pub fn normalize_code(code: &str) -> String {
    code.chars().filter(char::is_ascii_digit).collect()
}

/// Whether what the user typed in one "code" field is an authenticator code: exactly [`DIGITS`]
/// digits once whitespace and dashes are dropped. Anything else is tried as a recovery code
/// ([`crate::recovery::matches`]), so one field serves both.
#[must_use]
pub fn looks_like_code(typed: &str) -> bool {
    let mut digits = 0_usize;
    for c in typed.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        if !c.is_ascii_digit() {
            return false;
        }
        digits += 1;
    }
    digits == DIGITS
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                ALPHABET[usize::try_from((buffer >> bits) & 31).unwrap_or(0)],
            ));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(
            ALPHABET[usize::try_from((buffer << (5 - bits)) & 31).unwrap_or(0)],
        ));
    }
    out
}

fn percent_encode(text: &str) -> String {
    use std::fmt::Write as _;
    text.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _infallible = write!(out, "%{b:02X}");
        }
        out
    })
}

/// Render a QR code as SVG: dark modules on white with a four-module quiet zone, one path.
///
/// # Errors
/// [`Error::Qr`]: the text is too long for a QR code.
#[cfg(feature = "qr")]
pub fn qr_svg(text: &str) -> Result<String> {
    use qrcodegen::{QrCode, QrCodeEcc};
    use std::fmt::Write as _;
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|_| Error::Qr)?;
    let size = qr.size();
    let quiet = 4;
    let full = size + 2 * quiet;
    let mut path = String::new();
    for y in 0..size {
        for x in 0..size {
            if qr.get_module(x, y) {
                let _infallible = write!(path, "M{},{}h1v1h-1z", x + quiet, y + quiet);
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {full} {full}\" shape-rendering=\"crispEdges\">\
         <rect width=\"{full}\" height=\"{full}\" fill=\"#fff\"/><path d=\"{path}\" fill=\"#000\"/></svg>"
    ))
}

/// Render a QR code as text for a dark terminal: two module rows per line with `▀ ▄ █`.
///
/// # Errors
/// [`Error::Qr`]: the text is too long for a QR code.
#[cfg(feature = "qr")]
pub fn qr_text(text: &str) -> Result<String> {
    use qrcodegen::{QrCode, QrCodeEcc};
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|_| Error::Qr)?;
    let size = qr.size();
    let quiet = 2;
    let dark = |x: i32, y: i32| x >= 0 && y >= 0 && x < size && y < size && qr.get_module(x, y);
    let mut out = String::new();
    let mut y = -quiet;
    while y < size + quiet {
        for x in -quiet..size + quiet {
            out.push(match (dark(x, y), dark(x, y + 1)) {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            });
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(b"fooba"), "MZXW6YTB");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b""), "");
    }

    #[test]
    fn code_shape_tells_authenticator_codes_from_recovery_codes() {
        for yes in ["123456", "123 456", "123-456", " 1 2 3 4 5 6 "] {
            assert!(looks_like_code(yes), "{yes:?}");
        }
        for no in ["12345", "1234567", "abcde-fghij", "12345a", "", "١٢٣٤٥٦"] {
            assert!(!looks_like_code(no), "{no:?}");
        }
    }

    #[test]
    fn a_code_among_other_characters_is_not_a_code() {
        let secret = Secret::generate();
        let code = secret.code_at(90_000);
        let (head, tail) = code.split_at(3);
        for typed in [
            format!("{head} {tail}"),
            format!("{head}-{tail}"),
            format!(" {code}\n"),
        ] {
            assert!(secret.check(&typed, 90_000).is_some(), "{typed:?}");
        }
        for junk in [
            format!("{head}x{tail}"),
            format!("code: {code}"),
            format!("{code}."),
            format!("{code}\0"),
        ] {
            assert!(secret.check(&junk, 90_000).is_none(), "{junk:?}");
        }
    }

    #[test]
    fn a_sealed_secret_opens_only_for_its_owner_and_label() {
        let key = crate::secret::Key::from_bytes([7_u8; crate::secret::KEY_LEN]);
        let secret = Secret::generate();
        let sealed = secret.seal(&key, "app:totp-seed:v1", b"user-1");
        let opened = Secret::open(&key, "app:totp-seed:v1", &sealed, b"user-1").unwrap();
        assert_eq!(opened.as_bytes(), secret.as_bytes());
        assert!(Secret::open(&key, "app:totp-seed:v1", &sealed, b"user-2").is_err());
        assert!(Secret::open(&key, "app:other:v1", &sealed, b"user-1").is_err());
        let other = crate::secret::Key::from_bytes([8_u8; crate::secret::KEY_LEN]);
        assert!(Secret::open(&other, "app:totp-seed:v1", &sealed, b"user-1").is_err());
    }
}

//! Recovery codes: ten single-use codes shown once, stored as keyed HMAC digests.
//!
//! A code has about 50 bits, so a plain hash of it is brute-forceable from a stolen database; the
//! digest is an HMAC-SHA-256 under a key that lives outside the database. Spending a code is the
//! caller's single conditional `UPDATE` (`... WHERE user_id = ? AND digest = ? AND used_at IS NULL`).
//! The digest is not bound to a user: without `user_id` one account's code passes another's prompt.

use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::hmac::hmac;

/// How many codes a set has.
pub const CODE_COUNT: usize = 10;

/// Symbols of a code: no look-alikes (no 0/o, 1/l/i), 31 of them.
const ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";

/// Symbols per code (two groups of five).
const SYMBOLS: usize = 10;

/// Random bytes below this are used as they are (`248 = 8 * 31`), the rest are redrawn, so every
/// symbol is equally likely (a plain `byte % 31` favours the first eight).
const ACCEPT_BELOW: u8 = 248;

/// A set of freshly generated codes in the form the user sees: `xxxxx-xxxxx` (about 50 bits each).
/// Zeroized on drop; `Debug` hides the codes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Codes(Vec<String>);

impl std::fmt::Debug for Codes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Codes({} codes)", self.0.len())
    }
}

impl Codes {
    /// Generate [`CODE_COUNT`] codes.
    #[must_use]
    pub fn generate() -> Self {
        Self(
            std::iter::repeat_with(generate_one)
                .take(CODE_COUNT)
                .collect(),
        )
    }

    /// The codes, to show once.
    #[must_use]
    pub fn codes(&self) -> &[String] {
        &self.0
    }
}

fn generate_one() -> String {
    let mut code = String::with_capacity(SYMBOLS + 1);
    let mut count = 0;
    while count < SYMBOLS {
        for byte in crate::random::bytes::<16>() {
            if byte < ACCEPT_BELOW && count < SYMBOLS {
                if count == SYMBOLS / 2 {
                    code.push('-');
                }
                code.push(char::from(ALPHABET[usize::from(byte % 31)]));
                count += 1;
            }
        }
    }
    code
}

/// Canonical form for digesting: lower-case, letters and digits only (dashes and spaces dropped).
#[must_use]
pub fn normalize(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The digest to store for a code: HMAC-SHA-256 of its [`normalize`]d form under `key` (use a key of
/// at least 32 random bytes, kept apart from the database and its backups).
#[must_use]
pub fn digest(key: &[u8], code: &str) -> Vec<u8> {
    hmac::<Sha256>(key, normalize(code).as_bytes())
}

/// Whether `code` matches a stored digest, in constant time.
#[must_use]
pub fn matches(key: &[u8], code: &str, stored: &[u8]) -> bool {
    crate::constant_time_eq(&digest(key, code), stored)
}

/// [`digest`] under the master key's subkey for `label` ([`crate::secret::Key::subkey`]): one master
/// key serves the TOTP seeds and the recovery codes without the app handling raw key bytes.
#[must_use]
pub fn digest_under(key: &crate::secret::Key, label: &str, code: &str) -> Vec<u8> {
    digest(key.subkey(label).as_bytes(), code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_is_lenient() {
        assert_eq!(normalize("ABCDE-fghjk"), "abcdefghjk");
        assert_eq!(normalize(" abcde fghjk "), "abcdefghjk");
    }

    #[test]
    fn typed_forms_share_a_digest() {
        let key = [7_u8; 32];
        assert_eq!(digest(&key, "abcde-fghjk"), digest(&key, " ABCDE fghjk"));
    }

    #[test]
    fn digest_under_is_the_digest_with_the_labelled_subkey() {
        let key = crate::secret::Key::from_bytes([7_u8; crate::secret::KEY_LEN]);
        let sub = key.subkey("app:recovery-code:v1");
        assert_eq!(
            digest_under(&key, "app:recovery-code:v1", "abcde-fghjk"),
            digest(sub.as_bytes(), "abcde-fghjk")
        );
        assert_ne!(
            digest_under(&key, "app:recovery-code:v1", "abcde-fghjk"),
            digest_under(&key, "app:other:v1", "abcde-fghjk")
        );
    }
}

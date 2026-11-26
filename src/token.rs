//! Opaque tokens (session cookie, one-time link, pending login) and the digests stored instead.
//!
//! A token is 32 random bytes (256 bits, OWASP's floor is 64) as 64 lower-case hex characters. Only
//! its SHA-256 digest is stored or used as a map key, so a leaked database or memory dump gives no
//! usable token. Input from a client goes through [`digest_of_received`], so a value that cannot be
//! ours never reaches a lookup.

use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Random bytes in a token (256 bits).
pub const TOKEN_BYTES: usize = 32;

/// Characters of a token's text form.
pub const TOKEN_LEN: usize = TOKEN_BYTES * 2;

/// A fresh token; zeroized on drop. `Debug` hides it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Token(String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    /// A new token from the OS random source.
    #[must_use]
    pub fn generate() -> Self {
        Self(crate::random::hex(&crate::random::bytes::<TOKEN_BYTES>()))
    }

    /// Parse a client-supplied value: exactly 64 lower-case hex characters, else `None`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        well_formed(value).then(|| Self(value.to_owned()))
    }

    /// The text to hand to the client (cookie value, link fragment).
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// SHA-256 of the token: what the database keeps.
    #[must_use]
    pub fn digest(&self) -> Vec<u8> {
        digest(&self.0)
    }
}

/// SHA-256 of a token text.
#[must_use]
pub fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The digest of a token received from a client, or `None` when it cannot be one of ours (wrong
/// length, upper case, other characters): such a value never reaches the database.
#[must_use]
pub fn digest_of_received(received: &str) -> Option<Vec<u8>> {
    well_formed(received).then(|| digest(received))
}

fn well_formed(value: &str) -> bool {
    value.len() == TOKEN_LEN
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_matches_sha256_vector() {
        // SHA-256("abc")
        assert_eq!(
            crate::random::hex(&digest("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parse_round_trips() {
        let t = Token::generate();
        let parsed = Token::parse(t.expose()).expect("own token parses");
        assert_eq!(parsed.digest(), t.digest());
    }
}

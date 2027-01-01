//! Argon2id password hashing and the password policy.
//!
//! [`Params::default`] is OWASP's floor (19 MiB, 2 iterations, 1 lane); benchmark on the target host
//! and raise it, and every login whose stored hash differs ([`Hasher::needs_rehash`]) gets rehashed.
//! A password never goes through a fast hash first and is never truncated.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher as _, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params as ArgonParams, Version};

use crate::error::{Error, Result};

/// Argon2id parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Iterations (time cost).
    pub iterations: u32,
    /// Lanes (parallelism).
    pub parallelism: u32,
}

impl Default for Params {
    /// OWASP's floor for Argon2id: 19 MiB, 2 iterations, 1 lane.
    fn default() -> Self {
        Self {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl Params {
    /// The cheapest profile the algorithm allows: tests only.
    #[must_use]
    pub const fn cheap() -> Self {
        Self {
            memory_kib: ArgonParams::MIN_M_COST,
            iterations: ArgonParams::MIN_T_COST,
            parallelism: ArgonParams::MIN_P_COST,
        }
    }

    fn to_argon(self) -> Result<ArgonParams> {
        ArgonParams::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map_err(|e| Error::Hash(e.to_string()))
    }
}

/// Hashes and verifies passwords; one per service.
#[derive(Clone)]
pub struct Hasher {
    argon2: Argon2<'static>,
    params: Params,
    /// A hash of a random password, verified for unknown users so response time does not reveal
    /// whether the account exists.
    dummy_hash: String,
}

impl std::fmt::Debug for Hasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hasher")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl Hasher {
    /// A hasher with these parameters.
    ///
    /// # Errors
    /// [`Error::Hash`]: the parameters are outside what Argon2 accepts.
    pub fn new(params: Params) -> Result<Self> {
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.to_argon()?);
        let dummy_hash = argon2
            .hash_password(&crate::random::bytes::<32>())
            .map_err(|e| Error::Hash(e.to_string()))?
            .to_string();
        Ok(Self {
            argon2,
            params,
            dummy_hash,
        })
    }

    /// The parameters in use.
    #[must_use]
    pub fn params(&self) -> Params {
        self.params
    }

    /// Hash a password into a PHC string with a fresh random salt.
    ///
    /// # Errors
    /// [`Error::PasswordPolicy`]: longer than [`MAX_PASSWORD_LEN`] characters. [`Error::Hash`]: the
    /// hasher rejects the input (not expected for normal passwords).
    pub fn hash(&self, password: &str) -> Result<String> {
        if is_over_long(password) {
            return Err(Error::PasswordPolicy(TOO_LONG));
        }
        Ok(self
            .argon2
            .hash_password(password.as_bytes())
            .map_err(|e| Error::Hash(e.to_string()))?
            .to_string())
    }

    /// Verify a password against a PHC string (any Argon2 parameters it records). A malformed hash
    /// counts as a mismatch, and so does a password longer than [`MAX_PASSWORD_LEN`] characters,
    /// without any Argon2 work (the answer depends only on the input, not on the account).
    #[must_use]
    pub fn verify(&self, password: &str, phc: &str) -> bool {
        !is_over_long(password)
            && PasswordHash::new(phc).is_ok_and(|parsed| {
                self.argon2
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
    }

    /// Burn one verification against a dummy hash: call it for an unknown or locked account so the
    /// response takes as long as for a known one.
    ///
    /// The dummy hash uses the current parameters. After they change, a stored hash made with the old
    /// ones takes another time than this until it is rehashed ([`Hasher::needs_rehash`]), so during
    /// that window timing can tell such an account from an unknown one.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the work is the point; a match against the dummy hash means nothing"
    )]
    pub fn burn(&self) {
        let _ = self.verify("", &self.dummy_hash);
    }

    /// [`Hasher::verify`] that does the Argon2 work for a stored value that is no Argon2 hash too (a
    /// "disabled" marker, a legacy format), so such an account does not answer faster than others.
    pub(crate) fn verify_or_burn(&self, password: &str, phc: &str) -> bool {
        let argon = PasswordHash::new(phc).is_ok_and(|parsed| {
            Algorithm::try_from(parsed.algorithm.as_str()).is_ok()
                && ArgonParams::try_from(&parsed).is_ok()
                && parsed.salt.is_some()
                && parsed.hash.is_some()
        });
        if argon {
            return self.verify(password, phc);
        }
        self.burn();
        false
    }

    /// Whether a stored hash was made with other parameters or another algorithm than the current
    /// ones: rehash after a successful login.
    #[must_use]
    pub fn needs_rehash(&self, phc: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(phc) else {
            return true;
        };
        let Ok(stored) = ArgonParams::try_from(&parsed) else {
            return true;
        };
        parsed.algorithm != Algorithm::Argon2id.ident()
            || stored.m_cost() != self.params.memory_kib
            || stored.t_cost() != self.params.iterations
            || stored.p_cost() != self.params.parallelism
    }
}

/// Longest password accepted: Argon2 takes more, this bounds the work per attempt. Longer input is
/// refused, never truncated.
pub const MAX_PASSWORD_LEN: usize = 256;

/// The refusal of a password over [`MAX_PASSWORD_LEN`].
const TOO_LONG: &str = "at most 256 characters";

fn is_over_long(password: &str) -> bool {
    password.chars().nth(MAX_PASSWORD_LEN).is_some()
}

/// A few very common passwords, not a breach list: the breached-password check is [`pwned`], whose HTTP
/// call is the application's job.
const COMMON_PASSWORDS: &[&str] = &[
    "password",
    "password1",
    "password123",
    "123456789012",
    "qwertyuiop12",
    "letmeinletmein",
    "correcthorsebatterystaple",
    "administrator",
];

/// Rules for a new password: length, not a common one, not containing the account name. No
/// composition rules and no expiry (NIST SP 800-63B-4); any character is allowed, spaces and Unicode
/// included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Minimum length in characters.
    pub min_len: usize,
}

impl Default for Policy {
    /// 12 characters: the default when two-factor is mandatory.
    fn default() -> Self {
        Self { min_len: 12 }
    }
}

impl Policy {
    /// 15 characters: the minimum for an app where the password is the only factor.
    #[must_use]
    pub const fn password_only() -> Self {
        Self { min_len: 15 }
    }

    /// Check a new password against the rules.
    ///
    /// # Errors
    /// [`Error::PasswordPolicy`] with the rule that failed, fit to show the user.
    pub fn check(self, password: &str, username: &str) -> Result<()> {
        let len = password.chars().count();
        if len < self.min_len {
            // The error text is static, so only the usual minimums are named.
            return Err(Error::PasswordPolicy(match self.min_len {
                8 => "at least 8 characters",
                10 => "at least 10 characters",
                12 => "at least 12 characters",
                14 => "at least 14 characters",
                15 => "at least 15 characters",
                16 => "at least 16 characters",
                _ => "shorter than the minimum length",
            }));
        }
        if len > MAX_PASSWORD_LEN {
            return Err(Error::PasswordPolicy(TOO_LONG));
        }
        let lower = password.to_lowercase();
        if COMMON_PASSWORDS.contains(&lower.as_str()) {
            return Err(Error::PasswordPolicy("too common"));
        }
        let user = username.trim().to_lowercase();
        if user.chars().count() >= 3 && lower.contains(&user) {
            return Err(Error::PasswordPolicy("must not contain the account name"));
        }
        Ok(())
    }
}

pub mod pwned {
    //! Breached-password check helpers for the Pwned Passwords range API (k-anonymity), with no HTTP.
    //!
    //! NIST SP 800-63B-4 and OWASP ASVS 5 (6.2.12) want a new password checked against breached ones.
    //! The range API needs no key: the app sends only the first five hex characters of the password's
    //! SHA-1 and compares the returned suffixes here, so neither the password nor its hash leaves.
    //!
    //! The app's part:
    //!
    //! 1. `let query = Query::new(password);`
    //! 2. `GET https://api.pwnedpasswords.com/range/{query.prefix()}` with the header
    //!    `Add-Padding: true` (hides the real response size) and a `User-Agent` naming the app.
    //! 3. [`count`]`(&query, &body)`: `Some(n)` means seen in `n` breaches; refuse the password.
    //! 4. When the call fails or times out, fail open: keep the built-in list of
    //!    [`Policy::check`](super::Policy::check) and log the failure once, never the password.
    //!
    //! ```
    //! use auth::password::pwned::{self, Query};
    //!
    //! let query = Query::new("password");
    //! assert_eq!(query.prefix(), "5BAA6");
    //! let body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n";
    //! assert_eq!(pwned::count(&query, body), Some(9_545_824));
    //! assert_eq!(pwned::count(&Query::new("correct horse battery"), body), None);
    //! ```

    use sha1::{Digest as _, Sha1};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    /// Hex characters of the prefix sent to the API.
    pub const PREFIX_LEN: usize = 5;
    /// Hex characters of a SHA-1 digest.
    const HASH_LEN: usize = 40;
    /// Hex characters of the suffix kept local.
    const SUFFIX_LEN: usize = HASH_LEN - PREFIX_LEN;

    /// One password's range query: the 5-character prefix to send and the suffix kept private.
    ///
    /// The suffix is zeroized on drop and never returned; `Debug` shows only the prefix.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct Query {
        prefix: [u8; PREFIX_LEN],
        suffix: [u8; SUFFIX_LEN],
    }

    impl std::fmt::Debug for Query {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Query")
                .field("prefix", &self.prefix())
                .field("suffix", &"<redacted>")
                .finish()
        }
    }

    impl Query {
        /// Hash `password` with SHA-1 (the API's format) and split the upper-case hex digest.
        #[must_use]
        pub fn new(password: &str) -> Self {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            // The Pwned Passwords range API defines SHA-1; the digest is an API lookup key, never stored.
            // omma:ignore[rust-weak-hash, rust-password-digest] API-defined SHA-1 lookup, not a password hash
            let mut digest = Sha1::digest(password.as_bytes());
            let mut hex = [0_u8; HASH_LEN];
            for (pair, byte) in hex.as_chunks_mut::<2>().0.iter_mut().zip(digest.iter()) {
                pair[0] = HEX[usize::from(byte >> 4)];
                pair[1] = HEX[usize::from(byte & 0x0f)];
            }
            let mut query = Self {
                prefix: [0; PREFIX_LEN],
                suffix: [0; SUFFIX_LEN],
            };
            query.prefix.copy_from_slice(&hex[..PREFIX_LEN]);
            query.suffix.copy_from_slice(&hex[PREFIX_LEN..]);
            hex.zeroize();
            digest.as_mut_slice().zeroize();
            query
        }

        /// The five upper-case hex characters to put in the URL: `/range/{prefix}`.
        #[must_use]
        pub fn prefix(&self) -> &str {
            // The bytes come from the ASCII table above, so this never fails.
            std::str::from_utf8(&self.prefix).unwrap_or_default()
        }
    }

    /// How often the query's password was seen, read from a range response body.
    ///
    /// The body is `SUFFIX:COUNT` lines (`\n` or `\r\n`, any hex case). Malformed lines are skipped,
    /// padding rows (count 0) mean "not found", and every line is compared in constant time.
    /// `None` when the suffix is absent.
    #[must_use]
    pub fn count(query: &Query, body: &str) -> Option<u64> {
        let mut found: Option<u64> = None;
        for line in body.lines() {
            let Some((suffix, n)) = line.split_once(':') else {
                continue;
            };
            let suffix = suffix.trim().as_bytes();
            if suffix.len() != SUFFIX_LEN {
                continue;
            }
            let Ok(n) = n.trim().parse::<u64>() else {
                continue;
            };
            let mut upper = [0_u8; SUFFIX_LEN];
            for (out, c) in upper.iter_mut().zip(suffix) {
                *out = c.to_ascii_uppercase();
            }
            if crate::constant_time_eq(&upper, &query.suffix) && n > 0 && found.is_none() {
                found = Some(n);
            }
        }
        found
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // Not a secret: the public SHA-1 digest of the word "password", the range API's documented test vector.
        // nosemgrep: rust-hardcoded-secret
        const PASSWORD_SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

        #[test]
        fn prefix_and_suffix_match_the_sha1_vector() {
            // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
            let query = Query::new("password");
            assert_eq!(query.prefix(), "5BAA6");
            assert_eq!(&query.suffix, PASSWORD_SUFFIX.as_bytes());
        }

        #[test]
        fn found_gives_the_count() {
            let body = format!("0018A45C4D1DEF81644B54AB7F969B88D65:3\n{PASSWORD_SUFFIX}:42\n");
            assert_eq!(count(&Query::new("password"), &body), Some(42));
        }

        #[test]
        fn absent_suffix_is_not_found() {
            let body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\n";
            assert_eq!(count(&Query::new("password"), body), None);
        }

        #[test]
        fn padded_zero_row_is_not_found() {
            let body = format!("{PASSWORD_SUFFIX}:0\n");
            assert_eq!(count(&Query::new("password"), &body), None);
        }

        #[test]
        fn malformed_lines_are_ignored() {
            let body = format!(
                "garbage\n:\n{PASSWORD_SUFFIX}\n{PASSWORD_SUFFIX}:x\n{PASSWORD_SUFFIX}5:1\n{PASSWORD_SUFFIX}:7\n"
            );
            assert_eq!(count(&Query::new("password"), &body), Some(7));
        }

        #[test]
        fn lower_case_and_crlf_parse() {
            let body = format!(
                "0018a45c4d1def81644b54ab7f969b88d65:1\r\n{}:9\r\n",
                PASSWORD_SUFFIX.to_lowercase()
            );
            assert_eq!(count(&Query::new("password"), &body), Some(9));
        }

        #[test]
        fn debug_shows_only_the_prefix() {
            let shown = format!("{:?}", Query::new("password"));
            assert!(shown.contains("5BAA6"));
            assert!(!shown.contains(PASSWORD_SUFFIX));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let hasher = Hasher::new(Params::cheap()).unwrap();
        // Random per run: no fixed password sits in the source.
        let password = crate::random::hex(&crate::random::bytes::<16>());
        let wrong = format!("{password}x");
        let phc = hasher.hash(&password).unwrap();
        assert!(hasher.verify(&password, &phc));
        assert!(!hasher.verify(&wrong, &phc));
        assert!(!hasher.verify(&password, "not a phc string"));
    }

    #[test]
    fn invalid_argon2_params_are_refused() {
        let cheap = Params::cheap();
        for params in [
            Params {
                memory_kib: 0,
                ..cheap
            },
            Params {
                iterations: 0,
                ..cheap
            },
            Params {
                parallelism: 0,
                ..cheap
            },
        ] {
            let result = Hasher::new(params);
            assert!(matches!(result, Err(Error::Hash(_))), "{params:?}");
        }
    }

    #[test]
    fn the_too_short_message_never_names_another_minimum() {
        let refusal = |min_len| Policy { min_len }.check("a", "").unwrap_err();
        for (min_len, text) in [
            (8, "at least 8 characters"),
            (12, "at least 12 characters"),
            (15, "at least 15 characters"),
            (13, "shorter than the minimum length"),
        ] {
            assert_eq!(refusal(min_len), Error::PasswordPolicy(text));
        }
    }

    #[test]
    fn over_long_passwords_are_neither_hashed_nor_verified() {
        let hasher = Hasher::new(Params::cheap()).unwrap();
        let longest = "é".repeat(MAX_PASSWORD_LEN);
        let phc = hasher.hash(&longest).unwrap();
        assert!(hasher.verify(&longest, &phc));

        let over = format!("{longest}é");
        assert_eq!(
            hasher.hash(&over),
            Err(Error::PasswordPolicy("at most 256 characters"))
        );
        // A hash an older release (or another tool) made of it does not verify either.
        let made_elsewhere = hasher
            .argon2
            .hash_password(over.as_bytes())
            .unwrap()
            .to_string();
        assert!(!hasher.verify(&over, &made_elsewhere));
    }
}

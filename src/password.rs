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
    /// [`Error::Hash`]: the hasher rejects the input (not expected for normal passwords).
    pub fn hash(&self, password: &str) -> Result<String> {
        Ok(self
            .argon2
            .hash_password(password.as_bytes())
            .map_err(|e| Error::Hash(e.to_string()))?
            .to_string())
    }

    /// Verify a password against a PHC string (any Argon2 parameters it records). A malformed hash
    /// counts as a mismatch.
    #[must_use]
    pub fn verify(&self, password: &str, phc: &str) -> bool {
        PasswordHash::new(phc).is_ok_and(|parsed| {
            self.argon2
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
        })
    }

    /// Burn one verification against a dummy hash: call it for an unknown or locked account so the
    /// response takes as long as for a known one.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the work is the point; a match against the dummy hash means nothing"
    )]
    pub fn burn(&self) {
        let _ = self.verify("", &self.dummy_hash);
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

/// Passwords no policy should let through; a breached-password list is the application's job.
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
            return Err(Error::PasswordPolicy(if self.min_len >= 15 {
                "at least 15 characters"
            } else {
                "at least 12 characters"
            }));
        }
        if len > MAX_PASSWORD_LEN {
            return Err(Error::PasswordPolicy("at most 256 characters"));
        }
        let lower = password.to_lowercase();
        if COMMON_PASSWORDS.contains(&lower.as_str()) {
            return Err(Error::PasswordPolicy(
                "too common, it is on the list of leaked passwords",
            ));
        }
        let user = username.trim().to_lowercase();
        if user.chars().count() >= 3 && lower.contains(&user) {
            return Err(Error::PasswordPolicy("must not contain the account name"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let hasher = Hasher::new(Params::cheap()).unwrap();
        let phc = hasher.hash("correct horse battery").unwrap();
        assert!(hasher.verify("correct horse battery", &phc));
        assert!(!hasher.verify("correct horse batterx", &phc));
        assert!(!hasher.verify("correct horse battery", "not a phc string"));
    }
}

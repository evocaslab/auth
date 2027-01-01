//! Step-up: ask a signed-in user to prove who they are again before a sensitive action (change a
//! password, add or remove a factor, delete the account).
//!
//! [`StepUp`] accepts one [`Proof`]: the password, a TOTP code, or a fresh passkey assertion, and
//! returns a typed [`Outcome`]. It stores nothing and reads no clock; the app passes `now`, the
//! user's [`Credentials`] it loaded itself, and acts on the result:
//!
//! - [`Outcome::Granted`] carries a [`Grant`] (method, time, expiry). Keep `expires_at` on the
//!   session. For TOTP, store [`Grant::totp_step`] so the same code cannot be used twice.
//! - [`Outcome::Refused`] carries a [`Refusal`]. A wrong password and a wrong code are both
//!   [`Refusal::Wrong`]; the app counts those with [`crate::throttle::Throttle`] and shows one message.
//!
//! The passkey ceremony itself stays in `webauthn` (feature `webauthn`): call
//! `RelyingParty::finish_authentication` for the signed-in user, and on success pass
//! [`Proof::Passkey`] with the time of the ceremony. [`StepUp`] only checks that the assertion is
//! younger than [`StepUp::passkey_max_age`], so a stale one cannot be replayed later by the app.
//!
//! Rules (each one has a test):
//!
//! - only [`StepUp::methods`] are accepted; the default is all three;
//! - a method the user has not set up is [`Refusal::NotEnrolled`] (an SSO-only account has no password);
//! - a TOTP code is accepted once (step must be above [`Credentials::totp_last_step`]);
//! - a grant is fresh until `granted_at + valid_for`, then [`Grant::is_fresh`] is false.
//!
//! # Examples
//!
//! ```
//! use auth::password::{Hasher, Params};
//! use auth::step_up::{Credentials, Outcome, Proof, StepUp};
//! use time::{Duration, OffsetDateTime};
//!
//! let hasher = Hasher::new(Params::cheap())?;
//! let phc = hasher.hash("correct horse battery")?;
//! let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
//! let step_up = StepUp::new(Duration::minutes(5));
//! let who = Credentials { hasher: &hasher, password_hash: Some(&phc), totp: None, totp_last_step: None };
//! let outcome = step_up.check(&Proof::Password("correct horse battery"), &who, now);
//! assert!(matches!(outcome, Outcome::Granted(_)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use time::{Duration, OffsetDateTime};

use crate::password::Hasher;
use crate::totp::Secret;

/// How the user proved themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// The account password.
    Password,
    /// A TOTP code.
    Totp,
    /// A passkey or security key assertion.
    Passkey,
}

/// What the user sent. Borrowed; the app keeps ownership of the input. `Debug` hides the password
/// and the code.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Proof<'a> {
    /// The typed password.
    Password(&'a str),
    /// The typed TOTP code (spaces and dashes are ignored).
    Totp(&'a str),
    /// A passkey assertion the app has already verified with `RelyingParty::finish_authentication`
    /// for this user.
    Passkey {
        /// When that ceremony finished.
        asserted_at: OffsetDateTime,
    },
}

impl std::fmt::Debug for Proof<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password(_) => f.write_str("Password(..)"),
            Self::Totp(_) => f.write_str("Totp(..)"),
            Self::Passkey { asserted_at } => f
                .debug_struct("Passkey")
                .field("asserted_at", asserted_at)
                .finish(),
        }
    }
}

impl Proof<'_> {
    /// The method this proof claims.
    #[must_use]
    pub fn method(&self) -> Method {
        match self {
            Self::Password(_) => Method::Password,
            Self::Totp(_) => Method::Totp,
            Self::Passkey { .. } => Method::Passkey,
        }
    }
}

/// What the app knows about the user, loaded from its own storage. `Debug` hides the stored hash.
#[derive(Clone, Copy)]
pub struct Credentials<'a> {
    /// Checks the password (and burns time when there is none to check).
    pub hasher: &'a Hasher,
    /// The stored PHC hash; `None` for an account without a password.
    pub password_hash: Option<&'a str>,
    /// The confirmed TOTP seed, if any.
    pub totp: Option<&'a Secret>,
    /// The last accepted TOTP step (replay guard), if any.
    pub totp_last_step: Option<u64>,
}

impl std::fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("hasher", &self.hasher)
            .field("password_set", &self.password_hash.is_some())
            .field("totp", &self.totp)
            .field("totp_last_step", &self.totp_last_step)
            .finish()
    }
}

/// A successful step-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    /// What proved it.
    pub method: Method,
    /// When (the `now` passed to [`StepUp::check`]).
    pub granted_at: OffsetDateTime,
    /// Until when the app may treat the session as freshly verified.
    pub expires_at: OffsetDateTime,
    /// For [`Method::Totp`]: the accepted step; store it as the new `totp_last_step`.
    pub totp_step: Option<u64>,
}

impl Grant {
    /// Whether the grant still covers `now`.
    #[must_use]
    pub fn is_fresh(&self, now: OffsetDateTime) -> bool {
        self.granted_at <= now && now < self.expires_at
    }
}

/// Why a step-up was refused. Fit for a log; show the user one generic message for [`Refusal::Wrong`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// This method is not accepted for the action.
    MethodNotAllowed,
    /// The user has not set this method up (no password, no TOTP seed).
    NotEnrolled,
    /// Wrong password, wrong or already used code.
    Wrong,
    /// The passkey assertion is older than the allowed age, or dated in the future.
    Stale,
}

/// The result of [`StepUp::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Proven; see [`Grant`].
    Granted(Grant),
    /// Not proven.
    Refused(Refusal),
}

/// The step-up rule of one app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepUp {
    methods: Vec<Method>,
    valid_for: Duration,
    passkey_max_age: Duration,
}

impl StepUp {
    /// Accept password, TOTP and passkey; a grant lasts `valid_for`; a passkey assertion must be
    /// at most 60 seconds old.
    #[must_use]
    pub fn new(valid_for: Duration) -> Self {
        Self {
            methods: vec![Method::Password, Method::Totp, Method::Passkey],
            valid_for,
            passkey_max_age: Duration::seconds(60),
        }
    }

    /// Accept only these methods.
    #[must_use]
    pub fn with_methods(mut self, methods: &[Method]) -> Self {
        self.methods = methods.to_vec();
        self
    }

    /// The oldest passkey assertion accepted.
    #[must_use]
    pub fn with_passkey_max_age(mut self, age: Duration) -> Self {
        self.passkey_max_age = age;
        self
    }

    /// The accepted methods.
    #[must_use]
    pub fn methods(&self) -> &[Method] {
        &self.methods
    }

    /// How long a grant lasts.
    #[must_use]
    pub fn valid_for(&self) -> Duration {
        self.valid_for
    }

    /// The oldest passkey assertion accepted.
    #[must_use]
    pub fn passkey_max_age(&self) -> Duration {
        self.passkey_max_age
    }

    /// The methods the user can use right now: allowed here and set up. `has_passkey` is whether
    /// the user has a registered security key or passkey; with several relying parties, one of the current
    /// RP ID (see `webauthn::KeyCounts::webauthn`). Use it to build the prompt.
    #[must_use]
    pub fn available(&self, who: &Credentials<'_>, has_passkey: bool) -> Vec<Method> {
        self.methods
            .iter()
            .copied()
            .filter(|m| match m {
                Method::Password => who.password_hash.is_some(),
                Method::Totp => who.totp.is_some(),
                Method::Passkey => has_passkey,
            })
            .collect()
    }

    /// Check one proof.
    #[must_use]
    pub fn check(&self, proof: &Proof<'_>, who: &Credentials<'_>, now: OffsetDateTime) -> Outcome {
        let method = proof.method();
        if !self.methods.contains(&method) {
            return Outcome::Refused(Refusal::MethodNotAllowed);
        }
        let totp_step = match *proof {
            Proof::Password(password) => {
                let Some(phc) = who.password_hash else {
                    who.hasher.burn();
                    return Outcome::Refused(Refusal::NotEnrolled);
                };
                if !who.hasher.verify(password, phc) {
                    return Outcome::Refused(Refusal::Wrong);
                }
                None
            }
            Proof::Totp(code) => {
                let Some(secret) = who.totp else {
                    return Outcome::Refused(Refusal::NotEnrolled);
                };
                let Ok(at) = u64::try_from(now.unix_timestamp()) else {
                    return Outcome::Refused(Refusal::Wrong);
                };
                match secret.check_after(code, at, who.totp_last_step) {
                    Some(step) => Some(step),
                    None => return Outcome::Refused(Refusal::Wrong),
                }
            }
            Proof::Passkey { asserted_at } => {
                if asserted_at > now || now - asserted_at > self.passkey_max_age {
                    return Outcome::Refused(Refusal::Stale);
                }
                None
            }
        };
        Outcome::Granted(Grant {
            method,
            granted_at: now,
            expires_at: now + self.valid_for,
            totp_step,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password::Params;

    const PASSWORD: &str = "correct horse battery";

    fn at(s: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(s).unwrap()
    }

    fn hasher() -> Hasher {
        Hasher::new(Params::cheap()).unwrap()
    }

    fn step_up() -> StepUp {
        StepUp::new(Duration::minutes(5))
    }

    #[test]
    fn the_right_password_is_granted_for_valid_for() {
        let h = hasher();
        let phc = h.hash(PASSWORD).unwrap();
        let who = Credentials {
            hasher: &h,
            password_hash: Some(&phc),
            totp: None,
            totp_last_step: None,
        };
        let Outcome::Granted(grant) = step_up().check(&Proof::Password(PASSWORD), &who, at(1000))
        else {
            panic!("refused");
        };
        assert_eq!(grant.method, Method::Password);
        assert_eq!(grant.granted_at, at(1000));
        assert_eq!(grant.expires_at, at(1300));
        assert_eq!(grant.totp_step, None);
        assert!(grant.is_fresh(at(1299)));
        assert!(!grant.is_fresh(at(1300)));
        assert!(!grant.is_fresh(at(999)));
    }

    #[test]
    fn a_wrong_password_is_wrong() {
        let h = hasher();
        let phc = h.hash(PASSWORD).unwrap();
        let who = Credentials {
            hasher: &h,
            password_hash: Some(&phc),
            totp: None,
            totp_last_step: None,
        };
        assert_eq!(
            step_up().check(&Proof::Password("nope nope nope nope"), &who, at(0)),
            Outcome::Refused(Refusal::Wrong)
        );
    }

    #[test]
    fn an_account_without_a_password_is_not_enrolled() {
        let h = hasher();
        let who = Credentials {
            hasher: &h,
            password_hash: None,
            totp: None,
            totp_last_step: None,
        };
        assert_eq!(
            step_up().check(&Proof::Password(PASSWORD), &who, at(0)),
            Outcome::Refused(Refusal::NotEnrolled)
        );
    }

    #[test]
    fn totp_is_granted_once_and_reports_its_step() {
        let h = hasher();
        let secret = Secret::generate();
        let now = 1_800_000_000;
        let code = secret.code_at(now);
        let who = Credentials {
            hasher: &h,
            password_hash: None,
            totp: Some(&secret),
            totp_last_step: None,
        };
        let Outcome::Granted(grant) =
            step_up().check(&Proof::Totp(&code), &who, at(now.cast_signed()))
        else {
            panic!("refused");
        };
        assert_eq!(grant.method, Method::Totp);
        let step = grant.totp_step.unwrap();
        assert_eq!(step, now / 30);
        let replay = Credentials {
            totp_last_step: Some(step),
            ..who
        };
        assert_eq!(
            step_up().check(&Proof::Totp(&code), &replay, at(now.cast_signed())),
            Outcome::Refused(Refusal::Wrong)
        );
    }

    #[test]
    fn a_totp_checked_before_the_unix_epoch_is_refused() {
        let h = hasher();
        let secret = Secret::generate();
        let who = Credentials {
            hasher: &h,
            password_hash: None,
            totp: Some(&secret),
            totp_last_step: None,
        };
        // The code of the first step, so a time clamped to zero would be granted.
        assert_eq!(
            step_up().check(&Proof::Totp(&secret.code_at(0)), &who, at(-1)),
            Outcome::Refused(Refusal::Wrong)
        );
    }

    #[test]
    fn a_wrong_or_missing_totp_is_refused() {
        let h = hasher();
        let secret = Secret::generate();
        let with = Credentials {
            hasher: &h,
            password_hash: None,
            totp: Some(&secret),
            totp_last_step: None,
        };
        assert_eq!(
            step_up().check(&Proof::Totp("000000x"), &with, at(1_800_000_000)),
            Outcome::Refused(Refusal::Wrong)
        );
        let without = Credentials { totp: None, ..with };
        assert_eq!(
            step_up().check(&Proof::Totp("123456"), &without, at(1_800_000_000)),
            Outcome::Refused(Refusal::NotEnrolled)
        );
    }

    #[test]
    fn a_fresh_passkey_assertion_is_granted() {
        let h = hasher();
        let who = Credentials {
            hasher: &h,
            password_hash: None,
            totp: None,
            totp_last_step: None,
        };
        let proof = Proof::Passkey {
            asserted_at: at(940),
        };
        let Outcome::Granted(grant) = step_up().check(&proof, &who, at(1000)) else {
            panic!("refused");
        };
        assert_eq!(grant.method, Method::Passkey);
    }

    #[test]
    fn a_stale_or_future_passkey_assertion_is_refused() {
        let h = hasher();
        let who = Credentials {
            hasher: &h,
            password_hash: None,
            totp: None,
            totp_last_step: None,
        };
        for asserted_at in [at(939), at(1001)] {
            assert_eq!(
                step_up().check(&Proof::Passkey { asserted_at }, &who, at(1000)),
                Outcome::Refused(Refusal::Stale)
            );
        }
        let longer = step_up().with_passkey_max_age(Duration::minutes(5));
        assert!(matches!(
            longer.check(
                &Proof::Passkey {
                    asserted_at: at(800)
                },
                &who,
                at(1000)
            ),
            Outcome::Granted(_)
        ));
    }

    #[test]
    fn a_method_outside_the_list_is_not_allowed() {
        let h = hasher();
        let phc = h.hash(PASSWORD).unwrap();
        let who = Credentials {
            hasher: &h,
            password_hash: Some(&phc),
            totp: None,
            totp_last_step: None,
        };
        let only_passkey = step_up().with_methods(&[Method::Passkey]);
        assert_eq!(only_passkey.methods(), &[Method::Passkey]);
        assert_eq!(
            only_passkey.check(&Proof::Password(PASSWORD), &who, at(0)),
            Outcome::Refused(Refusal::MethodNotAllowed)
        );
    }

    #[test]
    fn available_lists_allowed_and_set_up_methods() {
        let h = hasher();
        let phc = h.hash(PASSWORD).unwrap();
        let secret = Secret::generate();
        let who = Credentials {
            hasher: &h,
            password_hash: Some(&phc),
            totp: Some(&secret),
            totp_last_step: None,
        };
        assert_eq!(
            step_up().available(&who, true),
            vec![Method::Password, Method::Totp, Method::Passkey]
        );
        let bare = Credentials {
            password_hash: None,
            totp: None,
            ..who
        };
        assert_eq!(step_up().available(&bare, false), Vec::<Method>::new());
        assert_eq!(
            step_up()
                .with_methods(&[Method::Totp])
                .available(&who, true),
            vec![Method::Totp]
        );
    }

    #[test]
    fn the_accessors_report_the_rule() {
        let s = step_up();
        assert_eq!(s.valid_for(), Duration::minutes(5));
        assert_eq!(s.passkey_max_age(), Duration::seconds(60));
    }
}

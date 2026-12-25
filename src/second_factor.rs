//! One second-factor model for every app: which factors a user has, the app's [`Policy`]
//! (`off` / `optional` / `required` with a grace period) and the [`Decision`] taken after the
//! password step.
//!
//! The crate stores nothing and reads no clock. The app describes the user as [`Enrolled`], passes
//! `now`, and acts on the returned data: show a challenge, show the enrolment page (with or without
//! a way to postpone), or let the user in. TOTP ([`crate::totp`]), security keys and passkeys
//! (`webauthn`, feature `webauthn`) and recovery codes ([`crate::recovery`]) are the three
//! [`Factor`]s; recovery codes only ever *rescue* a login, they never satisfy a `required` policy
//! on their own.
//!
//! Rules (each one has a test):
//!
//! - `Off` stops offering and requiring a factor, but never ignores one the user already enrolled.
//! - `Optional` lets users without a factor straight in.
//! - `Required` gives a user without a primary factor [`Policy::Required::grace`] after the later
//!   of the policy start and the account creation, then blocks until one is enrolled.
//! - [`may_remove`] refuses to remove the last primary factor under `Required`.
//! - A user whose only primary factor is a key of another RP ID ([`Enrolled::webauthn_elsewhere`]) gets
//!   [`Decision::UseOtherAddress`]: no session and no empty challenge.
//!
//! Passwordless passkeys (opt-in, `webauthn`): a user may turn passwordless sign-in on only with at
//! least [`MIN_PASSKEYS_FOR_PASSWORDLESS`] passkeys enrolled ([`Enrolled::may_enable_passwordless`]), so
//! losing one device does not lock the account; [`may_remove`] with [`Factor::Passkey`] never drops the
//! last passkey while it is on. A passkey sign-in is user verified, so it is both factors:
//! [`decide_login`] with [`Login::Passkey`] proceeds without asking for a second one.

use time::{Duration, OffsetDateTime};

use crate::federation::Assurance;
use crate::readiness::normalized_domain;

/// A kind of second factor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Factor {
    /// A TOTP seed ([`crate::totp`]).
    Totp,
    /// A security key or passkey (`webauthn`, feature `webauthn`).
    WebAuthn,
    /// Single-use recovery codes ([`crate::recovery`]): a fallback, not a primary factor.
    RecoveryCode,
    /// A discoverable passkey (a [`Factor::WebAuthn`] credential that can also sign in alone). Only
    /// [`may_remove`] takes it, to remove one passkey; challenges list [`Factor::WebAuthn`].
    Passkey,
}

/// Passkeys an account needs before passwordless sign-in may be turned on (the maintainer default).
pub const MIN_PASSKEYS_FOR_PASSWORDLESS: usize = 2;

impl Factor {
    /// Whether the factor satisfies a `required` policy (everything but recovery codes).
    #[must_use]
    pub fn is_primary(self) -> bool {
        !matches!(self, Self::RecoveryCode)
    }
}

/// What a user has enrolled; the app fills it from its own storage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Enrolled {
    /// A confirmed TOTP seed exists.
    pub totp: bool,
    /// Number of registered security keys and passkeys (passkeys included). With several relying parties
    /// (`webauthn::RelyingPartySet`), only those of the current RP ID.
    pub webauthn: usize,
    /// How many of those are discoverable passkeys (`Credential::discoverable`); at most `webauthn`.
    pub passkeys: usize,
    /// The user turned passwordless passkey sign-in on.
    pub passwordless: bool,
    /// Unused recovery codes left.
    pub recovery_codes: usize,
    /// Security keys and passkeys of the *other* RP IDs still in the set: they cannot answer here, but the
    /// account has a second factor. `0` for an app with one relying party. Never count a retired RP ID.
    pub webauthn_elsewhere: usize,
    /// How many of `webauthn` and `webauthn_elsewhere` together are rows without an RP ID
    /// (`webauthn::KeyCounts::without_rp_id`). They count as a factor but cannot sign in, so [`may_remove`]
    /// never takes one for the key that is left.
    pub webauthn_without_rp_id: usize,
}

impl Enrolled {
    /// Whether any primary factor (TOTP, or WebAuthn under any RP ID of the set) is enrolled.
    #[must_use]
    pub fn has_primary(&self) -> bool {
        self.totp || self.webauthn > 0 || self.webauthn_elsewhere > 0
    }

    /// Whether the user may turn passwordless sign-in on: at least [`MIN_PASSKEYS_FOR_PASSWORDLESS`]
    /// passkeys, so one lost device is not a lockout. Turning it off is always allowed.
    #[must_use]
    pub fn may_enable_passwordless(&self) -> bool {
        self.passkeys >= MIN_PASSKEYS_FOR_PASSWORDLESS
    }

    /// The factors the user can answer a challenge with, strongest first: WebAuthn, TOTP, recovery.
    #[must_use]
    pub fn factors(&self) -> Vec<Factor> {
        let mut out = Vec::new();
        if self.webauthn > 0 {
            out.push(Factor::WebAuthn);
        }
        if self.totp {
            out.push(Factor::Totp);
        }
        if self.recovery_codes > 0 && self.has_primary() {
            out.push(Factor::RecoveryCode);
        }
        out
    }
}

/// The per-app second-factor policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Policy {
    /// The app does not offer or require a second factor (enrolled factors still count).
    Off,
    /// Users may enrol; nobody is forced.
    Optional,
    /// Every user needs a primary factor.
    Required {
        /// When the requirement started (the rollout date). Accounts older than this get the grace
        /// period from here, newer ones from their creation.
        since: OffsetDateTime,
        /// How long a user without a factor may keep logging in. [`Duration::ZERO`]: enrol at the
        /// first login.
        grace: Duration,
    },
}

/// The account facts a decision needs besides [`Enrolled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    /// When the account was created.
    pub created_at: OffsetDateTime,
    /// What the user has enrolled.
    pub enrolled: Enrolled,
}

/// What to do after the password step. Data only: the app renders the page and keeps the pending
/// login ([`crate::throttle::PendingStore`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    /// No second factor: complete the login.
    Proceed,
    /// Ask for one of these factors (never empty; strongest first).
    Challenge(Vec<Factor>),
    /// Required, not enrolled yet, still in the grace period: complete the login and send the user
    /// to enrolment, with a way to postpone until `deadline`.
    EnrolSoon {
        /// The last moment the login may proceed without a factor.
        deadline: OffsetDateTime,
    },
    /// Required, not enrolled and the grace period is over: no session until a factor is enrolled.
    EnrolNow,
    /// A passkey sign-in for an account that has not turned passwordless on: refuse it (the user
    /// signs in with the password step).
    PasswordlessOff,
    /// The account's only factor is a security key or passkey of another relying party: no session and no
    /// challenge. The user signs in at the address where they registered it.
    UseOtherAddress,
}

/// How the user proved the first step of a login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Login {
    /// A correct password: a second factor may follow.
    Password,
    /// A user-verified passkey assertion (`webauthn::RelyingParty::finish_passwordless`): possession
    /// and verification, both factors at once.
    Passkey,
    /// An accepted sign-in link (`email_link::Next::FirstFactorPassed`): it replaces the password
    /// step only, so the second factor is decided exactly as after a password. Offer such links only
    /// when [`may_offer_email_sign_in`] holds.
    EmailLink,
    /// A verified provider sign-in ([`crate::federation::decide_sign_in`] gave `SignIn`) with its
    /// [`crate::federation::assurance`]: `SingleFactor` is decided exactly as after a password;
    /// `MultiFactor` (a trusted issuer proved MFA recently) proceeds.
    Provider(crate::federation::Assurance),
}

/// The decision after a correct password.
///
/// # Examples
///
/// ```
/// use auth::second_factor::{decide, Account, Decision, Enrolled, Policy};
/// use time::OffsetDateTime;
///
/// let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
/// let account = Account { created_at: now, enrolled: Enrolled::default() };
/// assert_eq!(decide(Policy::Optional, &account, now), Decision::Proceed);
/// assert_eq!(decide(Policy::Off, &account, now), Decision::Proceed);
/// # Ok::<(), time::error::ComponentRange>(())
/// ```
#[must_use]
pub fn decide(policy: Policy, account: &Account, now: OffsetDateTime) -> Decision {
    if account.enrolled.has_primary() {
        let factors = account.enrolled.factors();
        return if factors.is_empty() {
            Decision::UseOtherAddress
        } else {
            Decision::Challenge(factors)
        };
    }
    match policy {
        Policy::Off | Policy::Optional => Decision::Proceed,
        Policy::Required { since, grace } => {
            let deadline = since.max(account.created_at) + grace;
            if now < deadline {
                Decision::EnrolSoon { deadline }
            } else {
                Decision::EnrolNow
            }
        }
    }
}

/// The decision after the first login step. [`Login::Password`] and [`Login::EmailLink`] are
/// [`decide`]; [`Login::Passkey`]
/// never asks for a second factor (the assertion was user verified) and proceeds only for an account
/// that turned passwordless on, else it is [`Decision::PasswordlessOff`].
#[must_use]
pub fn decide_login(
    login: Login,
    policy: Policy,
    account: &Account,
    now: OffsetDateTime,
) -> Decision {
    match login {
        Login::Password | Login::EmailLink | Login::Provider(Assurance::SingleFactor) => {
            decide(policy, account, now)
        }
        Login::Provider(Assurance::MultiFactor) => Decision::Proceed,
        Login::Passkey if account.enrolled.passwordless => Decision::Proceed,
        Login::Passkey => Decision::PasswordlessOff,
    }
}

/// Whether the app may offer e-mail sign-in links ([`Login::EmailLink`]): only under
/// [`Policy::Required`], so a second factor always follows the link and the mailbox alone is never
/// the account (`docs/design/login-methods.md`, "Verdict per use").
#[must_use]
pub const fn may_offer_email_sign_in(policy: Policy) -> bool {
    matches!(policy, Policy::Required { .. })
}

/// Whether removing one `factor` is allowed. Under `Required` the last primary factor stays; a
/// recovery-code set may always be regenerated or dropped; with passwordless on the last passkey
/// ([`Factor::Passkey`]) stays.
///
/// `enrolled` is the state *before* the removal; for WebAuthn and Passkey the call removes one
/// credential. With several relying parties pass `key` for those two: the removed key may belong to
/// another address than the current one. `None` means it is one of `enrolled.webauthn`.
///
/// An app with one relying party passes `key` too for a row without an RP ID (a blank `rp_id`, with
/// its entry in `counts`); with `None` such a row is guarded like a usable key.
#[must_use]
pub fn may_remove(
    policy: Policy,
    enrolled: &Enrolled,
    factor: Factor,
    key: Option<&KeyRemoval<'_>>,
) -> bool {
    if let Some(key) = key.filter(|_| matches!(factor, Factor::WebAuthn | Factor::Passkey)) {
        return may_remove_key(policy, enrolled, factor, key);
    }
    if factor == Factor::Passkey && enrolled.passwordless && enrolled.passkeys <= 1 {
        return false;
    }
    if !matches!(policy, Policy::Required { .. }) || !factor.is_primary() {
        return true;
    }
    // Keys that are left and can sign in somewhere: rows without an RP ID cannot.
    let usable = |keys: usize| keys.saturating_sub(enrolled.webauthn_without_rp_id);
    let remaining = match factor {
        Factor::Totp => usable(enrolled.webauthn + enrolled.webauthn_elsewhere),
        _ => {
            usize::from(enrolled.totp)
                + usable(enrolled.webauthn.saturating_sub(1) + enrolled.webauthn_elsewhere)
        }
    };
    remaining > 0
}

/// How many keys of one user exist under one RP ID of the set (`webauthn::RelyingPartySet::keys_per_rp_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpIdKeys<'a> {
    /// The RP ID.
    pub rp_id: &'a str,
    /// Security keys and passkeys.
    pub keys: usize,
    /// How many of those are discoverable passkeys.
    pub passkeys: usize,
}

/// The key [`may_remove`] is asked about, when the app has several relying parties.
#[derive(Clone, Copy, Debug)]
pub struct KeyRemoval<'a> {
    /// The removed row's `Credential::rp_id`.
    pub rp_id: &'a str,
    /// One entry per RP ID of the set, counted before the removal.
    pub counts: &'a [RpIdKeys<'a>],
}

/// Passwordless keeps a passkey on every address that has one; `Required` keeps one factor anywhere. A key
/// of an RP ID that left the set is dead, so removing it loses nothing.
fn may_remove_key(
    policy: Policy,
    enrolled: &Enrolled,
    factor: Factor,
    key: &KeyRemoval<'_>,
) -> bool {
    let removed = normalized_domain(key.rp_id);
    let there = key
        .counts
        .iter()
        .find(|c| normalized_domain(c.rp_id) == removed);
    // A blank row missing from `counts` is guarded like a usable key.
    if there.is_none() && !removed.is_empty() {
        return true;
    }
    // A row without an RP ID is on no address, so it is no passkey that passwordless keeps.
    let blank_entry = removed.is_empty() && there.is_some();
    if factor == Factor::Passkey
        && enrolled.passwordless
        && !blank_entry
        && there.is_none_or(|c| c.passkeys <= 1)
    {
        return false;
    }
    if !matches!(policy, Policy::Required { .. }) {
        return true;
    }
    // Rows without an RP ID (`""`) work nowhere, so they are never the factor that is left.
    let usable: usize = key
        .counts
        .iter()
        .filter(|c| !normalized_domain(c.rp_id).is_empty())
        .map(|c| c.keys)
        .sum();
    usize::from(enrolled.totp) + usable.saturating_sub(usize::from(!blank_entry)) > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(s).unwrap()
    }

    fn none() -> Enrolled {
        Enrolled::default()
    }

    fn account(created: i64, enrolled: Enrolled) -> Account {
        Account {
            created_at: at(created),
            enrolled,
        }
    }

    fn required(since: i64, grace_days: i64) -> Policy {
        Policy::Required {
            since: at(since),
            grace: Duration::days(grace_days),
        }
    }

    #[test]
    fn off_and_optional_let_users_without_factor_in() {
        for policy in [Policy::Off, Policy::Optional] {
            assert_eq!(
                decide(policy, &account(0, none()), at(10)),
                Decision::Proceed
            );
        }
    }

    #[test]
    fn off_never_ignores_an_enrolled_factor() {
        let enrolled = Enrolled {
            totp: true,
            ..none()
        };
        assert_eq!(
            decide(Policy::Off, &account(0, enrolled), at(10)),
            Decision::Challenge(vec![Factor::Totp])
        );
    }

    #[test]
    fn challenge_lists_strongest_first_and_recovery_last() {
        let enrolled = Enrolled {
            totp: true,
            webauthn: 2,
            recovery_codes: 3,
            ..none()
        };
        assert_eq!(
            decide(Policy::Optional, &account(0, enrolled), at(10)),
            Decision::Challenge(vec![Factor::WebAuthn, Factor::Totp, Factor::RecoveryCode])
        );
    }

    #[test]
    fn recovery_codes_alone_are_not_a_factor() {
        let enrolled = Enrolled {
            recovery_codes: 10,
            ..none()
        };
        assert_eq!(
            decide(Policy::Optional, &account(0, enrolled), at(10)),
            Decision::Proceed
        );
        assert_eq!(
            decide(required(0, 0), &account(0, enrolled), at(10)),
            Decision::EnrolNow
        );
    }

    #[test]
    fn required_with_grace_counts_from_the_later_of_policy_and_account() {
        let day = 86_400;
        // old account: grace from the policy start
        assert_eq!(
            decide(required(100 * day, 7), &account(0, none()), at(103 * day)),
            Decision::EnrolSoon {
                deadline: at(107 * day)
            }
        );
        // new account: grace from its creation
        assert_eq!(
            decide(
                required(100 * day, 7),
                &account(120 * day, none()),
                at(121 * day)
            ),
            Decision::EnrolSoon {
                deadline: at(127 * day)
            }
        );
    }

    #[test]
    fn required_blocks_at_the_deadline_and_after() {
        let day = 86_400;
        let p = required(0, 7);
        assert!(matches!(
            decide(p, &account(0, none()), at(7 * day - 1)),
            Decision::EnrolSoon { .. }
        ));
        assert_eq!(
            decide(p, &account(0, none()), at(7 * day)),
            Decision::EnrolNow
        );
        assert_eq!(
            decide(p, &account(0, none()), at(30 * day)),
            Decision::EnrolNow
        );
    }

    #[test]
    fn required_with_zero_grace_enrols_at_the_first_login() {
        assert_eq!(
            decide(required(0, 0), &account(5, none()), at(5)),
            Decision::EnrolNow
        );
    }

    #[test]
    fn required_with_a_factor_gets_a_challenge_not_enrolment() {
        let enrolled = Enrolled {
            webauthn: 1,
            ..none()
        };
        assert_eq!(
            decide(required(0, 0), &account(0, enrolled), at(1)),
            Decision::Challenge(vec![Factor::WebAuthn])
        );
    }

    fn passkeys(count: usize, passwordless: bool) -> Enrolled {
        Enrolled {
            webauthn: count,
            passkeys: count,
            passwordless,
            ..none()
        }
    }

    #[test]
    fn passwordless_needs_two_passkeys() {
        assert!(!none().may_enable_passwordless());
        assert!(!passkeys(1, false).may_enable_passwordless());
        assert!(passkeys(2, false).may_enable_passwordless());
        // second-factor keys do not count
        let keys = Enrolled {
            webauthn: 3,
            passkeys: 1,
            ..none()
        };
        assert!(!keys.may_enable_passwordless());
    }

    #[test]
    fn the_last_passkey_stays_while_passwordless_is_on() {
        for policy in [Policy::Off, Policy::Optional, required(0, 0)] {
            assert!(!may_remove(
                policy,
                &passkeys(1, true),
                Factor::Passkey,
                None
            ));
            assert!(may_remove(
                policy,
                &passkeys(2, true),
                Factor::Passkey,
                None
            ));
        }
        // off: the last passkey may go (under Optional)
        assert!(may_remove(
            Policy::Optional,
            &passkeys(1, false),
            Factor::Passkey,
            None
        ));
        // under Required the last primary factor still stays
        assert!(!may_remove(
            required(0, 0),
            &passkeys(1, false),
            Factor::Passkey,
            None
        ));
        // a second-factor key is not a passkey
        let mixed = Enrolled {
            webauthn: 2,
            ..passkeys(1, true)
        };
        assert!(may_remove(Policy::Optional, &mixed, Factor::WebAuthn, None));
    }

    #[test]
    fn a_passkey_login_is_both_factors() {
        // TOTP and keys enrolled, policy required: a password login is challenged, a passkey login is not
        let on = Enrolled {
            totp: true,
            ..passkeys(2, true)
        };
        let p = required(0, 0);
        assert!(matches!(
            decide_login(Login::Password, p, &account(0, on), at(1)),
            Decision::Challenge(_)
        ));
        assert_eq!(
            decide_login(Login::Passkey, p, &account(0, on), at(1)),
            Decision::Proceed
        );
        for policy in [Policy::Off, Policy::Optional, p] {
            assert_eq!(
                decide_login(
                    Login::Passkey,
                    policy,
                    &account(0, passkeys(2, true)),
                    at(1)
                ),
                Decision::Proceed
            );
        }
    }

    #[test]
    fn a_passkey_login_needs_passwordless_to_be_on() {
        assert_eq!(
            decide_login(
                Login::Passkey,
                Policy::Optional,
                &account(0, passkeys(2, false)),
                at(1)
            ),
            Decision::PasswordlessOff
        );
        // the password path is unchanged
        assert_eq!(
            decide_login(
                Login::Password,
                Policy::Optional,
                &account(0, none()),
                at(1)
            ),
            decide(Policy::Optional, &account(0, none()), at(1))
        );
    }

    #[test]
    fn the_last_primary_factor_stays_under_required() {
        let p = required(0, 0);
        let only_key = Enrolled {
            webauthn: 1,
            ..none()
        };
        assert!(!may_remove(p, &only_key, Factor::WebAuthn, None));
        let two_keys = Enrolled {
            webauthn: 2,
            ..none()
        };
        assert!(may_remove(p, &two_keys, Factor::WebAuthn, None));
        let both = Enrolled {
            totp: true,
            webauthn: 1,
            recovery_codes: 0,
            ..none()
        };
        assert!(may_remove(p, &both, Factor::Totp, None));
        assert!(may_remove(p, &both, Factor::WebAuthn, None));
        let only_totp = Enrolled {
            totp: true,
            ..none()
        };
        assert!(!may_remove(p, &only_totp, Factor::Totp, None));
        assert!(may_remove(p, &only_totp, Factor::RecoveryCode, None));
        assert!(may_remove(
            Policy::Optional,
            &only_key,
            Factor::WebAuthn,
            None
        ));
    }
}

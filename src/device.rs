//! Known devices for the new-device sign-in alert: rank 2 of `docs/design/login-methods.md`
//! (NIST SP 800-63B-4 §4.6 notifications, ASVS 5 6.3.5 "notify users of suspicious sign-ins").
//!
//! After a sign-in the app gives the browser a long-lived device cookie ([`issue`]) and stores its
//! digest per user ([`KnownDevice`]). At the next sign-in, [`classify`] tells whether the browser is
//! one the user signed in from before ([`Seen::Known`]), sent a cookie that is not this user's or
//! was forgotten ([`Seen::New`]), or sent none ([`Seen::Missing`]). [`alert`] then says whether to
//! mail the user: only after a *successful* sign-in from a new or cookie-less browser, so guessing
//! passwords never floods a mailbox.
//!
//! # What the app does
//!
//! - After a successful sign-in (both factors done): [`classify`], then [`alert`]. On
//!   [`Seen::Known`] set the matching row's `last_seen` to `now`; otherwise [`issue`] a new cookie,
//!   store [`Issued::known`] and set [`Issued::cookie`] as `__Host-device`, `HttpOnly`, `Secure`,
//!   `SameSite=Lax`, `Max-Age` = [`FORGET_AFTER`].
//! - On `true` from [`alert`], mail the user (time, approximate place, browser) with a "this was not
//!   me" link: `email_link::issue(Purpose::RevokeAll, now)`. Accepted, it gives
//!   `Next::AllSessionsRevoked`: end every session of the account and ask for a new password.
//! - Never call [`alert`] for a failed attempt with [`Attempt::Succeeded`]; a failed attempt
//!   neither alerts nor issues a cookie.
//!
//! # Example
//!
//! ```
//! use auth::device::{alert, classify, issue, Attempt, Seen};
//! use time::OffsetDateTime;
//!
//! let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
//! let issued = issue(now);
//! let known = [issued.known.clone()];
//! let seen = classify(&known, Some(issued.cookie.expose()), now);
//! assert_eq!(seen, Seen::Known);
//! assert!(!alert(Attempt::Succeeded, seen));
//! assert!(alert(Attempt::Succeeded, classify(&known, None, now)));
//! assert!(!alert(Attempt::Failed, Seen::Missing));
//! # Ok::<(), time::error::ComponentRange>(())
//! ```

use time::{Duration, OffsetDateTime};

use crate::constant_time_eq;
use crate::token::{self, Token};

/// A device not seen for this long is forgotten (counts as [`Seen::New`]); also the cookie's
/// `Max-Age`. 400 days is the longest cookie lifetime current browsers keep.
pub const FORGET_AFTER: Duration = Duration::days(400);

/// One device the user signed in from: the row the app stores per user. Digest only, never the
/// cookie value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownDevice {
    /// SHA-256 of the device cookie value ([`token::Token::digest`]).
    pub digest: Vec<u8>,
    /// The first successful sign-in from it.
    pub first_seen: OffsetDateTime,
    /// The last successful sign-in from it.
    pub last_seen: OffsetDateTime,
}

/// A new device cookie: the value to set once, and the row to store.
#[derive(Clone, Debug)]
pub struct Issued {
    /// The cookie value.
    pub cookie: Token,
    /// The row to store for the user.
    pub known: KnownDevice,
}

/// A fresh device cookie at `now`.
#[must_use]
pub fn issue(now: OffsetDateTime) -> Issued {
    let cookie = Token::generate();
    let known = KnownDevice {
        digest: cookie.digest(),
        first_seen: now,
        last_seen: now,
    };
    Issued { cookie, known }
}

/// What the browser's device cookie says about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Seen {
    /// A device of this user, seen within [`FORGET_AFTER`].
    Known,
    /// A well-formed cookie that is not one of this user's devices, or one forgotten.
    New,
    /// No cookie, or one that cannot be ours (malformed).
    Missing,
}

/// Classify the received device cookie against the user's known devices at `now`. Never panics on
/// any received text; compares digests in constant time.
#[must_use]
pub fn classify(known: &[KnownDevice], received: Option<&str>, now: OffsetDateTime) -> Seen {
    let Some(digest) = received.and_then(token::digest_of_received) else {
        return Seen::Missing;
    };
    let recent = |d: &KnownDevice| {
        d.last_seen
            .checked_add(FORGET_AFTER)
            .is_none_or(|forget_at| now < forget_at)
    };
    // Every row is compared, so the time does not tell which one matched.
    let matched = known.iter().fold(false, |found, d| {
        found | (constant_time_eq(&d.digest, &digest) & recent(d))
    });
    if matched { Seen::Known } else { Seen::New }
}

/// How the sign-in attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Attempt {
    /// Every factor the policy asked for was passed.
    Succeeded,
    /// Refused at any step.
    Failed,
}

/// Whether to send the new-device alert: only after a [`Attempt::Succeeded`] sign-in from a
/// [`Seen::New`] or [`Seen::Missing`] device. A failed attempt never alerts.
#[must_use]
pub const fn alert(attempt: Attempt, seen: Seen) -> bool {
    matches!(attempt, Attempt::Succeeded) && !matches!(seen, Seen::Known)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forget_after_at_the_end_of_time_never_panics() {
        let end = OffsetDateTime::new_utc(time::Date::MAX, time::Time::MIDNIGHT);
        let issued = issue(end);
        assert_eq!(
            classify(&[issued.known], Some(issued.cookie.expose()), end),
            Seen::Known
        );
    }
}

//! Known devices for the new-device sign-in alert: rank 2 of `docs/design/login-methods.md`
//! (NIST SP 800-63B-4 §4.6 notifications, ASVS 5 6.3.5 "notify users of suspicious sign-ins").
//!
//! After a sign-in the app gives the browser a long-lived device cookie ([`issue`]) and stores its
//! digest per user ([`KnownDevice`]). At the next sign-in, [`classify`] tells whether the browser is
//! one the user signed in from before ([`Seen::Known`]), sent a cookie that is not this user's or
//! was forgotten ([`Seen::New`]), or sent none ([`Seen::Missing`]). [`alert`] then says whether to
//! mail the user: after a sign-in, or a right password with a failed second factor, from a new or
//! cookie-less browser; never after a wrong password, so guessing passwords never floods a mailbox.
//!
//! # What the app does
//!
//! - After a successful sign-in (both factors done): [`classify`], then [`alert`]. On
//!   [`Seen::Known`] call [`rotate`] and replace the row at [`Rotation::index`]; otherwise [`issue`]
//!   and add [`Issued::known`]. Either way set the new [`Issued::cookie`], `HttpOnly`, `Secure`,
//!   `SameSite=Lax`, `Path=/`, no `Domain` (a browser drops a `__Host-` cookie without these),
//!   `Max-Age` = [`FORGET_AFTER`]. A provider sign-in (`oidc`, a company broker) is a successful
//!   sign-in too.
//! - Name the cookie per account, `__Host-device-<first 16 hex of SHA-256(user id)>`, so two people
//!   sharing a browser do not overwrite each other's. Never count another account's cookie as a known
//!   device of this one.
//! - Keep at most 20 rows per user, the oldest `last_seen` out first.
//! - On a right password with a failed second factor call [`alert`] with
//!   [`Attempt::SecondFactorFailed`]; issue no cookie and add no row.
//! - On `true` from [`alert`], mail the user (time, approximate place, browser) with a "this was not
//!   me" link: `email_link::issue(Purpose::RevokeAll, now)`. Send the first mail at once and collapse
//!   further ones within an hour into one summary. Accepted, the link gives
//!   `Next::AllSessionsRevoked`: end every session of the account, delete all its device rows and ask
//!   for a new password (for a provider-only account: tell them to contact the provider's
//!   administrator; the provider's session is not the app's to end).
//! - A wrong password neither alerts nor issues a cookie.
//! - Mail every change of a way in as well, never collapsed ([`crate::mail::MailKind`]); a changed
//!   address also mails the old one.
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
    // Every row is compared, so the time does not tell which one matched.
    let matched = known.iter().fold(false, |found, d| {
        found | (constant_time_eq(&d.digest, &digest) & recent(d, now))
    });
    if matched { Seen::Known } else { Seen::New }
}

/// Whether the row is not forgotten yet at `now`.
fn recent(d: &KnownDevice, now: OffsetDateTime) -> bool {
    d.last_seen
        .checked_add(FORGET_AFTER)
        .is_none_or(|forget_at| now < forget_at)
}

/// The replacement for a known device's cookie.
#[derive(Clone, Debug)]
pub struct Rotation {
    /// The position in `known` of the row [`Issued::known`] replaces.
    pub index: usize,
    /// The new cookie and row; [`KnownDevice::first_seen`] is the old row's.
    pub issued: Issued,
}

/// A new cookie for the known device that sent `received`, so a copy of the old cookie stops counting
/// as [`Seen::Known`]. `None` when [`classify`] would not answer [`Seen::Known`]; then [`issue`].
#[must_use]
pub fn rotate(
    known: &[KnownDevice],
    received: Option<&str>,
    now: OffsetDateTime,
) -> Option<Rotation> {
    let digest = received.and_then(token::digest_of_received)?;
    // Every row is compared, as in `classify`.
    let index = known.iter().enumerate().fold(None, |found, (i, d)| {
        let matched = constant_time_eq(&d.digest, &digest) & recent(d, now);
        if matched { Some(i) } else { found }
    })?;
    let mut issued = issue(now);
    issued.known.first_seen = known.get(index)?.first_seen;
    Some(Rotation { index, issued })
}

/// How the sign-in attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Attempt {
    /// Every factor the policy asked for was passed.
    Succeeded,
    /// Refused at the first factor (a wrong password, an unknown login, a throttle).
    Failed,
    /// The password was right and the second factor was not passed: a sign that the password is
    /// known to someone.
    SecondFactorFailed,
}

/// Whether to mail the user: after a [`Attempt::Succeeded`] or [`Attempt::SecondFactorFailed`]
/// attempt from a [`Seen::New`] or [`Seen::Missing`] device. A [`Attempt::Failed`] one never alerts.
#[must_use]
pub const fn alert(attempt: Attempt, seen: Seen) -> bool {
    !matches!(attempt, Attempt::Failed) && !matches!(seen, Seen::Known)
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

//! One-time e-mail links: verify an address, start a recovery, accept an invite, sign in instead
//! of the password, or end every session from a new-device alert ("this was not me"). The rules of `docs/design/login-methods.md` ("E-mail one-time link") as code;
//! the app stores the row, sends the mail and serves the routes.
//!
//! A link names one [`Purpose`]; [`issue`] gives the token for the mail and the row to store
//! ([`Stored`], digests only). When the link comes back, [`check`] turns the stored row, what the
//! client sent ([`Received`]) and `now` into an [`Outcome`]. The crate reads no clock and keeps no
//! state.
//!
//! A [`Purpose::SignIn`] link is bound to the browser that asked for it: [`issue`] also gives a
//! binding value for an `HttpOnly`, `Secure`, `SameSite=Strict` cookie, and an 8-digit [`Code`] for
//! the mail. Opened in that browser, the link works; opened on another device it is refused with
//! [`Refusal::WrongBinding`] (say "type the code on the device where you asked"), and the code typed
//! in the asking browser works instead. Five wrong codes kill the link.
//!
//! # What the app does
//!
//! - Store [`Issued::stored`]; send [`Issued::token`] in the link and [`Issued::code`] in the mail;
//!   set [`Issued::binding`] as the cookie. One live link per address and purpose: a new one replaces
//!   the old row.
//! - The link is `https://<configured public URL>/<route>#token=<token>`: the host never comes from
//!   the request's `Host`, and the token travels in the fragment, so it reaches no server log.
//! - `GET` of the route shows a page with one button and never spends the link (mail scanners open
//!   links); the button `POST`s the token from the fragment. Send `Referrer-Policy: no-referrer`.
//! - The request route answers the same, in the same time, for known and unknown addresses ("if an
//!   account exists, we sent a link") and queues the mail. Rate-limit it per address and per client
//!   address ([`crate::throttle`]); count a refused token or code there too.
//! - [`Outcome::Accepted`]: spend the row with one conditional
//!   `UPDATE ... SET spent = 1 WHERE digest = ? AND spent = 0`; zero rows updated means another
//!   request spent it first: refuse. Then act on the [`Next`] step.
//! - A typed code ([`Received::Code`]): reserve the attempt *before* the check, with one conditional
//!   `UPDATE ... SET wrong_codes = wrong_codes + 1 WHERE digest = ? AND wrong_codes < 5`; zero rows
//!   updated: refuse. Then call [`check`] with the row as read before that update. A read, check and
//!   write afterwards lets parallel guesses all see the same count, so the limit of five would not
//!   hold. The column counts code attempts, so an accepted code uses one too; the link is spent then
//!   anyway.
//!
//! # A sign-in link is a first factor only
//!
//! Offer sign-in links only when the app's second-factor policy is `Required`
//! (`second_factor::may_offer_email_sign_in`). Otherwise the mailbox alone would be the whole
//! account, which the design note rejects.
//!
//! [`Next::FirstFactorPassed`] replaces the password step, nothing more: run
//! `second_factor::decide_login(Login::EmailLink, ..)` exactly as after a password. It never
//! satisfies a second factor, a step-up or a factor change (NIST SP 800-63B §3.1.3.1, ASVS 5 V6.6):
//! there is no conversion from an outcome here into a step-up proof.
//!
//! ```compile_fail
//! use auth::email_link::Next;
//! use auth::step_up::Grant;
//! let grant: Grant = Next::FirstFactorPassed.into();
//! ```
//!
//! # Example
//!
//! ```
//! use auth::email_link::{check, issue, Next, Outcome, Purpose, Received};
//! use time::OffsetDateTime;
//!
//! let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
//! let issued = issue(Purpose::VerifyEmail, now);
//! let received = Received::Link {
//!     purpose: Purpose::VerifyEmail,
//!     token: issued.token.expose(),
//!     binding: None,
//! };
//! assert_eq!(
//!     check(&issued.stored, &received, now),
//!     Outcome::Accepted(Next::AddressConfirmed)
//! );
//! # Ok::<(), time::error::ComponentRange>(())
//! ```

use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constant_time_eq;
use crate::token::{self, Token};

/// Digits of a sign-in code.
pub const CODE_DIGITS: usize = 8;

/// Wrong codes that kill a link.
pub const MAX_WRONG_CODES: u8 = 5;

/// Codes are drawn from `0..CODE_SPACE`.
const CODE_SPACE: u32 = 100_000_000;

/// Random `u32` values below this are used, the rest are redrawn: `42 * CODE_SPACE`, the largest
/// multiple of the code space below `2^32`, so every code is equally likely (no modulo bias).
const ACCEPT_BELOW: u32 = 42 * CODE_SPACE;

/// What a link is for. A link for one purpose is refused for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Purpose {
    /// Confirm that the user reads this address.
    VerifyEmail,
    /// Start an account recovery (password reset); the second factor is still asked.
    Reset,
    /// Sign in instead of the password; bound to the asking browser; a first factor only.
    SignIn,
    /// Accept an invitation sent to this address.
    Invite,
    /// "This was not me" from a new-device alert ([`crate::device`]): end every session of the
    /// account and ask for a new password.
    RevokeAll,
}

impl Purpose {
    /// Every purpose.
    pub const ALL: [Self; 5] = [
        Self::VerifyEmail,
        Self::Reset,
        Self::SignIn,
        Self::Invite,
        Self::RevokeAll,
    ];

    /// The default lifetime: sign-in 15 min, reset 30 min, verify, invite and revoke-all 24 h
    /// (NIST's ceiling for a mailed recovery code). An app may shorten [`Stored::expires_at`] after
    /// [`issue`].
    #[must_use]
    pub const fn lifetime(self) -> Duration {
        match self {
            Self::SignIn => Duration::minutes(15),
            Self::Reset => Duration::minutes(30),
            Self::VerifyEmail | Self::Invite | Self::RevokeAll => Duration::hours(24),
        }
    }

    /// A stable lower-case name for a database column: `verify_email`, `reset`, `sign_in`,
    /// `invite`, `revoke_all`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifyEmail => "verify_email",
            Self::Reset => "reset",
            Self::SignIn => "sign_in",
            Self::Invite => "invite",
            Self::RevokeAll => "revoke_all",
        }
    }

    /// The purpose named by [`Purpose::as_str`], else `None`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }

    const fn binds(self) -> bool {
        matches!(self, Self::SignIn)
    }
}

/// An 8-digit sign-in code for the mail; zeroized on drop, `Debug` hides it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Code(String);

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Code(..)")
    }
}

impl Code {
    fn generate() -> Self {
        loop {
            if let Some(code) = code_from(u32::from_le_bytes(crate::random::bytes::<4>())) {
                return code;
            }
        }
    }

    /// The text for the mail (8 digits).
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// The code for one random `u32`, or `None` when it falls in the biased tail and must be redrawn.
fn code_from(random: u32) -> Option<Code> {
    (random < ACCEPT_BELOW).then(|| Code(format!("{:08}", random % CODE_SPACE)))
}

/// The row the app stores for one link: digests only, never the token, binding or code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// What the link is for.
    pub purpose: Purpose,
    /// SHA-256 of the token ([`token::Token::digest`]); the lookup key.
    pub digest: Vec<u8>,
    /// SHA-256 of the binding cookie value; `Some` for [`Purpose::SignIn`] only.
    pub binding_digest: Option<Vec<u8>>,
    /// SHA-256 of the code, salted with [`Stored::digest`]; `Some` for [`Purpose::SignIn`] only.
    pub code_digest: Option<Vec<u8>>,
    /// The first moment the link no longer works.
    pub expires_at: OffsetDateTime,
    /// Spent: accepted once already.
    pub spent: bool,
    /// Wrong codes so far; [`MAX_WRONG_CODES`] kills the link.
    pub wrong_codes: u8,
}

/// A new link: the secrets to hand out once, and the row to store.
#[derive(Clone, Debug)]
pub struct Issued {
    /// For the link's fragment (`#token=`).
    pub token: Token,
    /// For the binding cookie; `Some` for [`Purpose::SignIn`] only.
    pub binding: Option<Token>,
    /// For the mail ("or type this code where you asked"); `Some` for [`Purpose::SignIn`] only.
    pub code: Option<Code>,
    /// The row to store.
    pub stored: Stored,
}

/// Issue a link for `purpose` at `now`, expiring after [`Purpose::lifetime`].
#[must_use]
pub fn issue(purpose: Purpose, now: OffsetDateTime) -> Issued {
    let token = Token::generate();
    let digest = token.digest();
    let (binding, code) = if purpose.binds() {
        (Some(Token::generate()), Some(Code::generate()))
    } else {
        (None, None)
    };
    let stored = Stored {
        purpose,
        binding_digest: binding.as_ref().map(Token::digest),
        code_digest: code.as_ref().map(|c| code_digest(&digest, c.expose())),
        digest,
        // Past the last representable date the link is born expired: fail closed, never panic.
        expires_at: now.checked_add(purpose.lifetime()).unwrap_or(now),
        spent: false,
        wrong_codes: 0,
    };
    Issued {
        token,
        binding,
        code,
        stored,
    }
}

/// What a client sent back, as the app's route received it. `Debug` shows the kind and the purpose
/// only: the token, the code and the binding cookie are secrets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Received<'a> {
    /// The `POST` from the confirm page: the token from the fragment and, for a sign-in, the
    /// binding cookie if the browser has one.
    Link {
        /// The purpose of the route that received it.
        purpose: Purpose,
        /// The token text.
        token: &'a str,
        /// The binding cookie's value, if any.
        binding: Option<&'a str>,
    },
    /// A code typed in the asking browser (the app finds the row by the binding cookie's digest).
    Code {
        /// The purpose of the route that received it.
        purpose: Purpose,
        /// The binding cookie's value, if any.
        binding: Option<&'a str>,
        /// The typed code; spaces and `-` are ignored.
        code: &'a str,
    },
}

impl std::fmt::Debug for Received<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::Link { .. } => "Link",
            Self::Code { .. } => "Code",
        };
        f.debug_struct(kind)
            .field("purpose", &self.purpose())
            .finish_non_exhaustive()
    }
}

impl Received<'_> {
    const fn purpose(&self) -> Purpose {
        match *self {
            Self::Link { purpose, .. } | Self::Code { purpose, .. } => purpose,
        }
    }

    const fn binding(&self) -> Option<&str> {
        match *self {
            Self::Link { binding, .. } | Self::Code { binding, .. } => binding,
        }
    }
}

/// What the app does after an accepted link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Next {
    /// [`Purpose::VerifyEmail`]: mark the address confirmed.
    AddressConfirmed,
    /// [`Purpose::Invite`]: let the user create the account for this address.
    InviteAccepted,
    /// [`Purpose::Reset`]: let the user set a new password, after the second factor or a recovery
    /// code (a reset never bypasses an enrolled factor, ASVS 5 6.4.3); send an alert.
    RecoveryStarted,
    /// [`Purpose::SignIn`]: the password step is passed, nothing more. Run
    /// `second_factor::decide_login(Login::EmailLink, ..)` as after a password.
    FirstFactorPassed,
    /// [`Purpose::RevokeAll`]: end every session of the account (this browser's too), require a
    /// new password at the next sign-in, and alert the user that it was done.
    AllSessionsRevoked,
}

/// Why a link was refused. Fit for a log; show the user one generic message except for
/// [`Refusal::WrongBinding`] ("type the code on the device where you asked").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// The link is for another purpose than the route.
    WrongPurpose,
    /// The token is malformed or not this row's.
    WrongToken,
    /// Already accepted once.
    Spent,
    /// Past [`Stored::expires_at`].
    Expired,
    /// A sign-in link without the asking browser's binding cookie (another device).
    WrongBinding,
    /// A wrong code (the attempt was already reserved, see the module docs); at `remaining == 0`
    /// the link is dead.
    WrongCode {
        /// Codes left before the link dies.
        remaining: u8,
    },
    /// [`MAX_WRONG_CODES`] wrong codes were typed: the link is dead.
    TooManyCodes,
    /// A code for a link that has none (every purpose but [`Purpose::SignIn`]).
    NoCode,
}

/// The result of [`check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Accepted: spend the row, then do [`Next`].
    Accepted(Next),
    /// Refused; nothing is spent.
    Refused(Refusal),
}

/// Check a received link or code against its stored row at `now`.
///
/// Order: purpose, token (for a link), spent, dead by codes, expiry, binding (sign-in), code. Never
/// panics on any received text.
#[must_use]
pub fn check(stored: &Stored, received: &Received<'_>, now: OffsetDateTime) -> Outcome {
    match refusal(stored, received, now) {
        Some(why) => Outcome::Refused(why),
        None => Outcome::Accepted(match stored.purpose {
            Purpose::VerifyEmail => Next::AddressConfirmed,
            Purpose::Invite => Next::InviteAccepted,
            Purpose::Reset => Next::RecoveryStarted,
            Purpose::SignIn => Next::FirstFactorPassed,
            Purpose::RevokeAll => Next::AllSessionsRevoked,
        }),
    }
}

fn refusal(stored: &Stored, received: &Received<'_>, now: OffsetDateTime) -> Option<Refusal> {
    if received.purpose() != stored.purpose {
        return Some(Refusal::WrongPurpose);
    }
    if let Received::Link { token, .. } = *received {
        let ours =
            token::digest_of_received(token).is_some_and(|d| constant_time_eq(&d, &stored.digest));
        if !ours {
            return Some(Refusal::WrongToken);
        }
    }
    if stored.spent {
        return Some(Refusal::Spent);
    }
    if stored.wrong_codes >= MAX_WRONG_CODES {
        return Some(Refusal::TooManyCodes);
    }
    if now >= stored.expires_at {
        return Some(Refusal::Expired);
    }
    if let Some(expected) = &stored.binding_digest {
        let bound = received
            .binding()
            .and_then(token::digest_of_received)
            .is_some_and(|d| constant_time_eq(&d, expected));
        if !bound {
            return Some(Refusal::WrongBinding);
        }
    } else if stored.purpose.binds() {
        return Some(Refusal::WrongBinding);
    }
    if let Received::Code { code, .. } = *received {
        let Some(expected) = &stored.code_digest else {
            return Some(Refusal::NoCode);
        };
        let typed: String = code.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
        let well_formed = typed.len() == CODE_DIGITS && typed.bytes().all(|b| b.is_ascii_digit());
        if !(well_formed && constant_time_eq(&code_digest(&stored.digest, &typed), expected)) {
            let remaining = MAX_WRONG_CODES.saturating_sub(stored.wrong_codes.saturating_add(1));
            return Some(Refusal::WrongCode { remaining });
        }
    }
    None
}

/// SHA-256 of the code, salted with the token digest: the code is bound to its link.
fn code_digest(token_digest: &[u8], code: &str) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(b"auth.email_link.code:");
    hash.update(token_digest);
    hash.update(code.as_bytes());
    hash.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_limit_is_a_multiple_of_the_code_space_and_the_largest_one() {
        assert_eq!(ACCEPT_BELOW % CODE_SPACE, 0);
        assert!(u64::from(ACCEPT_BELOW) + u64::from(CODE_SPACE) > u64::from(u32::MAX));
    }

    #[test]
    fn the_biased_tail_is_redrawn_and_the_rest_maps_evenly() {
        assert!(code_from(ACCEPT_BELOW).is_none());
        assert!(code_from(u32::MAX).is_none());
        assert_eq!(
            code_from(0).map(|c| c.expose().to_owned()).as_deref(),
            Some("00000000")
        );
        assert_eq!(
            code_from(ACCEPT_BELOW - 1)
                .map(|c| c.expose().to_owned())
                .as_deref(),
            Some("99999999")
        );
        // Every code has exactly 42 preimages: the same count for the first and the last code.
        let preimages = |code: u32| {
            (0..42)
                .filter(|k| code_from(k * CODE_SPACE + code).is_some())
                .count()
        };
        assert_eq!(preimages(0), 42);
        assert_eq!(preimages(CODE_SPACE - 1), 42);
    }

    #[test]
    fn generated_codes_are_eight_digits() {
        for _ in 0..200 {
            let code = Code::generate();
            assert_eq!(code.expose().len(), CODE_DIGITS);
            assert!(code.expose().bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn debug_hides_the_code() {
        assert_eq!(
            format!("{:?}", code_from(1234).expect("in range")),
            "Code(..)"
        );
    }

    #[test]
    fn issue_at_the_end_of_time_is_born_expired_not_a_panic() {
        let issued = issue(
            Purpose::Invite,
            OffsetDateTime::new_utc(time::Date::MAX, time::Time::MIDNIGHT),
        );
        assert_eq!(
            issued.stored.expires_at,
            OffsetDateTime::new_utc(time::Date::MAX, time::Time::MIDNIGHT)
        );
    }

    #[test]
    fn purpose_names_round_trip() {
        for p in Purpose::ALL {
            assert_eq!(Purpose::parse(p.as_str()), Some(p));
        }
        assert_eq!(Purpose::parse("SignIn"), None);
    }
}

//! Risk-based step-up: how much proof a request asks for, from what the server saw and from hints.
//! Design: `docs/design/company-sso-and-risk-step-up.md` (part 2).
//!
//! Every rule gives a [`Demand`] and the answer is the highest one, so a signal can only raise what is
//! asked. Nothing gives a discount, a known device included. Only a fresh [`step_up::Grant`] satisfies a
//! demand, and it answers a [`Hint`] only when it is newer than the hint. A spoofable signal (address,
//! country, `User-Agent`) is only ever a hint. Unknown is the worst value of its rule.
//!
//! | Condition | [`Class::Read`] | `SensitiveRead`, `Write` | [`Class::Manage`] |
//! | --- | --- | --- | --- |
//! | nothing raised | none | none | step-up |
//! | session older than [`Limits::write_age`] | none | step-up | step-up |
//! | a hint newer than the grant | none | step-up | strong step-up |
//! | device [`SessionDevice::Missing`] or `Unknown` | none | step-up | strong step-up |
//! | failed second steps at the limit, or unknown | none | step-up | strong step-up |
//! | device [`SessionDevice::Other`] | step-up | strong step-up | sign in again |
//! | session times absent or in the future | sign in again | sign in again | sign in again |
//!
//! A grant satisfies [`Demand::StepUp`] by any method and [`Demand::StrongStepUp`] only by a passkey or
//! a TOTP code; nothing but a new sign-in satisfies [`Demand::SignInAgain`]. A step-up never widens a
//! capped session ([`crate::session_cap`] does that).
//!
//! # What the app does
//!
//! - Classify the action ([`Class`]); an action it cannot classify is [`Class::Manage`].
//! - Call [`assess`]. On [`Demand::StepUp`] or [`Demand::StrongStepUp`] offer [`methods`] through
//!   [`step_up::StepUp::with_methods`]; an empty list means refuse.
//! - A hint lookup that failed gives no hint. Keep raw addresses and places out of the library: it sees
//!   [`HintKind`] only.
//!
//! # Example
//!
//! ```
//! use auth::risk::{assess, Demand, Limits, Observed, SessionDevice};
//! use auth::session::Times;
//! use auth::session_cap::Class;
//! use time::OffsetDateTime;
//!
//! let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
//! let seen = Observed {
//!     class: Class::Write,
//!     times: Some(Times { created_at: now, last_seen: now }),
//!     grant: None,
//!     device: SessionDevice::Same,
//!     failed_second_steps: Some(0),
//! };
//! assert_eq!(assess(&seen, &[], &Limits::default(), now).demand, Demand::None);
//! # Ok::<(), time::error::ComponentRange>(())
//! ```

use time::{Duration, OffsetDateTime};

use crate::session::Times;
use crate::session_cap::Class;
use crate::step_up::{self, Method};

/// How much proof is asked for; a later variant is stricter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Demand {
    /// Let the request through.
    None,
    /// A fresh step-up by any method.
    StepUp,
    /// A fresh step-up by a passkey or a TOTP code.
    StrongStepUp,
    /// End the session and sign in again.
    SignInAgain,
}

/// The session's device cookie on this request, against the one stored at sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionDevice {
    /// The same device.
    Same,
    /// A different cookie: the session may have moved to another browser.
    Other,
    /// No cookie.
    Missing,
    /// The app could not tell.
    Unknown,
}

/// What a spoofable signal says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum HintKind {
    /// An address block not seen for this account.
    NewNetwork,
    /// A country not seen for this account.
    NewCountry,
    /// An address on a block list.
    ListedAddress,
    /// Two places too far apart for the time between them.
    ImpossibleTravel,
    /// A `User-Agent` that changed within the session.
    NewUserAgent,
}

/// A spoofable signal: it can only raise the demand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hint {
    /// What was noticed.
    pub kind: HintKind,
    /// When the app first noticed it in this session.
    pub at: OffsetDateTime,
}

/// What the server itself knows about the request and its session.
#[derive(Clone, Copy, Debug)]
pub struct Observed<'a> {
    /// The class of the action asked for.
    pub class: Class,
    /// The session's times; `None` when the app has none.
    pub times: Option<Times>,
    /// The session's last step-up.
    pub grant: Option<&'a step_up::Grant>,
    /// The device cookie of this request.
    pub device: SessionDevice,
    /// Failed second steps of this account in the app's window ([`crate::throttle`]); `None` when the
    /// count could not be read.
    pub failed_second_steps: Option<usize>,
}

/// The numbers of the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// A session older than this asks for a step-up before anything but reading.
    pub write_age: Duration,
    /// This many failed second steps raise the demand.
    pub failed_second_steps: usize,
}

impl Default for Limits {
    /// 12 hours and 3 failures.
    fn default() -> Self {
        Self {
            write_age: Duration::hours(12),
            failed_second_steps: 3,
        }
    }
}

/// Why something is asked, for the app's log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Reason {
    /// The action manages who may do what.
    Manage,
    /// The session is older than [`Limits::write_age`].
    OldSession,
    /// A hint the grant does not answer.
    Hint(HintKind),
    /// The device cookie is other than at sign-in, missing or unknown.
    Device,
    /// Too many failed second steps, or an unknown count.
    FailedSecondSteps,
    /// The session's times are absent or in the future.
    SessionTimes,
}

/// The demand and the rules that asked for something the grant does not answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    /// The highest demand of all rules.
    pub demand: Demand,
    /// Sorted, without repeats; empty when `demand` is [`Demand::None`].
    pub reasons: Vec<Reason>,
}

/// What `demand` still asks for after `grant`, which must be newer than `after` when given.
fn unmet(
    demand: Demand,
    grant: Option<&step_up::Grant>,
    after: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Demand {
    let answers = grant.is_some_and(|g| {
        g.is_fresh(now)
            && after.is_none_or(|at| g.granted_at > at)
            && match demand {
                Demand::None | Demand::StepUp => true,
                Demand::StrongStepUp => g.method != Method::Password,
                Demand::SignInAgain => false,
            }
    });
    if answers { Demand::None } else { demand }
}

/// The demand of one rule row for `class`.
const fn column(class: Class, read: Demand, write: Demand, manage: Demand) -> Demand {
    match class {
        Class::Read => read,
        Class::SensitiveRead | Class::Write => write,
        Class::Manage => manage,
    }
}

/// How much proof the request asks for. Pure: the app passes `now`.
#[must_use]
pub fn assess(
    seen: &Observed<'_>,
    hints: &[Hint],
    limits: &Limits,
    now: OffsetDateTime,
) -> Assessment {
    use Demand::{None as Pass, SignInAgain, StepUp, StrongStepUp};

    let class = seen.class;
    let raised = column(class, Pass, StepUp, StrongStepUp);
    let mut rules = vec![(
        Reason::Manage,
        column(class, Pass, Pass, StepUp),
        Option::None,
    )];
    match seen.times {
        Some(times) if times.created_at <= now && times.last_seen <= now => {
            if now - times.created_at > limits.write_age {
                rules.push((
                    Reason::OldSession,
                    column(class, Pass, StepUp, StepUp),
                    Option::None,
                ));
            }
        }
        _ => rules.push((Reason::SessionTimes, SignInAgain, Option::None)),
    }
    rules.extend(
        hints
            .iter()
            .map(|h| (Reason::Hint(h.kind), raised, Some(h.at))),
    );
    match seen.device {
        SessionDevice::Same => {}
        SessionDevice::Missing | SessionDevice::Unknown => {
            rules.push((Reason::Device, raised, Option::None));
        }
        SessionDevice::Other => rules.push((
            Reason::Device,
            column(class, StepUp, StrongStepUp, SignInAgain),
            Option::None,
        )),
    }
    if seen
        .failed_second_steps
        .is_none_or(|n| n >= limits.failed_second_steps)
    {
        rules.push((Reason::FailedSecondSteps, raised, Option::None));
    }

    let mut demand = Pass;
    let mut reasons = Vec::new();
    for (reason, asked, after) in rules {
        let left = unmet(asked, seen.grant, after, now);
        if left != Pass {
            demand = demand.max(left);
            reasons.push(reason);
        }
    }
    reasons.sort_unstable();
    reasons.dedup();
    Assessment { demand, reasons }
}

/// The step-up methods to offer for `demand` out of the account's `available` ones. A strong step-up
/// takes the passkey when there is one, else TOTP, never the password. Empty means refuse, never "let
/// through": also for [`Demand::None`] (nothing to offer) and [`Demand::SignInAgain`].
#[must_use]
pub fn methods(demand: Demand, available: &[Method]) -> Vec<Method> {
    match demand {
        Demand::StepUp => available.to_vec(),
        Demand::StrongStepUp => [Method::Passkey, Method::Totp]
            .into_iter()
            .find(|m| available.contains(m))
            .into_iter()
            .collect(),
        Demand::None | Demand::SignInAgain => Vec::new(),
    }
}

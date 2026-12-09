//! When a signed-in session ends: an idle timeout and an absolute lifetime (OWASP Session
//! Management Cheat Sheet, "Session Expiration"; NIST SP 800-63B-4 reauthentication limits).
//!
//! The library keeps no session: the app stores each one with [`Times`] next to the digest of its
//! [`crate::token::Token`], and asks [`Policy`]. Both limits come from the app; there is no default.
//!
//! # What the app does
//!
//! - At sign-in: store `created_at = last_seen = now`. Never move `created_at` afterwards.
//! - At each request: [`Policy::check`]. On [`Status::Live`] set `last_seen` to `now`; on
//!   [`Status::Expired`] delete the row and refuse.
//! - Now and then: [`Policy::cutoffs`], then delete the rows at or before either bound, for example
//!   `DELETE FROM session WHERE created_at <= $1 OR last_seen <= $2` (an absent bound binds as
//!   `NULL`, which matches nothing).
//! - With feature `axum`: return [`Policy::idle_timeout`] from `SessionAuthority::idle_timeout`,
//!   and call [`Policy::check`] in `SessionAuthority::authenticate`.
//!
//! A limit is reached *at* its deadline, not after it. A clock that goes backwards (a `now` before
//! `last_seen` or `created_at`) expires nothing, and it moves no deadline: both are counted from the
//! stored times. A limit of zero or less expires a session at once.
//!
//! # Example
//!
//! ```
//! use auth::session::{Expiry, Policy, Status, Times};
//! use time::{Duration, OffsetDateTime};
//!
//! let policy = Policy::new(Duration::hours(1), Duration::hours(24));
//! let signed_in = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
//! let times = Times { created_at: signed_in, last_seen: signed_in };
//! assert_eq!(
//!     policy.check(&times, signed_in + Duration::minutes(59)),
//!     Status::Live { expires_at: signed_in + Duration::hours(1) }
//! );
//! assert_eq!(
//!     policy.check(&times, signed_in + Duration::hours(1)),
//!     Status::Expired(Expiry::Idle)
//! );
//! # Ok::<(), time::error::ComponentRange>(())
//! ```

use time::{Duration, OffsetDateTime};

/// The two times of one session that the app stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Times {
    /// When the user signed in; never changes.
    pub created_at: OffsetDateTime,
    /// The last request that found the session live.
    pub last_seen: OffsetDateTime,
}

/// Which limit ended a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Expiry {
    /// No request for the idle timeout.
    Idle,
    /// The absolute lifetime since sign-in is over, however active the session was. Reported when
    /// both limits are reached.
    Lifetime,
}

/// The result of [`Policy::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// The session is good.
    Live {
        /// The earlier of the two deadlines if no further request comes. A deadline past the last
        /// representable time is given as that time.
        expires_at: OffsetDateTime,
    },
    /// The session is over.
    Expired(Expiry),
}

/// The bounds for deleting expired sessions at one moment, from [`Policy::cutoffs`]. A session is
/// expired when its `created_at` is at or before [`Cutoffs::created_at`], or its `last_seen` is at
/// or before [`Cutoffs::last_seen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cutoffs {
    /// `None` when no stored time is old enough.
    pub created_at: Option<OffsetDateTime>,
    /// `None` when no stored time is old enough.
    pub last_seen: Option<OffsetDateTime>,
}

/// The session limits of one app.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Policy {
    idle_timeout: Duration,
    lifetime: Duration,
}

impl Policy {
    /// End a session after `idle_timeout` without a request, and `lifetime` after sign-in in any
    /// case. A negative limit counts as zero.
    #[must_use]
    pub fn new(idle_timeout: Duration, lifetime: Duration) -> Self {
        Self {
            idle_timeout: idle_timeout.max(Duration::ZERO),
            lifetime: lifetime.max(Duration::ZERO),
        }
    }

    /// The longest pause between two requests.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// The longest a session lasts from sign-in.
    #[must_use]
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// Whether the session with these times is still good at `now`. Never panics.
    #[must_use]
    pub fn check(&self, times: &Times, now: OffsetDateTime) -> Status {
        // `None`: the deadline is past the last representable time, so it is never reached.
        let reached =
            |from: OffsetDateTime, limit| from.checked_add(limit).is_some_and(|at| now >= at);
        if reached(times.created_at, self.lifetime) {
            Status::Expired(Expiry::Lifetime)
        } else if reached(times.last_seen, self.idle_timeout) {
            Status::Expired(Expiry::Idle)
        } else {
            let idle_end = times.last_seen.saturating_add(self.idle_timeout);
            let lifetime_end = times.created_at.saturating_add(self.lifetime);
            Status::Live {
                expires_at: idle_end.min(lifetime_end),
            }
        }
    }

    /// The bounds that select, in the app's store, exactly the sessions [`Policy::check`] calls
    /// expired at `now`.
    #[must_use]
    pub fn cutoffs(&self, now: OffsetDateTime) -> Cutoffs {
        Cutoffs {
            created_at: now.checked_sub(self.lifetime),
            last_seen: now.checked_sub(self.idle_timeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDLE: Duration = Duration::hours(1);
    const LIFETIME: Duration = Duration::hours(24);
    const TICK: Duration = Duration::nanoseconds(1);

    fn at(offset: Duration) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + offset
    }

    fn times(created: Duration, seen: Duration) -> Times {
        Times {
            created_at: at(created),
            last_seen: at(seen),
        }
    }

    fn policy() -> Policy {
        Policy::new(IDLE, LIFETIME)
    }

    #[test]
    fn idle_timeout_is_reached_at_its_deadline() {
        let seen = Duration::hours(2);
        let session = times(Duration::ZERO, seen);
        assert_eq!(
            policy().check(&session, at(seen + IDLE - TICK)),
            Status::Live {
                expires_at: at(seen + IDLE)
            }
        );
        assert_eq!(
            policy().check(&session, at(seen + IDLE)),
            Status::Expired(Expiry::Idle)
        );
    }

    #[test]
    fn lifetime_ends_an_active_session_at_its_deadline() {
        let session = times(Duration::ZERO, LIFETIME - Duration::minutes(1));
        assert_eq!(
            policy().check(&session, at(LIFETIME - TICK)),
            Status::Live {
                expires_at: at(LIFETIME)
            }
        );
        assert_eq!(
            policy().check(&session, at(LIFETIME)),
            Status::Expired(Expiry::Lifetime)
        );
    }

    #[test]
    fn both_limits_reached_report_the_lifetime() {
        let session = times(Duration::ZERO, Duration::ZERO);
        assert_eq!(
            policy().check(&session, at(LIFETIME * 2)),
            Status::Expired(Expiry::Lifetime)
        );
    }

    #[test]
    fn a_clock_going_backwards_expires_nothing_and_moves_no_deadline() {
        let session = times(Duration::hours(10), Duration::hours(10));
        assert_eq!(
            policy().check(&session, at(Duration::hours(-100))),
            Status::Live {
                expires_at: at(Duration::hours(11))
            }
        );
    }

    #[test]
    fn a_limit_of_zero_or_less_expires_at_once() {
        let session = times(Duration::ZERO, Duration::ZERO);
        for limit in [Duration::ZERO, Duration::seconds(-1), Duration::MIN] {
            assert_eq!(
                Policy::new(limit, LIFETIME).check(&session, at(Duration::ZERO)),
                Status::Expired(Expiry::Idle)
            );
            assert_eq!(
                Policy::new(IDLE, limit).check(&session, at(Duration::ZERO)),
                Status::Expired(Expiry::Lifetime)
            );
        }
    }

    #[test]
    fn huge_limits_and_the_ends_of_time_never_panic() {
        let end = OffsetDateTime::new_utc(time::Date::MAX, time::Time::MIDNIGHT);
        let start = OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT);
        let forever = Policy::new(Duration::MAX, Duration::MAX);
        for from in [start, end] {
            let session = Times {
                created_at: from,
                last_seen: from,
            };
            assert!(matches!(forever.check(&session, end), Status::Live { .. }));
        }
        assert_eq!(
            forever.cutoffs(start),
            Cutoffs {
                created_at: None,
                last_seen: None
            }
        );
        assert_eq!(policy().cutoffs(start).last_seen, None);
        assert_eq!(policy().cutoffs(end).last_seen, Some(end - IDLE));
    }

    #[test]
    fn cutoffs_select_exactly_the_expired_sessions() {
        let policies = [
            policy(),
            Policy::new(LIFETIME, IDLE),
            Policy::new(Duration::ZERO, LIFETIME),
        ];
        let offsets: Vec<Duration> = [Duration::ZERO, IDLE, LIFETIME]
            .into_iter()
            .flat_map(|d| [d - TICK, d, d + TICK, -d])
            .collect();
        let now = at(Duration::ZERO);
        for policy in policies {
            let cut = policy.cutoffs(now);
            for &created in &offsets {
                for &seen in &offsets {
                    let session = times(-created, -seen);
                    let deleted = cut.created_at.is_some_and(|c| session.created_at <= c)
                        || cut.last_seen.is_some_and(|c| session.last_seen <= c);
                    let expired = matches!(policy.check(&session, now), Status::Expired(_));
                    assert_eq!(deleted, expired, "{policy:?} {session:?}");
                }
            }
        }
    }
}

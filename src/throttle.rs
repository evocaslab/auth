//! Abuse limits: a sliding-window throttle (answer `429` with `Retry-After`), the account lockout
//! rule, and the store of pending logins (password passed, code not yet).
//!
//! All in memory: they reset on restart and are per process, which is fine for one server. Every
//! function takes `now`, so a test moves the clock. Key a throttle by client address plus identity,
//! never by a constant (one shared bucket is a global off switch), and take the client address from a
//! proxy header only when the peer is the trusted proxy.

use std::collections::HashMap;
use std::sync::Mutex;

use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::token::Token;

/// Lockout rule: `max_failures` consecutive failures (password or second factor) lock the account
/// for `lock_for`. The counter belongs to the account, not the client address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    /// Failures before the lock.
    pub max_failures: i64,
    /// Lock length.
    pub lock_for: Duration,
}

impl Default for LockoutPolicy {
    /// Five failures lock the account for 15 minutes.
    fn default() -> Self {
        Self {
            max_failures: 5,
            lock_for: Duration::minutes(15),
        }
    }
}

impl LockoutPolicy {
    /// The lock end to store after a failure that brings the count to `failures`, if any.
    #[must_use]
    pub fn lock_until(&self, failures: i64, now: OffsetDateTime) -> Option<OffsetDateTime> {
        (failures >= self.max_failures).then(|| now + self.lock_for)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sliding-window throttle: at most `max_attempts` per key within `window`.
#[derive(Debug)]
pub struct Throttle {
    max_attempts: usize,
    window: Duration,
    attempts: Mutex<Attempts>,
}

/// The attempts per key, and when every key was last swept for expired entries.
#[derive(Debug, Default)]
struct Attempts {
    by_key: HashMap<String, Vec<OffsetDateTime>>,
    last_sweep: Option<OffsetDateTime>,
}

impl Throttle {
    /// A throttle allowing `max_attempts` per `window` per key.
    #[must_use]
    pub fn new(max_attempts: usize, window: Duration) -> Self {
        Self {
            max_attempts,
            window,
            attempts: Mutex::new(Attempts::default()),
        }
    }

    /// Login defaults: 10 attempts per 15 minutes per key.
    #[must_use]
    pub fn for_login() -> Self {
        Self::new(10, Duration::minutes(15))
    }

    /// Record an attempt for `key` and tell whether it is allowed. Refused attempts count too, so
    /// hammering extends the wait.
    ///
    /// # Errors
    /// The time to put in `Retry-After`: until the oldest attempt in the window falls out (at least a
    /// second).
    pub fn check(&self, key: &str, now: OffsetDateTime) -> Result<(), Duration> {
        let mut state = lock(&self.attempts);
        let cutoff = now - self.window;
        // Sweep the other keys at most once per window (their expired entries only cost memory);
        // the key being checked is always pruned below, so the answer never depends on the sweep.
        if state.last_sweep.is_none_or(|at| now - at >= self.window) {
            state.by_key.retain(|_, times| {
                times.retain(|t| *t > cutoff);
                !times.is_empty()
            });
            state.last_sweep = Some(now);
        }
        let times = state.by_key.entry(key.to_owned()).or_default();
        times.retain(|t| *t > cutoff);
        if times.len() >= self.max_attempts {
            let oldest = times.iter().copied().min().unwrap_or(now);
            times.push(now);
            // Keep the newest `max_attempts` only: hammering still extends the wait, and one client
            // cannot grow the list.
            let excess = times.len().saturating_sub(self.max_attempts);
            times.drain(..excess);
            return Err((oldest + self.window - now).max(Duration::seconds(1)));
        }
        times.push(now);
        Ok(())
    }

    /// Give back the attempt the last allowed [`Throttle::check`] of `key` recorded, for an attempt
    /// that turned out not to be a failure (a right password): only failures should count.
    pub(crate) fn refund(&self, key: &str) {
        let mut state = lock(&self.attempts);
        if let Some(times) = state.by_key.get_mut(key) {
            times.pop();
            if times.is_empty() {
                state.by_key.remove(key);
            }
        }
    }

    /// Forget a key (after a successful login).
    pub fn clear(&self, key: &str) {
        lock(&self.attempts).by_key.remove(key);
    }

    /// Number of keys currently held (for the sweep test).
    #[cfg(test)]
    fn tracked_keys(&self) -> usize {
        lock(&self.attempts).by_key.len()
    }
}

/// A login that passed the password check and waits for the second factor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending<T> {
    /// What the caller attached (user id, device label, client key).
    pub payload: T,
    /// When it was created.
    pub created_at: OffsetDateTime,
    /// Wrong codes so far.
    pub failures: u32,
}

struct Entry<T> {
    owner: String,
    pending: Pending<T>,
}

/// Pending logins by the digest of their one-time token: 5 minutes, dropped after 5 wrong codes,
/// single use, one per owner (a new password step replaces the old entry).
pub struct PendingStore<T> {
    ttl: Duration,
    max_failures: u32,
    entries: Mutex<HashMap<Vec<u8>, Entry<T>>>,
}

impl<T> std::fmt::Debug for PendingStore<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingStore")
            .field("ttl", &self.ttl)
            .field("max_failures", &self.max_failures)
            .finish_non_exhaustive()
    }
}

impl<T> Default for PendingStore<T> {
    fn default() -> Self {
        Self::new(Duration::minutes(5), 5)
    }
}

impl<T> PendingStore<T> {
    /// A store with this TTL and failure budget.
    #[must_use]
    pub fn new(ttl: Duration, max_failures: u32) -> Self {
        Self {
            ttl,
            max_failures,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<T: Clone> PendingStore<T> {
    /// Create a pending login for `owner` and return its token (the only copy; the store keeps the
    /// digest). Replaces the owner's earlier entry and drops expired ones.
    pub fn insert(&self, owner: &str, payload: T, now: OffsetDateTime) -> Zeroizing<String> {
        let token = Token::generate();
        let mut map = lock(&self.entries);
        map.retain(|_, e| e.owner != owner && now - e.pending.created_at < self.ttl);
        map.insert(
            token.digest(),
            Entry {
                owner: owner.to_owned(),
                pending: Pending {
                    payload,
                    created_at: now,
                    failures: 0,
                },
            },
        );
        Zeroizing::new(token.expose().to_owned())
    }

    /// Look a token up without consuming it (`None`: unknown, expired or malformed).
    #[must_use]
    pub fn peek(&self, token: &str, now: OffsetDateTime) -> Option<Pending<T>> {
        let digest = Token::parse(token)?.digest();
        lock(&self.entries)
            .get(&digest)
            .filter(|e| now - e.pending.created_at < self.ttl)
            .map(|e| e.pending.clone())
    }

    /// Consume the token after a correct code.
    #[must_use]
    pub fn take(&self, token: &str, now: OffsetDateTime) -> Option<Pending<T>> {
        let digest = Token::parse(token)?.digest();
        lock(&self.entries)
            .remove(&digest)
            .filter(|e| now - e.pending.created_at < self.ttl)
            .map(|e| e.pending)
    }

    /// Count a wrong code; the entry is dropped once the budget is spent.
    pub fn fail(&self, token: &str) {
        let Some(digest) = Token::parse(token).map(|t| t.digest()) else {
            return;
        };
        let mut map = lock(&self.entries);
        if let Some(e) = map.get_mut(&digest) {
            e.pending.failures += 1;
            if e.pending.failures >= self.max_failures {
                map.remove(&digest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    #[test]
    fn hammering_does_not_grow_a_key_and_still_extends_the_wait() {
        let t = Throttle::new(3, Duration::minutes(1));
        for second in 0..100 {
            let _refused_or_not = t.check("k", t0() + Duration::seconds(second));
        }
        assert_eq!(lock(&t.attempts).by_key["k"].len(), 3);
        assert!(t.check("k", t0() + Duration::seconds(120)).is_err());
    }

    #[test]
    fn expired_keys_are_swept_once_per_window_not_on_every_call() {
        let t = Throttle::new(3, Duration::minutes(1));
        for i in 0..5 {
            t.check(&format!("k{i}"), t0()).unwrap();
        }
        assert_eq!(t.tracked_keys(), 5);
        // Half a window later nothing has expired and no sweep is due: the key set only grows.
        t.check("other", t0() + Duration::seconds(30)).unwrap();
        assert_eq!(t.tracked_keys(), 6);
        // A window after the first sweep the dead keys go; only the live one stays.
        t.check("other", t0() + Duration::seconds(70)).unwrap();
        assert_eq!(t.tracked_keys(), 1);
    }
}

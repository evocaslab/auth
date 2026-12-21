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

    /// Record an attempt for `key` and tell whether it is allowed. Only allowed attempts are
    /// recorded: a refused one does not extend the wait, so a client that waits as told is let in and
    /// one key never holds more than `max_attempts` entries.
    ///
    /// # Errors
    /// The time to put in `Retry-After`: until the oldest attempt in the window falls out (at least a
    /// second); it is exact, nothing else can move it earlier or later.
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
    ///
    /// Key rule: clear only the key that names the identity that just proved itself (client address
    /// plus identity). Never clear a client-only key on a login: an attacker who owns one account
    /// would log in to it between guesses at other accounts and reset the budget for all of them.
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
    /// digest). Replaces the owner's earlier entry, which hands its wrong-code count on (a new
    /// password step does not refill the budget), and drops expired ones. Once an entry spends the
    /// budget it is gone; the account lockout ([`LockoutPolicy`]) bounds what follows.
    pub fn insert(&self, owner: &str, payload: T, now: OffsetDateTime) -> Zeroizing<String> {
        let token = Token::generate();
        let mut map = lock(&self.entries);
        let mut failures = 0;
        map.retain(|_, e| {
            let live = now - e.pending.created_at < self.ttl;
            if live && e.owner == owner {
                failures = failures.max(e.pending.failures);
            }
            live && e.owner != owner
        });
        map.insert(
            token.digest(),
            Entry {
                owner: owner.to_owned(),
                pending: Pending {
                    payload,
                    created_at: now,
                    failures,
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
    fn hammering_does_not_grow_a_key() {
        let t = Throttle::new(3, Duration::minutes(1));
        for second in 0..100 {
            let _refused_or_not = t.check("k", t0() + Duration::seconds(second));
        }
        assert_eq!(lock(&t.attempts).by_key["k"].len(), 3);
    }

    #[test]
    fn retry_after_is_exact_and_a_client_waiting_that_long_is_let_in() {
        let t = Throttle::new(2, Duration::minutes(1));
        t.check("k", t0()).unwrap();
        t.check("k", t0() + Duration::seconds(10)).unwrap();
        // Refused at 20 s: the oldest attempt (0 s) falls out at 60 s, so 40 s to wait.
        let wait = t.check("k", t0() + Duration::seconds(20)).unwrap_err();
        assert_eq!(wait, Duration::seconds(40));
        // Hammering while refused must not move the answer.
        let again = t.check("k", t0() + Duration::seconds(30)).unwrap_err();
        assert_eq!(again, Duration::seconds(30));
        // Waiting as told succeeds: the refusals did not count against the client.
        t.check("k", t0() + Duration::seconds(20) + wait).unwrap();
    }

    #[test]
    fn clear_forgets_only_the_key_it_is_given() {
        // Key rule: clear after a successful login with the key of that login (client plus identity),
        // never with a client-only key another identity shares.
        let t = Throttle::new(1, Duration::minutes(1));
        t.check("client|alice", t0()).unwrap();
        t.check("client", t0()).unwrap();
        t.clear("client|alice");
        assert!(t.check("client", t0() + Duration::seconds(1)).is_err());
        assert!(t.check("client|alice", t0() + Duration::seconds(1)).is_ok());
    }

    #[test]
    fn a_repeated_password_step_keeps_the_owners_failures() {
        let store: PendingStore<u8> = PendingStore::new(Duration::minutes(5), 5);
        let first = store.insert("alice", 1, t0());
        for _ in 0..4 {
            store.fail(&first);
        }
        let second = store.insert("alice", 1, t0() + Duration::seconds(1));
        assert_eq!(
            store
                .peek(&second, t0() + Duration::seconds(1))
                .unwrap()
                .failures,
            4
        );
        store.fail(&second);
        assert!(store.peek(&second, t0() + Duration::seconds(1)).is_none());
        // Another owner is unaffected.
        let other = store.insert("bob", 2, t0());
        assert_eq!(store.peek(&other, t0()).unwrap().failures, 0);
    }

    #[test]
    fn an_expired_earlier_entry_does_not_carry_failures() {
        let store: PendingStore<u8> = PendingStore::new(Duration::minutes(5), 5);
        let first = store.insert("alice", 1, t0());
        store.fail(&first);
        let later = t0() + Duration::minutes(6);
        let second = store.insert("alice", 1, later);
        assert_eq!(store.peek(&second, later).unwrap().failures, 0);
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

//! The sign-in flow between the password and a full session, so no app writes its own state machine.
//!
//! [`Engine::password_step`] takes what the user typed and what the app found for that login name, and
//! answers with a [`Next`]: signed in, or a pending sign-in identified by a random token. A second step
//! is [`Engine::begin`] (counts the attempt), the app's own factor check (TOTP, passkey, recovery
//! code), then [`Engine::finish`] or [`Engine::finish_enrolment`].
//!
//! The app loads accounts and verifies factors; the engine owns the order, the answers and the limits.
//! Pending sign-ins and counters live in memory, like [`crate::throttle`]: one server process, reset on
//! restart. The engine keeps no full session.
//!
//! Rules (each one has a test in `tests/sign_in.rs`):
//!
//! - an unknown login, a wrong password, an over-long password, a locked login and a login past its
//!   ceiling all answer [`Refused::Wrong`] after one Argon2 verification;
//! - the password lock is per (login, [`Client`]): someone on another client address cannot lock a
//!   person out of an account by guessing. Two people behind one shared address *are* one client, and
//!   share the lock and [`Config::client_attempts`]: raise that count behind a shared NAT;
//! - the engine counts failed password steps only (a right password is given back its count, at the
//!   client, the pair and the login ceiling), so a busy shared address is not throttled by its own
//!   successful sign-ins;
//! - account-wide, [`Config::login_failures`] failed password steps within [`Config::login_window`], from
//!   any clients, close the password step of that login (normalized, so an unknown login behaves the same)
//!   to everyone except a request that [`Typed::known_device`] vouches for. This bounds a guesser who
//!   brings many clients against an account without a second factor. The price: past the ceiling the owner
//!   on a browser without a known device cannot sign in until the window has passed (a guesser who keeps
//!   trying keeps it closed); the owner on a known device is never locked out by strangers, and a
//!   successful sign-in from a known device clears the login's count;
//! - a pending sign-in is found only by its random token, never by the typed login, and a failed
//!   password attempt, right or wrong, does not touch it;
//! - every second step is counted before the factor is checked, per pending sign-in and per account
//!   (only someone who knows the password can reach that count);
//! - a pending sign-in is single use, and [`may_change_factors`] refuses it any factor change once the
//!   account has a confirmed factor;
//! - the engine holds at most [`Config::max_pending`] pending sign-ins, and a step begun before
//!   [`Engine::revoke`] never ends in a session.
//!
//! The client address ([`Client`]) is only ever the one the trusted proxy appended (or the peer address
//! when there is no proxy); there is no constant fallback, because one shared key is a global off switch
//! for every per-client limit. Every bound above is per engine, so per process: N instances behind a
//! balancer multiply each of them by N.
//!
//! The equal cost holds for stored hashes made with the engine's parameters: rehash when
//! [`Passed::rehash`] says so. The app's own account lookup must not take visibly longer for one case
//! than for the other, and must match logins as the counters do (trimmed, any case).
//!
//! # Examples
//!
//! ```
//! use auth::password::{Hasher, Params};
//! use auth::second_factor::{Account, Enrolled, Factor, Policy};
//! use auth::sign_in::{Client, Config, Engine, Found, Next, Typed};
//! use time::OffsetDateTime;
//!
//! let hasher = Hasher::new(Params::cheap())?;
//! let phc = hasher.hash("correct horse battery")?;
//! let engine: Engine<u64> = Engine::new(hasher, Policy::Optional, Config::default());
//! let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
//! let account = Account { created_at: now, enrolled: Enrolled { totp: true, ..Enrolled::default() } };
//!
//! let client = Client::from_trusted_header("203.0.113.7")?;
//! let typed = Typed {
//!     login: "ann@example.com",
//!     password: "correct horse battery",
//!     client: &client,
//!     known_device: false,
//! };
//! let found = Found { id: 7, password_hash: Some(&phc), account };
//! let Ok(passed) = engine.password_step(typed, Some(found), now) else { panic!("right password") };
//! let Next::SecondFactor { pending, .. } = passed.next else { panic!("a factor is enrolled") };
//!
//! let Ok(attempt) = engine.begin(&pending, &client, now) else { panic!("pending is fresh") };
//! // ... the app checks the code for `attempt.account()`, then, only when it is right:
//! assert_eq!(engine.finish(attempt, Factor::Totp, now), Ok(7));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::error::Error;
use crate::password::{Hasher, MAX_PASSWORD_LEN};
use crate::second_factor::{Account, Decision, Enrolled, Factor, Policy, decide};
use crate::throttle::Throttle;
use crate::token::Token;

/// Longest login name looked at; longer input is refused without being remembered.
const MAX_LOGIN_LEN: usize = 320;

/// Longest client text taken from a header (the longest IPv6 text is 45 bytes).
const MAX_CLIENT_LEN: usize = 64;

/// Who sent a request, as the engine's per-client limits see it: an IPv4 address, or an IPv6 address
/// reduced to its `/64` prefix (one user of such a network owns the whole prefix, and would otherwise
/// have endless "clients").
///
/// Build it from the peer address ([`Client::from_ip`]) or, behind a reverse proxy, from the one
/// address that proxy appended to the forwarding header ([`Client::from_trusted_header`]). A request
/// without one is refused by the app; there is no "unknown" client, because a shared key would turn
/// every per-client limit into a global switch. Behind a shared NAT every user is the same client:
/// raise [`Config::client_attempts`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Client(String);

impl Client {
    /// The client of this address; IPv6 (also written as IPv4-mapped) is masked to its `/64`.
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self(v4.to_string()),
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                Self(format!("{a:x}:{b:x}:{c:x}:{d:x}::/64"))
            }
        }
    }

    /// The client from the address text the trusted proxy appended to the forwarding header. Only the
    /// proxy's own, last-appended entry may be passed: an earlier one was written by the client.
    ///
    /// # Errors
    /// [`Error::Client`] for text that is empty, only whitespace, longer than 64 bytes or not an IP
    /// address. The app answers such a request with an error, never with a shared fallback client.
    pub fn from_trusted_header(text: &str) -> Result<Self, Error> {
        let text = text.trim();
        if text.is_empty() {
            return Err(Error::Client("empty client address"));
        }
        if text.len() > MAX_CLIENT_LEN {
            return Err(Error::Client("client address too long"));
        }
        text.parse::<IpAddr>()
            .map(Self::from_ip)
            .map_err(|_| Error::Client("client address is not an IP address"))
    }

    /// The counter key text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The limits of one app's sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Password attempts per (login, client) within [`Config::window`] before the lock.
    pub password_attempts: usize,
    /// Failed password steps and second steps per client within [`Config::window`], over all logins.
    /// Everyone behind one shared address is one client: raise this there.
    pub client_attempts: usize,
    /// Second-step attempts per account within [`Config::window`], over all pending sign-ins.
    pub account_factor_attempts: usize,
    /// The window of the three counts above.
    pub window: Duration,
    /// Failed password steps per normalized login within [`Config::login_window`], from all clients
    /// together; past it only a request with [`Typed::known_device`] may try the password.
    pub login_failures: usize,
    /// The window of [`Config::login_failures`]; long, so a slow guesser from many clients is counted.
    pub login_window: Duration,
    /// How long a pending sign-in lives. [`Config::password_attempts`] bounds how many one (login,
    /// client) pair can create within the window, [`Config::client_attempts`] one client; none is ever
    /// dropped to make room for another.
    pub pending_ttl: Duration,
    /// Second-step attempts per pending sign-in.
    pub pending_attempts: u32,
    /// Pending sign-ins alive at once, over all accounts and clients. A password step that would pass
    /// while the engine is full answers [`Refused::Wrong`] (after the same Argon2 verification), and
    /// no live pending sign-in is dropped; the room comes back as they expire or are used.
    pub max_pending: usize,
}

impl Default for Config {
    /// 5 per (login, client), 50 per client and 10 second steps per account in 15 minutes; 100 failed
    /// password steps per login in 24 hours; a pending sign-in lives 5 minutes with 5 attempts; at most
    /// 10 000 live at once.
    fn default() -> Self {
        Self {
            password_attempts: 5,
            client_attempts: 50,
            account_factor_attempts: 10,
            window: Duration::minutes(15),
            login_failures: 100,
            login_window: Duration::hours(24),
            pending_ttl: Duration::minutes(5),
            pending_attempts: 5,
            max_pending: 10_000,
        }
    }
}

/// What the user sent at the password step.
#[derive(Clone, Copy)]
pub struct Typed<'a> {
    /// The login name as typed (the engine trims and lower-cases it for its counters).
    pub login: &'a str,
    /// The password.
    pub password: &'a str,
    /// The client, from the peer address or from the trusted proxy's appended address, never a constant.
    pub client: &'a Client,
    /// The request carries a device cookie that [`crate::device::classify`] found to be one of *this
    /// account's* known devices ([`crate::device::Seen::Known`]). Set it only after that check; for an
    /// unknown login, or a login with no known device, it is `false`. It lets the request past
    /// [`Config::login_failures`], and its success clears that count.
    pub known_device: bool,
}

impl std::fmt::Debug for Typed<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Typed")
            .field("client", &self.client)
            .field("known_device", &self.known_device)
            .finish_non_exhaustive()
    }
}

/// What the app found for the typed login; pass `None` to the engine when there is no such account.
#[derive(Clone, Copy)]
pub struct Found<'a, A> {
    /// The app's account id.
    pub id: A,
    /// The stored PHC hash; `None` for an account without a password.
    pub password_hash: Option<&'a str>,
    /// The account facts for the second-factor decision.
    pub account: Account,
}

impl<A: std::fmt::Debug> std::fmt::Debug for Found<'_, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Found")
            .field("id", &self.id)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// A correct password.
#[derive(Debug)]
pub struct Passed<A> {
    /// The stored hash uses other parameters: hash the password again and store it.
    pub rehash: bool,
    /// What happens next.
    pub next: Next<A>,
}

/// The state after a correct password.
pub enum Next<A> {
    /// Create the full session.
    SignedIn {
        /// The account.
        account: A,
        /// A factor is required by this time: send the user to enrolment, with a way to postpone.
        enrol_by: Option<OffsetDateTime>,
    },
    /// No session yet: ask for one of the factors.
    SecondFactor {
        /// The pending sign-in's token (give it to the browser; the engine keeps only its digest).
        pending: Zeroizing<String>,
        /// What the user may answer with, strongest first.
        factors: Vec<Factor>,
    },
    /// No session yet: a factor is required and none is enrolled.
    Enrol {
        /// The pending sign-in's token; it may enrol a first factor and nothing else.
        pending: Zeroizing<String>,
    },
    /// No session and nothing pending: the account's only factor is a security key or passkey of another
    /// relying party ([`Enrolled::webauthn_elsewhere`](crate::second_factor::Enrolled::webauthn_elsewhere)).
    /// Tell the user to sign in at the address where they registered it.
    UseOtherAddress,
}

impl<A: std::fmt::Debug> std::fmt::Debug for Next<A> {
    /// The pending sign-in's token is a bearer secret: it is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignedIn { account, enrol_by } => f
                .debug_struct("SignedIn")
                .field("account", account)
                .field("enrol_by", enrol_by)
                .finish(),
            Self::SecondFactor { factors, .. } => f
                .debug_struct("SecondFactor")
                .field("factors", factors)
                .finish_non_exhaustive(),
            Self::Enrol { .. } => f.debug_struct("Enrol").finish_non_exhaustive(),
            Self::UseOtherAddress => f.write_str("UseOtherAddress"),
        }
    }
}

/// Why a step was refused. Show one message per variant and nothing finer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Wrong login or password; also the answer while a (login, client) pair is locked or the login is past
    /// [`Config::login_failures`].
    Wrong,
    /// Too many attempts from this client, or too many second steps for the account.
    Throttled {
        /// For `Retry-After`.
        retry_after: Duration,
    },
    /// The pending sign-in is unknown, expired, used up or not of this kind: start again.
    Expired,
}

/// Which kind of session asks to change factors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// The password passed, the second step has not.
    Pending,
    /// A full session (ask for [`crate::step_up`] as well).
    Full,
}

/// Whether a session may add, replace or remove a factor or the recovery codes. Call it on every
/// enrol, confirm and remove path. `enrolled` is what the account has confirmed *now*, before the
/// change: a pending session may only enrol the first factor.
#[must_use]
pub fn may_change_factors(session: SessionState, enrolled: &Enrolled) -> bool {
    match session {
        SessionState::Full => true,
        SessionState::Pending => !enrolled.has_primary(),
    }
}

/// A counted second-step attempt. Dropping it records a failure.
#[derive(Debug)]
#[must_use = "finish the attempt when the factor is right"]
pub struct Attempt<A> {
    digest: Vec<u8>,
    account: A,
    begun_at: OffsetDateTime,
}

impl<A> Attempt<A> {
    /// The account whose factor the app must check.
    #[must_use]
    pub fn account(&self) -> &A {
        &self.account
    }
}

struct Pending<A> {
    account: A,
    /// The factors offered; empty for a forced enrolment.
    factors: Vec<Factor>,
    pair: String,
    created_at: OffsetDateTime,
    attempts: u32,
}

struct State<A> {
    pending: HashMap<Vec<u8>, Pending<A>>,
    factor_attempts: HashMap<A, Vec<OffsetDateTime>>,
    /// When [`Engine::revoke`] last ran, so a password step already under way cannot outlive it.
    revoked: HashMap<A, OffsetDateTime>,
}

/// The sign-in flow of one app; one per service.
pub struct Engine<A> {
    hasher: Hasher,
    policy: Policy,
    config: Config,
    pairs: Throttle,
    clients: Throttle,
    logins: Throttle,
    state: Mutex<State<A>>,
}

impl<A> std::fmt::Debug for Engine<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("policy", &self.policy)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// The login as every counter sees it: trimmed, any case.
fn normalize(login: &str) -> String {
    login.trim().to_lowercase()
}

/// The counter key; the length prefix keeps one pair from spelling another.
fn pair_key(login: &str, client: &Client) -> String {
    format!("{}:{login}{}", login.len(), client.as_str())
}

impl<A: Clone + Eq + Hash> Engine<A> {
    /// An engine with this hasher, second-factor policy and limits.
    #[must_use]
    pub fn new(hasher: Hasher, policy: Policy, config: Config) -> Self {
        Self {
            hasher,
            policy,
            config,
            pairs: Throttle::new(config.password_attempts, config.window),
            clients: Throttle::new(config.client_attempts, config.window),
            logins: Throttle::new(config.login_failures, config.login_window),
            state: Mutex::new(State {
                pending: HashMap::new(),
                factor_attempts: HashMap::new(),
                revoked: HashMap::new(),
            }),
        }
    }

    /// The hasher, for registration and password changes.
    #[must_use]
    pub fn hasher(&self) -> &Hasher {
        &self.hasher
    }

    fn state(&self) -> MutexGuard<'_, State<A>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn client_allowed(&self, client: &Client, now: OffsetDateTime) -> Result<(), Refused> {
        self.clients
            .check(client.as_str(), now)
            .map_err(|retry_after| Refused::Throttled { retry_after })
    }

    /// Check the password and decide what comes next. Take `now` before loading the account, so
    /// that [`Engine::revoke`] can cancel a step that is still running.
    ///
    /// # Errors
    /// [`Refused::Throttled`] when the client sent too much (before any account is looked at);
    /// [`Refused::Wrong`] for everything else that is not a correct password, a login past
    /// [`Config::login_failures`] without [`Typed::known_device`] included.
    pub fn password_step(
        &self,
        typed: Typed<'_>,
        found: Option<Found<'_, A>>,
        now: OffsetDateTime,
    ) -> Result<Passed<A>, Refused> {
        self.client_allowed(typed.client, now)?;
        if typed.login.len() > MAX_LOGIN_LEN {
            self.hasher.burn();
            return Err(Refused::Wrong);
        }
        let login = normalize(typed.login);
        let pair = pair_key(&login, typed.client);
        let pair_open = self.pairs.check(&pair, now).is_ok();
        // A known device is not counted against the login and is not stopped by it: strangers cannot
        // lock the owner's device out. Everyone else is counted before the password is looked at, so
        // parallel guesses cannot pass the ceiling.
        // Only an attempt whose password will be looked at counts: one refused for its pair or its
        // length guesses nothing, and counting it would let one client close the login for all.
        let short = typed.password.chars().count() <= MAX_PASSWORD_LEN;
        let login_open =
            typed.known_device || (pair_open && short && self.logins.check(&login, now).is_ok());
        let open = pair_open && login_open;
        let known = found.and_then(|f| f.password_hash.map(|phc| (f.id, phc, f.account)));
        let (id, phc, account) = match known {
            Some((id, phc, account)) if open && short => {
                if !self.hasher.verify_or_burn(typed.password, phc) {
                    return Err(Refused::Wrong);
                }
                (id, phc, account)
            }
            _ => {
                self.hasher.burn();
                return Err(Refused::Wrong);
            }
        };
        let rehash = self.hasher.needs_rehash(phc);
        let next = match decide(self.policy, &account, now) {
            Decision::Proceed => self.signed_in(id, &pair, None, now)?,
            Decision::EnrolSoon { deadline } => self.signed_in(id, &pair, Some(deadline), now)?,
            Decision::Challenge(factors) => Next::SecondFactor {
                pending: self
                    .insert(id, factors.clone(), pair, now)
                    .ok_or(Refused::Wrong)?,
                factors,
            },
            Decision::EnrolNow => Next::Enrol {
                pending: self
                    .insert(id, Vec::new(), pair, now)
                    .ok_or(Refused::Wrong)?,
            },
            Decision::UseOtherAddress => {
                self.pairs.clear(&pair);
                Next::UseOtherAddress
            }
            // Only a passkey sign-in answers this, never the password path; refuse if it ever does.
            Decision::PasswordlessOff => return Err(Refused::Wrong),
        };
        // The password was right: only failures count, so give the counts back.
        self.clients.refund(typed.client.as_str());
        if typed.known_device {
            self.logins.clear(&login);
        } else {
            self.logins.refund(&login);
        }
        Ok(Passed { rehash, next })
    }

    /// A full session, unless [`Engine::revoke`] ran after this step took its `now`: then the answer is
    /// the one of a wrong password, and the pair's count stays.
    fn signed_in(
        &self,
        account: A,
        pair: &str,
        enrol_by: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<Next<A>, Refused> {
        let revoked = self
            .state()
            .revoked
            .get(&account)
            .is_some_and(|at| now <= *at);
        if revoked {
            return Err(Refused::Wrong);
        }
        self.pairs.clear(pair);
        Ok(Next::SignedIn { account, enrol_by })
    }

    /// The token of a new pending sign-in; `None` when the engine already holds
    /// [`Config::max_pending`] live ones.
    fn insert(
        &self,
        account: A,
        factors: Vec<Factor>,
        pair: String,
        now: OffsetDateTime,
    ) -> Option<Zeroizing<String>> {
        let token = Token::generate();
        let ttl = self.config.pending_ttl;
        let mut state = self.state();
        state.pending.retain(|_, p| now - p.created_at < ttl);
        state.revoked.retain(|_, at| now - *at < ttl);
        if state.revoked.get(&account).is_some_and(|at| now <= *at) {
            return Some(Zeroizing::new(token.expose().to_owned()));
        }
        if state.pending.len() >= self.config.max_pending {
            return None;
        }
        state.pending.insert(
            token.digest(),
            Pending {
                account,
                factors,
                pair,
                created_at: now,
                attempts: 0,
            },
        );
        Some(Zeroizing::new(token.expose().to_owned()))
    }

    /// The account of a live pending sign-in (to show the challenge or start an enrolment).
    ///
    /// Not a gate: it still answers when the attempts are spent, only [`Engine::begin`] counts and refuses them.
    #[must_use]
    pub fn pending_account(&self, pending: &str, now: OffsetDateTime) -> Option<A> {
        let digest = Token::parse(pending)?.digest();
        self.state()
            .pending
            .get(&digest)
            .filter(|p| now - p.created_at < self.config.pending_ttl)
            .map(|p| p.account.clone())
    }

    /// Count one second-step attempt, before the app checks the factor, so parallel guesses cannot
    /// pass the budget. Use it for the enrolment confirm too.
    ///
    /// # Errors
    /// [`Refused::Throttled`] for a busy client or account; [`Refused::Expired`] for a pending sign-in
    /// that is unknown, expired or out of attempts.
    pub fn begin(
        &self,
        pending: &str,
        client: &Client,
        now: OffsetDateTime,
    ) -> Result<Attempt<A>, Refused> {
        self.client_allowed(client, now)?;
        let digest = Token::parse(pending).ok_or(Refused::Expired)?.digest();
        let Config {
            window,
            pending_ttl,
            pending_attempts,
            account_factor_attempts,
            ..
        } = self.config;
        let mut state = self.state();
        let State {
            pending,
            factor_attempts,
            ..
        } = &mut *state;
        let entry = pending
            .get_mut(&digest)
            .filter(|p| now - p.created_at < pending_ttl && p.attempts < pending_attempts)
            .ok_or(Refused::Expired)?;
        factor_attempts.retain(|_, times| {
            times.retain(|t| now - *t < window);
            !times.is_empty()
        });
        let times = factor_attempts.entry(entry.account.clone()).or_default();
        if times.len() >= account_factor_attempts {
            let oldest = times.first().copied().unwrap_or(now);
            return Err(Refused::Throttled {
                retry_after: (oldest + window - now).max(Duration::seconds(1)),
            });
        }
        times.push(now);
        entry.attempts += 1;
        Ok(Attempt {
            account: entry.account.clone(),
            digest,
            begun_at: now,
        })
    }

    /// The right factor was shown: consume the pending sign-in and create the full session.
    ///
    /// # Errors
    /// [`Refused::Expired`]: the pending sign-in is gone (used by a parallel request, revoked, too
    /// old) or did not offer this factor.
    pub fn finish(
        &self,
        attempt: Attempt<A>,
        factor: Factor,
        now: OffsetDateTime,
    ) -> Result<A, Refused> {
        let factor = match factor {
            Factor::Passkey => Factor::WebAuthn,
            other => other,
        };
        self.consume(attempt, now, false, |factors| factors.contains(&factor))
    }

    /// A first factor was confirmed on a forced enrolment: consume this pending sign-in and every
    /// other one of the account, so only one enrolment wins. Call it *before* saving the factor, with
    /// what the account has confirmed so far, and save only while the account still has none.
    ///
    /// # Errors
    /// [`Refused::Expired`]: the pending sign-in is gone, too old or not an enrolment, or the account
    /// has a confirmed factor by now ([`may_change_factors`]).
    pub fn finish_enrolment(
        &self,
        attempt: Attempt<A>,
        enrolled: &Enrolled,
        now: OffsetDateTime,
    ) -> Result<A, Refused> {
        let allowed = may_change_factors(SessionState::Pending, enrolled);
        self.consume(attempt, now, true, |factors| allowed && factors.is_empty())
    }

    fn consume(
        &self,
        attempt: Attempt<A>,
        now: OffsetDateTime,
        drop_others: bool,
        accepts: impl FnOnce(&[Factor]) -> bool,
    ) -> Result<A, Refused> {
        let ttl = self.config.pending_ttl;
        let pair = {
            let mut state = self.state();
            let entry = state
                .pending
                .get(&attempt.digest)
                .filter(|p| now - p.created_at < ttl && accepts(&p.factors))
                .ok_or(Refused::Expired)?;
            let pair = entry.pair.clone();
            state.pending.remove(&attempt.digest);
            if drop_others {
                state.pending.retain(|_, p| p.account != attempt.account);
            }
            // A right answer does not count against the account; earlier guesses stay counted.
            if let Some(times) = state.factor_attempts.get_mut(&attempt.account)
                && let Some(own) = times.iter().position(|t| *t == attempt.begun_at)
            {
                times.remove(own);
            }
            pair
        };
        self.pairs.clear(&pair);
        Ok(attempt.account)
    }

    /// Drop every pending sign-in of an account, also one being created by a password step that began
    /// before `now`, whether it would end in a pending sign-in or a full session (that step answers
    /// [`Refused::Wrong`]): call it on a password change, a factor reset and "sign out everywhere".
    pub fn revoke(&self, account: &A, now: OffsetDateTime) {
        let mut state = self.state();
        state.pending.retain(|_, p| p.account != *account);
        state.revoked.insert(account.clone(), now);
    }
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    #[test]
    fn debug_of_next_hides_the_pending_token() {
        // omma:ignore[rust-hardcoded-secret] made-up test value, checked to stay out of the Debug output
        let secret = "pending-token-made-up-for-the-test";
        let second: Next<u8> = Next::SecondFactor {
            pending: Zeroizing::new(secret.to_owned()),
            factors: Vec::new(),
        };
        let enrol: Next<u8> = Next::Enrol {
            pending: Zeroizing::new(secret.to_owned()),
        };
        let passed = Passed {
            rehash: false,
            next: Next::<u8>::Enrol {
                pending: Zeroizing::new(secret.to_owned()),
            },
        };
        for shown in [
            format!("{second:?}"),
            format!("{enrol:?}"),
            format!("{passed:?}"),
        ] {
            assert!(!shown.contains(secret), "token printed: {shown}");
        }
    }
}

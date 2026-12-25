//! The attack suite against a small app on the engine (passes), then the same app with one hole at a
//! time (each is found). Without the second half the suite could pass everything.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use auth::password::{Hasher, Params};
use auth::second_factor::{Account, Enrolled, Factor, Policy};
use auth::sign_in::{
    Client, Config, Engine, Found, Next, Refused, SessionState, Typed, may_change_factors,
};
use auth::testkit::{Accounts, App, Change, Code, Credentials, Limits, Outcome, Reply, Rule, run};
use auth::token::Token;
use time::{Duration as TimeDuration, OffsetDateTime};

const FORCED: &str = "eve@example.com";

const PASSWORD: &str = "correct horse battery";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hole {
    None,
    /// A different message for a login nobody has.
    TellsUnknown,
    /// No dummy hash for an unknown login.
    SkipsHash,
    /// Ten counted failures lock the account for everybody; one client counts five times at most.
    AccountLock,
    /// Password attempts are not counted.
    NoPasswordThrottle,
    /// One client's five failures lock the account for everybody.
    OneClientLock,
    /// Passwords of the account with a factor are not counted.
    FactorUncounted,
    /// No code limit, but only five pending sign-ins are ever given.
    FewPending,
    /// While locked, the right password answers differently.
    LockOracle,
    /// The second step takes any code.
    AnyCode,
    /// Codes are counted per pending sign-in only: a new password step resets the count.
    PerPendingOnly,
    /// One pending sign-in per account: a new password step replaces it.
    OnePending,
    /// A pending sign-in may enrol a new factor.
    EnrolsWhilePending,
    /// A used pending sign-in stays usable.
    Reusable,
    /// Second steps are not counted.
    Unlimited,
    /// Password failures are limited per client and per pair only, not per login over all clients.
    NoCeiling,
    /// Everything is refused: a broken adapter must not pass.
    Dead,
    /// A wrong password for the account with a factor opens a pending sign-in.
    WrongOpensPending,
    /// A pending sign-in may replace the recovery codes.
    ReplacesCodes,
    /// A pending sign-in may replace the TOTP secret.
    ReplacesSecret,
    /// A pending sign-in may remove the factor.
    RemovesFactor,
    /// Any token of the right shape signs in with a right code.
    AnyWellFormed,
    /// The pending sign-in of a forced enrolment signs in with a code.
    EnrolSignsIn,
    /// A locked client is refused before any hash is made.
    LockedSkipsHash,
}

struct Server {
    hole: Hole,
    engine: Engine<u64>,
    /// The engine of the account that must enrol, and its pending tokens.
    forcing: Engine<u64>,
    enrol_tokens: Vec<String>,
    phc: String,
    /// Wrong passwords per client.
    failures: HashMap<Client, usize>,
    /// Password steps that passed to a second step; and a number that is never repeated.
    issued: usize,
    calls: usize,
    /// The newest pending token ([`Hole::OnePending`]) and a used one ([`Hole::Reusable`]).
    newest: String,
    used: String,
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("ts")
}

fn reply(status: u16, body: &str, outcome: Outcome) -> Reply {
    Reply {
        status,
        body: body.to_owned(),
        outcome,
    }
}

fn refused() -> Reply {
    reply(401, "wrong login or password", Outcome::Refused)
}

fn signed_in() -> Reply {
    reply(200, "welcome", Outcome::SignedIn)
}

fn server(hole: Hole, params: Params) -> Server {
    let hasher = Hasher::new(params).expect("params");
    let phc = hasher.hash(PASSWORD).expect("hash");
    // High limits where a hole needs the engine out of the way.
    let mut config = Config::default();
    if matches!(hole, Hole::Unlimited | Hole::FewPending) {
        config.pending_attempts = u32::MAX;
        config.account_factor_attempts = usize::MAX;
        config.client_attempts = usize::MAX;
    }
    if hole == Hole::PerPendingOnly {
        config.account_factor_attempts = usize::MAX;
    }
    if hole == Hole::NoCeiling {
        config.login_failures = usize::MAX;
    }
    if hole == Hole::NoPasswordThrottle {
        config.password_attempts = usize::MAX;
        config.client_attempts = usize::MAX;
    }
    let required = Policy::Required {
        since: OffsetDateTime::UNIX_EPOCH,
        grace: TimeDuration::ZERO,
    };
    Server {
        hole,
        forcing: Engine::new(
            Hasher::new(params).expect("params"),
            required,
            Config::default(),
        ),
        enrol_tokens: Vec::new(),
        engine: Engine::new(hasher, Policy::Optional, config),
        phc,
        failures: HashMap::new(),
        issued: 0,
        calls: 0,
        newest: String::new(),
        used: String::new(),
    }
}

impl App for Server {
    fn accounts(&self) -> Accounts {
        let login = |login: &str| Credentials {
            login: login.to_owned(),
            password: PASSWORD.to_owned(),
        };
        Accounts {
            plain: login("pat@example.com"),
            with_factor: login("ann@example.com"),
        }
    }

    fn sign_in(&mut self, login: &str, password: &str, client: &Client) -> Reply {
        if login == FORCED && self.hole != Hole::Dead {
            return self.forced_sign_in(password, client);
        }
        if self.hole == Hole::WrongOpensPending
            && login == "ann@example.com"
            && password != PASSWORD
        {
            return reply(200, "code?", Outcome::Pending(self.newest.clone()));
        }
        let enrolled = match login {
            "pat@example.com" => Some((1, false)),
            "ann@example.com" => Some((2, true)),
            _ => None,
        };
        match (self.hole, enrolled) {
            (Hole::TellsUnknown, None) => return reply(401, "no such account", Outcome::Refused),
            (Hole::Dead, _) | (Hole::SkipsHash, None) => return refused(),
            (Hole::LockedSkipsHash, _) if self.failures.get(client) >= Some(&5) => {
                return refused();
            }
            (Hole::AccountLock, Some(_))
                if self.failures.values().map(|n| (*n).min(5)).sum::<usize>() >= 10 =>
            {
                return refused();
            }
            (Hole::OneClientLock, Some(_)) if self.failures.values().any(|n| *n >= 5) => {
                return refused();
            }
            (Hole::LockOracle, Some(_))
                if password == PASSWORD && self.failures.get(client) >= Some(&5) =>
            {
                return reply(429, "locked", Outcome::Refused);
            }
            _ => {}
        }
        let found = enrolled.map(|(id, totp)| Found {
            id,
            password_hash: Some(&self.phc),
            account: Account {
                created_at: now(),
                enrolled: Enrolled {
                    totp,
                    ..Enrolled::default()
                },
            },
        });
        self.calls += 1;
        let counted_as = if self.hole == Hole::FactorUncounted && enrolled == Some((2, true)) {
            // Every request its own client: the engine cannot tie the failures together.
            let n = u32::try_from(self.calls).expect("few calls");
            Client::from_ip(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)))
        } else {
            client.clone()
        };
        let typed = Typed {
            login,
            password,
            client: &counted_as,
            known_device: false,
        };
        match self.engine.password_step(typed, found, now()) {
            Ok(passed) => match passed.next {
                Next::SignedIn { .. } => signed_in(),
                Next::SecondFactor { pending, .. } | Next::Enrol { pending } => {
                    if self.hole == Hole::FewPending && self.issued >= 5 {
                        return refused();
                    }
                    self.issued += 1;
                    self.newest = pending.to_string();
                    reply(200, "code?", Outcome::Pending(pending.to_string()))
                }
                Next::UseOtherAddress => refused(),
            },
            Err(Refused::Throttled { .. }) => reply(429, "slow down", Outcome::Refused),
            Err(_) => {
                *self.failures.entry(client.clone()).or_default() += 1;
                refused()
            }
        }
    }

    fn second_step(&mut self, pending: &str, code: Code, client: &Client) -> Reply {
        if self.enrol_tokens.iter().any(|t| t == pending) {
            return self.enrol_second_step(pending, client);
        }
        if self.hole == Hole::AnyWellFormed
            && code == Code::Right
            && pending != self.newest
            && Token::parse(pending).is_some()
        {
            return signed_in();
        }
        if self.hole == Hole::OnePending && pending != self.newest {
            return refused();
        }
        if self.hole == Hole::Reusable && pending == self.used {
            return signed_in();
        }
        let Ok(attempt) = self.engine.begin(pending, client, now()) else {
            return refused();
        };
        let wrong = code == Code::Wrong && self.hole != Hole::AnyCode;
        if wrong || self.engine.finish(attempt, Factor::Totp, now()).is_err() {
            return refused();
        }
        pending.clone_into(&mut self.used);
        signed_in()
    }

    fn enrol_factor(&mut self, pending: &str, _client: &Client) -> Reply {
        self.change(pending, self.hole == Hole::EnrolsWhilePending)
    }

    fn change_factors(&mut self, change: Change, pending: &str, _client: &Client) -> Option<Reply> {
        let hole = matches!(
            (self.hole, change),
            (Hole::ReplacesCodes, Change::ReplaceRecoveryCodes)
                | (Hole::ReplacesSecret, Change::ReplaceSecret)
                | (Hole::RemovesFactor, Change::RemoveFactor)
        );
        Some(self.change(pending, hole))
    }

    fn forced_enrolment(&self) -> Option<Credentials> {
        Some(Credentials {
            login: FORCED.to_owned(),
            password: PASSWORD.to_owned(),
        })
    }

    fn many_clients(&self) -> bool {
        true
    }
}

impl Server {
    /// A change of the factors of the account that has one: the engine's rule, unless the hole is open.
    fn change(&self, pending: &str, hole: bool) -> Reply {
        let has_totp = Enrolled {
            totp: true,
            ..Enrolled::default()
        };
        let known = self.engine.pending_account(pending, now()).is_some();
        if known && (hole || may_change_factors(SessionState::Pending, &has_totp)) {
            return signed_in();
        }
        refused()
    }

    /// The account that must enrol: its own engine, its own tokens.
    fn forced_sign_in(&mut self, password: &str, client: &Client) -> Reply {
        let found = Found {
            id: 3,
            password_hash: Some(&self.phc),
            account: Account {
                created_at: now(),
                enrolled: Enrolled::default(),
            },
        };
        let typed = Typed {
            login: FORCED,
            password,
            client,
            known_device: false,
        };
        match self.forcing.password_step(typed, Some(found), now()) {
            Ok(passed) => match passed.next {
                Next::Enrol { pending } => {
                    self.enrol_tokens.push(pending.to_string());
                    reply(200, "enrol?", Outcome::Pending(pending.to_string()))
                }
                Next::SignedIn { .. } | Next::SecondFactor { .. } => signed_in(),
                Next::UseOtherAddress => refused(),
            },
            Err(_) => refused(),
        }
    }

    /// A code on an enrolment's pending sign-in: the engine does not take it as a second step.
    fn enrol_second_step(&mut self, pending: &str, client: &Client) -> Reply {
        if self.hole == Hole::EnrolSignsIn {
            return signed_in();
        }
        let Ok(attempt) = self.forcing.begin(pending, client, now()) else {
            return refused();
        };
        match self.forcing.finish(attempt, Factor::Totp, now()) {
            Ok(_) => signed_in(),
            Err(_) => refused(),
        }
    }
}

/// Cheap hashes and no timing check: the timing has its own test.
fn check(hole: Hole) -> auth::testkit::Report {
    let limits = Limits {
        timing_samples: 0,
        ..Limits::default()
    };
    run(|| server(hole, Params::cheap()), &limits)
}

#[test]
fn an_app_on_the_engine_passes() {
    check(Hole::None).assert_passed();
}

#[test]
fn every_hole_is_found() {
    for (hole, rule) in [
        (Hole::TellsUnknown, Rule::SameAnswer),
        (Hole::AccountLock, Rule::NoThirdPartyLock),
        (Hole::OnePending, Rule::PendingSurvives),
        (Hole::EnrolsWhilePending, Rule::NoEnrolWhilePending),
        (Hole::Reusable, Rule::SingleUse),
        (Hole::Unlimited, Rule::CodeThrottle),
        (Hole::PerPendingOnly, Rule::CodeThrottle),
        (Hole::AnyCode, Rule::SecondStepProof),
        (Hole::NoPasswordThrottle, Rule::PasswordThrottle),
        (Hole::LockOracle, Rule::PasswordThrottle),
        (Hole::OneClientLock, Rule::NoThirdPartyLock),
        (Hole::FactorUncounted, Rule::PasswordThrottle),
        (Hole::NoCeiling, Rule::LoginCeiling),
        (Hole::FewPending, Rule::CodeThrottle),
        (Hole::Dead, Rule::Setup),
        (Hole::WrongOpensPending, Rule::SameAnswer),
        (Hole::WrongOpensPending, Rule::PendingSurvives),
        (Hole::ReplacesCodes, Rule::NoEnrolWhilePending),
        (Hole::ReplacesSecret, Rule::NoEnrolWhilePending),
        (Hole::RemovesFactor, Rule::NoEnrolWhilePending),
        (Hole::AnyWellFormed, Rule::SecondStepProof),
        (Hole::EnrolSignsIn, Rule::SecondStepProof),
    ] {
        let report = check(hole);
        assert!(report.broke(rule), "{rule:?} not found: {report:?}");
    }
}

#[test]
fn an_app_on_the_engine_passes_the_timing_too() {
    let limits = Limits {
        lock_probes: 6,
        timing_samples: 5,
        ..Limits::default()
    };
    run(|| server(Hole::None, Params::cheap()), &limits).assert_passed();
}

#[test]
fn a_missing_dummy_hash_shows_in_the_timing() {
    // A hash slow enough to stand out from scheduler noise (a debug build), and few other probes:
    // every request of this app pays it.
    let params = Params {
        iterations: 2,
        memory_kib: 1024,
        ..Params::cheap()
    };
    let limits = Limits {
        lock_probes: 6,
        timing_samples: 5,
        timing_floor: Duration::from_millis(1),
        ..Limits::default()
    };
    let report = run(|| server(Hole::SkipsHash, params), &limits);
    assert!(report.broke(Rule::SameCost), "{report:?}");
}

/// The engine app, made slow on chosen wrong passwords: `slow` gets the login and how many wrong
/// passwords this client has sent it, this one included.
struct Slowed<'a> {
    app: Server,
    sent: HashMap<(String, Client), usize>,
    slow: &'a dyn Fn(&str, usize) -> bool,
}

impl App for Slowed<'_> {
    fn accounts(&self) -> Accounts {
        self.app.accounts()
    }

    fn sign_in(&mut self, login: &str, password: &str, client: &Client) -> Reply {
        if password != PASSWORD && password.len() < 100 {
            let sent = self
                .sent
                .entry((login.to_owned(), client.clone()))
                .or_default();
            *sent += 1;
            if (self.slow)(login, *sent) {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.app.sign_in(login, password, client)
    }

    fn second_step(&mut self, pending: &str, code: Code, client: &Client) -> Reply {
        self.app.second_step(pending, code, client)
    }

    fn enrol_factor(&mut self, pending: &str, client: &Client) -> Reply {
        self.app.enrol_factor(pending, client)
    }

    fn change_factors(&mut self, change: Change, pending: &str, client: &Client) -> Option<Reply> {
        self.app.change_factors(change, pending, client)
    }

    fn forced_enrolment(&self) -> Option<Credentials> {
        self.app.forced_enrolment()
    }

    fn many_clients(&self) -> bool {
        self.app.many_clients()
    }
}

/// An adapter with only the required methods, as written before the optional ones existed.
struct Bare(Server);

impl App for Bare {
    fn accounts(&self) -> Accounts {
        self.0.accounts()
    }

    fn sign_in(&mut self, login: &str, password: &str, client: &Client) -> Reply {
        self.0.sign_in(login, password, client)
    }

    fn second_step(&mut self, pending: &str, code: Code, client: &Client) -> Reply {
        self.0.second_step(pending, code, client)
    }

    fn enrol_factor(&mut self, pending: &str, client: &Client) -> Reply {
        self.0.enrol_factor(pending, client)
    }
}

#[test]
fn a_probe_the_adapter_cannot_run_is_reported_as_skipped() {
    let limits = Limits {
        timing_samples: 0,
        ..Limits::default()
    };
    let report = run(|| Bare(server(Hole::None, Params::cheap())), &limits);
    assert!(report.passed(), "{report:?}");
    // three changes of the factors, the forced enrolment and the many-client ceiling
    assert_eq!(report.skipped.len(), 5, "{:?}", report.skipped);
    assert!(
        report.skipped.iter().any(|s| s.contains("many_clients")),
        "{:?}",
        report.skipped
    );
    let full = check(Hole::None);
    assert!(full.skipped.is_empty(), "{:?}", full.skipped);
}

#[test]
fn a_locked_login_that_skips_the_hash_shows_in_the_timing() {
    // Known and unknown logins are equally cheap while locked; an open wrong password is not.
    let params = Params {
        iterations: 2,
        memory_kib: 1024,
        ..Params::cheap()
    };
    let limits = Limits {
        lock_probes: 6,
        timing_samples: 5,
        timing_floor: Duration::from_millis(1),
        ..Limits::default()
    };
    let report = run(|| server(Hole::LockedSkipsHash, params), &limits);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == Rule::SameCost && f.detail.contains("open wrong password")),
        "{report:?}"
    );
}

fn timing_of(slow: &dyn Fn(&str, usize) -> bool) -> auth::testkit::Report {
    let limits = Limits {
        lock_probes: 6,
        timing_samples: 5,
        ..Limits::default()
    };
    let fresh = || Slowed {
        app: server(Hole::None, Params::cheap()),
        sent: HashMap::new(),
        slow,
    };
    run(fresh, &limits)
}

#[test]
fn a_busy_machine_is_not_a_difference_in_cost() {
    // Most requests of one case wait, as on a loaded machine; the others show what it costs.
    let calls = std::cell::Cell::new(0_usize);
    let report = timing_of(&|login, _| {
        if login != "pat@example.com" {
            return false;
        }
        calls.set(calls.get() + 1);
        !calls.get().is_multiple_of(4)
    });
    report.assert_passed();
}

#[test]
fn debug_of_credentials_hides_the_password() {
    let who = Credentials {
        login: "pat@example.com".to_owned(),
        password: PASSWORD.to_owned(),
    };
    let shown = format!("{who:?}");
    assert!(!shown.contains(PASSWORD), "password printed: {shown}");
}

#[test]
fn a_dearer_locked_account_shows_in_the_timing() {
    // Only the locked known login pays, on every request.
    let report = timing_of(&|login, sent| login == "pat@example.com" && sent > 6);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == Rule::SameCost && f.detail.contains("locked")),
        "{report:?}"
    );
}

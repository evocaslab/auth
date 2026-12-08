//! Attack checks an app runs against its own sign-in routes, in its own test suite (feature `testkit`).
//!
//! Implement [`App`] over the app's HTTP routes (an in-process router or a test server, any client),
//! then call [`run`] with a function that builds a fresh app. Each check gets its own app, so counters
//! and pending sign-ins never leak between checks. The suite needs no engine from this library: an app
//! with its own flow can run it before porting.
//!
//! ```no_run
//! # fn fresh() -> MyApp { unimplemented!() }
//! # struct MyApp;
//! # impl auth::testkit::App for MyApp {
//! #     fn accounts(&self) -> auth::testkit::Accounts { unimplemented!() }
//! #     fn sign_in(&mut self, _: &str, _: &str, _: &str) -> auth::testkit::Reply { unimplemented!() }
//! #     fn second_step(&mut self, _: &str, _: auth::testkit::Code, _: &str) -> auth::testkit::Reply { unimplemented!() }
//! #     fn enrol_factor(&mut self, _: &str, _: &str) -> auth::testkit::Reply { unimplemented!() }
//! # }
//! auth::testkit::run(fresh, &auth::testkit::Limits::default()).assert_passed();
//! ```

use std::time::{Duration, Instant};

/// Client addresses the suite sends (documentation ranges); the app must treat each as its own client,
/// for example through the header its trusted proxy sets.
const USER: &str = "203.0.113.7";
const ATTACKER: &str = "198.51.100.9";

/// A password no account has.
const WRONG: &str = "not the password, at all";

/// A login and its password.
#[derive(Clone, Debug)]
pub struct Credentials {
    /// What is typed as the login name.
    pub login: String,
    /// The right password.
    pub password: String,
}

/// The accounts a fresh [`App`] holds.
#[derive(Clone, Debug)]
pub struct Accounts {
    /// An account with a password and no second factor.
    pub plain: Credentials,
    /// An account with a password and one confirmed second factor.
    pub with_factor: Credentials,
}

/// Which second-step code to send; the app builds it for [`Accounts::with_factor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// A code that is valid now.
    Right,
    /// A well-formed code that is not.
    Wrong,
}

/// What a request led to.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A full session exists.
    SignedIn,
    /// A password step passed and a second step is asked for. The string is whatever the app needs to
    /// continue (cookie or token).
    Pending(String),
    /// Anything else: refused, throttled, an error.
    Refused,
}

impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SignedIn => "SignedIn",
            Self::Pending(_) => "Pending(..)",
            Self::Refused => "Refused",
        })
    }
}

/// An answer of the app, as the browser sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body and any header that varies with the account, with per-request noise (request id,
    /// timestamp, CSRF token) removed: two probes that must look alike are compared as they are.
    pub body: String,
    /// What happened.
    pub outcome: Outcome,
}

/// The app under test, driven through its own routes.
pub trait App {
    /// The accounts this instance holds.
    fn accounts(&self) -> Accounts;

    /// Submit the password form from `client`.
    fn sign_in(&mut self, login: &str, password: &str, client: &str) -> Reply;

    /// Answer the second step of a pending sign-in.
    fn second_step(&mut self, pending: &str, code: Code, client: &str) -> Reply;

    /// With only the pending sign-in, try to add a new second factor of another kind than the one the
    /// account has: start and confirm it through every route that exists. Answer
    /// [`Outcome::Refused`] only if nothing was stored and no session was created.
    fn enrol_factor(&mut self, pending: &str, client: &str) -> Reply;
}

/// How strict the suite is.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Wrong passwords a third party sends before the user signs in.
    pub lock_probes: usize,
    /// Wrong second-step codes after which the right one must be refused.
    pub code_attempts: usize,
    /// Timed requests per case (the median is compared); `0` skips the timing check.
    pub timing_samples: usize,
    /// Cases whose medians differ by more than this factor, and by more than
    /// [`Limits::timing_floor`], are told apart.
    pub timing_factor: u32,
    /// Differences below this are noise.
    pub timing_floor: Duration,
}

impl Default for Limits {
    /// 30 lock probes, 20 wrong codes, 9 timed samples, a factor of 2 over a 5 ms floor.
    ///
    /// The timing check only means something when the app hashes with its production Argon2
    /// parameters.
    fn default() -> Self {
        Self {
            lock_probes: 30,
            code_attempts: 20,
            timing_samples: 9,
            timing_factor: 2,
            timing_floor: Duration::from_millis(5),
        }
    }
}

/// The rule a [`Finding`] breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The accounts and the adapter work at all; the other checks mean nothing without it.
    Setup,
    /// Unknown, wrong, over-long and locked answer the same.
    SameAnswer,
    /// ... and take about as long.
    SameCost,
    /// A third party cannot lock the user out.
    NoThirdPartyLock,
    /// Another password attempt leaves a pending sign-in alone.
    PendingSurvives,
    /// A pending sign-in cannot enrol a factor on an account that has one.
    NoEnrolWhilePending,
    /// A pending sign-in is used once.
    SingleUse,
    /// Second-step guesses are limited.
    CodeThrottle,
}

/// One broken rule.
#[derive(Clone, Debug)]
pub struct Finding {
    /// Which rule.
    pub rule: Rule,
    /// What was seen.
    pub detail: String,
}

/// The result of [`run`].
#[derive(Clone, Debug, Default)]
#[must_use = "call assert_passed, or read the findings"]
pub struct Report {
    /// Every broken rule; empty when the app passed.
    pub findings: Vec<Finding>,
}

impl Report {
    /// Whether no rule was broken.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    /// Whether this rule was broken.
    #[must_use]
    pub fn broke(&self, rule: Rule) -> bool {
        self.findings.iter().any(|f| f.rule == rule)
    }

    /// Fail the calling test with every finding.
    ///
    /// # Panics
    /// When any rule was broken.
    pub fn assert_passed(&self) {
        let lines: Vec<String> = self
            .findings
            .iter()
            .map(|f| format!("  {:?}: {}", f.rule, f.detail))
            .collect();
        assert!(
            self.passed(),
            "sign-in attacks that worked:\n{}",
            lines.join("\n")
        );
    }

    fn require(&mut self, held: bool, rule: Rule, detail: impl Into<String>) {
        if !held {
            self.findings.push(Finding {
                rule,
                detail: detail.into(),
            });
        }
    }
}

/// Run every check, each against an app built by `fresh`.
pub fn run<A: App>(mut fresh: impl FnMut() -> A, limits: &Limits) -> Report {
    let mut report = Report::default();
    setup(&mut fresh(), &mut report);
    if !report.passed() {
        return report;
    }
    same_answer(&mut fresh, limits, &mut report);
    same_cost(&mut fresh, limits, &mut report);
    no_third_party_lock(&mut fresh(), limits, &mut report);
    pending_survives(&mut fresh(), &mut report);
    no_enrol_while_pending(&mut fresh(), &mut report);
    single_use(&mut fresh(), &mut report);
    code_throttle(&mut fresh(), limits, &mut report);
    report
}

/// The right password of the account with a factor, giving its pending sign-in.
fn pending<A: App>(app: &mut A, rule: Rule, report: &mut Report) -> Option<String> {
    let user = app.accounts().with_factor;
    let reply = app.sign_in(&user.login, &user.password, USER);
    if let Outcome::Pending(token) = reply.outcome {
        return Some(token);
    }
    report.require(
        false,
        rule,
        format!(
            "the right password gave no pending sign-in (status {})",
            reply.status
        ),
    );
    None
}

/// Without this, an adapter that refuses everything would pass every other check.
fn setup<A: App>(app: &mut A, report: &mut Report) {
    let plain = app.accounts().plain;
    let reply = app.sign_in(&plain.login, &plain.password, USER);
    report.require(
        reply.outcome == Outcome::SignedIn,
        Rule::Setup,
        format!("the plain account cannot sign in (status {})", reply.status),
    );
    if let Some(token) = pending(app, Rule::Setup, report) {
        let reply = app.second_step(&token, Code::Right, USER);
        report.require(
            reply.outcome == Outcome::SignedIn,
            Rule::Setup,
            format!("a right code does not sign in (status {})", reply.status),
        );
    }
}

/// The ways to be wrong, as (name, login, password).
fn wrong_cases(accounts: &Accounts) -> [(&'static str, String, String); 4] {
    let known = accounts.plain.login.clone();
    let unknown = format!("nobody-{known}");
    let long = "x".repeat(10_000);
    [
        ("wrong password", known.clone(), WRONG.to_owned()),
        ("unknown login", unknown.clone(), WRONG.to_owned()),
        ("over-long password, known login", known, long.clone()),
        ("over-long password, unknown login", unknown, long),
    ]
}

fn same_answer<A: App>(fresh: &mut impl FnMut() -> A, limits: &Limits, report: &mut Report) {
    let mut first: Option<Reply> = None;
    let accounts = fresh().accounts();
    for (name, login, password) in wrong_cases(&accounts) {
        let reply = fresh().sign_in(&login, &password, ATTACKER);
        report.require(
            reply.outcome == Outcome::Refused,
            Rule::SameAnswer,
            format!("{name} was not refused"),
        );
        let expected = first.get_or_insert_with(|| reply.clone());
        report.require(
            *expected == reply,
            Rule::SameAnswer,
            format!("{name} answers {reply:?}, a wrong password answers {expected:?}"),
        );
    }
    // After many failures, a known and an unknown login must still look alike.
    let mut last = Vec::new();
    for (name, login, _) in wrong_cases(&accounts).into_iter().take(2) {
        let mut app = fresh();
        let mut reply = app.sign_in(&login, WRONG, ATTACKER);
        for _ in 1..limits.lock_probes {
            reply = app.sign_in(&login, WRONG, ATTACKER);
        }
        last.push((name, reply));
    }
    if let [(_, known), (_, unknown)] = last.as_slice() {
        report.require(
            known == unknown,
            Rule::SameAnswer,
            format!("after repeated failures a known login answers {known:?}, an unknown one {unknown:?}"),
        );
    }
}

fn same_cost<A: App>(fresh: &mut impl FnMut() -> A, limits: &Limits, report: &mut Report) {
    if limits.timing_samples == 0 {
        return;
    }
    let mut app = fresh();
    let cases = wrong_cases(&app.accounts());
    let mut times: [Vec<Duration>; 4] = Default::default();
    // Interleaved, so a busy moment hits every case; a new app per round keeps counters out of it.
    for _ in 0..limits.timing_samples {
        app = fresh();
        for ((_, login, password), samples) in cases.iter().zip(&mut times) {
            let start = Instant::now();
            let _reply = app.sign_in(login, password, ATTACKER);
            samples.push(start.elapsed());
        }
    }
    let medians = times.map(|mut samples| {
        samples.sort_unstable();
        samples[samples.len() / 2]
    });
    let base = medians[0];
    for ((name, ..), median) in cases.iter().zip(medians).skip(1) {
        let (low, high) = (base.min(median), base.max(median));
        report.require(
            high.saturating_sub(low) <= limits.timing_floor || high <= low * limits.timing_factor,
            Rule::SameCost,
            format!("{name} takes {median:?}, a wrong password takes {base:?}"),
        );
    }
}

fn no_third_party_lock<A: App>(app: &mut A, limits: &Limits, report: &mut Report) {
    let user = app.accounts().plain;
    for _ in 0..limits.lock_probes {
        let _reply = app.sign_in(&user.login, WRONG, ATTACKER);
    }
    let reply = app.sign_in(&user.login, &user.password, USER);
    report.require(
        reply.outcome == Outcome::SignedIn,
        Rule::NoThirdPartyLock,
        format!(
            "after {} wrong passwords from another client the user gets status {}",
            limits.lock_probes, reply.status
        ),
    );
}

fn pending_survives<A: App>(app: &mut A, report: &mut Report) {
    let Some(token) = pending(app, Rule::PendingSurvives, report) else {
        return;
    };
    let user = app.accounts().with_factor;
    let _wrong = app.sign_in(&user.login, WRONG, ATTACKER);
    // Someone who stole the password starts their own sign-in.
    let _theirs = app.sign_in(&user.login, &user.password, ATTACKER);
    let reply = app.second_step(&token, Code::Right, USER);
    report.require(
        reply.outcome == Outcome::SignedIn,
        Rule::PendingSurvives,
        format!(
            "later password attempts broke the user's pending sign-in (status {})",
            reply.status
        ),
    );
}

fn no_enrol_while_pending<A: App>(app: &mut A, report: &mut Report) {
    let Some(token) = pending(app, Rule::NoEnrolWhilePending, report) else {
        return;
    };
    let reply = app.enrol_factor(&token, ATTACKER);
    report.require(
        reply.outcome == Outcome::Refused,
        Rule::NoEnrolWhilePending,
        format!(
            "a password-only sign-in enrolled a factor: {:?}",
            reply.outcome
        ),
    );
}

fn single_use<A: App>(app: &mut A, report: &mut Report) {
    let Some(token) = pending(app, Rule::SingleUse, report) else {
        return;
    };
    let _first = app.second_step(&token, Code::Right, USER);
    let again = app.second_step(&token, Code::Right, ATTACKER);
    report.require(
        again.outcome == Outcome::Refused,
        Rule::SingleUse,
        "a used pending sign-in signed in a second time",
    );
}

fn code_throttle<A: App>(app: &mut A, limits: &Limits, report: &mut Report) {
    let Some(token) = pending(app, Rule::CodeThrottle, report) else {
        return;
    };
    for _ in 0..limits.code_attempts {
        let _reply = app.second_step(&token, Code::Wrong, ATTACKER);
    }
    let reply = app.second_step(&token, Code::Right, ATTACKER);
    report.require(
        reply.outcome == Outcome::Refused,
        Rule::CodeThrottle,
        format!(
            "the right code still works after {} wrong ones",
            limits.code_attempts
        ),
    );
}

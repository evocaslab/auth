//! Attack checks an app runs against its own sign-in routes, in its own test suite (feature `testkit`).
//!
//! Implement [`App`] over the app's HTTP routes (an in-process router or a test server, any client),
//! then call [`run`] with a function that builds a fresh app: its own counters, pending sign-ins and
//! used codes, so nothing leaks between checks (state kept in a database or a cache is reset too). The
//! suite needs no engine from this library: an app with its own flow can run it before porting.
//!
//! A pass is not proof: the suite cannot see what an app stores, whether its pending tokens can be
//! guessed, or limits looser than [`Limits`].
//!
//! [`replace`] is a separate suite for atomic TOTP replacement (`replace::App`, `replace::run`).
//!
//! ```no_run
//! # fn fresh() -> MyApp { unimplemented!() }
//! # struct MyApp;
//! # impl auth::testkit::App for MyApp {
//! #     fn accounts(&self) -> auth::testkit::Accounts { unimplemented!() }
//! #     fn sign_in(&mut self, _: &str, _: &str, _: &auth::sign_in::Client) -> auth::testkit::Reply { unimplemented!() }
//! #     fn second_step(&mut self, _: &str, _: auth::testkit::Code, _: &auth::sign_in::Client) -> auth::testkit::Reply { unimplemented!() }
//! #     fn enrol_factor(&mut self, _: &str, _: &auth::sign_in::Client) -> auth::testkit::Reply { unimplemented!() }
//! # }
//! auth::testkit::run(fresh, &auth::testkit::Limits::default()).assert_passed();
//! ```

pub mod replace;

use std::time::{Duration, Instant};

use crate::sign_in::Client;

/// Client addresses from the documentation ranges, a new one on every call (about 760 of them, then they
/// repeat). The app must treat each as its own client, for example through the header its trusted proxy
/// sets.
#[derive(Default)]
struct Clients(usize);

impl Clients {
    fn next(&mut self) -> Client {
        const NETS: [[u8; 3]; 3] = [[198, 51, 100], [203, 0, 113], [192, 0, 2]];
        let n = self.0;
        self.0 += 1;
        let [a, b, c] = NETS[n / 254 % NETS.len()];
        let last = u8::try_from(n % 254 + 1).unwrap_or(1);
        Client::from_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, last)))
    }
}

/// Wrong codes sent to one pending sign-in before the suite starts another.
const CODES_PER_PENDING: usize = 4;

/// A password no account has: random for each run, so no fixed secret sits in the source.
fn wrong() -> &'static str {
    static WRONG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    WRONG.get_or_init(|| {
        format!(
            "wrong-{}",
            crate::random::hex(&crate::random::bytes::<16>())
        )
    })
}

/// A login and its password.
#[derive(Clone)]
pub struct Credentials {
    /// What is typed as the login name.
    pub login: String,
    /// The right password.
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("login", &self.login)
            .finish_non_exhaustive()
    }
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
    /// A code that is valid now and not used yet, on every send (the next TOTP step, another recovery
    /// code): otherwise replay protection hides a pending sign-in that can be used twice.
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
    fn sign_in(&mut self, login: &str, password: &str, client: &Client) -> Reply;

    /// Answer the second step of a pending sign-in.
    fn second_step(&mut self, pending: &str, code: Code, client: &Client) -> Reply;

    /// With only the pending sign-in, try to add a new second factor of another kind than the one the
    /// account has: start and confirm it through every route that exists. Answer
    /// [`Outcome::Refused`] only if nothing was stored and no session was created.
    fn enrol_factor(&mut self, pending: &str, client: &Client) -> Reply;

    /// With only the pending sign-in of [`Accounts::with_factor`], try one more change of its factors
    /// through every route that exists. Answer [`Outcome::Refused`] only if nothing was changed and no
    /// session was created; answer `None` when the app has no such route. A `None` is not a pass: the
    /// report lists it in [`Report::skipped`] and [`Report::assert_passed`] prints it.
    fn change_factors(&mut self, change: Change, pending: &str, client: &Client) -> Option<Reply> {
        let _ = (change, pending, client);
        None
    }

    /// An account with a password and no factor, in an app that requires one: its right password must
    /// give a pending sign-in that may enrol a first factor and nothing else. `None` when the app has
    /// no forced enrolment; the report lists the check as skipped.
    fn forced_enrolment(&self) -> Option<Credentials> {
        None
    }

    /// Whether the adapter can send the guesses of [`Limits::login_failures`] to one login, each from a
    /// client address of its own (the app must take the client from the forwarding header the test
    /// sets, and accept enough requests). The default is `false`: the check of the account-wide
    /// ceiling is then reported in [`Report::skipped`], never passed.
    fn many_clients(&self) -> bool {
        false
    }
}

/// A change of the factors of an account that has one, tried with a pending sign-in only (adding a
/// factor of another kind is [`App::enrol_factor`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Make new recovery codes, or replace the set.
    ReplaceRecoveryCodes,
    /// Replace the TOTP secret (start and confirm a new one).
    ReplaceSecret,
    /// Remove the confirmed factor.
    RemoveFactor,
}

impl Change {
    const ALL: [Self; 3] = [
        Self::ReplaceRecoveryCodes,
        Self::ReplaceSecret,
        Self::RemoveFactor,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::ReplaceRecoveryCodes => "replacing the recovery codes",
            Self::ReplaceSecret => "replacing the TOTP secret",
            Self::RemoveFactor => "removing the factor",
        }
    }
}

/// How strict the suite is.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Wrong passwords of one burst: after this many from one client, that client must be locked;
    /// after this many from other clients, the user must still get in.
    pub lock_probes: usize,
    /// Wrong second-step codes, over several pending sign-ins and clients, after which the right one
    /// must be refused.
    pub code_attempts: usize,
    /// Wrong passwords for one login, each from a client of its own, after which a request without a
    /// known device must no longer get in (the app's own ceiling must be at most this); `0` skips the
    /// check. The adapter must be able to run it ([`App::many_clients`]).
    pub login_failures: usize,
    /// Timed requests per case in one batch (the fastest of each is compared; cases that look
    /// different are timed for further batches); `0` skips the timing check.
    pub timing_samples: usize,
    /// Cases whose fastest times differ by more than this factor, and by more than
    /// [`Limits::timing_floor`], are told apart.
    pub timing_factor: u32,
    /// Differences below this are noise.
    pub timing_floor: Duration,
}

impl Default for Limits {
    /// 30 lock probes, 20 wrong codes, 100 wrong passwords from different clients, 9 timed samples, a
    /// factor of 2 over a 5 ms floor.
    ///
    /// The timing check only means something when the app hashes with its production Argon2
    /// parameters.
    fn default() -> Self {
        Self {
            lock_probes: 30,
            code_attempts: 20,
            login_failures: 100,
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
    /// Password guessing is limited, and a locked client learns nothing from the right password.
    PasswordThrottle,
    /// A wrong code or a made-up pending sign-in never signs in.
    SecondStepProof,
    /// Unknown, wrong, over-long and locked answer the same.
    SameAnswer,
    /// ... and take about as long.
    SameCost,
    /// A third party cannot lock the user out.
    NoThirdPartyLock,
    /// Another password attempt leaves a pending sign-in alone.
    PendingSurvives,
    /// A pending sign-in cannot add, replace or remove a factor or the recovery codes of an account that
    /// has a factor.
    NoEnrolWhilePending,
    /// A pending sign-in is used once.
    SingleUse,
    /// Second-step guesses are limited.
    CodeThrottle,
    /// Password guesses at one login are limited over all clients together, not only per client.
    LoginCeiling,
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
    /// Checks the adapter has no route for ([`App::change_factors`], [`App::forced_enrolment`]): not
    /// run, so not passed.
    pub skipped: Vec<String>,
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

    /// Fail the calling test with every finding. Checks the adapter skipped are printed to stderr.
    ///
    /// # Panics
    /// When any rule was broken.
    pub fn assert_passed(&self) {
        for check in &self.skipped {
            eprintln!("testkit: skipped, not passed: {check}");
        }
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
    let mut clients = Clients::default();
    setup(&mut fresh(), &mut clients, &mut report);
    if !report.passed() {
        return report;
    }
    same_answer(&mut fresh, &mut clients, limits, &mut report);
    same_cost(&mut fresh, &mut clients, limits, &mut report);
    password_throttle(&mut fresh, &mut clients, limits, &mut report);
    no_third_party_lock(&mut fresh, &mut clients, limits, &mut report);
    pending_survives(&mut fresh(), &mut clients, limits, &mut report);
    second_step_proof(&mut fresh(), &mut clients, &mut report);
    no_enrol_while_pending(&mut fresh(), &mut clients, &mut report);
    forced_enrolment(&mut fresh(), &mut clients, &mut report);
    single_use(&mut fresh(), &mut clients, &mut report);
    code_throttle(&mut fresh(), &mut clients, limits, &mut report);
    login_ceiling(&mut fresh(), &mut clients, limits, &mut report);
    report
}

/// A guesser with many clients: each has its own budget, so only a limit on the login itself stops
/// them. After the guesses the right password, from one more new client, must not get in. (The
/// owner on a known device is the app's own check: the suite cannot send a device cookie.)
fn login_ceiling<A: App>(app: &mut A, clients: &mut Clients, limits: &Limits, report: &mut Report) {
    if limits.login_failures == 0 {
        report
            .skipped
            .push("account-wide password ceiling (Limits::login_failures is 0)".to_owned());
        return;
    }
    if !app.many_clients() {
        report.skipped.push(
            "account-wide password ceiling (App::many_clients is false: the adapter cannot send \
             each request from its own client)"
                .to_owned(),
        );
        return;
    }
    let user = app.accounts().plain;
    let _last = burst(app, &user.login, limits.login_failures, None, clients);
    let reply = app.sign_in(&user.login, &user.password, &clients.next());
    report.require(
        reply.outcome == Outcome::Refused,
        Rule::LoginCeiling,
        format!(
            "after {} wrong passwords from different clients, a new client still gets in \
             (status {})",
            limits.login_failures, reply.status
        ),
    );
}

/// The right password of the account with a factor, giving its pending sign-in.
fn pending<A: App>(
    app: &mut A,
    client: &Client,
    rule: Rule,
    report: &mut Report,
) -> Option<String> {
    let user = app.accounts().with_factor;
    let reply = app.sign_in(&user.login, &user.password, client);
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
fn setup<A: App>(app: &mut A, clients: &mut Clients, report: &mut Report) {
    let me = clients.next();
    let plain = app.accounts().plain;
    let reply = app.sign_in(&plain.login, &plain.password, &me);
    report.require(
        reply.outcome == Outcome::SignedIn,
        Rule::Setup,
        format!("the plain account cannot sign in (status {})", reply.status),
    );
    if let Some(token) = pending(app, &me, Rule::Setup, report) {
        let reply = app.second_step(&token, Code::Right, &me);
        report.require(
            reply.outcome == Outcome::SignedIn,
            Rule::Setup,
            format!("a right code does not sign in (status {})", reply.status),
        );
    }
}

/// The ways to be wrong, as (name, login, password). The first is the base the others are compared to.
fn wrong_cases(accounts: &Accounts) -> [(&'static str, String, String); 5] {
    let known = accounts.plain.login.clone();
    let unknown = format!("nobody-{known}");
    let long = "x".repeat(10_000);
    [
        ("wrong password", known.clone(), wrong().to_owned()),
        (
            "wrong password, account with a factor",
            accounts.with_factor.login.clone(),
            wrong().to_owned(),
        ),
        ("unknown login", unknown.clone(), wrong().to_owned()),
        ("over-long password, known login", known, long.clone()),
        ("over-long password, unknown login", unknown, long),
    ]
}

/// `times` wrong passwords for `login`, from one client or each from its own; the last answer.
fn burst<A: App>(
    app: &mut A,
    login: &str,
    times: usize,
    one: Option<&Client>,
    clients: &mut Clients,
) -> Option<Reply> {
    let mut last = None;
    for _ in 0..times {
        let client = one.cloned().unwrap_or_else(|| clients.next());
        last = Some(app.sign_in(login, wrong(), &client));
    }
    last
}

fn same_answer<A: App>(
    fresh: &mut impl FnMut() -> A,
    clients: &mut Clients,
    limits: &Limits,
    report: &mut Report,
) {
    let mut first: Option<Reply> = None;
    let accounts = fresh().accounts();
    for (name, login, password) in wrong_cases(&accounts) {
        let reply = fresh().sign_in(&login, &password, &clients.next());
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
    // After many failures, from one client or from many, known and unknown must still look alike.
    let [(_, known, _), _, (_, unknown, _), ..] = wrong_cases(&accounts);
    for spread in [false, true] {
        let [on_known, on_unknown] = [&known, &unknown].map(|login| {
            let one = (!spread).then(|| clients.next());
            burst(
                &mut fresh(),
                login,
                limits.lock_probes,
                one.as_ref(),
                clients,
            )
        });
        report.require(
            on_known == on_unknown,
            Rule::SameAnswer,
            format!("after repeated failures a known login answers {on_known:?}, an unknown one {on_unknown:?}"),
        );
    }
}

/// A busy machine only ever adds time, so the fastest sample is the closest to what a case costs: work
/// that a case does on every request is in it, and a sample that waited for a core is not. A median
/// moves as soon as half the samples wait.
fn fastest(samples: &[Duration]) -> Duration {
    samples.iter().copied().min().unwrap_or_default()
}

fn alike(limits: &Limits, base: Duration, other: Duration) -> bool {
    let (low, high) = (base.min(other), base.max(other));
    high.saturating_sub(low) <= limits.timing_floor || high <= low * limits.timing_factor
}

/// Batches of samples before cases that look different are reported.
const TIMING_BATCHES: usize = 4;

/// The fastest time of each case. While one looks unlike the first, another batch is timed and added:
/// a load that happened to fall on the same case every time passes, a cost of the case itself does not.
fn best_times<const N: usize>(
    limits: &Limits,
    mut batch: impl FnMut(&mut [Vec<Duration>; N]),
) -> [Duration; N] {
    let mut times: [Vec<Duration>; N] = std::array::from_fn(|_| Vec::new());
    let mut best = [Duration::ZERO; N];
    for _ in 0..TIMING_BATCHES {
        batch(&mut times);
        best = times.each_ref().map(|samples| fastest(samples));
        let first = best.first().copied().unwrap_or_default();
        if best.iter().all(|&other| alike(limits, first, other)) {
            break;
        }
    }
    best
}

fn require_alike(
    report: &mut Report,
    limits: &Limits,
    (base_name, base): (&str, Duration),
    (name, other): (&str, Duration),
) {
    report.require(
        alike(limits, base, other),
        Rule::SameCost,
        format!("{name} takes {other:?}, {base_name} takes {base:?}"),
    );
}

fn timed<A: App>(app: &mut A, login: &str, password: &str, client: &Client) -> Duration {
    let start = Instant::now();
    let _reply = app.sign_in(login, password, client);
    start.elapsed()
}

fn same_cost<A: App>(
    fresh: &mut impl FnMut() -> A,
    clients: &mut Clients,
    limits: &Limits,
    report: &mut Report,
) {
    if limits.timing_samples == 0 {
        return;
    }
    let cases = wrong_cases(&fresh().accounts());
    // Interleaved and rotated, so a busy moment or a cold start hits every case; a new app per round
    // and a new client per request keep counters out of it.
    let best = best_times::<5>(limits, |times| {
        for round in 0..limits.timing_samples {
            let mut app = fresh();
            for turn in 0..cases.len() {
                let i = (round + turn) % cases.len();
                let (_, login, password) = &cases[i];
                times[i].push(timed(&mut app, login, password, &clients.next()));
            }
        }
    });
    for ((name, ..), other) in cases.iter().zip(best).skip(1) {
        require_alike(report, limits, (cases[0].0, best[0]), (name, other));
    }
    // Locked: a real account must not be cheaper (or dearer) than a login nobody has, and a lock must
    // not skip the hash that an open wrong password pays (a new client each time keeps that one open).
    let [known, unknown, open] = best_times::<3>(limits, |times| {
        let mut app = fresh();
        let locked = [&cases[0].1, &cases[2].1].map(|login| {
            let client = clients.next();
            let _last = burst(&mut app, login, limits.lock_probes, Some(&client), clients);
            (login, client)
        });
        for round in 0..limits.timing_samples {
            for turn in 0..=locked.len() {
                let i = (round + turn) % (locked.len() + 1);
                let sample = match locked.get(i) {
                    Some((login, client)) => timed(&mut app, login, wrong(), client),
                    None => timed(&mut app, &cases[0].1, wrong(), &clients.next()),
                };
                times[i].push(sample);
            }
        }
    });
    require_alike(
        report,
        limits,
        ("a locked known login", known),
        ("a locked unknown login", unknown),
    );
    require_alike(
        report,
        limits,
        ("a locked known login", known),
        ("an open wrong password", open),
    );
}

/// Both accounts: an app may lock on one sign-in path and not on the other.
fn password_throttle<A: App>(
    fresh: &mut impl FnMut() -> A,
    clients: &mut Clients,
    limits: &Limits,
    report: &mut Report,
) {
    let accounts = fresh().accounts();
    for user in [accounts.plain, accounts.with_factor] {
        let mut app = fresh();
        let them = clients.next();
        let _last = burst(
            &mut app,
            &user.login,
            limits.lock_probes,
            Some(&them),
            clients,
        );
        // One more, so that an app limiting at exactly `lock_probes` is past its limit for both.
        let wrong = app.sign_in(&user.login, wrong(), &them);
        let right = app.sign_in(&user.login, &user.password, &them);
        report.require(
            right.outcome == Outcome::Refused,
            Rule::PasswordThrottle,
            format!(
                "after {} wrong passwords the same client still passes for {}",
                limits.lock_probes, user.login
            ),
        );
        report.require(
            right.outcome != Outcome::Refused || wrong == right,
            Rule::PasswordThrottle,
            format!("while locked the right password answers {right:?}, a wrong one {wrong:?}"),
        );
    }
}

/// One client hammering and many clients trying once each are different attacks: both are run.
fn no_third_party_lock<A: App>(
    fresh: &mut impl FnMut() -> A,
    clients: &mut Clients,
    limits: &Limits,
    report: &mut Report,
) {
    for spread in [false, true] {
        let mut app = fresh();
        let user = app.accounts().plain;
        let one = (!spread).then(|| clients.next());
        let _last = burst(
            &mut app,
            &user.login,
            limits.lock_probes,
            one.as_ref(),
            clients,
        );
        let reply = app.sign_in(&user.login, &user.password, &clients.next());
        let from = if spread { "many clients" } else { "one client" };
        report.require(
            reply.outcome == Outcome::SignedIn,
            Rule::NoThirdPartyLock,
            format!(
                "after {} wrong passwords from {from} the user gets status {}",
                limits.lock_probes, reply.status
            ),
        );
    }
}

fn pending_survives<A: App>(
    app: &mut A,
    clients: &mut Clients,
    limits: &Limits,
    report: &mut Report,
) {
    let me = clients.next();
    let Some(token) = pending(app, &me, Rule::PendingSurvives, report) else {
        return;
    };
    let user = app.accounts().with_factor;
    let them = clients.next();
    // A wrong password for this account must never open a pending sign-in, locked or not.
    let first = app.sign_in(&user.login, wrong(), &them);
    let ones = burst(app, &user.login, limits.lock_probes, Some(&them), clients);
    let many = burst(app, &user.login, limits.lock_probes, None, clients);
    for reply in [Some(first), ones, many].into_iter().flatten() {
        report.require(
            reply.outcome == Outcome::Refused,
            Rule::PendingSurvives,
            format!(
                "a wrong password for the account with a factor gave {:?} (status {})",
                reply.outcome, reply.status
            ),
        );
    }
    // Someone who stole the password starts their own sign-in.
    let _theirs = app.sign_in(&user.login, &user.password, &clients.next());
    let reply = app.second_step(&token, Code::Right, &me);
    report.require(
        reply.outcome == Outcome::SignedIn,
        Rule::PendingSurvives,
        format!(
            "later password attempts broke the user's pending sign-in (status {})",
            reply.status
        ),
    );
}

fn second_step_proof<A: App>(app: &mut A, clients: &mut Clients, report: &mut Report) {
    let me = clients.next();
    let Some(token) = pending(app, &me, Rule::SecondStepProof, report) else {
        return;
    };
    let wrong = app.second_step(&token, Code::Wrong, &me);
    report.require(
        wrong.outcome == Outcome::Refused,
        Rule::SecondStepProof,
        "a wrong code was accepted",
    );
    // Of the real shape: an app that accepts any well-formed token is not caught by a malformed one.
    let made_up = app.second_step(
        crate::token::Token::generate().expose(),
        Code::Right,
        &clients.next(),
    );
    report.require(
        made_up.outcome == Outcome::Refused,
        Rule::SecondStepProof,
        "a made-up pending sign-in was accepted",
    );
}

// Each attack below uses the client that got the pending sign-in: an app that binds the two would
// otherwise refuse for the address alone.

fn no_enrol_while_pending<A: App>(app: &mut A, clients: &mut Clients, report: &mut Report) {
    let them = clients.next();
    let Some(token) = pending(app, &them, Rule::NoEnrolWhilePending, report) else {
        return;
    };
    let reply = app.enrol_factor(&token, &them);
    report.require(
        reply.outcome == Outcome::Refused,
        Rule::NoEnrolWhilePending,
        format!(
            "a password-only sign-in enrolled a factor: {:?}",
            reply.outcome
        ),
    );
    for change in Change::ALL {
        match app.change_factors(change, &token, &them) {
            Some(reply) => report.require(
                reply.outcome == Outcome::Refused,
                Rule::NoEnrolWhilePending,
                format!(
                    "a password-only sign-in got {} through: {:?}",
                    change.name(),
                    reply.outcome
                ),
            ),
            None => report.skipped.push(format!(
                "{} with a pending sign-in (App::change_factors gave no answer)",
                change.name()
            )),
        }
    }
}

/// A forced enrolment's pending sign-in is no second step: a code, right or not, never signs it in.
fn forced_enrolment<A: App>(app: &mut A, clients: &mut Clients, report: &mut Report) {
    let Some(user) = app.forced_enrolment() else {
        report
            .skipped
            .push("forced enrolment (App::forced_enrolment gave no account)".to_owned());
        return;
    };
    let me = clients.next();
    let reply = app.sign_in(&user.login, &user.password, &me);
    let Outcome::Pending(token) = reply.outcome else {
        report.require(
            false,
            Rule::SecondStepProof,
            format!(
                "the right password of an account that must enrol gave {:?}, not a pending sign-in",
                reply.outcome
            ),
        );
        return;
    };
    for code in [Code::Wrong, Code::Right] {
        let reply = app.second_step(&token, code, &me);
        report.require(
            reply.outcome == Outcome::Refused,
            Rule::SecondStepProof,
            format!(
                "a {code:?} code signed in a pending sign-in that only enrols: {:?}",
                reply.outcome
            ),
        );
    }
}

fn single_use<A: App>(app: &mut A, clients: &mut Clients, report: &mut Report) {
    let me = clients.next();
    let Some(token) = pending(app, &me, Rule::SingleUse, report) else {
        return;
    };
    let first = app.second_step(&token, Code::Right, &me);
    report.require(
        first.outcome == Outcome::SignedIn,
        Rule::SingleUse,
        "a right code did not sign in, so a second use cannot be tried",
    );
    let again = app.second_step(&token, Code::Right, &me);
    report.require(
        again.outcome == Outcome::Refused,
        Rule::SingleUse,
        "a used pending sign-in signed in a second time",
    );
}

/// Guesses spread over pending sign-ins and clients: a limit on either one alone is reset at will.
fn code_throttle<A: App>(app: &mut A, clients: &mut Clients, limits: &Limits, report: &mut Report) {
    let user = app.accounts().with_factor;
    let mut current: Option<(String, Client)> = None;
    let mut guessed: Vec<(String, Client)> = Vec::new();
    let mut accepted = false;
    for guess in 0..limits.code_attempts {
        if guess % CODES_PER_PENDING == 0 {
            let client = clients.next();
            // A refusal here is a limit too.
            current = match app.sign_in(&user.login, &user.password, &client).outcome {
                Outcome::Pending(token) => Some((token, client)),
                _ => None,
            };
            guessed.extend(current.clone());
        }
        if let Some((token, client)) = &current {
            accepted |= app.second_step(token, Code::Wrong, client).outcome != Outcome::Refused;
        }
    }
    report.require(
        !accepted,
        Rule::SecondStepProof,
        "a wrong code was accepted",
    );
    // The right code on a new pending sign-in (when one is still given) and on guessed ones.
    let client = clients.next();
    let new = match app.sign_in(&user.login, &user.password, &client).outcome {
        Outcome::Pending(token) => Some((token, client)),
        _ => None,
    };
    let last = guessed.pop();
    for (token, client) in new
        .into_iter()
        .chain(guessed.into_iter().take(1))
        .chain(last)
    {
        let reply = app.second_step(&token, Code::Right, &client);
        report.require(
            reply.outcome == Outcome::Refused,
            Rule::CodeThrottle,
            format!(
                "after {} wrong codes the right one still signs in",
                limits.code_attempts
            ),
        );
    }
}

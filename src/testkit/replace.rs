//! Atomic TOTP replacement checks an app runs against its own routes (feature `testkit`).
//!
//! Implement [`App`] for one signed-in, stepped-up account that has TOTP as its only second factor,
//! then call [`run`] with a function that builds a fresh app for each check. The suite checks that
//! starting a replacement keeps the old authenticator working, a wrong confirmation code or a cancel
//! leaves the old authenticator working and refuses the new one, a right confirmation code swaps them
//! atomically, and starting a second replacement supersedes the first.
//!
//! ```no_run
//! # fn fresh() -> MyApp { unimplemented!() }
//! # struct MyApp;
//! # impl auth::testkit::replace::App for MyApp {
//! #     fn old_secret(&self) -> auth::totp::Secret { unimplemented!() }
//! #     fn begin(&mut self) -> Option<auth::totp::Secret> { unimplemented!() }
//! #     fn finish(&mut self, _: &str) -> bool { unimplemented!() }
//! #     fn cancel(&mut self) -> bool { unimplemented!() }
//! #     fn sign_in(&mut self, _: &auth::totp::Secret) -> bool { unimplemented!() }
//! # }
//! auth::testkit::replace::run(fresh).assert_passed();
//! ```

use std::time::{SystemTime, UNIX_EPOCH};

use crate::totp::Secret;

/// The app under test, driven through its own routes for one signed-in, stepped-up account whose
/// only second factor is TOTP.
pub trait App {
    /// The account's initial (confirmed) TOTP secret.
    fn old_secret(&self) -> Secret;

    /// Start replacing the TOTP authenticator and return the new pending secret.
    fn begin(&mut self) -> Option<Secret>;

    /// Submit a confirmation code to finish the pending replacement. Return `true` only when the
    /// app accepted it and swapped the authenticator.
    fn finish(&mut self, code: &str) -> bool;

    /// Cancel the pending replacement. Return `true` when the route succeeded.
    fn cancel(&mut self) -> bool;

    /// Try to sign in as the account using a current TOTP code generated from `secret`. Return
    /// `true` only when a full session is created.
    ///
    /// The checks sign in several times in a row. An app that accepts a code once (it should) must
    /// move its fake clock at least one step ([`crate::totp::STEP_SECONDS`]) before each call, or a
    /// good authenticator looks refused.
    fn sign_in(&mut self, secret: &Secret) -> bool;

    /// Current Unix timestamp in seconds as the app's TOTP verifier sees it. Defaults to the
    /// system clock; override when the app uses a fake clock in tests.
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// The rule a [`Finding`] breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The account can sign in with its initial secret and refuses an unrelated secret.
    Setup,
    /// Starting replacement keeps the old authenticator working and the new one refused.
    BeginKeepsOld,
    /// A wrong code at finish leaves the old authenticator working and the new one refused.
    WrongFinishKeepsOld,
    /// Cancelling leaves the old authenticator working and a later finish is refused.
    CancelKeepsOld,
    /// A right new code at finish makes the new authenticator work and the old one refused.
    FinishSwaps,
    /// A second begin supersedes the first.
    SecondBeginSupersedes,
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
            "TOTP replacement checks failed:\n{}",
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

/// Run every TOTP replacement check, each against an app built by `fresh`.
pub fn run<A: App>(mut fresh: impl FnMut() -> A) -> Report {
    let mut report = Report::default();
    setup(&mut fresh(), &mut report);
    if !report.passed() {
        return report;
    }
    begin_keeps_old(&mut fresh(), &mut report);
    wrong_finish_keeps_old(&mut fresh(), &mut report);
    cancel_keeps_old(&mut fresh(), &mut report);
    finish_swaps(&mut fresh(), &mut report);
    second_begin_supersedes(&mut fresh(), &mut report);
    report
}

fn wrong_code(now_unix: u64, secrets: &[&Secret]) -> String {
    for n in 0_u32..1_000_000 {
        let candidate = format!("{n:06}");
        if secrets
            .iter()
            .all(|s| s.check(&candidate, now_unix).is_none())
        {
            return candidate;
        }
    }
    unreachable!("1_000_000 6-digit codes cannot all match in a 3-step window")
}

fn distinct_secret(now_unix: u64, other: &Secret) -> Secret {
    loop {
        let candidate = Secret::generate();
        let code = candidate.code_at(now_unix);
        if other.check(&code, now_unix).is_none() {
            return candidate;
        }
    }
}

fn begin_or_fail<A: App>(app: &mut A, rule: Rule, report: &mut Report) -> Option<Secret> {
    let secret = app.begin();
    if secret.is_none() {
        report.require(false, rule, "begin returned no secret");
    }
    secret
}

fn setup<A: App>(app: &mut A, report: &mut Report) {
    let old = app.old_secret();
    report.require(
        app.sign_in(&old),
        Rule::Setup,
        "cannot sign in with the initial TOTP secret",
    );
    let bogus = distinct_secret(app.now_unix(), &old);
    report.require(
        !app.sign_in(&bogus),
        Rule::Setup,
        "sign_in accepted an unrelated TOTP secret",
    );
}

fn begin_keeps_old<A: App>(app: &mut A, report: &mut Report) {
    let old = app.old_secret();
    let Some(new_secret) = begin_or_fail(app, Rule::BeginKeepsOld, report) else {
        return;
    };
    report.require(
        app.sign_in(&old),
        Rule::BeginKeepsOld,
        "after begin, the old authenticator no longer signs in",
    );
    report.require(
        !app.sign_in(&new_secret),
        Rule::BeginKeepsOld,
        "after begin without finish, the new authenticator already signs in",
    );
}

fn wrong_finish_keeps_old<A: App>(app: &mut A, report: &mut Report) {
    let old = app.old_secret();
    let Some(new_secret) = begin_or_fail(app, Rule::WrongFinishKeepsOld, report) else {
        return;
    };
    let bad = wrong_code(app.now_unix(), &[&old, &new_secret]);
    report.require(
        !app.finish(&bad),
        Rule::WrongFinishKeepsOld,
        "finish accepted a wrong code",
    );
    report.require(
        app.sign_in(&old),
        Rule::WrongFinishKeepsOld,
        "after a wrong finish code, the old authenticator no longer signs in",
    );
    report.require(
        !app.sign_in(&new_secret),
        Rule::WrongFinishKeepsOld,
        "after a wrong finish code, the new authenticator signs in",
    );
}

fn cancel_keeps_old<A: App>(app: &mut A, report: &mut Report) {
    let old = app.old_secret();
    let Some(new_secret) = begin_or_fail(app, Rule::CancelKeepsOld, report) else {
        return;
    };
    report.require(app.cancel(), Rule::CancelKeepsOld, "cancel was refused");
    report.require(
        app.sign_in(&old),
        Rule::CancelKeepsOld,
        "after cancel, the old authenticator no longer signs in",
    );
    report.require(
        !app.sign_in(&new_secret),
        Rule::CancelKeepsOld,
        "after cancel, the new authenticator signs in",
    );
    let code = new_secret.code_at(app.now_unix());
    report.require(
        !app.finish(&code),
        Rule::CancelKeepsOld,
        "after cancel, finish still accepted the cancelled secret's code",
    );
    report.require(
        app.sign_in(&old),
        Rule::CancelKeepsOld,
        "after a post-cancel finish attempt, the old authenticator no longer signs in",
    );
    report.require(
        !app.sign_in(&new_secret),
        Rule::CancelKeepsOld,
        "after a post-cancel finish attempt, the new authenticator signs in",
    );
}

fn finish_swaps<A: App>(app: &mut A, report: &mut Report) {
    let old = app.old_secret();
    let Some(new_secret) = begin_or_fail(app, Rule::FinishSwaps, report) else {
        return;
    };
    let code = new_secret.code_at(app.now_unix());
    report.require(
        app.finish(&code),
        Rule::FinishSwaps,
        "finish refused a right code for the new secret",
    );
    report.require(
        app.sign_in(&new_secret),
        Rule::FinishSwaps,
        "after finish, the new authenticator does not sign in",
    );
    report.require(
        !app.sign_in(&old),
        Rule::FinishSwaps,
        "after finish, the old authenticator still signs in",
    );
}

fn second_begin_supersedes<A: App>(app: &mut A, report: &mut Report) {
    let old = app.old_secret();
    let Some(first) = begin_or_fail(app, Rule::SecondBeginSupersedes, report) else {
        return;
    };
    let Some(second) = begin_or_fail(app, Rule::SecondBeginSupersedes, report) else {
        return;
    };
    report.require(
        app.sign_in(&old),
        Rule::SecondBeginSupersedes,
        "after a second begin, the old authenticator no longer signs in",
    );
    let first_code = first.code_at(app.now_unix());
    report.require(
        !app.finish(&first_code),
        Rule::SecondBeginSupersedes,
        "finish accepted the superseded first secret's code",
    );
    report.require(
        !app.sign_in(&first),
        Rule::SecondBeginSupersedes,
        "the superseded first secret signs in",
    );
    let second_code = second.code_at(app.now_unix());
    report.require(
        app.finish(&second_code),
        Rule::SecondBeginSupersedes,
        "finish refused the second secret's code",
    );
    report.require(
        app.sign_in(&second),
        Rule::SecondBeginSupersedes,
        "after finishing with the second secret, it does not sign in",
    );
    report.require(
        !app.sign_in(&first),
        Rule::SecondBeginSupersedes,
        "after finishing with the second secret, the first secret signs in",
    );
    report.require(
        !app.sign_in(&old),
        Rule::SecondBeginSupersedes,
        "after finishing with the second secret, the old secret still signs in",
    );
}

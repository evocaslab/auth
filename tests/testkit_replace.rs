//! Tests for `auth::testkit::replace`: a correct in-memory app passes, and broken apps that
//! each violate one rule are caught.

use auth::testkit::replace::{App, Rule, run};
use auth::totp::{STEP_SECONDS, Secret};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Broken {
    None,
    /// `sign_in` refuses every code.
    DeadSignIn,
    /// `sign_in` accepts any secret.
    AcceptsAnySecret,
    /// `begin` overwrites the active secret instead of staging a pending one.
    BeginOverwritesOld,
    /// `begin` leaves the old secret working, but `sign_in` also accepts the unconfirmed pending secret.
    BeginActivatesNewToo,
    /// A wrong code at `finish` removes the old secret.
    WrongFinishDeletesOld,
    /// `finish` accepts any code.
    WrongFinishAccepts,
    /// `cancel` does not clear the pending replacement, so a later `finish` still succeeds.
    CancelLeavesPending,
    /// `cancel` removes the old secret too.
    CancelDeletesOld,
    /// `finish` swaps in the new secret, or keeps the old secret working alongside it.
    FinishKeepsOldWorking,
    /// `finish` returns `true` without activating the new secret.
    FinishDoesNotActivateNew,
    /// A second `begin` is ignored (or leaves the first pending secret valid).
    SecondBeginKeepsFirst,
    /// A second `begin` is refused.
    SecondBeginRefused,
}

struct InMemoryApp {
    broken: Broken,
    initial: Secret,
    active: Option<Secret>,
    pending: Option<Secret>,
    last_accepted: Option<u64>,
    clock: u64,
}

impl InMemoryApp {
    fn new(broken: Broken) -> Self {
        let initial = Secret::generate();
        Self {
            broken,
            active: Some(initial.clone()),
            initial,
            pending: None,
            last_accepted: None,
            clock: 1_800_000_000,
        }
    }
}

impl App for InMemoryApp {
    fn old_secret(&self) -> Secret {
        self.initial.clone()
    }

    fn begin(&mut self) -> Option<Secret> {
        if self.broken == Broken::SecondBeginRefused && self.pending.is_some() {
            return None;
        }
        if self.broken == Broken::SecondBeginKeepsFirst && self.pending.is_some() {
            return Some(Secret::generate());
        }
        let next = Secret::generate();
        if self.broken == Broken::BeginOverwritesOld {
            self.active = Some(next.clone());
            self.last_accepted = None;
        } else {
            self.pending = Some(next.clone());
        }
        Some(next)
    }

    fn finish(&mut self, code: &str) -> bool {
        let Some(pending) = self.pending.clone() else {
            return false;
        };
        let valid =
            self.broken == Broken::WrongFinishAccepts || pending.check(code, self.clock).is_some();
        if !valid {
            if self.broken == Broken::WrongFinishDeletesOld {
                self.active = None;
            }
            return false;
        }
        match self.broken {
            Broken::FinishDoesNotActivateNew => {
                self.pending = None;
            }
            Broken::FinishKeepsOldWorking => {
                // Keep `active` as the old secret and leave `pending` accepted at sign-in.
                self.pending = Some(pending);
            }
            _ => {
                self.active = Some(pending);
                self.pending = None;
                self.last_accepted = None;
            }
        }
        true
    }

    fn cancel(&mut self) -> bool {
        if self.broken == Broken::CancelDeletesOld {
            self.active = None;
        }
        if self.broken != Broken::CancelLeavesPending {
            self.pending = None;
        }
        true
    }

    fn sign_in(&mut self, secret: &Secret) -> bool {
        if self.broken == Broken::DeadSignIn {
            return false;
        }
        if self.broken == Broken::AcceptsAnySecret {
            return true;
        }
        self.clock += STEP_SECONDS;
        let code = secret.code_at(self.clock);
        if let Some(active) = &self.active
            && let Some(step) = active.check_after(&code, self.clock, self.last_accepted)
        {
            self.last_accepted = Some(step);
            return true;
        }
        if matches!(
            self.broken,
            Broken::BeginActivatesNewToo | Broken::FinishKeepsOldWorking
        ) && let Some(pending) = &self.pending
            && pending.check(&code, self.clock).is_some()
        {
            return true;
        }
        false
    }

    fn now_unix(&self) -> u64 {
        self.clock
    }
}

#[test]
fn valid_in_memory_app_passes() {
    run(|| InMemoryApp::new(Broken::None)).assert_passed();
}

#[test]
fn every_broken_app_is_caught() {
    for (broken, rule) in [
        (Broken::DeadSignIn, Rule::Setup),
        (Broken::AcceptsAnySecret, Rule::Setup),
        (Broken::BeginOverwritesOld, Rule::BeginKeepsOld),
        (Broken::BeginActivatesNewToo, Rule::BeginKeepsOld),
        (Broken::WrongFinishDeletesOld, Rule::WrongFinishKeepsOld),
        (Broken::WrongFinishAccepts, Rule::WrongFinishKeepsOld),
        (Broken::CancelLeavesPending, Rule::CancelKeepsOld),
        (Broken::CancelDeletesOld, Rule::CancelKeepsOld),
        (Broken::FinishKeepsOldWorking, Rule::FinishSwaps),
        (Broken::FinishDoesNotActivateNew, Rule::FinishSwaps),
        (Broken::SecondBeginKeepsFirst, Rule::SecondBeginSupersedes),
        (Broken::SecondBeginRefused, Rule::SecondBeginSupersedes),
    ] {
        let report = run(|| InMemoryApp::new(broken));
        assert!(report.broke(rule), "{rule:?} not found: {report:?}");
    }
}

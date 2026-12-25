//! The admin reset of 2FA: step-up required, enrolment forced, factors deleted, one audit record, one alert.

use std::cell::RefCell;

use auth::admin_reset::{
    AlertRequest, Audit, AuditRecord, Done, Factors, Notifier, Outcome, Refusal, Request, reset,
};
use auth::mail::MailKind;
use auth::step_up::{Grant, Method};
use auth::{Error, Result};
use time::{Duration, OffsetDateTime};

/// The call of the app that answers with an error.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Broken {
    Delete,
    Enrol,
    Audit,
    Mail,
}

#[derive(Default)]
struct App {
    events: RefCell<Vec<String>>,
    audit: RefCell<Vec<AuditRecord>>,
    alerts: RefCell<Vec<AlertRequest>>,
    broken: Option<Broken>,
}

impl App {
    fn broken(broken: Broken) -> Self {
        Self {
            broken: Some(broken),
            ..Self::default()
        }
    }
}

impl Factors for App {
    fn delete_all(&self, user: &str) -> Result<usize> {
        if self.broken == Some(Broken::Delete) {
            return Err(Error::Store("down".to_owned()));
        }
        self.events.borrow_mut().push(format!("delete {user}"));
        Ok(3)
    }

    fn require_enrolment(&self, user: &str) -> Result<()> {
        if self.broken == Some(Broken::Enrol) {
            return Err(Error::Store("down".to_owned()));
        }
        self.events.borrow_mut().push(format!("enrol {user}"));
        Ok(())
    }
}

impl Audit for App {
    fn record(&self, record: &AuditRecord) -> Result<()> {
        if self.broken == Some(Broken::Audit) {
            return Err(Error::Store("log down".to_owned()));
        }
        self.audit.borrow_mut().push(record.clone());
        Ok(())
    }
}

impl Notifier for App {
    fn notify(&self, request: &AlertRequest) -> Result<()> {
        if self.broken == Some(Broken::Mail) {
            return Err(Error::Mail("queue down"));
        }
        self.alerts.borrow_mut().push(request.clone());
        Ok(())
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time")
}

fn grant(at: OffsetDateTime) -> Grant {
    Grant {
        method: Method::Password,
        granted_at: at,
        expires_at: at + Duration::minutes(5),
        totp_step: None,
    }
}

fn request(grant: Option<&Grant>, at: OffsetDateTime) -> Request<'_> {
    Request {
        actor: "admin-1",
        target: "user-9",
        grant,
        now: at,
    }
}

#[test]
fn a_reset_deletes_forces_enrolment_audits_and_alerts() {
    let app = App::default();
    let proof = grant(now());
    let out = reset(&app, &app, &app, &request(Some(&proof), now())).expect("runs");
    assert_eq!(
        out,
        Outcome::Done(Done {
            removed: 3,
            alerted: true
        })
    );
    assert_eq!(*app.events.borrow(), ["enrol user-9", "delete user-9"]);
    assert_eq!(
        *app.audit.borrow(),
        [AuditRecord {
            actor: "admin-1".to_owned(),
            target: "user-9".to_owned(),
            action: "admin_reset_2fa",
            removed: 3,
            at: now(),
        }]
    );
    let alerts = app.alerts.borrow();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].user, "user-9");
    assert_eq!(alerts[0].kind, MailKind::FactorChanged);
}

#[test]
fn no_step_up_or_a_stale_one_changes_nothing() {
    let app = App::default();
    let stale = grant(now() - Duration::minutes(10));
    for proof in [None, Some(&stale)] {
        let out = reset(&app, &app, &app, &request(proof, now())).expect("runs");
        assert_eq!(out, Outcome::Refused(Refusal::StepUpRequired));
    }
    assert!(app.events.borrow().is_empty());
    assert!(app.audit.borrow().is_empty());
    assert!(app.alerts.borrow().is_empty());
}

#[test]
fn a_store_failure_stops_before_the_audit_and_the_alert() {
    let app = App::broken(Broken::Delete);
    let proof = grant(now());
    assert_eq!(
        reset(&app, &app, &app, &request(Some(&proof), now())),
        Err(Error::Store("down".to_owned()))
    );
    assert_eq!(*app.events.borrow(), ["enrol user-9"]);
    assert!(app.audit.borrow().is_empty() && app.alerts.borrow().is_empty());
}

#[test]
fn factors_stay_when_enrolment_cannot_be_required() {
    let app = App::broken(Broken::Enrol);
    let proof = grant(now());
    assert!(reset(&app, &app, &app, &request(Some(&proof), now())).is_err());
    assert!(app.events.borrow().is_empty());
}

#[test]
fn an_audit_failure_is_an_error_and_sends_no_alert() {
    let app = App::broken(Broken::Audit);
    let proof = grant(now());
    assert!(reset(&app, &app, &app, &request(Some(&proof), now())).is_err());
    assert!(app.alerts.borrow().is_empty());
}

#[test]
fn a_mail_failure_is_reported_and_does_not_undo_the_reset() {
    let app = App::broken(Broken::Mail);
    let proof = grant(now());
    let out = reset(&app, &app, &app, &request(Some(&proof), now())).expect("runs");
    assert_eq!(
        out,
        Outcome::Done(Done {
            removed: 3,
            alerted: false
        })
    );
    assert_eq!(app.audit.borrow().len(), 1);
}

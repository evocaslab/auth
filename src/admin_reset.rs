//! "Admin reset 2FA": the contract for an administrator who removes a user's second factors after the user lost
//! them (a lost phone, a lost master key, see [`crate::secret::SecretRing`]). The crate keeps no database: the app
//! implements [`Factors`], [`Audit`] and [`Notifier`] over its own storage and mail.
//!
//! [`reset`] does, in this order:
//!
//! 1. Refuses without a fresh step-up of the administrator ([`Refusal::StepUpRequired`]); a reset is a management
//!    write, and management writes need a step-up.
//! 2. [`Factors::require_enrolment`]: the user's next sign-in must enrol again (it is the app's `required` policy
//!    with no grace). Then [`Factors::delete_all`]: deletes every factor of the user (TOTP seed, security keys,
//!    recovery codes), and the app ends the user's sessions in the same call. This order never leaves a user
//!    without factors and without the duty to enrol when the store fails between the two. So
//!    [`Factors::delete_all`] must not clear what [`Factors::require_enrolment`] set, and after a failed
//!    [`Factors::delete_all`] the administrator runs the reset again.
//! 3. [`Audit::record`]: who reset whom, when, how many factors. A store failure here is an error, so a reset is
//!    never silent.
//! 4. [`Notifier::notify`]: an alert mail request ([`MailKind::FactorChanged`]) to the user. A failure to send is
//!    reported in [`Done::alerted`] and does not undo the reset.
//!
//! Whether this administrator may manage this user (rights, scope, never oneself when the app forbids it) is the
//! app's check before calling [`reset`], as with `access` (feature `access`).

use time::OffsetDateTime;

#[cfg(doc)]
use crate::Error;
use crate::Result;
use crate::mail::MailKind;
use crate::step_up::Grant;

/// The factor store of the app, for one user.
pub trait Factors {
    /// Delete every factor of `user` and end their sessions; the number of factors deleted. Must not
    /// clear what [`Factors::require_enrolment`] set.
    ///
    /// # Errors
    /// [`Error::Store`] when the store fails; nothing is audited then.
    fn delete_all(&self, user: &str) -> Result<usize>;

    /// Make the next sign-in of `user` enrol a factor before it gets a session.
    ///
    /// # Errors
    /// [`Error::Store`] when the store fails.
    fn require_enrolment(&self, user: &str) -> Result<()>;
}

/// What the audit log gets for one reset. No secret: ids and a count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// The administrator.
    pub actor: String,
    /// The user whose factors were removed.
    pub target: String,
    /// Always `"admin_reset_2fa"`, for one query over the log.
    pub action: &'static str,
    /// How many factors were deleted.
    pub removed: usize,
    /// When.
    pub at: OffsetDateTime,
}

/// The audit log of the app.
pub trait Audit {
    /// Append `record`.
    ///
    /// # Errors
    /// [`Error::Store`] when it cannot be written.
    fn record(&self, record: &AuditRecord) -> Result<()>;
}

/// A request for the app's alert mail ([`crate::mail::render`] builds its content).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRequest {
    /// The user to mail.
    pub user: String,
    /// Always [`MailKind::FactorChanged`].
    pub kind: MailKind,
    /// A detail line for the mail ([`crate::mail::Context::detail`]): an administrator reset the factors.
    pub detail: String,
}

/// The app's `Notifier`: queues the mail.
pub trait Notifier {
    /// Queue the alert.
    ///
    /// # Errors
    /// [`Error::Mail`] or [`Error::Store`] when it cannot be queued.
    fn notify(&self, request: &AlertRequest) -> Result<()>;
}

/// One reset to run.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The administrator.
    pub actor: &'a str,
    /// The user whose factors go.
    pub target: &'a str,
    /// The administrator's step-up from [`crate::step_up::StepUp::check`]; `None` when there is none.
    pub grant: Option<&'a Grant>,
    /// Now.
    pub now: OffsetDateTime,
}

/// Why a reset did not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// No step-up, or one that has expired: answer `step_up_required`.
    StepUpRequired,
}

/// A reset that ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Done {
    /// How many factors were deleted.
    pub removed: usize,
    /// Whether the alert was queued.
    pub alerted: bool,
}

/// The result of [`reset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The factors are gone and the user must enrol again.
    Done(Done),
    /// Nothing changed.
    Refused(Refusal),
}

/// Run an admin reset of 2FA, as the module doc says.
///
/// # Errors
/// What [`Factors`] or [`Audit`] return. A failure after the factors went means they are gone: the app retries the
/// audit, it does not run the reset again.
pub fn reset(
    factors: &impl Factors,
    audit: &impl Audit,
    notifier: &impl Notifier,
    request: &Request<'_>,
) -> Result<Outcome> {
    if !request
        .grant
        .is_some_and(|grant| grant.is_fresh(request.now))
    {
        return Ok(Outcome::Refused(Refusal::StepUpRequired));
    }
    factors.require_enrolment(request.target)?;
    let removed = factors.delete_all(request.target)?;
    audit.record(&AuditRecord {
        actor: request.actor.to_owned(),
        target: request.target.to_owned(),
        action: "admin_reset_2fa",
        removed,
        at: request.now,
    })?;
    let alerted = notifier
        .notify(&AlertRequest {
            user: request.target.to_owned(),
            kind: MailKind::FactorChanged,
            detail: "An administrator reset your two-factor authentication; you enrol it again at your next \
                     sign-in."
                .to_owned(),
        })
        .is_ok();
    Ok(Outcome::Done(Done { removed, alerted }))
}

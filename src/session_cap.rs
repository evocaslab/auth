//! A session that holds less than its user: access is the user's rights intersected with the
//! session's [`Cap`].
//!
//! The app gives every permission a [`Class`], stores one cap per session next to its
//! [`crate::token::Token`] digest, and asks the cap *after* it has decided what the user may do. A cap
//! never grants, and nothing in this module widens one: [`Cap::narrow`] is the only way from one cap
//! to another.
//!
//! The cap knows nothing about who the user is. An administrator who holds every right is limited
//! like everyone else: there is no argument and no variant that skips the cap.
//!
//! # What the app does
//!
//! - Declare a class for every permission. A permission nobody classified is [`Class::Write`].
//! - At sign-in: store [`Cap::to_column`] in a nullable column, in the transaction that creates the
//!   session, so a capped session never exists uncapped.
//! - At each request: read the column with [`Cap::from_column`] (an error refuses the request), decide
//!   the user's rights as usual, then [`Cap::permits`] or [`Cap::limit`].
//! - To restrict a live session: store `current.narrow(wanted)` and narrow `user_cap` with
//!   `user_cap.narrow(wanted)` too, so [`raise`] cannot restore it. Full access again means a new
//!   sign-in.
//! - To cap a session from sign-in facts (for example a password on a new device): pass the app's
//!   [`Rules`] to [`policy_cap`], and intersect the result with the user's chosen cap. When the
//!   user later offers a stronger proof, call [`raise`]: it recomputes only the policy part, never
//!   exceeds `user_cap`, and tells the app to rotate the session id when it widens.
//!
//! # Example
//!
//! ```
//! use auth::session_cap::{Cap, Class};
//!
//! let cap = Cap::from_column(Some("v1:class:read"))?;
//! assert_eq!(cap, Cap::read_only());
//!
//! // An administrator holds every right; the session still only reads.
//! let admin = [("doc.read", Class::Read), ("role.manage", Class::Manage)];
//! let access: Vec<_> = cap.limit(admin, |right| right.1).collect();
//! assert_eq!(access, [("doc.read", Class::Read)]);
//! assert!(!cap.permits(true, Class::Write));
//! # Ok::<(), auth::Error>(())
//! ```

use crate::device::Seen;
use crate::{Error, Result};

/// What a permission does, as far as a cap is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// Reads ordinary data.
    Read,
    /// Reads what should not be left open on a borrowed device: exports, backups, secret reveals,
    /// other people's audit log.
    SensitiveRead,
    /// Changes data.
    Write,
    /// Changes who may do what: roles, factors, settings, credentials.
    Manage,
}

impl Class {
    /// Every class, in the order of the text form.
    pub const ALL: [Self; 4] = [Self::Read, Self::SensitiveRead, Self::Write, Self::Manage];

    const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::SensitiveRead => "sensitive-read",
            Self::Write => "write",
            Self::Manage => "manage",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::SensitiveRead => 2,
            Self::Write => 4,
            Self::Manage => 8,
        }
    }
}

const PREFIX: &str = "v1:class:";

/// The classes one session may use. There is no `Default`: the app says which cap it means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cap {
    bits: u8,
}

impl Cap {
    /// No cap: every class.
    #[must_use]
    pub const fn full() -> Self {
        Self { bits: 0b1111 }
    }

    /// [`Class::Read`] only.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            bits: Class::Read.bit(),
        }
    }

    /// A cap that allows exactly the given classes; none gives a cap that allows nothing.
    #[must_use]
    pub fn of(classes: impl IntoIterator<Item = Class>) -> Self {
        Self {
            bits: classes
                .into_iter()
                .fold(0, |bits, class| bits | class.bit()),
        }
    }

    /// The intersection of two caps: what both allow. Never more than either.
    #[must_use]
    pub const fn narrow(self, other: Self) -> Self {
        Self {
            bits: self.bits & other.bits,
        }
    }

    /// Whether the session may use a permission of this class, whatever the user holds.
    #[must_use]
    pub const fn allows(self, class: Class) -> bool {
        self.bits & class.bit() != 0
    }

    /// The decision for one permission: `granted` (the user's rights, however they were reached,
    /// an administrator's included) and [`Cap::allows`].
    #[must_use]
    pub const fn permits(self, granted: bool, class: Class) -> bool {
        granted && self.allows(class)
    }

    /// The user's `rights` intersected with the cap, in their order: for a menu or a list of what the
    /// session may do.
    pub fn limit<R>(
        self,
        rights: impl IntoIterator<Item = R>,
        class_of: impl Fn(&R) -> Class,
    ) -> impl Iterator<Item = R> {
        rights
            .into_iter()
            .filter(move |right| self.allows(class_of(right)))
    }

    /// The value for a nullable session column: `None` for [`Cap::full`], else a versioned text such
    /// as `v1:class:read`.
    #[must_use]
    pub fn to_column(self) -> Option<String> {
        if self == Self::full() {
            return None;
        }
        let names: Vec<&str> = Class::ALL
            .into_iter()
            .filter(|class| self.allows(*class))
            .map(Class::name)
            .collect();
        Some(format!("{PREFIX}{}", names.join(",")))
    }

    /// Read the column back. Only what [`Cap::to_column`] writes is accepted, so a text from a newer
    /// version or a damaged row is refused rather than misread.
    ///
    /// # Errors
    ///
    /// [`Error::Cap`] for any other text, the empty string included. Refuse the request.
    pub fn from_column(column: Option<&str>) -> Result<Self> {
        let Some(text) = column else {
            return Ok(Self::full());
        };
        let list = text.strip_prefix(PREFIX).ok_or(Error::Cap)?;
        let cap = Self::of(
            Class::ALL
                .into_iter()
                .filter(|class| list.split(',').any(|name| name == class.name())),
        );
        // Unknown names, repeats, another order and a spelled-out full cap all differ here.
        if cap.to_column().as_deref() == Some(text) {
            Ok(cap)
        } else {
            Err(Error::Cap)
        }
    }
}

/// The primary method of a sign-in or raise proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// Account password.
    Password,
    /// Passwordless passkey.
    Passkey,
    /// One-time e-mail sign-in link.
    EmailLink,
    /// Federated identity provider (`OpenID` Connect).
    Federated,
}

/// The second factor completed during sign-in, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecondFactor {
    /// No second factor was completed.
    None,
    /// A TOTP code.
    Totp,
    /// A WebAuthn security key or passkey.
    WebAuthn,
    /// A single-use recovery code.
    RecoveryCode,
}

/// Whether a passkey or security key is bound to the device or roaming/hybrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Attachment {
    /// Platform authenticator (built into the device).
    Platform,
    /// Cross-platform authenticator (security key or phone over hybrid transport).
    CrossPlatform,
}

/// What the sign-in (or raise proof) established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Facts {
    /// Primary sign-in method.
    pub method: Method,
    /// Second factor completed, if any.
    pub second_factor: SecondFactor,
    /// Whether the passkey or security key verified the user.
    pub user_verified: bool,
    /// Authenticator attachment when a passkey or security key was used.
    pub attachment: Option<Attachment>,
    /// Whether the browser presented a known, recent device cookie.
    pub device: Seen,
    /// Whether a federated issuer proved multi-factor with fresh claims.
    pub federated_mfa: bool,
}

/// One rule in the policy table: when `matches` returns `true` for the sign-in facts, the policy
/// cap is narrowed to `cap`.
#[derive(Clone, Copy)]
pub struct Rule {
    name: &'static str,
    cap: Cap,
    matches: fn(Facts) -> bool,
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("name", &self.name)
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

impl Rule {
    /// A rule named `name` that narrows the policy cap to `cap` whenever `matches` returns `true`.
    #[must_use]
    pub const fn new(name: &'static str, cap: Cap, matches: fn(Facts) -> bool) -> Self {
        Self { name, cap, matches }
    }

    /// The rule's name, for logs or explaining why a session is capped.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The cap this rule applies when it matches.
    #[must_use]
    pub const fn cap(&self) -> Cap {
        self.cap
    }

    /// Whether this rule applies to `facts`.
    #[must_use]
    pub fn applies(&self, facts: Facts) -> bool {
        (self.matches)(facts)
    }
}

/// The app's policy-cap rules.
///
/// [`Rules::default`] holds no rules, so [`policy_cap`] returns [`Cap::full`].
#[derive(Clone, Debug, Default)]
pub struct Rules {
    rules: Vec<Rule>,
}

impl Rules {
    /// No rules: every sign-in gets [`Cap::full`].
    #[must_use]
    pub const fn none() -> Self {
        Self { rules: Vec::new() }
    }

    /// Build a rule table from the given rules.
    #[must_use]
    pub fn new(rules: impl IntoIterator<Item = Rule>) -> Self {
        Self {
            rules: rules.into_iter().collect(),
        }
    }

    /// Add one rule to the table.
    #[must_use]
    pub fn with_rule(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
        self
    }

    /// The rules in this table.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Whether the table has no rules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Compute the policy cap for `facts` under `rules`: [`Cap::full`] narrowed by every rule that
/// applies.
///
/// Rule order does not matter because [`Cap::narrow`] is commutative and associative. With
/// [`Rules::default`] (no rules), this always returns [`Cap::full`].
#[must_use]
pub fn policy_cap(facts: Facts, rules: &Rules) -> Cap {
    rules
        .rules
        .iter()
        .filter(|rule| rule.applies(facts))
        .fold(Cap::full(), |cap, rule| cap.narrow(rule.cap))
}

/// The result of [`raise`]: the cap to store and whether the app must rotate the session id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RaiseOutcome {
    /// The policy cap widened inside `user_cap`. Store this cap, issue a new session id, and audit.
    Raised(Cap),
    /// The proof did not widen the session inside `user_cap`. Keep the existing session id.
    Unchanged(Cap),
}

impl RaiseOutcome {
    /// The resulting session cap. Always a subset of `user_cap`.
    #[must_use]
    pub const fn cap(self) -> Cap {
        match self {
            Self::Raised(cap) | Self::Unchanged(cap) => cap,
        }
    }

    /// Whether the app must issue a new session id before serving the raised session.
    #[must_use]
    pub const fn rotate_session_id(self) -> bool {
        matches!(self, Self::Raised(_))
    }
}

/// Recompute the policy cap from `new_facts` without ever exceeding `user_cap`.
///
/// A raise widens only the policy part of the session cap; a class that `user_cap` refuses is
/// never restored. When the recomputed cap adds at least one class over `current` (clamped to
/// `user_cap`), this returns [`RaiseOutcome::Raised`], telling the app to rotate the session id
/// (OWASP: renew the id after any privilege change). A weaker proof that adds no class returns
/// [`RaiseOutcome::Unchanged`].
#[must_use]
pub fn raise(current: Cap, user_cap: Cap, new_facts: Facts, rules: &Rules) -> RaiseOutcome {
    let bounded_current = current.narrow(user_cap);
    let candidate = user_cap.narrow(policy_cap(new_facts, rules));
    if candidate.bits & !bounded_current.bits != 0 {
        RaiseOutcome::Raised(candidate)
    } else {
        RaiseOutcome::Unchanged(bounded_current)
    }
}

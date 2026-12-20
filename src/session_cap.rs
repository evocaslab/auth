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
//! - To restrict a live session: store `current.narrow(wanted)`. Full access again means a new
//!   sign-in.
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

/// How the user proved themselves at sign-in or for a [`raise`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// Account password.
    Password,
    /// Passkey or security key (`WebAuthn`).
    Passkey {
        /// Whether the authenticator verified the user (PIN, biometric or device unlock).
        user_verified: bool,
        /// Whether the authenticator is built into this device or roaming.
        attachment: PasskeyAttachment,
    },
    /// One-time e-mail sign-in link.
    EmailLink,
    /// `OpenID` Connect / federated identity provider.
    Federated,
}

/// Whether a passkey is built into the device or roaming (for example a security key or a phone
/// over cross-device hybrid).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PasskeyAttachment {
    /// Built into the device (platform authenticator).
    Platform,
    /// Roaming (security key, or phone via cross-device hybrid).
    CrossPlatform,
    /// Not reported by the browser or stored credential.
    Unknown,
}

/// Which second factor was confirmed in this sign-in, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecondFactor {
    /// No second factor (single-factor sign-in).
    None,
    /// A TOTP code.
    Totp,
    /// A `WebAuthn` security key.
    SecurityKey,
    /// A single-use recovery code.
    RecoveryCode,
    /// The identity provider proved multi-factor with a fresh `auth_time`.
    ProviderMfa,
}

/// Whether the browser presented a known, recent device cookie (`crate::device::Seen`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Device {
    /// A known, recent device cookie.
    Known,
    /// A new or missing device cookie.
    New,
}

/// What the sign-in (or [`raise`] proof) already knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Facts {
    /// Primary sign-in method (or the proof offered to [`raise`]).
    pub method: Method,
    /// Second factor used, if any.
    pub second_factor: SecondFactor,
    /// Whether the browser is a known device or new/cookie-less.
    pub device: Device,
}

/// When a policy-cap [`Rule`] applies to [`Facts`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Condition {
    /// Matches when `facts.device` equals the given [`Device`].
    Device(Device),
    /// Matches [`Method::Password`].
    MethodPassword,
    /// Matches any [`Method::Passkey`].
    MethodPasskey,
    /// Matches [`Method::Passkey`] with `user_verified == true`.
    MethodVerifiedPasskey,
    /// Matches [`Method::Passkey`] with the given [`PasskeyAttachment`].
    PasskeyAttachment(PasskeyAttachment),
    /// Matches [`Method::EmailLink`].
    MethodEmailLink,
    /// Matches [`Method::Federated`].
    MethodFederated,
    /// Matches when `facts.second_factor` equals the given [`SecondFactor`].
    SecondFactor(SecondFactor),
    /// Matches when `facts.second_factor` is not [`SecondFactor::None`].
    HasSecondFactor,
    /// Matches when every inner condition matches.
    And(Vec<Self>),
    /// Matches when at least one inner condition matches.
    Or(Vec<Self>),
    /// Matches when the inner condition does not match.
    Not(Box<Self>),
}

impl Condition {
    /// Matches when every condition in `conditions` matches.
    #[must_use]
    pub fn and(conditions: impl IntoIterator<Item = Self>) -> Self {
        Self::And(conditions.into_iter().collect())
    }

    /// Matches when at least one condition in `conditions` matches.
    #[must_use]
    pub fn or(conditions: impl IntoIterator<Item = Self>) -> Self {
        Self::Or(conditions.into_iter().collect())
    }

    /// Matches when `condition` does not match.
    #[must_use]
    pub fn negated(condition: Self) -> Self {
        Self::Not(Box::new(condition))
    }

    /// Whether `facts` satisfies this condition.
    #[must_use]
    pub fn matches(&self, facts: &Facts) -> bool {
        match self {
            Self::Device(device) => facts.device == *device,
            Self::MethodPassword => matches!(facts.method, Method::Password),
            Self::MethodPasskey => matches!(facts.method, Method::Passkey { .. }),
            Self::MethodVerifiedPasskey => matches!(
                facts.method,
                Method::Passkey {
                    user_verified: true,
                    ..
                }
            ),
            Self::PasskeyAttachment(expected) => matches!(
                facts.method,
                Method::Passkey { attachment, .. } if attachment == *expected
            ),
            Self::MethodEmailLink => matches!(facts.method, Method::EmailLink),
            Self::MethodFederated => matches!(facts.method, Method::Federated),
            Self::SecondFactor(factor) => facts.second_factor == *factor,
            Self::HasSecondFactor => !matches!(facts.second_factor, SecondFactor::None),
            Self::And(items) => items.iter().all(|c| c.matches(facts)),
            Self::Or(items) => items.iter().any(|c| c.matches(facts)),
            Self::Not(inner) => !inner.matches(facts),
        }
    }
}

/// One policy-cap rule: when `when` matches [`Facts`], narrow the policy cap to `cap`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Condition under which this rule applies.
    pub when: Condition,
    /// Cap applied when `when` matches.
    pub cap: Cap,
}

impl Rule {
    /// Create a rule that narrows the policy cap to `cap` when `when` matches.
    #[must_use]
    pub const fn new(when: Condition, cap: Cap) -> Self {
        Self { when, cap }
    }
}

/// The app's policy-cap table. [`Rules::default()`] has no rules and grants [`Cap::full()`] for
/// every sign-in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    rules: Vec<Rule>,
}

impl Rules {
    /// Build a rule table from an iterator of rules.
    #[must_use]
    pub fn new(rules: impl IntoIterator<Item = Rule>) -> Self {
        Self {
            rules: rules.into_iter().collect(),
        }
    }

    /// Append a rule to the table.
    #[must_use]
    pub fn with_rule(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
        self
    }

    /// The configured rules.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Whether no rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Result of [`raise`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RaiseOutcome {
    /// The policy cap widened; store `cap` and rotate the session id (issue a new session token and
    /// retire the old one, keeping the user's chosen cap intact).
    Raised {
        /// The new effective cap (`user_cap.narrow(policy_cap(new_facts, rules))`).
        cap: Cap,
        /// Always `true`: renewing the session id after a privilege change is mandatory.
        rotate_session_id: bool,
    },
    /// The proof did not allow any additional class (either a rule still caps it, or the user's
    /// chosen cap already refuses it). Keep the current cap.
    Unchanged(Cap),
}

impl RaiseOutcome {
    /// The resulting session cap (never wider than the user's chosen cap).
    #[must_use]
    pub const fn cap(self) -> Cap {
        match self {
            Self::Raised { cap, .. } | Self::Unchanged(cap) => cap,
        }
    }

    /// Whether the session id must be rotated (`true` for [`RaiseOutcome::Raised`]).
    #[must_use]
    pub const fn rotate_session_id(self) -> bool {
        match self {
            Self::Raised {
                rotate_session_id, ..
            } => rotate_session_id,
            Self::Unchanged(_) => false,
        }
    }

    /// Whether the cap was raised.
    #[must_use]
    pub const fn is_raised(self) -> bool {
        matches!(self, Self::Raised { .. })
    }
}

/// Compute the policy cap from the sign-in `facts` and the app's `rules`.
///
/// Starts from [`Cap::full()`] and intersects (`narrow`) every matching rule's cap, so rule order
/// never matters. Default (empty) rules return [`Cap::full()`].
#[must_use]
pub fn policy_cap(facts: &Facts, rules: &Rules) -> Cap {
    rules.rules.iter().fold(Cap::full(), |cap, rule| {
        if rule.when.matches(facts) {
            cap.narrow(rule.cap)
        } else {
            cap
        }
    })
}

/// Recompute the policy part of a session cap from `new_facts`, keeping `user_cap` intact.
///
/// Only the policy cap is recomputed; `user_cap` is never widened. When the resulting cap allows
/// at least one additional class over `current` (bounded by `user_cap`), returns
/// [`RaiseOutcome::Raised`] with `rotate_session_id: true`: the app must issue a new session id
/// and retire the old one.
///
/// A weaker proof than `rules` ask for returns [`RaiseOutcome::Unchanged`].
#[must_use]
pub fn raise(current: Cap, user_cap: Cap, new_facts: &Facts, rules: &Rules) -> RaiseOutcome {
    let current_bounded = current.narrow(user_cap);
    let next = user_cap.narrow(policy_cap(new_facts, rules));
    if next != current_bounded && current_bounded.narrow(next) == current_bounded {
        RaiseOutcome::Raised {
            cap: next,
            rotate_session_id: true,
        }
    } else {
        RaiseOutcome::Unchanged(current_bounded)
    }
}

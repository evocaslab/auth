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

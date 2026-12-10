//! Rules for signing in through an identity provider (Google and other `OpenID` Connect issuers): which
//! account a provider identity opens, when a provider may be linked or unlinked, and how much a provider
//! sign-in proves.
//!
//! Pure: no HTTP, no token parsing, no storage, no clock. The protocol (authorize URL, PKCE, token
//! exchange, ID token signature, `iss`, `aud`, `nonce`, `exp`) is the `oidc`
//! feature's job (`crate::oidc`, off by default) or the app's; this module starts once the ID token is verified and the app holds its claims.
//!
//! Rules (each one has a test; reasons in `docs/design/login-methods.md`, section 3):
//!
//! - An [`Identity`] is the pair (`iss`, `sub`) and nothing else; the `email` claim is never a key
//!   (`OpenID` Connect Core 5.7, ASVS 5 6.8.1).
//! - [`decide_sign_in`] never links by e-mail: an unknown identity whose address belongs to an existing
//!   account gives [`Decision::RefuseEmailTaken`] ("sign in to it, then link the provider in Settings"),
//!   which closes the account pre-hijacking and nOAuth traps.
//! - [`may_link`]: only from an uncapped session with a fresh step-up ([`crate::step_up::Grant`]).
//! - [`may_unlink`]: refused when no other way in would remain.
//! - [`assurance`]: [`Assurance::SingleFactor`] unless the issuer is one the app trusts and the claims
//!   prove multi-factor with a fresh `auth_time`; missing data is single factor (ASVS 5 6.8.4). The
//!   second factor is then decided by [`crate::second_factor::decide_login`] with
//!   [`crate::second_factor::Login::Provider`].

use time::{Duration, OffsetDateTime};

use crate::step_up::Grant;

/// The longest `sub` `OpenID` Connect allows (Core 2: "MUST NOT exceed 255 ASCII characters").
pub const MAX_SUB_LEN: usize = 255;

/// How far in the future an `auth_time` may be (provider clock skew) and still count as fresh.
pub const AUTH_TIME_SKEW: Duration = Duration::seconds(60);

/// A provider identity: the issuer and its subject, the only unique key of a provider user.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity {
    iss: String,
    sub: String,
}

impl Identity {
    /// The identity from a verified ID token's `iss` and `sub`, compared exactly (no case folding, no
    /// trimming). `None` when either is empty or `sub` is longer than [`MAX_SUB_LEN`] octets.
    #[must_use]
    pub fn new(iss: &str, sub: &str) -> Option<Self> {
        if iss.is_empty() || sub.is_empty() || sub.len() > MAX_SUB_LEN {
            return None;
        }
        Some(Self {
            iss: iss.to_owned(),
            sub: sub.to_owned(),
        })
    }

    /// The issuer (`iss`).
    #[must_use]
    pub fn iss(&self) -> &str {
        &self.iss
    }

    /// The subject (`sub`), unique within the issuer.
    #[must_use]
    pub fn sub(&self) -> &str {
        &self.sub
    }
}

/// A stored link between a provider identity and a local account (`U`: the app's user id). The app's
/// table is unique on the identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link<U> {
    /// The linked provider identity.
    pub identity: Identity,
    /// The local account it opens.
    pub user: U,
}

/// Whether the app creates an account on a first provider sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NewAccounts {
    /// A new identity with an unused address gets a new account.
    Allowed,
    /// Only existing accounts may sign in through a provider (after linking).
    Refused,
}

/// What to do with a verified provider sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision<U> {
    /// The identity is linked: this is the account. The second factor follows ([`assurance`]).
    SignIn(U),
    /// No link and the address is unused: create the account and the link. Take the e-mail as
    /// verified only when the provider says so and is authoritative for the address.
    CreateAccount,
    /// No link, but an account with the provider's address exists: refuse and tell the user to sign in
    /// to it and link the provider there. Never link here.
    RefuseEmailTaken,
    /// No link, the address is unused, and the app does not create accounts from a provider.
    RefuseNoAccount,
}

/// The decision for a verified provider sign-in.
///
/// `existing_link` is the app's lookup by `identity` (a link for another identity is ignored, so a
/// wrong lookup never opens an account); `email_taken` is whether an account holds the address the
/// provider sent. The address only ever refuses, it never selects an account.
///
/// # Examples
///
/// ```
/// use auth::federation::{decide_sign_in, Decision, Identity, NewAccounts};
///
/// let id = Identity::new("https://accounts.google.com", "1234").unwrap();
/// let d = decide_sign_in::<u64>(&id, None, true, NewAccounts::Allowed);
/// assert_eq!(d, Decision::RefuseEmailTaken);
/// ```
#[must_use]
pub fn decide_sign_in<U: Clone>(
    identity: &Identity,
    existing_link: Option<&Link<U>>,
    email_taken: bool,
    new_accounts: NewAccounts,
) -> Decision<U> {
    match existing_link {
        Some(link) if link.identity == *identity => Decision::SignIn(link.user.clone()),
        _ if email_taken => Decision::RefuseEmailTaken,
        _ => match new_accounts {
            NewAccounts::Allowed => Decision::CreateAccount,
            NewAccounts::Refused => Decision::RefuseNoAccount,
        },
    }
}

/// The session that asks to link a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkSession {
    /// The session is capped (read-only, guest or another narrowed preset).
    pub capped: bool,
    /// The session's last step-up, if any.
    pub step_up: Option<Grant>,
}

/// Whether the session may link a provider: uncapped, with a step-up still fresh at `now`. Send the
/// owner an alert when a link is added.
#[must_use]
pub fn may_link(session: &LinkSession, now: OffsetDateTime) -> bool {
    !session.capped && session.step_up.is_some_and(|g| g.is_fresh(now))
}

/// The first-factor ways into an account (recovery codes and the admin reset are rescues, not listed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaysIn {
    /// A password is set.
    pub password: bool,
    /// Passwordless passkey sign-in is on (`second_factor::Enrolled::passwordless`).
    pub passwordless: bool,
    /// E-mail sign-in links are offered to this account (`second_factor::may_offer_email_sign_in`).
    pub email_sign_in: bool,
    /// Linked provider identities.
    pub links: usize,
}

impl WaysIn {
    /// Whether the account's only way in is one or more providers: ask the user to add a passkey or
    /// a password, so a lost provider account is not a lost account.
    #[must_use]
    pub fn provider_only(&self) -> bool {
        self.links > 0 && !self.password && !self.passwordless && !self.email_sign_in
    }
}

/// Whether one provider link may be removed. `ways_in` is the state before the removal.
///
/// # Examples
///
/// ```
/// use auth::federation::{may_unlink, WaysIn};
///
/// assert!(!may_unlink(&WaysIn { links: 1, ..WaysIn::default() }));
/// assert!(may_unlink(&WaysIn { links: 1, password: true, ..WaysIn::default() }));
/// ```
#[must_use]
pub fn may_unlink(ways_in: &WaysIn) -> bool {
    ways_in.links > 0
        && (ways_in.password || ways_in.passwordless || ways_in.email_sign_in || ways_in.links > 1)
}

/// An issuer whose multi-factor claims the app chose to trust (written down per app and per issuer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuer {
    /// The exact `iss`.
    pub iss: String,
    /// `acr` values that prove multi-factor at this issuer (`amr` containing `mfa` always does).
    pub mfa_acr: Vec<String>,
    /// How old `auth_time` may be.
    pub max_age: Duration,
}

/// The assurance claims of a verified ID token. Absent claims stay absent; never fill in defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Claims {
    /// `iss`.
    pub iss: String,
    /// `amr` (RFC 8176 values such as `pwd`, `otp`, `hwk`, `mfa`).
    pub amr: Vec<String>,
    /// `acr`.
    pub acr: Option<String>,
    /// `auth_time`.
    pub auth_time: Option<OffsetDateTime>,
}

/// What a provider sign-in proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Assurance {
    /// One factor (also: unknown). The app's second-factor policy applies as after a password.
    SingleFactor,
    /// A trusted issuer proved multi-factor recently.
    MultiFactor,
}

/// The assurance of a provider sign-in: [`Assurance::MultiFactor`] only when the issuer is in
/// `trusted`, `amr` contains `mfa` or `acr` is one of the issuer's `mfa_acr`, and `auth_time` is present,
/// no older than the issuer's `max_age` and at most [`AUTH_TIME_SKEW`] ahead of `now`.
///
/// # Examples
///
/// ```
/// use auth::federation::{assurance, Assurance, Claims};
/// use time::OffsetDateTime;
///
/// let claims = Claims { iss: "https://accounts.google.com".into(), amr: vec!["pwd".into()], ..Claims::default() };
/// assert_eq!(assurance(&claims, &[], OffsetDateTime::UNIX_EPOCH), Assurance::SingleFactor);
/// ```
#[must_use]
pub fn assurance(claims: &Claims, trusted: &[TrustedIssuer], now: OffsetDateTime) -> Assurance {
    let Some(issuer) = trusted.iter().find(|t| t.iss == claims.iss) else {
        return Assurance::SingleFactor;
    };
    let mfa = claims.amr.iter().any(|m| m == "mfa")
        || claims
            .acr
            .as_ref()
            .is_some_and(|acr| issuer.mfa_acr.contains(acr));
    let fresh = claims
        .auth_time
        .is_some_and(|t| t <= now + AUTH_TIME_SKEW && now - t <= issuer.max_age);
    if mfa && fresh {
        Assurance::MultiFactor
    } else {
        Assurance::SingleFactor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::step_up::Method;

    fn at(s: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(s).unwrap()
    }

    fn google(sub: &str) -> Identity {
        Identity::new("https://accounts.google.com", sub).unwrap()
    }

    #[test]
    fn identity_needs_both_parts_and_a_short_sub() {
        assert!(Identity::new("", "1").is_none());
        assert!(Identity::new("https://i", "").is_none());
        assert!(Identity::new("https://i", &"a".repeat(MAX_SUB_LEN)).is_some());
        assert!(Identity::new("https://i", &"a".repeat(MAX_SUB_LEN + 1)).is_none());
        assert_ne!(
            Identity::new("https://a", "1"),
            Identity::new("https://b", "1"),
            "the same sub at another issuer is another identity"
        );
    }

    /// Link found, address taken, new-account policy, expected decision.
    type SignInRow<'a> = (Option<&'a Link<u64>>, bool, NewAccounts, Decision<u64>);

    #[test]
    fn sign_in_table() {
        let id = google("1");
        let mine = Link {
            identity: id.clone(),
            user: 7_u64,
        };
        let other = Link {
            identity: google("2"),
            user: 9_u64,
        };
        let rows: [SignInRow<'_>; 7] = [
            (
                Some(&mine),
                false,
                NewAccounts::Allowed,
                Decision::SignIn(7),
            ),
            (Some(&mine), true, NewAccounts::Refused, Decision::SignIn(7)),
            (None, true, NewAccounts::Allowed, Decision::RefuseEmailTaken),
            (None, true, NewAccounts::Refused, Decision::RefuseEmailTaken),
            (None, false, NewAccounts::Allowed, Decision::CreateAccount),
            (None, false, NewAccounts::Refused, Decision::RefuseNoAccount),
            (
                Some(&other),
                true,
                NewAccounts::Allowed,
                Decision::RefuseEmailTaken,
            ),
        ];
        for (link, taken, policy, want) in rows {
            assert_eq!(
                decide_sign_in(&id, link, taken, policy),
                want,
                "{link:?} {taken}"
            );
        }
    }

    #[test]
    fn link_needs_an_uncapped_fresh_session() {
        let grant = Grant {
            method: Method::Password,
            granted_at: at(1000),
            expires_at: at(1300),
            totp_step: None,
        };
        let open = LinkSession {
            capped: false,
            step_up: Some(grant),
        };
        assert!(may_link(&open, at(1100)));
        assert!(!may_link(&open, at(1300)), "stale step-up");
        assert!(
            !may_link(
                &LinkSession {
                    capped: true,
                    ..open
                },
                at(1100)
            ),
            "capped"
        );
        assert!(
            !may_link(
                &LinkSession {
                    capped: false,
                    step_up: None
                },
                at(1100)
            ),
            "no step-up"
        );
    }

    #[test]
    fn unlink_keeps_a_way_in() {
        let last = WaysIn {
            links: 1,
            ..WaysIn::default()
        };
        assert!(!may_unlink(&last));
        assert!(last.provider_only());
        assert!(!may_unlink(&WaysIn::default()), "nothing to unlink");
        for other in [
            WaysIn {
                password: true,
                ..last
            },
            WaysIn {
                passwordless: true,
                ..last
            },
            WaysIn {
                email_sign_in: true,
                ..last
            },
            WaysIn { links: 2, ..last },
        ] {
            assert!(may_unlink(&other), "{other:?}");
        }
        assert!(
            !WaysIn {
                password: true,
                ..last
            }
            .provider_only()
        );
    }

    #[test]
    fn assurance_table() {
        let iss = "https://accounts.google.com";
        let trusted = [TrustedIssuer {
            iss: iss.into(),
            mfa_acr: vec!["urn:mfa".into()],
            max_age: Duration::minutes(5),
        }];
        let claims = |iss: &str, amr: &[&str], acr: Option<&str>, auth_time: Option<i64>| Claims {
            iss: iss.into(),
            amr: amr.iter().map(|s| (*s).into()).collect(),
            acr: acr.map(Into::into),
            auth_time: auth_time.map(at),
        };
        let now = at(10_000);
        let rows = [
            (
                claims(iss, &["pwd"], None, Some(9_900)),
                Assurance::SingleFactor,
            ),
            (
                claims(iss, &["mfa"], None, Some(9_900)),
                Assurance::MultiFactor,
            ),
            (
                claims(iss, &["pwd"], Some("urn:mfa"), Some(9_900)),
                Assurance::MultiFactor,
            ),
            (
                claims(iss, &["pwd"], Some("urn:other"), Some(9_900)),
                Assurance::SingleFactor,
            ),
            (
                claims("https://evil", &["mfa"], None, Some(9_900)),
                Assurance::SingleFactor,
            ),
            (
                claims(iss, &["mfa"], None, Some(9_699)),
                Assurance::SingleFactor,
            ),
            (
                claims(iss, &["mfa"], None, Some(9_700)),
                Assurance::MultiFactor,
            ),
            (claims(iss, &["mfa"], None, None), Assurance::SingleFactor),
            (
                claims(iss, &["mfa"], None, Some(10_060)),
                Assurance::MultiFactor,
            ),
            (
                claims(iss, &["mfa"], None, Some(10_061)),
                Assurance::SingleFactor,
            ),
            (claims(iss, &[], None, Some(9_900)), Assurance::SingleFactor),
        ];
        for (c, want) in rows {
            assert_eq!(assurance(&c, &trusted, now), want, "{c:?}");
        }
    }
}

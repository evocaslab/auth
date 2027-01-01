//! `auth`: evocaslab auth primitives, framework- and storage-agnostic.
//!
//! The building blocks of a web login with mandatory two-factor. The security practice of each is
//! built in and asserted by `tests/practices.rs`:
//!
//! | Module | What | Practice |
//! | --- | --- | --- |
//! | [`password`] | Argon2id hash, verify, rehash check, dummy verify, policy; [`password::pwned`] breached-password range helpers | OWASP profile (19 MiB, 2, 1); rehash on login; 12+ chars, 64+ allowed; only a 5-character SHA-1 prefix leaves |
//! | [`totp`] | RFC 6238 codes (6 digits, 30 s, one step of skew), replay guard, `otpauth` URL | a step is accepted once |
//! | [`token`] | 256-bit opaque tokens, SHA-256 digests | only the digest is stored; malformed input never reaches a lookup |
//! | [`recovery`] | ten single-use codes, keyed HMAC digests | unbiased symbols, a stolen database does not give the codes |
//! | [`throttle`] | sliding-window rate limit, lockout rule, pending-login store | refused attempts do not extend the wait; 5 min, 5 wrong codes, single use |
//! | [`secret`] | XChaCha20-Poly1305 for small secrets, labelled subkeys from one master key | a leaked database alone gives no secret; wrong key, label or AAD fails |
//! | [`secret::SecretRing`] | the master keys of an app: one active key, old read-only keys, chosen by the stored key id; `reencrypt` moves a value to the active key | an unknown key id is a typed error; encrypt always uses the active key; keys stay out of `Debug` |
//! | [`admin_reset`] | "admin reset 2FA" contract over the app's `Factors`, `Audit` and `Notifier` | no reset without a fresh step-up; deletes all factors, forces enrolment, audits, alerts |
//! | [`sealed`] | files at rest: a random data key per item wrapped under the master key, XChaCha20-Poly1305, bound to the app's context ids | a row moved elsewhere does not open; rotation re-wraps only the keys |
//! | [`key_ring`] | envelope encryption for the app's own record layout: a ring of key-encryption keys and its file, data-key wrap, length-prefixed associated data | a record moved elsewhere does not open; old keys open old records until re-wrapped; an open ring file is refused and never replaced |
//! | [`second_factor`] | factor model shared by TOTP, security keys and recovery codes; `Policy` (off / optional / required + grace) and `decide` | recovery codes never satisfy `required`; the last primary factor cannot be removed |
//! | `webauthn` (feature `webauthn`) | passkeys and security keys: registration and authentication ceremonies over `CredentialStore` and `CeremonyStore` | single-use ceremony, counter must grow, origin and RP ID checked, several credentials per user |
//! | [`readiness`] | startup self-check: RP id vs public URL host, origins, secrets key | a misconfigured RP id strands passkeys; one log line and a list of reasons for `/auth/me` |
//! | [`sign_in`] | the flow from password to full session: `Engine::password_step` -> `Next`, `begin` / `finish`, `may_change_factors` | one answer and one hash for every wrong password; lock per (login, client) and a failure ceiling per login for requests without a known device; pending by random token; no factor change from a pending session |
//! | [`session`] | when a signed-in session ends: `Policy` (idle timeout, absolute lifetime), `check` -> `Status`, cleanup `cutoffs` | both limits, no default; activity never extends the lifetime |
//! | [`session_cap`] | a session that holds less than its user: `Cap` over permission `Class`es, `narrow`, `permits`, `limit`, `policy_cap`, `raise`, a column text | access is rights ∩ cap, administrators included; only `raise` widens a cap, never past the user's cap, and asks for a new session id; unknown text is refused |
//! | `access` (feature `access`) | pure access evaluator generic over `Action`: `Directory`, `Membership`, `Assignment`, `Scope`, `Place`, `Rights`, delegation checks, role `Template`s copied into a tenant, and `laws` test kit | default deny, unknown names grant nothing, order-free union, subtree scope, grant only what you hold |
//! | [`step_up`] | `StepUp`: password, TOTP code or fresh passkey assertion, typed `Outcome` | a TOTP code is accepted once; a stale assertion is refused |
//! | [`risk`] | how much proof a request asks for: `assess` -> `Demand` with reasons, `methods` | signals only raise the demand; only a fresh step-up grant satisfies it; unknown is the worst value |
//! | [`email_link`] | one-time e-mail links: `Purpose`, `issue`, `check` -> `Outcome`; sign-in links bound to the asking browser, 8-digit code; `RevokeAll` for "this was not me" | `GET` never spends; a sign-in link is a first factor only; 5 wrong codes kill the link |
//! | [`device`] | known devices for the new-device alert: `issue` a device cookie, `classify` -> `Seen` (`Known`, `New`, `Missing`), `rotate`, `alert` | a wrong password never alerts; digests only; forgotten after 400 days |
//! | [`mail`] | the content of the library's mails: `MailKind`, `render` -> `Rendered` (subject, text, HTML), `LinkUrl` | token in the fragment; `Debug` and `Display` never show it; subject at most 78 characters, no secret |
//! | [`federation`] | provider sign-in rules: `Identity` (`iss`, `sub`), `decide_sign_in`, `may_link`, `may_unlink`, `assurance` | never a key or a link by e-mail; link only from a fresh, uncapped session; MFA trusted only from a named issuer with fresh claims |
//! | `oidc` (feature `oidc`) | `OpenID` Connect relying party: `Provider::begin`, `finish`, `begin_step_up`, single-use `Pending` | PKCE S256, one-use state and nonce, `iss`/`aud`/`exp`/signature checked, RS256 and ES256 only, step-up needs an `auth_time` under ten minutes old |
//! | [`email`] | trim, lower-case, punycode the domain, shape check | ASCII local part, 64 / 254 octets, one `@` |
//! | [`constant_time_eq`] | timing-safe compare | length-only timing |
//!
//! The crate keeps no state of its own. Functions that need the time take it as an argument, so a test
//! can move it; the exceptions read the system clock: the expiry of a `webauthn` ceremony and
//! `testkit`. Secrets ([`totp::Secret`], [`token::Token`], [`recovery::Codes`]) are zeroized on drop
//! and redact themselves in `Debug`.
//!
//! # Example
//!
//! ```
//! use auth::password::{Hasher, Params};
//!
//! let hasher = Hasher::new(Params::cheap())?; // production: `Params::default()`
//! let phc = hasher.hash("correct horse battery")?;
//! assert!(hasher.verify("correct horse battery", &phc));
//! # Ok::<(), auth::Error>(())
//! ```
#![deny(missing_docs)]

mod hmac;

#[cfg(feature = "access")]
pub mod access;
pub mod admin_reset;
#[cfg(feature = "axum")]
pub mod axum;
pub mod device;
pub mod email;
pub mod email_link;
pub mod error;
pub mod federation;
pub mod key_ring;
pub mod mail;
#[cfg(feature = "oidc")]
pub mod oidc;
pub mod password;
pub mod random;
pub mod readiness;
pub mod recovery;
pub mod risk;
pub mod sealed;
pub mod second_factor;
pub mod secret;
pub mod session;
pub mod session_cap;
pub mod sign_in;
pub mod step_up;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod throttle;
pub mod token;
pub mod totp;
#[cfg(feature = "webauthn")]
pub mod webauthn;

pub use error::{Error, Result};

use subtle::ConstantTimeEq as _;

/// Compare two byte strings without leaking, through timing, where they first differ.
///
/// The running time depends on the length of the inputs only, never on their content. Strings of
/// different lengths are never equal.
///
/// # Examples
///
/// ```
/// assert!(auth::constant_time_eq(b"token", b"token"));
/// assert!(!auth::constant_time_eq(b"token", b"tokeN"));
/// ```
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

//! The crate's error type.

use std::fmt;

/// What can go wrong. No variant carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The Argon2 parameters or input were refused by the hasher.
    Hash(String),
    /// A new password broke the policy; the text says which rule, fit to show the user.
    PasswordPolicy(&'static str),
    /// An issuer or account name cannot go into an `otpauth` URL.
    Label(&'static str),
    /// The text is too long for a QR code.
    Qr,
    /// A key could not be built or loaded; the text says why and never contains the key.
    Key(String),
    /// A stored secret could not be decrypted: tampered, too short, or the wrong key, label or AAD.
    Decrypt,
    /// A stored value names a key id that the [`secret::SecretRing`](crate::secret::SecretRing) does not hold: the
    /// key was dropped or lost. The text is the id, never key material.
    UnknownKey(String),
    /// The ids cannot form a [`sealed::Context`](crate::sealed::Context); the text says which rule.
    Context(&'static str),
    /// A stored [`session_cap::Cap`](crate::session_cap::Cap) text is not one this version writes; refuse
    /// the request.
    Cap,
    /// The text is not an acceptable e-mail address; the text says which rule, fit to show the user.
    Email(&'static str),
    /// A WebAuthn ceremony or response was refused (malformed, expired, wrong origin, bad signature, reused
    /// ceremony, unknown credential); the text names the check and is for logs, not for the user. A signature
    /// counter that did not grow is [`Error::CounterRegression`].
    WebAuthn(String),
    /// A verified assertion whose signature counter did not grow: a cloned authenticator. Count it as
    /// a failed login, and tell the account owner.
    CounterRegression,
    /// A stored WebAuthn credential uses a key that is no longer supported (Ed25519, or RSA over 8192 bits): it
    /// never signs in, the user enrols the key again.
    UnsupportedCredential,
    /// The request's host belongs to no relying party of the set: start no ceremony.
    UnknownHost,
    /// The user has security keys or passkeys, none registered under this relying party's RP ID: they sign
    /// in at the address where they registered one, or with another factor.
    NoCredentialForHost,
    /// The app's credential or ceremony store failed; the text is the store's own error.
    Store(String),
    /// A mail cannot be built: a link's public URL or route was refused, or a part is missing; the text
    /// says which and never contains a token.
    Mail(&'static str),
    /// The client address text of a request cannot be used by the sign-in limits (empty, over-long or not an
    /// IP address); the text says which. Refuse the request, never fall back to a shared client.
    Client(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hash(why) => write!(f, "password hashing failed: {why}"),
            Self::PasswordPolicy(rule) => write!(f, "password refused: {rule}"),
            Self::Label(why) => write!(f, "invalid otpauth label: {why}"),
            Self::Qr => f.write_str("text too long for a QR code"),
            Self::Key(why) => write!(f, "invalid key: {why}"),
            Self::Decrypt => f.write_str("cannot decrypt the stored secret"),
            Self::UnknownKey(id) => write!(f, "no key {id} in the key ring"),
            Self::Context(why) => write!(f, "invalid sealing context: {why}"),
            Self::Cap => f.write_str("unknown session cap"),
            Self::Email(rule) => write!(f, "invalid e-mail address: {rule}"),
            Self::WebAuthn(why) => write!(f, "webauthn refused: {why}"),
            Self::CounterRegression => f.write_str("webauthn refused: counter did not grow"),
            Self::UnsupportedCredential => {
                f.write_str("webauthn refused: unsupported credential, enrol it again")
            }
            Self::UnknownHost => f.write_str("webauthn refused: unknown host"),
            Self::NoCredentialForHost => {
                f.write_str("webauthn refused: no credential for this address")
            }
            Self::Store(why) => write!(f, "store failed: {why}"),
            Self::Mail(why) => write!(f, "mail refused: {why}"),
            Self::Client(why) => write!(f, "client address refused: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// `Result` with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

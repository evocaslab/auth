//! WebAuthn / FIDO2 security keys and passkeys as a second factor (feature `webauthn`).
//!
//! A thin, storage-agnostic layer over [`webauthn_rp`] (chosen in `docs/decisions/`): the ceremonies
//! speak the W3C JSON dictionaries a browser's `PublicKeyCredential.parseCreationOptionsFromJSON` /
//! `parseRequestOptionsFromJSON` and `toJSON()` use, so the page needs no library. The crate owns no
//! database: the app implements [`CredentialStore`] and [`CeremonyStore`] over its own tables.
//!
//! - **Several credentials per user**, identified by a [`UserHandle`] (64 random bytes the app keeps
//!   per user, never the e-mail or the row id). Registration excludes the user's existing credentials,
//!   so one authenticator is not enrolled twice.
//! - **Second factor, not login**: authentication asks for a credential of *this* user (the password
//!   step names the user). User verification is `discouraged`, as the spec recommends when a password
//!   came first; attestation is `none`.
//! - **Replay and clones**: a ceremony is single use ([`CeremonyStore::take`]); the signature counter
//!   must grow when it is non-zero, else the login fails ([`Error::WebAuthn`]); the new state is saved
//!   with a compare-and-set ([`CredentialStore::update_state`]) so two parallel logins cannot both win.
//! - **Time**: the underlying crate checks the ceremony timeout against the system clock; `now` only
//!   stamps `created_at` / `last_used_at`.
//!
//! - **Passwordless passkeys** (opt-in, separate ceremonies): `start_passkey_registration` asks for a
//!   *discoverable* (resident) credential with user verification required; `start_passwordless` /
//!   `finish_passwordless` sign a user in with no password and no user name: the authenticator returns
//!   the user handle, which resolves the account. The verified assertion (possession + PIN or
//!   biometric) counts as both factors, so [`crate::second_factor::decide_login`] asks for nothing
//!   more. Wrong handle, missing user verification, a counter that did not grow and an unknown
//!   credential are distinct [`PasswordlessError`]s. Passkeys and second-factor keys coexist
//!   ([`Credential::discoverable`]); a second-factor key never signs in alone. Whether an account may
//!   turn passwordless on (two passkeys) and may drop one is decided in [`crate::second_factor`].
//!
//! Flow: `start_registration` -> browser `navigator.credentials.create()` -> `finish_registration`;
//! `start_authentication` -> `navigator.credentials.get()` -> `finish_authentication`. See
//! `examples/webauthn.rs`.

use std::collections::HashMap;
use std::fmt::Display;
use std::time::{SystemTime, UNIX_EPOCH};

use time::OffsetDateTime;
use webauthn_rp::bin::{Decode, Encode};
use webauthn_rp::request::auth::AuthenticationVerificationOptions;
use webauthn_rp::request::auth::{
    AllowedCredentials, DiscoverableCredentialRequestOptions,
    NonDiscoverableCredentialRequestOptions,
};
use webauthn_rp::request::register::{
    CoseAlgorithmIdentifier, PublicKeyCredentialUserEntity, RegistrationVerificationOptions,
    UserHandle64, Username,
};
use webauthn_rp::request::{
    AsciiDomain, Credentials as _, DomainOrigin, PublicKeyCredentialDescriptor, RpId,
    TimedCeremony as _,
};
use webauthn_rp::response::auth::error::AuthCeremonyErr;
use webauthn_rp::response::register::{DynamicState, StaticState};
use webauthn_rp::response::{AuthTransports, CredentialId};
use webauthn_rp::{
    AuthenticatedCredential, DiscoverableAuthentication64, DiscoverableAuthenticationServerState,
    NonDiscoverableAuthentication64, NonDiscoverableAuthenticationServerState, Registration,
    RegistrationServerState,
};

use crate::{Error, Result};

/// Bytes in a [`UserHandle`] (the spec's recommended size).
pub const USER_HANDLE_LEN: usize = 64;

/// The stable, opaque, random per-user id WebAuthn binds credentials to. Not secret, but never a
/// value that identifies the person (no e-mail, no row id).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UserHandle([u8; USER_HANDLE_LEN]);

impl UserHandle {
    /// A fresh random handle; store it with the user at the first registration.
    #[must_use]
    pub fn generate() -> Self {
        Self(crate::random::bytes::<USER_HANDLE_LEN>())
    }

    /// Rebuild a stored handle.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] unless `bytes` is exactly [`USER_HANDLE_LEN`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        <[u8; USER_HANDLE_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| refused("user handle must be 64 bytes"))
    }

    /// The bytes to store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; USER_HANDLE_LEN] {
        &self.0
    }

    fn to_rp(&self) -> UserHandle64 {
        UserHandle64::decode(self.0).unwrap_or_else(|never| match never {})
    }
}

/// Who is registering: what the authenticator shows in its account picker.
#[derive(Clone, Debug)]
pub struct UserInfo<'a> {
    /// The user's handle ([`UserHandle::generate`] at the first registration, then the stored one).
    pub handle: &'a UserHandle,
    /// Account name (login name or e-mail); must satisfy the PRECIS username profile.
    pub name: &'a str,
    /// Display name, if any.
    pub display_name: Option<&'a str>,
}

/// One registered security key or passkey, in the shape the app persists (one row per credential).
/// Every field is plain data; `public_key` and `state` are opaque blobs of this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    /// The authenticator's credential id; globally unique.
    pub id: Vec<u8>,
    /// Owner.
    pub user: UserHandle,
    /// Name the user gave it ("YubiKey 5C", "phone"), shown in the factor list.
    pub label: String,
    /// Transport hints for the browser, as a bit set (opaque).
    pub transports: u8,
    /// Public key and static extension state (opaque).
    pub public_key: Vec<u8>,
    /// Signature counter, flags and attachment (opaque, 7 bytes); changes at every login.
    pub state: Vec<u8>,
    /// When it was registered.
    pub created_at: OffsetDateTime,
    /// The last successful login with it.
    pub last_used_at: Option<OffsetDateTime>,
    /// A discoverable (resident) passkey registered with user verification required, which may sign
    /// in without a password; `false` for a second-factor key.
    pub discoverable: bool,
}

impl Credential {
    /// The authenticator's signature counter (0 when it keeps none, as passkeys synced between devices).
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        <[u8; 7]>::try_from(self.state.as_slice())
            .ok()
            .and_then(|raw| DynamicState::decode(raw).ok())
            .map_or(0, |state| state.sign_count)
    }
}

/// Where the app keeps credentials. One implementation per app over its database; sync, no
/// framework.
pub trait CredentialStore {
    /// The store's own error.
    type Error: Display;

    /// All credentials of a user, oldest first.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn list(&self, user: &UserHandle) -> std::result::Result<Vec<Credential>, Self::Error>;

    /// The credential with this id, whoever owns it (the id is unique across users); `None` if unknown.
    /// Passwordless sign-in uses it to tell an unknown credential from one that belongs to another user
    /// (one `SELECT ... WHERE id = ?`).
    ///
    /// # Errors
    ///
    /// The store failed.
    fn find(&self, id: &[u8]) -> std::result::Result<Option<Credential>, Self::Error>;

    /// Save a new credential. `Ok(false)` when a credential with this id already exists (nothing
    /// is written); the id is unique across all users.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn insert(&mut self, credential: &Credential) -> std::result::Result<bool, Self::Error>;

    /// Compare-and-set the login state: set `state` and `last_used_at` of credential `id` only if its
    /// current state still equals `previous` (one conditional `UPDATE ... WHERE state = ?`).
    /// `Ok(false)` when it did not match, which means a parallel login used it first.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn update_state(
        &mut self,
        id: &[u8],
        previous: &[u8],
        state: &[u8],
        last_used_at: OffsetDateTime,
    ) -> std::result::Result<bool, Self::Error>;

    /// Delete one credential of the user; `Ok(false)` if there was none.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn remove(&mut self, user: &UserHandle, id: &[u8]) -> std::result::Result<bool, Self::Error>;
}

/// Where the app keeps pending ceremonies (a session or a short-lived table). Entries are single use.
pub trait CeremonyStore {
    /// The store's own error.
    type Error: Display;

    /// Keep `state` under `key` until `expires` (the store may drop it earlier or later: the
    /// ceremony carries its own timeout).
    ///
    /// # Errors
    ///
    /// The store failed.
    fn put(
        &mut self,
        key: [u8; 16],
        state: Vec<u8>,
        expires: OffsetDateTime,
    ) -> std::result::Result<(), Self::Error>;

    /// Remove and return the state under `key` in one step (`DELETE ... RETURNING`): a second call
    /// returns `None`.
    ///
    /// # Errors
    ///
    /// The store failed.
    fn take(&mut self, key: &[u8; 16]) -> std::result::Result<Option<Vec<u8>>, Self::Error>;
}

/// An in-memory store for tests, examples and single-process tools; implements both traits.
#[derive(Debug, Default)]
pub struct MemoryStore {
    credentials: Vec<Credential>,
    ceremonies: HashMap<[u8; 16], Vec<u8>>,
}

impl CredentialStore for MemoryStore {
    type Error = std::convert::Infallible;

    fn list(&self, user: &UserHandle) -> std::result::Result<Vec<Credential>, Self::Error> {
        Ok(self
            .credentials
            .iter()
            .filter(|c| &c.user == user)
            .cloned()
            .collect())
    }

    fn find(&self, id: &[u8]) -> std::result::Result<Option<Credential>, Self::Error> {
        Ok(self.credentials.iter().find(|c| c.id == id).cloned())
    }

    fn insert(&mut self, credential: &Credential) -> std::result::Result<bool, Self::Error> {
        if self.credentials.iter().any(|c| c.id == credential.id) {
            return Ok(false);
        }
        self.credentials.push(credential.clone());
        Ok(true)
    }

    fn update_state(
        &mut self,
        id: &[u8],
        previous: &[u8],
        state: &[u8],
        last_used_at: OffsetDateTime,
    ) -> std::result::Result<bool, Self::Error> {
        let Some(c) = self
            .credentials
            .iter_mut()
            .find(|c| c.id == id && c.state == previous)
        else {
            return Ok(false);
        };
        state.clone_into(&mut c.state);
        c.last_used_at = Some(last_used_at);
        Ok(true)
    }

    fn remove(&mut self, user: &UserHandle, id: &[u8]) -> std::result::Result<bool, Self::Error> {
        let before = self.credentials.len();
        self.credentials
            .retain(|c| !(c.id == id && &c.user == user));
        Ok(self.credentials.len() != before)
    }
}

impl CeremonyStore for MemoryStore {
    type Error = std::convert::Infallible;

    fn put(
        &mut self,
        key: [u8; 16],
        state: Vec<u8>,
        _expires: OffsetDateTime,
    ) -> std::result::Result<(), Self::Error> {
        self.ceremonies.insert(key, state);
        Ok(())
    }

    fn take(&mut self, key: &[u8; 16]) -> std::result::Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.ceremonies.remove(key))
    }
}

/// Result of a successful login ceremony.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authenticated {
    /// The credential that answered.
    pub credential_id: Vec<u8>,
    /// Its label.
    pub label: String,
    /// The counter before this login was 0 and so is the new one: the authenticator keeps no counter
    /// (normal for synced passkeys), so clone detection is not possible for it.
    pub counter_unsupported: bool,
}

/// Result of a successful passwordless sign-in: who, and with which passkey. The assertion was user
/// verified, so it is both factors: complete the login (see [`crate::second_factor::decide_login`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passwordless {
    /// The account the user handle resolved to.
    pub user: UserHandle,
    /// The passkey that answered.
    pub credential_id: Vec<u8>,
    /// Its label.
    pub label: String,
    /// The authenticator keeps no counter (synced passkey), so clone detection is not possible.
    pub counter_unsupported: bool,
}

/// Why a passwordless sign-in was refused. Count every variant as a failed login against the
/// throttle; show the user one neutral message, log the variant.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordlessError {
    /// No credential with this id is registered.
    UnknownCredential,
    /// The user handle in the response is not the owner of the credential (or names no account).
    UserHandleMismatch,
    /// The credential is a second-factor key, not a passkey: it cannot sign in without a password.
    NotAPasskey,
    /// The authenticator did not verify the user (no PIN or biometric): possession alone is refused.
    UserVerificationMissing,
    /// The signature counter did not grow: a cloned authenticator.
    CounterRegression,
    /// Any other refusal (malformed or expired ceremony, bad signature, wrong origin, a parallel login
    /// that won the race) or a store failure; the [`Error`] says which.
    Refused(Error),
}

impl Display for PasswordlessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownCredential => f.write_str("passwordless refused: unknown credential"),
            Self::UserHandleMismatch => f.write_str("passwordless refused: wrong user handle"),
            Self::NotAPasskey => f.write_str("passwordless refused: not a passkey"),
            Self::UserVerificationMissing => {
                f.write_str("passwordless refused: user verification missing")
            }
            Self::CounterRegression => f.write_str("passwordless refused: counter did not grow"),
            Self::Refused(why) => write!(f, "passwordless refused: {why}"),
        }
    }
}

impl std::error::Error for PasswordlessError {}

impl From<Error> for PasswordlessError {
    fn from(why: Error) -> Self {
        Self::Refused(why)
    }
}

/// The arguments the two registration finishers share.
#[derive(Clone, Copy)]
struct Finish<'a> {
    user: &'a UserHandle,
    response: &'a [u8],
    label: &'a str,
    now: OffsetDateTime,
    passkey: bool,
}

const TAG_REGISTRATION: u8 = b'R';
const TAG_PASSKEY_REGISTRATION: u8 = b'P';
const TAG_AUTHENTICATION: u8 = b'A';
const TAG_PASSWORDLESS: u8 = b'D';

fn refused(why: impl Display) -> Error {
    Error::WebAuthn(why.to_string())
}

fn store_failed(why: impl Display) -> Error {
    Error::Store(why.to_string())
}

/// The relying party: the registrable domain credentials are scoped to, and the origins a browser may
/// report. Build once at startup.
#[derive(Clone, Debug)]
pub struct RelyingParty {
    id: RpId,
    origins: Vec<String>,
}

impl RelyingParty {
    /// `rp_id` is the registrable domain (`example.com`), no scheme or port. Credentials work on
    /// that domain and its subdomains; changing it later orphans every credential. With no further
    /// call the allowed origin is `https://<rp_id>`.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] if `rp_id` is not a valid ASCII domain.
    pub fn new(rp_id: &str) -> Result<Self> {
        let domain = AsciiDomain::try_from(rp_id.to_owned()).map_err(refused)?;
        Ok(Self {
            id: RpId::Domain(domain),
            origins: Vec::new(),
        })
    }

    /// Allow these exact origins (`https://app.example.com`, `http://localhost:3000` for development)
    /// instead of the default `https://<rp_id>`.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] if one is not an origin.
    pub fn with_origins(mut self, origins: &[&str]) -> Result<Self> {
        for origin in origins {
            DomainOrigin::try_from(*origin).map_err(refused)?;
        }
        self.origins = origins.iter().map(|o| (*o).to_owned()).collect();
        Ok(self)
    }

    fn parsed_origins(&self) -> Vec<DomainOrigin<'_, '_>> {
        // validated in `with_origins`
        self.origins
            .iter()
            .filter_map(|o| DomainOrigin::try_from(o.as_str()).ok())
            .collect()
    }

    /// Begin registering a security key or passkey for a logged-in user. Returns the JSON for
    /// `PublicKeyCredential.parseCreationOptionsFromJSON(...)`; the pending state goes to `ceremonies`.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] for an unusable user name or options, [`Error::Store`] if a store failed.
    pub fn start_registration<C, S>(
        &self,
        credentials: &C,
        ceremonies: &mut S,
        user: &UserInfo<'_>,
    ) -> Result<String>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        self.start_registration_of(credentials, ceremonies, user, false)
    }

    /// Begin registering a **passkey** for passwordless sign-in: a discoverable credential with user
    /// verification required. Separate from [`Self::start_registration`], which asks for a
    /// non-discoverable second-factor key; both kinds coexist per user, and existing credentials of
    /// either kind are excluded. Finish with [`Self::finish_passkey_registration`].
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] for an unusable user name or options, [`Error::Store`] if a store failed.
    pub fn start_passkey_registration<C, S>(
        &self,
        credentials: &C,
        ceremonies: &mut S,
        user: &UserInfo<'_>,
    ) -> Result<String>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        self.start_registration_of(credentials, ceremonies, user, true)
    }

    fn start_registration_of<C, S>(
        &self,
        credentials: &C,
        ceremonies: &mut S,
        user: &UserInfo<'_>,
        passkey: bool,
    ) -> Result<String>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        let existing = credentials.list(user.handle).map_err(store_failed)?;
        let exclude = existing
            .iter()
            .map(descriptor)
            .collect::<Result<Vec<_>>>()?;
        let handle = user.handle.to_rp();
        let entity = PublicKeyCredentialUserEntity {
            name: Username::try_from(user.name).map_err(refused)?,
            id: &handle,
            display_name: user
                .display_name
                .map(webauthn_rp::request::register::Nickname::try_from)
                .transpose()
                .map_err(refused)?,
        };
        let mut options = if passkey {
            webauthn_rp::PublicKeyCredentialCreationOptions::passkey(&self.id, entity, exclude)
        } else {
            webauthn_rp::PublicKeyCredentialCreationOptions::second_factor(
                &self.id, entity, exclude,
            )
        };
        // No new Ed25519 keys: a stored one cannot be converted to `webauthn-rs`. ES256 comes first
        // once EdDSA is gone. Keys already stored still sign in.
        options.pub_key_cred_params = options
            .pub_key_cred_params
            .remove(CoseAlgorithmIdentifier::Eddsa);
        let (server, client) = options.start_ceremony().map_err(refused)?;
        let key = challenge_key(server.sent_challenge());
        let expires = to_time(server.expiration());
        let mut state = vec![if passkey {
            TAG_PASSKEY_REGISTRATION
        } else {
            TAG_REGISTRATION
        }];
        state.extend(server.encode().map_err(refused)?);
        ceremonies.put(key, state, expires).map_err(store_failed)?;
        serde_json::to_string(&client).map_err(refused)
    }

    /// Finish registration with the browser's `credential.toJSON()` text and save the credential.
    /// `user` is the logged-in user; a ceremony started for someone else is refused.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] if the response, the ceremony or the origin does not check out, or the
    /// authenticator is already registered; [`Error::Store`] if a store failed.
    pub fn finish_registration<C, S>(
        &self,
        credentials: &mut C,
        ceremonies: &mut S,
        user: &UserHandle,
        response: &[u8],
        label: &str,
        now: OffsetDateTime,
    ) -> Result<Credential>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        let finish = Finish {
            user,
            response,
            label,
            now,
            passkey: false,
        };
        self.finish_registration_of(credentials, ceremonies, &finish)
    }

    /// Finish [`Self::start_passkey_registration`] and save the passkey
    /// ([`Credential::discoverable`] is `true`). Same checks and errors as
    /// [`Self::finish_registration`]; a second-factor ceremony is refused here and vice versa.
    ///
    /// # Errors
    ///
    /// As [`Self::finish_registration`], also when the authenticator did not verify the user.
    pub fn finish_passkey_registration<C, S>(
        &self,
        credentials: &mut C,
        ceremonies: &mut S,
        user: &UserHandle,
        response: &[u8],
        label: &str,
        now: OffsetDateTime,
    ) -> Result<Credential>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        let finish = Finish {
            user,
            response,
            label,
            now,
            passkey: true,
        };
        self.finish_registration_of(credentials, ceremonies, &finish)
    }

    fn finish_registration_of<C, S>(
        &self,
        credentials: &mut C,
        ceremonies: &mut S,
        finish: &Finish<'_>,
    ) -> Result<Credential>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        let Finish {
            user,
            response,
            label,
            now,
            passkey,
        } = *finish;
        let tag = if passkey {
            TAG_PASSKEY_REGISTRATION
        } else {
            TAG_REGISTRATION
        };
        let registration = Registration::from_json_relaxed(response).map_err(refused)?;
        let key = challenge_key(registration.challenge_relaxed().map_err(refused)?);
        let raw = ceremonies
            .take(&key)
            .map_err(store_failed)?
            .ok_or_else(|| refused("unknown or used ceremony"))?;
        let body = raw
            .strip_prefix(&[tag])
            .ok_or_else(|| refused("not a registration ceremony of this kind"))?;
        let server = RegistrationServerState::<USER_HANDLE_LEN>::decode(body).map_err(refused)?;
        let origins = self.parsed_origins();
        let options = RegistrationVerificationOptions::<DomainOrigin<'_, '_>, DomainOrigin<'_, '_>> {
            allowed_origins: &origins,
            ..RegistrationVerificationOptions::default()
        };
        let registered = server
            .verify(&self.id, &registration, &options)
            .map_err(refused)?;
        let (id, transports, owner, static_state, dynamic_state, _meta) = registered.as_parts();
        if owner.as_ref() != user.as_bytes().as_slice() {
            return Err(refused("ceremony belongs to another user"));
        }
        let credential = Credential {
            id: id.as_ref().to_vec(),
            user: user.clone(),
            label: label.trim().chars().take(80).collect(),
            transports: transports.encode().unwrap_or_else(|never| match never {}),
            public_key: static_state.encode().unwrap_or_else(|never| match never {}),
            state: dynamic_state
                .encode()
                .unwrap_or_else(|never| match never {})
                .to_vec(),
            created_at: now,
            last_used_at: None,
            discoverable: passkey,
        };
        if !credentials.insert(&credential).map_err(store_failed)? {
            return Err(refused("credential already registered"));
        }
        Ok(credential)
    }

    /// Begin the second-factor check for a user who passed the password step. Returns the JSON for
    /// `PublicKeyCredential.parseRequestOptionsFromJSON(...)`.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] if the user has no credential, [`Error::Store`] if a store failed.
    pub fn start_authentication<C, S>(
        &self,
        credentials: &C,
        ceremonies: &mut S,
        user: &UserHandle,
    ) -> Result<String>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        let stored = credentials.list(user).map_err(store_failed)?;
        if stored.is_empty() {
            return Err(refused("user has no credential"));
        }
        let mut allowed = AllowedCredentials::with_capacity(stored.len());
        for c in &stored {
            allowed.push(descriptor(c)?.into());
        }
        let (server, client) =
            NonDiscoverableCredentialRequestOptions::second_factor(&self.id, allowed)
                .map_err(refused)?
                .start_ceremony()
                .map_err(refused)?;
        let key = challenge_key(server.sent_challenge());
        let expires = to_time(server.expiration());
        let mut state = vec![TAG_AUTHENTICATION];
        state.extend(server.encode().map_err(refused)?);
        ceremonies.put(key, state, expires).map_err(store_failed)?;
        serde_json::to_string(&client).map_err(refused)
    }

    /// Verify the browser's assertion (`credential.toJSON()`) for `user`, then record the new counter.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] for a bad signature, wrong origin, unknown or foreign credential, an expired
    /// or reused ceremony, a counter that did not grow (a cloned key) or a parallel login that won the
    /// race; [`Error::Store`] if a store failed. Count it as a wrong code against the lockout.
    pub fn finish_authentication<C, S>(
        &self,
        credentials: &mut C,
        ceremonies: &mut S,
        user: &UserHandle,
        response: &[u8],
        now: OffsetDateTime,
    ) -> Result<Authenticated>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        let assertion =
            NonDiscoverableAuthentication64::from_json_relaxed(response).map_err(refused)?;
        let key = challenge_key(assertion.challenge_relaxed().map_err(refused)?);
        let raw = ceremonies
            .take(&key)
            .map_err(store_failed)?
            .ok_or_else(|| refused("unknown or used ceremony"))?;
        let body = raw
            .strip_prefix(&[TAG_AUTHENTICATION])
            .ok_or_else(|| refused("not an authentication ceremony"))?;
        let server = NonDiscoverableAuthenticationServerState::decode(body).map_err(refused)?;

        let stored = credentials
            .list(user)
            .map_err(store_failed)?
            .into_iter()
            .find(|c| c.id == assertion.raw_id().as_ref())
            .ok_or_else(|| refused("credential does not belong to this user"))?;
        let handle = user.to_rp();
        let static_state = StaticState::decode(stored.public_key.as_slice()).map_err(refused)?;
        let dynamic_state = <[u8; 7]>::try_from(stored.state.as_slice())
            .map_err(|_| refused("stored state is corrupt"))
            .and_then(|raw| DynamicState::decode(raw).map_err(refused))?;
        let id = CredentialId::<Vec<u8>>::decode(stored.id.clone()).map_err(refused)?;
        let mut cred =
            AuthenticatedCredential::new((&id).into(), &handle, static_state, dynamic_state)
                .map_err(refused)?;

        let origins = self.parsed_origins();
        let options =
            AuthenticationVerificationOptions::<DomainOrigin<'_, '_>, DomainOrigin<'_, '_>> {
                allowed_origins: &origins,
                ..AuthenticationVerificationOptions::default()
            };
        server
            .verify(&self.id, &assertion, &mut cred, &options)
            .map_err(refused)?;
        let new_state = cred
            .dynamic_state()
            .encode()
            .unwrap_or_else(|never| match never {});
        // Always write: a counter-less authenticator leaves the state unchanged, but `last_used_at` moves.
        let won = credentials
            .update_state(&stored.id, &stored.state, &new_state, now)
            .map_err(store_failed)?;
        if !won {
            return Err(refused("credential used by a parallel login"));
        }
        Ok(Authenticated {
            counter_unsupported: stored.sign_count() == 0 && cred.dynamic_state().sign_count == 0,
            credential_id: stored.id,
            label: stored.label,
        })
    }

    /// Begin a passwordless sign-in: no user is known yet, the authenticator picks a passkey and
    /// returns its user handle. User verification is required. Returns the JSON for
    /// `PublicKeyCredential.parseRequestOptionsFromJSON(...)`; the pending state goes to `ceremonies`.
    /// The app starts this only for a sign-in page that offers passkeys; whether the *account* has
    /// turned passwordless on is checked after [`Self::finish_passwordless`] (see
    /// [`crate::second_factor::decide_login`]).
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] for unusable options, [`Error::Store`] if the store failed.
    pub fn start_passwordless<S: CeremonyStore>(&self, ceremonies: &mut S) -> Result<String> {
        let (server, client) = DiscoverableCredentialRequestOptions::passkey(&self.id)
            .start_ceremony()
            .map_err(refused)?;
        let key = challenge_key(server.sent_challenge());
        let expires = to_time(server.expiration());
        let mut state = vec![TAG_PASSWORDLESS];
        state.extend(server.encode().map_err(refused)?);
        ceremonies.put(key, state, expires).map_err(store_failed)?;
        serde_json::to_string(&client).map_err(refused)
    }

    /// Verify the browser's assertion (`credential.toJSON()`) of a passwordless sign-in, resolve the
    /// account from the user handle and record the new counter. User verification is enforced.
    ///
    /// # Errors
    ///
    /// A [`PasswordlessError`]: unknown credential, wrong user handle, not a passkey, missing user
    /// verification, counter regression; anything else (bad signature, wrong origin, expired or
    /// reused ceremony, a parallel login that won the race, a store failure) is
    /// [`PasswordlessError::Refused`]. Count each as a failed login.
    pub fn finish_passwordless<C, S>(
        &self,
        credentials: &mut C,
        ceremonies: &mut S,
        response: &[u8],
        now: OffsetDateTime,
    ) -> std::result::Result<Passwordless, PasswordlessError>
    where
        C: CredentialStore,
        S: CeremonyStore,
    {
        let assertion =
            DiscoverableAuthentication64::from_json_relaxed(response).map_err(refused)?;
        let key = challenge_key(assertion.challenge_relaxed().map_err(refused)?);
        let raw = ceremonies
            .take(&key)
            .map_err(store_failed)?
            .ok_or_else(|| refused("unknown or used ceremony"))?;
        let body = raw
            .strip_prefix(&[TAG_PASSWORDLESS])
            .ok_or_else(|| refused("not a passwordless ceremony"))?;
        let server = DiscoverableAuthenticationServerState::decode(body).map_err(refused)?;

        let stored = credentials
            .find(assertion.raw_id().as_ref())
            .map_err(store_failed)?
            .ok_or(PasswordlessError::UnknownCredential)?;
        let claimed = assertion.response().user_handle();
        if claimed.as_ref() != stored.user.as_bytes().as_slice() {
            return Err(PasswordlessError::UserHandleMismatch);
        }
        if !stored.discoverable {
            return Err(PasswordlessError::NotAPasskey);
        }
        let static_state = StaticState::decode(stored.public_key.as_slice()).map_err(refused)?;
        let dynamic_state = <[u8; 7]>::try_from(stored.state.as_slice())
            .map_err(|_| refused("stored state is corrupt"))
            .and_then(|raw| DynamicState::decode(raw).map_err(refused))?;
        let id = CredentialId::<Vec<u8>>::decode(stored.id.clone()).map_err(refused)?;
        let handle = stored.user.to_rp();
        let mut cred =
            AuthenticatedCredential::new((&id).into(), &handle, static_state, dynamic_state)
                .map_err(refused)?;

        let origins = self.parsed_origins();
        let options =
            AuthenticationVerificationOptions::<DomainOrigin<'_, '_>, DomainOrigin<'_, '_>> {
                allowed_origins: &origins,
                ..AuthenticationVerificationOptions::default()
            };
        server
            .verify(&self.id, &assertion, &mut cred, &options)
            .map_err(|why| match why {
                AuthCeremonyErr::UserNotVerified => PasswordlessError::UserVerificationMissing,
                AuthCeremonyErr::SignatureCounter => PasswordlessError::CounterRegression,
                AuthCeremonyErr::UserHandleMismatch => PasswordlessError::UserHandleMismatch,
                other => refused(other).into(),
            })?;
        let new_state = cred
            .dynamic_state()
            .encode()
            .unwrap_or_else(|never| match never {});
        // Always write: a counter-less authenticator leaves the state unchanged, but `last_used_at` moves.
        let won = credentials
            .update_state(&stored.id, &stored.state, &new_state, now)
            .map_err(store_failed)?;
        if !won {
            return Err(refused("credential used by a parallel login").into());
        }
        Ok(Passwordless {
            counter_unsupported: stored.sign_count() == 0 && cred.dynamic_state().sign_count == 0,
            user: stored.user,
            credential_id: stored.id,
            label: stored.label,
        })
    }
}

fn descriptor(c: &Credential) -> Result<PublicKeyCredentialDescriptor<Vec<u8>>> {
    Ok(PublicKeyCredentialDescriptor {
        id: CredentialId::<Vec<u8>>::decode(c.id.clone()).map_err(refused)?,
        transports: AuthTransports::decode(c.transports).map_err(refused)?,
    })
}

fn challenge_key(challenge: webauthn_rp::response::SentChallenge) -> [u8; 16] {
    challenge.0.to_be_bytes()
}

fn to_time(at: SystemTime) -> OffsetDateTime {
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    i64::try_from(secs)
        .ok()
        .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

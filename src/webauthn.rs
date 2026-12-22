//! WebAuthn / FIDO2 security keys and passkeys as a second factor (feature `webauthn`).
//!
//! A thin, storage-agnostic layer over [`webauthn_rs_core`] (chosen in `docs/decisions/`): the ceremonies
//! speak the W3C JSON dictionaries a browser's `PublicKeyCredential.parseCreationOptionsFromJSON` /
//! `parseRequestOptionsFromJSON` and `toJSON()` use, so the page needs no library. The crate owns no
//! database: the app implements [`CredentialStore`] and [`CeremonyStore`] over its own tables. An app whose
//! database calls are `async` runs each ceremony on [`CredentialStaging`] and [`CeremonyStaging`] instead and
//! applies the recorded writes itself.
//!
//! - **Several credentials per user**, identified by a [`UserHandle`] (64 random bytes the app keeps
//!   per user, never the e-mail or the row id). Registration excludes the user's existing credentials,
//!   so one authenticator is not enrolled twice.
//! - **Second factor, not login**: authentication asks for a credential of *this* user (the password
//!   step names the user). User verification is `discouraged`, as the spec recommends when a password
//!   came first; attestation is `none`. A passkey used here must still verify the user, so the options
//!   say `required` for passkeys only and `preferred` for passkeys next to security keys.
//! - **Replay and clones**: a ceremony is single use ([`CeremonyStore::take`]), tied to its kind and
//!   user; the signature counter must grow when it is non-zero, else the login fails
//!   ([`Error::WebAuthn`]); the new state is saved with a compare-and-set
//!   ([`CredentialStore::update_state`]) so two parallel logins cannot both win.
//! - **Time**: a ceremony expires after five minutes of the system clock; `now` only stamps
//!   `created_at` / `last_used_at`.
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
//! # Stored rows
//!
//! New credentials are ES256, ES384 or RS256. Rows written by 0.6.0 and older sign in unchanged, except
//! Ed25519 ones and RSA keys over 8192 bits (which the `rsa` crate cannot verify): they give
//! [`Error::UnsupportedCredential`] and the user enrols the key again. The first byte of [`Credential::public_key`] tells the encodings apart: `0x00` old Ed25519, `0x01` to `0x03` old,
//! `0x81` to `0x83` current. Nothing needs converting; a consumer that wants one encoding calls
//! [`upgrade_public_key`] per row, and counts rows by that byte (`PostgreSQL`:
//! `SELECT get_byte(public_key, 0), count(*) FROM credential GROUP BY 1`; `SQLite`:
//! `SELECT hex(substr(public_key, 1, 1)), count(*) FROM credential GROUP BY 1`). Older versions of this
//! crate cannot read the current encoding.
//!
//! # Several relying parties
//!
//! A credential works only under the RP ID it was registered with ([`Credential::rp_id`]), and a
//! [`RelyingParty`] offers, excludes and accepts only its own rows. An app reached at several hosts builds a
//! [`RelyingPartySet`] and takes the party of each request with [`RelyingPartySet::for_host`].
//!
//! Migration of an existing table, once, as a schema migration (not at every start):
//!
//! 1. `ALTER TABLE credential ADD COLUMN rp_id TEXT;`
//! 2. `UPDATE credential SET rp_id = '<the RP id used so far>' WHERE rp_id IS NULL;` (the set's
//!    `legacy_rp_id`; keep that RP id as an entry). Run steps 1 and 2 **before** deploying this release, an app
//!    with a single [`RelyingParty`] too: a key whose row has no RP id is refused until it is filled.
//! 3. Read a remaining NULL as `""`: it matches no relying party, so the key works nowhere (it still counts
//!    as a factor in [`RelyingPartySet::key_counts`], and is never the spare that lets
//!    [`may_remove`](crate::second_factor::may_remove) drop another). Instances of the previous release write
//!    such rows, during a rolling deploy or after a rollback; run the `UPDATE` again after it.
//! 4. Once the rollback window is over, make the column `NOT NULL`.
//!
//! **A rollback is safe only while every row's `rp_id` is NULL or the RP ID the previous release used.** That
//! release serves that one RP ID and ignores the column: a user whose keys are all under a new RP ID cannot
//! use any of them, and its removal guard counts such keys, so it can let a user drop the one that works.
//! So deploy with the old entry only, and add new entries once you will not roll back. Once a key exists under
//! a new RP ID, fix forward.
//!
//! [`crate::readiness::check_set`] reports the rows per `rp_id`, NULL and unknown ones included; an app with
//! one relying party calls it too, since [`crate::readiness::check`] sees no rows.
//!
//! # What a key is
//!
//! For the app's list of keys, never for a decision: [`Credential::model_name`] (from the AAGUID),
//! [`Credential::attachment`] and [`Credential::transport_hints`]. Migration of an existing table, once, as a
//! schema migration: add a nullable 16-byte column, `ALTER TABLE credential ADD COLUMN aaguid BYTEA;`
//! (`SQLite`: `BLOB`), write it in `insert` and read it with [`Aaguid::from_bytes`]. There is no backfill: rows
//! stored before keep NULL, an unknown model. Reasons and privacy: `docs/decisions/0005`.
//!
//! Flow: `start_registration` -> browser `navigator.credentials.create()` -> `finish_registration`;
//! `start_authentication` -> `navigator.credentials.get()` -> `finish_authentication`. See
//! `examples/second_factor.rs`.

mod model;
mod set;
mod staging;
mod stored;

pub use model::{Aaguid, Attachment, Transport};
pub use set::{KeyCounts, RelyingPartySet};
pub use staging::{CeremonyStaging, CredentialStaging, NewCeremony, StateUpdate};

use std::collections::HashMap;
use std::fmt::Display;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use url::{Host, Url};
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::error::WebauthnError;
use webauthn_rs_core::proto::{
    AllowCredentials, AttestationConveyancePreference, AuthenticationState, COSEAlgorithm,
    CollectedClientData, CredProtect, CredentialProtectionPolicy, PublicKeyCredential,
    RegisterPublicKeyCredential, RegistrationState, RequestRegistrationExtensions,
    UserVerificationPolicy,
};

use crate::readiness::{is_localhost, normalized_domain};
use crate::{Error, Result};

/// Bytes in a [`UserHandle`] (the spec's recommended size).
pub const USER_HANDLE_LEN: usize = 64;

/// How long a started ceremony may be finished, also the browser's `timeout`.
const CEREMONY: Duration = Duration::from_secs(300);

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
}

/// Who is registering: what the authenticator shows in its account picker.
#[derive(Clone, Debug)]
pub struct UserInfo<'a> {
    /// The user's handle ([`UserHandle::generate`] at the first registration, then the stored one).
    pub handle: &'a UserHandle,
    /// Account name (login name or e-mail); not empty, no control characters.
    pub name: &'a str,
    /// Display name, if any; the same rule.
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
    /// Public key (opaque; see the module doc for its encodings).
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
    /// The RP ID it was registered under; no other relying party can use it. Stored in its own column;
    /// `""` for a row that has none, which works nowhere ([several relying
    /// parties](self#several-relying-parties)).
    pub rp_id: String,
    /// The authenticator's model, captured at registration; `None` when none was reported and for a row
    /// stored before the column existed. Its own nullable column ([what a key is](self#what-a-key-is)).
    pub aaguid: Option<Aaguid>,
}

impl Credential {
    /// The authenticator's signature counter (0 when it keeps none, as passkeys synced between devices).
    #[must_use]
    pub fn sign_count(&self) -> u32 {
        stored::State::decode(&self.state).map_or(0, |state| state.counter)
    }
}

/// Rewrite a [`Credential::public_key`] stored by 0.6.0 or older in the current encoding. `Ok(None)` when it
/// is current already. Optional: both encodings sign in. One-way: older versions cannot read the result.
///
/// # Errors
///
/// [`Error::UnsupportedCredential`] for an Ed25519 key or an RSA key over 8192 bits, [`Error::WebAuthn`]
/// for unreadable bytes.
pub fn upgrade_public_key(public_key: &[u8]) -> Result<Option<Vec<u8>>> {
    let decoded = stored::Stored::decode(public_key)?;
    if decoded.old {
        decoded.key.encode().map(Some)
    } else {
        Ok(None)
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
    /// Removing a factor is a sensitive action and nothing here checks it: the app's route asks for a
    /// fresh [`crate::step_up::Grant`] and [`crate::second_factor::may_remove`] before calling this.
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
    /// An implementation must bound its size: delete entries past `expires` and cap the total.
    /// [`RelyingParty::start_passwordless`] is reachable without signing in, so every anonymous
    /// request adds an entry; throttle the route that calls it as well.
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

/// Ceremonies a [`MemoryStore`] holds; a further one drops the one that expires first.
const MEMORY_CEREMONIES: usize = 10_000;

/// An in-memory store for tests, examples and single-process tools; implements both traits. Its
/// ceremonies are bounded: expired ones go at the next `put`, and it holds at most 10 000.
#[derive(Debug, Default)]
pub struct MemoryStore {
    credentials: Vec<Credential>,
    ceremonies: HashMap<[u8; 16], (OffsetDateTime, Vec<u8>)>,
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
        expires: OffsetDateTime,
    ) -> std::result::Result<(), Self::Error> {
        // The system clock, as for the ceremony's own timeout.
        let now = unix_now();
        self.ceremonies
            .retain(|_, (at, _)| u64::try_from(at.unix_timestamp()).is_ok_and(|at| at >= now));
        if self.ceremonies.len() >= MEMORY_CEREMONIES
            && let Some(first) = self
                .ceremonies
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(key, _)| *key)
        {
            self.ceremonies.remove(&first);
        }
        self.ceremonies.insert(key, (expires, state));
        Ok(())
    }

    fn take(&mut self, key: &[u8; 16]) -> std::result::Result<Option<Vec<u8>>, Self::Error> {
        Ok(self.ceremonies.remove(key).map(|(_, state)| state))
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
    /// The stored passkey is no longer supported (Ed25519, or RSA over 8192 bits): the user signs in
    /// another way and enrols it again.
    UnsupportedCredential,
    /// The authenticator did not verify the user (no PIN or biometric): possession alone is refused.
    UserVerificationMissing,
    /// The passkey is registered under another RP ID (the account exists; this address cannot use the
    /// passkey). Do not tell the browser that the credential is unknown: it would delete a good passkey.
    OtherRelyingParty,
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
            Self::UnsupportedCredential => {
                f.write_str("passwordless refused: unsupported credential, enrol it again")
            }
            Self::UserVerificationMissing => {
                f.write_str("passwordless refused: user verification missing")
            }
            Self::OtherRelyingParty => {
                f.write_str("passwordless refused: passkey of another relying party")
            }
            Self::CounterRegression => f.write_str("passwordless refused: counter did not grow"),
            Self::Refused(why) => write!(f, "passwordless refused: {why}"),
        }
    }
}

impl std::error::Error for PasswordlessError {}

impl From<Error> for PasswordlessError {
    fn from(why: Error) -> Self {
        match why {
            Error::UnsupportedCredential => Self::UnsupportedCredential,
            Error::CounterRegression => Self::CounterRegression,
            other => Self::Refused(other),
        }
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

/// What a [`CeremonyStore`] holds, after the tag byte that names the kind of ceremony.
#[derive(Serialize, Deserialize)]
struct Pending<T> {
    /// Unix seconds.
    expires: u64,
    /// The user the ceremony was started for; none for passwordless.
    owner: Option<Vec<u8>>,
    /// The credential ids a second-factor ceremony asked for.
    allowed: Vec<Vec<u8>>,
    /// The RP ID the ceremony was started under; absent in one started by the previous release (the signed
    /// RP ID hash is still checked).
    #[serde(default)]
    rp_id: Option<String>,
    /// The library's own state: challenge and policy.
    state: T,
}

/// The browser's answer: the typed credential, and the two members read from the raw JSON.
struct Answer<T> {
    credential: T,
    transports: u8,
    attachment: u8,
}

fn refused(why: impl Display) -> Error {
    Error::WebAuthn(why.to_string())
}

fn store_failed(why: impl Display) -> Error {
    Error::Store(why.to_string())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

fn ceremony_key(challenge: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(challenge);
    let mut key = [0; 16];
    for (to, from) in key.iter_mut().zip(digest.iter()) {
        *to = *from;
    }
    key
}

fn put_pending<S: CeremonyStore, T: Serialize>(
    ceremonies: &mut S,
    tag: u8,
    challenge: &[u8],
    pending: PendingParts<'_, T>,
) -> Result<()> {
    let expires = unix_now().saturating_add(CEREMONY.as_secs());
    let pending = Pending {
        expires,
        owner: pending.owner.map(|u| u.as_bytes().to_vec()),
        allowed: pending.allowed,
        rp_id: Some(pending.rp_id.to_owned()),
        state: pending.state,
    };
    let mut bytes = vec![tag];
    bytes.extend(serde_json::to_vec(&pending).map_err(refused)?);
    let at = i64::try_from(expires)
        .ok()
        .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
        .ok_or_else(|| refused("system clock out of range"))?;
    ceremonies
        .put(ceremony_key(challenge), bytes, at)
        .map_err(store_failed)
}

/// What [`put_pending`] stores besides the expiry.
struct PendingParts<'a, T> {
    owner: Option<&'a UserHandle>,
    allowed: Vec<Vec<u8>>,
    rp_id: &'a str,
    state: T,
}

/// Take the pending ceremony the browser's challenge names (single use), of this kind and RP ID, not expired.
fn take_pending<S: CeremonyStore, T: DeserializeOwned>(
    ceremonies: &mut S,
    tag: u8,
    rp_id: &str,
    client_data_json: &[u8],
    wrong_kind: &str,
) -> Result<Pending<T>> {
    let client: CollectedClientData = serde_json::from_slice(client_data_json).map_err(refused)?;
    let raw = ceremonies
        .take(&ceremony_key(client.challenge.as_slice()))
        .map_err(store_failed)?
        .ok_or_else(|| refused("unknown or used ceremony"))?;
    let body = raw
        .strip_prefix(&[tag])
        .ok_or_else(|| refused(wrong_kind))?;
    let pending: Pending<T> =
        serde_json::from_slice(body).map_err(|_| refused("ceremony state is corrupt"))?;
    if unix_now() > pending.expires {
        return Err(refused("ceremony expired"));
    }
    if pending
        .rp_id
        .as_deref()
        .is_some_and(|started| normalized_domain(started) != rp_id)
    {
        return Err(refused("ceremony belongs to another relying party"));
    }
    // No framed ceremonies. The library does not refuse `crossOrigin` at login, so this is the check.
    if client.cross_origin == Some(true) || client.unknown_keys.contains_key("topOrigin") {
        return Err(refused("framed ceremony"));
    }
    Ok(pending)
}

/// Parse `credential.toJSON()`. The client's extension outputs are unsigned and unused, and transport
/// names are read as text so that none is lost.
fn answer<T: DeserializeOwned>(response: &[u8]) -> Result<Answer<T>> {
    let mut value: Value = serde_json::from_slice(response).map_err(refused)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| refused("response is not a JSON object"))?;
    object.remove("clientExtensionResults");
    object.remove("extensions");
    let attachment = match object
        .get("authenticatorAttachment")
        .and_then(Value::as_str)
    {
        Some("platform") => 1,
        Some("cross-platform") => 2,
        _ => 0,
    };
    let transports = object
        .get_mut("response")
        .and_then(Value::as_object_mut)
        .and_then(|inner| inner.remove("transports"))
        .and_then(|list| {
            list.as_array().map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .fold(0, |bits, name| bits | stored::transport_bit(name))
            })
        })
        .unwrap_or(0);
    Ok(Answer {
        credential: serde_json::from_value(value).map_err(refused)?,
        transports,
        attachment,
    })
}

/// The `allowCredentials` / `excludeCredentials` entry of a stored row.
fn descriptor(c: &Credential) -> Result<Value> {
    let plain = AllowCredentials {
        type_: "public-key".to_owned(),
        id: c.id.clone(),
        transports: None,
    };
    let mut value = serde_json::to_value(plain).map_err(refused)?;
    value["transports"] = json!(stored::transport_names(c.transports)?);
    Ok(value)
}

fn is_unsupported(c: &Credential) -> bool {
    matches!(
        stored::Stored::decode(&c.public_key),
        Err(Error::UnsupportedCredential)
    )
}

/// What a verified assertion changes in a stored row.
struct Verified {
    state: Vec<u8>,
    counter_unsupported: bool,
}

/// The relying party: the registrable domain credentials are scoped to, and the origins a browser may
/// report. Build once at startup.
#[derive(Clone, Debug)]
pub struct RelyingParty {
    id: String,
    origins: Vec<Url>,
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
        let id = rp_id.to_ascii_lowercase();
        let labels = id
            .strip_suffix('.')
            .unwrap_or(&id)
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63);
        let domain = matches!(Host::parse(&id), Ok(Host::Domain(parsed)) if parsed == id);
        if !(id.is_ascii() && labels && domain) {
            return Err(refused("the RP id is not a valid ASCII domain"));
        }
        // Kept without the trailing dot: it is the RP ID the browser gets and the default origin's host.
        let id = id.strip_suffix('.').unwrap_or(&id).to_owned();
        Ok(Self {
            id,
            origins: Vec::new(),
        })
    }

    /// Allow these exact origins (`https://app.example.com`, `http://localhost:3000` for development)
    /// instead of the default `https://<rp_id>`.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] unless each is an `https` URL, or an `http` one of a loopback host
    /// (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`), with no path, query, fragment or user
    /// name.
    pub fn with_origins(mut self, origins: &[&str]) -> Result<Self> {
        self.origins = origins
            .iter()
            .map(|text| {
                let url = Url::parse(text).map_err(refused)?;
                let secure = match (url.scheme(), url.host()) {
                    ("https", Some(_)) => true,
                    ("http", Some(Host::Domain(host))) => is_localhost(&normalized_domain(host)),
                    ("http", Some(Host::Ipv4(ip))) => ip.is_loopback(),
                    ("http", Some(Host::Ipv6(ip))) => ip.is_loopback(),
                    _ => false,
                };
                let origin_only = secure
                    && url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.username().is_empty()
                    && url.password().is_none();
                if origin_only {
                    Ok(url)
                } else {
                    Err(refused("not an origin"))
                }
            })
            .collect::<Result<_>>()?;
        Ok(self)
    }

    /// The RP ID as stored with each key and compared: lower case, no trailing dot.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.id
    }

    /// Whether the row was registered under this RP ID.
    fn owns(&self, credential: &Credential) -> bool {
        normalized_domain(&credential.rp_id) == self.rp_id()
    }

    fn allowed_origins(&self) -> Result<Vec<Url>> {
        if self.origins.is_empty() {
            Ok(vec![
                Url::parse(&format!("https://{}", self.id)).map_err(refused)?,
            ])
        } else {
            Ok(self.origins.clone())
        }
    }

    /// The protocol checks, configured: exact origins, no subdomain or port wildcards.
    fn core(&self) -> Result<WebauthnCore> {
        Ok(WebauthnCore::new_unsafe_experts_only(
            &self.id,
            &self.id,
            self.allowed_origins()?,
            CEREMONY,
            Some(false),
            Some(false),
        ))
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
        let unusable = |name: &str| name.is_empty() || name.chars().any(char::is_control);
        if unusable(user.name) || user.display_name.is_some_and(unusable) {
            return Err(refused("unusable user name"));
        }
        // An unsupported row is not excluded, so that the same authenticator can be enrolled again.
        let mut existing = credentials.list(user.handle).map_err(store_failed)?;
        existing.retain(|c| self.owns(c) && !is_unsupported(c));
        let exclude = existing
            .iter()
            .map(descriptor)
            .collect::<Result<Vec<_>>>()?;

        let (verification, extensions) = if passkey {
            let protect = CredProtect {
                credential_protection_policy: CredentialProtectionPolicy::UserVerificationRequired,
                enforce_credential_protection_policy: Some(true),
            };
            (
                UserVerificationPolicy::Required,
                RequestRegistrationExtensions {
                    cred_protect: Some(protect),
                    uvm: None,
                    cred_props: None,
                    min_pin_length: None,
                    hmac_create_secret: None,
                },
            )
        } else {
            (
                UserVerificationPolicy::Discouraged_DO_NOT_USE,
                RequestRegistrationExtensions {
                    cred_protect: None,
                    uvm: None,
                    cred_props: Some(true),
                    min_pin_length: None,
                    hmac_create_secret: None,
                },
            )
        };
        let core = self.core()?;
        let builder = core
            .new_challenge_register_builder(
                user.handle.as_bytes(),
                user.name,
                user.display_name.unwrap_or(user.name),
            )
            .map_err(refused)?
            .attestation(AttestationConveyancePreference::None)
            // Order is preference. No Ed25519.
            .credential_algorithms(vec![
                COSEAlgorithm::ES256,
                COSEAlgorithm::ES384,
                COSEAlgorithm::RS256,
            ])
            .user_verification_policy(verification)
            .require_resident_key(passkey)
            .exclude_credentials(Some(existing.iter().map(|c| c.id.clone()).collect()))
            .extensions(Some(extensions));
        let (challenge, state) = core.generate_challenge_register(builder).map_err(refused)?;

        let mut options = serde_json::to_value(&challenge.public_key).map_err(refused)?;
        options["excludeCredentials"] = Value::Array(exclude);
        if user.display_name.is_none() {
            options["user"]["displayName"] = json!("");
        }
        let tag = if passkey {
            TAG_PASSKEY_REGISTRATION
        } else {
            TAG_REGISTRATION
        };
        let pending = PendingParts {
            owner: Some(user.handle),
            allowed: Vec::new(),
            rp_id: self.rp_id(),
            state,
        };
        put_pending(
            ceremonies,
            tag,
            challenge.public_key.challenge.as_slice(),
            pending,
        )?;
        serde_json::to_string(&options).map_err(refused)
    }

    /// Finish registration with the browser's `credential.toJSON()` text and save the credential.
    /// `user` is the logged-in user; a ceremony started for someone else is refused.
    ///
    /// **The app must authorize this.** It adds a sign-in factor and takes no
    /// [`crate::step_up::Grant`]: on a signed-in session ask for a fresh one before starting and
    /// finishing, else a stolen session enrols the thief's key. The one exception is the first factor
    /// of a forced enrolment ([`crate::second_factor::may_change_factors`]).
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
    /// **The app must authorize this**, as for [`Self::finish_registration`]: a passkey signs in on
    /// its own, so require a fresh [`crate::step_up::Grant`].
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
        let answer: Answer<RegisterPublicKeyCredential> = answer(response)?;
        let pending: Pending<RegistrationState> = take_pending(
            ceremonies,
            tag,
            self.rp_id(),
            answer.credential.response.client_data_json.as_slice(),
            "not a registration ceremony of this kind",
        )?;
        if pending.owner.as_deref() != Some(user.as_bytes().as_slice()) {
            return Err(refused("ceremony belongs to another user"));
        }
        let registered = self
            .core()?
            .register_credential(&answer.credential, &pending.state, None)
            .map_err(refused)?;
        if !stored::CREDENTIAL_ID.contains(&registered.cred_id.len()) {
            return Err(refused("unusable credential id"));
        }
        let state = stored::State {
            user_verified: registered.user_verified,
            backup_eligible: registered.backup_eligible,
            backed_up: registered.backup_state,
            counter: registered.counter,
            attachment: answer.attachment,
        };
        let credential = Credential {
            id: registered.cred_id.clone(),
            user: user.clone(),
            label: label.trim().chars().take(80).collect(),
            transports: answer.transports,
            public_key: stored::PublicKey::from_cose(&registered.cred)?.encode()?,
            state: state.encode(),
            created_at: now,
            last_used_at: None,
            discoverable: passkey,
            rp_id: self.rp_id().to_owned(),
            aaguid: Aaguid::from_attestation(
                answer.credential.response.attestation_object.as_slice(),
            ),
        };
        if !credentials.insert(&credential).map_err(store_failed)? {
            return Err(refused("credential already registered"));
        }
        Ok(credential)
    }

    /// Begin the second-factor check for a user who passed the password step. Returns the JSON for
    /// `PublicKeyCredential.parseRequestOptionsFromJSON(...)`.
    ///
    /// Unsupported rows are not asked for. `userVerification` follows the rows that are: `discouraged` for
    /// second-factor keys only, `required` for passkeys only, and `preferred` for a mix, because
    /// `required` would shut out a security key that cannot verify the user. A passkey must verify the
    /// user in every case.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] if the user has no credential, [`Error::NoCredentialForHost`] if none is of
    /// this RP ID, [`Error::UnsupportedCredential`] if every one of those is, [`Error::Store`] if a store
    /// failed.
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
        let own: Vec<Credential> = stored.into_iter().filter(|c| self.owns(c)).collect();
        if own.is_empty() {
            return Err(Error::NoCredentialForHost);
        }
        let usable: Vec<Credential> = own.into_iter().filter(|c| !is_unsupported(c)).collect();
        if usable.is_empty() {
            return Err(Error::UnsupportedCredential);
        }
        // The library refuses an unverified passkey whatever is asked here, so the browser must be asked
        // to verify; only a set of passkeys alone can demand it.
        let verification = if usable.iter().all(|c| c.discoverable) {
            UserVerificationPolicy::Required
        } else if usable.iter().any(|c| c.discoverable) {
            UserVerificationPolicy::Preferred
        } else {
            UserVerificationPolicy::Discouraged_DO_NOT_USE
        };
        let allow = usable.iter().map(descriptor).collect::<Result<Vec<_>>>()?;
        self.start_assertion(
            ceremonies,
            TAG_AUTHENTICATION,
            verification,
            Some(user),
            usable.into_iter().map(|c| c.id).collect(),
            allow,
        )
    }

    fn start_assertion<S: CeremonyStore>(
        &self,
        ceremonies: &mut S,
        tag: u8,
        verification: UserVerificationPolicy,
        owner: Option<&UserHandle>,
        allowed: Vec<Vec<u8>>,
        allow: Vec<Value>,
    ) -> Result<String> {
        let core = self.core()?;
        let builder = core
            .new_challenge_authenticate_builder(Vec::new(), Some(verification))
            .map_err(refused)?;
        let (challenge, state) = core
            .generate_challenge_authenticate(builder)
            .map_err(refused)?;
        let mut options = serde_json::to_value(&challenge.public_key).map_err(refused)?;
        options["allowCredentials"] = Value::Array(allow);
        let pending = PendingParts {
            owner,
            allowed,
            rp_id: self.rp_id(),
            state,
        };
        put_pending(
            ceremonies,
            tag,
            challenge.public_key.challenge.as_slice(),
            pending,
        )?;
        serde_json::to_string(&options).map_err(refused)
    }

    /// Check an assertion against a stored row: signature, challenge, origin, RP id, presence and user
    /// verification, backup flags and counter. The inner error is the library's verdict. It does **not**
    /// check the user handle: the callers do.
    fn check_assertion(
        &self,
        row: &Credential,
        answer: &Answer<PublicKeyCredential>,
        state: &AuthenticationState,
    ) -> Result<std::result::Result<Verified, WebauthnError>> {
        let credential = stored::core_credential(row)?;
        let before = stored::State::decode(&row.state)?;
        let result = match self.core()?.authenticate_single_credential(
            &answer.credential,
            state,
            &credential,
        ) {
            Ok(result) => result,
            Err(why) => return Ok(Err(why)),
        };
        let after = stored::State {
            // The registration's flag; a later login does not change it.
            user_verified: before.user_verified,
            backup_eligible: result.backup_eligible(),
            backed_up: result.backup_state(),
            counter: result.counter(),
            attachment: if before.attachment == 0 {
                answer.attachment
            } else {
                before.attachment
            },
        };
        Ok(Ok(Verified {
            state: after.encode(),
            counter_unsupported: before.counter == 0 && after.counter == 0,
        }))
    }

    /// Verify the browser's assertion (`credential.toJSON()`) for `user`, then record the new counter.
    ///
    /// # Errors
    ///
    /// [`Error::CounterRegression`] for a counter that did not grow (a cloned key);
    /// [`Error::WebAuthn`] for a bad signature, wrong origin, unknown or foreign credential, an expired
    /// or reused ceremony or a parallel login that won the race; [`Error::UnsupportedCredential`] for
    /// an unsupported stored key; [`Error::Store`] if a store failed. Count it as a wrong code against
    /// the lockout.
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
        let answer: Answer<PublicKeyCredential> = answer(response)?;
        let assertion = &answer.credential;
        let pending: Pending<AuthenticationState> = take_pending(
            ceremonies,
            TAG_AUTHENTICATION,
            self.rp_id(),
            assertion.response.client_data_json.as_slice(),
            "not an authentication ceremony",
        )?;
        let stored = credentials
            .list(user)
            .map_err(store_failed)?
            .into_iter()
            .find(|c| c.id == assertion.raw_id && &c.user == user)
            .ok_or_else(|| refused("credential does not belong to this user"))?;
        if pending.owner.as_deref() != Some(user.as_bytes().as_slice()) {
            return Err(refused("ceremony belongs to another user"));
        }
        // Never asked for, but a client that answers with it anyway learns why.
        if is_unsupported(&stored) {
            return Err(Error::UnsupportedCredential);
        }
        if !(self.owns(&stored) && pending.allowed.contains(&stored.id)) {
            return Err(refused("credential was not asked for"));
        }
        // A non-discoverable key may send no handle; one it sends must name the owner.
        if assertion
            .response
            .user_handle
            .as_ref()
            .is_some_and(|handle| handle.as_slice() != stored.user.as_bytes())
        {
            return Err(refused("wrong user handle"));
        }
        let verified = self
            .check_assertion(&stored, &answer, &pending.state)?
            .map_err(|why| match why {
                WebauthnError::CredentialPossibleCompromise => Error::CounterRegression,
                other => refused(other),
            })?;
        // Always write: a counter-less authenticator leaves the state unchanged, but `last_used_at` moves.
        let won = credentials
            .update_state(&stored.id, &stored.state, &verified.state, now)
            .map_err(store_failed)?;
        if !won {
            return Err(refused("credential used by a parallel login"));
        }
        Ok(Authenticated {
            counter_unsupported: verified.counter_unsupported,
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
        self.start_assertion(
            ceremonies,
            TAG_PASSWORDLESS,
            UserVerificationPolicy::Required,
            None,
            Vec::new(),
            Vec::new(),
        )
    }

    /// Verify the browser's assertion (`credential.toJSON()`) of a passwordless sign-in, resolve the
    /// account from the user handle and record the new counter. User verification is enforced.
    ///
    /// This knows nothing about the account: check that it is active, not locked and has passwordless
    /// on **after** this returns and before opening a session. The counter and `last_used_at` are
    /// written already (the assertion was genuine), so `last_used_at` does not prove a sign-in; an app
    /// that must not write for a refused account runs this on a [`CredentialStaging`] and applies
    /// the write only after its checks.
    ///
    /// # Errors
    ///
    /// A [`PasswordlessError`]: unknown credential, wrong user handle, not a passkey, unsupported
    /// credential, missing user verification, counter regression; anything else (bad signature, wrong
    /// origin, expired or reused ceremony, a parallel login that won the race, a store failure) is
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
        let answer: Answer<PublicKeyCredential> = answer(response)?;
        let assertion = &answer.credential;
        let pending: Pending<AuthenticationState> = take_pending(
            ceremonies,
            TAG_PASSWORDLESS,
            self.rp_id(),
            assertion.response.client_data_json.as_slice(),
            "not a passwordless ceremony",
        )?;
        let stored = credentials
            .find(&assertion.raw_id)
            .map_err(store_failed)?
            .ok_or(PasswordlessError::UnknownCredential)?;
        let claimed = assertion.response.user_handle.as_deref();
        if claimed != Some(stored.user.as_bytes().as_slice()) {
            return Err(PasswordlessError::UserHandleMismatch);
        }
        if !self.owns(&stored) {
            return Err(PasswordlessError::OtherRelyingParty);
        }
        if !stored.discoverable {
            return Err(PasswordlessError::NotAPasskey);
        }
        let verified = self
            .check_assertion(&stored, &answer, &pending.state)?
            .map_err(|why| match why {
                WebauthnError::UserNotVerified => PasswordlessError::UserVerificationMissing,
                WebauthnError::CredentialPossibleCompromise => PasswordlessError::CounterRegression,
                other => refused(other).into(),
            })?;
        // Always write: a counter-less authenticator leaves the state unchanged, but `last_used_at` moves.
        let won = credentials
            .update_state(&stored.id, &stored.state, &verified.state, now)
            .map_err(store_failed)?;
        if !won {
            return Err(refused("credential used by a parallel login").into());
        }
        Ok(Passwordless {
            counter_unsupported: verified.counter_unsupported,
            user: stored.user,
            credential_id: stored.id,
            label: stored.label,
        })
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

    use super::*;

    /// A response that only answers the challenge: enough to reach the ceremony checks.
    fn answer_to(options: &str) -> String {
        let options: Value = serde_json::from_str(options).unwrap();
        let client = json!({
            "type": "webauthn.get",
            "challenge": options["challenge"],
            "origin": "https://example.com",
        });
        let id = B64.encode([1_u8; 32]);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(client.to_string()),
                "authenticatorData": "",
                "signature": "",
                "userHandle": null,
            },
        })
        .to_string()
    }

    fn finish(store: &mut MemoryStore, response: &str) -> PasswordlessError {
        let mut credentials = MemoryStore::default();
        RelyingParty::new("example.com")
            .unwrap()
            .finish_passwordless(
                &mut credentials,
                store,
                response.as_bytes(),
                OffsetDateTime::UNIX_EPOCH,
            )
            .unwrap_err()
    }

    /// A ceremony stored by the previous release has no `rp_id`: it still reads, so a rolling deploy
    /// does not break the sign-ins in flight.
    #[test]
    fn a_ceremony_stored_without_an_rp_id_still_reads() {
        let old = br#"{"expires":1,"owner":null,"allowed":[],"state":null}"#;
        let pending: Pending<Option<u8>> = serde_json::from_slice(old).unwrap();
        assert_eq!(pending.rp_id, None);
        assert_eq!(pending.expires, 1);
    }

    #[test]
    fn an_expired_ceremony_is_refused() {
        let rp = RelyingParty::new("example.com").unwrap();
        let mut store = MemoryStore::default();
        let response = answer_to(&rp.start_passwordless(&mut store).unwrap());
        // Fresh: the ceremony passes and the credential is looked up.
        assert_eq!(
            finish(&mut store, &response),
            PasswordlessError::UnknownCredential
        );

        let response = answer_to(&rp.start_passwordless(&mut store).unwrap());
        for (_, bytes) in store.ceremonies.values_mut() {
            let mut pending: Value = serde_json::from_slice(&bytes[1..]).unwrap();
            let expires = pending["expires"].as_u64().unwrap();
            assert!(expires > unix_now() && expires <= unix_now() + CEREMONY.as_secs());
            pending["expires"] = json!(unix_now() - 1);
            bytes.truncate(1);
            bytes.extend(serde_json::to_vec(&pending).unwrap());
        }
        assert_eq!(
            finish(&mut store, &response),
            PasswordlessError::Refused(refused("ceremony expired"))
        );
    }

    #[test]
    fn the_memory_store_drops_expired_ceremonies_on_put() {
        let mut store = MemoryStore::default();
        let past = OffsetDateTime::UNIX_EPOCH;
        let future = OffsetDateTime::UNIX_EPOCH + time::Duration::days(365 * 200);
        store.put([1; 16], vec![1], past).unwrap();
        store.put([2; 16], vec![2], future).unwrap();
        assert_eq!(store.take(&[1; 16]).unwrap(), None);
        assert_eq!(store.take(&[2; 16]).unwrap(), Some(vec![2]));
    }

    #[test]
    fn the_memory_store_is_capped_and_drops_the_oldest_ceremony() {
        let mut store = MemoryStore::default();
        let base = OffsetDateTime::UNIX_EPOCH + time::Duration::days(365 * 200);
        let key = |i: usize| {
            let mut key = [0; 16];
            key[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            key
        };
        for i in 0..=MEMORY_CEREMONIES {
            let at = base + time::Duration::seconds(i64::try_from(i).unwrap());
            store.put(key(i), vec![1], at).unwrap();
        }
        assert_eq!(store.ceremonies.len(), MEMORY_CEREMONIES);
        assert_eq!(store.take(&key(0)).unwrap(), None);
        assert_eq!(store.take(&key(MEMORY_CEREMONIES)).unwrap(), Some(vec![1]));
    }

    #[test]
    fn a_corrupt_pending_ceremony_is_refused() {
        let rp = RelyingParty::new("example.com").unwrap();
        let mut store = MemoryStore::default();
        let response = answer_to(&rp.start_passwordless(&mut store).unwrap());
        for (_, bytes) in store.ceremonies.values_mut() {
            bytes.truncate(7);
        }
        assert_eq!(
            finish(&mut store, &response),
            PasswordlessError::Refused(refused("ceremony state is corrupt"))
        );
    }
}

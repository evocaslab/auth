//! Credential rows stored by evocaslab-auth 0.6.0 (`webauthn_rp` 0.3.0) keep signing in. The fixture holds the
//! exact bytes `CredentialStore` held; the software authenticator derives the matching private keys.
#![cfg(feature = "webauthn")]

#[path = "support/authenticator.rs"]
mod authenticator;

use auth::Error;
use auth::webauthn::{
    Authenticated, Credential, CredentialStore as _, MemoryStore, Passwordless, PasswordlessError,
    RelyingParty, UserHandle, UserInfo,
};
use authenticator::{Authenticator, RP_ID};
use time::OffsetDateTime;

const ROWS: &str = include_str!("fixtures/webauthn-0.6.0-rows.txt");

/// User present.
const UP: u8 = 0x01;
/// User present and verified, backup eligible and backed up: the flags of the stored synced passkey.
const SYNCED: u8 = 0x1d;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn rp() -> RelyingParty {
    RelyingParty::new(RP_ID).unwrap()
}

/// The owner of every fixture row.
fn owner() -> UserHandle {
    UserHandle::from_bytes(&[0x11; 64]).unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The stored row `name` and the authenticator that holds its private key.
fn row(name: &str) -> (Credential, Authenticator) {
    let line = ROWS
        .lines()
        .find(|line| line.split(' ').next() == Some(name))
        .unwrap();
    let fields: Vec<&str> = line.split(' ').collect();
    let [_, seed, transports, discoverable, public_key, state] = fields[..] else {
        panic!("a fixture row has six fields: {line}");
    };
    let seed = u8::from_str_radix(seed, 16).unwrap();
    let authenticator = match name {
        "es384" => Authenticator::es384(seed),
        "rs256" => Authenticator::rs256(seed),
        "ed25519" => Authenticator::ed25519(seed),
        _ => Authenticator::es256(seed),
    };
    let credential = Credential {
        id: authenticator.id.clone(),
        user: owner(),
        label: name.to_owned(),
        transports: transports.parse().unwrap(),
        public_key: unhex(public_key),
        state: unhex(state),
        created_at: now(),
        last_used_at: None,
        discoverable: discoverable.parse().unwrap(),
    };
    (credential, authenticator)
}

#[derive(Default)]
struct Stores {
    credentials: MemoryStore,
    ceremonies: MemoryStore,
}

impl Stores {
    fn holding(credential: &Credential) -> Self {
        let mut stores = Self::default();
        assert!(stores.credentials.insert(credential).unwrap());
        stores
    }

    /// A second-factor login of the row's owner; `handle` is what the authenticator reports.
    fn login(
        &mut self,
        key: &Authenticator,
        counter: u32,
        handle: Option<&UserHandle>,
        flags: u8,
    ) -> auth::Result<Authenticated> {
        let user = owner();
        let options = rp().start_authentication(&self.credentials, &mut self.ceremonies, &user)?;
        let handle = handle.map(|h| h.as_bytes().as_slice());
        let response = key.assert(&options, counter, handle, flags);
        rp().finish_authentication(
            &mut self.credentials,
            &mut self.ceremonies,
            &user,
            response.as_bytes(),
            now(),
        )
    }

    fn passwordless(
        &mut self,
        key: &Authenticator,
        counter: u32,
        handle: &UserHandle,
    ) -> Result<Passwordless, PasswordlessError> {
        let options = rp().start_passwordless(&mut self.ceremonies)?;
        let response = key.assert(&options, counter, Some(handle.as_bytes()), SYNCED);
        rp().finish_passwordless(
            &mut self.credentials,
            &mut self.ceremonies,
            response.as_bytes(),
            now(),
        )
    }

    fn stored(&self, id: &[u8]) -> Credential {
        self.credentials.find(id).unwrap().unwrap()
    }
}

/// The row signs in with the next counter, keeps its key bytes, and refuses that counter a second time.
fn signs_in_as_second_factor(name: &str) {
    let (credential, key) = row(name);
    let mut stores = Stores::holding(&credential);
    let counter = credential.sign_count() + 1;

    let done = stores
        .login(&key, counter, Some(&owner()), UP)
        .unwrap_or_else(|why| panic!("{name}: {why}"));
    assert_eq!(done.credential_id, credential.id);
    assert_eq!(done.label, name);
    assert!(!done.counter_unsupported);

    let after = stores.stored(&credential.id);
    assert_eq!(after.sign_count(), counter);
    assert_eq!(after.last_used_at, Some(now()));
    assert_eq!(
        after.public_key, credential.public_key,
        "login rewrites no key"
    );

    let replayed = stores.login(&key, counter, Some(&owner()), UP);
    assert!(matches!(replayed, Err(Error::WebAuthn(_))), "{replayed:?}");
}

#[test]
fn a_stored_es256_credential_signs_in() {
    signs_in_as_second_factor("es256-second-factor");
}

#[test]
fn a_stored_es384_credential_signs_in() {
    signs_in_as_second_factor("es384");
}

#[test]
fn a_stored_rs256_credential_signs_in() {
    signs_in_as_second_factor("rs256");
}

#[test]
fn a_stored_ed25519_credential_signs_in() {
    signs_in_as_second_factor("ed25519");
}

#[test]
fn a_stored_passkey_signs_in_without_a_password() {
    let (credential, key) = row("es256-discoverable");
    let mut stores = Stores::holding(&credential);
    let done = stores.passwordless(&key, 0, &owner()).unwrap();
    assert_eq!(done.user, owner());
    assert_eq!(done.credential_id, credential.id);
    assert!(done.counter_unsupported);
}

#[test]
fn a_stored_credential_refuses_another_user_handle() {
    for name in ["es256-second-factor", "es384", "rs256"] {
        let (credential, key) = row(name);
        let mut stores = Stores::holding(&credential);
        let counter = credential.sign_count() + 1;
        let result = stores.login(&key, counter, Some(&UserHandle::generate()), UP);
        assert!(
            matches!(result, Err(Error::WebAuthn(_))),
            "{name}: {result:?}"
        );
        assert_eq!(
            stores.stored(&credential.id),
            credential,
            "{name}: nothing recorded"
        );
    }
    let (credential, key) = row("es256-discoverable");
    let mut stores = Stores::holding(&credential);
    let result = stores.passwordless(&key, 0, &UserHandle::generate());
    assert!(
        matches!(result, Err(PasswordlessError::UserHandleMismatch)),
        "{result:?}"
    );
}

#[test]
fn a_stored_credential_id_cannot_be_registered_again() {
    let (credential, key) = row("es256-second-factor");
    let mut stores = Stores::holding(&credential);
    let other = UserHandle::generate();
    let info = UserInfo {
        handle: &other,
        name: "bob@example.com",
        display_name: None,
    };
    let options = rp()
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info)
        .unwrap();
    let response = key.register(&options, 0x41, &["usb"], None);
    let result = rp().finish_registration(
        &mut stores.credentials,
        &mut stores.ceremonies,
        &other,
        response.as_bytes(),
        "stolen",
        now(),
    );
    assert!(matches!(result, Err(Error::WebAuthn(_))), "{result:?}");
    assert_eq!(stores.stored(&credential.id), credential);
}

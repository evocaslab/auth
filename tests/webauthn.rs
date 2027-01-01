//! WebAuthn ceremonies against a software authenticator (ES256, attestation `none`): the same bytes a
//! browser would send, signed with a known key.
#![cfg(feature = "webauthn")]
use auth::Error;
use auth::password::{Hasher, Params};
use auth::second_factor::{
    Account, Decision, Enrolled, Factor, KeyRemoval, Policy, decide, may_remove,
};
use auth::step_up::{self, Method, StepUp};
use auth::webauthn::{
    CeremonyStaging, CeremonyStore, Credential, CredentialStaging, CredentialStore, MemoryStore,
    Passwordless, PasswordlessError, RelyingParty, RelyingPartySet, UserHandle, UserInfo,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

const RP_ID: &str = "example.com";
const ORIGIN: &str = "https://example.com";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

/// A security key: one P-256 key pair and an id, answering for one RP ID.
struct Key {
    signing: SigningKey,
    id: Vec<u8>,
    rp_id: &'static str,
}

impl Key {
    fn new(seed: u8) -> Self {
        Self {
            signing: SigningKey::from_slice(&[seed; 32]).unwrap(),
            id: vec![seed; 32],
            rp_id: RP_ID,
        }
    }

    /// The same key, hashing another RP ID into its authenticator data.
    fn at(mut self, rp_id: &'static str) -> Self {
        self.rp_id = rp_id;
        self
    }

    fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn cose_key(&self) -> Vec<u8> {
        let point = self.signing.verifying_key().to_sec1_point(false);
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend(point.x().unwrap());
        cose.extend([0x22, 0x58, 0x20]);
        cose.extend(point.y().unwrap());
        cose
    }

    /// The browser's `credential.toJSON()` for `navigator.credentials.create()`.
    fn register(&self, options: &str, origin: &str) -> String {
        self.register_with(options, origin, 0x41)
    }

    /// Like [`Self::register`] with chosen authenticator-data flags (`0x45`: user verified too).
    fn register_with(&self, options: &str, origin: &str, flags: u8) -> String {
        let options: Value = serde_json::from_str(options).unwrap();
        let mut auth_data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        auth_data.push(flags); // user present + attested credential data (+ verified)
        auth_data.extend(0_u32.to_be_bytes());
        auth_data.extend([0_u8; 16]); // aaguid
        auth_data.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
        auth_data.extend(&self.id);
        auth_data.extend(self.cose_key());
        let mut attestation = vec![0xa3, 0x63];
        attestation.extend(b"fmt");
        attestation.push(0x64);
        attestation.extend(b"none");
        attestation.push(0x67);
        attestation.extend(b"attStmt");
        attestation.push(0xa0);
        attestation.push(0x68);
        attestation.extend(b"authData");
        attestation.extend([0x58, u8::try_from(auth_data.len()).unwrap()]);
        attestation.extend(auth_data);
        json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(Self::client_data("webauthn.create", &options, origin)),
                "attestationObject": B64.encode(attestation),
                "transports": ["usb"],
            },
            "clientExtensionResults": {},
        })
        .to_string()
    }

    /// The browser's `credential.toJSON()` for `navigator.credentials.get()`.
    fn assert(&self, options: &str, origin: &str, counter: u32, user: &UserHandle) -> String {
        self.assert_with(options, origin, counter, user, 0x01)
    }

    /// Like [`Self::assert`] with chosen flags (`0x05`: user present and verified).
    fn assert_with(
        &self,
        options: &str,
        origin: &str,
        counter: u32,
        user: &UserHandle,
        flags: u8,
    ) -> String {
        let options: Value = serde_json::from_str(options).unwrap();
        let client_data = Self::client_data("webauthn.get", &options, origin);
        let mut auth_data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        auth_data.push(flags); // user present (+ verified)
        auth_data.extend(counter.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(&client_data));
        let signature: Signature = self.signing.sign(&signed);
        json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(client_data),
                "authenticatorData": B64.encode(auth_data),
                "signature": B64.encode(signature.to_der().as_bytes()),
                "userHandle": B64.encode(user.as_bytes()),
            },
            "clientExtensionResults": {},
        })
        .to_string()
    }
}

fn rp() -> RelyingParty {
    RelyingParty::new(RP_ID).unwrap()
}

fn info(handle: &UserHandle) -> UserInfo<'_> {
    UserInfo {
        handle,
        name: "alice@example.com",
        display_name: Some("Alice"),
    }
}

/// Two stores, as an app has two tables.
#[derive(Default)]
struct Stores {
    credentials: MemoryStore,
    ceremonies: MemoryStore,
}

impl Stores {
    fn enrol(
        &mut self,
        user: &UserHandle,
        key: &Key,
        label: &str,
    ) -> auth::Result<auth::webauthn::Credential> {
        let options =
            rp().start_registration(&self.credentials, &mut self.ceremonies, &info(user))?;
        let response = key.register(&options, ORIGIN);
        rp().finish_registration(
            &mut self.credentials,
            &mut self.ceremonies,
            user,
            response.as_bytes(),
            label,
            now(),
        )
    }

    fn login(
        &mut self,
        user: &UserHandle,
        key: &Key,
        counter: u32,
    ) -> auth::Result<auth::webauthn::Authenticated> {
        let options = rp().start_authentication(&self.credentials, &mut self.ceremonies, user)?;
        let response = key.assert(&options, ORIGIN, counter, user);
        rp().finish_authentication(
            &mut self.credentials,
            &mut self.ceremonies,
            user,
            response.as_bytes(),
            now(),
        )
    }
}

fn is_webauthn_error<T: std::fmt::Debug>(result: &auth::Result<T>) -> bool {
    matches!(result, Err(Error::WebAuthn(_)))
}

#[test]
fn register_then_log_in() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    let credential = stores.enrol(&user, &key, "  YubiKey  ").unwrap();
    assert_eq!(credential.id, key.id);
    assert_eq!(credential.label, "YubiKey");
    assert_eq!(credential.sign_count(), 0);

    let done = stores.login(&user, &key, 1).unwrap();
    assert_eq!(done.credential_id, key.id);
    assert_eq!(done.label, "YubiKey");
    assert!(!done.counter_unsupported);

    let saved = stores.credentials.list(&user).unwrap();
    assert_eq!(saved[0].sign_count(), 1);
    assert_eq!(saved[0].last_used_at, Some(now()));
}

/// The way an app with an async database uses the staging stores: new ones per request, built from the rows it
/// loaded, and only the recorded writes carried over.
#[test]
fn a_ceremony_through_the_staging_stores_records_every_write() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let none = CredentialStaging::default();
    let mut begin = CeremonyStaging::default();
    let options = rp()
        .start_registration(&none, &mut begin, &info(&user))
        .unwrap();
    let [pending] = begin.added() else {
        panic!("one ceremony, got {:?}", begin.added());
    };

    let mut credentials = CredentialStaging::default();
    let mut finish = CeremonyStaging::new([(pending.key, pending.state.clone())]);
    let registered = rp()
        .finish_registration(
            &mut credentials,
            &mut finish,
            &user,
            key.register(&options, ORIGIN).as_bytes(),
            "key",
            now(),
        )
        .unwrap();
    assert_eq!(finish.taken(), [pending.key]);
    assert_eq!(credentials.inserted(), std::slice::from_ref(&registered));

    let mut credentials = CredentialStaging::new(vec![registered.clone()]);
    let mut begin = CeremonyStaging::default();
    let options = rp()
        .start_authentication(&credentials, &mut begin, &user)
        .unwrap();
    let [pending] = begin.added() else {
        panic!("one ceremony, got {:?}", begin.added());
    };

    let mut finish = CeremonyStaging::new([(pending.key, pending.state.clone())]);
    rp().finish_authentication(
        &mut credentials,
        &mut finish,
        &user,
        key.assert(&options, ORIGIN, 1, &user).as_bytes(),
        now(),
    )
    .unwrap();
    assert_eq!(finish.taken(), [pending.key]);
    let [update] = credentials.updated() else {
        panic!("one update, got {:?}", credentials.updated());
    };
    assert_eq!(update.id, registered.id);
    assert_eq!(update.previous, registered.state);
    assert_ne!(update.state, registered.state);
}

/// The app has to delete the ceremony row also when the answer was refused.
#[test]
fn a_refused_answer_still_records_the_taken_ceremony() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut credentials = CredentialStaging::default();
    let mut begin = CeremonyStaging::default();
    let options = rp()
        .start_registration(&credentials, &mut begin, &info(&user))
        .unwrap();
    let [pending] = begin.added() else {
        panic!("one ceremony, got {:?}", begin.added());
    };

    let mut finish = CeremonyStaging::new([(pending.key, pending.state.clone())]);
    let refused = rp().finish_registration(
        &mut credentials,
        &mut finish,
        &user,
        key.register(&options, "https://evil.example").as_bytes(),
        "key",
        now(),
    );
    assert!(is_webauthn_error(&refused), "{refused:?}");
    assert_eq!(finish.taken(), [pending.key]);
    assert_eq!(credentials.inserted(), []);
}

#[test]
fn several_credentials_per_user_and_the_second_excludes_the_first() {
    let (user, first, second) = (UserHandle::generate(), Key::new(1), Key::new(2));
    let mut stores = Stores::default();
    stores.enrol(&user, &first, "key").unwrap();

    let options = rp()
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let options: Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["excludeCredentials"].as_array().unwrap().len(), 1);

    stores.enrol(&user, &second, "phone").unwrap();
    assert_eq!(stores.credentials.list(&user).unwrap().len(), 2);
    stores.login(&user, &first, 1).unwrap();
    stores.login(&user, &second, 1).unwrap();
}

#[test]
fn the_same_authenticator_cannot_be_enrolled_twice() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&user, &key, "key").unwrap();
    assert!(is_webauthn_error(&stores.enrol(&user, &key, "again")));
    let other = UserHandle::generate();
    assert!(is_webauthn_error(&stores.enrol(&other, &key, "stolen")));
}

#[test]
fn a_ceremony_is_single_use() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&user, &key, "key").unwrap();
    let options = rp()
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &user)
        .unwrap();
    let response = key.assert(&options, ORIGIN, 1, &user);
    let finish = |stores: &mut Stores| {
        rp().finish_authentication(
            &mut stores.credentials,
            &mut stores.ceremonies,
            &user,
            response.as_bytes(),
            now(),
        )
    };
    finish(&mut stores).unwrap();
    assert!(
        is_webauthn_error(&finish(&mut stores)),
        "a replayed response must fail"
    );
}

#[test]
fn a_counter_that_does_not_grow_is_refused() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&user, &key, "key").unwrap();
    stores.login(&user, &key, 5).unwrap();
    assert!(
        matches!(stores.login(&user, &key, 5), Err(Error::CounterRegression)),
        "same counter: a clone"
    );
    assert!(
        matches!(stores.login(&user, &key, 4), Err(Error::CounterRegression)),
        "lower counter: a clone"
    );
    stores.login(&user, &key, 6).unwrap();
}

#[test]
fn an_authenticator_without_a_counter_still_works_and_is_flagged() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&user, &key, "synced passkey").unwrap();
    let done = stores.login(&user, &key, 0).unwrap();
    assert!(done.counter_unsupported);
    assert_eq!(
        stores.credentials.list(&user).unwrap()[0].last_used_at,
        Some(now()),
        "a counter-less login still stamps last_used_at"
    );
    stores.login(&user, &key, 0).unwrap();
}

#[test]
fn another_origin_is_refused() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    let options = rp()
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let response = key.register(&options, "https://evil.example.net");
    let result = rp().finish_registration(
        &mut stores.credentials,
        &mut stores.ceremonies,
        &user,
        response.as_bytes(),
        "k",
        now(),
    );
    assert!(is_webauthn_error(&result));

    stores.enrol(&user, &key, "key").unwrap();
    let options = rp()
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &user)
        .unwrap();
    let response = key.assert(&options, "https://evil.example.net", 1, &user);
    let result = rp().finish_authentication(
        &mut stores.credentials,
        &mut stores.ceremonies,
        &user,
        response.as_bytes(),
        now(),
    );
    assert!(is_webauthn_error(&result));
}

#[test]
fn configured_origins_replace_the_default() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let relying_party = rp().with_origins(&["http://localhost:3000"]).unwrap();
    let mut stores = Stores::default();
    let options = relying_party
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let response = key.register(&options, "http://localhost:3000");
    relying_party
        .finish_registration(
            &mut stores.credentials,
            &mut stores.ceremonies,
            &user,
            response.as_bytes(),
            "k",
            now(),
        )
        .unwrap();
}

#[test]
fn a_credential_of_another_user_is_refused() {
    let (alice, bob, key) = (UserHandle::generate(), UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&alice, &key, "key").unwrap();
    stores.enrol(&bob, &Key::new(2), "other").unwrap();
    let options = rp()
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &bob)
        .unwrap();
    let response = key.assert(&options, ORIGIN, 1, &bob);
    let result = rp().finish_authentication(
        &mut stores.credentials,
        &mut stores.ceremonies,
        &bob,
        response.as_bytes(),
        now(),
    );
    assert!(is_webauthn_error(&result));
}

#[test]
fn a_registration_started_for_one_user_cannot_finish_for_another() {
    let (alice, bob, key) = (UserHandle::generate(), UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    let options = rp()
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info(&alice))
        .unwrap();
    let response = key.register(&options, ORIGIN);
    let result = rp().finish_registration(
        &mut stores.credentials,
        &mut stores.ceremonies,
        &bob,
        response.as_bytes(),
        "k",
        now(),
    );
    assert!(is_webauthn_error(&result));
    assert_eq!(stores.credentials.list(&bob).unwrap(), []);
}

#[test]
fn a_user_without_credentials_cannot_start_a_login() {
    let mut stores = Stores::default();
    let result = rp().start_authentication(
        &stores.credentials,
        &mut stores.ceremonies,
        &UserHandle::generate(),
    );
    assert!(is_webauthn_error(&result));
}

#[test]
fn a_parallel_login_loses_the_compare_and_set() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    let credential = stores.enrol(&user, &key, "key").unwrap();
    let won = stores
        .credentials
        .update_state(&key.id, &credential.state, &[1; 7], now())
        .unwrap();
    assert!(won);
    let lost = stores
        .credentials
        .update_state(&key.id, &credential.state, &[2; 7], now())
        .unwrap();
    assert!(!lost, "the stale state must not overwrite the newer one");
}

#[test]
fn removing_a_credential_is_per_user() {
    let (alice, bob, key) = (UserHandle::generate(), UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&alice, &key, "key").unwrap();
    assert!(!stores.credentials.remove(&bob, &key.id).unwrap());
    assert!(stores.credentials.remove(&alice, &key.id).unwrap());
    assert_eq!(stores.credentials.list(&alice).unwrap(), []);
}

#[test]
fn an_unknown_ceremony_is_refused() {
    let mut ceremonies = MemoryStore::default();
    assert!(ceremonies.take(&[9; 16]).unwrap().is_none());
}

#[test]
fn user_handles_are_64_random_bytes() {
    let (a, b) = (UserHandle::generate(), UserHandle::generate());
    assert_ne!(a, b);
    assert_eq!(UserHandle::from_bytes(a.as_bytes()).unwrap(), a);
    assert!(UserHandle::from_bytes(&[0; 63]).is_err());
}

// ---- passwordless passkeys (discoverable, user verification required) ----

const UV: u8 = 0x05;

/// Bodies that are no `credential.toJSON()`, and one whose `clientDataJSON` is no JSON.
fn malformed(response: &str) -> Vec<Vec<u8>> {
    let mut garbled: Value = serde_json::from_str(response).unwrap();
    garbled["response"]["clientDataJSON"] = json!(B64.encode("not json"));
    let mut bodies: Vec<Vec<u8>> = ["", "{", "[]", "null", "{}"]
        .iter()
        .map(|body| body.as_bytes().to_vec())
        .collect();
    bodies.push(garbled.to_string().into_bytes());
    bodies
}

#[test]
fn a_malformed_response_is_refused_and_leaves_the_ceremony() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    let Stores {
        credentials,
        ceremonies,
    } = &mut stores;

    let options = rp()
        .start_registration(credentials, ceremonies, &info(&user))
        .unwrap();
    let response = key.register(&options, ORIGIN);
    for body in malformed(&response) {
        let done = rp().finish_registration(credentials, ceremonies, &user, &body, "key", now());
        assert!(is_webauthn_error(&done), "{done:?}");
    }
    rp().finish_registration(
        credentials,
        ceremonies,
        &user,
        response.as_bytes(),
        "key",
        now(),
    )
    .unwrap();

    let options = rp()
        .start_authentication(credentials, ceremonies, &user)
        .unwrap();
    let response = key.assert(&options, ORIGIN, 1, &user);
    for body in malformed(&response) {
        let done = rp().finish_authentication(credentials, ceremonies, &user, &body, now());
        assert!(is_webauthn_error(&done), "{done:?}");
    }
    rp().finish_authentication(credentials, ceremonies, &user, response.as_bytes(), now())
        .unwrap();

    let options = rp().start_passwordless(ceremonies).unwrap();
    for body in malformed(&key.assert_with(&options, ORIGIN, 2, &user, UV)) {
        let done = rp().finish_passwordless(credentials, ceremonies, &body, now());
        assert!(
            matches!(done, Err(PasswordlessError::Refused(Error::WebAuthn(_)))),
            "{done:?}"
        );
    }
}

/// A store whose call named `fail` errors, as a database that is down would.
#[derive(Default)]
struct Broken {
    inner: MemoryStore,
    fail: &'static str,
}

impl Broken {
    fn up(&self, call: &str) -> Result<(), &'static str> {
        if self.fail == call {
            return Err("down");
        }
        Ok(())
    }
}

impl CredentialStore for Broken {
    type Error = &'static str;

    fn list(&self, user: &UserHandle) -> Result<Vec<Credential>, Self::Error> {
        self.up("list")?;
        self.inner.list(user).map_err(|never| match never {})
    }

    fn find(&self, id: &[u8]) -> Result<Option<Credential>, Self::Error> {
        self.up("find")?;
        self.inner.find(id).map_err(|never| match never {})
    }

    fn insert(&mut self, credential: &Credential) -> Result<bool, Self::Error> {
        self.up("insert")?;
        self.inner
            .insert(credential)
            .map_err(|never| match never {})
    }

    fn update_state(
        &mut self,
        id: &[u8],
        previous: &[u8],
        state: &[u8],
        last_used_at: OffsetDateTime,
    ) -> Result<bool, Self::Error> {
        self.up("update_state")?;
        self.inner
            .update_state(id, previous, state, last_used_at)
            .map_err(|never| match never {})
    }

    fn remove(&mut self, user: &UserHandle, id: &[u8]) -> Result<bool, Self::Error> {
        self.up("remove")?;
        self.inner.remove(user, id).map_err(|never| match never {})
    }
}

impl CeremonyStore for Broken {
    type Error = &'static str;

    fn put(
        &mut self,
        key: [u8; 16],
        state: Vec<u8>,
        expires: OffsetDateTime,
    ) -> Result<(), Self::Error> {
        self.up("put")?;
        self.inner
            .put(key, state, expires)
            .map_err(|never| match never {})
    }

    fn take(&mut self, key: &[u8; 16]) -> Result<Option<Vec<u8>>, Self::Error> {
        self.up("take")?;
        self.inner.take(key).map_err(|never| match never {})
    }
}

fn down<T>(result: auth::Result<T>) -> bool {
    matches!(result, Err(Error::Store(why)) if why == "down")
}

#[test]
fn a_failing_store_stops_a_registration() {
    let (user, key) = (UserHandle::generate(), Key::new(1));

    for fail in ["take", "insert"] {
        let (mut credentials, mut ceremonies) = (Broken::default(), Broken::default());
        let options = rp()
            .start_registration(&credentials, &mut ceremonies, &info(&user))
            .unwrap();
        let response = key.register(&options, ORIGIN);
        (credentials.fail, ceremonies.fail) = (fail, fail);
        let done = rp().finish_registration(
            &mut credentials,
            &mut ceremonies,
            &user,
            response.as_bytes(),
            "key",
            now(),
        );
        assert!(down(done), "{fail}");
    }
}

#[test]
fn a_failing_store_stops_the_start_of_a_ceremony() {
    let (user, key) = (UserHandle::generate(), Key::new(1));

    for fail in ["list", "put"] {
        let mut healthy = Stores::default();
        healthy.enrol(&user, &key, "key").unwrap();
        let credentials = Broken {
            inner: healthy.credentials,
            fail,
        };
        let mut ceremonies = Broken {
            fail,
            ..Broken::default()
        };
        let started = rp().start_registration(&credentials, &mut ceremonies, &info(&user));
        assert!(down(started), "{fail}");
        let started = rp().start_authentication(&credentials, &mut ceremonies, &user);
        assert!(down(started), "{fail}");
    }
}

#[test]
fn a_failing_store_stops_a_sign_in() {
    let (user, key) = (UserHandle::generate(), Key::new(1));

    for fail in ["take", "list", "update_state"] {
        let mut healthy = Stores::default();
        healthy.enrol(&user, &key, "key").unwrap();
        let mut credentials = Broken {
            inner: healthy.credentials,
            ..Broken::default()
        };
        let mut ceremonies = Broken::default();
        let options = rp()
            .start_authentication(&credentials, &mut ceremonies, &user)
            .unwrap();
        let response = key.assert(&options, ORIGIN, 1, &user);
        (credentials.fail, ceremonies.fail) = (fail, fail);
        let done = rp().finish_authentication(
            &mut credentials,
            &mut ceremonies,
            &user,
            response.as_bytes(),
            now(),
        );
        assert!(down(done), "{fail}");
    }
}

#[test]
fn a_failing_store_stops_a_passwordless_sign_in() {
    let (user, key) = (UserHandle::generate(), Key::new(1));

    for fail in ["take", "find", "update_state"] {
        let mut healthy = Stores::default();
        healthy.enrol_passkey(&user, &key, "phone").unwrap();
        let mut credentials = Broken {
            inner: healthy.credentials,
            ..Broken::default()
        };
        let mut ceremonies = Broken::default();
        let options = rp().start_passwordless(&mut ceremonies).unwrap();
        let response = key.assert_with(&options, ORIGIN, 1, &user, UV);
        (credentials.fail, ceremonies.fail) = (fail, fail);
        let done = rp().finish_passwordless(
            &mut credentials,
            &mut ceremonies,
            response.as_bytes(),
            now(),
        );
        assert!(
            matches!(
                done,
                Err(PasswordlessError::Refused(Error::Store(ref why))) if why == "down"
            ),
            "{fail}"
        );
    }
}

impl Stores {
    fn enrol_passkey(
        &mut self,
        user: &UserHandle,
        key: &Key,
        label: &str,
    ) -> auth::Result<auth::webauthn::Credential> {
        let options =
            rp().start_passkey_registration(&self.credentials, &mut self.ceremonies, &info(user))?;
        let response = key.register_with(&options, ORIGIN, 0x45);
        rp().finish_passkey_registration(
            &mut self.credentials,
            &mut self.ceremonies,
            user,
            response.as_bytes(),
            label,
            now(),
        )
    }

    fn passwordless(
        &mut self,
        key: &Key,
        handle: &UserHandle,
        counter: u32,
        flags: u8,
    ) -> Result<Passwordless, PasswordlessError> {
        let options = rp().start_passwordless(&mut self.ceremonies)?;
        let response = key.assert_with(&options, ORIGIN, counter, handle, flags);
        rp().finish_passwordless(
            &mut self.credentials,
            &mut self.ceremonies,
            response.as_bytes(),
            now(),
        )
    }
}

#[test]
fn new_enrolments_offer_es256_first_and_no_ed25519() {
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    let second_factor = rp()
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let passkey = rp()
        .start_passkey_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    for options in [second_factor, passkey] {
        let options: Value = serde_json::from_str(&options).unwrap();
        let offered: Vec<i64> = options["pubKeyCredParams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|param| param["alg"].as_i64().unwrap())
            .collect();
        // COSE ids: ES256, ES384, RS256. EdDSA (-8) does not convert to `webauthn-rs`.
        assert_eq!(offered, [-7, -35, -257]);
    }
}

#[test]
fn a_passkey_registration_asks_for_a_resident_verified_credential_and_is_marked() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    let options = rp()
        .start_passkey_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let options: Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "required"
    );
    let credential = stores.enrol_passkey(&user, &key, " phone ").unwrap();
    assert!(credential.discoverable);
    assert_eq!(credential.label, "phone");
}

#[test]
fn second_factor_keys_and_passkeys_coexist_and_stay_apart() {
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    assert!(
        !stores
            .enrol(&user, &Key::new(1), "yubikey")
            .unwrap()
            .discoverable
    );
    assert!(
        stores
            .enrol_passkey(&user, &Key::new(2), "phone")
            .unwrap()
            .discoverable
    );
    assert!(
        stores
            .enrol_passkey(&user, &Key::new(3), "laptop")
            .unwrap()
            .discoverable
    );
    assert_eq!(stores.credentials.list(&user).unwrap().len(), 3);
    // the key is still a second factor
    stores.login(&user, &Key::new(1), 1).unwrap();
    // each ceremony kind finishes only through its own call
    let options = rp()
        .start_passkey_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let response = Key::new(4).register_with(&options, ORIGIN, 0x45);
    let wrong = rp().finish_registration(
        &mut stores.credentials,
        &mut stores.ceremonies,
        &user,
        response.as_bytes(),
        "k",
        now(),
    );
    assert!(is_webauthn_error(&wrong));
}

#[test]
fn passwordless_options_name_no_credential_and_require_verification() {
    let mut stores = Stores::default();
    let options = rp().start_passwordless(&mut stores.ceremonies).unwrap();
    let options: Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["userVerification"], "required");
    assert!(
        options
            .get("allowCredentials")
            .is_none_or(|a| a.as_array().is_some_and(Vec::is_empty)),
        "a discoverable request lists no credentials"
    );
}

#[test]
fn passwordless_login_resolves_the_user_from_the_handle() {
    let (alice, bob) = (UserHandle::generate(), UserHandle::generate());
    let (alice_key, bob_key) = (Key::new(1), Key::new(2));
    let mut stores = Stores::default();
    stores
        .enrol_passkey(&alice, &alice_key, "alice phone")
        .unwrap();
    stores.enrol_passkey(&bob, &bob_key, "bob phone").unwrap();

    let done = stores.passwordless(&bob_key, &bob, 1, UV).unwrap();
    assert_eq!(done.user, bob);
    assert_eq!(done.credential_id, bob_key.id);
    assert_eq!(done.label, "bob phone");
    assert!(!done.counter_unsupported);
    let saved = stores.credentials.list(&bob).unwrap();
    assert_eq!(saved[0].sign_count(), 1);
    assert_eq!(saved[0].last_used_at, Some(now()));
    assert_eq!(stores.credentials.list(&alice).unwrap()[0].sign_count(), 0);
}

#[test]
fn passwordless_refuses_a_missing_user_verification() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol_passkey(&user, &key, "phone").unwrap();
    let result = stores.passwordless(&key, &user, 1, 0x01);
    assert!(
        matches!(result, Err(PasswordlessError::UserVerificationMissing)),
        "{result:?}"
    );
    // nothing was recorded
    assert_eq!(stores.credentials.list(&user).unwrap()[0].sign_count(), 0);
    stores.passwordless(&key, &user, 1, UV).unwrap();
}

#[test]
fn passwordless_refuses_the_wrong_user_handle() {
    let (alice, bob) = (UserHandle::generate(), UserHandle::generate());
    let alice_key = Key::new(1);
    let mut stores = Stores::default();
    stores.enrol_passkey(&alice, &alice_key, "phone").unwrap();
    stores.enrol_passkey(&bob, &Key::new(2), "other").unwrap();
    // alice's key, but the response names bob
    let result = stores.passwordless(&alice_key, &bob, 1, UV);
    assert!(
        matches!(result, Err(PasswordlessError::UserHandleMismatch)),
        "{result:?}"
    );
    // a handle that is no user at all is the same refusal
    let result = stores.passwordless(&alice_key, &UserHandle::generate(), 1, UV);
    assert!(
        matches!(result, Err(PasswordlessError::UserHandleMismatch)),
        "{result:?}"
    );
}

#[test]
fn passwordless_refuses_an_unknown_credential() {
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    stores.enrol_passkey(&user, &Key::new(1), "phone").unwrap();
    let result = stores.passwordless(&Key::new(9), &user, 1, UV);
    assert!(
        matches!(result, Err(PasswordlessError::UnknownCredential)),
        "{result:?}"
    );
}

#[test]
fn passwordless_refuses_a_counter_regression() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol_passkey(&user, &key, "phone").unwrap();
    stores.passwordless(&key, &user, 5, UV).unwrap();
    for counter in [5, 4] {
        let result = stores.passwordless(&key, &user, counter, UV);
        assert!(
            matches!(result, Err(PasswordlessError::CounterRegression)),
            "{result:?}"
        );
    }
    stores.passwordless(&key, &user, 6, UV).unwrap();
}

#[test]
fn a_synced_passkey_without_a_counter_is_flagged_not_refused() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol_passkey(&user, &key, "synced").unwrap();
    assert!(
        stores
            .passwordless(&key, &user, 0, UV)
            .unwrap()
            .counter_unsupported
    );
    assert_eq!(
        stores.credentials.list(&user).unwrap()[0].last_used_at,
        Some(now()),
        "a counter-less passwordless login still stamps last_used_at"
    );
    stores.passwordless(&key, &user, 0, UV).unwrap();
}

#[test]
fn a_second_factor_key_cannot_sign_in_without_a_password() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&user, &key, "yubikey").unwrap();
    let result = stores.passwordless(&key, &user, 1, UV);
    assert!(
        matches!(result, Err(PasswordlessError::NotAPasskey)),
        "{result:?}"
    );
}

#[test]
fn passwordless_ceremonies_are_single_use_and_not_interchangeable() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol_passkey(&user, &key, "phone").unwrap();
    let options = rp().start_passwordless(&mut stores.ceremonies).unwrap();
    let response = key.assert_with(&options, ORIGIN, 1, &user, UV);
    let finish = |stores: &mut Stores| {
        rp().finish_passwordless(
            &mut stores.credentials,
            &mut stores.ceremonies,
            response.as_bytes(),
            now(),
        )
    };
    finish(&mut stores).unwrap();
    assert!(
        finish(&mut stores).is_err(),
        "a replayed response must fail"
    );

    // a second-factor ceremony cannot be finished as a passwordless login
    let options = rp()
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &user)
        .unwrap();
    let response = key.assert_with(&options, ORIGIN, 2, &user, UV);
    let result = rp().finish_passwordless(
        &mut stores.credentials,
        &mut stores.ceremonies,
        response.as_bytes(),
        now(),
    );
    assert!(result.is_err());
}

const A_RP: &str = "a.example.com";
const A_ORIGIN: &str = "https://a.example.com";
const B_RP: &str = "b.example.net";
const B_ORIGIN: &str = "https://b.example.net";

fn party(rp_id: &str, origin: &str) -> RelyingParty {
    RelyingParty::new(rp_id)
        .unwrap()
        .with_origins(&[origin])
        .unwrap()
}

fn two_hosts() -> RelyingPartySet {
    RelyingPartySet::new(vec![party(A_RP, A_ORIGIN), party(B_RP, B_ORIGIN)], None).unwrap()
}

/// Enrol `key` for `user` at the party `rp`, whose page is `origin`.
fn enrol_at(
    stores: &mut Stores,
    rp: &RelyingParty,
    origin: &str,
    user: &UserHandle,
    key: &Key,
) -> Credential {
    let options = rp
        .start_passkey_registration(&stores.credentials, &mut stores.ceremonies, &info(user))
        .unwrap();
    let response = key.register_with(&options, origin, 0x45);
    rp.finish_passkey_registration(
        &mut stores.credentials,
        &mut stores.ceremonies,
        user,
        response.as_bytes(),
        "key",
        now(),
    )
    .unwrap()
}

/// The browser gets the RP ID without the trailing dot, and the default origin has none either: a page at
/// `https://a.example.com` can register.
#[test]
fn a_trailing_dot_is_dropped_from_the_rp_id_and_the_default_origin() {
    let rp = RelyingParty::new(&format!("{A_RP}.")).unwrap();
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    let options = rp
        .start_passkey_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let options: serde_json::Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["rp"]["id"], A_RP);

    let key = Key::new(1).at(A_RP);
    let credential = enrol_at(&mut stores, &rp, A_ORIGIN, &user, &key);
    assert_eq!(credential.rp_id, A_RP);
}

#[test]
fn the_set_finds_a_party_by_exact_host_only() {
    let set = RelyingPartySet::new(
        vec![
            RelyingParty::new(A_RP)
                .unwrap()
                .with_origins(&[A_ORIGIN, "https://admin.a.example.com:8443"])
                .unwrap(),
            party("localhost", "http://localhost:3000"),
        ],
        None,
    )
    .unwrap();
    for host in [
        "a.example.com",
        "A.Example.COM",
        "a.example.com.",
        "a.example.com:8443",
        "admin.a.example.com",
    ] {
        assert_eq!(set.for_host(host).unwrap().rp_id(), A_RP, "{host}");
    }
    assert_eq!(set.for_host("localhost:5173").unwrap().rp_id(), "localhost");
    for host in [
        "",
        "example.com",
        "x.a.example.com",
        "evila.example.com",
        "a.example.com.evil.test",
        "a.example.com:x",
        "a.example.com@evil.test",
        "a.example.com..",
    ] {
        assert_eq!(
            set.for_host(host).err(),
            Some(Error::UnknownHost),
            "{host:?}"
        );
    }
    assert_eq!(set.rp_ids(), vec![A_RP, "localhost"]);
}

#[test]
fn a_party_with_no_origins_is_reached_at_its_rp_id() {
    let set = RelyingPartySet::new(vec![rp()], None).unwrap();
    assert_eq!(set.for_host(RP_ID).unwrap().rp_id(), RP_ID);
}

#[test]
fn a_set_refuses_an_ambiguous_configuration() {
    let refused = |entries: Vec<RelyingParty>, legacy: Option<&str>| {
        RelyingPartySet::new(entries, legacy).is_err()
    };
    assert!(refused(Vec::new(), None));
    // one host in two entries
    assert!(refused(
        vec![party(A_RP, A_ORIGIN), party("example.com", A_ORIGIN)],
        None
    ));
    // one RP ID in two entries, compared without case and trailing dot
    assert!(refused(
        vec![
            party(A_RP, A_ORIGIN),
            party("A.example.com.", "https://c.example.com")
        ],
        None
    ));
    // the legacy RP ID is one of the set
    assert!(refused(vec![party(A_RP, A_ORIGIN)], Some(B_RP)));
    let set = RelyingPartySet::new(vec![party(A_RP, A_ORIGIN)], Some("A.Example.com.")).unwrap();
    assert_eq!(set.legacy_rp_id(), Some(A_RP));
}

#[test]
fn a_key_is_offered_excluded_and_accepted_only_under_its_rp_id() {
    let (set, user, key) = (two_hosts(), UserHandle::generate(), Key::new(1).at(A_RP));
    let (a, b) = (set.for_host(A_RP).unwrap(), set.for_host(B_RP).unwrap());
    let mut stores = Stores::default();
    let saved = enrol_at(&mut stores, a, A_ORIGIN, &user, &key);
    assert_eq!(saved.rp_id, A_RP);

    let options = b
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let options: Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["excludeCredentials"], json!([]));
    assert_eq!(
        b.start_authentication(&stores.credentials, &mut stores.ceremonies, &user),
        Err(Error::NoCredentialForHost)
    );

    let options = b.start_passwordless(&mut stores.ceremonies).unwrap();
    let response = key.assert_with(&options, B_ORIGIN, 1, &user, UV);
    assert_eq!(
        b.finish_passwordless(
            &mut stores.credentials,
            &mut stores.ceremonies,
            response.as_bytes(),
            now(),
        ),
        Err(PasswordlessError::OtherRelyingParty)
    );

    // A second key under B: its ceremony does not accept the key of A.
    enrol_at(&mut stores, b, B_ORIGIN, &user, &Key::new(2).at(B_RP));
    let options = b
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &user)
        .unwrap();
    let response = key.assert_with(&options, B_ORIGIN, 1, &user, UV);
    let result = b.finish_authentication(
        &mut stores.credentials,
        &mut stores.ceremonies,
        &user,
        response.as_bytes(),
        now(),
    );
    assert!(is_webauthn_error(&result), "{result:?}");
}

/// A stored row whose `rp_id` was rewritten passes the filter, and the signed RP ID hash still refuses it.
#[test]
fn a_forged_rp_id_in_a_row_is_refused_by_the_signature_check() {
    let (set, user, key) = (two_hosts(), UserHandle::generate(), Key::new(1).at(A_RP));
    let (a, b) = (set.for_host(A_RP).unwrap(), set.for_host(B_RP).unwrap());
    let mut stores = Stores::default();
    let mut row = enrol_at(&mut stores, a, A_ORIGIN, &user, &key);
    row.rp_id = B_RP.to_owned();
    let mut credentials = CredentialStaging::new(vec![row]);

    let options = b
        .start_authentication(&credentials, &mut stores.ceremonies, &user)
        .unwrap();
    let response = key.assert_with(&options, B_ORIGIN, 1, &user, UV);
    let result = b.finish_authentication(
        &mut credentials,
        &mut stores.ceremonies,
        &user,
        response.as_bytes(),
        now(),
    );
    assert!(is_webauthn_error(&result), "{result:?}");
}

#[test]
fn a_ceremony_cannot_change_its_rp_id() {
    let (user, key) = (UserHandle::generate(), Key::new(1).at(B_RP));
    // Both parties allow the page of B, so only the recorded RP ID tells them apart.
    let (a, b) = (party(A_RP, B_ORIGIN), party(B_RP, B_ORIGIN));
    let mut stores = Stores::default();
    let options = a
        .start_registration(&stores.credentials, &mut stores.ceremonies, &info(&user))
        .unwrap();
    let response = key.register(&options, B_ORIGIN);
    assert_eq!(
        b.finish_registration(
            &mut stores.credentials,
            &mut stores.ceremonies,
            &user,
            response.as_bytes(),
            "key",
            now(),
        ),
        Err(Error::WebAuthn(
            "ceremony belongs to another relying party".to_owned()
        ))
    );
}

#[test]
fn a_row_without_an_rp_id_is_usable_nowhere() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    let mut row = stores.enrol(&user, &key, "key").unwrap();
    row.rp_id = String::new();
    let credentials = CredentialStaging::new(vec![row]);
    assert_eq!(
        rp().start_authentication(&credentials, &mut stores.ceremonies, &user),
        Err(Error::NoCredentialForHost)
    );
}

/// A row without an RP ID (before the fill, or written by the previous release) must never read as "no
/// factor": the password alone would sign in, or the user would be let enrol.
#[test]
fn a_row_without_an_rp_id_still_counts_as_a_factor() {
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    let mut row = enrol_at(&mut stores, &rp(), ORIGIN, &user, &Key::new(1));
    row.rp_id = String::new();
    let rows = [row];
    let entries = || vec![party(A_RP, A_ORIGIN), party(B_RP, B_ORIGIN)];
    let required = Policy::Required {
        since: now() - Duration::days(30),
        grace: Duration::ZERO,
    };

    for legacy in [None, Some(A_RP)] {
        let set = RelyingPartySet::new(entries(), legacy).unwrap();
        for host in [A_RP, B_RP] {
            let counts = set.key_counts(set.for_host(host).unwrap(), &rows);
            let here = legacy == Some(host);
            assert_eq!(
                (counts.webauthn, counts.passkeys, counts.elsewhere),
                (usize::from(here), 0, usize::from(!here)),
                "{legacy:?} {host}"
            );
            assert_eq!(counts.without_rp_id, 1, "{legacy:?} {host}");
            let account = Account {
                created_at: now() - Duration::days(30),
                enrolled: Enrolled {
                    webauthn: counts.webauthn,
                    passkeys: counts.passkeys,
                    webauthn_elsewhere: counts.elsewhere,
                    ..Enrolled::default()
                },
            };
            for policy in [Policy::Optional, required] {
                let expected = if here {
                    Decision::Challenge(vec![Factor::WebAuthn])
                } else {
                    Decision::UseOtherAddress
                };
                assert_eq!(
                    decide(policy, &account, now()),
                    expected,
                    "{legacy:?} {host}"
                );
            }
        }
    }
}

/// A row without an RP ID is never the spare that lets the last usable key be removed.
#[test]
fn a_row_without_an_rp_id_is_no_spare_for_removal() {
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    let real = enrol_at(&mut stores, &rp(), ORIGIN, &user, &Key::new(1));
    let mut blank = real.clone();
    blank.rp_id = String::new();
    let mut a = real.clone();
    a.rp_id = A_RP.to_owned();
    let rows = [a, blank];
    let required = Policy::Required {
        since: now(),
        grace: Duration::ZERO,
    };

    let legacy = RelyingPartySet::new(vec![party(A_RP, A_ORIGIN)], Some(A_RP)).unwrap();
    let got: Vec<_> = legacy
        .keys_per_rp_id(&rows)
        .iter()
        .map(|k| (k.rp_id, k.keys, k.passkeys))
        .collect();
    assert_eq!(got, vec![(A_RP, 1, 1), ("", 1, 1)]);
    // A lone blank row is still a factor: removing it is refused like removing any last key.
    let only = [rows[1].clone()];
    let only = legacy.keys_per_rp_id(&only);
    let key = KeyRemoval {
        rp_id: "",
        counts: &only,
    };
    let one = Enrolled {
        webauthn: 1,
        passkeys: 1,
        ..Enrolled::default()
    };
    assert!(!may_remove(required, &one, Factor::WebAuthn, Some(&key)));

    let set = two_hosts();
    let counts = set.keys_per_rp_id(&rows);
    let got: Vec<_> = counts.iter().map(|k| (k.rp_id, k.keys)).collect();
    assert_eq!(got, vec![(A_RP, 1), (B_RP, 0), ("", 1)]);
    let enrolled = Enrolled {
        webauthn: 1,
        passkeys: 1,
        webauthn_elsewhere: 1,
        ..Enrolled::default()
    };
    for rp_id in [A_RP, ""] {
        let key = KeyRemoval {
            rp_id,
            counts: &counts,
        };
        assert_eq!(
            may_remove(required, &enrolled, Factor::WebAuthn, Some(&key)),
            rp_id.is_empty(),
            "{rp_id:?}"
        );
    }
}

/// One good key and one blank row, seen from the legacy RP ID: the blank row is not the spare that lets the
/// good key or TOTP go, whichever way the app asks.
#[test]
fn a_blank_row_never_lets_a_usable_key_or_totp_be_removed() {
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    let mut good = enrol_at(&mut stores, &rp(), ORIGIN, &user, &Key::new(1));
    good.rp_id = A_RP.to_owned();
    good.discoverable = true;
    let mut blank = good.clone();
    blank.rp_id = String::new();
    let required = Policy::Required {
        since: now(),
        grace: Duration::ZERO,
    };
    let enrolled = |set: &RelyingPartySet, rows: &[Credential], totp| {
        let counts = set.key_counts(set.for_host(A_RP).unwrap(), rows);
        Enrolled {
            totp,
            passwordless: true,
            webauthn: counts.webauthn,
            passkeys: counts.passkeys,
            webauthn_elsewhere: counts.elsewhere,
            webauthn_without_rp_id: counts.without_rp_id,
            ..Enrolled::default()
        }
    };

    for legacy in [None, Some(A_RP)] {
        let entries = vec![party(A_RP, A_ORIGIN), party(B_RP, B_ORIGIN)];
        let set = RelyingPartySet::new(entries, legacy).unwrap();
        let rows = [good.clone(), blank.clone()];
        let per_rp = set.keys_per_rp_id(&rows);
        let key = KeyRemoval {
            rp_id: A_RP,
            counts: &per_rp,
        };
        let both = enrolled(&set, &rows, false);
        for factor in [Factor::WebAuthn, Factor::Passkey] {
            // `None` is what an app with one relying party passes.
            for removal in [Some(&key), None] {
                assert!(
                    !may_remove(required, &both, factor, removal),
                    "{legacy:?} {factor:?} {removal:?}"
                );
            }
        }
        assert!(!both.may_enable_passwordless(), "{legacy:?}");
        let only_blank = enrolled(&set, std::slice::from_ref(&blank), true);
        assert!(only_blank.has_primary(), "{legacy:?}");
        assert!(
            !may_remove(required, &only_blank, Factor::Totp, None),
            "{legacy:?}"
        );
        // A usable key next to the blank row still lets TOTP go.
        let with_good = enrolled(&set, &rows, true);
        assert!(
            may_remove(required, &with_good, Factor::Totp, None),
            "{legacy:?}"
        );
    }
}

#[test]
fn keys_elsewhere_are_counted_apart_and_retired_rp_ids_not_at_all() {
    let (set, user) = (two_hosts(), UserHandle::generate());
    let a = set.for_host(A_RP).unwrap();
    let b = set.for_host(B_RP).unwrap();
    let mut stores = Stores::default();
    let mut rows = vec![enrol_at(
        &mut stores,
        a,
        A_ORIGIN,
        &user,
        &Key::new(1).at(A_RP),
    )];
    let mut retired = rows[0].clone();
    retired.rp_id = "old.example.org".to_owned();
    rows.push(retired);

    let on_b = set.key_counts(b, &rows);
    assert_eq!((on_b.webauthn, on_b.passkeys, on_b.elsewhere), (0, 0, 1));
    let on_a = set.key_counts(a, &rows);
    assert_eq!((on_a.webauthn, on_a.passkeys, on_a.elsewhere), (1, 1, 0));

    let per_rp = set.keys_per_rp_id(&rows);
    let got: Vec<_> = per_rp
        .iter()
        .map(|k| (k.rp_id, k.keys, k.passkeys))
        .collect();
    assert_eq!(got, vec![(A_RP, 1, 1), (B_RP, 0, 0)]);

    // Step-up offers a passkey only where one of this RP ID exists.
    let step_up = StepUp::new(Duration::minutes(5));
    let hasher = Hasher::new(Params::cheap()).unwrap();
    let who = step_up::Credentials {
        hasher: &hasher,
        password_hash: None,
        totp: None,
        totp_last_step: None,
    };
    assert!(
        !step_up
            .available(&who, on_b.webauthn > 0)
            .contains(&Method::Passkey)
    );
    assert!(
        step_up
            .available(&who, on_a.webauthn > 0)
            .contains(&Method::Passkey)
    );
}

#[test]
fn passwordless_refuses_another_origin() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol_passkey(&user, &key, "phone").unwrap();
    let options = rp().start_passwordless(&mut stores.ceremonies).unwrap();
    let response = key.assert_with(&options, "https://evil.example.net", 1, &user, UV);
    let result = rp().finish_passwordless(
        &mut stores.credentials,
        &mut stores.ceremonies,
        response.as_bytes(),
        now(),
    );
    assert!(
        matches!(result, Err(PasswordlessError::Refused(_))),
        "{result:?}"
    );
}

/// A credential store whose compare-and-set always loses, simulating a parallel login.
struct LostCas(MemoryStore);

impl CredentialStore for LostCas {
    type Error = std::convert::Infallible;

    fn list(&self, user: &UserHandle) -> Result<Vec<Credential>, Self::Error> {
        self.0.list(user)
    }

    fn find(&self, id: &[u8]) -> Result<Option<Credential>, Self::Error> {
        self.0.find(id)
    }

    fn insert(&mut self, credential: &Credential) -> Result<bool, Self::Error> {
        self.0.insert(credential)
    }

    fn update_state(
        &mut self,
        _id: &[u8],
        _previous: &[u8],
        _state: &[u8],
        _last_used_at: OffsetDateTime,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    fn remove(&mut self, user: &UserHandle, id: &[u8]) -> Result<bool, Self::Error> {
        self.0.remove(user, id)
    }
}

#[test]
fn finish_authentication_refuses_when_compare_and_set_loses() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol(&user, &key, "key").unwrap();
    let options = rp()
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &user)
        .unwrap();
    let response = key.assert(&options, ORIGIN, 1, &user);
    let mut credentials = LostCas(stores.credentials);
    let result = rp().finish_authentication(
        &mut credentials,
        &mut stores.ceremonies,
        &user,
        response.as_bytes(),
        now(),
    );
    assert!(
        matches!(&result, Err(Error::WebAuthn(why)) if why.contains("parallel login")),
        "{result:?}"
    );
}

#[test]
fn finish_passwordless_refuses_when_compare_and_set_loses() {
    let (user, key) = (UserHandle::generate(), Key::new(1));
    let mut stores = Stores::default();
    stores.enrol_passkey(&user, &key, "phone").unwrap();
    let options = rp().start_passwordless(&mut stores.ceremonies).unwrap();
    let response = key.assert_with(&options, ORIGIN, 1, &user, UV);
    let mut credentials = LostCas(stores.credentials);
    let result = rp().finish_passwordless(
        &mut credentials,
        &mut stores.ceremonies,
        response.as_bytes(),
        now(),
    );
    let Err(PasswordlessError::Refused(Error::WebAuthn(why))) = &result else {
        panic!("expected refused WebAuthn error, got {result:?}");
    };
    assert!(why.contains("parallel login"), "{why}");
}

#[test]
fn start_registration_refuses_empty_or_control_user_names() {
    let user = UserHandle::generate();
    let mut stores = Stores::default();
    let cases = [
        ("", None),
        ("alice\n", None),
        ("alice\0", None),
        ("alice@example.com", Some("")),
        ("alice@example.com", Some("Alice\n")),
        ("alice@example.com", Some("Alice\0")),
    ];
    for (name, display_name) in cases {
        let info = UserInfo {
            handle: &user,
            name,
            display_name,
        };
        let second_factor =
            rp().start_registration(&stores.credentials, &mut stores.ceremonies, &info);
        let passkey =
            rp().start_passkey_registration(&stores.credentials, &mut stores.ceremonies, &info);
        for result in [second_factor, passkey] {
            assert_eq!(
                result,
                Err(Error::WebAuthn("unusable user name".to_owned())),
                "{name:?} {display_name:?}"
            );
        }
    }
}

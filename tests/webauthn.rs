//! WebAuthn ceremonies against a software authenticator (ES256, attestation `none`): the same bytes a
//! browser would send, signed with a known key.
#![cfg(feature = "webauthn")]

use auth::Error;
use auth::webauthn::{
    CeremonyStaging, CeremonyStore, CredentialStaging, CredentialStore, MemoryStore, Passwordless,
    PasswordlessError, RelyingParty, UserHandle, UserInfo,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

const RP_ID: &str = "example.com";
const ORIGIN: &str = "https://example.com";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

/// A security key: one P-256 key pair and an id.
struct Key {
    signing: SigningKey,
    id: Vec<u8>,
}

impl Key {
    fn new(seed: u8) -> Self {
        Self {
            signing: SigningKey::from_slice(&[seed; 32]).unwrap(),
            id: vec![seed; 32],
        }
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
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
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
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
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
        is_webauthn_error(&stores.login(&user, &key, 5)),
        "same counter: a clone"
    );
    assert!(
        is_webauthn_error(&stores.login(&user, &key, 4)),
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

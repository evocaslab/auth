//! Credential rows stored by evocaslab-auth 0.6.0 (`webauthn_rp` 0.3.0) keep signing in, except Ed25519 ones, and
//! every check still holds for them. The fixture holds the exact bytes `CredentialStore` held; the software
//! authenticator derives the matching private keys.
#![cfg(feature = "webauthn")]
#[path = "support/authenticator.rs"]
mod authenticator;

use auth::Error;
use auth::webauthn::{
    Aaguid, Attachment, Authenticated, Credential, CredentialStore as _, MemoryStore, Passwordless,
    PasswordlessError, RelyingParty, Transport, UserHandle, UserInfo, upgrade_public_key,
};
use authenticator::{Authenticator, ORIGIN, RP_ID};
use serde_json::{Value, json};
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
        rp_id: RP_ID.to_owned(),
        // Stored before the column existed.
        aaguid: None,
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
    assert!(
        matches!(replayed, Err(Error::CounterRegression)),
        "{replayed:?}"
    );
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
fn a_stored_ed25519_credential_is_refused_with_its_own_error() {
    let (credential, key) = row("ed25519");
    let mut stores = Stores::holding(&credential);
    // The only row: there is nothing to ask the browser for.
    let started = stores.login(&key, 3, Some(&owner()), UP);
    assert_eq!(started, Err(Error::UnsupportedCredential));
    assert_eq!(
        upgrade_public_key(&credential.public_key),
        Err(Error::UnsupportedCredential)
    );

    // Next to a usable row the login starts, and answering with the Ed25519 key says why it fails.
    let (usable, usable_key) = row("es256-second-factor");
    assert!(stores.credentials.insert(&usable).unwrap());
    let refused = stores.login(&key, 3, Some(&owner()), UP);
    assert_eq!(refused, Err(Error::UnsupportedCredential));
    assert_eq!(
        stores.stored(&credential.id),
        credential,
        "nothing recorded"
    );
    let counter = usable.sign_count() + 1;
    stores
        .login(&usable_key, counter, Some(&owner()), UP)
        .unwrap();

    // Passwordless names it too.
    let passkey = Credential {
        discoverable: true,
        ..credential
    };
    let mut stores = Stores::holding(&passkey);
    assert_eq!(
        stores.passwordless(&key, 3, &owner()),
        Err(PasswordlessError::UnsupportedCredential)
    );
}

#[test]
fn a_damaged_ed25519_row_is_corrupt_not_unsupported() {
    let corrupt = Error::WebAuthn("stored credential is corrupt".to_owned());
    let (credential, key) = row("ed25519");
    assert_eq!(credential.public_key.len(), 35);

    let truncated = credential.public_key[..34].to_vec();
    let mut trailing = credential.public_key.clone();
    trailing.push(0);
    let mut bad_protect = credential.public_key.clone();
    bad_protect[33] = 4;
    let mut missing_hmac_bool = credential.public_key.clone();
    missing_hmac_bool[34] = 1;
    let mut bad_hmac_bool = missing_hmac_bool.clone();
    bad_hmac_bool.push(2);

    for blob in [
        vec![0x00],
        vec![0x00, 0xff],
        truncated.clone(),
        trailing,
        bad_protect,
        missing_hmac_bool,
        bad_hmac_bool,
    ] {
        let result = upgrade_public_key(&blob);
        assert_eq!(result, Err(corrupt.clone()), "{blob:?}");
    }

    let mut valid_with_hmac = credential.public_key.clone();
    valid_with_hmac[33] = 3;
    valid_with_hmac[34] = 1;
    valid_with_hmac.push(1);
    assert_eq!(
        upgrade_public_key(&valid_with_hmac),
        Err(Error::UnsupportedCredential)
    );

    let damaged = Credential {
        public_key: truncated,
        ..credential
    };
    let mut stores = Stores::holding(&damaged);
    let options = register_options(&mut stores, &owner(), false);
    let excluded = options["excludeCredentials"].as_array().unwrap();
    assert_eq!(excluded.len(), 1);
    let result = stores.login(&key, 3, Some(&owner()), UP);
    assert_eq!(result, Err(corrupt.clone()));

    let passkey = Credential {
        discoverable: true,
        ..damaged
    };
    let mut stores = Stores::holding(&passkey);
    assert_eq!(
        stores.passwordless(&key, 3, &owner()),
        Err(PasswordlessError::Refused(corrupt))
    );
}

#[test]
fn an_unsupported_row_does_not_block_enrolling_the_authenticator_again() {
    let (old, _) = row("ed25519");
    let (kept, _) = row("es256-second-factor");
    let mut stores = Stores::holding(&old);
    assert!(stores.credentials.insert(&kept).unwrap());
    let options = register_options(&mut stores, &owner(), false);
    let excluded = options["excludeCredentials"].as_array().unwrap();
    assert_eq!(excluded.len(), 1, "{excluded:?}");
    assert_eq!(
        excluded[0]["transports"],
        json!(["nfc", "smart-card", "usb"])
    );
}

fn info(handle: &UserHandle) -> UserInfo<'_> {
    UserInfo {
        handle,
        name: "alice@example.com",
        display_name: None,
    }
}

fn register_options(stores: &mut Stores, user: &UserHandle, passkey: bool) -> Value {
    let relying_party = rp();
    let options = if passkey {
        relying_party.start_passkey_registration(
            &stores.credentials,
            &mut stores.ceremonies,
            &info(user),
        )
    } else {
        relying_party.start_registration(&stores.credentials, &mut stores.ceremonies, &info(user))
    };
    serde_json::from_str(&options.unwrap()).unwrap()
}

fn enrol(
    stores: &mut Stores,
    key: &Authenticator,
    passkey: bool,
    flags: u8,
) -> auth::Result<Credential> {
    let user = owner();
    let options = register_options(stores, &user, passkey).to_string();
    let response = key.register(&options, flags, &["usb", "smart-card"], Some("platform"));
    let relying_party = rp();
    let finish = if passkey {
        RelyingParty::finish_passkey_registration
    } else {
        RelyingParty::finish_registration
    };
    finish(
        &relying_party,
        &mut stores.credentials,
        &mut stores.ceremonies,
        &user,
        response.as_bytes(),
        "new",
        now(),
    )
}

#[test]
fn new_enrolments_are_stored_in_the_current_encoding_and_sign_in() {
    for (key, tag) in [
        (Authenticator::es256(41), 0x81),
        (Authenticator::es384(42), 0x82),
        (Authenticator::rs256_2048(43), 0x83),
    ] {
        let mut stores = Stores::default();
        let credential = enrol(&mut stores, &key, false, 0x41)
            .unwrap_or_else(|why| panic!("tag {tag:#x}: {why}"));
        assert_eq!(credential.public_key[0], tag);
        assert_eq!(upgrade_public_key(&credential.public_key), Ok(None));
        assert_eq!(credential.transports, 0x10 | 0x20, "usb and smart-card");
        assert_eq!(credential.state, [0, 0, 0, 0, 0, 0, 1]);
        stores
            .login(&key, 1, Some(&owner()), UP)
            .unwrap_or_else(|why| panic!("tag {tag:#x}: {why}"));
        assert_eq!(stores.stored(&credential.id).sign_count(), 1);
    }
}

#[test]
fn enrolment_refuses_ed25519_a_longer_rsa_key_and_an_unverified_passkey() {
    for (key, passkey) in [
        (Authenticator::ed25519(44), false),
        (Authenticator::rs256(45), false),
        (Authenticator::es256(46), true),
    ] {
        let mut stores = Stores::default();
        let result = enrol(&mut stores, &key, passkey, 0x41);
        assert!(matches!(result, Err(Error::WebAuthn(_))), "{result:?}");
        assert_eq!(stores.credentials.find(&key.id), Ok(None));
    }
}

#[test]
fn enrolment_refuses_a_credential_id_under_16_bytes() {
    let mut key = Authenticator::es256(48);
    key.id = vec![0x48; 15];
    let mut stores = Stores::default();
    let result = enrol(&mut stores, &key, false, 0x41);
    assert_eq!(
        result,
        Err(Error::WebAuthn("unusable credential id".to_owned()))
    );
    assert_eq!(stores.credentials.find(&key.id), Ok(None));
}

#[test]
fn enrolment_refuses_a_framed_or_foreign_page_and_no_user_presence() {
    let key = Authenticator::es256(47);
    for (flags, extra) in [
        (0x40, json!({})),
        (0x41, json!({"crossOrigin": true})),
        (0x41, json!({"topOrigin": ORIGIN})),
        (0x41, json!({"origin": "https://evil.example.com"})),
        (0x41, json!({"type": "webauthn.get"})),
        // Backed up without being eligible.
        (0x51, json!({})),
    ] {
        let mut stores = Stores::default();
        let options = register_options(&mut stores, &owner(), false).to_string();
        let response = key.register_with_client(&options, flags, &[], None, &extra);
        let result = rp().finish_registration(
            &mut stores.credentials,
            &mut stores.ceremonies,
            &owner(),
            response.as_bytes(),
            "new",
            now(),
        );
        assert!(
            matches!(result, Err(Error::WebAuthn(_))),
            "{flags:#x} {extra}: {result:?}"
        );
        assert_eq!(stores.credentials.find(&key.id), Ok(None));
    }
}

#[test]
fn registration_options_keep_their_policy() {
    let mut stores = Stores::default();
    let second = register_options(&mut stores, &owner(), false);
    assert_eq!(second["rp"]["id"], RP_ID);
    assert_eq!(second["timeout"], 300_000);
    assert_eq!(second["attestation"], "none");
    assert_eq!(second["user"]["displayName"], "");
    assert_eq!(
        second["authenticatorSelection"]["userVerification"],
        "discouraged"
    );
    assert_eq!(
        second["authenticatorSelection"]["residentKey"],
        "discouraged"
    );
    assert_eq!(second["extensions"]["credProps"], true);

    let passkey = register_options(&mut stores, &owner(), true);
    let selection = &passkey["authenticatorSelection"];
    assert_eq!(selection["userVerification"], "required");
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);
    assert_eq!(
        passkey["extensions"]["credentialProtectionPolicy"],
        "userVerificationRequired"
    );
    assert_eq!(
        passkey["extensions"]["enforceCredentialProtectionPolicy"],
        true
    );
}

#[test]
fn login_options_name_the_stored_credentials_and_their_transports() {
    let (credential, _) = row("es256-second-factor");
    let mut stores = Stores::holding(&credential);
    let options = rp()
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &owner())
        .unwrap();
    let options: Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["rpId"], RP_ID);
    assert_eq!(options["userVerification"], "discouraged");
    let allowed = options["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["type"], "public-key");
    assert_eq!(
        allowed[0]["transports"],
        json!(["nfc", "smart-card", "usb"])
    );
    let passwordless: Value =
        serde_json::from_str(&rp().start_passwordless(&mut stores.ceremonies).unwrap()).unwrap();
    assert_eq!(passwordless["userVerification"], "required");
    assert_eq!(passwordless["allowCredentials"], json!([]));
}

/// `finish_authentication` of `response` for `user`, for a ceremony of `relying_party`.
fn finish_login(
    stores: &mut Stores,
    relying_party: &RelyingParty,
    user: &UserHandle,
    response: &str,
) -> auth::Result<Authenticated> {
    relying_party.finish_authentication(
        &mut stores.credentials,
        &mut stores.ceremonies,
        user,
        response.as_bytes(),
        now(),
    )
}

fn start_login(stores: &mut Stores, relying_party: &RelyingParty) -> String {
    relying_party
        .start_authentication(&stores.credentials, &mut stores.ceremonies, &owner())
        .unwrap()
}

fn assert_refused(result: &auth::Result<Authenticated>, why: &str) {
    match result {
        Err(Error::WebAuthn(text)) => assert!(text.contains(why), "{text:?} lacks {why:?}"),
        other => panic!("expected a refusal ({why}), got {other:?}"),
    }
}

#[test]
fn a_stored_credential_keeps_the_backup_and_presence_checks() {
    // (row, flags): not eligible turned eligible; backed up without eligible; no user presence.
    for (name, flags) in [
        ("es256-second-factor", 0x09),
        ("es256-second-factor", 0x11),
        ("es256-second-factor", 0x00),
        // Eligible turned not eligible.
        ("es256-discoverable", 0x05),
    ] {
        let (credential, key) = row(name);
        let mut stores = Stores::holding(&credential);
        let counter = credential.sign_count() + 1;
        let result = stores.login(&key, counter, Some(&owner()), flags);
        assert!(
            matches!(result, Err(Error::WebAuthn(_))),
            "{name} {flags:#x}: {result:?}"
        );
        assert_eq!(stores.stored(&credential.id), credential);
    }
    // The backed-up bit itself may change, and is recorded.
    let (credential, key) = row("es256-discoverable");
    let mut stores = Stores::holding(&credential);
    stores.login(&key, 0, None, 0x0d).unwrap();
    assert_eq!(stores.stored(&credential.id).state[1], 1);
}

#[test]
fn a_stored_passkey_must_verify_the_user_also_as_a_second_factor() {
    let (credential, key) = row("es256-discoverable");
    let mut stores = Stores::holding(&credential);
    let result = stores.login(&key, 0, Some(&owner()), 0x19);
    assert!(matches!(result, Err(Error::WebAuthn(_))), "{result:?}");
}

/// The options of a second-factor login for a user who holds `rows`.
fn second_factor_options(rows: &[&Credential]) -> Value {
    let mut stores = Stores::default();
    for credential in rows {
        assert!(stores.credentials.insert(credential).unwrap());
    }
    serde_json::from_str(&start_login(&mut stores, &rp())).unwrap()
}

#[test]
fn second_factor_options_ask_for_verification_when_a_passkey_is_allowed() {
    let (passkey, passkey_key) = row("es256-discoverable");
    let (security_key, _) = row("es256-second-factor");

    // Second-factor keys only: unchanged.
    let options = second_factor_options(&[&security_key]);
    assert_eq!(options["userVerification"], "discouraged");

    // Passkeys only: each must verify, so the browser is told so.
    let options = second_factor_options(&[&passkey]);
    assert_eq!(options["userVerification"], "required");
    let mut stores = Stores::holding(&passkey);
    stores
        .login(&passkey_key, 0, Some(&owner()), SYNCED)
        .unwrap();
}

#[test]
fn a_mixed_set_signs_in_with_the_passkey_verified_and_the_security_key_not() {
    let (passkey, passkey_key) = row("es256-discoverable");
    let (security_key, hardware) = row("es256-second-factor");
    let options = second_factor_options(&[&passkey, &security_key]);
    assert_eq!(options["userVerification"], "preferred");

    let mut stores = Stores::holding(&passkey);
    assert!(stores.credentials.insert(&security_key).unwrap());
    let counter = security_key.sign_count() + 1;
    stores
        .login(&hardware, counter, Some(&owner()), UP)
        .unwrap();
    stores
        .login(&passkey_key, 0, Some(&owner()), SYNCED)
        .unwrap();
    // The passkey still has to verify: `SYNCED` without the verified bit.
    let unverified = stores.login(&passkey_key, 0, Some(&owner()), 0x19);
    assert!(
        matches!(unverified, Err(Error::WebAuthn(_))),
        "{unverified:?}"
    );
}

#[test]
fn an_unsupported_row_is_not_asked_for_at_login() {
    let (old, _) = row("ed25519");
    let (usable, _) = row("es256-second-factor");
    // An unsupported passkey must not change what is asked of the others.
    let old = Credential {
        discoverable: true,
        ..old
    };
    let options = second_factor_options(&[&old, &usable]);
    assert_eq!(options["userVerification"], "discouraged");
    let allowed = options["allowCredentials"].as_array().unwrap();
    assert_eq!(allowed.len(), 1, "{allowed:?}");
    assert_eq!(
        allowed[0]["transports"],
        json!(["nfc", "smart-card", "usb"])
    );

    let stores = Stores::holding(&old);
    let mut ceremonies = MemoryStore::default();
    assert_eq!(
        rp().start_authentication(&stores.credentials, &mut ceremonies, &owner()),
        Err(Error::UnsupportedCredential)
    );
}

#[test]
fn an_old_row_requiring_verified_registration_without_uv_is_corrupt() {
    let (good, key) = row("es256-second-factor");
    // Registered without user verification; byte 34 is the old `credProtect` (3: verification required).
    assert_eq!(good.state[0], 0);
    let mut public_key = good.public_key.clone();
    public_key[34] = 3;
    let mut stores = Stores::holding(&Credential { public_key, ..good });
    let result = stores.login(&key, 100, Some(&owner()), UP);
    assert_refused(&result, "corrupt");
}

/// An RS256 `public_key` blob with a modulus of `len` bytes, in the old (`0x03`) or current (`0x83`) encoding.
fn rsa_blob(tag: u8, len: u16) -> Vec<u8> {
    rsa_blob_of(tag, &vec![0xff; usize::from(len)], 65_537)
}

/// [`rsa_blob`] with this modulus and exponent.
fn rsa_blob_of(tag: u8, n: &[u8], e: u32) -> Vec<u8> {
    let mut blob = vec![tag];
    blob.extend(u16::try_from(n.len()).unwrap().to_le_bytes());
    blob.extend(n);
    blob.extend(e.to_le_bytes());
    if tag & 0x80 == 0 {
        blob.extend([0, 0]); // no extensions
    }
    blob
}

#[test]
fn an_unusable_rsa_key_is_corrupt() {
    let corrupt = Error::WebAuthn("stored credential is corrupt".to_owned());
    let good = [0xff; 256];
    let mut leading_zero = good;
    leading_zero[0] = 0;
    for tag in [0x03, 0x83] {
        // The smallest usable key, so each case below differs from it in one property only.
        assert!(upgrade_public_key(&rsa_blob_of(tag, &good, 3)).is_ok());
        for (why, n, e) in [
            ("128-byte modulus", &good[..128], 65_537),
            ("255-byte modulus", &good[..255], 65_537),
            ("2049-byte modulus", &[0xff; 2049][..], 65_537),
            ("leading zero byte", &leading_zero[..], 65_537),
            ("e = 1", &good[..], 1),
            ("e = 2", &good[..], 2),
            ("even e above 3", &good[..], 65_536),
            ("e over 3 bytes", &good[..], (1 << 24) + 1),
        ] {
            assert_eq!(
                upgrade_public_key(&rsa_blob_of(tag, n, e)),
                Err(corrupt.clone()),
                "{tag:#x} {why}"
            );
        }
    }
}

#[test]
fn an_rsa_modulus_over_8192_bits_is_unsupported() {
    assert!(upgrade_public_key(&rsa_blob(0x03, 1024)).unwrap().is_some());
    assert_eq!(upgrade_public_key(&rsa_blob(0x83, 1024)), Ok(None));
    for tag in [0x03, 0x83] {
        for len in [1025, 2048] {
            assert_eq!(
                upgrade_public_key(&rsa_blob(tag, len)),
                Err(Error::UnsupportedCredential),
                "{tag:#x} {len}"
            );
        }
        // A damaged one is still reported as damaged.
        let mut truncated = rsa_blob(tag, 1025);
        truncated.pop();
        assert!(matches!(
            upgrade_public_key(&truncated),
            Err(Error::WebAuthn(_))
        ));
    }

    let (row, _) = row("rs256");
    let credential = Credential {
        public_key: rsa_blob(0x03, 1025),
        ..row
    };
    let mut stores = Stores::holding(&credential);
    assert_eq!(
        rp().start_authentication(&stores.credentials, &mut stores.ceremonies, &owner()),
        Err(Error::UnsupportedCredential)
    );
}

#[test]
fn a_stored_credential_refuses_a_foreign_signature_origin_and_rp_id() {
    let (credential, key) = row("es256-second-factor");
    let mut stores = Stores::holding(&credential);
    let counter = credential.sign_count() + 1;
    let handle = owner();
    let handle = Some(handle.as_bytes().as_slice());

    let mut impostor = Authenticator::es256(99);
    impostor.id.clone_from(&key.id);
    let result = stores.login(&impostor, counter, Some(&owner()), UP);
    assert!(matches!(result, Err(Error::WebAuthn(_))), "{result:?}");

    for extra in [
        json!({"origin": "https://evil.example.com"}),
        json!({"origin": "http://example.com"}),
        json!({"origin": "https://example.com:8443"}),
        json!({"crossOrigin": true}),
        json!({"topOrigin": ORIGIN}),
        json!({"type": "webauthn.create"}),
        json!({"challenge": "AAAAAAAAAAAAAAAAAAAAAA"}),
    ] {
        let options = start_login(&mut stores, &rp());
        let response = key.assert_with_client(&options, counter, handle, UP, &extra);
        let result = finish_login(&mut stores, &rp(), &owner(), &response);
        assert!(
            matches!(result, Err(Error::WebAuthn(_))),
            "{extra}: {result:?}"
        );
    }

    // Same origin, another RP id: the authenticator data names the wrong one.
    let other = RelyingParty::new("other.example")
        .unwrap()
        .with_origins(&[ORIGIN])
        .unwrap();
    // The row claims that RP id, so the filter lets it through and the signature check has to refuse.
    let forged = Credential {
        rp_id: "other.example".to_owned(),
        ..credential.clone()
    };
    let mut claimed = Stores::holding(&forged);
    let options = start_login(&mut claimed, &other);
    let response = key.assert(&options, counter, handle, UP);
    let result = finish_login(&mut claimed, &other, &owner(), &response);
    assert!(matches!(result, Err(Error::WebAuthn(_))), "{result:?}");
    assert_eq!(claimed.stored(&credential.id), forged);
    assert_eq!(stores.stored(&credential.id), credential);
}

#[test]
fn a_ceremony_serves_only_its_user_and_the_credentials_it_asked_for() {
    let (mine, my_key) = row("es256-second-factor");
    let (theirs, their_key) = row("es384");
    let other = UserHandle::generate();
    let theirs = Credential {
        user: other.clone(),
        ..theirs
    };
    let mut stores = Stores::holding(&mine);
    assert!(stores.credentials.insert(&theirs).unwrap());

    let options = start_login(&mut stores, &rp());
    let response = their_key.assert(&options, 9, Some(other.as_bytes()), UP);
    let result = finish_login(&mut stores, &rp(), &other, &response);
    assert_refused(&result, "belongs to another user");

    // A credential added after the ceremony started was not asked for.
    let options = start_login(&mut stores, &rp());
    let (late, late_key) = row("rs256");
    assert!(stores.credentials.insert(&late).unwrap());
    let response = late_key.assert(&options, 999, None, UP);
    let result = finish_login(&mut stores, &rp(), &owner(), &response);
    assert_refused(&result, "was not asked for");

    // The ceremony is gone: the right key cannot use it either.
    let response = my_key.assert(&options, 8, None, UP);
    let result = finish_login(&mut stores, &rp(), &owner(), &response);
    assert_refused(&result, "unknown or used ceremony");
}

#[test]
fn passwordless_refuses_a_response_without_a_user_handle() {
    let (credential, key) = row("es256-discoverable");
    let mut stores = Stores::holding(&credential);
    let options = rp().start_passwordless(&mut stores.ceremonies).unwrap();
    let response = key.assert(&options, 0, None, SYNCED);
    let result = rp().finish_passwordless(
        &mut stores.credentials,
        &mut stores.ceremonies,
        response.as_bytes(),
        now(),
    );
    assert_eq!(result, Err(PasswordlessError::UserHandleMismatch));
}

#[test]
fn an_upgraded_row_signs_in_like_the_stored_one() {
    for (name, tag) in [
        ("es256-second-factor", 0x81),
        ("es384", 0x82),
        ("rs256", 0x83),
    ] {
        let (credential, key) = row(name);
        let public_key = upgrade_public_key(&credential.public_key).unwrap().unwrap();
        assert_eq!(public_key[0], tag, "{name}");
        assert_eq!(upgrade_public_key(&public_key), Ok(None), "{name}");
        let upgraded = Credential {
            public_key,
            ..credential
        };
        let mut stores = Stores::holding(&upgraded);
        let counter = upgraded.sign_count() + 1;
        stores
            .login(&key, counter, Some(&owner()), UP)
            .unwrap_or_else(|why| panic!("{name}: {why}"));
    }
}

#[test]
fn a_damaged_row_is_refused_not_trusted() {
    let (good, key) = row("es256-second-factor");
    let mut off_curve = good.public_key.clone();
    off_curve[1..33].fill(0xff);
    for credential in [
        Credential {
            public_key: off_curve,
            ..good.clone()
        },
        Credential {
            public_key: good.public_key[..20].to_vec(),
            ..good.clone()
        },
        Credential {
            state: vec![0; 6],
            ..good.clone()
        },
    ] {
        let mut stores = Stores::holding(&credential);
        let result = stores.login(&key, 100, Some(&owner()), UP);
        assert_refused(&result, "corrupt");
    }
}

#[test]
fn upgrade_public_key_refuses_off_curve_ec_points() {
    let corrupt = Error::WebAuthn("stored credential is corrupt".to_owned());
    for (name, coord_len) in [("es256-second-factor", 32), ("es384", 48)] {
        let (credential, _) = row(name);
        let mut old = credential.public_key;
        old[1..=coord_len].fill(0xff);
        let mut current = old[..coord_len + 2].to_vec();
        current[0] |= 0x80;
        for blob in [old, current] {
            let result = upgrade_public_key(&blob);
            assert_eq!(result, Err(corrupt.clone()), "{name} {blob:?}");
        }
    }
}

#[test]
fn the_relying_party_refuses_what_is_not_a_domain_or_an_origin() {
    for id in [
        "",
        ".",
        "a..b",
        "127.0.0.1",
        "https://example.com",
        "example.com:443",
        "ex ample.com",
    ] {
        assert!(RelyingParty::new(id).is_err(), "{id:?}");
    }
    assert!(RelyingParty::new("localhost").is_ok());
    for origin in [
        "example.com",
        "ftp://example.com",
        "https://example.com/login",
        "https://example.com?x=1",
        "https://user@example.com",
        "",
        // Plain http is for loopback development only.
        "http://example.com",
        "http://localhost.example.com",
        "http://192.168.1.10",
    ] {
        assert!(rp().with_origins(&[origin]).is_err(), "{origin:?}");
    }
    for origin in [
        "http://localhost:3000",
        "http://app.localhost",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ] {
        assert!(rp().with_origins(&[origin]).is_ok(), "{origin:?}");
    }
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

// What a key is: the AAGUID captured at registration and the plain words for attachment and transports. Display
// only, so every registration and sign-in here succeeds whatever the model is.

/// An entry of the bundled list (`src/webauthn/aaguid.txt`).
const BIO: [u8; 16] = [
    0xd8, 0x52, 0x2d, 0x9f, 0x57, 0x5b, 0x48, 0x66, 0x88, 0xa9, 0xba, 0x99, 0xfa, 0x02, 0xf3, 0x5b,
];
/// User present and verified, with attested credential data.
const UP_UV_AT: u8 = 0x45;

fn register(
    key: &Authenticator,
    passkey: bool,
    transports: &[&str],
    attachment: Option<&str>,
) -> (Stores, UserHandle, Credential) {
    let rp = rp();
    let mut stores = Stores::default();
    let handle = UserHandle::generate();
    let user = UserInfo {
        handle: &handle,
        name: "user@example.com",
        display_name: None,
    };
    let options = if passkey {
        rp.start_passkey_registration(&stores.credentials, &mut stores.ceremonies, &user)
    } else {
        rp.start_registration(&stores.credentials, &mut stores.ceremonies, &user)
    }
    .unwrap();
    let response = key.register(&options, UP_UV_AT, transports, attachment);
    let finish = if passkey {
        RelyingParty::finish_passkey_registration::<MemoryStore, MemoryStore>
    } else {
        RelyingParty::finish_registration::<MemoryStore, MemoryStore>
    };
    let saved = finish(
        &rp,
        &mut stores.credentials,
        &mut stores.ceremonies,
        &handle,
        response.as_bytes(),
        "key",
        now(),
    )
    .unwrap();
    assert_eq!(stores.stored(&saved.id), saved);
    (stores, handle, saved)
}

fn signs_in(mut stores: Stores, user: &UserHandle, key: &Authenticator) -> Credential {
    let options = rp()
        .start_authentication(&stores.credentials, &mut stores.ceremonies, user)
        .unwrap();
    let response = key.assert(&options, 1, Some(user.as_bytes()), 0x05);
    let done = rp()
        .finish_authentication(
            &mut stores.credentials,
            &mut stores.ceremonies,
            user,
            response.as_bytes(),
            now(),
        )
        .unwrap();
    stores.stored(&done.credential_id)
}

#[test]
fn registration_captures_a_known_model() {
    for passkey in [false, true] {
        let mut key = Authenticator::es256(1);
        key.aaguid = BIO;
        let (stores, user, saved) = register(&key, passkey, &["usb"], Some("cross-platform"));

        assert_eq!(saved.aaguid, Aaguid::from_bytes(&BIO));
        assert_eq!(
            saved.aaguid.unwrap().to_string(),
            "d8522d9f-575b-4866-88a9-ba99fa02f35b"
        );
        assert_eq!(saved.model_name(), Some("YubiKey Bio Series"));
        if !passkey {
            assert_eq!(signs_in(stores, &user, &key).aaguid, saved.aaguid);
        }
    }
}

#[test]
fn an_unknown_model_stays_unknown() {
    let mut key = Authenticator::es256(2);
    key.aaguid = [7; 16];
    let (_, _, saved) = register(&key, false, &[], None);

    assert_eq!(saved.aaguid, Aaguid::from_bytes(&[7; 16]));
    assert_eq!(saved.model_name(), None);
}

#[test]
fn a_zero_aaguid_is_not_stored() {
    let (_, _, saved) = register(&Authenticator::es256(3), false, &[], None);

    assert_eq!(saved.aaguid, None);
    assert_eq!(saved.model_name(), None);
}

#[test]
fn attachment_and_transports_read_in_plain_words() {
    let (_, _, platform) = register(
        &Authenticator::es256(4),
        false,
        &["internal", "hybrid", "future"],
        Some("platform"),
    );
    assert_eq!(platform.attachment(), Some(Attachment::Platform));
    assert_eq!(
        platform.transport_hints(),
        [Transport::Hybrid, Transport::Internal]
    );
    assert_eq!(Attachment::Platform.to_string(), "built into the device");

    let (_, _, roaming) = register(
        &Authenticator::es256(5),
        false,
        &["usb", "nfc"],
        Some("cross-platform"),
    );
    assert_eq!(roaming.attachment(), Some(Attachment::CrossPlatform));
    let words: Vec<String> = roaming
        .transport_hints()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(words, ["NFC", "USB"]);
}

/// A row stored before the `aaguid` column reads as NULL: it has no model and still signs in.
#[test]
fn a_row_without_the_aaguid_column_signs_in() {
    let mut key = Authenticator::es256(6);
    key.aaguid = BIO;
    let (_, user, saved) = register(&key, false, &["usb"], None);
    let old = Credential {
        aaguid: None,
        ..saved
    };
    let stores = Stores::holding(&old);

    assert_eq!(old.model_name(), None);
    assert_eq!(old.attachment(), None);
    assert_eq!(signs_in(stores, &user, &key).aaguid, None);
}

#[test]
fn an_unreadable_state_has_no_attachment() {
    let (_, _, saved) = register(&Authenticator::es256(8), false, &[], Some("platform"));
    let broken = Credential {
        state: Vec::new(),
        ..saved
    };

    assert_eq!(broken.attachment(), None);
}

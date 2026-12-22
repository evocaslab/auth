//! The master-key ring: one active key, old keys that only read, chosen by the stored key id.

use auth::Error;
use auth::secret::{KEY_LEN, Key, SecretRing};

const LABEL: &str = "app:totp-secret:v1";

/// A key whose bytes all equal `byte`, built at run time: a test fixture, not a secret.
fn key(byte: u8) -> Key {
    Key::from_bytes(std::array::from_fn::<u8, KEY_LEN, _>(|_| byte))
}

#[test]
fn encrypt_uses_the_active_key_and_names_it() {
    let ring = SecretRing::new(key(2), vec![key(1)]).expect("ring");
    let stored = ring.encrypt(LABEL, b"seed", b"user:1");
    assert_eq!(stored.key_id, key(2).id());
    assert_eq!(ring.active().id(), key(2).id());
    assert_eq!(
        ring.decrypt(&stored.key_id, LABEL, &stored.sealed, b"user:1")
            .expect("opens"),
        b"seed"
    );
}

#[test]
fn an_unknown_key_id_is_a_typed_error() {
    let ring = SecretRing::new(key(2), Vec::new()).expect("ring");
    let stored = SecretRing::new(key(9), Vec::new())
        .expect("ring")
        .encrypt(LABEL, b"seed", b"user:1");
    let err = ring
        .decrypt(&stored.key_id, LABEL, &stored.sealed, b"user:1")
        .expect_err("refused");
    assert_eq!(err, Error::UnknownKey(key(9).id().to_owned()));
    assert!(err.to_string().contains(key(9).id()));
    assert!(matches!(
        ring.decrypt("", LABEL, &stored.sealed, b"user:1"),
        Err(Error::UnknownKey(_))
    ));
}

#[test]
fn an_old_key_still_decrypts_but_never_encrypts() {
    let before = SecretRing::new(key(1), Vec::new()).expect("ring");
    let stored = before.encrypt(LABEL, b"seed", b"user:1");
    let after = SecretRing::new(key(2), vec![key(1)]).expect("ring");
    assert_eq!(
        after
            .decrypt(&stored.key_id, LABEL, &stored.sealed, b"user:1")
            .expect("old key opens"),
        b"seed"
    );
    assert_ne!(after.encrypt(LABEL, b"x", b"user:1").key_id, key(1).id());
}

#[test]
fn a_wrong_label_or_aad_under_a_known_id_is_a_decrypt_error() {
    let ring = SecretRing::new(key(1), Vec::new()).expect("ring");
    let stored = ring.encrypt(LABEL, b"seed", b"user:1");
    assert_eq!(
        ring.decrypt(&stored.key_id, LABEL, &stored.sealed, b"user:2"),
        Err(Error::Decrypt)
    );
    assert_eq!(
        ring.decrypt(&stored.key_id, "other", &stored.sealed, b"user:1"),
        Err(Error::Decrypt)
    );
}

#[test]
fn rotation_round_trip_moves_a_value_to_the_active_key_once() {
    let old = SecretRing::new(key(1), Vec::new()).expect("ring");
    let stored = old.encrypt(LABEL, b"seed", b"user:1");

    let ring = SecretRing::new(key(2), vec![key(1)]).expect("ring");
    let moved = ring
        .reencrypt(&stored.key_id, LABEL, &stored.sealed, b"user:1")
        .expect("reencrypts")
        .expect("it changed");
    assert_eq!(moved.key_id, key(2).id());
    assert_eq!(
        ring.decrypt(&moved.key_id, LABEL, &moved.sealed, b"user:1")
            .expect("opens"),
        b"seed"
    );

    // Already under the active key: nothing to store.
    assert_eq!(
        ring.reencrypt(&moved.key_id, LABEL, &moved.sealed, b"user:1"),
        Ok(None)
    );
    // The old key can leave once nothing is stored under it: the new ring alone opens the moved value.
    let retired = SecretRing::new(key(2), Vec::new()).expect("ring");
    assert!(
        retired
            .decrypt(&moved.key_id, LABEL, &moved.sealed, b"user:1")
            .is_ok()
    );
    assert!(matches!(
        retired.reencrypt(&stored.key_id, LABEL, &stored.sealed, b"user:1"),
        Err(Error::UnknownKey(_))
    ));
}

#[test]
fn reencrypt_refuses_a_tampered_value_and_changes_nothing() {
    let ring = SecretRing::new(key(2), vec![key(1)]).expect("ring");
    let old = SecretRing::new(key(1), Vec::new()).expect("ring");
    let mut stored = old.encrypt(LABEL, b"seed", b"user:1");
    let last = stored.sealed.len() - 1;
    stored.sealed[last] ^= 1;
    assert_eq!(
        ring.reencrypt(&stored.key_id, LABEL, &stored.sealed, b"user:1"),
        Err(Error::Decrypt)
    );
}

#[test]
fn the_same_key_twice_is_refused() {
    let err = SecretRing::new(key(1), vec![key(1)]).expect_err("refused");
    assert!(matches!(err, Error::Key(_)));
}

#[test]
fn debug_shows_ids_and_never_key_bytes() {
    let ring = SecretRing::new(key(2), vec![key(1)]).expect("ring");
    let shown = format!("{ring:?}");
    assert!(shown.contains(key(2).id()) && shown.contains(key(1).id()));
    assert!(!shown.contains(&key(2).to_hex()) && !shown.contains(&key(1).to_hex()));
}

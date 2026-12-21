//! The staging stores: the writes a ceremony makes, recorded for an app to apply to its database. A whole
//! ceremony through them is in `tests/webauthn.rs`.
#![cfg(feature = "webauthn")]
#![expect(
    clippy::unwrap_used,
    reason = "a failing test should panic with its cause"
)]

use auth::webauthn::{
    CeremonyStaging, CeremonyStore, Credential, CredentialStaging, CredentialStore, UserHandle,
};
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn credential(user: &UserHandle, id: u8) -> Credential {
    Credential {
        id: vec![id],
        user: user.clone(),
        label: "key".to_owned(),
        transports: 0,
        public_key: vec![1],
        state: vec![10],
        created_at: now(),
        last_used_at: None,
        discoverable: false,
        rp_id: "example.com".to_owned(),
    }
}

#[test]
fn loaded_rows_are_not_writes() {
    let user = UserHandle::generate();
    let credentials = CredentialStaging::new(vec![credential(&user, 1)]);
    let ceremonies = CeremonyStaging::new([([1; 16], vec![2])]);
    assert_eq!(credentials.inserted(), []);
    assert_eq!(credentials.updated(), []);
    assert_eq!(credentials.removed(), Vec::<Vec<u8>>::new());
    assert_eq!(ceremonies.added(), []);
    assert_eq!(ceremonies.taken(), Vec::<[u8; 16]>::new());
}

#[test]
fn list_and_find_see_the_owner_and_the_id() {
    let (user, other) = (UserHandle::generate(), UserHandle::generate());
    let credentials = CredentialStaging::new(vec![credential(&user, 1), credential(&other, 2)]);
    assert_eq!(credentials.list(&user).unwrap(), [credential(&user, 1)]);
    assert_eq!(credentials.find(&[2]).unwrap(), Some(credential(&other, 2)));
    assert_eq!(credentials.find(&[3]).unwrap(), None);
}

#[test]
fn a_taken_id_is_not_inserted_whoever_owns_it() {
    let (user, other) = (UserHandle::generate(), UserHandle::generate());
    let mut credentials = CredentialStaging::new(vec![credential(&user, 1)]);
    assert!(!credentials.insert(&credential(&other, 1)).unwrap());
    assert_eq!(credentials.inserted(), []);
    assert!(credentials.insert(&credential(&other, 2)).unwrap());
    assert!(!credentials.insert(&credential(&user, 2)).unwrap());
    assert_eq!(credentials.inserted(), [credential(&other, 2)]);
}

#[test]
fn a_state_moves_only_from_the_value_read() {
    let user = UserHandle::generate();
    let mut credentials = CredentialStaging::new(vec![credential(&user, 1)]);
    assert!(!credentials.update_state(&[1], &[9], &[11], now()).unwrap());
    assert!(!credentials.update_state(&[2], &[10], &[11], now()).unwrap());
    assert_eq!(credentials.updated(), []);

    assert!(credentials.update_state(&[1], &[10], &[11], now()).unwrap());
    // The second of two parallel sign-ins read the old state.
    assert!(!credentials.update_state(&[1], &[10], &[12], now()).unwrap());

    let [update] = credentials.updated() else {
        panic!("one update, got {:?}", credentials.updated());
    };
    assert_eq!(update.id, [1]);
    assert_eq!(update.previous, [10]);
    assert_eq!(update.state, [11]);
    assert_eq!(update.last_used_at, now());
    let found = credentials.find(&[1]).unwrap().unwrap();
    assert_eq!(found.state, [11]);
    assert_eq!(found.last_used_at, Some(now()));
}

#[test]
fn only_the_owner_removes_a_credential() {
    let (user, other) = (UserHandle::generate(), UserHandle::generate());
    let mut credentials = CredentialStaging::new(vec![credential(&user, 1)]);
    assert!(!credentials.remove(&other, &[1]).unwrap());
    assert!(!credentials.remove(&user, &[2]).unwrap());
    assert_eq!(credentials.removed(), Vec::<Vec<u8>>::new());
    assert!(credentials.remove(&user, &[1]).unwrap());
    assert!(!credentials.remove(&user, &[1]).unwrap());
    assert_eq!(credentials.removed(), [vec![1]]);
}

#[test]
fn a_ceremony_is_taken_once_and_recorded_once() {
    let mut ceremonies = CeremonyStaging::new([([1; 16], vec![2])]);
    assert_eq!(ceremonies.take(&[9; 16]).unwrap(), None);
    assert_eq!(ceremonies.taken(), Vec::<[u8; 16]>::new());
    assert_eq!(ceremonies.take(&[1; 16]).unwrap(), Some(vec![2]));
    assert_eq!(ceremonies.take(&[1; 16]).unwrap(), None);
    assert_eq!(ceremonies.taken(), [[1; 16]]);
}

#[test]
fn a_put_ceremony_is_recorded_and_can_be_taken() {
    let mut ceremonies = CeremonyStaging::default();
    ceremonies.put([3; 16], vec![4], now()).unwrap();
    let [added] = ceremonies.added() else {
        panic!("one ceremony, got {:?}", ceremonies.added());
    };
    assert_eq!(added.key, [3; 16]);
    assert_eq!(added.state, [4]);
    assert_eq!(added.expires, now());
    assert_eq!(ceremonies.take(&[3; 16]).unwrap(), Some(vec![4]));
}

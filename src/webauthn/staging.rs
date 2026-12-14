//! [`CredentialStore`] and [`CeremonyStore`] for an app whose database calls are `async`: a ceremony runs on an
//! in-memory copy of the user's rows, which records what it wrote, and the app applies those writes itself.

use std::collections::HashMap;
use std::convert::Infallible;

use time::OffsetDateTime;

use super::{CeremonyStore, Credential, CredentialStore, UserHandle};

/// A move of a credential's login state, to apply as a compare-and-set.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StateUpdate {
    /// The credential.
    pub id: Vec<u8>,
    /// The state the ceremony read: change the row only while it still holds this.
    pub previous: Vec<u8>,
    /// The new state.
    pub state: Vec<u8>,
    /// The new `last_used_at`.
    pub last_used_at: OffsetDateTime,
}

/// One user's credentials in memory, recording what the ceremony wrote.
///
/// Build it from the rows loaded in a transaction, run one ceremony on it, then apply [`Self::inserted`],
/// [`Self::updated`] and [`Self::removed`] **in the same transaction**, with the guards the
/// [`CredentialStore`] methods ask for: an id is inserted only if no user has it, and a state moves only from
/// [`StateUpdate::previous`]. A guard that does not hold at the database fails the whole request (roll back):
/// a parallel request got there first. The `bool` this store answered only speaks for the copy.
///
/// It holds the rows it was built from and nothing else, so [`CredentialStore::find`] does not see other
/// users' credentials and it does not serve passwordless sign-in.
#[derive(Debug, Default)]
pub struct CredentialStaging {
    credentials: Vec<Credential>,
    inserted: Vec<Credential>,
    updated: Vec<StateUpdate>,
    removed: Vec<Vec<u8>>,
}

impl CredentialStaging {
    /// A copy of the user's stored credentials, oldest first.
    #[must_use]
    pub fn new(credentials: Vec<Credential>) -> Self {
        Self {
            credentials,
            ..Self::default()
        }
    }

    /// New credentials to save.
    #[must_use]
    pub fn inserted(&self) -> &[Credential] {
        &self.inserted
    }

    /// State moves to save, in the order they were made.
    #[must_use]
    pub fn updated(&self) -> &[StateUpdate] {
        &self.updated
    }

    /// Ids of the credentials to delete.
    #[must_use]
    pub fn removed(&self) -> &[Vec<u8>] {
        &self.removed
    }
}

impl CredentialStore for CredentialStaging {
    type Error = Infallible;

    fn list(&self, user: &UserHandle) -> Result<Vec<Credential>, Infallible> {
        Ok(self
            .credentials
            .iter()
            .filter(|c| c.user == *user)
            .cloned()
            .collect())
    }

    fn find(&self, id: &[u8]) -> Result<Option<Credential>, Infallible> {
        Ok(self.credentials.iter().find(|c| c.id == id).cloned())
    }

    fn insert(&mut self, credential: &Credential) -> Result<bool, Infallible> {
        if self.credentials.iter().any(|c| c.id == credential.id) {
            return Ok(false);
        }
        self.credentials.push(credential.clone());
        self.inserted.push(credential.clone());
        Ok(true)
    }

    fn update_state(
        &mut self,
        id: &[u8],
        previous: &[u8],
        state: &[u8],
        last_used_at: OffsetDateTime,
    ) -> Result<bool, Infallible> {
        let Some(found) = self
            .credentials
            .iter_mut()
            .find(|c| c.id == id && c.state == previous)
        else {
            return Ok(false);
        };
        state.clone_into(&mut found.state);
        found.last_used_at = Some(last_used_at);
        self.updated.push(StateUpdate {
            id: id.to_vec(),
            previous: previous.to_vec(),
            state: state.to_vec(),
            last_used_at,
        });
        Ok(true)
    }

    fn remove(&mut self, user: &UserHandle, id: &[u8]) -> Result<bool, Infallible> {
        let before = self.credentials.len();
        self.credentials
            .retain(|c| !(c.user == *user && c.id == id));
        let removed = self.credentials.len() < before;
        if removed {
            self.removed.push(id.to_vec());
        }
        Ok(removed)
    }
}

/// A ceremony the library started, to save until it is taken or `expires`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NewCeremony {
    /// Its key.
    pub key: [u8; 16],
    /// Opaque state.
    pub state: Vec<u8>,
    /// When the app may drop it.
    pub expires: OffsetDateTime,
}

/// The pending ceremonies in memory, recording what the ceremony wrote.
///
/// Build it from the unexpired rows loaded in a transaction, run one ceremony on it, then apply
/// [`Self::added`] and after it [`Self::taken`] **in the same transaction**. Each taken key must delete
/// exactly one unexpired row (`DELETE ... RETURNING`); if it deletes none, fail the whole request (roll back):
/// a parallel request already used the ceremony.
///
/// Apply the writes and commit **also when the ceremony returned an error**, then look at the result. A ceremony
/// is taken before it is verified: an app that rolls back on `Err` keeps the row, and the same challenge can be
/// answered again until it expires.
#[derive(Debug, Default)]
pub struct CeremonyStaging {
    pending: HashMap<[u8; 16], Vec<u8>>,
    added: Vec<NewCeremony>,
    taken: Vec<[u8; 16]>,
}

impl CeremonyStaging {
    /// A copy of the pending ceremonies: `(key, state)`.
    #[must_use]
    pub fn new(pending: impl IntoIterator<Item = ([u8; 16], Vec<u8>)>) -> Self {
        Self {
            pending: pending.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Ceremonies to save.
    #[must_use]
    pub fn added(&self) -> &[NewCeremony] {
        &self.added
    }

    /// Keys of the ceremonies to delete.
    #[must_use]
    pub fn taken(&self) -> &[[u8; 16]] {
        &self.taken
    }
}

impl CeremonyStore for CeremonyStaging {
    type Error = Infallible;

    fn put(
        &mut self,
        key: [u8; 16],
        state: Vec<u8>,
        expires: OffsetDateTime,
    ) -> Result<(), Infallible> {
        self.pending.insert(key, state.clone());
        self.added.push(NewCeremony {
            key,
            state,
            expires,
        });
        Ok(())
    }

    fn take(&mut self, key: &[u8; 16]) -> Result<Option<Vec<u8>>, Infallible> {
        let state = self.pending.remove(key);
        if state.is_some() {
            self.taken.push(*key);
        }
        Ok(state)
    }
}

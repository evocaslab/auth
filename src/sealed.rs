//! Files at rest: each item sealed under a random data key of its own, which is kept wrapped under a subkey of the
//! app's master [`Key`] (envelope encryption). [`secret`](crate::secret) is for small secrets under one long-lived
//! subkey; use this module for uploaded files and other larger content.
//!
//! The app stores the three parts of [`Sealed`] and gives the same `label` and [`Context`] to [`open`]. The
//! context names the row (for example owner and item id), so a row moved or copied elsewhere does not open, and the
//! wrapped key and the content cannot take each other's place. Rotating the master key needs only the small
//! `wrapped_key` to be wrapped again; the content stays.
//!
//! Both parts are XChaCha20-Poly1305 in the layout `nonce (24 bytes) || ciphertext || tag (16 bytes)`. The
//! authenticated data is the context's ids joined by `|`, then `|key` for the wrapped key and `|content` for the
//! content. The whole item is sealed in memory in one piece: the app limits its size and the number of transfers at
//! a time. Deleting a row does not remove it from backups, which the master key still opens.
//!
//! Wrong key, wrong label, wrong context, tampering and truncation all give the same [`Error::Decrypt`].
//!
//! # Example
//!
//! ```
//! use auth::sealed::{Context, open, seal};
//! use auth::secret::Key;
//!
//! let master = Key::generate(); // an app loads its own, e.g. with `Key::from_file`
//! let context = Context::new(&["app:file:v1", "account-1", "file-2"])?;
//! let sealed = seal(&master, "app:file-key:v1", &context, b"file bytes");
//! let plain = open(&master, "app:file-key:v1", &context, &sealed)?;
//! assert_eq!(plain.as_slice(), b"file bytes");
//! # Ok::<(), auth::Error>(())
//! ```

use zeroize::Zeroizing;

use crate::random::bytes as random_bytes;
use crate::secret::{self, KEY_LEN, Key};
use crate::{Error, Result};

const SEPARATOR: &str = "|";

/// The ids one sealed item is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context(String);

impl Context {
    /// Build a context from the ids that place an item, in a fixed order. Start with a versioned name of the app
    /// and the use (`"app:file:v1"`), then the ids of the row. Changing the ids or their order later means the
    /// stored items no longer open.
    ///
    /// # Errors
    /// [`Error::Context`] when there is no id, an id is empty, or an id holds `|` (the separator, so two different
    /// lists never give the same bytes).
    pub fn new(ids: &[&str]) -> Result<Self> {
        if ids.is_empty() {
            return Err(Error::Context("no id"));
        }
        if ids.iter().any(|id| id.is_empty()) {
            return Err(Error::Context("an id is empty"));
        }
        if ids.iter().any(|id| id.contains(SEPARATOR)) {
            return Err(Error::Context("an id holds the separator `|`"));
        }
        Ok(Self(ids.join(SEPARATOR)))
    }

    /// The authenticated data of one part of the item.
    fn aad(&self, part: &str) -> Vec<u8> {
        [self.0.as_str(), part].join(SEPARATOR).into_bytes()
    }
}

/// A sealed item: what the app stores. None of the parts is secret without the master key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// [`Key::id`] of the master key that wrapped the data key, to find rows to wrap again after a rotation.
    pub key_id: String,
    /// The item's data key, encrypted under the master key's subkey for the label.
    pub wrapped_key: Vec<u8>,
    /// The content, encrypted under the data key.
    pub content: Vec<u8>,
}

/// Seal `plaintext` under a new random data key. `label` names the subkey that wraps data keys, as in
/// [`Key::subkey`], for example `"app:file-key:v1"`.
///
/// # Panics
/// The OS random source is unavailable. The cipher itself fails only on input near its 256 GiB limit.
#[must_use]
pub fn seal(master: &Key, label: &str, context: &Context, plaintext: &[u8]) -> Sealed {
    let data_key = Zeroizing::new(random_bytes::<KEY_LEN>());
    Sealed {
        key_id: master.id().to_owned(),
        wrapped_key: master.encrypt(label, data_key.as_slice(), &context.aad("key")),
        content: secret::encrypt_with(&data_key, plaintext, &context.aad("content")),
    }
}

/// Open what [`seal`] made, with the same `label` and `context`. The plaintext is zeroized on drop.
///
/// # Errors
/// [`Error::Decrypt`] when a part is too short or tampered, or was made with another key, label or context.
pub fn open(
    master: &Key,
    label: &str,
    context: &Context,
    sealed: &Sealed,
) -> Result<Zeroizing<Vec<u8>>> {
    let unwrapped =
        Zeroizing::new(master.decrypt(label, &sealed.wrapped_key, &context.aad("key"))?);
    let data_key: &[u8; KEY_LEN] = unwrapped
        .as_slice()
        .try_into()
        .map_err(|_| Error::Decrypt)?;
    secret::decrypt_with(data_key, &sealed.content, &context.aad("content")).map(Zeroizing::new)
}

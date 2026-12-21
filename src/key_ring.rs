//! Envelope encryption with a ring of key-encryption keys: a data key per record, wrapped by the newest key of a
//! ring that can be rotated, XChaCha20-Poly1305 with a random nonce per value, and a length-prefixed framing for
//! the associated data.
//!
//! [`sealed`](crate::sealed) covers one master [`Key`](crate::secret::Key) and a finished
//! `seal` / `open` pair; use this module when the app owns the record layout, keeps one data key for several values,
//! or holds several keys at once so that old records open until they are wrapped again. The keys here wrap data keys
//! directly: give each purpose a ring of its own.
//!
//! The ring file is hex keys, one per line, newest first; blank lines and `#` comments are skipped. It must not be
//! readable or writable by group or others. The app picks the path: this module reads no environment variable.
//!
//! A wrapped data key is `nonce (24 bytes) || ciphertext || tag (16 bytes)`; a value is the same, with the nonce
//! returned apart. The associated data is the app's label, a zero byte, then each part behind its length (32 bits,
//! big-endian).
//!
//! # Example
//!
//! ```
//! use auth::key_ring::{self, KeyRing};
//!
//! let ring = KeyRing::generate(); // an app loads its own with `KeyRing::load`
//! let wrap_aad = key_ring::associated_data(b"app:dek-wrap:v1", &[b"record-1"]);
//! let value_aad = key_ring::associated_data(b"app:value:v1", &[b"record-1", b"name"]);
//!
//! let data_key = auth::random::bytes();
//! let wrapped = ring.newest().wrap(&data_key, &wrap_aad);
//! let (nonce, ciphertext) = key_ring::encrypt(&data_key, b"value", &value_aad);
//!
//! let opened = ring.newest().unwrap_data_key(&wrapped, &wrap_aad).ok_or("not this key")?;
//! let plain = key_ring::decrypt(&opened, &nonce, &ciphertext, &value_aad).ok_or("changed or moved")?;
//! assert_eq!(plain.as_slice(), b"value");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::random::{bytes as random_bytes, hex};
use crate::secret::{self, KEY_LEN, NONCE_LEN, OVERHEAD};

/// Length of a wrapped data key: nonce, key and tag.
pub const WRAPPED_LEN: usize = OVERHEAD + KEY_LEN;

/// Why a ring could not be built or loaded. No variant and no message carries key material or a line of the file;
/// the app adds the path.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The file could not be read.
    Io(io::Error),
    /// The file is readable or writable by group or others; the value is its mode.
    OpenMode(u32),
    /// This line (counted from 1) is not 64 hex characters.
    Line(usize),
    /// There is no key.
    Empty,
    /// The key with this id is listed twice.
    Duplicate(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(source) => write!(f, "cannot read the key ring: {source}"),
            Self::OpenMode(mode) => {
                write!(f, "mode {mode:04o} is readable by others; run `chmod 600`")
            }
            Self::Line(line) => write!(f, "line {line}: expected 64 hex characters"),
            Self::Empty => f.write_str("no key"),
            Self::Duplicate(id) => write!(f, "key {id} is listed twice"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(source) => Some(source),
            _ => None,
        }
    }
}

/// One key-encryption key and its id (the first 8 hex characters of its SHA-256). Zeroized on drop; `Debug` shows
/// the id only.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RingKey {
    key: [u8; KEY_LEN],
    #[zeroize(skip)]
    id: String,
}

impl fmt::Debug for RingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl RingKey {
    /// Wrap raw key bytes.
    #[must_use]
    pub fn from_bytes(key: [u8; KEY_LEN]) -> Self {
        let id = hex(&Sha256::digest(key)[..4]);
        Self { key, id }
    }

    /// The id to store beside what this key wrapped.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The data key wrapped under this key, bound to `aad`: `nonce || ciphertext || tag`, [`WRAPPED_LEN`] bytes.
    ///
    /// # Panics
    /// The OS random source is unavailable. The cipher itself fails only on input near its 256 GiB limit.
    #[must_use]
    pub fn wrap(&self, data_key: &[u8; KEY_LEN], aad: &[u8]) -> Vec<u8> {
        secret::encrypt_with(&self.key, data_key, aad)
    }

    /// The data key out of `wrapped`; `None` when it was not wrapped by this key with this `aad`, or was changed.
    #[must_use]
    pub fn unwrap_data_key(&self, wrapped: &[u8], aad: &[u8]) -> Option<Zeroizing<[u8; KEY_LEN]>> {
        if wrapped.len() != WRAPPED_LEN {
            return None;
        }
        let (nonce, body) = wrapped.split_at(NONCE_LEN);
        let raw = decrypt(&self.key, nonce, body, aad)?;
        if raw.len() != KEY_LEN {
            return None;
        }
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        key.copy_from_slice(&raw);
        Some(key)
    }
}

/// The key-encryption keys, newest first (never empty). The newest wraps new data keys; the older ones still open
/// what a rotation has not reached. `Debug` shows the ids only.
#[derive(Clone)]
pub struct KeyRing(Vec<RingKey>);

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRing")
            .field("ids", &self.ids())
            .finish_non_exhaustive()
    }
}

impl KeyRing {
    /// A ring from raw keys, newest first.
    ///
    /// # Errors
    /// [`Error::Empty`] or [`Error::Duplicate`].
    pub fn from_keys(mut raw: Vec<[u8; KEY_LEN]>) -> Result<Self, Error> {
        let keys: Vec<RingKey> = raw.iter().map(|k| RingKey::from_bytes(*k)).collect();
        raw.zeroize();
        if keys.is_empty() {
            return Err(Error::Empty);
        }
        for (i, key) in keys.iter().enumerate() {
            if keys[..i].iter().any(|k| k.id == key.id) {
                return Err(Error::Duplicate(key.id.clone()));
            }
        }
        Ok(Self(keys))
    }

    /// A ring of one fresh random key.
    ///
    /// # Panics
    /// The OS random source is unavailable.
    #[must_use]
    pub fn generate() -> Self {
        Self(vec![RingKey::from_bytes(random_bytes())])
    }

    /// Parse the ring file format.
    ///
    /// # Errors
    /// [`Error::Line`] for a line that is not a key (it names the line, never its content), [`Error::Empty`] or
    /// [`Error::Duplicate`].
    pub fn parse(text: &str) -> Result<Self, Error> {
        // Sized up front, so no grown copy of a key is left behind.
        let mut keys = Vec::with_capacity(text.lines().count());
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut key = [0_u8; KEY_LEN];
            if !decode_key(line, &mut key) {
                // The bytes before the bad character are already decoded.
                key.zeroize();
                keys.zeroize();
                return Err(Error::Line(n + 1));
            }
            keys.push(key);
            key.zeroize();
        }
        Self::from_keys(keys)
    }

    /// Read a ring file, refused when group or others can read or write it.
    ///
    /// # Errors
    /// [`Error::Io`], [`Error::OpenMode`], or what [`KeyRing::parse`] refuses.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = secret::read_private(path)
            .map_err(Error::Io)?
            .map_err(Error::OpenMode)?;
        Self::parse(&text)
    }

    /// The key that wraps new data keys.
    #[must_use]
    pub fn newest(&self) -> &RingKey {
        // `from_keys` and `generate` never make an empty ring.
        &self.0[0]
    }

    /// The key with this id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&RingKey> {
        self.0.iter().find(|k| k.id == id)
    }

    /// Every key id, newest first.
    #[must_use]
    pub fn ids(&self) -> Vec<&str> {
        self.0.iter().map(|k| k.id.as_str()).collect()
    }

    /// The ring file's text, newest first; zeroized when dropped. It is the keys themselves: handle it as the
    /// secret it is.
    #[must_use]
    pub fn to_file_text(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(self.0.len() * (KEY_LEN * 2 + 1)));
        for key in &self.0 {
            let line = Zeroizing::new(hex(&key.key));
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

/// Encrypt `plaintext` under `key` with a fresh random nonce, bound to `aad`: the nonce and `ciphertext || tag`.
///
/// # Panics
/// The OS random source is unavailable. The cipher itself fails only on input near its 256 GiB limit.
#[must_use]
pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> ([u8; NONCE_LEN], Vec<u8>) {
    secret::encrypt_parts(key, plaintext, aad)
}

/// The plaintext, zeroized when dropped; `None` for another key, another `aad`, a wrong nonce or changed bytes.
#[must_use]
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    secret::decrypt_parts(key, nonce, ciphertext, aad).map(Zeroizing::new)
}

/// The domain `label` and each part length-prefixed: no two different lists of parts give the same bytes. The label
/// must not hold a zero byte.
#[must_use]
pub fn associated_data(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(label);
    out.push(0);
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// A file holding keys, read into a buffer zeroized when dropped. It does not check the mode: [`KeyRing::load`]
/// does.
///
/// # Errors
/// The file cannot be read.
pub fn read_file(path: &Path) -> io::Result<Zeroizing<String>> {
    fs::read_to_string(path).map(Zeroizing::new)
}

/// Write `text` as a new mode 0600 file (missing parents 0700): staged beside `path`, then linked into place, so a
/// reader never sees half a key and an existing file is never replaced. `false` when `path` exists already.
///
/// # Errors
/// The directory or the file cannot be written.
///
/// # Panics
/// The OS random source is unavailable.
pub fn create_file(path: &Path, text: &str) -> io::Result<bool> {
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        dirs.mode(0o700);
        options.mode(0o600);
    }
    if let Some(dir) = path.parent() {
        dirs.create(dir)?;
    }
    let mut name = path.as_os_str().to_owned();
    // Random, so two calls for one path (threads or processes) never share a staged file.
    name.push(format!(".new-{}", hex(&random_bytes::<8>())));
    let staged = PathBuf::from(name);
    let linked = options.open(&staged).and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::hard_link(&staged, path)
    });
    let removed = fs::remove_file(&staged);
    match linked {
        Ok(()) => removed.map(|()| true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.exists() => Ok(false),
        Err(e) => Err(e),
    }
}

/// 64 hex characters of either case into `key`; `false` leaves a partly filled `key` for the caller to wipe.
fn decode_key(line: &str, key: &mut [u8; KEY_LEN]) -> bool {
    const fn nibble(digit: u8) -> Option<u8> {
        match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            b'A'..=b'F' => Some(digit - b'A' + 10),
            _ => None,
        }
    }
    if line.len() != KEY_LEN * 2 {
        return false;
    }
    for (byte, pair) in key.iter_mut().zip(line.as_bytes().as_chunks::<2>().0) {
        let (Some(high), Some(low)) = (nibble(pair[0]), nibble(pair[1])) else {
            return false;
        };
        *byte = high << 4 | low;
    }
    true
}

#[cfg(test)]
mod tests {
    use zeroize::{Zeroize as _, ZeroizeOnDrop};

    use super::{KEY_LEN, RingKey};

    /// Law: key material is zeroized on drop.
    #[test]
    fn keys_are_zeroized_on_drop() {
        fn zeroized_on_drop<T: ZeroizeOnDrop>() {}
        zeroized_on_drop::<RingKey>();
        let mut key = RingKey::from_bytes([9_u8; KEY_LEN]);
        key.zeroize();
        assert_eq!(key.key, [0_u8; KEY_LEN]);
    }
}

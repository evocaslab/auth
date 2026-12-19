//! Secrets at rest: small secrets (a TOTP seed, a recovery key) encrypted with XChaCha20-Poly1305 under a subkey
//! of one master [`Key`].
//!
//! The master key is 32 bytes that the caller loads ([`Key::from_bytes`], [`Key::from_hex`], [`Key::from_file`]);
//! this crate reads no environment variable and picks no path. Every purpose gets its own subkey,
//! `HMAC-SHA-256(master, label)`, so a key for the TOTP seeds is never the key for the recovery digests
//! ([`Key::subkey`] hands out the raw bytes for HMAC use, e.g. [`crate::recovery::digest`]). The `aad` binds a
//! ciphertext to its row (`"user:42"`): moved to another row, it fails to decrypt.
//!
//! Sealed layout: `nonce (24 bytes) || ciphertext || tag (16 bytes)`; the nonce is random per call (192 bits, so
//! random nonces are safe). Store the key [`Key::id`] beside the ciphertext to know which key made it when keys
//! are rotated. Keep the key apart from database backups.
//!
//! Wrong key, wrong label, wrong `aad`, tampering and truncation all give the same [`Error::Decrypt`].

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::Path;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hmac::hmac;
use crate::random::{bytes as random_bytes, hex};
use crate::{Error, Result};

/// Length of a key and of a subkey in bytes.
pub const KEY_LEN: usize = 32;
/// Length of the nonce in front of a sealed secret.
pub const NONCE_LEN: usize = 24;
/// Bytes a sealed secret adds to the plaintext: nonce plus tag.
pub const OVERHEAD: usize = NONCE_LEN + 16;

/// The master key. Zeroized on drop; `Debug` shows only the [`id`](Key::id).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key {
    bytes: [u8; KEY_LEN],
    #[zeroize(skip)]
    id: String,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A 32-byte key for one purpose, derived from a [`Key`]. Zeroized on drop; `Debug` hides the bytes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Subkey([u8; KEY_LEN]);

impl Subkey {
    /// The raw bytes, e.g. as the HMAC key of [`crate::recovery::digest`].
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for Subkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Subkey(..)")
    }
}

impl Key {
    /// Wrap raw key bytes (from a secret store or the environment, read by the caller).
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let id = hex(&Sha256::digest(bytes)[..4]);
        Self { bytes, id }
    }

    /// A fresh random key.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_bytes(random_bytes())
    }

    /// Parse 64 hex characters (surrounding whitespace allowed).
    ///
    /// # Errors
    /// [`Error::Key`] when the text is not 64 hex characters.
    pub fn from_hex(text: &str) -> Result<Self> {
        let text = text.trim();
        let bad = || Error::Key("expected 64 hex characters (a 32-byte key)".to_owned());
        if text.len() != KEY_LEN * 2 || !text.is_ascii() {
            return Err(bad());
        }
        let mut bytes = [0_u8; KEY_LEN];
        for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let pair = std::str::from_utf8(pair).map_err(|_| bad())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
        }
        let key = Self::from_bytes(bytes);
        bytes.zeroize();
        Ok(key)
    }

    /// The key as 64 hex characters, to store it. Handle the result as the secret it is.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex(&self.bytes)
    }

    /// Load a key from a file of 64 hex characters. On unix the file must not be readable or writable by group or
    /// others (mode `0600`).
    ///
    /// # Errors
    /// [`Error::Key`] when the file cannot be read, is too open, or holds no valid key.
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = read_private(path)
            .map_err(|source| file_error(path, &source.to_string()))?
            .map_err(|mode| {
                file_error(
                    path,
                    &format!("mode {mode:04o} is open to others; run `chmod 600`"),
                )
            })?;
        Self::from_hex(&text).map_err(|_| file_error(path, "expected 64 hex characters"))
    }

    /// Create `path` (mode `0600`, never overwriting) holding a fresh random key, and return it. The parent
    /// directory must exist.
    ///
    /// # Errors
    /// [`Error::Key`] when the file exists or cannot be written.
    pub fn create_file(path: &Path) -> Result<Self> {
        let io = |source: std::io::Error| file_error(path, &source.to_string());
        let key = Self::generate();
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(io)?;
        let mut text = format!("{}\n", key.to_hex());
        let written = file.write_all(text.as_bytes());
        text.zeroize();
        written.map_err(io)?;
        file.sync_all().map_err(io)?;
        Ok(key)
    }

    /// Short id of this key (first 8 hex characters of its SHA-256): store it with each ciphertext.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The subkey for one purpose: `HMAC-SHA-256(master, label)`. Use a versioned label naming the app and the
    /// use, e.g. `"my-app:totp-secret:v1"`.
    #[must_use]
    pub fn subkey(&self, label: &str) -> Subkey {
        let mut sub = hmac::<Sha256>(&self.bytes, label.as_bytes());
        // Built in place from the MAC, so no second array holds the subkey; SHA-256 gives exactly `KEY_LEN` bytes.
        let out = Subkey(std::array::from_fn(|i| sub[i]));
        sub.zeroize();
        out
    }

    /// Encrypt `plaintext` under the subkey for `label`, bound to `aad`. Returns `nonce || ciphertext || tag`.
    ///
    /// # Panics
    /// Never for a secret: the cipher fails only on input near its 256 GiB limit.
    #[must_use]
    pub fn encrypt(&self, label: &str, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        encrypt_with(self.subkey(label).as_bytes(), plaintext, aad)
    }

    /// Decrypt what [`Key::encrypt`] produced, with the same `label` and `aad`.
    ///
    /// # Errors
    /// [`Error::Decrypt`] when the data is too short or tampered, or was made with another key, label or `aad`.
    pub fn decrypt(&self, label: &str, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        decrypt_with(self.subkey(label).as_bytes(), sealed, aad)
    }
}

/// `nonce || ciphertext || tag` under a raw 32-byte key, with a random nonce.
pub(crate) fn encrypt_with(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let (nonce, sealed) = encrypt_parts(key, plaintext, aad);
    let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    out
}

/// The random nonce and `ciphertext || tag`, for a layout that keeps them apart.
#[expect(
    clippy::expect_used,
    reason = "the AEAD fails only on oversized input, never for a secret"
)]
pub(crate) fn encrypt_parts(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> ([u8; NONCE_LEN], Vec<u8>) {
    let nonce_bytes: [u8; NONCE_LEN] = random_bytes();
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 cannot fail for in-memory input");
    (nonce_bytes, sealed)
}

/// Open what [`encrypt_with`] made.
pub(crate) fn decrypt_with(key: &[u8; KEY_LEN], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < OVERHEAD {
        return Err(Error::Decrypt);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    decrypt_parts(key, nonce, body, aad).ok_or(Error::Decrypt)
}

/// Open what [`encrypt_parts`] made; `None` for any mismatch, also a nonce of another length.
pub(crate) fn decrypt_parts(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    body: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let nonce = XNonce::try_from(nonce).ok()?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(&nonce, Payload { msg: body, aad })
        .ok()
}

fn file_error(path: &Path, why: &str) -> Error {
    Error::Key(format!("{}: {why}", path.display()))
}

/// The text of a private file, or its mode when group or others can read or write it. The path is opened once: the
/// mode and the text come from that handle, so a file swapped in afterwards is neither checked nor read.
pub(crate) fn read_private(
    path: &Path,
) -> std::io::Result<std::result::Result<Zeroizing<String>, u32>> {
    read_private_after(path, || ())
}

/// [`read_private`] with a step between the open and the check, for the test that swaps the path there.
fn read_private_after(
    path: &Path,
    opened: impl FnOnce(),
) -> std::io::Result<std::result::Result<Zeroizing<String>, u32>> {
    let mut file = fs::File::open(path)?;
    opened();
    if let Some(mode) = open_mode(&file)? {
        return Ok(Err(mode));
    }
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)?;
    Ok(Ok(text))
}

/// The file's mode when group or others can read or write it, else `None`.
#[cfg(unix)]
fn open_mode(file: &fs::File) -> std::io::Result<Option<u32>> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = file.metadata()?.permissions().mode() & 0o777;
    Ok((mode & 0o077 != 0).then_some(mode))
}

/// No mode bits to check off unix.
#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the unix check")]
fn open_mode(_file: &fs::File) -> std::io::Result<Option<u32>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{KEY_LEN, Key};
    use crate::random::hex;

    /// The path is swapped right after the open: the mode and the text must both be the opened file's.
    #[cfg(unix)]
    #[test]
    fn a_private_file_is_checked_and_read_through_one_handle() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let other = dir.path().join("other");
        let write = |to: &std::path::Path, text: &str, mode: u32| {
            std::fs::write(to, text).unwrap();
            std::fs::set_permissions(to, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let read_while_swapped = |opened_mode: u32| {
            write(&path, "opened", opened_mode);
            write(&other, "swapped in", 0o600);
            super::read_private_after(&path, || std::fs::rename(&other, &path).unwrap())
                .unwrap()
                .map(|text| text.to_string())
        };
        assert_eq!(read_while_swapped(0o644), Err(0o644));
        assert_eq!(read_while_swapped(0o600), Ok("opened".to_owned()));
    }

    /// Stored data depends on these bytes. The value is from OpenSSL's HMAC-SHA-256, not from this crate.
    #[test]
    fn subkey_is_hmac_sha256_of_the_label() {
        let sub = Key::from_bytes([0x0b; KEY_LEN]).subkey("app:test:v1");
        assert_eq!(
            hex(sub.as_bytes()),
            "98fc8b6f443d80535b257b97188cb1dfadd7becaf9af23643a755aaee82467e4"
        );
    }
}

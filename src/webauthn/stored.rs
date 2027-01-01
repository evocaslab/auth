//! The bytes of a [`super::Credential`] row: public key, login state and transport bits. No parser here panics:
//! a stored row is input.
//!
//! `public_key` starts with a tag byte that also tells the two encodings apart:
//!
//! | Tag | Written by | Key |
//! | --- | --- | --- |
//! | `0x00` | 0.6.0 and older | Ed25519, 32 bytes: **not supported any more** |
//! | `0x01`, `0x81` | 0.6.0, current | ES256: 32-byte `x`, then 1 if `y` is odd, else 0 |
//! | `0x02`, `0x82` | 0.6.0, current | ES384: 48-byte `x`, then the same parity byte |
//! | `0x03`, `0x83` | 0.6.0, current | RS256: `u16` LE length, modulus (big-endian), `u32` LE exponent; over 1024 bytes of modulus **not supported** |
//!
//! The old encoding (`webauthn_rp` 0.3.0) appends two extension fields, `credProtect` (0..=3) and
//! `hmac-secret` (0, or 1 and a bool); the current one ends with the key.
//!
//! `state` is 7 bytes in both: user verified (0/1), backup (0 not eligible, 1 eligible, 2 backed up),
//! signature counter (`u32` LE) and attachment (0 unknown, 1 platform, 2 cross-platform).

use p256::elliptic_curve::sec1::ToSec1Point as _;
use webauthn_rs_core::proto::{
    AttestationFormat, AttestationMetadata, AuthenticatorTransport, COSEAlgorithm, COSEEC2Key,
    COSEKey, COSEKeyType, COSERSAKey, Credential as CoreCredential, ECDSACurve, ParsedAttestation,
    ParsedAttestationData, RegisteredExtensions, UserVerificationPolicy,
};

use crate::{Error, Result};

/// Set in the tag of the current encoding, clear in the old one.
const CURRENT: u8 = 0x80;
const ED25519: u8 = 0;
const P256: u8 = 1;
const P384: u8 = 2;
const RSA: u8 = 3;
/// `credProtect` value "user verification required" in the old extension bytes.
const OLD_PROTECT_UV: u8 = 3;
/// RSA modulus length in bytes: 2048 to 16384 bits, as the old library stored it.
const RSA_MODULUS: std::ops::RangeInclusive<usize> = 256..=2048;
/// The longest modulus that can still verify: `rsa` refuses a key over 8192 bits.
const RSA_MODULUS_VERIFIABLE: usize = 1024;
/// Credential id length the old library accepted; still required.
pub(super) const CREDENTIAL_ID: std::ops::RangeInclusive<usize> = 16..=1023;

/// Transport names, in bit order (bit 0 first).
const TRANSPORTS: [&str; 6] = ["ble", "hybrid", "internal", "nfc", "smart-card", "usb"];

pub(super) fn corrupt() -> Error {
    Error::WebAuthn("stored credential is corrupt".to_owned())
}

/// A public key of an algorithm that can still sign in.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum PublicKey {
    P256 { x: [u8; 32], y_is_odd: bool },
    P384 { x: [u8; 48], y_is_odd: bool },
    Rsa { n: Vec<u8>, e: [u8; 3] },
}

/// A decoded `public_key` blob.
#[derive(Debug)]
pub(super) struct Stored {
    pub(super) key: PublicKey,
    /// The old encoding (it still carries extension bytes).
    pub(super) old: bool,
    /// An old row whose extensions are only valid with a user-verified registration.
    needs_verified_registration: bool,
}

/// Take `N` bytes off the front.
fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N]> {
    let (head, tail) = rest.split_first_chunk::<N>().ok_or_else(corrupt)?;
    *rest = tail;
    Ok(*head)
}

fn byte(rest: &mut &[u8]) -> Result<u8> {
    take::<1>(rest).map(|[b]| b)
}

fn boolean(rest: &mut &[u8]) -> Result<bool> {
    match byte(rest)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(corrupt()),
    }
}

fn rsa_key(n: &[u8], e: u32) -> Result<PublicKey> {
    let [high, e0, e1, e2] = e.to_be_bytes();
    let usable = RSA_MODULUS.contains(&n.len())
        && n.first() != Some(&0)
        && high == 0
        && e >= 3
        && e % 2 == 1;
    if !usable {
        return Err(corrupt());
    }
    Ok(PublicKey::Rsa {
        n: n.to_vec(),
        e: [e0, e1, e2],
    })
}

impl Stored {
    /// Parse a `public_key` blob of either encoding.
    ///
    /// [`Error::UnsupportedCredential`] for an Ed25519 row or an RSA modulus over 8192 bits,
    /// [`Error::WebAuthn`] for anything unreadable.
    pub(super) fn decode(blob: &[u8]) -> Result<Self> {
        let mut rest = blob;
        let tag = byte(&mut rest)?;
        let old = tag & CURRENT == 0;
        let key = match tag & !CURRENT {
            ED25519 if old => {
                let _ = take::<32>(&mut rest)?;
                None
            }
            P256 => Some(PublicKey::P256 {
                x: take(&mut rest)?,
                y_is_odd: boolean(&mut rest)?,
            }),
            P384 => Some(PublicKey::P384 {
                x: take(&mut rest)?,
                y_is_odd: boolean(&mut rest)?,
            }),
            RSA => {
                let len = usize::from(u16::from_le_bytes(take(&mut rest)?));
                let (n, tail) = rest.split_at_checked(len).ok_or_else(corrupt)?;
                rest = tail;
                let e = u32::from_le_bytes(take(&mut rest)?);
                Some(rsa_key(n, e)?)
            }
            _ => return Err(corrupt()),
        };
        let mut needs_verified_registration = false;
        if old {
            let protect = byte(&mut rest)?;
            if protect > OLD_PROTECT_UV {
                return Err(corrupt());
            }
            let hmac_secret = if boolean(&mut rest)? {
                boolean(&mut rest)?
            } else {
                false
            };
            needs_verified_registration = protect == OLD_PROTECT_UV || hmac_secret;
        }
        if !rest.is_empty() {
            return Err(corrupt());
        }
        let Some(key) = key else {
            return Err(Error::UnsupportedCredential);
        };
        match &key {
            PublicKey::P256 { .. } | PublicKey::P384 { .. } => {
                let _ = key.to_cose()?;
            }
            PublicKey::Rsa { n, .. } if n.len() > RSA_MODULUS_VERIFIABLE => {
                return Err(Error::UnsupportedCredential);
            }
            PublicKey::Rsa { .. } => {}
        }
        Ok(Self {
            key,
            old,
            needs_verified_registration,
        })
    }
}

impl PublicKey {
    /// The current encoding.
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::P256 { x, y_is_odd } => {
                out.push(CURRENT | P256);
                out.extend(x);
                out.push(u8::from(*y_is_odd));
            }
            Self::P384 { x, y_is_odd } => {
                out.push(CURRENT | P384);
                out.extend(x);
                out.push(u8::from(*y_is_odd));
            }
            Self::Rsa { n, e: [e0, e1, e2] } => {
                out.push(CURRENT | RSA);
                let len = u16::try_from(n.len()).map_err(|_| corrupt())?;
                out.extend(len.to_le_bytes());
                out.extend(n);
                out.extend(u32::from_be_bytes([0, *e0, *e1, *e2]).to_le_bytes());
            }
        }
        Ok(out)
    }

    /// The key `webauthn-rs-core` verified at registration.
    pub(super) fn from_cose(cose: &COSEKey) -> Result<Self> {
        let unsupported = || Error::WebAuthn("unsupported public key".to_owned());
        match (&cose.type_, &cose.key) {
            (COSEAlgorithm::ES256, COSEKeyType::EC_EC2(point))
                if point.curve == ECDSACurve::SECP256R1 =>
            {
                Ok(Self::P256 {
                    x: <[u8; 32]>::try_from(point.x.as_slice()).map_err(|_| unsupported())?,
                    y_is_odd: point.y.last().ok_or_else(unsupported)? & 1 == 1,
                })
            }
            (COSEAlgorithm::ES384, COSEKeyType::EC_EC2(point))
                if point.curve == ECDSACurve::SECP384R1 =>
            {
                Ok(Self::P384 {
                    x: <[u8; 48]>::try_from(point.x.as_slice()).map_err(|_| unsupported())?,
                    y_is_odd: point.y.last().ok_or_else(unsupported)? & 1 == 1,
                })
            }
            (COSEAlgorithm::RS256, COSEKeyType::RSA(rsa)) => {
                let [e0, e1, e2] = rsa.e;
                rsa_key(&rsa.n, u32::from_be_bytes([0, e0, e1, e2])).map_err(|_| unsupported())
            }
            _ => Err(unsupported()),
        }
    }

    /// The same key in the form `webauthn-rs-core` verifies with; recovers `y` of an elliptic point.
    fn to_cose(&self) -> Result<COSEKey> {
        /// SEC1 compressed point: 2 or 3 for the parity of `y`, then `x`.
        fn compressed(x: &[u8], y_is_odd: bool) -> Vec<u8> {
            let mut point = vec![2 | u8::from(y_is_odd)];
            point.extend(x);
            point
        }
        let (type_, key) = match self {
            Self::P256 { x, y_is_odd } => {
                let point = p256::PublicKey::from_sec1_bytes(&compressed(x, *y_is_odd))
                    .map_err(|_| corrupt())?
                    .to_sec1_point(false);
                let y = point.y().ok_or_else(corrupt)?.to_vec();
                let key = COSEEC2Key {
                    curve: ECDSACurve::SECP256R1,
                    x: x.to_vec(),
                    y,
                };
                (COSEAlgorithm::ES256, COSEKeyType::EC_EC2(key))
            }
            Self::P384 { x, y_is_odd } => {
                let point = p384::PublicKey::from_sec1_bytes(&compressed(x, *y_is_odd))
                    .map_err(|_| corrupt())?
                    .to_sec1_point(false);
                let y = point.y().ok_or_else(corrupt)?.to_vec();
                let key = COSEEC2Key {
                    curve: ECDSACurve::SECP384R1,
                    x: x.to_vec(),
                    y,
                };
                (COSEAlgorithm::ES384, COSEKeyType::EC_EC2(key))
            }
            Self::Rsa { n, e } => {
                let key = COSERSAKey {
                    n: n.clone(),
                    e: *e,
                };
                (COSEAlgorithm::RS256, COSEKeyType::RSA(key))
            }
        };
        Ok(COSEKey { type_, key })
    }
}

/// The 7-byte `state` blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct State {
    pub(super) user_verified: bool,
    pub(super) backup_eligible: bool,
    pub(super) backed_up: bool,
    pub(super) counter: u32,
    pub(super) attachment: u8,
}

impl State {
    pub(super) fn decode(blob: &[u8]) -> Result<Self> {
        let &[verified, backup, c0, c1, c2, c3, attachment] = blob else {
            return Err(corrupt());
        };
        if verified > 1 || backup > 2 || attachment > 2 {
            return Err(corrupt());
        }
        Ok(Self {
            user_verified: verified == 1,
            backup_eligible: backup != 0,
            backed_up: backup == 2,
            counter: u32::from_le_bytes([c0, c1, c2, c3]),
            attachment,
        })
    }

    pub(super) fn encode(self) -> Vec<u8> {
        let backup = match (self.backup_eligible, self.backed_up) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 2,
        };
        let mut out = vec![u8::from(self.user_verified), backup];
        out.extend(self.counter.to_le_bytes());
        out.push(self.attachment);
        out
    }
}

/// The bit of one transport name; unknown names have none.
pub(super) fn transport_bit(name: &str) -> u8 {
    TRANSPORTS
        .iter()
        .zip(0_u8..)
        .find(|(known, _)| **known == name)
        .map_or(0, |(_, bit)| 1 << bit)
}

/// The names in a stored transport bit set.
pub(super) fn transport_names(bits: u8) -> Result<Vec<&'static str>> {
    if bits >> TRANSPORTS.len() != 0 {
        return Err(corrupt());
    }
    Ok(TRANSPORTS
        .iter()
        .zip(0_u8..)
        .filter(|(_, bit)| bits & (1 << bit) != 0)
        .map(|(name, _)| *name)
        .collect())
}

/// Rebuild what `webauthn-rs-core` verifies an assertion against.
pub(super) fn core_credential(row: &super::Credential) -> Result<CoreCredential> {
    let stored = Stored::decode(&row.public_key)?;
    let state = State::decode(&row.state)?;
    if !CREDENTIAL_ID.contains(&row.id.len())
        || (stored.needs_verified_registration && !state.user_verified)
    {
        return Err(corrupt());
    }
    Ok(CoreCredential {
        cred_id: row.id.clone(),
        cred: stored.key.to_cose()?,
        counter: state.counter,
        transports: None::<Vec<AuthenticatorTransport>>,
        user_verified: state.user_verified,
        backup_eligible: state.backup_eligible,
        backup_state: state.backed_up,
        // A passkey must verify the user at every login; a second-factor key follows the request.
        registration_policy: if row.discoverable {
            UserVerificationPolicy::Required
        } else {
            UserVerificationPolicy::Discouraged_DO_NOT_USE
        },
        extensions: RegisteredExtensions::none(),
        attestation: ParsedAttestation {
            data: ParsedAttestationData::None,
            metadata: AttestationMetadata::None,
        },
        attestation_format: AttestationFormat::None,
    })
}

//! What kind of authenticator a stored row is, for the app's list of keys. Display only: nothing here decides
//! whether a registration or a sign-in is accepted. Attestation is `none`, so the authenticator's answer is not
//! proven and must never drive a policy.

use std::fmt::{self, Display};

use serde_cbor_2::Value as Cbor;
use webauthn_rs_core::internals::AuthenticatorData;
use webauthn_rs_core::proto::Registration;

use super::{Credential, stored};

/// The bundled, versioned list of model names; its header cites the source and the licence (MPL-2.0).
const MODELS: &str = include_str!("aaguid.txt");

/// The model identifier an authenticator reports at registration (16 bytes): the same for every unit of a model,
/// so it says what a key is, not whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Aaguid([u8; 16]);

impl Aaguid {
    /// The value of a stored `aaguid` column. `None` unless it is 16 bytes and not all zero (all zero means the
    /// authenticator or the browser named no model).
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        <[u8; 16]>::try_from(bytes)
            .ok()
            .filter(|id| *id != [0; 16])
            .map(Self)
    }

    /// The bytes to store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The model's name from the bundled list; `None` when the list does not have it. The list is short, so
    /// show "unknown authenticator" then.
    #[must_use]
    pub fn model_name(&self) -> Option<&'static str> {
        let id = self.to_string();
        entries().find_map(|(known, name)| (known == id).then_some(name))
    }

    /// The one in a registration's attestation object. `None` if it cannot be read: never an error, so that it
    /// cannot change whether a registration is accepted.
    pub(super) fn from_attestation(attestation_object: &[u8]) -> Option<Self> {
        let Cbor::Map(mut object) = serde_cbor_2::from_slice(attestation_object).ok()? else {
            return None;
        };
        let Cbor::Bytes(data) = object.remove(&Cbor::Text("authData".to_owned()))? else {
            return None;
        };
        let data = AuthenticatorData::<Registration>::try_from(data.as_slice()).ok()?;
        Self::from_bytes(&data.acd?.aaguid)
    }
}

/// The hyphenated lower-case form (`8-4-4-4-12`).
impl Display for Aaguid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, byte) in self.0.iter().enumerate() {
            if matches!(at, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn entries() -> impl Iterator<Item = (&'static str, &'static str)> {
    MODELS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(' '))
}

/// Where the authenticator sits, as the browser reported it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attachment {
    /// Part of the device used (`platform`): a fingerprint reader, a face camera, the system's passkey store.
    Platform,
    /// Reached from outside it (`cross-platform`): a USB or NFC security key, or a phone.
    CrossPlatform,
}

/// English plain words; an app in another language matches on the variant.
impl Display for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Platform => "built into the device",
            Self::CrossPlatform => "separate security key or phone",
        })
    }
}

/// A way the browser may reach the authenticator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transport {
    /// Bluetooth Low Energy.
    Ble,
    /// Another device, usually a phone, after scanning a QR code.
    Hybrid,
    /// Inside the device.
    Internal,
    /// Near-field communication: hold the key to the device.
    Nfc,
    /// A smart card reader.
    SmartCard,
    /// A USB port.
    Usb,
}

impl Transport {
    /// In the order of the stored bits.
    const ALL: [Self; 6] = [
        Self::Ble,
        Self::Hybrid,
        Self::Internal,
        Self::Nfc,
        Self::SmartCard,
        Self::Usb,
    ];

    /// The name the browser uses.
    const fn name(self) -> &'static str {
        match self {
            Self::Ble => "ble",
            Self::Hybrid => "hybrid",
            Self::Internal => "internal",
            Self::Nfc => "nfc",
            Self::SmartCard => "smart-card",
            Self::Usb => "usb",
        }
    }
}

/// English plain words; an app in another language matches on the variant.
impl Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ble => "Bluetooth",
            Self::Hybrid => "phone or other device (QR code)",
            Self::Internal => "built in",
            Self::Nfc => "NFC",
            Self::SmartCard => "smart card",
            Self::Usb => "USB",
        })
    }
}

impl Credential {
    /// The model's name ([`Aaguid::model_name`]); `None` for a row without an AAGUID or one the list lacks.
    #[must_use]
    pub fn model_name(&self) -> Option<&'static str> {
        self.aaguid.and_then(|id| id.model_name())
    }

    /// Built in or separate; `None` when no browser has said (or the stored state is unreadable).
    #[must_use]
    pub fn attachment(&self) -> Option<Attachment> {
        match stored::State::decode(&self.state).ok()?.attachment {
            1 => Some(Attachment::Platform),
            2 => Some(Attachment::CrossPlatform),
            _ => None,
        }
    }

    /// The ways the browser said it can reach the authenticator; empty when it said none.
    #[must_use]
    pub fn transport_hints(&self) -> Vec<Transport> {
        Transport::ALL
            .into_iter()
            .filter(|t| self.transports & stored::transport_bit(t.name()) != 0)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn parse(id: &str) -> Option<Aaguid> {
        let hex: String = id.chars().filter(|c| *c != '-').collect();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
            .collect::<Option<Vec<_>>>()?;
        Aaguid::from_bytes(&bytes)
    }

    #[test]
    fn every_bundled_entry_is_well_formed_and_unique() {
        let lines = MODELS.lines().filter(|line| !line.starts_with('#')).count();
        let mut seen = HashSet::new();
        for (id, name) in entries() {
            let parsed = parse(id).unwrap();
            assert_eq!(parsed.to_string(), id);
            assert_eq!(name.trim(), name);
            assert_ne!(name, "");
            assert!(seen.insert(parsed), "{id} twice");
        }
        assert_eq!(seen.len(), lines, "a line is not `<aaguid> <name>`");
    }

    #[test]
    fn a_zero_or_short_value_is_no_aaguid() {
        assert_eq!(Aaguid::from_bytes(&[0; 16]), None);
        assert_eq!(Aaguid::from_bytes(&[1; 15]), None);
        assert_eq!(Aaguid::from_bytes(&[1; 17]), None);
    }

    #[test]
    fn unreadable_attestation_gives_none() {
        for bytes in [&[][..], &[0xff; 8], &[0xa0], &[0x01]] {
            assert_eq!(Aaguid::from_attestation(bytes), None);
        }
    }

    #[test]
    fn transports_follow_the_stored_bits() {
        let names: Vec<_> = Transport::ALL.into_iter().map(Transport::name).collect();
        assert_eq!(stored::transport_names(0b11_1111).unwrap(), names);
    }
}

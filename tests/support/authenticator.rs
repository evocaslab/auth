//! A software authenticator for the four COSE algorithms a stored credential may use. Every key is derived from a
//! fixed seed byte or from public constants, so nothing here is a secret and no key file is committed.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use p256::ecdsa::signature::{SignatureEncoding as _, Signer as _};
use rsa::pkcs1v15;
use rsa::traits::PublicKeyParts as _;
use rsa::{BoxedUint, PrivateKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";

/// The private half, by algorithm.
pub enum Signing {
    Es256(p256::ecdsa::SigningKey),
    Es384(p384::ecdsa::SigningKey),
    Rs256(Box<pkcs1v15::SigningKey<Sha256>>),
    Ed25519(ed25519_dalek::SigningKey),
}

/// One credential of the software authenticator.
pub struct Authenticator {
    pub signing: Signing,
    pub id: Vec<u8>,
    /// The model it reports at registration; all zero for none.
    pub aaguid: [u8; 16],
}

/// The Mersenne prime `2^bits - 1` for a `bits` that is known to give one.
fn mersenne(bits: u32) -> BoxedUint {
    let len = usize::try_from(bits.div_ceil(8)).unwrap();
    let mut bytes = vec![0xff_u8; len];
    bytes[0] = 0xff >> (len * 8 - usize::try_from(bits).unwrap());
    BoxedUint::from_be_slice_vartime(&bytes)
}

/// An RSA key from published Mersenne primes: worthless as a key, reproducible, and a valid signer. More than two,
/// because `rsa` refuses two primes this unbalanced. The modulus has as many bits as the exponents add up to.
fn rsa_signing(exponents: &[u32]) -> pkcs1v15::SigningKey<Sha256> {
    let primes = exponents.iter().copied().map(mersenne).collect();
    let key = PrivateKey::from_primes(primes, BoxedUint::from(65_537_u32)).unwrap();
    pkcs1v15::SigningKey::<Sha256>::new(key)
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u16::try_from(bytes.len()).unwrap();
    match u8::try_from(len) {
        Ok(short) if short < 24 => out.push(0x40 | short),
        Ok(short) => out.extend([0x58, short]),
        Err(_) => {
            out.push(0x59);
            out.extend(len.to_be_bytes());
        }
    }
    out.extend(bytes);
}

impl Authenticator {
    fn with(signing: Signing, seed: u8) -> Self {
        Self {
            signing,
            id: vec![seed; 32],
            aaguid: [0; 16],
        }
    }

    pub fn es256(seed: u8) -> Self {
        let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        Self::with(Signing::Es256(key), seed)
    }

    pub fn es384(seed: u8) -> Self {
        let key = p384::ecdsa::SigningKey::from_slice(&[seed; 48]).unwrap();
        Self::with(Signing::Es384(key), seed)
    }

    /// A 2407-bit key: the one of the stored row.
    pub fn rs256(seed: u8) -> Self {
        let key = rsa_signing(&[521, 607, 1279]);
        Self::with(Signing::Rs256(Box::new(key)), seed)
    }

    /// A key with the 256-byte modulus a new enrolment must have.
    pub fn rs256_2048(seed: u8) -> Self {
        let key = rsa_signing(&[31, 127, 607, 1279]);
        Self::with(Signing::Rs256(Box::new(key)), seed)
    }

    pub fn ed25519(seed: u8) -> Self {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        Self::with(Signing::Ed25519(key), seed)
    }

    /// The public key as the COSE map an authenticator puts in its attested credential data.
    pub fn cose_key(&self) -> Vec<u8> {
        match &self.signing {
            Signing::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
                cbor_bytes(&mut cose, point.x().unwrap());
                cose.push(0x22);
                cbor_bytes(&mut cose, point.y().unwrap());
                cose
            }
            Signing::Es384(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21];
                cbor_bytes(&mut cose, point.x().unwrap());
                cose.push(0x22);
                cbor_bytes(&mut cose, point.y().unwrap());
                cose
            }
            Signing::Rs256(key) => {
                let private: &PrivateKey = (**key).as_ref();
                let public = private.to_public_key();
                let mut cose = vec![0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20];
                cbor_bytes(&mut cose, &public.n().to_be_bytes_trimmed_vartime());
                cose.push(0x21);
                cbor_bytes(&mut cose, &public.e().to_be_bytes_trimmed_vartime());
                cose
            }
            Signing::Ed25519(key) => {
                let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21];
                cbor_bytes(&mut cose, key.verifying_key().as_bytes());
                cose
            }
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.signing {
            Signing::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
            Signing::Es384(key) => {
                let signature: p384::ecdsa::Signature = key.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
            Signing::Rs256(key) => key.sign(message).to_vec(),
            Signing::Ed25519(key) => key.sign(message).to_vec(),
        }
    }

    fn client_data(kind: &str, options: &Value, extra: &Value) -> Vec<u8> {
        let mut client = json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": ORIGIN,
            "crossOrigin": false,
        });
        for (name, value) in extra.as_object().unwrap() {
            client[name.as_str()] = value.clone();
        }
        client.to_string().into_bytes()
    }

    /// The browser's `credential.toJSON()` for `navigator.credentials.create()`, attestation `none`.
    pub fn register(
        &self,
        options: &str,
        flags: u8,
        transports: &[&str],
        attachment: Option<&str>,
    ) -> String {
        self.register_with_client(options, flags, transports, attachment, &json!({}))
    }

    /// [`Self::register`] with `extra` members laid over the client data.
    pub fn register_with_client(
        &self,
        options: &str,
        flags: u8,
        transports: &[&str],
        attachment: Option<&str>,
        extra: &Value,
    ) -> String {
        let options: Value = serde_json::from_str(options).unwrap();
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(flags);
        auth_data.extend(0_u32.to_be_bytes());
        auth_data.extend(self.aaguid);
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
        cbor_bytes(&mut attestation, &auth_data);
        let mut response = json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(Self::client_data("webauthn.create", &options, extra)),
                "attestationObject": B64.encode(attestation),
                "transports": transports,
            },
            "clientExtensionResults": {},
        });
        if let Some(attachment) = attachment {
            response["authenticatorAttachment"] = json!(attachment);
        }
        response.to_string()
    }

    /// The browser's `credential.toJSON()` for `navigator.credentials.get()`. `user_handle` `None` leaves the
    /// member out, as a non-discoverable security key does.
    pub fn assert(
        &self,
        options: &str,
        counter: u32,
        user_handle: Option<&[u8]>,
        flags: u8,
    ) -> String {
        self.assert_with_client(options, counter, user_handle, flags, &json!({}))
    }

    /// [`Self::assert`] with `extra` members laid over the client data before it is signed.
    pub fn assert_with_client(
        &self,
        options: &str,
        counter: u32,
        user_handle: Option<&[u8]>,
        flags: u8,
        extra: &Value,
    ) -> String {
        let options: Value = serde_json::from_str(options).unwrap();
        let client_data = Self::client_data("webauthn.get", &options, extra);
        let mut auth_data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        auth_data.push(flags);
        auth_data.extend(counter.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(&client_data));
        let mut response = json!({
            "id": B64.encode(&self.id),
            "rawId": B64.encode(&self.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(client_data),
                "authenticatorData": B64.encode(auth_data),
                "signature": B64.encode(self.sign(&signed)),
            },
            "clientExtensionResults": {},
        });
        if let Some(handle) = user_handle {
            response["response"]["userHandle"] = json!(B64.encode(handle));
        }
        response.to_string()
    }
}

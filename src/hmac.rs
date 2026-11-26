//! HMAC (RFC 2104) over a digest with a 64-byte block (SHA-1, SHA-256).
//!
//! Written out (ten lines over the `RustCrypto` digests) because the `hmac` crate's constructor
//! returns a `Result` that can never be an error, which would force an unreachable branch into every
//! caller. Checked against the RFC 2202 and RFC 4231 vectors below.

use sha2::Digest;

/// Block size of SHA-1 and SHA-256 in bytes.
const BLOCK: usize = 64;

/// `HMAC-D(key, message)`; `D` must have a 64-byte block.
pub(crate) fn hmac<D: Digest>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = [0_u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = D::digest(key);
        block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = D::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(message);
    let mut outer = D::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::hmac;
    use crate::random::hex;
    use sha1::Sha1;
    use sha2::Sha256;

    #[test]
    fn rfc_4231_case_2() {
        assert_eq!(
            hex(&hmac::<Sha256>(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn rfc_4231_case_6_long_key() {
        assert_eq!(
            hex(&hmac::<Sha256>(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn rfc_2202_sha1_case_2() {
        assert_eq!(
            hex(&hmac::<Sha1>(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }
}

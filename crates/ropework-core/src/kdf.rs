//! Turns shared secrets into four keys (SPEC section 6).

use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use sha2::Sha512;
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::kem::Secret;

/// The fixed key for both HMACs. Every HMAC key in Ropework is 32 bytes, because HMAC can
/// behave badly with mixed lengths (see docs/proof.md).
const LABEL: &[u8; 32] = b"Ropework format 3 key derivation";

pub(crate) struct Keys {
    pub aes: Secret,
    pub chacha: Secret,
    pub seal_sha2: Secret,
    pub seal_sha3: Secret,
}

pub(crate) fn hmac_sha2(key: &[u8], parts: &[&[u8]]) -> Secret {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    parts.iter().for_each(|part| mac.update(part));
    let full = Zeroizing::new(<[u8; 64]>::from(mac.finalize().into_bytes()));
    let mut out = Zeroizing::new([0; 32]);
    out.copy_from_slice(&full[..32]);
    out
}

pub(crate) fn hmac_sha3(key: &[u8], parts: &[&[u8]]) -> Secret {
    let mut mac = SimpleHmac::<Sha3_256>::new_from_slice(key).expect("HMAC accepts any key length");
    parts.iter().for_each(|part| mac.update(part));
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// `transcript` describes what the keys are for. Changing any of it changes every key.
pub(crate) fn derive(secrets: &[&Secret], transcript: &[&[u8]]) -> Keys {
    let key = |number: u8| {
        let number = [number];
        let mut parts = vec![number.as_slice()];
        parts.extend(secrets.iter().map(|secret| secret.as_slice()));
        parts.extend(transcript);
        let mut out = hmac_sha2(LABEL, &parts);
        let other = hmac_sha3(LABEL, &parts);
        out.iter_mut().zip(other.iter()).for_each(|(a, b)| *a ^= b);
        out
    };
    Keys {
        aes: key(1),
        chacha: key(2),
        seal_sha2: key(3),
        seal_sha3: key(4),
    }
}

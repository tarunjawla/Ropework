//! Turns three shared secrets into four keys (SPEC section 6).

use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use sha2::Sha512;
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::kem::Secret;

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

/// `transcript` is `PREFIX || pk || c1 || c2 || c3`, given in pieces.
pub(crate) fn derive(secrets: [&Secret; 3], transcript: &[&[u8]]) -> Keys {
    let mut shared = Zeroizing::new([0; 96]);
    for (slot, secret) in shared.as_chunks_mut::<32>().0.iter_mut().zip(secrets) {
        slot.copy_from_slice(secret.as_slice());
    }
    let key = |label: u8| {
        let label = [label];
        let parts = [&[label.as_slice()], transcript].concat();
        let mut out = hmac_sha2(shared.as_slice(), &parts);
        let other = hmac_sha3(shared.as_slice(), &parts);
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

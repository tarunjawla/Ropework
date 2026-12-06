//! Turns shared secrets into four keys (SPEC section 6).

use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use sha2::Sha512;
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::kem::Secret;

/// The fixed keys for both HMACs, one per purpose, so keys made for one purpose can never
/// equal keys made for another. Every HMAC key in Ropework is 32 bytes, because HMAC can
/// behave badly with mixed lengths (see docs/proof.md).
pub(crate) type Label = [u8; 32];
/// Format 4: keys that encrypt and seal the file key for one recipient (SPEC section 6).
pub(crate) const WRAP: &Label = b"Ropework format 4: wrap file key";
/// Format 4: keys that encrypt and seal the data (SPEC section 6).
pub(crate) const DATA: &Label = b"Ropework format 4: file data key";
/// Private keys locked by a plugin (SPEC section 4.3).
pub(crate) const PLUGIN: &Label = b"Ropework key locked by a plugin.";
/// Format 3 files, and passphrase-protected private keys.
pub(crate) const V3: &Label = b"Ropework format 3 key derivation";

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
pub(crate) fn derive(label: &Label, secrets: &[&Secret], transcript: &[&[u8]]) -> Keys {
    let key = |number: u8| {
        let number = [number];
        let mut parts = vec![number.as_slice()];
        parts.extend(secrets.iter().map(|secret| secret.as_slice()));
        parts.extend(transcript);
        let mut out = hmac_sha2(label, &parts);
        let other = hmac_sha3(label, &parts);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn all(keys: &Keys) -> [[u8; 32]; 4] {
        [&keys.aes, &keys.chacha, &keys.seal_sha2, &keys.seal_sha3].map(|key| **key)
    }

    #[test]
    fn the_four_keys_differ() {
        let secrets = [1, 2, 3, 4].map(|n| Zeroizing::new([n; 32]));
        let keys = all(&derive(V3, &secrets.each_ref(), &[b"header"]));
        for i in 0..4 {
            for j in i + 1..4 {
                assert_ne!(keys[i], keys[j]);
            }
        }
    }

    #[test]
    fn every_secret_and_every_transcript_byte_matters() {
        let secrets = [1, 2, 3, 4].map(|n| Zeroizing::new([n; 32]));
        let transcript = b"header and public key".to_vec();
        let base = all(&derive(V3, &secrets.each_ref(), &[&transcript]));

        for which in 0..4 {
            let mut changed = secrets.clone();
            changed[which][31] ^= 1;
            let keys = all(&derive(V3, &changed.each_ref(), &[&transcript]));
            assert!(
                keys.iter().zip(&base).all(|(a, b)| a != b),
                "secret {which}"
            );
        }
        for at in 0..transcript.len() {
            let mut changed = transcript.clone();
            changed[at] ^= 0x80;
            let keys = all(&derive(V3, &secrets.each_ref(), &[&changed]));
            assert!(keys.iter().zip(&base).all(|(a, b)| a != b), "byte {at}");
        }
    }

    #[test]
    fn each_purpose_gets_its_own_keys() {
        let secrets = [1, 2, 3, 4].map(|n| Zeroizing::new([n; 32]));
        let keys = [WRAP, DATA, V3].map(|label| all(&derive(label, &secrets.each_ref(), &[b"t"])));
        for i in 0..3 {
            for j in i + 1..3 {
                assert!(keys[i].iter().zip(&keys[j]).all(|(a, b)| a != b));
            }
        }
    }

    #[test]
    fn both_halves_are_used() {
        // Each key is the XOR of an HMAC-SHA-512 half and an HMAC-SHA3-256 half. If either
        // half were ignored, the key would equal the other half alone.
        let secret = Zeroizing::new([9; 32]);
        let key = derive(V3, &[&secret], &[b"t"]);
        let parts: [&[u8]; 3] = [&[1], &secret[..], b"t"];
        assert_ne!(*key.aes, *hmac_sha2(V3, &parts));
        assert_ne!(*key.aes, *hmac_sha3(V3, &parts));
        let mut both = hmac_sha2(V3, &parts);
        both.iter_mut()
            .zip(hmac_sha3(V3, &parts).iter())
            .for_each(|(a, b)| *a ^= b);
        assert_eq!(*key.aes, *both);
    }
}

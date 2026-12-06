//! Encrypts and seals one block (SPEC section 7).

use aes::Aes256;
use chacha20::ChaCha20;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use subtle::ConstantTimeEq;

use crate::kdf::{Keys, hmac_sha2, hmac_sha3};

pub(crate) const BLOCK: usize = 65536;
pub(crate) const SEAL: usize = 64;

/// XOR the data with both keystreams. Running it twice restores the original.
fn apply_ciphers(keys: &Keys, index: u64, data: &mut [u8]) {
    let mut counter = [0; 16];
    counter[..8].copy_from_slice(&index.to_be_bytes());
    Ctr128BE::<Aes256>::new(&(*keys.aes).into(), &counter.into()).apply_keystream(data);

    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    ChaCha20::new(&(*keys.chacha).into(), &nonce.into()).apply_keystream(data);
}

pub(crate) fn seal(keys: &Keys, index: u64, last: bool, encrypted: &[u8]) -> [u8; SEAL] {
    let (index, last) = (index.to_be_bytes(), [u8::from(last)]);
    let parts: [&[u8]; 3] = [&index, &last, encrypted];
    let mut out = [0; SEAL];
    out[..32].copy_from_slice(hmac_sha2(keys.seal_sha2.as_slice(), &parts).as_slice());
    out[32..].copy_from_slice(hmac_sha3(keys.seal_sha3.as_slice(), &parts).as_slice());
    out
}

/// Encrypt `data` in place and return its seal.
pub(crate) fn lock(keys: &Keys, index: u64, last: bool, data: &mut [u8]) -> [u8; SEAL] {
    apply_ciphers(keys, index, data);
    seal(keys, index, last, data)
}

/// Check the seal, then decrypt `data` in place. Returns false if the seal is wrong.
#[must_use]
pub(crate) fn open(keys: &Keys, index: u64, last: bool, data: &mut [u8], given: &[u8]) -> bool {
    if !bool::from(seal(keys, index, last, data).as_slice().ct_eq(given)) {
        return false;
    }
    apply_ciphers(keys, index, data);
    true
}

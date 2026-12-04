//! The parts of SPEC.md that the attacker and referee both need. Kept separate from the real
//! library, so the library needs no hooks for sabotage.

use aes::Aes256;
use chacha20::ChaCha20;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use sha2::Sha512;
use sha3::Sha3_256;

pub type Key = [u8; 32];

pub const PREFIX: &[u8; 10] = b"ROPEWORK\x00\x01";
pub const HEADER: usize = 16383;
pub const SEAL: usize = 64;

pub fn hmac_sha2(key: &[u8], data: &[u8]) -> Key {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let full: [u8; 64] = mac.finalize().into_bytes().into();
    std::array::from_fn(|i| full[i])
}

pub fn hmac_sha3(key: &[u8], data: &[u8]) -> Key {
    let mut mac = SimpleHmac::<Sha3_256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn xor(a: &Key, b: &Key) -> Key {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// One hash family's half of the four keys (SPEC section 6).
pub fn key_halves(hmac: fn(&[u8], &[u8]) -> Key, shared: &[u8], transcript: &[u8]) -> [Key; 4] {
    [1, 2, 3, 4].map(|label| hmac(shared, &[&[label], transcript].concat()))
}

/// The AES keystream for block 0.
pub fn aes_stream(key: &Key, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    Ctr128BE::<Aes256>::new(&(*key).into(), &[0; 16].into()).apply_keystream(&mut out);
    out
}

/// The ChaCha20 keystream for block 0.
pub fn chacha_stream(key: &Key, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    ChaCha20::new(&(*key).into(), &[0; 12].into()).apply_keystream(&mut out);
    out
}

/// What gets sealed for a file with a single block: its number, the "last" marker, its data.
pub fn sealed_message(encrypted: &[u8]) -> Vec<u8> {
    [&[0, 0, 0, 0, 0, 0, 0, 0, 1], encrypted].concat()
}

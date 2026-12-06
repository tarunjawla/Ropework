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

/// Format 4, SPEC section 3.
pub const PREFIX: &[u8] = b"ROPEWORK\x00\x04";
pub const WRAP_LABEL: &[u8; 32] = b"Ropework format 4: wrap file key";
pub const DATA_LABEL: &[u8; 32] = b"Ropework format 4: file data key";

/// Lengths, in bytes. The lab's files have one recipient.
pub const START: usize = PREFIX.len() + 2;
pub const CIPHERTEXTS: usize = 1568 + 14421 + 384 + 1847;
pub const HEADER: usize = START + CIPHERTEXTS + 32 + SEAL;
pub const SEAL: usize = 64;
pub const ML_DSA: usize = 4627;
pub const SIGNATURES: usize = ML_DSA + 29792;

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
pub fn key_halves(hmac: fn(&[u8], &[u8]) -> Key, label: &[u8; 32], input: &[u8]) -> [Key; 4] {
    [1, 2, 3, 4].map(|number| hmac(label, &[&[number], input].concat()))
}

/// What the wrap keys are made from: the four secrets, then the stanza's transcript.
pub fn wrap_input(secrets: &[u8], header: &[u8], public_key: &[u8]) -> Vec<u8> {
    [
        secrets,
        PREFIX,
        &header[START..START + CIPHERTEXTS],
        public_key,
    ]
    .concat()
}

/// The file key, encrypted, from a one-recipient header.
pub fn wrapped_file_key(header: &[u8]) -> &[u8] {
    &header[START + CIPHERTEXTS..START + CIPHERTEXTS + 32]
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

//! Sees only the encrypted file, the public key, and whatever broken algorithms gave away.

use crate::crypto::*;

/// What one broken hash family gives away: its half of every key, and its sealing key.
pub struct HashLeak {
    pub halves: [Key; 4],
    pub seal_key: Key,
}

pub struct Leaks {
    /// The shared secrets from ML-KEM, HQC, RSA and NTRU Prime.
    pub secrets: [Option<Key>; 4],
    pub sha2: Option<HashLeak>,
    pub sha3: Option<HashLeak>,
    pub aes_stream: Option<Vec<u8>>,
    pub chacha_stream: Option<Vec<u8>>,
    /// Whether the attacker can make ML-DSA and SLH-DSA signatures.
    pub signatures: [bool; 2],
}

/// Returns the attacker's best guess at the contents, and a changed copy of the file.
/// Anything the attacker doesn't know is guessed as zeros.
pub fn read_and_change(file: &[u8], public_key: &[u8], leaks: &Leaks) -> (Vec<u8>, Vec<u8>) {
    let (header, encrypted) = split(file);
    let secrets = leaks
        .secrets
        .map(|secret| secret.unwrap_or_default())
        .concat();
    let input = [&secrets, header, public_key].concat();
    let sha2_halves = match &leaks.sha2 {
        Some(leak) => leak.halves,
        None => key_halves(hmac_sha2, &input),
    };
    let sha3_halves = match &leaks.sha3 {
        Some(leak) => leak.halves,
        None => key_halves(hmac_sha3, &input),
    };
    let key = |i: usize| xor(&sha2_halves[i], &sha3_halves[i]);

    let len = encrypted.len();
    let aes = leaks
        .aes_stream
        .clone()
        .unwrap_or_else(|| aes_stream(&key(0), len));
    let chacha = leaks
        .chacha_stream
        .clone()
        .unwrap_or_else(|| chacha_stream(&key(1), len));
    let guess = (0..len)
        .map(|i| encrypted[i] ^ aes[i] ^ chacha[i])
        .collect();

    // Change one bit, then try to make both seals match again.
    let mut changed = encrypted.to_vec();
    changed[0] ^= 1;
    let sha2_key = leaks
        .sha2
        .as_ref()
        .map_or_else(|| key(2), |leak| leak.seal_key);
    let sha3_key = leaks
        .sha3
        .as_ref()
        .map_or_else(|| key(3), |leak| leak.seal_key);
    (guess, join(header, &changed, &sha2_key, &sha3_key))
}

/// Makes a file that claims to be from someone else. Anyone can encrypt a file, so the
/// attacker knows all of its keys. Only the signatures stand in the way.
pub fn fake_sender(file: &[u8], keys: &[Key; 4], can_sign: &[bool; 2]) -> Vec<u8> {
    let (header, encrypted) = split(file);
    let len = encrypted.len();
    let mut encrypted = encrypted.to_vec();
    let (ml_dsa, slh_dsa) = encrypted[len - SIGNATURES..].split_at_mut(ML_DSA);
    for (signature, can_sign) in [ml_dsa, slh_dsa].into_iter().zip(can_sign) {
        if !can_sign {
            signature[0] ^= 1;
        }
    }
    join(header, &encrypted, &keys[2], &keys[3])
}

fn split(file: &[u8]) -> (&[u8], &[u8]) {
    let (header, body) = file.split_at(HEADER);
    (header, &body[..body.len() - SEAL])
}

fn join(header: &[u8], encrypted: &[u8], sha2_key: &Key, sha3_key: &Key) -> Vec<u8> {
    let message = sealed_message(encrypted);
    let seals = [hmac_sha2(sha2_key, &message), hmac_sha3(sha3_key, &message)].concat();
    [header, encrypted, &seals].concat()
}

//! Sees only the encrypted file, the public key, and whatever broken algorithms gave away.

use crate::crypto::*;

/// What one broken hash family gives away: its half of every key, and its sealing key.
pub struct HashLeak {
    pub halves: [Key; 4],
    pub seal_key: Key,
}

#[derive(Default)]
pub struct Leaks {
    /// The shared secrets from ML-KEM, HQC and RSA.
    pub secrets: [Option<Key>; 3],
    pub sha2: Option<HashLeak>,
    pub sha3: Option<HashLeak>,
    pub aes_stream: Option<Vec<u8>>,
    pub chacha_stream: Option<Vec<u8>>,
}

/// Returns the attacker's best guess at the contents, and a changed copy of the file.
/// Anything the attacker doesn't know is guessed as zeros.
pub fn attack(file: &[u8], public_key: &[u8], leaks: &Leaks) -> (Vec<u8>, Vec<u8>) {
    let (header, body) = file.split_at(HEADER);
    let encrypted = &body[..body.len() - SEAL];

    let shared = leaks
        .secrets
        .map(|secret| secret.unwrap_or_default())
        .concat();
    let transcript = [PREFIX, public_key, &header[PREFIX.len()..]].concat();
    let sha2_halves = match &leaks.sha2 {
        Some(leak) => leak.halves,
        None => key_halves(hmac_sha2, &shared, &transcript),
    };
    let sha3_halves = match &leaks.sha3 {
        Some(leak) => leak.halves,
        None => key_halves(hmac_sha3, &shared, &transcript),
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
    let message = sealed_message(&changed);
    let sha2_key = leaks
        .sha2
        .as_ref()
        .map_or_else(|| key(2), |leak| leak.seal_key);
    let sha3_key = leaks
        .sha3
        .as_ref()
        .map_or_else(|| key(3), |leak| leak.seal_key);
    let seals = [
        hmac_sha2(&sha2_key, &message),
        hmac_sha3(&sha3_key, &message),
    ]
    .concat();
    (guess, [header, &changed, &seals].concat())
}

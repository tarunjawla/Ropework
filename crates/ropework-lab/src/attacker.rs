//! Sees only the encrypted file, the public key, and whatever broken algorithms gave away.

use crate::crypto::*;

/// What one broken hash family gives away: its half of every key, for both the keys that
/// wrap the file key and the keys for the data, and its sealing key for the data.
pub struct HashLeak {
    pub wrap_halves: [Key; 4],
    pub data_halves: [Key; 4],
    pub seal_key: Key,
}

pub struct Leaks {
    /// The shared secrets from ML-KEM, HQC, RSA and NTRU Prime.
    pub secrets: [Option<Key>; 4],
    pub sha2: Option<HashLeak>,
    pub sha3: Option<HashLeak>,
    /// The AES and ChaCha20 keystreams over the data.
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

    // First the file key, which is XORed with the first wrap key.
    let input = wrap_input(&secrets, header, public_key);
    let wrap = keys(leaks, |leak| leak.wrap_halves, WRAP_LABEL, &input);
    let file_key: Vec<u8> = (wrapped_file_key(header).iter().zip(wrap[0]))
        .map(|(c, k)| c ^ k)
        .collect();

    // Then the data.
    let data = keys(
        leaks,
        |leak| leak.data_halves,
        DATA_LABEL,
        &[&file_key, header].concat(),
    );
    let guess = decrypt(
        encrypted,
        leaks.aes_stream.clone(),
        leaks.chacha_stream.clone(),
        &data,
    );

    // Change one bit, then try to make both seals match again.
    let mut changed = encrypted.to_vec();
    changed[0] ^= 1;
    let sha2_key = leaks.sha2.as_ref().map_or(data[2], |leak| leak.seal_key);
    let sha3_key = leaks.sha3.as_ref().map_or(data[3], |leak| leak.seal_key);
    (guess, join(header, &changed, &sha2_key, &sha3_key))
}

/// The attacker's best guess at four keys: leaked halves where a hash is broken, and
/// halves worked out from what they know otherwise.
fn keys(
    leaks: &Leaks,
    halves: fn(&HashLeak) -> [Key; 4],
    label: &[u8; 32],
    input: &[u8],
) -> [Key; 4] {
    let sha2 = leaks
        .sha2
        .as_ref()
        .map_or_else(|| key_halves(hmac_sha2, label, input), halves);
    let sha3 = leaks
        .sha3
        .as_ref()
        .map_or_else(|| key_halves(hmac_sha3, label, input), halves);
    [0, 1, 2, 3].map(|i| xor(&sha2[i], &sha3[i]))
}

/// Remove both keystreams: leaked ones where a cipher is broken, guessed ones otherwise.
fn decrypt(
    encrypted: &[u8],
    aes: Option<Vec<u8>>,
    chacha: Option<Vec<u8>>,
    keys: &[Key; 4],
) -> Vec<u8> {
    let len = encrypted.len();
    let aes = aes.unwrap_or_else(|| aes_stream(&keys[0], len));
    let chacha = chacha.unwrap_or_else(|| chacha_stream(&keys[1], len));
    (0..len)
        .map(|i| encrypted[i] ^ aes[i] ^ chacha[i])
        .collect()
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

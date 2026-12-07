//! Audit helpers: an independent implementation of the Ropework format, written from
//! SPEC.md (not from `ropework-core`), plus tools to dissect and forge files.
//!
//! Nothing here is used by Ropework. It exists so proofs of concept can build files that a
//! real attacker could build: a co-recipient who knows a file key, a sender who encrypts to
//! any public key, or someone who edits bytes freely.
#![allow(clippy::missing_panics_doc)]

use aes::Aes256;
use chacha20::ChaCha20;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use ml_kem::kem::Decapsulate;
use sha2::Sha512;
use sha3::Sha3_256;

pub type Key = [u8; 32];

// SPEC section 3.
pub const PREFIX: &[u8; 10] = b"ROPEWORK\x00\x04";
pub const PREFIX_V3: &[u8; 10] = b"ROPEWORK\x00\x03";
pub const WRAP_KEY: &[u8; 32] = b"Ropework format 4: wrap file key";
pub const DATA_KEY: &[u8; 32] = b"Ropework format 4: file data key";
pub const KDF_KEY_3: &[u8; 32] = b"Ropework format 3 key derivation";
pub const SIGN_LABEL: &[u8; 32] = b"Ropework format 4 file signature";
pub const BLOCK: usize = 65536;
pub const SEAL: usize = 64;
pub const SIGNATURE: usize = 34419;
pub const ML_KEM_CT: usize = 1568;
pub const HQC_CT: usize = 14421;
pub const RSA_CT: usize = 384;
pub const NTRU_CT: usize = 1847;
pub const CIPHERTEXTS: usize = ML_KEM_CT + HQC_CT + RSA_CT + NTRU_CT;
pub const STANZA: usize = CIPHERTEXTS + 32 + SEAL;
pub const START: usize = PREFIX.len() + 2;
pub const PUBLIC_LEN: usize = 13912;
pub const BARE_PREFIX: &[u8; 10] = b"ROPEWPUB\x00\x03";
/// Offsets of each part inside a public key (SPEC section 4).
pub const PK_ML_KEM: std::ops::Range<usize> = 0..1568;
pub const PK_HQC: std::ops::Range<usize> = 1568..1568 + 7237;
pub const PK_RSA: std::ops::Range<usize> = 8805..8805 + 384;
pub const PK_NTRU: std::ops::Range<usize> = 9189..9189 + 2067;

fn hmac_sha2(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| mac.update(p));
    let full = mac.finalize().into_bytes();
    std::array::from_fn(|i| full[i])
}

fn hmac_sha3(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut mac = SimpleHmac::<Sha3_256>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| mac.update(p));
    mac.finalize().into_bytes().into()
}

/// SPEC section 6.
pub fn kdf(label: &[u8; 32], secrets: &[&[u8]], transcript: &[&[u8]]) -> [Key; 4] {
    [1u8, 2, 3, 4].map(|j| {
        let number = [j];
        let mut parts: Vec<&[u8]> = vec![&number];
        parts.extend(secrets);
        parts.extend(transcript);
        let a = hmac_sha2(label, &parts);
        let b = hmac_sha3(label, &parts);
        std::array::from_fn(|i| a[i] ^ b[i])
    })
}

/// SPEC section 7: one block's seal.
pub fn seal(keys: &[Key; 4], index: u64, last: bool, encrypted: &[u8]) -> [u8; SEAL] {
    let (i, l) = (index.to_be_bytes(), [u8::from(last)]);
    let parts: [&[u8]; 3] = [&i, &l, encrypted];
    let mut out = [0; SEAL];
    out[..32].copy_from_slice(&hmac_sha2(&keys[2], &parts));
    out[32..].copy_from_slice(&hmac_sha3(&keys[3], &parts));
    out
}

/// SPEC section 7: XOR both keystreams for block `index` into `data`.
pub fn ciphers(keys: &[Key; 4], index: u64, data: &mut [u8]) {
    let mut counter = [0u8; 16];
    counter[..8].copy_from_slice(&index.to_be_bytes());
    Ctr128BE::<Aes256>::new(&keys[0].into(), &counter.into()).apply_keystream(data);
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    ChaCha20::new(&keys[1].into(), &nonce.into()).apply_keystream(data);
}

/// Encrypt and seal `data` as blocks, exactly as SPEC section 7 says.
pub fn seal_blocks(keys: &[Key; 4], data: &[u8]) -> Vec<u8> {
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(BLOCK).collect()
    };
    let mut out = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let mut block = chunk.to_vec();
        ciphers(keys, i as u64, &mut block);
        let s = seal(keys, i as u64, i + 1 == chunks.len(), &block);
        out.extend_from_slice(&block);
        out.extend_from_slice(&s);
    }
    out
}

/// Build one sealed block with an arbitrary index and last flag (for forgeries).
pub fn one_block(keys: &[Key; 4], index: u64, last: bool, plain: &[u8]) -> Vec<u8> {
    let mut block = plain.to_vec();
    ciphers(keys, index, &mut block);
    let s = seal(keys, index, last, &block);
    [block, s.to_vec()].concat()
}

/// The data keys of a format 4 file: `KDF(DATA_KEY, F, header)`.
pub fn data_keys(file_key: &Key, header: &[u8]) -> [Key; 4] {
    kdf(DATA_KEY, &[file_key], &[header])
}

/// Length of a format 4 header, from its recipient count byte.
pub fn header_len(file: &[u8]) -> usize {
    START + usize::from(file[START - 1]) * STANZA
}

/// The four KEM shared secrets a private key gets from one set of ciphertexts, computed
/// with the KEM libraries directly from the private key file layout (SPEC section 4).
pub fn secrets_for(secret_key_file: &[u8], ciphertexts: &[u8]) -> [Key; 4] {
    let key = &secret_key_file[10..];
    let (ml_kem_seed, rest) = key.split_at(64);
    let (hqc_seed, rest) = rest.split_at(32);
    let (ntru_key, rest) = rest.split_at(3059);
    let (_sign, rsa_key) = rest.split_at(160);
    let (c1, rest) = ciphertexts.split_at(ML_KEM_CT);
    let (c2, rest) = rest.split_at(HQC_CT);
    let (c3, c4) = rest.split_at(RSA_CT);

    let seed: [u8; 64] = ml_kem_seed.try_into().unwrap();
    let ml = ml_kem::ml_kem_1024::DecapsulationKey::from_seed(seed.into());
    let s1: Key = ml.decapsulate(c1.try_into().unwrap()).into();

    let (_, hqc) = hqc_kem::Hqc256::generate_key_deterministic(hqc_seed.try_into().unwrap());
    let s2: Key = hqc
        .decapsulate(&hqc_kem::hqc256::Ciphertext::try_from(c2).unwrap())
        .as_ref()
        .try_into()
        .unwrap();

    use aws_lc_rs::rsa::{OAEP_SHA512_MGF1SHA512, OaepPrivateDecryptingKey, PrivateDecryptingKey};
    let rsa = PrivateDecryptingKey::from_pkcs8(rsa_key).unwrap();
    let rsa = OaepPrivateDecryptingKey::new(rsa).unwrap();
    let mut buf = [0u8; 384];
    let s3: Key = rsa
        .decrypt(&OAEP_SHA512_MGF1SHA512, c3, &mut buf, None)
        .map(|m| m.try_into().unwrap_or([0; 32]))
        .unwrap_or([0; 32]);

    let ntru = sntrup_kem::sntrup1277::DecapsulationKey::try_from(ntru_key).unwrap();
    let s4: Key = ntru
        .decapsulate(&sntrup_kem::sntrup1277::Ciphertext::try_from(c4).unwrap())
        .as_ref()
        .try_into()
        .unwrap();
    [s1, s2, s3, s4]
}

/// What a recipient learns from their own stanza: the file key F (SPEC section 5).
/// Returns `None` if no stanza opens for this key.
pub fn file_key(secret_key_file: &[u8], public_key: &[u8], file: &[u8]) -> Option<Key> {
    let n = usize::from(file[START - 1]);
    for k in 0..n {
        let stanza = &file[START + k * STANZA..START + (k + 1) * STANZA];
        let (cts, rest) = stanza.split_at(CIPHERTEXTS);
        let (wrapped, v) = rest.split_at(32);
        let s = secrets_for(secret_key_file, cts);
        let w = kdf(WRAP_KEY, &[&s[0], &s[1], &s[2], &s[3]], &[PREFIX, cts, public_key]);
        if seal(&w, 0, true, wrapped) == v[..] {
            return Some(std::array::from_fn(|i| wrapped[i] ^ w[0][i]));
        }
    }
    None
}

/// Decrypt every block with known data keys, checking seals. Returns the data, or the
/// index of the first block that failed.
pub fn open_blocks(keys: &[Key; 4], body: &[u8]) -> Result<Vec<u8>, usize> {
    let mut out = Vec::new();
    let mut rest = body;
    let mut index = 0u64;
    loop {
        let last = rest.len() <= BLOCK + SEAL;
        let take = rest.len().min(BLOCK + SEAL);
        if take < SEAL {
            return Err(index as usize);
        }
        let (block, tail) = rest.split_at(take);
        let (c, s) = block.split_at(take - SEAL);
        if seal(keys, index, last, c) != s || (c.is_empty() && index > 0) {
            return Err(index as usize);
        }
        let mut m = c.to_vec();
        ciphers(keys, index, &mut m);
        out.extend(m);
        if last {
            return Ok(out);
        }
        rest = tail;
        index += 1;
    }
}

/// Small repeatable random numbers (SplitMix64), for property tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// The raw public key bytes (without prefix) of a key.
pub fn raw_public(key: &ropework_core::SecretKey) -> Vec<u8> {
    key.public_key().to_bytes()[10..].to_vec()
}

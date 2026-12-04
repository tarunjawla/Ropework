//! Encrypts and decrypts whole files in memory (SPEC sections 5, 7 and 8).

use zeroize::Zeroizing;

use crate::block::{BLOCK, SEAL, lock, open};
use crate::kdf::{Keys, derive};
use crate::kem::{Hqc, Kem, MlKem, Rsa};
use crate::{Error, PREFIX, PublicKey, SecretKey};

const CIPHERTEXTS: usize = MlKem::CIPHERTEXT_LEN + Hqc::CIPHERTEXT_LEN + Rsa::CIPHERTEXT_LEN;
pub(crate) const HEADER: usize = PREFIX.len() + CIPHERTEXTS;

/// Encrypt `data` so that only the owner of `recipient` can read it.
pub fn encrypt(recipient: &PublicKey, data: &[u8]) -> Result<Vec<u8>, Error> {
    let (ml_kem, hqc, rsa) = recipient.parts();
    let (c1, s1) = MlKem::encapsulate(ml_kem)?;
    let (c2, s2) = Hqc::encapsulate(hqc)?;
    let (c3, s3) = Rsa::encapsulate(rsa)?;
    let keys = derive([&s1, &s2, &s3], &[PREFIX, &recipient.0, &c1, &c2, &c3]);
    Ok(write([&c1, &c2, &c3], &keys, data))
}

fn write(ciphertexts: [&[u8]; 3], keys: &Keys, data: &[u8]) -> Vec<u8> {
    let blocks = data.len().div_ceil(BLOCK).max(1);
    let mut out = Vec::with_capacity(HEADER + data.len() + blocks * SEAL);
    out.extend_from_slice(PREFIX);
    ciphertexts.iter().for_each(|c| out.extend_from_slice(c));
    for index in 0..blocks {
        let start = out.len();
        out.extend_from_slice(&data[index * BLOCK..data.len().min((index + 1) * BLOCK)]);
        let seal = lock(keys, index as u64, index + 1 == blocks, &mut out[start..]);
        out.extend_from_slice(&seal);
    }
    out
}

/// Open a file made by [`encrypt`]. Returns nothing unless every block is intact.
pub fn decrypt(key: &SecretKey, file: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if file.len() < HEADER + SEAL || !file.starts_with(PREFIX) {
        return Err(Error::DecryptionFailed);
    }
    let (header, body) = file.split_at(HEADER);
    let ciphertexts = &header[PREFIX.len()..];
    let (c1, rest) = ciphertexts.split_at(MlKem::CIPHERTEXT_LEN);
    let (c2, c3) = rest.split_at(Hqc::CIPHERTEXT_LEN);
    let s1 = key.ml_kem.decapsulate(c1)?;
    let s2 = key.hqc.decapsulate(c2)?;
    let s3 = key.rsa.decapsulate(c3)?;
    let keys = derive([&s1, &s2, &s3], &[PREFIX, &key.public_key().0, ciphertexts]);
    read(&keys, body)
}

fn read(keys: &Keys, mut body: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
    for index in 0.. {
        let last = body.len() <= BLOCK + SEAL;
        let (block, rest) = body.split_at(body.len().min(BLOCK + SEAL));
        let split = block
            .len()
            .checked_sub(SEAL)
            .ok_or(Error::DecryptionFailed)?;
        let (data, seal) = block.split_at(split);
        let start = out.len();
        out.extend_from_slice(data);
        if !open(keys, index, last, &mut out[start..], seal) || (data.is_empty() && index > 0) {
            return Err(Error::DecryptionFailed);
        }
        if last {
            break;
        }
        body = rest;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::keys::PUBLIC_LEN;

    fn pattern(len: usize, start: usize) -> Vec<u8> {
        (0..len).map(|i| (start + 7 * i + i / 256) as u8).collect()
    }

    /// The expected value comes from `tools/check_spec.py`, written separately from SPEC.md.
    #[test]
    fn matches_the_python_version() {
        let secrets = [1, 2, 3].map(|n| Zeroizing::new([n; 32]));
        let (public, data) = (pattern(PUBLIC_LEN, 1), pattern(BLOCK + 1000, 5));
        let c1 = pattern(MlKem::CIPHERTEXT_LEN, 2);
        let c2 = pattern(Hqc::CIPHERTEXT_LEN, 3);
        let c3 = pattern(Rsa::CIPHERTEXT_LEN, 4);
        let keys = derive(secrets.each_ref(), &[PREFIX, &public, &c1, &c2, &c3]);
        let file = write([&c1, &c2, &c3], &keys, &data);

        let digest: String = Sha256::digest(&file)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest,
            "47f6803024eeafb90daefca6c39e06f1a229054acb92fb71137e99e0a215b7b2"
        );
        assert_eq!(*read(&keys, &file[HEADER..]).unwrap(), data);
    }
}

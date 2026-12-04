//! Encrypts and decrypts whole files, one block at a time (SPEC sections 5, 7 and 8).

use std::io::{ErrorKind, Read, Write};

use zeroize::Zeroizing;

use crate::block::{BLOCK, SEAL, lock, open};
use crate::kdf::{Keys, derive};
use crate::kem::{Hqc, Kem, MlKem, Rsa};
use crate::{Error, PREFIX, PublicKey, SecretKey};

const CIPHERTEXTS: usize = MlKem::CIPHERTEXT_LEN + Hqc::CIPHERTEXT_LEN + Rsa::CIPHERTEXT_LEN;
pub(crate) const HEADER: usize = PREFIX.len() + CIPHERTEXTS;

/// Encrypt `data` so that only the owner of `recipient` can read it.
pub fn encrypt(recipient: &PublicKey, data: &[u8]) -> Result<Vec<u8>, Error> {
    let blocks = data.len().div_ceil(BLOCK).max(1);
    let mut out = Vec::with_capacity(HEADER + data.len() + blocks * SEAL);
    encrypt_stream(recipient, data, &mut out)?;
    Ok(out)
}

/// Open a file made by [`encrypt`]. Returns nothing unless every block is intact.
pub fn decrypt(key: &SecretKey, file: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Reserving the space up front means no unwiped copies are left behind.
    let mut out = Zeroizing::new(Vec::with_capacity(file.len()));
    decrypt_stream(key, file, &mut *out)?;
    Ok(out)
}

/// Encrypt data of any size without loading it all into memory.
pub fn encrypt_stream(
    recipient: &PublicKey,
    input: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let (ml_kem, hqc, rsa) = recipient.parts();
    let (c1, s1) = MlKem::encapsulate(ml_kem)?;
    let (c2, s2) = Hqc::encapsulate(hqc)?;
    let (c3, s3) = Rsa::encapsulate(rsa)?;
    let keys = derive([&s1, &s2, &s3], &[PREFIX, &recipient.0, &c1, &c2, &c3]);
    for part in [PREFIX.as_slice(), &c1, &c2, &c3] {
        output.write_all(part)?;
    }
    write_blocks(&keys, input, output)
}

/// Decrypt data of any size without loading it all into memory.
///
/// Blocks are written as they are checked, so a file that was cut short is only noticed at
/// the end. **If this returns an error, discard everything written to `output`.**
pub fn decrypt_stream(
    key: &SecretKey,
    mut input: impl Read,
    output: impl Write,
) -> Result<(), Error> {
    let mut header = vec![0; HEADER];
    if fill(&mut input, &mut header)? < HEADER || !header.starts_with(PREFIX) {
        return Err(Error::DecryptionFailed);
    }
    let ciphertexts = &header[PREFIX.len()..];
    let (c1, rest) = ciphertexts.split_at(MlKem::CIPHERTEXT_LEN);
    let (c2, c3) = rest.split_at(Hqc::CIPHERTEXT_LEN);
    let s1 = key.ml_kem.decapsulate(c1)?;
    let s2 = key.hqc.decapsulate(c2)?;
    let s3 = key.rsa.decapsulate(c3)?;
    let keys = derive([&s1, &s2, &s3], &[PREFIX, &key.public_key().0, ciphertexts]);
    read_blocks(&keys, input, output)
}

fn write_blocks(keys: &Keys, input: impl Read, mut output: impl Write) -> Result<(), Error> {
    for_each_block(input, BLOCK, |index, last, data| {
        let seal = lock(keys, index, last, data);
        output.write_all(data)?;
        output.write_all(&seal)?;
        Ok(())
    })?;
    Ok(output.flush()?)
}

fn read_blocks(keys: &Keys, input: impl Read, mut output: impl Write) -> Result<(), Error> {
    for_each_block(input, BLOCK + SEAL, |index, last, block| {
        let split = block
            .len()
            .checked_sub(SEAL)
            .ok_or(Error::DecryptionFailed)?;
        let (data, seal) = block.split_at_mut(split);
        if !open(keys, index, last, data, seal) || (data.is_empty() && index > 0) {
            return Err(Error::DecryptionFailed);
        }
        Ok(output.write_all(data)?)
    })?;
    Ok(output.flush()?)
}

/// Split `input` into pieces of `size` bytes, and tell `handle` which piece is the last.
fn for_each_block(
    mut input: impl Read,
    size: usize,
    mut handle: impl FnMut(u64, bool, &mut [u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut block = Zeroizing::new(vec![0; size]);
    let mut next = Zeroizing::new(vec![0; size]);
    let mut len = fill(&mut input, &mut block)?;
    for index in 0.. {
        // Read ahead, because only the end of the input reveals which block is last.
        let next_len = if len == size {
            fill(&mut input, &mut next)?
        } else {
            0
        };
        handle(index, next_len == 0, &mut block[..len])?;
        if next_len == 0 {
            break;
        }
        std::mem::swap(&mut block, &mut next);
        len = next_len;
    }
    Ok(())
}

/// Read until `buffer` is full or the input ends. Returns the number of bytes read.
fn fill(input: &mut impl Read, buffer: &mut [u8]) -> Result<usize, Error> {
    let mut len = 0;
    while len < buffer.len() {
        match input.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(len)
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
        let mut file = [PREFIX.as_slice(), &c1, &c2, &c3].concat();
        write_blocks(&keys, data.as_slice(), &mut file).unwrap();

        let digest: String = Sha256::digest(&file)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest,
            "47f6803024eeafb90daefca6c39e06f1a229054acb92fb71137e99e0a215b7b2"
        );
        let mut opened = Vec::new();
        read_blocks(&keys, &file[HEADER..], &mut opened).unwrap();
        assert_eq!(opened, data);
    }
}

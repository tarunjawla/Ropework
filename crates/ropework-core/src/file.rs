//! Encrypts and decrypts whole files, one block at a time (SPEC sections 5 to 9).

use std::io::{Cursor, ErrorKind, Read, Write};

use zeroize::Zeroizing;

use crate::block::{BLOCK, SEAL, lock, open};
use crate::kdf::{Keys, derive};
use crate::kem::{Hqc, Kem, MlKem, Ntru, Rsa};
use crate::sign::{SIGNATURE, SignKey, Summary, verify};
use crate::{Error, PREFIX, PublicKey, SecretKey};

const CIPHERTEXTS: usize =
    MlKem::CIPHERTEXT_LEN + Hqc::CIPHERTEXT_LEN + Rsa::CIPHERTEXT_LEN + Ntru::CIPHERTEXT_LEN;
/// The prefix, then one byte that says whether the file is signed, then the ciphertexts.
pub(crate) const HEADER: usize = PREFIX.len() + 1 + CIPHERTEXTS;

/// Encrypt `data` so that only the owner of `recipient` can read it.
pub fn encrypt(recipient: &PublicKey, data: &[u8]) -> Result<Vec<u8>, Error> {
    let blocks = data.len().div_ceil(BLOCK).max(1);
    let mut out = Vec::with_capacity(HEADER + data.len() + blocks * SEAL);
    encrypt_stream(recipient, None, data, &mut out)?;
    Ok(out)
}

/// Open a file without checking who sent it. Returns nothing unless every block is intact.
pub fn decrypt(key: &SecretKey, file: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Reserving the space up front means no unwiped copies are left behind.
    let mut out = Zeroizing::new(Vec::with_capacity(file.len()));
    decrypt_stream(key, None, file, &mut *out)?;
    Ok(out)
}

/// Encrypt data of any size without loading it all into memory.
///
/// Give a `sender` to sign the file, so the recipient can check who it came from.
pub fn encrypt_stream(
    recipient: &PublicKey,
    sender: Option<&SecretKey>,
    input: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let [ml_kem, hqc, rsa, ntru, _] = recipient.parts();
    let (c1, s1) = MlKem::encapsulate(ml_kem)?;
    let (c2, s2) = Hqc::encapsulate(hqc)?;
    let (c3, s3) = Rsa::encapsulate(rsa)?;
    let (c4, s4) = Ntru::encapsulate(ntru)?;
    let signed = [u8::from(sender.is_some())];
    let header = [PREFIX.as_slice(), &signed, &c1, &c2, &c3, &c4].concat();
    let keys = derive(&[&s1, &s2, &s3, &s4], &[&header, &recipient.0]);
    output.write_all(&header)?;
    match sender {
        None => write_blocks(&keys, input, output),
        Some(sender) => {
            let summary = Summary::new(&[&header, &recipient.0, &sender.public_key().0]);
            let input = Signing {
                input,
                key: &sender.sign,
                summary: Some(summary),
                signature: Cursor::default(),
            };
            write_blocks(&keys, input, output)
        }
    }
}

/// Decrypt data of any size without loading it all into memory.
///
/// Give a `sender` to accept the file only if they signed it. Returns whether the file is
/// signed, **which proves nothing unless you gave a `sender`**.
///
/// Blocks are written as they are checked, so a file that was cut short is only noticed at
/// the end. **If this returns an error, discard everything written to `output`.**
pub fn decrypt_stream(
    key: &SecretKey,
    sender: Option<&PublicKey>,
    mut input: impl Read,
    mut output: impl Write,
) -> Result<bool, Error> {
    let mut header = vec![0; HEADER];
    if fill(&mut input, &mut header)? < HEADER || !header.starts_with(PREFIX) {
        return Err(Error::DecryptionFailed);
    }
    let (start, ciphertexts) = header.split_at(PREFIX.len() + 1);
    let signed = match start[PREFIX.len()] {
        0 => false,
        1 => true,
        _ => return Err(Error::DecryptionFailed),
    };
    let (c1, rest) = ciphertexts.split_at(MlKem::CIPHERTEXT_LEN);
    let (c2, rest) = rest.split_at(Hqc::CIPHERTEXT_LEN);
    let (c3, c4) = rest.split_at(Rsa::CIPHERTEXT_LEN);
    let s1 = key.ml_kem.decapsulate(c1)?;
    let s2 = key.hqc.decapsulate(c2)?;
    let s3 = key.rsa.decapsulate(c3)?;
    let s4 = key.ntru.decapsulate(c4)?;
    let recipient = &key.public_key().0;
    let keys = derive(&[&s1, &s2, &s3, &s4], &[&header, recipient]);
    if !signed {
        read_blocks(&keys, input, output)?;
        return if sender.is_some() {
            Err(Error::WrongSender)
        } else {
            Ok(false)
        };
    }

    let mut summary = sender.map(|sender| Summary::new(&[&header, recipient, &sender.0]));
    let mut checking = Checking {
        output: &mut output,
        summary: summary.as_mut(),
        held: Zeroizing::new(Vec::with_capacity(BLOCK + SIGNATURE)),
    };
    read_blocks(&keys, input, &mut checking)?;
    let signature = checking.held;
    if signature.len() != SIGNATURE {
        return Err(Error::DecryptionFailed);
    }
    if let (Some(sender), Some(summary)) = (sender, summary) {
        let [.., sign] = sender.parts();
        if !verify(sign, summary, &signature) {
            return Err(Error::WrongSender);
        }
    }
    Ok(true)
}

/// Passes data through, then adds a signature at the end.
struct Signing<'a, R> {
    input: R,
    key: &'a SignKey,
    /// Taken once the input ends.
    summary: Option<Summary>,
    signature: Cursor<Vec<u8>>,
}

impl<R: Read> Read for Signing<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if let Some(summary) = &mut self.summary {
            let len = self.input.read(buffer)?;
            summary.update(&buffer[..len]);
            if len > 0 || buffer.is_empty() {
                return Ok(len);
            }
        }
        if let Some(summary) = self.summary.take() {
            self.signature = Cursor::new(self.key.sign(summary));
        }
        self.signature.read(buffer)
    }
}

/// Passes data through, but holds back the signature at the end.
struct Checking<'a, W> {
    output: W,
    summary: Option<&'a mut Summary>,
    held: Zeroizing<Vec<u8>>,
}

impl<W: Write> Write for Checking<'_, W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.held.extend_from_slice(data);
        let ready = self.held.len().saturating_sub(SIGNATURE);
        self.output.write_all(&self.held[..ready])?;
        if let Some(summary) = &mut self.summary {
            summary.update(&self.held[..ready]);
        }
        self.held.drain(..ready);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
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
pub(crate) mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::keys::PUBLIC_LEN;

    /// `vectors/format-3.txt`, which `tools/check_spec.py` also checks. The Python version
    /// was written separately from SPEC.md, so the two can't share a mistake by accident.
    pub(crate) fn vector(name: &str) -> &'static str {
        include_str!("../../../vectors/format-3.txt")
            .lines()
            .filter_map(|line| line.split('#').next()?.split_once(' '))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.trim())
            .unwrap_or_else(|| panic!("no vector named {name}"))
    }

    pub(crate) fn pattern(len: usize, start: usize) -> Vec<u8> {
        (0..len).map(|i| (start + 7 * i + i / 256) as u8).collect()
    }

    pub(crate) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub(crate) fn header(signed: u8) -> Vec<u8> {
        let c1 = pattern(MlKem::CIPHERTEXT_LEN, 2);
        let c2 = pattern(Hqc::CIPHERTEXT_LEN, 3);
        let c3 = pattern(Rsa::CIPHERTEXT_LEN, 4);
        let c4 = pattern(Ntru::CIPHERTEXT_LEN, 6);
        [PREFIX.as_slice(), &[signed], &c1, &c2, &c3, &c4].concat()
    }

    fn keys(header: &[u8]) -> Keys {
        let secrets = [1, 2, 3, 4].map(|n| Zeroizing::new([n; 32]));
        derive(&secrets.each_ref(), &[header, &pattern(PUBLIC_LEN, 1)])
    }

    #[test]
    fn keys_match_the_vectors() {
        let keys = keys(&header(0));
        let all = [&keys.aes, &keys.chacha, &keys.seal_sha2, &keys.seal_sha3];
        for (number, key) in (1..).zip(all) {
            assert_eq!(hex(key.as_slice()), vector(&format!("key-{number}")));
        }
    }

    #[test]
    fn files_match_the_vectors() {
        let cases = [
            ("file-empty", 0, 0),
            ("file-one-byte", 1, 0),
            ("file-one-block", BLOCK, 0),
            ("file-block-and-a-bit", BLOCK + 1000, 0),
            ("file-three-blocks", 2 * BLOCK + 7, 0),
            ("file-signed-flag", 1000, 1),
        ];
        for (name, len, signed) in cases {
            let data = pattern(len, 5);
            let mut file = header(signed);
            let keys = keys(&file);
            write_blocks(&keys, data.as_slice(), &mut file).unwrap();
            assert_eq!(hex(&Sha256::digest(&file)), vector(name), "{name}");

            let mut opened = Vec::new();
            read_blocks(&keys, &file[HEADER..], &mut opened).unwrap();
            assert_eq!(opened, data, "{name}");
        }
    }
}

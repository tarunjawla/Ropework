//! Encrypts and decrypts whole files, one block at a time (SPEC sections 5 to 9).

use std::io::{Cursor, ErrorKind, Read, Write};

use zeroize::Zeroizing;

use subtle::ConstantTimeEq;

use crate::block::{BLOCK, SEAL, lock, open, seal};
use crate::kdf::{DATA, Keys, V3, WRAP, derive};
use crate::kem::{Hqc, Kem, MlKem, Ntru, Rsa, Secret, random};
use crate::sign::{LABEL_V3, LABEL_V4, SIGNATURE, SignKey, Summary, verify};
use crate::{Error, PREFIX, PREFIX_V3, PublicKey, SecretKey};

/// The most recipients one file can have.
pub const MAX_RECIPIENTS: usize = 255;

/// The four KEM ciphertexts made for one recipient.
const CIPHERTEXTS: usize =
    MlKem::CIPHERTEXT_LEN + Hqc::CIPHERTEXT_LEN + Rsa::CIPHERTEXT_LEN + Ntru::CIPHERTEXT_LEN;
/// One recipient's entry in the header: their KEM ciphertexts, then the file key, encrypted
/// and sealed for them.
pub(crate) const STANZA: usize = CIPHERTEXTS + 32 + SEAL;
/// The prefix, whether the file is signed, and how many recipients it has.
pub(crate) const START: usize = PREFIX.len() + 2;
/// The whole header of a format 3 file, which always had one recipient.
pub(crate) const HEADER_V3: usize = PREFIX_V3.len() + 1 + CIPHERTEXTS;

/// Encrypt `data` so that only the owner of `recipient` can read it.
///
/// For several recipients, or to sign the file, use [`encrypt_stream`].
pub fn encrypt(recipient: &PublicKey, data: &[u8]) -> Result<Vec<u8>, Error> {
    let blocks = data.len().div_ceil(BLOCK).max(1);
    let mut out = Vec::with_capacity(START + STANZA + data.len() + blocks * SEAL);
    encrypt_stream(&[recipient], None, data, &mut out)?;
    Ok(out)
}

/// Open a file without checking who sent it. Returns nothing unless every block is intact.
pub fn decrypt(key: &SecretKey, file: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Reserving the space up front means no unwiped copies are left behind.
    let mut out = Zeroizing::new(Vec::with_capacity(file.len()));
    decrypt_stream(key, None, file, &mut *out)?;
    Ok(out)
}

/// Encrypt data of any size, without loading it all into memory, for one or more
/// recipients. Each of them can open the file with their own private key.
///
/// Give a `sender` to sign the file, so the recipients can check who it came from. To be
/// able to open the file yourself later, include your own public key as a recipient.
///
/// **Every recipient can read the file, and so could change it for the others.** A
/// signature from `sender` is what proves to each recipient that the contents are the
/// sender's.
pub fn encrypt_stream(
    recipients: &[&PublicKey],
    sender: Option<&SecretKey>,
    input: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(Error::Recipients);
    }
    let file_key = random::<32>()?;
    let mut header = Vec::with_capacity(START + recipients.len() * STANZA);
    header.extend_from_slice(PREFIX);
    header.push(u8::from(sender.is_some()));
    header.push(recipients.len() as u8);
    for recipient in recipients {
        header.extend_from_slice(&stanza(recipient, &file_key)?);
    }
    let keys = derive(DATA, &[&file_key], &[&header]);
    output.write_all(&header)?;
    match sender {
        None => write_blocks(&keys, input, output),
        Some(sender) => {
            let summary = Summary::new(LABEL_V4, &[&header, &sender.public_key().0]);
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

/// Share `file_key` with one recipient (SPEC section 5).
fn stanza(recipient: &PublicKey, file_key: &Secret) -> Result<Vec<u8>, Error> {
    let [ml_kem, hqc, rsa, ntru, _] = recipient.parts();
    let (c1, s1) = MlKem::encapsulate(ml_kem)?;
    let (c2, s2) = Hqc::encapsulate(hqc)?;
    let (c3, s3) = Rsa::encapsulate(rsa)?;
    let (c4, s4) = Ntru::encapsulate(ntru)?;
    let ciphertexts = [c1, c2, c3, c4].concat();
    let keys = derive(
        WRAP,
        &[&s1, &s2, &s3, &s4],
        &[PREFIX, &ciphertexts, &recipient.0],
    );
    let wrapped = pad(&keys, file_key.as_slice());
    let seal = seal(&keys, 0, true, wrapped.as_slice());
    Ok([ciphertexts.as_slice(), wrapped.as_slice(), &seal].concat())
}

/// XOR the file key with the first wrap key, `w1` in SPEC section 5. Running it twice
/// restores the original.
///
/// The file key is not encrypted with AES and ChaCha20: anyone with the file key can make
/// the data's seals, so breaking both ciphers would then let an attacker change files, not
/// just read them. The pad is safe while either hash family is.
fn pad(keys: &Keys, data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0; 32]);
    for (out, (a, b)) in out.iter_mut().zip(data.iter().zip(keys.aes.iter())) {
        *out = a ^ b;
    }
    out
}

/// Decrypt data of any size without loading it all into memory.
///
/// Give a `sender` to accept the file only if they signed it. Returns whether the file is
/// signed, **which proves nothing unless you gave a `sender`**.
///
/// Blocks are written as they are checked, so a file that was cut short is only noticed at
/// the end. **If this returns an error, discard everything written to `output`.**
///
/// **With a `sender`, use [`decrypt_verified`] instead**, unless you must have the data
/// before the end of the file. A signature can only be checked once all the data has been
/// read, so this function **writes a signed file's data to `output` before its signature
/// is checked**: until it returns `Ok`, that data may come from anyone, and it is all there
/// even when the result is [`Error::WrongSender`]. (A file that isn't signed at all is
/// refused before anything is written.)
pub fn decrypt_stream(
    key: &SecretKey,
    sender: Option<&PublicKey>,
    input: impl Read,
    output: impl Write,
) -> Result<bool, Error> {
    decrypt_stream_any(&[key], sender, input, output).map(|opened| opened.signed)
}

/// Which key opened a file, and whether it was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// The position of the key that opened the file, in the list given.
    pub key: usize,
    /// Whether the file is signed. **This proves nothing unless you gave a `sender`.**
    pub signed: bool,
}

/// Like [`decrypt_stream`], but tries each of `keys`, for when you have several keys and
/// don't know which one a file was encrypted for. Files don't name their recipients, so
/// the only way to find out is to try.
///
/// Like [`decrypt_stream`], this writes a signed file's data before checking its
/// signature. With a `sender`, use [`decrypt_verified_any`] instead.
pub fn decrypt_stream_any(
    keys: &[&SecretKey],
    sender: Option<&PublicKey>,
    mut input: impl Read,
    mut output: impl Write,
) -> Result<Opened, Error> {
    let (header, held) = find_header_key(keys, &mut input, false)?;
    let key = keys[header.key];
    let mut input = held.chain(input);
    if !header.signed {
        // The header says the file isn't signed, so a required sender can't have signed it:
        // refuse before releasing any of its data. That byte is authenticated only by the
        // first block's seal (the data keys depend on the whole header), so check that seal
        // first: a signed file whose byte was changed is damaged, not from someone else.
        if sender.is_some() {
            return Err(refuse_unsigned(&header.keys, input));
        }
        read_blocks(&header.keys, input, output)?;
        return Ok(Opened {
            key: header.key,
            signed: false,
        });
    }

    let mut summary = sender.map(|sender| header.summary(key, sender));
    let mut checking = Checking {
        output: &mut output,
        summary: summary.as_mut(),
        held: Zeroizing::new(Vec::with_capacity(BLOCK + SIGNATURE)),
    };
    read_blocks(&header.keys, &mut input, &mut checking)?;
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
    Ok(Opened {
        key: header.key,
        signed: true,
    })
}

/// Where [`decrypt_verified`] keeps a file's data until every check has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// In memory, wiped afterwards. A file with more than `limit` bytes of data is refused
    /// with `Error::Io(ErrorKind::FileTooLarge)`, and nothing is released.
    Memory {
        /// The most data to hold, in bytes.
        limit: usize,
    },
    /// In a temporary file in the system's temporary folder that has no name, can be read
    /// only by this user, and is deleted by the system when it is closed, even if the
    /// program crashes. The data reaches the disk, where it isn't wiped: use
    /// [`Hold::Memory`] if that matters. Not available in browsers.
    #[cfg(not(target_arch = "wasm32"))]
    TemporaryFile,
}

/// Decrypt a file, and write its data to `output` only once every block, and the
/// signature of `sender` if one is given, has been checked.
///
/// **This is the function to use with a `sender`.** If any check fails, nothing at all is
/// written to `output`, and the held data is discarded. The data is held as `hold` says
/// until then, so it is released only at the end of the file; use [`decrypt_stream`] if
/// you need it sooner and can throw away what you were given.
///
/// Returns whether the file is signed, **which proves nothing unless you gave a
/// `sender`**.
pub fn decrypt_verified(
    key: &SecretKey,
    sender: Option<&PublicKey>,
    input: impl Read,
    output: impl Write,
    hold: Hold,
) -> Result<bool, Error> {
    decrypt_verified_any(&[key], sender, input, output, hold).map(|opened| opened.signed)
}

/// Like [`decrypt_verified`], but tries each of `keys`, as [`decrypt_stream_any`] does.
pub fn decrypt_verified_any(
    keys: &[&SecretKey],
    sender: Option<&PublicKey>,
    input: impl Read,
    mut output: impl Write,
    hold: Hold,
) -> Result<Opened, Error> {
    match hold {
        Hold::Memory { limit } => {
            let mut held = InMemory {
                data: Zeroizing::new(Vec::new()),
                limit,
            };
            let opened = decrypt_stream_any(keys, sender, input, &mut held)?;
            output.write_all(&held.data)?;
            output.flush()?;
            Ok(opened)
        }
        #[cfg(not(target_arch = "wasm32"))]
        Hold::TemporaryFile => {
            use std::io::{Seek, SeekFrom};
            // Created readable only by this user, and already without a name, so nothing
            // else can open it and the system deletes it when it is closed.
            let mut held = tempfile::tempfile()?;
            let opened = decrypt_stream_any(keys, sender, input, &mut held)?;
            held.seek(SeekFrom::Start(0))?;
            let mut buffer = Zeroizing::new(vec![0; BLOCK]);
            loop {
                let len = fill(&mut held, &mut buffer)?;
                output.write_all(&buffer[..len])?;
                if len < buffer.len() {
                    break;
                }
            }
            output.flush()?;
            Ok(opened)
        }
    }
}

/// Data held in memory, up to a limit. It grows by copying into a new buffer, so that the
/// old one is wiped rather than freed with the data still in it.
struct InMemory {
    data: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl Write for InMemory {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let len = self
            .data
            .len()
            .checked_add(data.len())
            .filter(|&len| len <= self.limit)
            .ok_or_else(|| std::io::Error::from(ErrorKind::FileTooLarge))?;
        if len > self.data.capacity() {
            let room = len
                .max(self.data.capacity().saturating_mul(2))
                .min(self.limit);
            let mut bigger = Zeroizing::new(Vec::with_capacity(room));
            bigger.extend_from_slice(&self.data);
            self.data = bigger;
        }
        self.data.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Find which of `keys`, if any, opens a file, reading only as much as needed.
pub fn find_key(keys: &[&SecretKey], mut input: impl Read) -> Result<Option<usize>, Error> {
    // Nothing reads the data afterwards, so the key must be checked here, even alone.
    match find_header_key(keys, &mut input, true) {
        Ok((header, _)) => Ok(Some(header.key)),
        Err(Error::DecryptionFailed) => Ok(None),
        Err(error) => Err(error),
    }
}

/// What can be told about a file without a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    /// The format version: 4, or 3 for files from Ropework 0.3.
    pub version: u8,
    /// How many people it was encrypted for. Who they are isn't recorded.
    pub recipients: usize,
    /// Whether the file says it is signed. Only checking the signature proves who sent it.
    pub signed: bool,
}

/// Read the start of a file, without a key.
pub fn inspect(mut input: impl Read) -> Result<FileInfo, Error> {
    let (_, version, signed) = read_start(&mut input)?;
    let recipients = match version {
        3 => 1,
        _ => {
            let mut count = [0];
            if fill(&mut input, &mut count)? < 1 || count[0] == 0 {
                return Err(Error::DecryptionFailed);
            }
            usize::from(count[0])
        }
    };
    Ok(FileInfo {
        version,
        recipients,
        signed,
    })
}

/// Data read past the header while finding the key, to be read again before the rest.
type Held = Cursor<Zeroizing<Vec<u8>>>;

/// A header that opened, and the keys for the data after it.
struct Header {
    bytes: Vec<u8>,
    version: u8,
    signed: bool,
    /// Which of the keys given opened it.
    key: usize,
    keys: Keys,
}

impl Header {
    /// The start of what a signature from `sender` covers (SPEC section 8).
    fn summary(&self, key: &SecretKey, sender: &PublicKey) -> Summary {
        match self.version {
            3 => Summary::new(LABEL_V3, &[&self.bytes, &key.public_key().0, &sender.0]),
            _ => Summary::new(LABEL_V4, &[&self.bytes, &sender.0]),
        }
    }
}

/// The prefix and the signed flag: returns them with the version.
fn read_start(input: &mut impl Read) -> Result<(Vec<u8>, u8, bool), Error> {
    let mut bytes = vec![0; PREFIX.len() + 1];
    if fill(input, &mut bytes)? < bytes.len() {
        return Err(Error::DecryptionFailed);
    }
    let signed = match bytes[PREFIX.len()] {
        0 => false,
        1 => true,
        _ => return Err(Error::DecryptionFailed),
    };
    let version = if bytes.starts_with(PREFIX) {
        4
    } else if bytes.starts_with(PREFIX_V3) {
        3
    } else {
        return Err(Error::DecryptionFailed);
    };
    Ok((bytes, version, signed))
}

/// Read the header of a format 4 or format 3 file, and find which key opens it.
///
/// Also returns any data read past the header, which the caller must read first.
///
/// For format 3, a single candidate is only checked against the first block if
/// `check_alone` is set; otherwise the caller must read the data, which checks it.
fn find_header_key(
    candidates: &[&SecretKey],
    input: &mut impl Read,
    check_alone: bool,
) -> Result<(Header, Held), Error> {
    if candidates.is_empty() {
        return Err(Error::DecryptionFailed);
    }
    let (mut bytes, version, signed) = read_start(input)?;
    let header = |key, keys, bytes| Header {
        bytes,
        version,
        signed,
        key,
        keys,
    };
    if version == 4 {
        // The number of recipients, then one stanza for each.
        let mut count = [0];
        if fill(input, &mut count)? < 1 || count[0] == 0 {
            return Err(Error::DecryptionFailed);
        }
        bytes.push(count[0]);
        read_more(input, &mut bytes, usize::from(count[0]) * STANZA)?;
        for (index, key) in candidates.iter().enumerate() {
            let mut file_key = None;
            // Every stanza is tried, so the time taken doesn't depend on which one is ours.
            for stanza in bytes[START..].as_chunks::<STANZA>().0 {
                let found = unwrap_stanza(key, stanza)?;
                if file_key.is_none() {
                    file_key = found;
                }
            }
            if let Some(file_key) = file_key {
                let keys = derive(DATA, &[&file_key], &[&bytes]);
                return Ok((header(index, keys, bytes), Cursor::default()));
            }
        }
        return Err(Error::DecryptionFailed);
    }

    // Format 3 has no way to tell whether a key is the right one except by opening the
    // first block. With only one key, there is nothing to choose, so when the data is read
    // next, that is left to the normal reading of the data.
    let rest = HEADER_V3 - bytes.len();
    read_more(input, &mut bytes, rest)?;
    let keys_for = |key: &SecretKey| -> Result<Keys, Error> {
        let secrets = decapsulate(key, &bytes[PREFIX_V3.len() + 1..])?;
        Ok(derive(
            V3,
            &secrets.each_ref(),
            &[&bytes, &key.public_key().0],
        ))
    };
    if candidates.len() == 1 && !check_alone {
        let keys = keys_for(candidates[0])?;
        return Ok((header(0, keys, bytes), Cursor::default()));
    }
    // Hold the first block and one byte more, to know whether it is the last.
    let mut held = Zeroizing::new(vec![0; BLOCK + SEAL + 1]);
    let len = fill(input, &mut held)?;
    held.truncate(len);
    let first = &held[..len.min(BLOCK + SEAL)];
    let split = first
        .len()
        .checked_sub(SEAL)
        .ok_or(Error::DecryptionFailed)?;
    let (data, given) = first.split_at(split);
    for (index, key) in candidates.iter().enumerate() {
        let keys = keys_for(key)?;
        let last = len <= BLOCK + SEAL;
        if bool::from(seal(&keys, 0, last, data).as_slice().ct_eq(given)) {
            return Ok((header(index, keys, bytes), Cursor::new(held)));
        }
    }
    Err(Error::DecryptionFailed)
}

/// Recover the file key from one stanza, if it was made for `key`.
fn unwrap_stanza(key: &SecretKey, stanza: &[u8]) -> Result<Option<Secret>, Error> {
    let (ciphertexts, rest) = stanza.split_at(CIPHERTEXTS);
    let (wrapped, seal_given) = rest.split_at(32);
    let secrets = decapsulate(key, ciphertexts)?;
    let recipient = &key.public_key().0;
    let keys = derive(WRAP, &secrets.each_ref(), &[PREFIX, ciphertexts, recipient]);
    let intact = seal(&keys, 0, true, wrapped).as_slice().ct_eq(seal_given);
    Ok(bool::from(intact).then(|| pad(&keys, wrapped)))
}

/// Recover all four shared secrets. No KEM reports failure (SPEC section 9, step 2).
fn decapsulate(key: &SecretKey, ciphertexts: &[u8]) -> Result<[Secret; 4], Error> {
    let (c1, rest) = ciphertexts.split_at(MlKem::CIPHERTEXT_LEN);
    let (c2, rest) = rest.split_at(Hqc::CIPHERTEXT_LEN);
    let (c3, c4) = rest.split_at(Rsa::CIPHERTEXT_LEN);
    Ok([
        key.ml_kem.decapsulate(c1)?,
        key.hqc.decapsulate(c2)?,
        key.rsa.decapsulate(c3)?,
        key.ntru.decapsulate(c4)?,
    ])
}

/// Append exactly `len` more bytes from `input`, or fail.
fn read_more(input: &mut impl Read, bytes: &mut Vec<u8>, len: usize) -> Result<(), Error> {
    let start = bytes.len();
    bytes.resize(start + len, 0);
    if fill(input, &mut bytes[start..])? < len {
        return Err(Error::DecryptionFailed);
    }
    Ok(())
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
            let signature = self.key.sign(summary).map_err(std::io::Error::other)?;
            self.signature = Cursor::new(signature);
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

/// The error for an unsigned file when a sender is required: `WrongSender` if the first
/// block's seal, and so the header, is intact, `DecryptionFailed` if not. Reads at most the
/// first block and the read-ahead, and writes nothing.
fn refuse_unsigned(keys: &Keys, input: impl Read) -> Error {
    let first = for_each_block(input, BLOCK + SEAL, |index, last, block| {
        let Some(split) = block.len().checked_sub(SEAL) else {
            return Err(Error::DecryptionFailed);
        };
        let (data, seal) = block.split_at_mut(split);
        // Stop after the first block either way.
        Err(if open(keys, index, last, data, seal) {
            Error::WrongSender
        } else {
            Error::DecryptionFailed
        })
    });
    first.err().unwrap_or(Error::DecryptionFailed)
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

    /// `vectors/format-3.txt` and `vectors/format-4.txt`, which `tools/check_spec.py` also
    /// checks. The Python version was written separately from SPEC.md, so the two can't
    /// share a mistake by accident.
    fn find(file: &'static str, name: &str) -> &'static str {
        file.lines()
            .filter_map(|line| line.split('#').next()?.split_once(' '))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.trim())
            .unwrap_or_else(|| panic!("no vector named {name}"))
    }

    pub(crate) fn vector(name: &str) -> &'static str {
        find(include_str!("../../../vectors/format-3.txt"), name)
    }

    pub(crate) fn vector4(name: &str) -> &'static str {
        find(include_str!("../../../vectors/format-4.txt"), name)
    }

    pub(crate) fn pattern(len: usize, start: usize) -> Vec<u8> {
        (0..len).map(|i| (start + 7 * i + i / 256) as u8).collect()
    }

    pub(crate) fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Fixed KEM ciphertexts, starting each pattern at `first`, `first + 1`, ... `first + 4`.
    fn ciphertexts(first: usize) -> Vec<u8> {
        let lens = [
            MlKem::CIPHERTEXT_LEN,
            Hqc::CIPHERTEXT_LEN,
            Rsa::CIPHERTEXT_LEN,
            Ntru::CIPHERTEXT_LEN,
        ];
        let starts = [first, first + 1, first + 2, first + 4];
        lens.iter()
            .zip(starts)
            .flat_map(|(&len, start)| pattern(len, start))
            .collect()
    }

    /// Fixed KEM secrets: 32 bytes each of `first`, `first + 1`, `first + 2`, `first + 3`.
    fn secrets(first: u8) -> [Secret; 4] {
        [0, 1, 2, 3].map(|n| Zeroizing::new([first + n; 32]))
    }

    // Format 3.

    pub(crate) fn header(signed: u8) -> Vec<u8> {
        [PREFIX_V3.as_slice(), &[signed], &ciphertexts(2)].concat()
    }

    fn keys(header: &[u8]) -> Keys {
        derive(
            V3,
            &secrets(1).each_ref(),
            &[header, &pattern(PUBLIC_LEN, 1)],
        )
    }

    fn all(keys: &Keys) -> [&Secret; 4] {
        [&keys.aes, &keys.chacha, &keys.seal_sha2, &keys.seal_sha3]
    }

    /// The six files in both vector files: name, length of data, and whether signed.
    const FILES: [(&str, usize, u8); 6] = [
        ("file-empty", 0, 0),
        ("file-one-byte", 1, 0),
        ("file-one-block", BLOCK, 0),
        ("file-block-and-a-bit", BLOCK + 1000, 0),
        ("file-three-blocks", 2 * BLOCK + 7, 0),
        ("file-signed-flag", 1000, 1),
    ];

    /// Encrypts `data` after `header`, checks the vector, and checks it decrypts again.
    fn check_file(header: Vec<u8>, keys: &Keys, data: &[u8], expected: &str, name: &str) {
        let start = header.len();
        let mut file = header;
        write_blocks(keys, data, &mut file).unwrap();
        assert_eq!(hex(&Sha256::digest(&file)), expected, "{name}");
        let mut opened = Vec::new();
        read_blocks(keys, &file[start..], &mut opened).unwrap();
        assert_eq!(opened, data, "{name}");
    }

    #[test]
    fn keys_match_the_vectors() {
        for (number, key) in (1..).zip(all(&keys(&header(0)))) {
            assert_eq!(hex(key.as_slice()), vector(&format!("key-{number}")));
        }
    }

    #[test]
    fn files_match_the_vectors() {
        for (name, len, signed) in FILES {
            let file = header(signed);
            let keys = keys(&file);
            check_file(file, &keys, &pattern(len, 5), vector(name), name);
        }
    }

    // Format 4.

    /// The file key, and the two recipients: (secrets, ciphertexts, public key).
    fn file_key() -> Secret {
        Zeroizing::new(pattern(32, 9).try_into().unwrap())
    }

    fn recipient(which: usize) -> ([Secret; 4], Vec<u8>, Vec<u8>) {
        match which {
            1 => (secrets(1), ciphertexts(2), pattern(PUBLIC_LEN, 1)),
            _ => (secrets(5), ciphertexts(12), pattern(PUBLIC_LEN, 11)),
        }
    }

    fn wrap_keys(which: usize) -> Keys {
        let (secrets, ciphertexts, public) = recipient(which);
        derive(WRAP, &secrets.each_ref(), &[PREFIX, &ciphertexts, &public])
    }

    fn fixed_stanza(which: usize) -> Vec<u8> {
        let keys = wrap_keys(which);
        let wrapped = pad(&keys, file_key().as_slice());
        let seal = seal(&keys, 0, true, wrapped.as_slice());
        [recipient(which).1.as_slice(), wrapped.as_slice(), &seal].concat()
    }

    pub(crate) fn header4(signed: u8, recipients: usize) -> Vec<u8> {
        let mut out = [PREFIX.as_slice(), &[signed, recipients as u8]].concat();
        (1..=recipients).for_each(|which| out.extend(fixed_stanza(which)));
        out
    }

    #[test]
    fn format_4_keys_match_the_vectors() {
        for (number, key) in (1..).zip(all(&wrap_keys(1))) {
            assert_eq!(hex(key.as_slice()), vector4(&format!("wrap-key-{number}")));
        }
        assert_eq!(
            hex(&fixed_stanza(1)[CIPHERTEXTS..]),
            vector4("wrapped-file-key")
        );
        let data_keys = derive(DATA, &[&file_key()], &[&header4(0, 1)]);
        for (number, key) in (1..).zip(all(&data_keys)) {
            assert_eq!(hex(key.as_slice()), vector4(&format!("data-key-{number}")));
        }
    }

    #[test]
    fn format_4_files_match_the_vectors() {
        let cases = FILES.map(|(name, len, signed)| (name, len, signed, 1));
        let two = [("file-two-recipients", 1000, 0, 2)];
        for (name, len, signed, recipients) in cases.into_iter().chain(two) {
            let header = header4(signed, recipients);
            let keys = derive(DATA, &[&file_key()], &[&header]);
            check_file(header, &keys, &pattern(len, 5), vector4(name), name);
        }
    }

    #[test]
    fn each_stanza_opens_only_for_its_own_keys() {
        for which in [1, 2] {
            let stanza = fixed_stanza(which);
            let (wrapped, given) = stanza[CIPHERTEXTS..].split_at(32);
            let (mine, other) = (wrap_keys(which), wrap_keys(3 - which));
            assert_eq!(seal(&mine, 0, true, wrapped), given);
            assert_ne!(seal(&other, 0, true, wrapped), given);
            assert_eq!(*pad(&mine, wrapped), *file_key());
        }
    }

    #[test]
    fn format_3_files_open_when_several_keys_are_tried() {
        // Finding the key holds back the first block, which must then be read again.
        let (ben, other) = (
            SecretKey::generate().unwrap(),
            SecretKey::generate().unwrap(),
        );
        // Real ciphertexts: RSA answers a made-up one with a new random secret each time.
        let [ml_kem, hqc, rsa, ntru, _] = ben.public_key().parts().map(<[u8]>::to_vec);
        let (c1, _) = MlKem::encapsulate(&ml_kem).unwrap();
        let (c2, _) = Hqc::encapsulate(&hqc).unwrap();
        let (c3, _) = Rsa::encapsulate(&rsa).unwrap();
        let (c4, _) = Ntru::encapsulate(&ntru).unwrap();
        let header = [PREFIX_V3.as_slice(), &[0], &c1, &c2, &c3, &c4].concat();
        let secrets = decapsulate(&ben, &header[PREFIX_V3.len() + 1..]).unwrap();
        let keys = derive(V3, &secrets.each_ref(), &[&header, &ben.public_key().0]);
        let data = pattern(3 * BLOCK + 5, 1);
        for len in [0, 10, BLOCK, BLOCK + 1, data.len()] {
            let mut file = header.clone();
            write_blocks(&keys, &data[..len], &mut file).unwrap();
            let mut opened = Vec::new();
            let found = decrypt_stream_any(&[&other, &ben], None, file.as_slice(), &mut opened);
            assert_eq!(
                found,
                Ok(Opened {
                    key: 1,
                    signed: false
                }),
                "{len}"
            );
            assert_eq!(opened, data[..len], "{len}");
        }
    }

    #[test]
    fn the_file_key_does_not_depend_on_the_ciphers() {
        // Breaking AES and ChaCha20 must not reveal the file key (see `pad`).
        let keys = wrap_keys(1);
        let mut through_ciphers = *file_key().clone();
        lock(&keys, 0, true, &mut through_ciphers);
        assert_ne!(through_ciphers, *pad(&keys, file_key().as_slice()));
    }

    // The three tests below check rules that the audit's mutation testing could break
    // without any other test noticing (audit/SECURITY_AUDIT_REPORT.md, section 8).

    #[test]
    fn a_stanza_binds_the_recipient_key() {
        // SPEC section 5: the wrap keys' transcript is PREFIX || c || pk, so a stanza can't
        // be presented as made for a different key.
        let ben = SecretKey::generate().unwrap();
        let made = stanza(&ben.public_key(), &file_key()).unwrap();
        let (ciphertexts, rest) = made.split_at(CIPHERTEXTS);
        let (wrapped, given) = rest.split_at(32);
        let secrets = decapsulate(&ben, ciphertexts).unwrap();
        let recipient = &ben.public_key().0;
        let keys = derive(WRAP, &secrets.each_ref(), &[PREFIX, ciphertexts, recipient]);
        assert_eq!(seal(&keys, 0, true, wrapped), given);
        assert_eq!(*pad(&keys, wrapped), *file_key());
        let unbound = derive(WRAP, &secrets.each_ref(), &[PREFIX, ciphertexts]);
        assert_ne!(seal(&unbound, 0, true, wrapped), given);
    }

    fn header_for(key: &SecretKey, signed: u8) -> (Vec<u8>, Keys) {
        let made = stanza(&key.public_key(), &file_key()).unwrap();
        let header = [PREFIX.as_slice(), &[signed, 1], &made].concat();
        let keys = derive(DATA, &[&file_key()], &[&header]);
        (header, keys)
    }

    #[test]
    fn a_signed_file_shorter_than_a_signature_is_refused() {
        // Correctly sealed, marked signed, but too short to hold a signature (SPEC section
        // 9, step 6).
        let ben = SecretKey::generate().unwrap();
        let (header, keys) = header_for(&ben, 1);
        for len in [0, 1, SIGNATURE - 1] {
            let mut file = header.clone();
            write_blocks(&keys, pattern(len, 3).as_slice(), &mut file).unwrap();
            let mut opened = Vec::new();
            let result = decrypt_stream_any(&[&ben], None, file.as_slice(), &mut opened);
            assert_eq!(result, Err(Error::DecryptionFailed), "{len}");
            assert!(opened.is_empty(), "{len}");
        }
    }

    #[test]
    fn an_empty_block_after_the_first_is_refused() {
        // SPEC section 9, step 5: only block 0 may be empty, so each file has one encoding.
        let ben = SecretKey::generate().unwrap();
        let (header, keys) = header_for(&ben, 0);
        let mut first = pattern(BLOCK, 4);
        let mut file = header.clone();
        let seal_first = lock(&keys, 0, false, &mut first);
        file.extend([first.as_slice(), &seal_first].concat());
        file.extend(lock(&keys, 1, true, &mut []));
        assert_eq!(decrypt(&ben, &file).unwrap_err(), Error::DecryptionFailed);
        // The same data, encoded as the writer does, opens.
        let mut honest = header;
        write_blocks(&keys, pattern(BLOCK, 4).as_slice(), &mut honest).unwrap();
        assert_eq!(*decrypt(&ben, &honest).unwrap(), pattern(BLOCK, 4));
    }
}

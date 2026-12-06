//! Round trips and tampering, through the public interface only.

use std::sync::LazyLock;
use std::thread;

use ropework_core::{
    Error, PublicKey, SecretKey, decrypt, decrypt_stream, encrypt, encrypt_stream,
};

/// Format 4 with one recipient: prefix, signed marker, count, then one stanza.
const HEADER: usize = 12 + 18316;
const BLOCK: usize = 65536;
const SEALED: usize = BLOCK + 64;

static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());

fn random_data(len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    getrandom::fill(&mut data).unwrap();
    data
}

fn rejected(file: &[u8]) -> bool {
    matches!(decrypt(&BEN, file), Err(Error::DecryptionFailed))
}

/// Run `check` for every number below `count`, across all processor cores.
fn in_parallel(count: usize, check: impl Fn(usize) + Sync) {
    let threads = thread::available_parallelism().map_or(4, usize::from);
    thread::scope(|scope| {
        for first in 0..threads {
            let check = &check;
            scope.spawn(move || (first..count).step_by(threads).for_each(check));
        }
    });
}

#[test]
fn a_thousand_random_files_open_correctly() {
    in_parallel(1000, |_| {
        let size = random_data(4);
        let len = u32::from_le_bytes(size.try_into().unwrap()) as usize % 200_000;
        let data = random_data(len);
        let file = encrypt(&BEN.public_key(), &data).unwrap();
        assert_eq!(*decrypt(&BEN, &file).unwrap(), data);
    });
}

#[test]
fn sizes_around_block_edges() {
    for len in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK, 3 * BLOCK + 7] {
        let data = random_data(len);
        let file = encrypt(&BEN.public_key(), &data).unwrap();
        let blocks = len.div_ceil(BLOCK).max(1);
        assert_eq!(file.len(), HEADER + len + 64 * blocks);
        assert_eq!(*decrypt(&BEN, &file).unwrap(), data);
    }
}

#[test]
fn changing_any_byte_is_rejected() {
    let file = encrypt(&BEN.public_key(), b"pay Ana 100 euros").unwrap();
    in_parallel(file.len(), |i| {
        let mut bad = file.clone();
        bad[i] ^= 1 << (i % 8);
        assert!(rejected(&bad), "a change to byte {i} was accepted");
    });
}

#[test]
fn cutting_the_file_short_is_rejected() {
    let file = encrypt(&BEN.public_key(), &random_data(2 * BLOCK + 100)).unwrap();
    for len in [
        0,
        1,
        10,
        HEADER,
        HEADER + 63,
        HEADER + 64,
        HEADER + SEALED,
        HEADER + 2 * SEALED,
    ] {
        assert!(rejected(&file[..len]), "accepted only {len} bytes");
    }
    assert!(rejected(&file[..file.len() - 1]));
}

#[test]
fn moving_adding_or_mixing_blocks_is_rejected() {
    let data = random_data(3 * BLOCK);
    let file = encrypt(&BEN.public_key(), &data).unwrap();
    let block = |n: usize| HEADER + n * SEALED..HEADER + (n + 1) * SEALED;

    let mut swapped = file.clone();
    swapped[block(0)].copy_from_slice(&file[block(1)]);
    swapped[block(1)].copy_from_slice(&file[block(0)]);
    assert!(rejected(&swapped));

    let repeated = [&file[..], &file[block(2)]].concat();
    assert!(rejected(&repeated));
    assert!(rejected(&[&file[..], &[0]].concat()));

    // Same data and recipient, but a different file, so different keys.
    let other = encrypt(&BEN.public_key(), &data).unwrap();
    let mut mixed = file.clone();
    mixed[block(1)].copy_from_slice(&other[block(1)]);
    assert!(rejected(&mixed));
}

#[test]
fn only_the_right_key_opens_a_file() {
    let file = encrypt(&SecretKey::generate().unwrap().public_key(), b"not for Ben").unwrap();
    assert!(rejected(&file));
}

#[test]
fn keys_survive_saving_and_loading() {
    let public = PublicKey::from_bytes(&BEN.public_key().to_bytes()).unwrap();
    let private = SecretKey::from_bytes(&BEN.to_bytes().unwrap()).unwrap();
    assert_eq!(private.public_key(), public);
    let file = encrypt(&public, b"hello").unwrap();
    assert_eq!(*decrypt(&private, &file).unwrap(), b"hello");
}

#[test]
fn damaged_keys_are_rejected() {
    let public = BEN.public_key().to_bytes();
    let private = BEN.to_bytes().unwrap();
    for len in [0, 9, 10, 50, 100, public.len() - 1] {
        assert_eq!(
            PublicKey::from_bytes(&public[..len]),
            Err(Error::InvalidKey)
        );
    }
    for len in [0, 9, 10, 50, 106, private.len() - 1] {
        assert!(matches!(
            SecretKey::from_bytes(&private[..len]),
            Err(Error::InvalidKey)
        ));
    }
    assert!(PublicKey::from_bytes(&private).is_err());
}

/// Hands out data a few bytes at a time, like a slow network connection.
struct Slow<'a>(&'a [u8]);

impl std::io::Read for Slow<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let len = buffer.len().min(self.0.len()).min(1000);
        buffer[..len].copy_from_slice(&self.0[..len]);
        self.0 = &self.0[len..];
        Ok(len)
    }
}

#[test]
fn slow_input_gives_the_same_result() {
    let data = random_data(2 * BLOCK);
    let mut file = Vec::new();
    encrypt_stream(&[&BEN.public_key()], None, Slow(&data), &mut file).unwrap();
    assert_eq!(file.len(), HEADER + 2 * SEALED);
    assert_eq!(*decrypt(&BEN, &file).unwrap(), data);
}

#[test]
fn passphrase_protects_the_private_key() {
    let saved = BEN.to_protected_bytes("correct horse").unwrap();
    assert!(SecretKey::is_protected(&saved));
    assert!(!SecretKey::is_protected(&BEN.to_bytes().unwrap()));

    let loaded = SecretKey::from_protected_bytes(&saved, "correct horse").unwrap();
    assert_eq!(loaded.public_key(), BEN.public_key());

    let wrong = SecretKey::from_protected_bytes(&saved, "wrong horse");
    assert_eq!(wrong.unwrap_err(), Error::WrongPassphrase);
    let mut damaged = saved.clone();
    damaged[60] ^= 1;
    let damaged = SecretKey::from_protected_bytes(&damaged, "correct horse");
    assert_eq!(damaged.unwrap_err(), Error::WrongPassphrase);
    // A protected key can't be read as an unprotected one.
    assert_eq!(
        SecretKey::from_bytes(&saved).unwrap_err(),
        Error::InvalidKey
    );
}

#[test]
fn fingerprints_tell_keys_apart() {
    let fingerprint = BEN.public_key().fingerprint();
    assert_eq!(fingerprint.len(), 79);
    assert_eq!(fingerprint, BEN.public_key().fingerprint());
    assert_ne!(
        fingerprint,
        SecretKey::generate().unwrap().public_key().fingerprint()
    );
}

fn signed(recipient: &SecretKey, sender: &SecretKey, data: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    encrypt_stream(&[&recipient.public_key()], Some(sender), data, &mut file).unwrap();
    file
}

fn open_from(sender: &SecretKey, file: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    decrypt_stream(&BEN, Some(&sender.public_key()), file, &mut out)?;
    Ok(out)
}

#[test]
fn signatures_prove_the_sender() {
    let (ana, eve) = (
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    );
    for len in [0, 1, 30_000, BLOCK, 2 * BLOCK + 5] {
        let data = random_data(len);
        let file = signed(&BEN, &ana, &data);
        assert_eq!(open_from(&ana, &file).unwrap(), data);
        assert_eq!(open_from(&eve, &file), Err(Error::WrongSender));
        // Opening without checking the sender also works.
        assert_eq!(*decrypt(&BEN, &file).unwrap(), data);
    }
    let unsigned = encrypt(&BEN.public_key(), b"trust me").unwrap();
    assert_eq!(open_from(&ana, &unsigned), Err(Error::WrongSender));
}

#[test]
fn the_signed_marker_cannot_be_changed() {
    for mut file in [
        signed(&BEN, &BEN, b"hello"),
        encrypt(&BEN.public_key(), &random_data(40_000)).unwrap(),
    ] {
        file[10] ^= 1;
        assert!(rejected(&file));
    }
}

//! Round trips and tampering, through the public interface only.

use std::sync::LazyLock;
use std::thread;

use ropework_core::{Error, PublicKey, SecretKey, decrypt, encrypt};

const HEADER: usize = 16383;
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

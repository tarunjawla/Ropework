//! Differential fuzzing of the block layer. The fuzzer describes a sequence of blocks
//! (index, last flag, length, filler), which the harness seals correctly with the file
//! key a co-recipient knows. The audit's reference reader (written from SPEC section 9)
//! and the real library must then agree exactly: both accept with the same data, or both
//! refuse. Any disagreement is a parser bug.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ropework_audit::*;
use ropework_core::{SecretKey, decrypt, encrypt_stream};

static ANA: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static HEADER_AND_KEYS: LazyLock<(Vec<u8>, [Key; 4])> = LazyLock::new(|| {
    let mut file = Vec::new();
    encrypt_stream(&[&ANA.public_key(), &BEN.public_key()], None, &b"x"[..], &mut file).unwrap();
    let h = header_len(&file);
    let f = file_key(&ANA.to_bytes().unwrap(), &raw_public(&ANA), &file).unwrap();
    (file[..h].to_vec(), data_keys(&f, &file[..h]))
});

const LENGTHS: [usize; 8] = [0, 1, 2, BLOCK - 1, BLOCK, BLOCK + 1, 100, SEAL];

fuzz_target!(|data: &[u8]| {
    let (header, keys) = &*HEADER_AND_KEYS;
    let mut body = Vec::new();
    for spec in data.chunks_exact(4).take(5) {
        let index = u64::from(spec[0] % 6);
        let last = spec[1] & 1 == 1;
        let len = LENGTHS[usize::from(spec[2]) % LENGTHS.len()];
        let filler = vec![spec[3]; len.min(BLOCK + 1)];
        // Occasionally a block longer than BLOCK, which an honest writer never makes.
        body.extend(one_block(keys, index, last, &filler));
    }
    // Trailing raw bytes, if the input has any left over.
    let tail = data.len() % 4;
    body.extend_from_slice(&data[data.len() - tail..]);

    let reference = open_blocks(keys, &body);
    let file = [header.as_slice(), &body].concat();
    let real = decrypt(&BEN, &file);
    match (&reference, &real) {
        (Ok(a), Ok(b)) => assert_eq!(a.as_slice(), b.as_slice(), "same data"),
        (Err(_), Err(_)) => {}
        _ => panic!(
            "reference {:?} but library {:?}",
            reference.as_ref().map(Vec::len),
            real.as_ref().map(|d| d.len())
        ),
    }
});

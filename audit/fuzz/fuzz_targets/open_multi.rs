//! Several recipients and several candidate keys. Patches a real three-recipient signed
//! file and opens it with `decrypt_stream_any` holding two keys (one of them a stranger's).
//! Any change must be refused with the generic error; refusal in the header must write
//! nothing; nothing may panic.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ropework_audit::header_len;
use ropework_core::{Error, SecretKey, decrypt_stream_any, encrypt_stream};

static KEYS: LazyLock<Vec<SecretKey>> =
    LazyLock::new(|| (0..4).map(|_| SecretKey::generate().unwrap()).collect());
static REAL: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let publics: Vec<_> = KEYS[..3].iter().map(SecretKey::public_key).collect();
    let refs: Vec<_> = publics.iter().collect();
    let mut out = Vec::new();
    encrypt_stream(&refs, Some(&KEYS[0]), [5u8; 70_000].as_slice(), &mut out).unwrap();
    out
});

fuzz_target!(|data: &[u8]| {
    let candidates = [&KEYS[3], &KEYS[2]];
    // Raw input as a file.
    let mut out = Vec::new();
    let r = decrypt_stream_any(&candidates, Some(&KEYS[0].public_key()), data, &mut out);
    assert!(r.is_err() || data == REAL.as_slice());

    // Patches on the real file: (offset, xor) triples.
    let mut file = REAL.clone();
    for p in data.chunks_exact(4) {
        let at = (usize::from(u16::from_le_bytes([p[0], p[1]])) * 37 + usize::from(p[2]) * 65536)
            % file.len();
        file[at] ^= p[3];
    }
    if data.len() % 7 == 3 {
        file.truncate(file.len() - usize::from(data[0]));
    }
    let mut out = Vec::new();
    let r = decrypt_stream_any(&candidates, Some(&KEYS[0].public_key()), file.as_slice(), &mut out);
    if file != *REAL {
        assert_eq!(r.map(|o| o.key), Err(Error::DecryptionFailed));
        // A change inside the header must be caught before any data is written.
        let h = header_len(&REAL);
        let first_change = file.iter().zip(REAL.iter()).position(|(a, b)| a != b);
        if first_change.is_some_and(|c| c < h) {
            assert!(out.is_empty(), "data written after a header change");
        }
    } else {
        assert_eq!(r.map(|o| o.key), Ok(1));
    }
});

//! Any bytes given to `decrypt` must be refused cleanly or opened, never crash.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ropework_core::{Error, SecretKey, decrypt, encrypt};

static KEY: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
/// A real file, so the fuzzer can start from valid bytes and change them.
static REAL: LazyLock<Vec<u8>> =
    LazyLock::new(|| encrypt(&KEY.public_key(), &[7; 70_000]).unwrap());

fuzz_target!(|data: &[u8]| {
    match decrypt(&KEY, data) {
        Ok(_) | Err(Error::DecryptionFailed) => {}
        Err(other) => panic!("unexpected error {other:?}"),
    }
    // Patch the input over the real file, so changes land past the header too.
    if let Some((&at, patch)) = data.split_first_chunk::<2>() {
        let mut file = REAL.clone();
        let start = usize::from(u16::from_le_bytes(at)) * 2;
        let end = (start + patch.len()).min(file.len());
        if start < end {
            file[start..end].copy_from_slice(&patch[..end - start]);
            if file != *REAL {
                assert_eq!(decrypt(&KEY, &file).unwrap_err(), Error::DecryptionFailed);
            }
        }
    }
});

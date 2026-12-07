//! Format 3 files (still opened by 0.5), which the project's fuzzers don't target. Uses the
//! committed v3 fixtures and their throwaway key; opens with one key and with two keys.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ropework_core::{Error, PublicKey, SecretKey, decrypt, decrypt_stream, decrypt_stream_any};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/ropework-core/tests/v3/");
static BEN: LazyLock<SecretKey> =
    LazyLock::new(|| SecretKey::from_bytes(&std::fs::read(format!("{DIR}ben.key")).unwrap()).unwrap());
static ANA: LazyLock<PublicKey> =
    LazyLock::new(|| PublicKey::from_bytes(&std::fs::read(format!("{DIR}ana.pub")).unwrap()).unwrap());
static OTHER: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static FILES: LazyLock<[Vec<u8>; 2]> = LazyLock::new(|| {
    ["unsigned.rope", "signed.rope"].map(|n| std::fs::read(format!("{DIR}{n}")).unwrap())
});

fuzz_target!(|data: &[u8]| {
    let _ = decrypt(&BEN, data);
    let Some((&which, patch)) = data.split_first() else { return };
    let original = &FILES[usize::from(which & 1)];
    let mut file = original.clone();
    for p in patch.chunks_exact(3) {
        let at = usize::from(u16::from_le_bytes([p[0], p[1]])) * 3 % file.len();
        file[at] ^= p[2];
    }
    if which & 2 == 2 {
        file.truncate(file.len().saturating_sub(usize::from(which >> 2)));
    }
    let one = decrypt_stream(&BEN, Some(&ANA), file.as_slice(), &mut Vec::new());
    let two = decrypt_stream_any(&[&OTHER, &BEN], Some(&ANA), file.as_slice(), &mut Vec::new());
    if file != *original {
        assert!(matches!(one, Err(Error::DecryptionFailed | Error::WrongSender)), "{one:?}");
        assert!(two.is_err(), "{two:?}");
    }
});

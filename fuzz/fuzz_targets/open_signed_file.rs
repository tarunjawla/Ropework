//! Streaming decryption with an expected sender: never crash, and never accept a changed file.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use ropework_core::{Error, SecretKey, decrypt_stream, encrypt_stream};

static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static ANA: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static SIGNED: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut file = Vec::new();
    encrypt_stream(
        &[&BEN.public_key()],
        Some(&ANA),
        [3; 1000].as_slice(),
        &mut file,
    )
    .unwrap();
    file
});

fuzz_target!(|data: &[u8]| {
    let mut out = Vec::new();
    let result = decrypt_stream(&BEN, Some(&ANA.public_key()), data, &mut out);
    assert!(matches!(result, Err(Error::DecryptionFailed | Error::WrongSender)) || data == *SIGNED);

    // Flip the bytes the input points at in a real signed file.
    let mut file = SIGNED.clone();
    for pair in data.chunks_exact(3) {
        let at = usize::from(u16::from_le_bytes([pair[0], pair[1]])) % file.len();
        file[at] ^= pair[2];
    }
    let result = decrypt_stream(
        &BEN,
        Some(&ANA.public_key()),
        file.as_slice(),
        &mut Vec::new(),
    );
    if file != *SIGNED {
        assert_eq!(result, Err(Error::DecryptionFailed));
    }
});

//! Reading any bytes as a key must be refused cleanly or give a working key.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ropework_core::{Card, Error, PublicKey, SecretKey, encrypt};

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = PublicKey::from_bytes(data) {
        // A bare key reads back as itself; a card contains the key.
        let card = Card::from_bytes(data).unwrap();
        assert_eq!(card.key(), &key);
        encrypt(&key, b"still works").unwrap();
    }
    match SecretKey::from_bytes(data) {
        Ok(key) => {
            // Saving and loading again must give the same key.
            let again = SecretKey::from_bytes(&key.to_bytes().unwrap()).unwrap();
            assert_eq!(again.public_key(), key.public_key());
        }
        Err(error) => assert_eq!(error, Error::InvalidKey),
    }
    // Opening a protected key runs Argon2id with 256 MiB per try, far too slow to fuzz;
    // checking whether bytes look protected must still never crash.
    let _ = SecretKey::is_protected(data);
});

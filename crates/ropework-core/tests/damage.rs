//! Thousands of randomly damaged files and keys. Each must be handled without a crash.
//! Every case has a number that always produces the same damage, so failures can be repeated.

use std::sync::LazyLock;

use ropework_core::{Error, PublicKey, SecretKey, decrypt, encrypt};

static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());

/// A small repeatable random number generator (SplitMix64). For tests only.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Make one to four random edits.
fn damage(random: &mut Random, original: &[u8]) -> Vec<u8> {
    let mut bytes = original.to_vec();
    for _ in 0..=random.below(4) {
        let start = random.below(bytes.len() + 1);
        let end = (start + random.below(300)).min(bytes.len());
        match random.below(5) {
            0 if start < bytes.len() => bytes[start] ^= 1 << random.below(8),
            1 => bytes.truncate(start),
            2 => drop(bytes.drain(start..end)),
            3 => bytes.extend_from_within(start..end),
            _ => {
                let len = random.below(300);
                bytes.splice(start..end, random.bytes(len));
            }
        }
    }
    bytes
}

#[test]
fn damaged_files_never_open() {
    let file = encrypt(&BEN.public_key(), &Random(0).bytes(70_000)).unwrap();
    for case in 0..5000 {
        let bad = damage(&mut Random(case), &file);
        if bad != file {
            let result = decrypt(&BEN, &bad).map(|_| ());
            assert_eq!(result, Err(Error::DecryptionFailed), "case {case}");
        }
    }
}

#[test]
fn random_data_is_never_a_file_or_a_key() {
    for case in 0..5000 {
        let mut random = Random(case);
        let len = random.below(20_000);
        let garbage = random.bytes(len);
        for prefix in [
            &b""[..],
            b"ROPEWORK\0\x03",
            b"ROPEWPUB\0\x03",
            b"ROPEWSEC\0\x03",
        ] {
            let bytes = [prefix, &garbage].concat();
            assert!(decrypt(&BEN, &bytes).is_err(), "case {case}");
            assert!(SecretKey::from_bytes(&bytes).is_err(), "case {case}");
            // Random bytes of the right length can be a well-formed public key.
            let _ = PublicKey::from_bytes(&bytes);
        }
    }
}

#[test]
fn damaged_keys_never_crash() {
    let public = BEN.public_key().to_bytes();
    let private = BEN.to_bytes().unwrap();
    for case in 0..5000 {
        let mut random = Random(case);
        // A damaged key may still be well formed, so it must also be safe to use.
        if let Ok(key) = PublicKey::from_bytes(&damage(&mut random, &public)) {
            let _ = encrypt(&key, b"hello");
        }
        if let Ok(key) = SecretKey::from_bytes(&damage(&mut random, &private)) {
            let _ = key.public_key().fingerprint();
        }
    }
}

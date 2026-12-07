//! Differential tests: the audit's independent implementation of SPEC.md against the real
//! library, in both directions. If these pass, the forgeries in the other tests are built
//! exactly as a real attacker following the specification would build them.

use std::sync::LazyLock;

use ropework_audit::*;
use ropework_core::{SecretKey, decrypt, decrypt_stream, encrypt_stream};

static KEYS: LazyLock<Vec<SecretKey>> =
    LazyLock::new(|| (0..3).map(|_| SecretKey::generate().unwrap()).collect());

fn file_for(n: usize, sender: Option<&SecretKey>, data: &[u8]) -> Vec<u8> {
    let publics: Vec<_> = KEYS[..n].iter().map(SecretKey::public_key).collect();
    let refs: Vec<_> = publics.iter().collect();
    let mut out = Vec::new();
    encrypt_stream(&refs, sender, data, &mut out).unwrap();
    out
}

const SIZES: [usize; 9] = [0, 1, 31, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK, 2 * BLOCK + 7, 3 * BLOCK];

#[test]
fn independent_implementation_opens_real_files() {
    let mut rng = Rng(1);
    for (case, &len) in SIZES.iter().enumerate() {
        let n = 1 + case % 3;
        let data = rng.bytes(len);
        let file = file_for(n, None, &data);
        for who in 0..n {
            let sk = KEYS[who].to_bytes().unwrap();
            let f = file_key(&sk, &raw_public(&KEYS[who]), &file).expect("stanza opens");
            let h = header_len(&file);
            let opened = open_blocks(&data_keys(&f, &file[..h]), &file[h..]).unwrap();
            assert_eq!(opened, data, "len {len}, recipient {who}");
        }
    }
}

#[test]
fn real_library_opens_files_from_the_independent_implementation() {
    // Keep a real header (so the stanzas are real), learn F as recipient 0, then seal
    // new contents with the independent code. Ropework must accept them: this is how a
    // co-recipient rewrites a file (a documented limit, SPEC section 10).
    let mut rng = Rng(2);
    for &len in &SIZES {
        let file = file_for(2, None, b"original");
        let h = header_len(&file);
        let sk = KEYS[0].to_bytes().unwrap();
        let f = file_key(&sk, &raw_public(&KEYS[0]), &file).unwrap();
        let data = rng.bytes(len);
        let forged = [&file[..h], &seal_blocks(&data_keys(&f, &file[..h]), &data)].concat();
        // The other recipient accepts it.
        assert_eq!(decrypt(&KEYS[1], &forged).unwrap().as_slice(), data, "len {len}");
    }
}

#[test]
fn signed_files_carry_the_signature_as_the_last_bytes() {
    let file = file_for(1, Some(&KEYS[2]), b"hello");
    let h = header_len(&file);
    let sk = KEYS[0].to_bytes().unwrap();
    let f = file_key(&sk, &raw_public(&KEYS[0]), &file).unwrap();
    let opened = open_blocks(&data_keys(&f, &file[..h]), &file[h..]).unwrap();
    assert_eq!(opened.len(), 5 + SIGNATURE);
    assert_eq!(&opened[..5], b"hello");
    let mut out = Vec::new();
    assert!(decrypt_stream(&KEYS[0], Some(&KEYS[2].public_key()), &*file, &mut out).unwrap());
}

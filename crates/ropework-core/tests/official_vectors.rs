//! Checks the key-sharing libraries against official test data.

use hqc_kem::Hqc256;
use ml_kem::kem::KeyExport;
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Update, XofReader};

fn rows(text: &str) -> Vec<Vec<Vec<u8>>> {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split(' ').map(hex).collect())
        .collect()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

#[test]
fn ml_kem_key_generation() {
    let rows = rows(include_str!("data/ml-kem-1024-keygen.txt"));
    assert_eq!(rows.len(), 25);
    for row in rows {
        let seed = <[u8; 64]>::try_from([&row[0][..], &row[1]].concat()).unwrap();
        let key = DecapsulationKey::from_seed(seed.into());
        assert_eq!(sha256(&key.encapsulation_key().to_bytes()), row[2]);
    }
}

#[test]
fn ml_kem_encapsulation() {
    let rows = rows(include_str!("data/ml-kem-1024-encap.txt"));
    assert_eq!(rows.len(), 25);
    for row in rows {
        let key = EncapsulationKey::new(row[0].as_slice().try_into().unwrap()).unwrap();
        let m = <[u8; 32]>::try_from(&row[1][..]).unwrap();
        let (ciphertext, secret) = key.encapsulate_deterministic(&m.into());
        assert_eq!(sha256(&ciphertext), row[2]);
        assert_eq!(secret.as_slice(), row[3]);
    }
}

#[test]
fn hqc() {
    let rows = rows(include_str!("data/hqc-5.txt"));
    assert_eq!(rows.len(), 100);
    for row in rows {
        // The reference code draws its random bytes from SHAKE256(seed || 0).
        let mut hasher = shake::Shake256::default();
        hasher.update(&row[0]);
        hasher.update(&[0]);
        let mut reader = hasher.finalize_xof();
        let (mut seed, mut message, mut salt) = ([0; 32], [0; 32], [0; 16]);
        reader.read(&mut seed);
        reader.read(&mut message);
        reader.read(&mut salt);

        let (public, private) = Hqc256::generate_key_deterministic(&seed);
        let (ciphertext, secret) = public.encapsulate_deterministic(&message, &salt).unwrap();
        assert_eq!(sha256(public.as_ref()), row[1]);
        assert_eq!(sha256(ciphertext.as_ref()), row[2]);
        assert_eq!(secret.as_ref(), row[3]);
        assert_eq!(private.decapsulate(&ciphertext).as_ref(), row[3]);
    }
}

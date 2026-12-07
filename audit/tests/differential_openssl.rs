//! Differential tests of the post-quantum primitives as Ropework uses them, against
//! OpenSSL (3.5 or later, which has ML-KEM, ML-DSA and SLH-DSA).
//!
//! * The ML-KEM-1024 and ML-DSA-87 seeds and the SLH-DSA key in a Ropework private key give
//!   the same public keys in OpenSSL.
//! * OpenSSL verifies the signatures in a real signed Ropework file, over the summary of
//!   SPEC section 8, in pure mode with an empty context, as the spec says.
//! * OpenSSL decapsulates the ML-KEM ciphertexts of real stanzas to the same secret.
//!
//! Skipped (with a message) if no suitable `openssl` is found. Set OPENSSL to choose one.

use std::path::{Path, PathBuf};
use std::process::Command;

use ropework_audit::*;
use ropework_core::{SecretKey, encrypt_stream};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;

fn openssl() -> Option<PathBuf> {
    let candidates = [
        std::env::var("OPENSSL").ok(),
        Some("/opt/homebrew/bin/openssl".into()),
        Some("openssl".into()),
    ];
    candidates.into_iter().flatten().map(PathBuf::from).find(|p| {
        Command::new(p)
            .args(["list", "-signature-algorithms"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("ML-DSA-87"))
    })
}

fn der_len(n: usize) -> Vec<u8> {
    match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    [vec![tag], der_len(body.len()), body.to_vec()].concat()
}

const OID_ML_KEM_1024: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
const OID_ML_DSA_87: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
const OID_SLH_DSA_SHA2_256S: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18];

/// PKCS#8 with the private key as given (already encoded for the algorithm).
fn pkcs8(oid: &[u8], private_key: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &tlv(0x06, oid));
    tlv(0x30, &[tlv(0x02, &[0]), alg, tlv(0x04, private_key)].concat())
}

fn run(ssl: &Path, dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(ssl).args(args).current_dir(dir).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    (out.status.success(), text)
}

/// The raw public key OpenSSL derives from a PKCS#8 private key (last bytes of the SPKI).
fn openssl_public(ssl: &Path, dir: &Path, sk_der: &[u8], len: usize) -> Vec<u8> {
    std::fs::write(dir.join("sk.der"), sk_der).unwrap();
    let (ok, text) = run(ssl, dir, &["pkey", "-in", "sk.der", "-inform", "DER", "-pubout", "-outform", "DER", "-out", "pub.der"]);
    assert!(ok, "openssl pkey: {text}");
    let spki = std::fs::read(dir.join("pub.der")).unwrap();
    spki[spki.len() - len..].to_vec()
}

fn verify(ssl: &Path, dir: &Path, sk_der: &[u8], message: &[u8], sig: &[u8]) -> (bool, String) {
    std::fs::write(dir.join("sk.der"), sk_der).unwrap();
    run(ssl, dir, &["pkey", "-in", "sk.der", "-inform", "DER", "-pubout", "-out", "pub.pem"]);
    std::fs::write(dir.join("msg.bin"), message).unwrap();
    std::fs::write(dir.join("sig.bin"), sig).unwrap();
    run(ssl, dir, &["pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in", "msg.bin", "-sigfile", "sig.bin"])
}

#[test]
fn openssl_agrees_with_ropework_on_keys_signatures_and_ml_kem() {
    let Some(ssl) = openssl() else {
        eprintln!("SKIPPED: no OpenSSL with ML-DSA found");
        return;
    };
    let dir = std::env::temp_dir().join(format!("rw-audit-openssl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let (ana, ben) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
    let sk = ana.to_bytes().unwrap().to_vec();
    let pk = raw_public(&ana);
    let ml_kem_seed = &sk[10..74];
    let ml_dsa_seed = &sk[10 + 64 + 32 + 3059..10 + 64 + 32 + 3059 + 32];
    let slh_dsa_key = &sk[10 + 64 + 32 + 3059 + 32..10 + 64 + 32 + 3059 + 160];
    let (pk_ml_dsa, pk_slh) = (&pk[11256..11256 + 2592], &pk[11256 + 2592..]);

    // Same public keys from the same private material.
    let kem_der = pkcs8(&OID_ML_KEM_1024, &tlv(0x80, ml_kem_seed));
    let dsa_der = pkcs8(&OID_ML_DSA_87, &tlv(0x80, ml_dsa_seed));
    let slh_der = pkcs8(&OID_SLH_DSA_SHA2_256S, slh_dsa_key);
    assert_eq!(openssl_public(&ssl, &dir, &kem_der, 1568), pk[PK_ML_KEM]);
    assert_eq!(openssl_public(&ssl, &dir, &dsa_der, 2592), pk_ml_dsa);
    assert_eq!(openssl_public(&ssl, &dir, &slh_der, 64), pk_slh);

    // A real signed file from Ana to Ben: rebuild the summary independently, take the
    // signature from the decrypted data, and verify both halves with OpenSSL.
    let contents = b"signed contents for the differential test";
    let mut file = Vec::new();
    encrypt_stream(&[&ben.public_key()], Some(&ana), &contents[..], &mut file).unwrap();
    let h = header_len(&file);
    let f = file_key(&ben.to_bytes().unwrap(), &raw_public(&ben), &file).unwrap();
    let data = open_blocks(&data_keys(&f, &file[..h]), &file[h..]).unwrap();
    let (m, sig) = data.split_at(data.len() - SIGNATURE);
    let x = [&file[..h], &pk[..], m].concat();
    let summary = [&SIGN_LABEL[..], &Sha512::digest(&x), &Sha3_512::digest(&x)].concat();
    let (ml_sig, slh_sig) = sig.split_at(4627);
    let (ok1, t1) = verify(&ssl, &dir, &dsa_der, &summary, ml_sig);
    let (ok2, t2) = verify(&ssl, &dir, &slh_der, &summary, slh_sig);
    assert!(ok1, "ML-DSA-87 signature not verified by OpenSSL: {t1}");
    assert!(ok2, "SLH-DSA signature not verified by OpenSSL: {t2}");
    // And a changed summary is refused by OpenSSL too.
    let mut wrong = summary.clone();
    wrong[40] ^= 1;
    assert!(!verify(&ssl, &dir, &dsa_der, &wrong, ml_sig).0);

    // OpenSSL decapsulates real stanzas' ML-KEM ciphertexts to the same secret.
    std::fs::write(dir.join("sk.der"), &kem_der).unwrap();
    for _ in 0..5 {
        let mut f2 = Vec::new();
        encrypt_stream(&[&ana.public_key()], None, &b"x"[..], &mut f2).unwrap();
        let c = &f2[START..START + CIPHERTEXTS];
        let ours = secrets_for(&sk, c)[0];
        std::fs::write(dir.join("ct.bin"), &c[..ML_KEM_CT]).unwrap();
        let (ok, t) = run(&ssl, &dir, &["pkeyutl", "-decap", "-inkey", "sk.der", "-keyform", "DER", "-in", "ct.bin", "-secret", "ss.bin"]);
        assert!(ok, "decap: {t}");
        assert_eq!(std::fs::read(dir.join("ss.bin")).unwrap(), ours);
    }
    std::fs::remove_dir_all(&dir).unwrap();
    println!("OpenSSL agrees: ML-KEM-1024, ML-DSA-87 and SLH-DSA-SHA2-256s keys, signatures, decapsulation");
}

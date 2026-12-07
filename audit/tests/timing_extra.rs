//! Side-channel measurements the project's timing tests don't make. Ignored by default:
//!
//!     cargo test --release --test timing_extra -- --ignored --nocapture --test-threads=1
//!
//! Welch's t-test with dudect's threshold of 4.5, as in crates/ropework-core/src/timing.rs.
//! A pass is evidence on this machine only, not proof of constant time.
//!
//! 1. RSA-OAEP, Manger classes. Two kinds of *invalid* ciphertext: the decrypted block
//!    starts with 0x00 (passes OAEP's first check, fails the hash check), or doesn't.
//!    Manger's attack needs exactly this distinction. The project's test only compares
//!    valid with damaged ciphertexts. Measured on a replica of `Rsa::decapsulate`
//!    (kem/rsa.rs), which is crate-private: same aws-lc-rs calls, same fallback.
//! 2. Stanza position: Ben's stanza first versus last of four, through `decrypt`.

use std::hint::black_box;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::rsa::{KeySize, OAEP_SHA512_MGF1SHA512, OaepPrivateDecryptingKey, PrivateDecryptingKey};
use ropework_audit::Rng;
use ropework_core::{SecretKey, decrypt, encrypt_stream};
use subtle::{ConditionallySelectable, ConstantTimeEq};

const THRESHOLD: f64 = 4.5;

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let s = |x: &[f64]| {
        let n = x.len() as f64;
        let m = x.iter().sum::<f64>() / n;
        (n, m, x.iter().map(|v| (v - m).powi(2)).sum::<f64>() / (n - 1.0))
    };
    let ((na, ma, va), (nb, mb, vb)) = (s(a), s(b));
    (ma - mb) / (va / na + vb / nb).sqrt()
}

fn measure(budget: Duration, mut run: impl FnMut(usize, usize)) -> (f64, usize) {
    let mut times: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
    let mut rng = Rng(0xfeed);
    let start = Instant::now();
    let mut i = 0;
    while start.elapsed() < budget {
        let class = (rng.next() & 1) as usize;
        let t = Instant::now();
        run(class, i);
        times[class].push(t.elapsed().as_nanos() as f64);
        i += 1;
    }
    let mut all: Vec<f64> = times.iter().flatten().copied().collect();
    all.sort_by(f64::total_cmp);
    let limit = all[(all.len() as f64 * 0.9) as usize];
    let [a, b] = times.map(|t| t.into_iter().filter(|&x| x <= limit).collect::<Vec<_>>());
    (welch(&a, &b).abs(), a.len() + b.len())
}

/// Same calls as kem/rsa.rs `decapsulate`.
fn replica_decapsulate(key: &PrivateDecryptingKey, ciphertext: &[u8]) -> [u8; 32] {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).unwrap();
    let mut buffer = [0u8; 384];
    let key = OaepPrivateDecryptingKey::new(key.clone()).unwrap();
    let opened = key
        .decrypt(&OAEP_SHA512_MGF1SHA512, ciphertext, &mut buffer, None)
        .map_or(0, |o| o.len());
    let valid = (opened as u64).ct_eq(&32);
    for (out, b) in secret.iter_mut().zip(buffer.iter()) {
        out.conditional_assign(b, valid);
    }
    secret
}

/// Ciphertexts whose RSA decryption is a chosen block: 256 starting with 0x00 and 256
/// starting with a non-zero byte, the rest random. Raw RSA with e = 65537 in Python.
fn manger_classes(modulus: &[u8]) -> [Vec<Vec<u8>>; 2] {
    let script = r#"
import os, sys
n = int(sys.stdin.read().strip(), 16)
for first in (0, 1):
    for _ in range(256):
        while True:
            body = os.urandom(383)
            m = int.from_bytes(bytes([first if first == 0 else 1 + os.urandom(1)[0] % 255]) + body, "big")
            if m < n: break
        print(first, pow(m, 65537, n).to_bytes(384, "big").hex())
"#;
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let hex: String = modulus.iter().map(|b| format!("{b:02x}")).collect();
    child.stdin.take().unwrap().write_all(hex.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let mut classes = [Vec::new(), Vec::new()];
    for line in String::from_utf8(out.stdout).unwrap().lines() {
        let (c, h) = line.split_once(' ').unwrap();
        let bytes = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect();
        classes[usize::from(c == "1")].push(bytes);
    }
    classes
}

#[test]
#[ignore = "slow measurement"]
fn rsa_oaep_manger_classes() {
    let key = PrivateDecryptingKey::generate(KeySize::Rsa3072).unwrap();
    let spki = AsDer::<PublicKeyX509Der>::as_der(&key.public_key()).unwrap();
    let modulus = &spki.as_ref()[33..33 + 384];
    let classes = manger_classes(modulus);
    assert_eq!((classes[0].len(), classes[1].len()), (256, 256));
    let (t, n) = measure(Duration::from_secs(40), |class, i| {
        black_box(replica_decapsulate(&key, black_box(&classes[class][i % 256])));
    });
    println!("RSA-OAEP leading 0x00 vs non-zero (both invalid): |t| = {t:.2} ({n} samples)");
    assert!(t < THRESHOLD, "decapsulation time depends on the leading byte: |t| = {t:.2}");
}

#[test]
#[ignore = "slow measurement"]
fn stanza_position_does_not_show() {
    let ben = SecretKey::generate().unwrap();
    let others: Vec<SecretKey> = (0..3).map(|_| SecretKey::generate().unwrap()).collect();
    let make = |first: bool| {
        let mut people: Vec<_> = others.iter().map(SecretKey::public_key).collect();
        if first { people.insert(0, ben.public_key()) } else { people.push(ben.public_key()) }
        let refs: Vec<_> = people.iter().collect();
        let mut out = Vec::new();
        encrypt_stream(&refs, None, &b"same contents"[..], &mut out).unwrap();
        out
    };
    let files = [make(true), make(false)];
    let (t, n) = measure(Duration::from_secs(40), |class, _| {
        black_box(decrypt(&ben, black_box(&files[class])).unwrap());
    });
    println!("Ben's stanza first vs last of four: |t| = {t:.2} ({n} samples)");
    assert!(t < THRESHOLD, "time reveals the stanza position: |t| = {t:.2}");
}

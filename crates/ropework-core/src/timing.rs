//! Statistical timing tests for the four decapsulations (the "dudect" method).
//!
//! Each test times thousands of decapsulations of two kinds of ciphertext, chosen in random
//! order, and compares the two sets with Welch's t-test. If the time depends on which kind
//! was given, |t| grows with the number of samples; dudect's threshold is 4.5. A pass is
//! evidence, not proof: it can only find leaks big enough to measure on this machine.
//!
//! They are slow, so they are ignored by default. CI runs them on Linux:
//!
//!     cargo test --release -p ropework-core --lib timing -- --ignored --nocapture

use std::hint::black_box;
use std::time::{Duration, Instant};

use crate::kem::{Hqc, Kem, MlKem, Ntru, Rsa, random};

const THRESHOLD: f64 = 4.5;
/// Measurements above this percentile of all measurements are dropped as noise.
const CROP: f64 = 0.9;
const BUDGET: Duration = Duration::from_secs(20);

/// Welch's t-statistic for the difference between the means of two samples.
fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |x: &[f64]| {
        let n = x.len() as f64;
        let mean = x.iter().sum::<f64>() / n;
        let var = x.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (n, mean, var)
    };
    let ((na, ma, va), (nb, mb, vb)) = (stats(a), stats(b));
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// Times `decapsulate` on inputs from two classes in random order, and returns |t|.
fn measure<K: Kem>(key: &K, classes: [&[Vec<u8>]; 2]) -> (f64, usize) {
    let mut times: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
    let start = Instant::now();
    let mut counters = [0usize; 2];
    while start.elapsed() < BUDGET {
        let bits = random::<64>().unwrap();
        for &bit in bits.iter() {
            let class = usize::from(bit & 1);
            let pool = classes[class];
            let ciphertext = &pool[counters[class] % pool.len()];
            counters[class] += 1;
            let begin = Instant::now();
            black_box(key.decapsulate(black_box(ciphertext)).unwrap());
            times[class].push(begin.elapsed().as_nanos() as f64);
        }
    }
    let mut all: Vec<f64> = times.iter().flatten().copied().collect();
    all.sort_by(f64::total_cmp);
    let limit = all[(all.len() as f64 * CROP) as usize];
    let [a, b] = times.map(|t| t.into_iter().filter(|&x| x <= limit).collect::<Vec<_>>());
    (welch(&a, &b).abs(), a.len() + b.len())
}

/// Runs both comparisons for one KEM and fails if either shows a leak.
fn check<K: Kem>(name: &str) {
    let key = K::generate().unwrap();
    let public = key.public_bytes().unwrap();
    let valid: Vec<Vec<u8>> = (0..256)
        .map(|_| K::encapsulate(&public).unwrap().0)
        .collect();
    let invalid: Vec<Vec<u8>> = valid
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut c = c.clone();
            let at = (i * 97) % c.len();
            c[at] ^= 1 << (i % 8);
            c
        })
        .collect();
    // 256 separate copies, so both classes touch the same amount of memory and the cache
    // doesn't favour one of them.
    let fixed = vec![valid[0].clone(); 256];

    // One fixed ciphertext against many: does the time depend on the ciphertext's content?
    let (t_content, n_content) = measure(&key, [&fixed, &valid]);
    // Valid against damaged: does the time reveal whether a ciphertext was rejected?
    let (t_valid, n_valid) = measure(&key, [&valid, &invalid]);
    println!(
        "{name:<11} fixed vs varied |t| = {t_content:6.2} ({n_content} samples)   \
         valid vs damaged |t| = {t_valid:6.2} ({n_valid} samples)"
    );
    assert!(
        t_content < THRESHOLD && t_valid < THRESHOLD,
        "{name}: decapsulation time depends on its input (threshold {THRESHOLD})"
    );
}

#[test]
#[ignore = "slow; run with --ignored"]
fn timing_ml_kem() {
    check::<MlKem>("ML-KEM");
}

#[test]
#[ignore = "slow; run with --ignored"]
fn timing_hqc() {
    check::<Hqc>("HQC");
}

#[test]
#[ignore = "slow; run with --ignored"]
fn timing_ntru() {
    check::<Ntru>("NTRU Prime");
}

#[test]
#[ignore = "slow; run with --ignored"]
fn timing_rsa() {
    check::<Rsa>("RSA");
}

#[test]
fn welch_sees_a_real_difference() {
    let a: Vec<f64> = (0..1000).map(|i| 100.0 + f64::from(i % 7)).collect();
    let same: Vec<f64> = (0..1000).map(|i| 100.0 + f64::from((i + 3) % 7)).collect();
    let slower: Vec<f64> = (0..1000).map(|i| 101.0 + f64::from(i % 7)).collect();
    assert!(welch(&a, &same).abs() < THRESHOLD);
    assert!(welch(&a, &slower).abs() > THRESHOLD);
}

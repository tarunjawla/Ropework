//! Cost of reading a public key, which now includes the RW-AUDIT-05 checks. Ignored by
//! default: cargo test --release --test key_check_cost -- --ignored --nocapture

use std::time::Instant;

use ropework_core::{PublicKey, SecretKey};

#[test]
#[ignore = "measurement"]
fn cost_of_reading_a_public_key() {
    let keys: Vec<Vec<u8>> = (0..20).map(|_| SecretKey::generate().unwrap().public_key().to_bytes()).collect();
    let t = Instant::now();
    for _ in 0..5 {
        for key in &keys {
            PublicKey::from_bytes(key).unwrap();
        }
    }
    println!("PublicKey::from_bytes: {:.2} ms per key", t.elapsed().as_secs_f64() * 1e3 / 100.0);
}

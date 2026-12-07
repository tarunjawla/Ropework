//! Resource cost of hostile inputs. Ignored by default (it is a measurement):
//!
//!     cargo test --release --test dos_cost -- --ignored --nocapture --test-threads=1
//!
//! The worst header the format allows: 255 stanzas of random bytes (4.67 MB). Every stanza
//! is decapsulated with all four KEMs for every candidate key, before anything can be
//! rejected (SPEC section 9 step 2, by design, to hide which stanza matched).

use std::time::Instant;

use ropework_audit::*;
use ropework_core::{SecretKey, decrypt, decrypt_stream_any};

fn hostile_header(n: u8) -> Vec<u8> {
    let mut file = [PREFIX.as_slice(), &[0, n]].concat();
    file.extend(Rng(7).bytes(usize::from(n) * STANZA));
    file.extend([0; SEAL]);
    file
}

#[test]
#[ignore = "measurement"]
fn cost_of_the_largest_header() {
    let keys: Vec<SecretKey> = (0..4).map(|_| SecretKey::generate().unwrap()).collect();
    let refs: Vec<&SecretKey> = keys.iter().collect();
    for n in [1u8, 255] {
        let file = hostile_header(n);
        let t = Instant::now();
        assert!(decrypt(&keys[0], &file).is_err());
        let one = t.elapsed();
        let t = Instant::now();
        assert!(decrypt_stream_any(&refs, None, file.as_slice(), &mut Vec::new()).is_err());
        let four = t.elapsed();
        println!(
            "{n:>3} stanzas ({:>7} bytes): one key {:>8.1} ms, four keys {:>8.1} ms",
            file.len(),
            one.as_secs_f64() * 1e3,
            four.as_secs_f64() * 1e3
        );
    }
}

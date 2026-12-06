//! Measures encryption and decryption speed on one processor core.
//! Run with: cargo run --release --example speed

use std::io::{Read, Write, repeat, sink};
use std::time::Instant;

use ropework_core::{Error, SecretKey, decrypt_stream, encrypt, encrypt_stream};

const SIZE: u64 = 1 << 30;

fn main() -> Result<(), Error> {
    let start = Instant::now();
    let key = SecretKey::generate()?;
    println!(
        "Create keys:       {:>7.1} ms",
        start.elapsed().as_secs_f64() * 1000.0
    );

    let start = Instant::now();
    encrypt(&key.public_key(), b"")?;
    println!(
        "Lock an empty file:{:>7.1} ms",
        start.elapsed().as_secs_f64() * 1000.0
    );

    let start = Instant::now();
    encrypt_stream(&[&key.public_key()], None, repeat(7).take(SIZE), sink())?;
    report("Encrypt 1 GiB:", start);

    let mut file = Vec::with_capacity(SIZE as usize + (2 << 20));
    encrypt_stream(&[&key.public_key()], None, repeat(7).take(SIZE), &mut file)?;
    let start = Instant::now();
    decrypt_stream(&key, None, file.as_slice(), sink().by_ref())?;
    report("Decrypt 1 GiB:", start);
    Ok(())
}

fn report(name: &str, start: Instant) {
    let speed = SIZE as f64 / 1e6 / start.elapsed().as_secs_f64();
    println!("{name:<19}{speed:>7.0} MB/s");
}

//! Encrypts a file in memory, opens it again, then shows that tampering is caught.
//! Run with: cargo run --release --example roundtrip -- README.md

use ropework_core::{SecretKey, decrypt, encrypt};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("give the path of a file to encrypt")?;
    let data = std::fs::read(&path)?;

    let key = SecretKey::generate()?;
    let mut locked = encrypt(&key.public_key(), &data)?;
    println!(
        "Encrypted {path}: {} bytes became {}",
        data.len(),
        locked.len()
    );

    let same = *decrypt(&key, &locked)? == data;
    println!("Opened again, and the contents match: {same}");

    let middle = locked.len() / 2;
    locked[middle] ^= 1;
    println!(
        "After changing one bit, it was rejected: {}",
        decrypt(&key, &locked).is_err()
    );
    Ok(())
}

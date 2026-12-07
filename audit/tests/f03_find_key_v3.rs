//! RW-AUDIT-03: `find_key` (and `ropework inspect --key`) says any single key opens any
//! format 3 file.
//!
//! For format 3 with one candidate key, `find_header_key` returns that key without checking
//! anything (file.rs, "With only one key, there is nothing to choose"). That is harmless for
//! `decrypt`, which then checks the first block, but `find_key` stops there and reports a
//! match. `ropework inspect FILE --key KEY` prints "Opens with: KEY" for a key that can't.

use ropework_core::{SecretKey, decrypt, find_key};

fn v3_file() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/ropework-core/tests/v3/unsigned.rope"
    ))
    .unwrap()
}

#[test]
fn poc_an_unrelated_key_is_reported_as_opening_a_v3_file() {
    let stranger = SecretKey::generate().unwrap();
    let file = v3_file();
    assert_eq!(find_key(&[&stranger], file.as_slice()), Ok(Some(0)));
    assert!(decrypt(&stranger, &file).is_err(), "but it can't open it");
}

#[test]
fn with_two_keys_the_answer_is_checked() {
    let (a, b) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
    assert_eq!(find_key(&[&a, &b], v3_file().as_slice()), Ok(None));
}

#[test]
fn regression_find_key_checks_v3_files_with_one_key() {
    let stranger = SecretKey::generate().unwrap();
    assert_eq!(find_key(&[&stranger], v3_file().as_slice()), Ok(None));
}

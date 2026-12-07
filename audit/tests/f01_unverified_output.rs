//! RW-AUDIT-01: with an expected sender, `decrypt_stream` writes the whole plaintext to
//! its output before it finds out the file is unsigned or signed by someone else.
//!
//! The attacker needs nothing but the victim's public key (anyone can encrypt to it). The
//! victim asks for a file "only if Ana signed it" and gets every byte of Eve's file on
//! the output; the error comes after. The `ropework decrypt --from ... --out -` command
//! inherits this (see audit/poc/f01_cli_stdout.sh).
//!
//! The `poc_*` tests pass while the weakness exists. The `regression_*` tests describe the
//! safe behaviour; they are ignored until it is fixed (`cargo test -- --ignored`).
//!
//! After remediation: unsigned files are refused before any data is released, and
//! `decrypt_verified` releases nothing that fails a check, so the `regression_*` tests run
//! by default. `decrypt_stream` still streams a signed file's data before its signature is
//! checked, as documented, so the two `poc_*` tests for signed files still pass: they are
//! the record of that documented behaviour.

use std::sync::LazyLock;

use ropework_audit::*;
use ropework_core::{
    Error, Hold, SecretKey, decrypt_stream, decrypt_verified, encrypt, encrypt_stream,
};

static ANA: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static EVE: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());

const PAYLOAD: &[u8] = b"#!/bin/sh\necho 'from Eve, not Ana'\n";

/// Eve, who has only Ben's public key, encrypts an unsigned file to him.
fn unsigned_from_eve() -> Vec<u8> {
    encrypt(&BEN.public_key(), PAYLOAD).unwrap()
}

/// Eve signs with her own key.
fn signed_by_eve() -> Vec<u8> {
    let mut out = Vec::new();
    encrypt_stream(&[&BEN.public_key()], Some(&EVE), PAYLOAD, &mut out).unwrap();
    out
}

/// Eve sets the signed flag and appends junk where the signature goes; she builds the
/// file with the independent implementation, choosing the file key herself.
fn junk_signature_from_eve() -> Vec<u8> {
    // Take a real header Eve made for Ben, flip "signed" to 1 and re-derive the data keys
    // from the file key Eve chose (she knows it: she made the stanza).
    let real = encrypt(&BEN.public_key(), b"x").unwrap();
    let h = header_len(&real);
    let mut header = real[..h].to_vec();
    header[PREFIX.len()] = 1;
    // Eve knows F because she generated it; here we recover it with Ben's key only to
    // avoid re-implementing encapsulation. A sender always knows F.
    let f = file_key(&BEN.to_bytes().unwrap(), &raw_public(&BEN), &real).unwrap();
    let data = [PAYLOAD, &vec![0u8; SIGNATURE]].concat();
    [header.clone(), seal_blocks(&data_keys(&f, &header), &data)].concat()
}

fn open_expecting_ana(file: &[u8]) -> (Result<bool, Error>, Vec<u8>) {
    let mut out = Vec::new();
    let result = decrypt_stream(&BEN, Some(&ANA.public_key()), file, &mut out);
    (result, out)
}

#[test]
fn poc_unsigned_file_is_written_out_before_wrong_sender() {
    let (result, out) = open_expecting_ana(&unsigned_from_eve());
    assert_eq!(result, Err(Error::WrongSender));
    assert_eq!(out, PAYLOAD, "every byte of Eve's file reached the output");
}

#[test]
fn poc_file_signed_by_someone_else_is_written_out_before_wrong_sender() {
    let (result, out) = open_expecting_ana(&signed_by_eve());
    assert_eq!(result, Err(Error::WrongSender));
    assert_eq!(out, PAYLOAD);
}

#[test]
fn poc_junk_signature_is_written_out_before_wrong_sender() {
    let (result, out) = open_expecting_ana(&junk_signature_from_eve());
    assert_eq!(result, Err(Error::WrongSender));
    assert_eq!(out, PAYLOAD);
}

#[test]
fn regression_nothing_is_written_when_the_sender_check_fails() {
    // Through the entry point meant for a required sender (decrypt_stream is documented to
    // stream signed data before checking it; see the poc_* tests above).
    for hold in [Hold::Memory { limit: 1 << 20 }, Hold::TemporaryFile] {
        for file in [
            unsigned_from_eve(),
            signed_by_eve(),
            junk_signature_from_eve(),
        ] {
            let mut out = Vec::new();
            let result = decrypt_verified(
                &BEN,
                Some(&ANA.public_key()),
                file.as_slice(),
                &mut out,
                hold,
            );
            assert_eq!(result, Err(Error::WrongSender), "{hold:?}");
            assert!(out.is_empty(), "unverified data was released ({hold:?})");
        }
    }
}

#[test]
fn regression_unsigned_file_is_refused_before_any_block_is_read() {
    // The signed flag is in the header, so a file that says it is unsigned can be refused
    // before releasing anything when a sender is required. The flag is authenticated only
    // by the first block's seal, so the reader may (and must) read that block and the
    // read-ahead first; the audit first asked for "nothing past the header", which would
    // report a signed file with its flag changed as coming from someone else.
    struct Counting<'a>(&'a [u8], usize);
    impl std::io::Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.0.len() - self.1);
            buf[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
            self.1 += n;
            Ok(n)
        }
    }
    let file = unsigned_from_eve();
    let mut reader = Counting(&file, 0);
    let mut out = Vec::new();
    let result = decrypt_stream(&BEN, Some(&ANA.public_key()), &mut reader, &mut out);
    assert_eq!(result, Err(Error::WrongSender));
    assert!(out.is_empty(), "{} bytes released", out.len());
    let first_block_and_read_ahead = 2 * (65536 + 64);
    assert!(
        reader.1 <= header_len(&file) + first_block_and_read_ahead,
        "read past the first block: {} bytes",
        reader.1
    );
}

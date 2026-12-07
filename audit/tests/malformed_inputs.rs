//! Phase 3: malformed and adversarial inputs. Every case must be refused with the generic
//! error (or accepted only where the format says a forger with that knowledge may), never
//! panic, and release nothing from `decrypt`. Complements the project's own tests with
//! systematic boundaries, cross-file and cross-recipient splicing, co-recipient forgeries
//! built with the independent implementation, and broken readers and writers.

use std::io::{self, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;

use ropework_audit::*;
use ropework_core::{
    Card, Error, PublicKey, SecretKey, decrypt, decrypt_stream, decrypt_stream_any, encrypt,
    encrypt_stream, inspect,
};

static ANA: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());

fn for_both(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encrypt_stream(&[&ANA.public_key(), &BEN.public_key()], None, data, &mut out).unwrap();
    out
}

fn refused(key: &SecretKey, file: &[u8]) -> bool {
    match catch_unwind(AssertUnwindSafe(|| decrypt(key, file))) {
        Ok(Err(Error::DecryptionFailed)) => true,
        Ok(other) => panic!("not refused: {:?}", other.map(|d| d.len())),
        Err(_) => panic!("panicked"),
    }
}

fn ana_file_key(file: &[u8]) -> Key {
    file_key(&ANA.to_bytes().unwrap(), &raw_public(&ANA), file).unwrap()
}

#[test]
fn every_cut_and_extension_around_block_and_seal_edges_is_refused() {
    let data = Rng(1).bytes(3 * BLOCK + 100);
    let file = encrypt(&BEN.public_key(), &data).unwrap();
    let h = header_len(&file);
    let mut cuts = vec![0, 1, 9, 10, 11, 12, h - 1, h, h + 1, file.len() - 1];
    for k in 1..=3 {
        let edge = h + k * (BLOCK + SEAL);
        cuts.extend([edge - SEAL - 1, edge - SEAL, edge - 1, edge, edge + 1]);
    }
    for cut in cuts.into_iter().filter(|&c| c < file.len()) {
        assert!(refused(&BEN, &file[..cut]), "cut at {cut}");
    }
    for extra in [1, SEAL - 1, SEAL, SEAL + 1, BLOCK + SEAL] {
        let longer = [file.clone(), vec![0; extra]].concat();
        assert!(refused(&BEN, &longer), "extended by {extra}");
    }
}

#[test]
fn blocks_from_another_file_with_the_same_key_are_refused() {
    let data = Rng(2).bytes(2 * BLOCK + 5);
    let (a, b) = (encrypt(&BEN.public_key(), &data).unwrap(), encrypt(&BEN.public_key(), &data).unwrap());
    let h = header_len(&a);
    // Header of one, body of the other; and one block swapped in.
    assert!(refused(&BEN, &[&a[..h], &b[h..]].concat()));
    let mut mixed = a.clone();
    mixed[h..h + BLOCK + SEAL].copy_from_slice(&b[h..h + BLOCK + SEAL]);
    assert!(refused(&BEN, &mixed));
    // Ben's (intact) stanza from file a in file b's header: the stanza opens, but gives a's
    // file key, and the header is different, so the data keys are wrong.
    let mut spliced = b.clone();
    spliced[START..START + STANZA].copy_from_slice(&a[START..START + STANZA]);
    assert!(refused(&BEN, &spliced));
}

#[test]
fn stanzas_moved_between_recipients_are_refused() {
    let file = for_both(b"data");
    let mut swapped = file.clone();
    let (s0, s1) = (START..START + STANZA, START + STANZA..START + 2 * STANZA);
    swapped[s0.clone()].copy_from_slice(&file[s1.clone()]);
    swapped[s1].copy_from_slice(&file[s0]);
    assert!(refused(&ANA, &swapped) && refused(&BEN, &swapped));
    // Drop Ana's stanza and set the count to 1: Ben's stanza still opens, header changed.
    let mut only_ben = [&file[..START], &file[START + STANZA..]].concat();
    only_ben[START - 1] = 1;
    assert!(refused(&BEN, &only_ben));
}

#[test]
fn recipient_count_byte_is_checked() {
    let file = for_both(b"data");
    for n in [0u8, 1, 3, 255] {
        let mut bad = file.clone();
        bad[START - 1] = n;
        assert!(refused(&BEN, &bad), "n = {n}");
    }
}

#[test]
fn co_recipient_can_rewrite_reorder_or_strip_but_only_within_the_documented_limit() {
    // Ana knows F, so she can make any contents under the same header for Ben (SPEC §10).
    let file = for_both(b"pay Ana 10");
    let h = header_len(&file);
    let f = ana_file_key(&file);
    let keys = data_keys(&f, &file[..h]);
    let forged = [&file[..h], &seal_blocks(&keys, b"pay Ana 10000")].concat();
    assert_eq!(decrypt(&BEN, &forged).unwrap().as_slice(), b"pay Ana 10000");

    // An empty block after a full one, sealed as last: refused by SPEC §9 step 5.
    let mut header = file[..h].to_vec();
    let keys = data_keys(&f, &header);
    let tail_empty = [
        &header[..],
        &one_block(&keys, 0, false, &[7; BLOCK]),
        &one_block(&keys, 1, true, &[]),
    ]
    .concat();
    assert!(refused(&BEN, &tail_empty));

    // Signature stripping: Ana flips "signed" to 0 on a file someone signed for both.
    let mut signed = Vec::new();
    encrypt_stream(&[&ANA.public_key(), &BEN.public_key()], Some(&ANA), &b"hi"[..], &mut signed).unwrap();
    let f = ana_file_key(&signed);
    let body = open_blocks(&data_keys(&f, &signed[..h]), &signed[h..]).unwrap();
    header = signed[..h].to_vec();
    header[PREFIX.len()] = 0;
    let stripped = [&header[..], &seal_blocks(&data_keys(&f, &header), &body[..2])].concat();
    let mut out = Vec::new();
    assert_eq!(decrypt_stream(&BEN, None, stripped.as_slice(), &mut out), Ok(false));
    assert_eq!(out, b"hi", "opens as unsigned: proves nothing, as documented");
    assert_eq!(
        decrypt_stream(&BEN, Some(&ANA.public_key()), stripped.as_slice(), &mut Vec::new()),
        Err(Error::WrongSender)
    );
}

#[test]
fn signed_flag_with_short_data_releases_nothing() {
    let file = for_both(b"x");
    let h = header_len(&file);
    let f = ana_file_key(&file);
    let mut header = file[..h].to_vec();
    header[PREFIX.len()] = 1;
    for len in [0, 1, SIGNATURE - 1] {
        let forged = [&header[..], &seal_blocks(&data_keys(&f, &header), &vec![9; len])].concat();
        let mut out = Vec::new();
        assert_eq!(decrypt_stream(&BEN, None, forged.as_slice(), &mut out), Err(Error::DecryptionFailed));
        assert!(out.is_empty(), "len {len}");
    }
}

struct FailingReader<'a>(&'a [u8], usize, usize);
impl Read for FailingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1 >= self.2 {
            return Err(io::Error::other("disk gone"));
        }
        let n = buf.len().min(self.2 - self.1).min(self.0.len() - self.1);
        buf[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
        self.1 += n;
        Ok(n)
    }
}

struct FailingWriter(usize);
impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::Error::other("full"));
        }
        self.0 -= 1;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn broken_readers_and_writers_give_io_errors_not_panics() {
    let file = encrypt(&BEN.public_key(), &vec![1; 2 * BLOCK]).unwrap();
    let h = header_len(&file);
    for stop in [5, h - 1, h + 10, h + BLOCK + SEAL + 3] {
        let r = decrypt_stream(&BEN, None, FailingReader(&file, 0, stop), &mut Vec::new());
        assert!(matches!(r, Err(Error::Io(_))), "stop {stop}: {r:?}");
    }
    let r = decrypt_stream(&BEN, None, file.as_slice(), FailingWriter(1));
    assert!(matches!(r, Err(Error::Io(_))), "{r:?}");
}

#[test]
fn multi_key_opening_of_damaged_files_is_refused() {
    let file = for_both(&[3; 100]);
    let stranger = SecretKey::generate().unwrap();
    let mut bad = file.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let r = decrypt_stream_any(&[&stranger, &BEN, &ANA], None, bad.as_slice(), &mut Vec::new());
    assert_eq!(r, Err(Error::DecryptionFailed));
    assert_eq!(decrypt_stream_any(&[], None, file.as_slice(), &mut Vec::new()), Err(Error::DecryptionFailed));
}

#[test]
fn key_and_card_parsers_refuse_malformed_input_without_panicking() {
    let sk = BEN.to_bytes().unwrap().to_vec();
    let card = Card::new(&BEN, "Ben", 10, Some(20)).unwrap().to_bytes();
    let mut rng = Rng(9);
    for case in 0..300 {
        let mut s = sk.clone();
        let mut c = card.clone();
        match case % 4 {
            0 => s.truncate(rng.below(s.len())),
            1 => { let n = 1 + rng.below(40); s.extend(rng.bytes(n)) }
            2 => { let i = rng.below(s.len()); s[i] ^= 1 << rng.below(8); }
            _ => { let i = rng.below(c.len()); c[i] ^= 1 << rng.below(8); }
        }
        let _ = catch_unwind(|| SecretKey::from_bytes(&s)).expect("no panic");
        if case % 4 == 3 {
            let r = catch_unwind(|| Card::from_bytes(&c)).expect("no panic");
            // Every byte of a card is signed or a length, so any flip must be refused.
            assert!(r.is_err(), "case {case}");
        }
        let _ = catch_unwind(|| PublicKey::from_bytes(&c)).expect("no panic");
        let _ = catch_unwind(|| inspect(&c[..])).expect("no panic");
    }
}

#[test]
fn private_key_files_with_trailing_bytes() {
    // Observation, not a failure: does the RSA PKCS#8 parser accept bytes after the key?
    let mut s = BEN.to_bytes().unwrap().to_vec();
    s.extend_from_slice(&[0; 7]);
    let accepted = SecretKey::from_bytes(&s).is_ok();
    println!("private key file with 7 trailing bytes accepted: {accepted}");
}

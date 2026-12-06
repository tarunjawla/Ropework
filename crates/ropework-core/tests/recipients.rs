//! Files for several recipients (format 4), and files from Ropework 0.3 (format 3).

use std::sync::LazyLock;

use ropework_core::{
    Error, FileInfo, MAX_RECIPIENTS, Opened, PublicKey, SecretKey, decrypt, decrypt_stream,
    decrypt_stream_any, encrypt_stream, find_key, inspect,
};

const PREFIX_LEN: usize = 10;
const START: usize = PREFIX_LEN + 2;
const STANZA: usize = 18316;

static KEYS: LazyLock<[SecretKey; 4]> =
    LazyLock::new(|| std::array::from_fn(|_| SecretKey::generate().unwrap()));

fn for_people(people: &[usize], sender: Option<&SecretKey>, data: &[u8]) -> Vec<u8> {
    let publics: Vec<PublicKey> = people.iter().map(|&i| KEYS[i].public_key()).collect();
    let recipients: Vec<&PublicKey> = publics.iter().collect();
    let mut file = Vec::new();
    encrypt_stream(&recipients, sender, data, &mut file).unwrap();
    file
}

#[test]
fn every_recipient_can_open_the_file_and_nobody_else_can() {
    let data = vec![7; 100_000];
    let file = for_people(&[0, 1, 2], None, &data);
    assert_eq!(file[PREFIX_LEN + 1], 3);
    for person in [0, 1, 2] {
        assert_eq!(
            *decrypt(&KEYS[person], &file).unwrap(),
            data,
            "person {person}"
        );
    }
    assert_eq!(decrypt(&KEYS[3], &file), Err(Error::DecryptionFailed));
}

#[test]
fn every_recipient_can_check_the_sender() {
    let file = for_people(&[0, 1], Some(&KEYS[3]), b"signed for two");
    let sender = KEYS[3].public_key();
    for person in [0, 1] {
        let mut opened = Vec::new();
        let signed = decrypt_stream(&KEYS[person], Some(&sender), file.as_slice(), &mut opened);
        assert_eq!(signed, Ok(true));
        assert_eq!(opened, b"signed for two");
        let wrong = KEYS[2].public_key();
        let result = decrypt_stream(
            &KEYS[person],
            Some(&wrong),
            file.as_slice(),
            &mut Vec::new(),
        );
        assert_eq!(result, Err(Error::WrongSender));
    }
}

#[test]
fn the_number_of_recipients_is_limited() {
    let key = KEYS[0].public_key();
    let mut sink = Vec::new();
    let none = encrypt_stream(&[], None, b"x".as_slice(), &mut sink);
    assert_eq!(none, Err(Error::Recipients));
    let too_many = vec![&key; MAX_RECIPIENTS + 1];
    let result = encrypt_stream(&too_many, None, b"x".as_slice(), &mut sink);
    assert_eq!(result, Err(Error::Recipients));
}

#[test]
fn removing_adding_or_reordering_recipients_is_noticed() {
    let file = for_people(&[0, 1], None, b"for two");
    let stanza = |n: usize| &file[START + n * STANZA..START + (n + 1) * STANZA];
    let body = &file[START + 2 * STANZA..];
    let start = |count: u8| [&file[..PREFIX_LEN + 1], &[count]].concat();

    let removed = [start(1).as_slice(), stanza(0), body].concat();
    let added = [start(3).as_slice(), stanza(0), stanza(1), stanza(1), body].concat();
    let swapped = [start(2).as_slice(), stanza(1), stanza(0), body].concat();
    for (name, changed) in [("removed", removed), ("added", added), ("swapped", swapped)] {
        assert_eq!(
            decrypt(&KEYS[0], &changed),
            Err(Error::DecryptionFailed),
            "{name}"
        );
    }
}

#[test]
fn the_recipient_count_must_match_the_header() {
    let file = for_people(&[0, 1], None, b"for two");
    for count in [0, 1, 3, 255] {
        let mut changed = file.clone();
        changed[PREFIX_LEN + 1] = count;
        assert_eq!(
            decrypt(&KEYS[0], &changed),
            Err(Error::DecryptionFailed),
            "{count}"
        );
    }
}

#[test]
fn a_damaged_stanza_for_someone_else_still_breaks_the_file() {
    // Every recipient's keys depend on the whole header, so nobody can be given a file
    // that differs from what the others got.
    let mut file = for_people(&[0, 1], None, b"for two");
    file[START + STANZA + 100] ^= 1;
    assert_eq!(decrypt(&KEYS[0], &file), Err(Error::DecryptionFailed));
}

#[test]
fn the_right_key_is_found_among_several() {
    let file = for_people(&[1, 2], Some(&KEYS[0]), b"which key?");
    let mine = [&KEYS[3], &KEYS[0], &KEYS[2]];
    assert_eq!(find_key(&mine, file.as_slice()), Ok(Some(2)));
    assert_eq!(find_key(&mine[..2], file.as_slice()), Ok(None));
    let mut opened = Vec::new();
    let sender = KEYS[0].public_key();
    let result = decrypt_stream_any(&mine, Some(&sender), file.as_slice(), &mut opened);
    assert_eq!(
        result,
        Ok(Opened {
            key: 2,
            signed: true
        })
    );
    assert_eq!(opened, b"which key?");
    let none = decrypt_stream_any(&mine[..2], None, file.as_slice(), &mut Vec::new());
    assert_eq!(none, Err(Error::DecryptionFailed));
    assert_eq!(
        decrypt_stream_any(&[], None, file.as_slice(), &mut Vec::new()),
        Err(Error::DecryptionFailed)
    );
}

#[test]
fn a_file_can_be_described_without_a_key() {
    let file = for_people(&[0, 1, 2], Some(&KEYS[3]), b"x");
    let info = FileInfo {
        version: 4,
        recipients: 3,
        signed: true,
    };
    assert_eq!(inspect(file.as_slice()), Ok(info));
    assert_eq!(inspect(&b"not a file"[..]), Err(Error::DecryptionFailed));
    let old = fixture("signed.rope");
    let info = FileInfo {
        version: 3,
        recipients: 1,
        signed: true,
    };
    assert_eq!(inspect(old.as_slice()), Ok(info));
}

// Format 3 files and keys, made by Ropework 0.3.0.

#[test]
fn the_right_key_is_found_for_files_from_version_0_3() {
    // Format 3 can only tell by opening the first block, so this takes a different path.
    let ben = SecretKey::from_bytes(&fixture("ben.key")).unwrap();
    let message = fixture("message.txt");
    for name in ["unsigned.rope", "signed.rope"] {
        let file = fixture(name);
        let keys = [&KEYS[0], &ben, &KEYS[1]];
        assert_eq!(find_key(&keys, file.as_slice()), Ok(Some(1)), "{name}");
        let mut opened = Vec::new();
        let result = decrypt_stream_any(&keys, None, file.as_slice(), &mut opened).unwrap();
        assert_eq!(result.key, 1);
        assert_eq!(opened, message, "{name}");
        assert_eq!(find_key(&[&KEYS[0], &KEYS[1]], file.as_slice()), Ok(None));
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/v3/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).unwrap()
}

#[test]
fn files_from_version_0_3_still_open() {
    let ben = SecretKey::from_bytes(&fixture("ben.key")).unwrap();
    assert_eq!(
        ben.public_key(),
        PublicKey::from_bytes(&fixture("ben.pub")).unwrap()
    );
    let message = fixture("message.txt");

    let unsigned = fixture("unsigned.rope");
    assert_eq!(&unsigned[..PREFIX_LEN], b"ROPEWORK\x00\x03");
    assert_eq!(*decrypt(&ben, &unsigned).unwrap(), message);

    let ana = PublicKey::from_bytes(&fixture("ana.pub")).unwrap();
    let signed = fixture("signed.rope");
    let mut opened = Vec::new();
    assert_eq!(
        decrypt_stream(&ben, Some(&ana), signed.as_slice(), &mut opened),
        Ok(true)
    );
    assert_eq!(opened, message);
    let not_ana = ben.public_key();
    let wrong = decrypt_stream(&ben, Some(&not_ana), signed.as_slice(), &mut Vec::new());
    assert_eq!(wrong, Err(Error::WrongSender));
}

#[test]
fn damaged_files_from_version_0_3_are_refused() {
    let ben = SecretKey::from_bytes(&fixture("ben.key")).unwrap();
    let file = fixture("unsigned.rope");
    for at in [10, 100, 18230, file.len() - 1] {
        let mut changed = file.clone();
        changed[at] ^= 1;
        assert_eq!(
            decrypt(&ben, &changed),
            Err(Error::DecryptionFailed),
            "byte {at}"
        );
    }
}

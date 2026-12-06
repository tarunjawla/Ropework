//! The edges of the file and key formats in SPEC.md, through the public interface only.

use std::sync::LazyLock;

use ropework_core::{
    Error, PublicKey, SecretKey, decrypt, decrypt_stream, encrypt, encrypt_stream,
};

const PREFIX_LEN: usize = 10;
/// Format 4 with one recipient: prefix, signed marker, count, then one stanza.
const HEADER: usize = 12 + 18316;
const BLOCK: usize = 65536;
const SEAL: usize = 64;
const SIGNATURE: usize = 34419;
const PUBLIC_FILE: usize = 10 + 13912;

static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static ANA: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 7) as u8).collect()
}

fn rejected(file: &[u8]) -> bool {
    matches!(decrypt(&BEN, file), Err(Error::DecryptionFailed))
}

fn blocks(len: usize) -> usize {
    len.div_ceil(BLOCK).max(1)
}

#[test]
fn file_sizes_follow_the_spec() {
    for len in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 3 * BLOCK] {
        let file = encrypt(&BEN.public_key(), &data(len)).unwrap();
        assert_eq!(
            file.len(),
            HEADER + len + blocks(len) * SEAL,
            "unsigned, {len} bytes"
        );

        let mut signed = Vec::new();
        encrypt_stream(
            &[&BEN.public_key()],
            Some(&ANA),
            data(len).as_slice(),
            &mut signed,
        )
        .unwrap();
        let inside = len + SIGNATURE;
        assert_eq!(
            signed.len(),
            HEADER + inside + blocks(inside) * SEAL,
            "signed, {len} bytes"
        );
    }
}

#[test]
fn every_file_starts_with_the_format_name_and_version() {
    let file = encrypt(&BEN.public_key(), b"hello").unwrap();
    assert_eq!(&file[..PREFIX_LEN], b"ROPEWORK\x00\x04");
    assert_eq!(file[PREFIX_LEN], 0, "unsigned marker");
    assert_eq!(file[PREFIX_LEN + 1], 1, "one recipient");
}

#[test]
fn other_format_versions_are_refused() {
    let file = encrypt(&BEN.public_key(), &data(1000)).unwrap();
    // 3 is a real version, but its layout differs, so a format 4 file relabelled as 3 fails.
    for version in [0, 1, 2, 3, 5, 255] {
        let mut other = file.clone();
        other[PREFIX_LEN - 1] = version;
        assert!(rejected(&other), "version {version}");
    }
    let mut renamed = file.clone();
    renamed[..8].copy_from_slice(b"ROPEWORX");
    assert!(rejected(&renamed));
}

#[test]
fn the_signed_marker_must_be_zero_or_one() {
    let file = encrypt(&BEN.public_key(), &data(1000)).unwrap();
    for marker in [2, 3, 0x80, 0xff] {
        let mut other = file.clone();
        other[PREFIX_LEN] = marker;
        assert!(rejected(&other), "marker {marker}");
    }
}

#[test]
fn short_inputs_are_refused() {
    let file = encrypt(&BEN.public_key(), b"").unwrap();
    assert_eq!(file.len(), HEADER + SEAL);
    for len in [0, 1, PREFIX_LEN, HEADER - 1, HEADER, HEADER + SEAL - 1] {
        assert!(rejected(&file[..len]), "{len} bytes");
    }
    assert_eq!(decrypt(&BEN, &file).unwrap().len(), 0);
}

#[test]
fn bytes_after_the_last_block_are_refused() {
    let file = encrypt(&BEN.public_key(), &data(BLOCK + 10)).unwrap();
    for extra in [1, SEAL, BLOCK + SEAL] {
        let mut longer = file.clone();
        longer.extend(vec![0; extra]);
        assert!(rejected(&longer), "{extra} extra bytes");
    }
}

#[test]
fn a_signed_file_needs_its_whole_signature() {
    // A file marked as signed whose data is shorter than a signature is refused, even
    // without asking who sent it.
    let mut file = Vec::new();
    encrypt_stream(&[&BEN.public_key()], Some(&ANA), b"x".as_slice(), &mut file).unwrap();
    assert!(decrypt(&BEN, &file).is_ok());
    let unsigned = encrypt(&BEN.public_key(), &data(100)).unwrap();
    let mut marked = unsigned.clone();
    marked[PREFIX_LEN] = 1;
    assert!(rejected(&marked));
}

#[test]
fn streaming_and_whole_file_calls_agree() {
    for len in [0, 5, BLOCK, 2 * BLOCK + 3] {
        let original = data(len);
        let whole = encrypt(&BEN.public_key(), &original).unwrap();
        let mut opened = Vec::new();
        assert!(!decrypt_stream(&BEN, None, whole.as_slice(), &mut opened).unwrap());
        assert_eq!(opened, original);

        let mut streamed = Vec::new();
        encrypt_stream(
            &[&BEN.public_key()],
            None,
            original.as_slice(),
            &mut streamed,
        )
        .unwrap();
        assert_eq!(*decrypt(&BEN, &streamed).unwrap(), original);
    }
}

#[test]
fn streaming_never_writes_a_block_before_checking_it() {
    let original = data(3 * BLOCK);
    let mut file = encrypt(&BEN.public_key(), &original).unwrap();
    let last_block = HEADER + 2 * (BLOCK + SEAL);
    file[last_block + 5] ^= 1;

    let mut written = Vec::new();
    let result = decrypt_stream(&BEN, None, file.as_slice(), &mut written);
    assert_eq!(result, Err(Error::DecryptionFailed));
    // Only checked blocks were written, and they are the real ones.
    assert!(written.len() <= 2 * BLOCK);
    assert_eq!(written, original[..written.len()]);
}

#[test]
fn every_rejection_gives_the_same_error() {
    let file = encrypt(&BEN.public_key(), &data(2 * BLOCK)).unwrap();
    let other = SecretKey::generate().unwrap();
    let mut damaged_header = file.clone();
    damaged_header[HEADER - 1] ^= 1;
    let mut damaged_seal = file.clone();
    damaged_seal[HEADER + BLOCK] ^= 1;
    let mut swapped = file.clone();
    let (first, second) = (HEADER, HEADER + BLOCK + SEAL);
    let block_one = swapped[first..second].to_vec();
    swapped.copy_within(second..second + BLOCK + SEAL, first);
    swapped[second..second + BLOCK + SEAL].copy_from_slice(&block_one);

    let errors = [
        decrypt(&other, &file).unwrap_err(),
        decrypt(&BEN, &damaged_header).unwrap_err(),
        decrypt(&BEN, &damaged_seal).unwrap_err(),
        decrypt(&BEN, &swapped).unwrap_err(),
        decrypt(&BEN, &file[..file.len() - 1]).unwrap_err(),
    ];
    assert!(
        errors.iter().all(|e| *e == Error::DecryptionFailed),
        "{errors:?}"
    );
}

#[test]
fn key_files_have_fixed_shapes() {
    let public = BEN.public_key().to_bytes();
    assert_eq!(public.len(), PUBLIC_FILE);
    assert_eq!(&public[..PREFIX_LEN], b"ROPEWPUB\x00\x03");
    assert_eq!(PublicKey::from_bytes(&public).unwrap(), BEN.public_key());

    let secret = BEN.to_bytes().unwrap();
    assert_eq!(&secret[..PREFIX_LEN], b"ROPEWSEC\x00\x03");
    assert_eq!(
        SecretKey::from_bytes(&secret).unwrap().public_key(),
        BEN.public_key()
    );

    let protected = BEN.to_protected_bytes("pass").unwrap();
    assert_eq!(&protected[..PREFIX_LEN], b"ROPEWBOX\x00\x03");
}

#[test]
fn keys_of_the_wrong_kind_or_version_are_refused() {
    let public = BEN.public_key().to_bytes();
    let secret = BEN.to_bytes().unwrap();
    assert_eq!(
        PublicKey::from_bytes(&secret).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        SecretKey::from_bytes(&public).unwrap_err(),
        Error::InvalidKey
    );

    for version in [1, 2, 4] {
        let mut old = public.clone();
        old[PREFIX_LEN - 1] = version;
        assert_eq!(PublicKey::from_bytes(&old).unwrap_err(), Error::InvalidKey);
        let mut old = secret.to_vec();
        old[PREFIX_LEN - 1] = version;
        assert_eq!(SecretKey::from_bytes(&old).unwrap_err(), Error::InvalidKey);
    }
    assert_eq!(
        PublicKey::from_bytes(&public[..public.len() - 1]).unwrap_err(),
        Error::InvalidKey
    );
    let mut longer = public.clone();
    longer.push(0);
    assert_eq!(
        PublicKey::from_bytes(&longer).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(PublicKey::from_bytes(b"").unwrap_err(), Error::InvalidKey);
    assert_eq!(SecretKey::from_bytes(b"").unwrap_err(), Error::InvalidKey);
}

#[test]
fn fingerprints_are_sixteen_groups_of_four() {
    let fingerprint = BEN.public_key().fingerprint();
    let groups: Vec<_> = fingerprint.split(' ').collect();
    assert_eq!(groups.len(), 16);
    assert!(groups.iter().all(|g| {
        g.len() == 4
            && g.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }));
}

#[test]
fn encrypting_twice_gives_different_files() {
    let a = encrypt(&BEN.public_key(), b"same message").unwrap();
    let b = encrypt(&BEN.public_key(), b"same message").unwrap();
    assert_ne!(a, b);
    assert_ne!(a[HEADER..], b[HEADER..]);
}

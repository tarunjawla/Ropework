//! Regression tests for the findings of the security audit (audit/SECURITY_FINDINGS.md).
//! Each test reproduces the attack and requires it to fail. The full proofs of concept,
//! which show what an attacker gains, stay in audit/.

use std::io::Read;
use std::sync::LazyLock;

use ropework_core::{
    Card, Error, Hold, PublicKey, SecretKey, decrypt_stream, decrypt_verified,
    decrypt_verified_any, encrypt, encrypt_stream, find_key,
};

const PREFIX_LEN: usize = 10;
/// Format 4 with one recipient: prefix, signed marker, count, then one stanza.
const HEADER: usize = 12 + 18316;
/// A sealed block on disk: 64 KiB of data and its 64-byte seal.
const BLOCK: usize = 65536 + 64;
/// Where each KEM's part sits in a public key, after the 10-byte prefix (SPEC section 4).
const ML_KEM_T: std::ops::Range<usize> = PREFIX_LEN..PREFIX_LEN + 1536;
const HQC_S: std::ops::Range<usize> = PREFIX_LEN + 1568 + 32..PREFIX_LEN + 1568 + 7237;
const RSA_N: std::ops::Range<usize> = PREFIX_LEN + 8805..PREFIX_LEN + 8805 + 384;
const NTRU_H: std::ops::Range<usize> = PREFIX_LEN + 9189..PREFIX_LEN + 9189 + 2067;

static ANA: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static BEN: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());
static EVE: LazyLock<SecretKey> = LazyLock::new(|| SecretKey::generate().unwrap());

fn encrypt_to(recipient: &SecretKey, sender: Option<&SecretKey>, data: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    encrypt_stream(&[&recipient.public_key()], sender, data, &mut file).unwrap();
    file
}

/// Counts the bytes taken from the inner reader.
struct Counting<R> {
    inner: R,
    taken: usize,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buffer)?;
        self.taken += n;
        Ok(n)
    }
}

// RW-AUDIT-01: with an expected sender, an unsigned file must be refused before any of its
// data is written, after reading at most the first block (whose seal authenticates the
// header) and the read-ahead. Anyone can encrypt to Ben, so the data is the attacker's.
#[test]
fn rw_audit_01_unsigned_file_is_refused_before_any_data_when_a_sender_is_expected() {
    let payload = b"rm -rf ~  # from Eve, not Ana".repeat(10_000);
    let file = encrypt_to(&BEN, None, &payload);
    let mut input = Counting {
        inner: file.as_slice(),
        taken: 0,
    };
    let mut output = Vec::new();
    let result = decrypt_stream(&BEN, Some(&ANA.public_key()), &mut input, &mut output);
    assert_eq!(result, Err(Error::WrongSender));
    assert!(output.is_empty(), "{} bytes released", output.len());
    assert!(
        input.taken <= HEADER + 2 * BLOCK,
        "read {} bytes past the header",
        input.taken - HEADER
    );
    assert!(
        payload.len() > HEADER + 2 * BLOCK,
        "the file must be longer"
    );
}

// RW-AUDIT-01: the `signed` byte is authenticated only by the first block's seal. A file Ana
// did sign, with the byte changed to "unsigned", is damaged, not from someone else: it must
// be reported as damaged, and nothing may be released. (Found by fuzz/open_signed_file.)
#[test]
fn rw_audit_01_a_signed_file_marked_unsigned_is_damaged_not_from_someone_else() {
    let mut file = encrypt_to(&BEN, Some(&ANA), b"from Ana");
    assert_eq!(file[PREFIX_LEN], 1, "the signed byte");
    file[PREFIX_LEN] = 0;
    let mut output = Vec::new();
    let result = decrypt_stream(&BEN, Some(&ANA.public_key()), file.as_slice(), &mut output);
    assert_eq!(result, Err(Error::DecryptionFailed));
    assert!(output.is_empty());
}

// RW-AUDIT-01: the library still checks signed files at the end, as documented; what
// matters is that it refuses them. The command line buffers (see ropework-cli tests).
#[test]
fn rw_audit_01_files_signed_by_someone_else_are_still_refused() {
    let file = encrypt_to(&BEN, Some(&EVE), b"from Eve");
    let result = decrypt_stream(
        &BEN,
        Some(&ANA.public_key()),
        file.as_slice(),
        std::io::sink(),
    );
    assert_eq!(result, Err(Error::WrongSender));
    let file = encrypt_to(&BEN, Some(&ANA), b"from Ana");
    let mut output = Vec::new();
    decrypt_stream(&BEN, Some(&ANA.public_key()), file.as_slice(), &mut output).unwrap();
    assert_eq!(output, b"from Ana");
}

// RW-AUDIT-03: `find_key` must not report a key that can't open a format 3 file.
#[test]
fn rw_audit_03_find_key_checks_format_3_files_with_one_key() {
    let dir = format!("{}/tests/v3", env!("CARGO_MANIFEST_DIR"));
    let ben = SecretKey::from_bytes(&std::fs::read(format!("{dir}/ben.key")).unwrap()).unwrap();
    for name in ["unsigned.rope", "signed.rope"] {
        let file = std::fs::read(format!("{dir}/{name}")).unwrap();
        assert_eq!(find_key(&[&EVE], file.as_slice()), Ok(None), "{name}");
        assert_eq!(find_key(&[&ben], file.as_slice()), Ok(Some(0)), "{name}");
        assert_eq!(
            find_key(&[&EVE, &ben], file.as_slice()),
            Ok(Some(1)),
            "{name}"
        );
    }
}

// RW-AUDIT-04: names that could reorder, hide or break what a terminal shows are refused.
#[test]
fn rw_audit_04_card_names_refuse_bidi_invisible_and_separator_characters() {
    for bad in [
        "Ana\u{202E}evilS", // right-to-left override
        "Ana\u{202A}x",     // left-to-right embedding
        "Ana\u{2066}x\u{2069}",
        "Ana\u{200F}",    // right-to-left mark
        "An\u{200B}a",    // zero width space
        "Ana\u{2060}",    // word joiner
        "\u{FEFF}Ana",    // byte order mark
        "An\u{00AD}a",    // soft hyphen
        "Ana\u{2028}Ben", // line separator
        "Ana\u{2029}Ben", // paragraph separator
        "Ana\u{E0041}",   // tag character
        "Ana\u{061C}",    // Arabic letter mark
        "Ana\u{0007}",    // still refused: control
    ] {
        assert_eq!(
            Card::new(&ANA, bad, 1, None).err(),
            Some(Error::InvalidKey),
            "{bad:?}"
        );
    }
    // Real names, including joiners that some scripts need to be written correctly.
    for good in [
        "Ana Silva",
        "Zoë Ångström",
        "李小龍",
        "محمد",
        "می\u{200C}خواهم",
        "👩\u{200D}🔬 Lab",
    ] {
        Card::new(&ANA, good, 1, None).unwrap();
    }
}

/// A change to a public key file's bytes.
type Change = Box<dyn FnOnce(&mut [u8])>;

fn public_with(change: impl FnOnce(&mut [u8])) -> Result<PublicKey, Error> {
    let mut bytes = BEN.public_key().to_bytes();
    change(&mut bytes);
    PublicKey::from_bytes(&bytes)
}

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

// RW-AUDIT-05: public keys whose key-sharing parts are degenerate, so that anyone (not only
// the key's owner) can recover that part's secret from a file, are refused.
#[test]
fn rw_audit_05_degenerate_public_keys_are_refused() {
    let degenerate: [(&str, Change); 8] = [
        // ML-KEM with t = 0: the message is sent almost in the clear.
        ("ML-KEM t = 0", Box::new(|k: &mut [u8]| k[ML_KEM_T].fill(0))),
        // Every coefficient of t equal to 1.
        (
            "ML-KEM t constant",
            Box::new(|k: &mut [u8]| {
                for c in k[ML_KEM_T].chunks_mut(3) {
                    c.copy_from_slice(&[0x01, 0x10, 0x00]);
                }
            }),
        ),
        // Only a few non-zero coefficients.
        (
            "ML-KEM t sparse",
            Box::new(|k: &mut [u8]| {
                for (i, c) in k[ML_KEM_T].chunks_mut(3).enumerate() {
                    if i % 64 != 0 {
                        c.fill(0);
                    }
                }
            }),
        ),
        // HQC with s = 0: the message's codeword is sent with only the error added.
        ("HQC s = 0", Box::new(|k: &mut [u8]| k[HQC_S].fill(0))),
        // RSA with a prime "modulus": anyone computes the private exponent.
        (
            "RSA prime",
            Box::new(|k: &mut [u8]| {
                k[RSA_N].copy_from_slice(&hex(include_str!("data/prime3072.hex")));
            }),
        ),
        // RSA modulus 2^3072 - 1, divisible by 3, 5, 7, 13, 17, ...
        (
            "RSA small factors",
            Box::new(|k: &mut [u8]| k[RSA_N].fill(0xff)),
        ),
        // An even modulus.
        (
            "RSA even",
            Box::new(|k: &mut [u8]| k[RSA_N.end - 1] &= 0xfe),
        ),
        // NTRU Prime with every byte zero: h is the constant -(q-1)/2, so the ciphertext
        // Round(hr) shows r.
        (
            "NTRU Prime h constant",
            Box::new(|k: &mut [u8]| k[NTRU_H].fill(0)),
        ),
    ];
    for (what, change) in degenerate {
        assert_eq!(public_with(change).err(), Some(Error::InvalidKey), "{what}");
    }
}

// RW-AUDIT-05: the checks must never refuse a real key.
#[test]
fn rw_audit_05_real_keys_pass_the_checks() {
    for _ in 0..20 {
        let key = SecretKey::generate().unwrap().public_key();
        assert_eq!(PublicKey::from_bytes(&key.to_bytes()).unwrap(), key);
        encrypt(&key, b"still works").unwrap();
    }
}

/// Every way of holding data until it is checked.
fn holds() -> [Hold; 2] {
    [Hold::Memory { limit: 1 << 20 }, Hold::TemporaryFile]
}

/// Remembers every write, even empty ones and failed flushes, so "nothing written" means it.
#[derive(Default)]
struct Recording {
    writes: usize,
    data: Vec<u8>,
}

impl std::io::Write for Recording {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        self.data.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// RW-AUDIT-01: the verified entry point releases nothing, from any file, unless every block
// and the sender's signature have been checked. This is the library-level fix for signed
// files, which `decrypt_stream` must stream before their signature can be checked.
#[test]
fn rw_audit_01_decrypt_verified_releases_nothing_that_fails_a_check() {
    let payload = b"echo from Eve\n".repeat(20_000);
    let unsigned = encrypt_to(&BEN, None, &payload);
    let by_eve = encrypt_to(&BEN, Some(&EVE), &payload);
    let by_ana = encrypt_to(&BEN, Some(&ANA), &payload);
    let cut_short = by_ana[..by_ana.len() - 1000].to_vec();
    let mut altered = by_ana.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    let cases: [(&str, &[u8], Error); 4] = [
        ("unsigned", &unsigned, Error::WrongSender),
        ("signed by Eve", &by_eve, Error::WrongSender),
        ("Ana's, cut short", &cut_short, Error::DecryptionFailed),
        (
            "Ana's, last byte changed",
            &altered,
            Error::DecryptionFailed,
        ),
    ];
    for hold in holds() {
        for (what, file, error) in cases {
            let mut output = Recording::default();
            let result = decrypt_verified(&BEN, Some(&ANA.public_key()), file, &mut output, hold);
            assert_eq!(result, Err(error), "{what}, {hold:?}");
            assert_eq!(
                output.writes,
                0,
                "{what}, {hold:?}: {} bytes released",
                output.data.len()
            );
        }
        // Without a sender, a damaged file still releases nothing.
        let mut output = Recording::default();
        let result = decrypt_verified(&BEN, None, cut_short.as_slice(), &mut output, hold);
        assert_eq!(result, Err(Error::DecryptionFailed), "{hold:?}");
        assert_eq!(output.writes, 0, "{hold:?}");
        // Ana's own file comes out whole.
        let mut output = Vec::new();
        let signed = decrypt_verified(
            &BEN,
            Some(&ANA.public_key()),
            by_ana.as_slice(),
            &mut output,
            hold,
        );
        assert_eq!(signed, Ok(true), "{hold:?}");
        assert_eq!(output, payload, "{hold:?}");
    }
}

// RW-AUDIT-01: holding in memory has a limit, and going over it releases nothing.
#[test]
fn rw_audit_01_decrypt_verified_in_memory_keeps_to_its_limit() {
    let payload = vec![7u8; 200_000];
    let file = encrypt_to(&BEN, Some(&ANA), &payload);
    let ana = ANA.public_key();
    let mut output = Recording::default();
    let result = decrypt_verified(
        &BEN,
        Some(&ana),
        file.as_slice(),
        &mut output,
        Hold::Memory { limit: 199_999 },
    );
    assert_eq!(result, Err(Error::Io(std::io::ErrorKind::FileTooLarge)));
    assert_eq!(output.writes, 0);
    let mut output = Vec::new();
    decrypt_verified(
        &BEN,
        Some(&ana),
        file.as_slice(),
        &mut output,
        Hold::Memory { limit: 200_000 },
    )
    .unwrap();
    assert_eq!(output, payload);
}

// RW-AUDIT-01: the version that tries several keys behaves the same, and says which opened it.
#[test]
fn rw_audit_01_decrypt_verified_any_reports_the_key() {
    let file = encrypt_to(&BEN, Some(&ANA), b"for Ben");
    for hold in holds() {
        let mut output = Vec::new();
        let opened = decrypt_verified_any(
            &[&EVE, &BEN],
            Some(&ANA.public_key()),
            file.as_slice(),
            &mut output,
            hold,
        )
        .unwrap();
        assert_eq!((opened.key, opened.signed), (1, true));
        assert_eq!(output, b"for Ben");
        let mut output = Recording::default();
        let result = decrypt_verified_any(
            &[&EVE, &BEN],
            Some(&EVE.public_key()),
            file.as_slice(),
            &mut output,
            hold,
        );
        assert_eq!(result, Err(Error::WrongSender));
        assert_eq!(output.writes, 0);
    }
}

// What `decrypt_stream` is documented to do, kept as a record: it streams a signed file's
// data before the signature can be checked, and only the result says whether to trust it.
#[test]
fn decrypt_stream_writes_signed_data_before_checking_it_as_documented() {
    let file = encrypt_to(&BEN, Some(&EVE), b"from Eve");
    let mut output = Vec::new();
    let result = decrypt_stream(&BEN, Some(&ANA.public_key()), file.as_slice(), &mut output);
    assert_eq!(result, Err(Error::WrongSender));
    assert_eq!(output, b"from Eve");
}

//! Fixed keys and ciphertexts for Streamlined NTRU Prime sntrup1277, made by the library
//! Ropework uses (`sntrup-kem`, a release candidate).
//!
//! There are no official test vectors for sntrup1277 that this library can be checked
//! against, so `tools/check_ntru.py`, a second implementation written from the round 3
//! specification, decapsulates these and must get the same secrets. This test makes sure
//! the library still gives the values in the file.
//!
//! The library has a bug (docs/audit/ntru-prime-reduction.md): it reduces -3939 mod q to
//! 3940, so about one key and one ciphertext in seven differ from the specification. Lines
//! 1 and 6 here are such cases, and `check_ntru.py` checks that the bug is the only
//! difference. Ropework opens its own files either way, because both ends use the same
//! library; but a version of the library without the bug won't open about one file in seven
//! made with it.
//!
//! ```text
//! cargo test -p ropework-core --test ntru_prime
//! ROPEWORK_WRITE_VECTORS=1 cargo test -p ropework-core --test ntru_prime   # rewrite them
//! ```

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use shake::{ExtendableOutput, Update, XofReader};
use sntrup_kem::sntrup1277;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/ntru-prime/sntrup1277.txt"
);
const COUNT: u8 = 8;

/// A predictable random number generator: SHAKE256 of a label and a number. Key generation
/// and encapsulation take their random bytes from this, so they make the same values each
/// time. Ropework itself uses the operating system's generator.
struct Predictable(shake::Shake256Reader);

impl Predictable {
    fn new(what: &str, number: u8) -> Self {
        let mut hasher = shake::Shake256::default();
        hasher.update(b"Ropework NTRU Prime test vector ");
        hasher.update(what.as_bytes());
        hasher.update(&[number]);
        Self(hasher.finalize_xof())
    }
}

impl TryRng for Predictable {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.0.read(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.0.read(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.read(dst);
        Ok(())
    }
}

impl TryCryptoRng for Predictable {}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// One line: private key, ciphertext, shared secret, and the secret decapsulation gives
/// for the ciphertext with its first bit flipped.
fn line(number: u8) -> String {
    let (public, private) = sntrup1277::generate_key(&mut Predictable::new("key", number));
    let (ciphertext, secret) = public.encapsulate(&mut Predictable::new("encapsulation", number));
    assert_eq!(private.decapsulate(&ciphertext).as_ref(), secret.as_ref());

    let mut damaged = ciphertext.as_ref().to_vec();
    damaged[0] ^= 1;
    let damaged = sntrup1277::Ciphertext::try_from(damaged.as_slice()).unwrap();
    let rejected = private.decapsulate(&damaged);
    assert_ne!(rejected.as_ref(), secret.as_ref());

    format!(
        "{} {} {} {}",
        hex(private.as_ref()),
        hex(ciphertext.as_ref()),
        hex(secret.as_ref()),
        hex(rejected.as_ref())
    )
}

#[test]
fn the_library_gives_the_values_in_the_vector_file() {
    let mut expected = String::from(
        "# sntrup1277: private key, ciphertext, shared secret, secret for the ciphertext with\n\
         # its first bit flipped. Made by crates/ropework-core/tests/ntru_prime.rs and checked\n\
         # by tools/check_ntru.py, a second implementation.\n",
    );
    for number in 1..=COUNT {
        expected += &line(number);
        expected.push('\n');
    }
    if std::env::var_os("ROPEWORK_WRITE_VECTORS").is_some() {
        std::fs::write(PATH, &expected).unwrap();
    }
    let file = std::fs::read_to_string(PATH).expect("the vector file is missing");
    assert!(
        file == expected,
        "sntrup-kem no longer gives the values in {PATH}. If it fixed the reduction bug, files \
         made by Ropework 0.5 may no longer open: read docs/audit/ntru-prime-reduction.md \
         before changing the vectors"
    );
}

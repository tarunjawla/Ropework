//! Knows every secret. Hands the attacker only what broken algorithms would give away.

use hqc_kem::{Hqc256, hqc256};
use ml_kem::kem::Decapsulate;
use ml_kem::ml_kem_1024;
use ropework_core::{Error, SecretKey, decrypt, decrypt_stream, encrypt, encrypt_stream};
use rsa::pkcs8::DecodePrivateKey;
use sntrup_kem::sntrup1277;

use crate::attacker::{HashLeak, Leaks, fake_sender, read_and_change};
use crate::crypto::*;
use crate::{Algorithm, Outcome};

/// Files shorter than this could be guessed by luck.
pub const SMALLEST: usize = 16;
/// The lab attacks one block, which is the most it uses from a file.
pub const LARGEST: usize = 65536;

pub struct Referee {
    /// Belongs to the person receiving files, who also sends signed files to themselves.
    key: SecretKey,
    data: Vec<u8>,
    /// The file the attacker wants to read or change.
    target: Locked,
    /// A file the attacker made, with correct signatures that they only get to keep if the
    /// signature algorithm is broken.
    fake: Locked,
}

/// An encrypted file, with every secret used to make it.
struct Locked {
    file: Vec<u8>,
    secrets: [Key; 4],
    /// Each hash family's half of the keys that wrap the file key: [SHA-2, SHA-3].
    wrap_halves: [[Key; 4]; 2],
    /// Each hash family's half of the keys for the data.
    data_halves: [[Key; 4]; 2],
}

impl Referee {
    /// Encrypt `data` with the real library, then work out every secret used.
    ///
    /// # Panics
    /// If `data` is not between 16 and 65,536 bytes long.
    pub fn new(key: SecretKey, data: &[u8]) -> Result<Self, Error> {
        assert!(
            (SMALLEST..=LARGEST).contains(&data.len()),
            "unsupported file size"
        );
        let public = key.public_key();
        let mut fake = Vec::new();
        encrypt_stream(
            &[&public],
            Some(&key),
            &b"Please pay Eve instead"[..],
            &mut fake,
        )?;
        Ok(Self {
            data: data.to_vec(),
            target: Locked::new(&key, encrypt(&public, data)?)?,
            fake: Locked::new(&key, fake)?,
            key,
        })
    }

    /// Break these algorithms, let the attacker try everything, and judge the results.
    pub fn judge(&self, broken: &[Algorithm]) -> Outcome {
        let leaks = self.leaks(broken);
        let public = self.key.public_key();
        let (guess, changed) = read_and_change(&self.target.file, &public.to_bytes()[10..], &leaks);
        let faked = fake_sender(&self.fake.file, &self.fake.keys(), &leaks.signatures);
        Outcome {
            read: guess == self.data,
            changed: decrypt(&self.key, &changed).is_ok(),
            faked: decrypt_stream(&self.key, Some(&public), &*faked, std::io::sink()).is_ok(),
            guess,
        }
    }

    fn leaks(&self, broken: &[Algorithm]) -> Leaks {
        use Algorithm::*;
        let is = |algorithm| broken.contains(&algorithm);
        // Six algorithms use a hash inside. The lab assumes the worst: breaking the hash
        // breaks them too.
        let sha2 = |algorithm| is(algorithm) || is(Sha2);
        let sha3 = |algorithm| is(algorithm) || is(Sha3);
        let (target, keys, len) = (&self.target, self.target.keys(), self.data.len());
        Leaks {
            secrets: [
                sha3(MlKem).then_some(target.secrets[0]),
                sha3(Hqc).then_some(target.secrets[1]),
                sha2(Rsa).then_some(target.secrets[2]),
                sha2(Ntru).then_some(target.secrets[3]),
            ],
            sha2: is(Sha2).then_some(HashLeak {
                wrap_halves: target.wrap_halves[0],
                data_halves: target.data_halves[0],
                seal_key: keys[2],
            }),
            sha3: is(Sha3).then_some(HashLeak {
                wrap_halves: target.wrap_halves[1],
                data_halves: target.data_halves[1],
                seal_key: keys[3],
            }),
            aes_stream: is(Aes).then(|| aes_stream(&keys[0], len)),
            chacha_stream: is(ChaCha20).then(|| chacha_stream(&keys[1], len)),
            signatures: [sha3(MlDsa), sha2(SlhDsa)],
        }
    }
}

impl Locked {
    fn new(key: &SecretKey, file: Vec<u8>) -> Result<Self, Error> {
        let header = &file[..HEADER];
        let secrets = open_secrets(key, &header[START..START + CIPHERTEXTS])?;
        let input = wrap_input(
            &secrets.concat(),
            header,
            &key.public_key().to_bytes()[10..],
        );
        let halves = |label, input: &[u8]| {
            [
                key_halves(hmac_sha2, label, input),
                key_halves(hmac_sha3, label, input),
            ]
        };
        let wrap_halves = halves(WRAP_LABEL, &input);
        let wrap = both(&wrap_halves);
        let file_key: Vec<u8> = (wrapped_file_key(header).iter().zip(wrap[0]))
            .map(|(c, k)| c ^ k)
            .collect();
        Ok(Self {
            data_halves: halves(DATA_LABEL, &[&file_key, header].concat()),
            wrap_halves,
            secrets,
            file,
        })
    }

    /// The keys for the data.
    fn keys(&self) -> [Key; 4] {
        both(&self.data_halves)
    }
}

fn both(halves: &[[Key; 4]; 2]) -> [Key; 4] {
    [0, 1, 2, 3].map(|i| xor(&halves[0][i], &halves[1][i]))
}

/// Recover the four shared secrets, using the private key layout in SPEC section 4.
fn open_secrets(key: &SecretKey, ciphertexts: &[u8]) -> Result<[Key; 4], Error> {
    let invalid = |_| Error::InvalidKey;
    let bytes = key.to_bytes()?;
    let (ml_kem_seed, rest) = bytes[10..].split_at(64);
    let (hqc_seed, rest) = rest.split_at(32);
    let (ntru_key, rest) = rest.split_at(3059);
    let (_signing_keys, rsa_key) = rest.split_at(160);
    let (c1, rest) = ciphertexts.split_at(1568);
    let (c2, rest) = rest.split_at(14421);
    let (c3, c4) = rest.split_at(384);

    let seed: [u8; 64] = ml_kem_seed.try_into().map_err(invalid)?;
    let ml_kem = ml_kem_1024::DecapsulationKey::from_seed(seed.into());
    let s1 = ml_kem.decapsulate(c1.try_into().map_err(|_| Error::InvalidKey)?);

    let (_, hqc) = Hqc256::generate_key_deterministic(hqc_seed.try_into().map_err(invalid)?);
    let s2 = hqc.decapsulate(&hqc256::Ciphertext::try_from(c2).map_err(|_| Error::InvalidKey)?);

    let rsa = rsa::PrivateKey::from_pkcs8_der(rsa_key).map_err(|_| Error::InvalidKey)?;
    let s3 = rsa
        .oaep_decrypt::<sha2::Sha512>(c3)
        .map_err(|_| Error::InvalidKey)?;

    let ntru = sntrup1277::DecapsulationKey::try_from(ntru_key).map_err(|_| Error::InvalidKey)?;
    let c4 = sntrup1277::Ciphertext::try_from(c4).map_err(|_| Error::InvalidKey)?;
    let s4 = ntru.decapsulate(&c4);

    let secret = |bytes: &[u8]| Key::try_from(bytes).map_err(|_| Error::InvalidKey);
    Ok([
        s1.into(),
        secret(s2.as_ref())?,
        secret(&s3)?,
        secret(s4.as_ref())?,
    ])
}

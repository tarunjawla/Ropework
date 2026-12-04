//! Knows every secret. Hands the attacker only what broken algorithms would give away.

use aws_lc_rs::rsa::{OAEP_SHA512_MGF1SHA512, OaepPrivateDecryptingKey, PrivateDecryptingKey};
use hqc_kem::{Hqc256, hqc256};
use ml_kem::kem::Decapsulate;
use ml_kem::ml_kem_1024;
use ropework_core::{Error, SecretKey, decrypt, encrypt};

use crate::attacker::{HashLeak, Leaks, attack};
use crate::crypto::*;
use crate::{Algorithm, Outcome};

/// Files shorter than this could be guessed by luck.
pub const SMALLEST: usize = 16;
/// The lab attacks one block, which is the most it uses from a file.
pub const LARGEST: usize = 65536;

pub struct Referee {
    key: SecretKey,
    public_key: Vec<u8>,
    data: Vec<u8>,
    file: Vec<u8>,
    secrets: [Key; 3],
    sha2_halves: [Key; 4],
    sha3_halves: [Key; 4],
}

impl Referee {
    /// Encrypt `data` with the real library, then work out every secret used.
    ///
    /// # Panics
    /// If `data` is not between 16 and 65,536 bytes long.
    pub fn new(data: &[u8]) -> Result<Self, Error> {
        assert!(
            (SMALLEST..=LARGEST).contains(&data.len()),
            "unsupported file size"
        );
        let key = SecretKey::generate()?;
        let file = encrypt(&key.public_key(), data)?;
        let public_key = key.public_key().to_bytes()[10..].to_vec();
        let secrets = open_secrets(&key, &file[PREFIX.len()..HEADER])?;
        let transcript = [PREFIX, &public_key[..], &file[PREFIX.len()..HEADER]].concat();
        let shared = secrets.concat();
        Ok(Self {
            sha2_halves: key_halves(hmac_sha2, &shared, &transcript),
            sha3_halves: key_halves(hmac_sha3, &shared, &transcript),
            data: data.to_vec(),
            key,
            public_key,
            file,
            secrets,
        })
    }

    /// Break these algorithms, let the attacker try, and judge the result.
    pub fn judge(&self, broken: &[Algorithm]) -> Outcome {
        let (guess, forged) = attack(&self.file, &self.public_key, &self.leaks(broken));
        Outcome {
            read: guess == self.data,
            forged: decrypt(&self.key, &forged).is_ok(),
        }
    }

    fn leaks(&self, broken: &[Algorithm]) -> Leaks {
        use Algorithm::*;
        let is = |algorithm| broken.contains(&algorithm);
        let key = |i: usize| xor(&self.sha2_halves[i], &self.sha3_halves[i]);
        let len = self.data.len();
        Leaks {
            // ML-KEM and HQC use SHA-3 inside, and RSA-OAEP uses SHA-2. The lab assumes the
            // worst: breaking the hash breaks them too.
            secrets: [
                (is(MlKem) || is(Sha3)).then_some(self.secrets[0]),
                (is(Hqc) || is(Sha3)).then_some(self.secrets[1]),
                (is(Rsa) || is(Sha2)).then_some(self.secrets[2]),
            ],
            sha2: is(Sha2).then(|| HashLeak {
                halves: self.sha2_halves,
                seal_key: key(2),
            }),
            sha3: is(Sha3).then(|| HashLeak {
                halves: self.sha3_halves,
                seal_key: key(3),
            }),
            aes_stream: is(Aes).then(|| aes_stream(&key(0), len)),
            chacha_stream: is(ChaCha20).then(|| chacha_stream(&key(1), len)),
        }
    }
}

/// Recover the three shared secrets, using the private key layout in SPEC section 4.
fn open_secrets(key: &SecretKey, ciphertexts: &[u8]) -> Result<[Key; 3], Error> {
    let bytes = key.to_bytes()?;
    let (ml_kem_seed, rest) = bytes[10..].split_at(64);
    let (hqc_seed, rsa_key) = rest.split_at(32);
    let (c1, rest) = ciphertexts.split_at(1568);
    let (c2, c3) = rest.split_at(14421);

    let seed: [u8; 64] = ml_kem_seed.try_into().map_err(|_| Error::InvalidKey)?;
    let ml_kem = ml_kem_1024::DecapsulationKey::from_seed(seed.into());
    let s1 = ml_kem.decapsulate(c1.try_into().map_err(|_| Error::InvalidKey)?);

    let seed = hqc_seed.try_into().map_err(|_| Error::InvalidKey)?;
    let (_, hqc) = Hqc256::generate_key_deterministic(seed);
    let s2 = hqc.decapsulate(&hqc256::Ciphertext::try_from(c2).map_err(|_| Error::InvalidKey)?);

    let rsa = PrivateDecryptingKey::from_pkcs8(rsa_key).map_err(|_| Error::InvalidKey)?;
    let rsa = OaepPrivateDecryptingKey::new(rsa).map_err(|_| Error::InvalidKey)?;
    let mut buffer = [0; 384];
    let s3 = rsa
        .decrypt(&OAEP_SHA512_MGF1SHA512, c3, &mut buffer, None)
        .map_err(|_| Error::InvalidKey)?;

    let secret = |bytes: &[u8]| Key::try_from(bytes).map_err(|_| Error::InvalidKey);
    Ok([s1.into(), secret(s2.as_ref())?, secret(s3)?])
}

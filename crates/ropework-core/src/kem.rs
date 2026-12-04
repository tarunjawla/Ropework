//! Three ways to share a secret, behind one interface (SPEC sections 2 and 5).

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{
    KeySize, OAEP_SHA512_MGF1SHA512, OaepPrivateDecryptingKey, OaepPublicEncryptingKey,
    PrivateDecryptingKey, PublicEncryptingKey,
};
use hqc_kem::hqc256;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_1024;
use zeroize::Zeroizing;

use crate::Error;

/// A 32-byte secret that is wiped from memory when dropped.
pub(crate) type Secret = Zeroizing<[u8; 32]>;

/// Fill an array with random bytes from the operating system.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0; N]);
    getrandom::fill(out.as_mut_slice()).map_err(|_| Error::Random)?;
    Ok(out)
}

/// One way to share a secret. Byte slices passed in must have the stated length.
pub(crate) trait Kem: Sized {
    const PUBLIC_LEN: usize;
    const CIPHERTEXT_LEN: usize;

    fn generate() -> Result<Self, Error>;
    fn from_secret(bytes: &[u8]) -> Result<Self, Error>;
    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error>;
    fn public_bytes(&self) -> Result<Vec<u8>, Error>;
    /// Create a secret, and a locked copy only the key's owner can open.
    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Secret), Error>;
    /// Recover the secret. A bad ciphertext gives an unrelated secret, not an error.
    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret, Error>;
}

pub(crate) struct MlKem {
    seed: Zeroizing<[u8; 64]>,
    key: ml_kem_1024::DecapsulationKey,
}

impl Kem for MlKem {
    const PUBLIC_LEN: usize = 1568;
    const CIPHERTEXT_LEN: usize = 1568;

    fn generate() -> Result<Self, Error> {
        Self::from_secret(random::<64>()?.as_slice())
    }

    fn from_secret(bytes: &[u8]) -> Result<Self, Error> {
        let seed = Zeroizing::new(<[u8; 64]>::try_from(bytes).map_err(|_| Error::InvalidKey)?);
        let key = ml_kem_1024::DecapsulationKey::from_seed((*seed).into());
        Ok(Self { seed, key })
    }

    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(self.seed.to_vec()))
    }

    fn public_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.key.encapsulation_key().to_bytes().to_vec())
    }

    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Secret), Error> {
        let public = public.try_into().map_err(|_| Error::InvalidKey)?;
        let key = ml_kem_1024::EncapsulationKey::new(public).map_err(|_| Error::InvalidKey)?;
        let (ciphertext, secret) = key.encapsulate_deterministic(&(*random::<32>()?).into());
        Ok((ciphertext.to_vec(), Zeroizing::new(secret.into())))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret, Error> {
        let ciphertext = ciphertext.try_into().map_err(|_| Error::DecryptionFailed)?;
        Ok(Zeroizing::new(self.key.decapsulate(ciphertext).into()))
    }
}

pub(crate) struct Hqc {
    seed: Zeroizing<[u8; 32]>,
    key: hqc256::DecapsulationKey,
}

impl Kem for Hqc {
    const PUBLIC_LEN: usize = 7237;
    const CIPHERTEXT_LEN: usize = 14421;

    fn generate() -> Result<Self, Error> {
        Self::from_secret(random::<32>()?.as_slice())
    }

    fn from_secret(bytes: &[u8]) -> Result<Self, Error> {
        let seed = Zeroizing::new(<[u8; 32]>::try_from(bytes).map_err(|_| Error::InvalidKey)?);
        let (_, key) = hqc_kem::Hqc256::generate_key_deterministic(&seed);
        Ok(Self { seed, key })
    }

    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(self.seed.to_vec()))
    }

    fn public_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.key.encapsulation_key().as_ref().to_vec())
    }

    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Secret), Error> {
        let key = hqc256::EncapsulationKey::try_from(public).map_err(|_| Error::InvalidKey)?;
        let (message, salt) = (random::<32>()?, random::<16>()?);
        let (ciphertext, secret) = key
            .encapsulate_deterministic(message.as_slice(), &salt)
            .map_err(|_| Error::InvalidKey)?;
        Ok((ciphertext.as_ref().to_vec(), to_secret(secret.as_ref())?))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret, Error> {
        let ciphertext =
            hqc256::Ciphertext::try_from(ciphertext).map_err(|_| Error::DecryptionFailed)?;
        to_secret(self.key.decapsulate(&ciphertext).as_ref())
    }
}

fn to_secret(bytes: &[u8]) -> Result<Secret, Error> {
    Ok(Zeroizing::new(
        bytes.try_into().map_err(|_| Error::InvalidKey)?,
    ))
}

pub(crate) struct Rsa(PrivateDecryptingKey);

/// The fixed bytes around the modulus in a DER-encoded RSA-3072 public key with e = 65537.
const RSA_DER_START: &[u8] = &[
    0x30, 0x82, 0x01, 0xa2, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
    0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x8f, 0x00, 0x30, 0x82, 0x01, 0x8a, 0x02, 0x82, 0x01, 0x81,
    0x00,
];
const RSA_DER_END: &[u8] = &[0x02, 0x03, 0x01, 0x00, 0x01];

impl Kem for Rsa {
    const PUBLIC_LEN: usize = 384;
    const CIPHERTEXT_LEN: usize = 384;

    fn generate() -> Result<Self, Error> {
        PrivateDecryptingKey::generate(KeySize::Rsa3072)
            .map(Self)
            .map_err(|_| Error::Random)
    }

    fn from_secret(bytes: &[u8]) -> Result<Self, Error> {
        let key = Self(PrivateDecryptingKey::from_pkcs8(bytes).map_err(|_| Error::InvalidKey)?);
        key.public_bytes()?; // rejects any other key size or exponent
        Ok(key)
    }

    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let der = AsDer::<Pkcs8V1Der>::as_der(&self.0).map_err(|_| Error::InvalidKey)?;
        Ok(Zeroizing::new(der.as_ref().to_vec()))
    }

    fn public_bytes(&self) -> Result<Vec<u8>, Error> {
        let der = AsDer::<PublicKeyX509Der>::as_der(&self.0.public_key())
            .map_err(|_| Error::InvalidKey)?;
        der.as_ref()
            .strip_prefix(RSA_DER_START)
            .and_then(|rest| rest.strip_suffix(RSA_DER_END))
            .filter(|modulus| modulus.len() == Self::PUBLIC_LEN)
            .map(<[u8]>::to_vec)
            .ok_or(Error::InvalidKey)
    }

    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Secret), Error> {
        if public.len() != Self::PUBLIC_LEN || public[0] < 0x80 {
            return Err(Error::InvalidKey);
        }
        let key = PublicEncryptingKey::from_der(&[RSA_DER_START, public, RSA_DER_END].concat())
            .map_err(|_| Error::InvalidKey)?;
        let key = OaepPublicEncryptingKey::new(key).map_err(|_| Error::InvalidKey)?;
        let secret = random::<32>()?;
        let mut ciphertext = vec![0; Self::CIPHERTEXT_LEN];
        key.encrypt(
            &OAEP_SHA512_MGF1SHA512,
            secret.as_slice(),
            &mut ciphertext,
            None,
        )
        .map_err(|_| Error::InvalidKey)?;
        Ok((ciphertext, secret))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret, Error> {
        // Must be random, not fixed: see SPEC section 8, step 2.
        let mut secret = random::<32>()?;
        let mut buffer = Zeroizing::new([0; 384]);
        let key = OaepPrivateDecryptingKey::new(self.0.clone()).map_err(|_| Error::InvalidKey)?;
        if let Ok(opened) = key.decrypt(
            &OAEP_SHA512_MGF1SHA512,
            ciphertext,
            buffer.as_mut_slice(),
            None,
        ) && opened.len() == secret.len()
        {
            secret.copy_from_slice(opened);
        }
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<K: Kem>() {
        let key = K::generate().unwrap();
        let public = key.public_bytes().unwrap();
        assert_eq!(public.len(), K::PUBLIC_LEN);
        let (ciphertext, secret) = K::encapsulate(&public).unwrap();
        assert_eq!(ciphertext.len(), K::CIPHERTEXT_LEN);

        let reloaded = K::from_secret(&key.secret_bytes().unwrap()).unwrap();
        assert_eq!(reloaded.public_bytes().unwrap(), public);
        assert_eq!(*reloaded.decapsulate(&ciphertext).unwrap(), *secret);

        // A damaged ciphertext gives a different secret, never an error.
        let mut bad = ciphertext;
        bad[100] ^= 1;
        assert_ne!(*key.decapsulate(&bad).unwrap(), *secret);
    }

    #[test]
    fn ml_kem() {
        check::<MlKem>();
    }

    #[test]
    fn hqc() {
        check::<Hqc>();
    }

    #[test]
    fn rsa() {
        check::<Rsa>();
    }

    #[test]
    fn rsa_failure_secret_is_not_predictable() {
        let key = Rsa::generate().unwrap();
        let bad = [1; 384];
        assert_ne!(
            *key.decapsulate(&bad).unwrap(),
            *key.decapsulate(&bad).unwrap()
        );
    }
}

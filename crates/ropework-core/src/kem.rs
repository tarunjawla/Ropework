//! Four ways to share a secret, behind one interface (SPEC sections 2 and 5).

use getrandom::SysRng;
use hqc_kem::hqc256;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_1024;
use rand_core::UnwrapErr;
use sntrup_kem::sntrup1277;
use zeroize::Zeroizing;

use crate::Error;

#[cfg_attr(target_arch = "wasm32", path = "kem/rsa_web.rs")]
mod rsa;
pub(crate) use rsa::Rsa;
pub(crate) mod sanity;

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

/// Streamlined NTRU Prime. It uses SHA-2 inside, where ML-KEM and HQC use SHA-3.
pub(crate) struct Ntru(sntrup1277::DecapsulationKey);

impl Kem for Ntru {
    const PUBLIC_LEN: usize = 2067;
    const CIPHERTEXT_LEN: usize = 1847;

    fn generate() -> Result<Self, Error> {
        // Not from a seed: the library expands seeds with ChaCha20, which might be broken.
        random::<32>()?;
        Ok(Self(sntrup1277::generate_key(&mut UnwrapErr(SysRng)).1))
    }

    fn from_secret(bytes: &[u8]) -> Result<Self, Error> {
        let key = sntrup1277::DecapsulationKey::try_from(bytes);
        Ok(Self(key.map_err(|_| Error::InvalidKey)?))
    }

    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(self.0.as_ref().to_vec()))
    }

    fn public_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.0.encapsulation_key().as_ref().to_vec())
    }

    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Secret), Error> {
        random::<32>()?;
        let key = sntrup1277::EncapsulationKey::try_from(public).map_err(|_| Error::InvalidKey)?;
        let (ciphertext, secret) = key.encapsulate(&mut UnwrapErr(SysRng));
        Ok((ciphertext.as_ref().to_vec(), to_secret(secret.as_ref())?))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret, Error> {
        let ciphertext =
            sntrup1277::Ciphertext::try_from(ciphertext).map_err(|_| Error::DecryptionFailed)?;
        to_secret(self.0.decapsulate(&ciphertext).as_ref())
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
    fn ntru() {
        check::<Ntru>();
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

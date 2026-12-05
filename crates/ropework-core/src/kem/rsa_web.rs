//! RSA for the web demo, because the main RSA library can't run in a browser.
//! Not used by the `ropework` command.

use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::sha2::Sha512;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, Generate, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::{Kem, Secret, random};
use crate::Error;

pub(crate) struct Rsa(PrivateKey);

impl Kem for Rsa {
    const PUBLIC_LEN: usize = 384;
    const CIPHERTEXT_LEN: usize = 384;

    fn generate() -> Result<Self, Error> {
        Ok(Self(PrivateKey::generate()))
    }

    fn from_secret(bytes: &[u8]) -> Result<Self, Error> {
        let key = PrivateKey::from_pkcs8_der(bytes).map_err(|_| Error::InvalidKey)?;
        match key.size() {
            384 => Ok(Self(key)),
            _ => Err(Error::InvalidKey),
        }
    }

    fn secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let der = self.0.to_pkcs8_der().map_err(|_| Error::InvalidKey)?;
        Ok(Zeroizing::new(der.as_bytes().to_vec()))
    }

    fn public_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.0.n_bytes().to_vec())
    }

    fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Secret), Error> {
        let modulus = BoxedUint::from_be_slice_vartime(public);
        let key = PublicKey::new(modulus, 65537_u32.into()).map_err(|_| Error::InvalidKey)?;
        let secret = random::<32>()?;
        let ciphertext = key.oaep_encrypt::<Sha512>(secret.as_slice());
        Ok((ciphertext.map_err(|_| Error::InvalidKey)?, secret))
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Secret, Error> {
        // Must be random, not fixed: see SPEC section 9, step 2.
        let mut secret = random::<32>()?;
        if let Ok(opened) = self
            .0
            .oaep_decrypt::<Sha512>(ciphertext)
            .map(Zeroizing::new)
            && opened.len() == secret.len()
        {
            secret.copy_from_slice(&opened);
        }
        Ok(secret)
    }
}

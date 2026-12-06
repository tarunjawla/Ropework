//! RSA, through Amazon's cryptography library.

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::rsa::{
    KeySize, OAEP_SHA512_MGF1SHA512, OaepPrivateDecryptingKey, OaepPublicEncryptingKey,
    PrivateDecryptingKey, PublicEncryptingKey,
};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use super::{Kem, Secret, random};
use crate::Error;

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
        // Must be random, not fixed: see SPEC section 9, step 2.
        let mut secret = random::<32>()?;
        let mut buffer = Zeroizing::new([0; 384]);
        let key = OaepPrivateDecryptingKey::new(self.0.clone()).map_err(|_| Error::InvalidKey)?;
        let opened = key
            .decrypt(
                &OAEP_SHA512_MGF1SHA512,
                ciphertext,
                buffer.as_mut_slice(),
                None,
            )
            .map_or(0, |opened| opened.len());
        // Choose between the opened secret and the random one without branching on which,
        // so the time taken doesn't reveal whether the ciphertext was valid.
        let valid = (opened as u64).ct_eq(&32);
        for (out, opened) in secret.iter_mut().zip(buffer.iter()) {
            out.conditional_assign(opened, valid);
        }
        Ok(secret)
    }
}

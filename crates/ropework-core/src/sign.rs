//! Proves who sent a file, with two signatures (SPEC section 8).
//!
//! ML-DSA uses SHA-3 inside, and this version of SLH-DSA uses SHA-2. Both must match, so
//! breaking one signature or one hash family isn't enough.

use getrandom::SysRng;
use ml_dsa::{MlDsa87, Signature as MlDsaSignature, SigningKey as MlDsaKey, VerifyingKey};
use rand_core::UnwrapErr;
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use slh_dsa::signature::{Keypair, RandomizedSigner, Verifier};
use slh_dsa::{Sha2_256s, Signature as SlhDsaSignature};
use zeroize::Zeroizing;

use crate::Error;
use crate::kem::random;

/// What gets signed starts with one of these, so a signature for one format version can't
/// be reused in another.
pub(crate) const LABEL_V4: &[u8; 32] = b"Ropework format 4 file signature";
pub(crate) const LABEL_V3: &[u8; 32] = b"Ropework format 3 file signature";
const ML_DSA_PUBLIC: usize = 2592;
const ML_DSA_SIGNATURE: usize = 4627;
pub(crate) const PUBLIC_LEN: usize = ML_DSA_PUBLIC + 64;
pub(crate) const SECRET_LEN: usize = 32 + 128;
pub(crate) const SIGNATURE: usize = ML_DSA_SIGNATURE + 29792;

/// What gets signed: a short summary of the message, made with both hash families.
pub(crate) struct Summary(&'static [u8; 32], Sha512, Sha3_512);

impl Summary {
    pub fn new(label: &'static [u8; 32], parts: &[&[u8]]) -> Self {
        let mut summary = Self(label, Sha512::new(), Sha3_512::new());
        parts.iter().for_each(|part| summary.update(part));
        summary
    }

    pub fn update(&mut self, data: &[u8]) {
        self.1.update(data);
        self.2.update(data);
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        [self.0.as_slice(), &self.1.finalize(), &self.2.finalize()].concat()
    }
}

pub(crate) struct SignKey {
    ml_dsa: MlDsaKey<MlDsa87>,
    slh_dsa: slh_dsa::SigningKey<Sha2_256s>,
}

impl SignKey {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self {
            ml_dsa: MlDsaKey::from_seed(&(*random()?).into()),
            slh_dsa: slh_dsa::SigningKey::new(&mut UnwrapErr(SysRng)),
        })
    }

    pub fn from_secret(bytes: &[u8]) -> Result<Self, Error> {
        let (seed, slh_dsa) = bytes.split_at_checked(32).ok_or(Error::InvalidKey)?;
        Ok(Self {
            ml_dsa: MlDsaKey::from_seed(seed.try_into().map_err(|_| Error::InvalidKey)?),
            slh_dsa: slh_dsa.try_into().map_err(|_| Error::InvalidKey)?,
        })
    }

    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let slh_dsa = Zeroizing::new(self.slh_dsa.to_vec());
        Zeroizing::new([self.ml_dsa.as_seed().as_slice(), &slh_dsa].concat())
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        let ml_dsa = self.ml_dsa.expanded_key().verifying_key().encode();
        [ml_dsa.as_slice(), &self.slh_dsa.verifying_key().to_bytes()].concat()
    }

    /// Both signatures are hedged: they mix fresh randomness with the key, so a fault or
    /// side channel during signing reveals less than with the deterministic variants.
    pub fn sign(&self, summary: Summary) -> Result<Vec<u8>, Error> {
        let message = summary.finish();
        let ml_dsa: MlDsaSignature<_> = self
            .ml_dsa
            .expanded_key()
            .try_sign_with_rng(&mut SysRng, &message)
            .map_err(|_| Error::Random)?;
        let slh_dsa: SlhDsaSignature<_> = self
            .slh_dsa
            .try_sign_with_rng(&mut SysRng, &message)
            .map_err(|_| Error::Random)?;
        Ok([ml_dsa.encode().as_slice(), &slh_dsa.to_bytes()].concat())
    }
}

/// `public` is the signing part of a public key.
pub(crate) fn verify(public: &[u8], summary: Summary, signature: &[u8]) -> bool {
    let check = || {
        let message = summary.finish();
        let (ml_dsa, slh_dsa) = public.split_at_checked(ML_DSA_PUBLIC)?;
        let (sig1, sig2) = signature.split_at_checked(ML_DSA_SIGNATURE)?;
        let ml_dsa = VerifyingKey::<MlDsa87>::decode(ml_dsa.try_into().ok()?);
        let slh_dsa = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(slh_dsa).ok()?;
        ml_dsa
            .verify(&message, &MlDsaSignature::try_from(sig1).ok()?)
            .ok()?;
        slh_dsa
            .verify(&message, &SlhDsaSignature::try_from(sig2).ok()?)
            .ok()
    };
    check().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::tests::{header, header4, hex, pattern, vector, vector4};
    use crate::keys::PUBLIC_LEN as KEY_LEN;

    #[test]
    fn summary_matches_the_vector() {
        let (recipient, sender) = (pattern(KEY_LEN, 1), pattern(KEY_LEN, 7));
        let summary = Summary::new(
            LABEL_V3,
            &[&header(1), &recipient, &sender, &pattern(100, 8)],
        );
        assert_eq!(hex(&summary.finish()), vector("summary"));
    }

    #[test]
    fn format_4_summary_matches_the_vector() {
        let sender = pattern(KEY_LEN, 7);
        let summary = Summary::new(LABEL_V4, &[&header4(1, 1), &sender, &pattern(100, 8)]);
        assert_eq!(hex(&summary.finish()), vector4("summary"));
    }

    #[test]
    fn both_signatures_must_match() {
        let (key, other) = (SignKey::generate().unwrap(), SignKey::generate().unwrap());
        let message = || Summary::new(LABEL_V4, &[b"the contract"]);
        let signature = key.sign(message()).unwrap();
        assert!(verify(&key.public_bytes(), message(), &signature));
        assert!(!verify(&other.public_bytes(), message(), &signature));
        assert!(!verify(
            &key.public_bytes(),
            Summary::new(LABEL_V4, &[b"the contracT"]),
            &signature
        ));

        // Swapping in the other key's half of either signature must fail.
        let theirs = other.sign(message()).unwrap();
        let (mine_ml, mine_slh) = signature.split_at(ML_DSA_SIGNATURE);
        let (their_ml, their_slh) = theirs.split_at(ML_DSA_SIGNATURE);
        assert!(!verify(
            &key.public_bytes(),
            message(),
            &[mine_ml, their_slh].concat()
        ));
        assert!(!verify(
            &key.public_bytes(),
            message(),
            &[their_ml, mine_slh].concat()
        ));
        assert!(!verify(
            &key.public_bytes(),
            message(),
            &signature[..SIGNATURE - 1]
        ));
    }

    #[test]
    fn signing_twice_gives_different_signatures() {
        let key = SignKey::generate().unwrap();
        let message = || Summary::new(LABEL_V4, &[b"the contract"]);
        let (a, b) = (key.sign(message()).unwrap(), key.sign(message()).unwrap());
        let (a_ml, a_slh) = a.split_at(ML_DSA_SIGNATURE);
        let (b_ml, b_slh) = b.split_at(ML_DSA_SIGNATURE);
        assert_ne!(a_ml, b_ml);
        assert_ne!(a_slh, b_slh);
        assert!(verify(&key.public_bytes(), message(), &a));
        assert!(verify(&key.public_bytes(), message(), &b));
    }

    #[test]
    fn keys_survive_saving_and_loading() {
        let key = SignKey::generate().unwrap();
        let again = SignKey::from_secret(&key.secret_bytes()).unwrap();
        assert_eq!(key.public_bytes(), again.public_bytes());
        assert_eq!(key.public_bytes().len(), PUBLIC_LEN);
        assert_eq!(key.secret_bytes().len(), SECRET_LEN);
        assert!(SignKey::from_secret(&key.secret_bytes()[1..]).is_err());
    }
}

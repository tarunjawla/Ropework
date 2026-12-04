//! Public and private keys (SPEC section 4).

use sha2::{Digest, Sha512};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::kem::{Hqc, Kem, MlKem, Rsa};
use crate::{Error, passphrase};

const PUBLIC_PREFIX: &[u8; 10] = b"ROPEWPUB\x00\x01";
const SECRET_PREFIX: &[u8; 10] = b"ROPEWSEC\x00\x01";
pub(crate) const PUBLIC_LEN: usize = MlKem::PUBLIC_LEN + Hqc::PUBLIC_LEN + Rsa::PUBLIC_LEN;

/// The key you share, so others can encrypt files for you.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey(pub(crate) Vec<u8>);

impl PublicKey {
    /// Encode the key for saving or sending.
    pub fn to_bytes(&self) -> Vec<u8> {
        [PUBLIC_PREFIX.as_slice(), &self.0].concat()
    }

    /// Read a key written by [`PublicKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let key = bytes.strip_prefix(PUBLIC_PREFIX).ok_or(Error::InvalidKey)?;
        if key.len() != PUBLIC_LEN {
            return Err(Error::InvalidKey);
        }
        let key = Self(key.to_vec());
        // Using each part once confirms that all three are valid.
        let (ml_kem, hqc, rsa) = key.parts();
        MlKem::encapsulate(ml_kem)?;
        Hqc::encapsulate(hqc)?;
        Rsa::encapsulate(rsa)?;
        Ok(key)
    }

    /// A short code for checking, over a call for example, that a key is really someone's.
    ///
    /// Half comes from SHA-2 and half from SHA-3, so faking a match means beating both.
    pub fn fingerprint(&self) -> String {
        let (sha2, sha3) = (Sha512::digest(&self.0), Sha3_256::digest(&self.0));
        let bytes = [&sha2[..16], &sha3[..16]].concat();
        let groups = bytes
            .chunks(2)
            .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]));
        groups.collect::<Vec<_>>().join(" ")
    }

    pub(crate) fn parts(&self) -> (&[u8], &[u8], &[u8]) {
        let (ml_kem, rest) = self.0.split_at(MlKem::PUBLIC_LEN);
        let (hqc, rsa) = rest.split_at(Hqc::PUBLIC_LEN);
        (ml_kem, hqc, rsa)
    }
}

/// The key you keep private. It opens files encrypted with your [`PublicKey`].
pub struct SecretKey {
    pub(crate) ml_kem: MlKem,
    pub(crate) hqc: Hqc,
    pub(crate) rsa: Rsa,
    public: PublicKey,
}

impl SecretKey {
    /// Create a new random key.
    pub fn generate() -> Result<Self, Error> {
        Self::new(MlKem::generate()?, Hqc::generate()?, Rsa::generate()?)
    }

    fn new(ml_kem: MlKem, hqc: Hqc, rsa: Rsa) -> Result<Self, Error> {
        let public = [
            ml_kem.public_bytes()?,
            hqc.public_bytes()?,
            rsa.public_bytes()?,
        ]
        .concat();
        Ok(Self {
            ml_kem,
            hqc,
            rsa,
            public: PublicKey(public),
        })
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// Encode the key for saving, locked with a passphrase.
    pub fn to_protected_bytes(&self, passphrase: &str) -> Result<Vec<u8>, Error> {
        passphrase::lock_key(passphrase, &self.to_bytes()?)
    }

    /// Read a key written by [`SecretKey::to_protected_bytes`].
    pub fn from_protected_bytes(bytes: &[u8], passphrase: &str) -> Result<Self, Error> {
        Self::from_bytes(&passphrase::open_key(passphrase, bytes)?)
    }

    /// Whether these bytes need a passphrase to open.
    pub fn is_protected(bytes: &[u8]) -> bool {
        bytes.starts_with(passphrase::PREFIX)
    }

    /// Encode the key for saving. **The result is not encrypted.**
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (ml_kem, hqc) = (self.ml_kem.secret_bytes()?, self.hqc.secret_bytes()?);
        let rsa = self.rsa.secret_bytes()?;
        Ok(Zeroizing::new(
            [SECRET_PREFIX.as_slice(), &ml_kem, &hqc, &rsa].concat(),
        ))
    }

    /// Read a key written by [`SecretKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let key = bytes.strip_prefix(SECRET_PREFIX).ok_or(Error::InvalidKey)?;
        let (ml_kem, rest) = key.split_at_checked(64).ok_or(Error::InvalidKey)?;
        let (hqc, rsa) = rest.split_at_checked(32).ok_or(Error::InvalidKey)?;
        Self::new(
            MlKem::from_secret(ml_kem)?,
            Hqc::from_secret(hqc)?,
            Rsa::from_secret(rsa)?,
        )
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(hidden)")
    }
}

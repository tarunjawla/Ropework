//! Public and private keys (SPEC section 4).

use sha2::{Digest, Sha512};
use sha3::Sha3_256;
use zeroize::Zeroizing;

use crate::kem::{Hqc, Kem, MlKem, Ntru, Rsa, sanity};
use crate::sign::{self, SignKey};
use crate::{Error, passphrase};

/// A bare public key, as written by Ropework 0.4 and earlier.
pub(crate) const BARE_PREFIX: &[u8; 10] = b"ROPEWPUB\x00\x03";
/// A key card: a public key with a name and dates, signed by the key (see `card.rs`).
pub(crate) const CARD_PREFIX: &[u8; 10] = b"ROPEWPUB\x00\x04";
const SECRET_PREFIX: &[u8; 10] = b"ROPEWSEC\x00\x03";
pub(crate) const PUBLIC_LEN: usize =
    MlKem::PUBLIC_LEN + Hqc::PUBLIC_LEN + Rsa::PUBLIC_LEN + Ntru::PUBLIC_LEN + sign::PUBLIC_LEN;
const NTRU_SECRET_LEN: usize = 3059;

/// The key you share, so others can encrypt files for you and check your signature.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey(pub(crate) Vec<u8>);

impl PublicKey {
    /// Encode the key on its own, with no name or dates. To share a key, a
    /// [`Card`](crate::Card) is better.
    pub fn to_bytes(&self) -> Vec<u8> {
        [BARE_PREFIX.as_slice(), &self.0].concat()
    }

    /// Read a key written by [`PublicKey::to_bytes`], or the key from a
    /// [`Card`](crate::Card), after checking the card's signatures. This doesn't check
    /// whether the card has expired or been revoked: use [`Card::status`](crate::Card::status)
    /// for that.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.strip_prefix(BARE_PREFIX) {
            Some(key) if key.len() == PUBLIC_LEN => Self::check(key),
            _ => Ok(crate::Card::from_bytes(bytes)?.key().clone()),
        }
    }

    /// Check a key without its prefix.
    pub(crate) fn check(key: &[u8]) -> Result<Self, Error> {
        if key.len() != PUBLIC_LEN {
            return Err(Error::InvalidKey);
        }
        let key = Self(key.to_vec());
        let [ml_kem, hqc, rsa, ntru, _] = key.parts();
        // Refuse parts whose secret anyone could recover from a file (audit RW-AUDIT-05).
        let sound = sanity::ml_kem_is_sound(ml_kem)
            && sanity::hqc_is_sound(hqc)
            && sanity::rsa_is_sound(rsa)
            && sanity::ntru_is_sound(ntru);
        if !sound {
            return Err(Error::InvalidKey);
        }
        // Using each key-sharing part once confirms that all four can be used.
        MlKem::encapsulate(ml_kem)?;
        Hqc::encapsulate(hqc)?;
        Rsa::encapsulate(rsa)?;
        Ntru::encapsulate(ntru)?;
        Ok(key)
    }

    /// A short code for checking, over a call for example, that a key is really someone's.
    ///
    /// Half comes from SHA-2 and half from SHA-3, so faking a match means beating both.
    pub fn fingerprint(&self) -> String {
        let bytes = self.fingerprint_bytes();
        let groups = bytes
            .chunks(2)
            .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]));
        groups.collect::<Vec<_>>().join(" ")
    }

    /// The fingerprint as bytes: the first 16 bytes of SHA-512 of the key, then the first
    /// 16 of SHA3-256.
    pub fn fingerprint_bytes(&self) -> [u8; 32] {
        let (sha2, sha3) = (Sha512::digest(&self.0), Sha3_256::digest(&self.0));
        let mut out = [0; 32];
        out[..16].copy_from_slice(&sha2[..16]);
        out[16..].copy_from_slice(&sha3[..16]);
        out
    }

    /// The ML-KEM, HQC, RSA, NTRU Prime and signing parts.
    pub(crate) fn parts(&self) -> [&[u8]; 5] {
        let (ml_kem, rest) = self.0.split_at(MlKem::PUBLIC_LEN);
        let (hqc, rest) = rest.split_at(Hqc::PUBLIC_LEN);
        let (rsa, rest) = rest.split_at(Rsa::PUBLIC_LEN);
        let (ntru, sign) = rest.split_at(Ntru::PUBLIC_LEN);
        [ml_kem, hqc, rsa, ntru, sign]
    }
}

/// The key you keep private. It opens files sent to you, and signs files you send.
pub struct SecretKey {
    pub(crate) ml_kem: MlKem,
    pub(crate) hqc: Hqc,
    pub(crate) rsa: Rsa,
    pub(crate) ntru: Ntru,
    pub(crate) sign: SignKey,
    public: PublicKey,
}

impl SecretKey {
    /// Create a new random key.
    pub fn generate() -> Result<Self, Error> {
        Self::new(
            MlKem::generate()?,
            Hqc::generate()?,
            Rsa::generate()?,
            Ntru::generate()?,
            SignKey::generate()?,
        )
    }

    fn new(ml_kem: MlKem, hqc: Hqc, rsa: Rsa, ntru: Ntru, sign: SignKey) -> Result<Self, Error> {
        let public = [
            ml_kem.public_bytes()?,
            hqc.public_bytes()?,
            rsa.public_bytes()?,
            ntru.public_bytes()?,
            sign.public_bytes(),
        ]
        .concat();
        Ok(Self {
            ml_kem,
            hqc,
            rsa,
            ntru,
            sign,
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
        let (ntru, sign) = (self.ntru.secret_bytes()?, self.sign.secret_bytes());
        let rsa = self.rsa.secret_bytes()?;
        let parts = [SECRET_PREFIX.as_slice(), &ml_kem, &hqc, &ntru, &sign, &rsa];
        Ok(Zeroizing::new(parts.concat()))
    }

    /// Read a key written by [`SecretKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let key = bytes.strip_prefix(SECRET_PREFIX).ok_or(Error::InvalidKey)?;
        if key.len() < 64 + 32 + NTRU_SECRET_LEN + sign::SECRET_LEN {
            return Err(Error::InvalidKey);
        }
        let (ml_kem, rest) = key.split_at(64);
        let (hqc, rest) = rest.split_at(32);
        let (ntru, rest) = rest.split_at(NTRU_SECRET_LEN);
        let (sign, rsa) = rest.split_at(sign::SECRET_LEN);
        Self::new(
            MlKem::from_secret(ml_kem)?,
            Hqc::from_secret(hqc)?,
            Rsa::from_secret(rsa)?,
            Ntru::from_secret(ntru)?,
            SignKey::from_secret(sign)?,
        )
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(hidden)")
    }
}

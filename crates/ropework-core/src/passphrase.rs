//! Locks a private key with a passphrase (SPEC section 4).

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::Error;
use crate::block::{SEAL, lock, open};
use crate::kdf::{Keys, V3, derive, hmac_sha2, hmac_sha3};
use crate::kem::random;

pub(crate) const PREFIX: &[u8; 10] = b"ROPEWBOX\x00\x03";
const SALT: usize = 32;

/// Argon2id settings: 256 MiB of memory and 3 passes, so each guess is slow and costly.
const MEMORY_KIB: u32 = 256 * 1024;
const PASSES: u32 = 3;

/// Argon2 makes guessing slow. The two HMACs are backups: if Argon2 were broken, an attacker
/// would still have to guess the passphrase, only faster.
fn keys(passphrase: &str, salt: &[u8]) -> Result<Keys, Error> {
    let params = Params::new(MEMORY_KIB, PASSES, 1, Some(32)).map_err(|_| Error::InvalidKey)?;
    let mut slow = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, slow.as_mut_slice())
        .map_err(|_| Error::WrongPassphrase)?;
    let sha2 = hmac_sha2(salt, &[passphrase.as_bytes()]);
    let sha3 = hmac_sha3(salt, &[passphrase.as_bytes()]);
    Ok(derive(V3, &[&slow, &sha2, &sha3], &[PREFIX, salt]))
}

pub(crate) fn lock_key(passphrase: &str, key: &[u8]) -> Result<Vec<u8>, Error> {
    let salt = random::<SALT>()?;
    let mut data = Zeroizing::new(key.to_vec());
    let seal = lock(&keys(passphrase, salt.as_slice())?, 0, true, &mut data);
    Ok([PREFIX.as_slice(), salt.as_slice(), &data, &seal].concat())
}

pub(crate) fn open_key(passphrase: &str, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let rest = bytes.strip_prefix(PREFIX).ok_or(Error::InvalidKey)?;
    let (salt, rest) = rest.split_at_checked(SALT).ok_or(Error::InvalidKey)?;
    let split = rest.len().checked_sub(SEAL).ok_or(Error::InvalidKey)?;
    let (data, seal) = rest.split_at(split);
    let mut data = Zeroizing::new(data.to_vec());
    if !open(&keys(passphrase, salt)?, 0, true, &mut data, seal) {
        return Err(Error::WrongPassphrase);
    }
    Ok(data)
}

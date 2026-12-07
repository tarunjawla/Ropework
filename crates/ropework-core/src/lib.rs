//! Ropework: experimental file encryption designed to survive any one of its
//! algorithms breaking. See `SPEC.md` for the exact format.
//!
//! **Not proven and not audited. Do not protect real sensitive data with it.**
//!
//! ```
//! use ropework_core::{SecretKey, decrypt, encrypt};
//!
//! let ben = SecretKey::generate()?;
//! let locked = encrypt(&ben.public_key(), b"the contract")?;
//! assert_eq!(decrypt(&ben, &locked)?.as_slice(), b"the contract");
//! # Ok::<(), ropework_core::Error>(())
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod block;
mod card;
mod file;
mod kdf;
mod kem;
mod keys;
mod passphrase;
mod plugin;
mod sign;
#[cfg(test)]
mod timing;

pub use card::{Card, MAX_NAME, Reason, Revocation, Status, is_revocation, revoke};
pub use file::{
    FileInfo, Hold, MAX_RECIPIENTS, Opened, decrypt, decrypt_stream, decrypt_stream_any,
    decrypt_verified, decrypt_verified_any, encrypt, encrypt_stream, find_key, inspect,
};
pub use keys::{PublicKey, SecretKey};
pub use plugin::PluginLock;

/// Format name and version. Starts every file and is mixed into its keys.
pub(crate) const PREFIX: &[u8; 10] = b"ROPEWORK\x00\x04";
/// Files from Ropework 0.3, which can still be opened but are no longer written.
pub(crate) const PREFIX_V3: &[u8; 10] = b"ROPEWORK\x00\x03";

/// Everything that can go wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The operating system could not provide random numbers.
    Random,
    /// A key is damaged or is not a Ropework key.
    InvalidKey,
    /// The file could not be opened. Deliberately gives no further detail.
    DecryptionFailed,
    /// The file opened, but the expected sender didn't sign it.
    WrongSender,
    /// The passphrase is wrong, or the private key file is damaged.
    WrongPassphrase,
    /// A file must have between 1 and [`MAX_RECIPIENTS`] recipients.
    Recipients,
    /// Reading or writing data failed.
    Io(std::io::ErrorKind),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Random => "could not get random numbers from the operating system",
            Error::InvalidKey => "the key is damaged or is not a Ropework key",
            Error::DecryptionFailed => {
                "the file is damaged, altered, or locked for a different key"
            }
            Error::WrongSender => "the file wasn't signed by the expected sender",
            Error::WrongPassphrase => "wrong passphrase, or the private key file is damaged",
            Error::Recipients => "a file needs between 1 and 255 recipients",
            Error::Io(kind) => return write!(f, "could not read or write data: {kind}"),
        })
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        // A Ropework error passed through a reader or writer comes back as itself.
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Error>())
        {
            Some(inner) => *inner,
            None => Error::Io(error.kind()),
        }
    }
}

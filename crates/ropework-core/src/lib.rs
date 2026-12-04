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
mod file;
mod kdf;
mod kem;
mod keys;
mod passphrase;

pub use file::{decrypt, decrypt_stream, encrypt, encrypt_stream};
pub use keys::{PublicKey, SecretKey};

/// Format name and version. Starts every file and is mixed into every key.
pub(crate) const PREFIX: &[u8; 10] = b"ROPEWORK\x00\x01";

/// Everything that can go wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The operating system could not provide random numbers.
    Random,
    /// A key is damaged or is not a Ropework key.
    InvalidKey,
    /// The file could not be opened. Deliberately gives no further detail.
    DecryptionFailed,
    /// The passphrase is wrong, or the private key file is damaged.
    WrongPassphrase,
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
            Error::WrongPassphrase => "wrong passphrase, or the private key file is damaged",
            Error::Io(kind) => return write!(f, "could not read or write data: {kind}"),
        })
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Io(error.kind())
    }
}

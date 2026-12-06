//! Locks a private key with a key kept somewhere else: a cloud key service, a hardware
//! token or the system keychain (SPEC section 4.3).
//!
//! Ropework never talks to those itself. It makes a random 32-byte key, locks the private
//! key with it, and hands it to a plugin to wrap. The wrapped key is saved in the file, and
//! only the plugin can unwrap it again.

use zeroize::Zeroizing;

use crate::block::{SEAL, lock, open};
use crate::kdf::{PLUGIN, derive};
use crate::kem::{Secret, random};
use crate::{Error, SecretKey};

pub(crate) const PREFIX: &[u8; 10] = b"ROPEWPLG\x00\x01";
const MAX_NAME: usize = 32;
const MAX_ARGUMENT: usize = 4096;
const MAX_WRAPPED: usize = 65535;

/// How a private key file is locked by a plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginLock {
    /// The plugin's name: lowercase letters, digits and dashes. The `ropework` command
    /// runs a program called `ropework-plugin-NAME`.
    pub plugin: String,
    /// What the plugin needs to find its key, such as a key ID. Not secret.
    pub argument: String,
    /// The 32-byte key, as wrapped by the plugin.
    pub wrapped: Vec<u8>,
}

impl PluginLock {
    /// Read the lock from the start of a file written by [`SecretKey::to_plugin_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        read(bytes).map(|(lock, _)| lock)
    }

    fn header(&self) -> Result<Vec<u8>, Error> {
        check_name(&self.plugin)?;
        let argument_ok =
            self.argument.len() <= MAX_ARGUMENT && !self.argument.chars().any(char::is_control);
        if !argument_ok || self.wrapped.is_empty() || self.wrapped.len() > MAX_WRAPPED {
            return Err(Error::InvalidKey);
        }
        Ok([
            PREFIX.as_slice(),
            &[self.plugin.len() as u8],
            self.plugin.as_bytes(),
            &(self.argument.len() as u16).to_be_bytes(),
            self.argument.as_bytes(),
            &(self.wrapped.len() as u16).to_be_bytes(),
            &self.wrapped,
        ]
        .concat())
    }
}

/// Plugin names become part of a program name, so only a safe set of characters is used.
pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name.chars().all(allowed)
        && !name.starts_with('-');
    if ok { Ok(()) } else { Err(Error::InvalidKey) }
}

fn read(bytes: &[u8]) -> Result<(PluginLock, usize), Error> {
    let take = |rest: &mut &[u8], len: usize| -> Result<Vec<u8>, Error> {
        let (part, tail) = rest.split_at_checked(len).ok_or(Error::InvalidKey)?;
        *rest = tail;
        Ok(part.to_vec())
    };
    let mut rest = bytes.strip_prefix(PREFIX).ok_or(Error::InvalidKey)?;
    let name_len = take(&mut rest, 1)?[0];
    let plugin = take(&mut rest, usize::from(name_len))?;
    let len = take(&mut rest, 2)?;
    let argument = take(&mut rest, usize::from(u16::from_be_bytes([len[0], len[1]])))?;
    let len = take(&mut rest, 2)?;
    let wrapped = take(&mut rest, usize::from(u16::from_be_bytes([len[0], len[1]])))?;
    let lock = PluginLock {
        plugin: String::from_utf8(plugin).map_err(|_| Error::InvalidKey)?,
        argument: String::from_utf8(argument).map_err(|_| Error::InvalidKey)?,
        wrapped,
    };
    // Rejects anything that couldn't have been written.
    let header = lock.header()?;
    Ok((lock, header.len()))
}

impl SecretKey {
    /// Encode the key, locked with a new random key that `wrap` hands to a plugin.
    ///
    /// `wrap` gets the random key and returns it wrapped by the plugin.
    pub fn to_plugin_bytes<E: From<Error>>(
        &self,
        plugin: &str,
        argument: &str,
        wrap: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        check_name(plugin)?;
        let unlock: Secret = random()?;
        let lock_info = PluginLock {
            plugin: plugin.to_string(),
            argument: argument.to_string(),
            wrapped: wrap(&unlock)?,
        };
        let header = lock_info.header()?;
        let keys = derive(PLUGIN, &[&unlock], &[&header]);
        let mut data = self.to_bytes()?;
        let seal = lock(&keys, 0, true, &mut data);
        Ok([header.as_slice(), &data, &seal].concat())
    }

    /// Read a key written by [`SecretKey::to_plugin_bytes`]. `unwrap` gets the lock and
    /// returns the 32-byte key the plugin unwrapped.
    pub fn from_plugin_bytes<E: From<Error>>(
        bytes: &[u8],
        unwrap: impl FnOnce(&PluginLock) -> Result<Zeroizing<Vec<u8>>, E>,
    ) -> Result<Self, E> {
        let (lock_info, header_len) = read(bytes)?;
        let (header, rest) = bytes.split_at(header_len);
        let split = rest.len().checked_sub(SEAL).ok_or(Error::InvalidKey)?;
        let (data, seal) = rest.split_at(split);
        let unlock = unwrap(&lock_info)?;
        let unlock: Secret = Zeroizing::new(
            unlock
                .as_slice()
                .try_into()
                .map_err(|_| Error::WrongPassphrase)?,
        );
        let keys = derive(PLUGIN, &[&unlock], &[header]);
        let mut data = Zeroizing::new(data.to_vec());
        if !open(&keys, 0, true, &mut data, seal) {
            return Err(Error::WrongPassphrase.into());
        }
        Ok(Self::from_bytes(&data)?)
    }

    /// Whether these bytes are a private key locked by a plugin.
    pub fn is_plugin_locked(bytes: &[u8]) -> bool {
        bytes.starts_with(PREFIX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in for a key service: "wraps" by XOR with a fixed byte.
    fn wrap(key: &[u8; 32]) -> Result<Vec<u8>, Error> {
        Ok(key.iter().map(|b| b ^ 0x5a).collect())
    }

    fn unwrap(lock: &PluginLock) -> Result<Zeroizing<Vec<u8>>, Error> {
        assert_eq!(
            (lock.plugin.as_str(), lock.argument.as_str()),
            ("test", "key-1")
        );
        Ok(Zeroizing::new(
            lock.wrapped.iter().map(|b| b ^ 0x5a).collect(),
        ))
    }

    #[test]
    fn a_key_locked_by_a_plugin_opens_again() {
        let key = SecretKey::generate().unwrap();
        let bytes = key.to_plugin_bytes("test", "key-1", wrap).unwrap();
        assert!(SecretKey::is_plugin_locked(&bytes));
        assert!(!SecretKey::is_protected(&bytes));
        let lock = PluginLock::from_bytes(&bytes).unwrap();
        assert_eq!(lock.wrapped.len(), 32);
        let opened = SecretKey::from_plugin_bytes(&bytes, unwrap).unwrap();
        assert_eq!(opened.public_key(), key.public_key());
    }

    #[test]
    fn a_wrong_or_short_key_from_the_plugin_is_refused() {
        let key = SecretKey::generate().unwrap();
        let bytes = key.to_plugin_bytes("test", "key-1", wrap).unwrap();
        for answer in [vec![0; 32], vec![1; 31], vec![]] {
            let result = SecretKey::from_plugin_bytes(&bytes, |_| {
                Ok::<_, Error>(Zeroizing::new(answer.clone()))
            });
            assert_eq!(result.unwrap_err(), Error::WrongPassphrase);
        }
    }

    #[test]
    fn changing_the_plugin_details_or_the_data_is_noticed() {
        let key = SecretKey::generate().unwrap();
        let bytes = key.to_plugin_bytes("test", "key-1", wrap).unwrap();
        // The argument's last byte, a wrapped byte, a data byte and the seal's last byte.
        for at in [20, 30, 100, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            let result = SecretKey::from_plugin_bytes(&changed, |lock| {
                Ok::<_, Error>(Zeroizing::new(
                    lock.wrapped.iter().map(|b| b ^ 0x5a).collect(),
                ))
            });
            assert!(result.is_err(), "byte {at}");
        }
    }

    #[test]
    fn keys_match_the_vectors() {
        use crate::file::tests::{hex, pattern, vector4};
        let lock = PluginLock {
            plugin: "test".into(),
            argument: "key-1".into(),
            wrapped: pattern(32, 4),
        };
        let unlock: Secret = Zeroizing::new(pattern(32, 6).try_into().unwrap());
        let keys = derive(PLUGIN, &[&unlock], &[&lock.header().unwrap()]);
        let all = [&keys.aes, &keys.chacha, &keys.seal_sha2, &keys.seal_sha3];
        for (number, key) in (1..).zip(all) {
            assert_eq!(
                hex(key.as_slice()),
                vector4(&format!("plugin-key-{number}"))
            );
        }
    }

    #[test]
    fn plugin_names_are_restricted() {
        for bad in ["", "-x", "UPPER", "a/b", "../x", "a b", &"x".repeat(33)] {
            assert_eq!(check_name(bad), Err(Error::InvalidKey), "{bad:?}");
        }
        for good in ["aws-kms", "yubikey", "macos-keychain", "x1"] {
            assert_eq!(check_name(good), Ok(()));
        }
        let key = SecretKey::generate().unwrap();
        assert!(key.to_plugin_bytes("../evil", "", wrap).is_err());
    }
}

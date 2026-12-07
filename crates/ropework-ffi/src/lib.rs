//! A C interface to Ropework. The header is `bindings/c/ropework.h`, and
//! `bindings/python/ropework.py` uses it from Python.
//!
//! Every function returns 0 on success or an error code, and never unwinds into C: a panic
//! is caught and reported as `RW_ERR_PANIC`. Results are returned in [`RwBytes`], which the
//! caller must give back to [`rw_bytes_free`]; it wipes them before freeing.
//!
//! **Not proven and not audited. Do not protect real sensitive data with it.**

use std::ffi::{CStr, c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use ropework_core::{Card, Error, PublicKey, Reason, SecretKey, Status};
use zeroize::Zeroize;

/// Bytes allocated by Ropework. Free them with [`rw_bytes_free`].
#[repr(C)]
pub struct RwBytes {
    /// The bytes, or null if there are none.
    pub data: *mut u8,
    /// How many there are.
    pub len: usize,
}

impl RwBytes {
    fn from_vec(mut bytes: Vec<u8>) -> Self {
        // `into_boxed_slice` moves the bytes to a smaller allocation when there is spare
        // capacity, and frees the old one without wiping it. The bytes are often secret, so
        // copy them to an exact-size buffer and wipe the original instead.
        let boxed: Box<[u8]> = if bytes.len() == bytes.capacity() {
            bytes.into_boxed_slice()
        } else {
            let exact = Box::from(bytes.as_slice());
            bytes.zeroize();
            exact
        };
        let len = boxed.len();
        Self {
            data: Box::into_raw(boxed).cast(),
            len,
        }
    }
}

pub const RW_OK: c_int = 0;
pub const RW_ERR_RANDOM: c_int = 1;
pub const RW_ERR_INVALID_KEY: c_int = 2;
pub const RW_ERR_DECRYPTION_FAILED: c_int = 3;
pub const RW_ERR_WRONG_SENDER: c_int = 4;
pub const RW_ERR_WRONG_PASSPHRASE: c_int = 5;
pub const RW_ERR_RECIPIENTS: c_int = 6;
pub const RW_ERR_IO: c_int = 7;
pub const RW_ERR_EXPIRED: c_int = 8;
pub const RW_ERR_REVOKED: c_int = 9;
/// A null pointer where one isn't allowed, or text that isn't UTF-8.
pub const RW_ERR_ARGUMENT: c_int = 20;
/// A bug in Ropework. Please report it.
pub const RW_ERR_PANIC: c_int = 21;

fn code(error: Error) -> c_int {
    match error {
        Error::Random => RW_ERR_RANDOM,
        Error::InvalidKey => RW_ERR_INVALID_KEY,
        Error::DecryptionFailed => RW_ERR_DECRYPTION_FAILED,
        Error::WrongSender => RW_ERR_WRONG_SENDER,
        Error::WrongPassphrase => RW_ERR_WRONG_PASSPHRASE,
        Error::Recipients => RW_ERR_RECIPIENTS,
        Error::Io(_) => RW_ERR_IO,
    }
}

/// Runs `body`, turning errors and panics into codes.
fn guard(body: impl FnOnce() -> Result<(), c_int>) -> c_int {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => RW_OK,
        Ok(Err(code)) => code,
        Err(_) => RW_ERR_PANIC,
    }
}

/// # Safety
/// `data` must point to `len` readable bytes, or be null with `len` 0.
unsafe fn slice<'a>(data: *const u8, len: usize) -> Result<&'a [u8], c_int> {
    match (data.is_null(), len) {
        (true, 0) => Ok(&[]),
        (true, _) => Err(RW_ERR_ARGUMENT),
        // SAFETY: the caller promises `len` readable bytes at `data`.
        (false, _) => Ok(unsafe { std::slice::from_raw_parts(data, len) }),
    }
}

/// # Safety
/// `text` must be null or a NUL-terminated string.
unsafe fn text<'a>(text: *const c_char) -> Result<Option<&'a str>, c_int> {
    if text.is_null() {
        return Ok(None);
    }
    // SAFETY: the caller promises a NUL-terminated string.
    let text = unsafe { CStr::from_ptr(text) };
    text.to_str().map(Some).map_err(|_| RW_ERR_ARGUMENT)
}

/// # Safety
/// `out` must be null or point to writable memory for an `RwBytes`.
unsafe fn put(out: *mut RwBytes, bytes: Vec<u8>) -> Result<(), c_int> {
    if out.is_null() {
        return Err(RW_ERR_ARGUMENT);
    }
    // SAFETY: checked for null; the caller promises it is writable.
    unsafe { out.write(RwBytes::from_vec(bytes)) };
    Ok(())
}

/// Wipe and free bytes returned by Ropework. Does nothing for null.
///
/// # Safety
/// `bytes` must have come from Ropework and not been freed already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_bytes_free(bytes: RwBytes) {
    if bytes.data.is_null() {
        return;
    }
    // SAFETY: made by `RwBytes::from_vec` from a boxed slice of this length.
    let mut boxed = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(bytes.data, bytes.len)) };
    boxed.zeroize();
}

/// The version, such as "0.5.0". The string is static.
#[unsafe(no_mangle)]
pub extern "C" fn rw_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// A description of an error code. The string is static.
#[unsafe(no_mangle)]
pub extern "C" fn rw_error_message(code: c_int) -> *const c_char {
    let message: &'static str = match code {
        RW_OK => "no error\0",
        RW_ERR_RANDOM => "could not get random numbers from the operating system\0",
        RW_ERR_INVALID_KEY => "the key is damaged or is not a Ropework key\0",
        RW_ERR_DECRYPTION_FAILED => "the file is damaged, altered, or locked for a different key\0",
        RW_ERR_WRONG_SENDER => "the file wasn't signed by the expected sender\0",
        RW_ERR_WRONG_PASSPHRASE => "wrong passphrase, or the private key file is damaged\0",
        RW_ERR_RECIPIENTS => "a file needs between 1 and 255 recipients\0",
        RW_ERR_IO => "could not read or write data\0",
        RW_ERR_EXPIRED => "a recipient's key card has expired\0",
        RW_ERR_REVOKED => "a recipient's key card has been revoked\0",
        RW_ERR_ARGUMENT => "a required pointer was null, or text wasn't UTF-8\0",
        RW_ERR_PANIC => "internal error in Ropework\0",
        _ => "unknown error code\0",
    };
    message.as_ptr().cast()
}

/// Create a key pair. `secret_out` gets the private key, **not protected**: lock it with
/// [`rw_lock_secret`] before saving it. `card_out` gets the public key card to share.
/// `now` and `expires` are seconds since 1970; `expires` 0 means never.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-8 string; the outputs must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_generate(
    name: *const c_char,
    now: u64,
    expires: u64,
    secret_out: *mut RwBytes,
    card_out: *mut RwBytes,
) -> c_int {
    guard(|| {
        // SAFETY: passed on from this function's contract.
        let name = unsafe { text(name) }?.ok_or(RW_ERR_ARGUMENT)?;
        let key = SecretKey::generate().map_err(code)?;
        let card = Card::new(&key, name, now, (expires != 0).then_some(expires)).map_err(code)?;
        let secret = key.to_bytes().map_err(code)?;
        // SAFETY: passed on from this function's contract.
        unsafe {
            put(secret_out, secret.to_vec())?;
            put(card_out, card.to_bytes())
        }
    })
}

/// Lock a private key with a passphrase, for saving.
///
/// # Safety
/// `secret` must point to `secret_len` bytes; `passphrase` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_lock_secret(
    secret: *const u8,
    secret_len: usize,
    passphrase: *const c_char,
    out: *mut RwBytes,
) -> c_int {
    guard(|| {
        // SAFETY: passed on from this function's contract.
        let (secret, passphrase) = unsafe { (slice(secret, secret_len)?, text(passphrase)?) };
        let passphrase = passphrase.ok_or(RW_ERR_ARGUMENT)?;
        let key = SecretKey::from_bytes(secret).map_err(code)?;
        let locked = key.to_protected_bytes(passphrase).map_err(code)?;
        // SAFETY: passed on from this function's contract.
        unsafe { put(out, locked) }
    })
}

/// Read a private key file, unlocking it with `passphrase` if it has one (pass null for a
/// key without one). `out` gets the key unprotected, for the other functions.
///
/// # Safety
/// `file` must point to `file_len` bytes; `passphrase` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_open_secret(
    file: *const u8,
    file_len: usize,
    passphrase: *const c_char,
    out: *mut RwBytes,
) -> c_int {
    guard(|| {
        // SAFETY: passed on from this function's contract.
        let (file, passphrase) = unsafe { (slice(file, file_len)?, text(passphrase)?) };
        let key = match (SecretKey::is_protected(file), passphrase) {
            (true, Some(passphrase)) => SecretKey::from_protected_bytes(file, passphrase),
            (true, None) => Err(Error::WrongPassphrase),
            (false, _) => SecretKey::from_bytes(file),
        }
        .map_err(code)?;
        let bytes = key.to_bytes().map_err(code)?;
        // SAFETY: passed on from this function's contract.
        unsafe { put(out, bytes.to_vec()) }
    })
}

/// Encrypt `data` for `count` recipients, each a key card (or a bare public key). Cards
/// that have expired or been revoked at `now` (seconds since 1970) are refused. Give a
/// `sender` private key (from [`rw_open_secret`]) to sign the file, or null.
///
/// # Safety
/// `cards` and `card_lens` must point to `count` entries, each card to its length in bytes;
/// `sender` must be null or point to `sender_len` bytes; `data` to `data_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_encrypt(
    cards: *const *const u8,
    card_lens: *const usize,
    count: usize,
    sender: *const u8,
    sender_len: usize,
    data: *const u8,
    data_len: usize,
    now: u64,
    out: *mut RwBytes,
) -> c_int {
    guard(|| {
        if count == 0 || cards.is_null() || card_lens.is_null() {
            return Err(RW_ERR_RECIPIENTS);
        }
        // SAFETY: the caller promises `count` entries in each array.
        let (cards, lens) = unsafe {
            (
                std::slice::from_raw_parts(cards, count),
                std::slice::from_raw_parts(card_lens, count),
            )
        };
        let mut keys = Vec::with_capacity(count);
        for (&card, &len) in cards.iter().zip(lens) {
            // SAFETY: the caller promises each card has its length.
            let card = Card::from_bytes(unsafe { slice(card, len) }?).map_err(code)?;
            match card.status(now) {
                Status::Valid => keys.push(card.key().clone()),
                Status::Expired(_) => return Err(RW_ERR_EXPIRED),
                Status::Revoked(_) => return Err(RW_ERR_REVOKED),
            }
        }
        let keys: Vec<&PublicKey> = keys.iter().collect();
        let sender = match sender.is_null() {
            true => None,
            // SAFETY: passed on from this function's contract.
            false => {
                Some(SecretKey::from_bytes(unsafe { slice(sender, sender_len) }?).map_err(code)?)
            }
        };
        // SAFETY: passed on from this function's contract.
        let data = unsafe { slice(data, data_len) }?;
        let mut file = Vec::new();
        ropework_core::encrypt_stream(&keys, sender.as_ref(), data, &mut file).map_err(code)?;
        // SAFETY: passed on from this function's contract.
        unsafe { put(out, file) }
    })
}

/// Open a file with a private key (from [`rw_open_secret`]). Give the sender's card to
/// accept the file only if they signed it, or null. `is_signed`, if not null, is set to 1
/// if the file is signed: **that proves nothing unless a sender was given.**
///
/// This doesn't check whether the sender's card is revoked; see [`rw_card_status`].
///
/// # Safety
/// Each pointer must point to its length in bytes; `sender_card` may be null; `is_signed`
/// must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_decrypt(
    secret: *const u8,
    secret_len: usize,
    sender_card: *const u8,
    sender_len: usize,
    file: *const u8,
    file_len: usize,
    out: *mut RwBytes,
    is_signed: *mut c_int,
) -> c_int {
    guard(|| {
        // SAFETY: passed on from this function's contract.
        let (secret, file) = unsafe { (slice(secret, secret_len)?, slice(file, file_len)?) };
        let key = SecretKey::from_bytes(secret).map_err(code)?;
        let sender = match sender_card.is_null() {
            true => None,
            // SAFETY: passed on from this function's contract.
            false => Some(
                PublicKey::from_bytes(unsafe { slice(sender_card, sender_len) }?).map_err(code)?,
            ),
        };
        let mut opened = Vec::with_capacity(file.len());
        let result = ropework_core::decrypt_stream(&key, sender.as_ref(), file, &mut opened);
        let signed = match result {
            Ok(signed) => signed,
            Err(error) => {
                opened.zeroize();
                return Err(code(error));
            }
        };
        if !is_signed.is_null() {
            // SAFETY: checked for null; the caller promises it is writable.
            unsafe { is_signed.write(c_int::from(signed)) };
        }
        // SAFETY: passed on from this function's contract.
        unsafe { put(out, opened) }
    })
}

/// The fingerprint of a card or public key, as 16 groups of 4 hex digits separated by
/// spaces: 79 characters and a NUL. `out` must have room for 80 bytes.
///
/// # Safety
/// `card` must point to `card_len` bytes; `out` to 80 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_fingerprint(
    card: *const u8,
    card_len: usize,
    out: *mut c_char,
) -> c_int {
    guard(|| {
        if out.is_null() {
            return Err(RW_ERR_ARGUMENT);
        }
        // SAFETY: passed on from this function's contract.
        let key = PublicKey::from_bytes(unsafe { slice(card, card_len) }?).map_err(code)?;
        let text = key.fingerprint();
        debug_assert_eq!(text.len(), 79);
        // SAFETY: the caller promises 80 writable bytes; the fingerprint is 79 plus NUL.
        unsafe {
            ptr::copy_nonoverlapping(text.as_ptr(), out.cast::<u8>(), 79);
            out.add(79).write(0);
        }
        Ok(())
    })
}

/// Whether a card can be used at `now` (seconds since 1970). Sets `status` to 0 for valid,
/// 1 for expired and 2 for revoked; for revoked, `reason` to 1 for compromised, 2 for
/// replaced and 3 for retired (otherwise 0).
///
/// # Safety
/// `card` must point to `card_len` bytes; `status` and `reason` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rw_card_status(
    card: *const u8,
    card_len: usize,
    now: u64,
    status: *mut c_int,
    reason: *mut c_int,
) -> c_int {
    guard(|| {
        if status.is_null() || reason.is_null() {
            return Err(RW_ERR_ARGUMENT);
        }
        // SAFETY: passed on from this function's contract.
        let card = Card::from_bytes(unsafe { slice(card, card_len) }?).map_err(code)?;
        let (s, r) = match card.status(now) {
            Status::Valid => (0, 0),
            Status::Expired(_) => (1, 0),
            Status::Revoked(revocation) => (
                2,
                match revocation.reason {
                    Reason::Compromised => 1,
                    Reason::Replaced => 2,
                    Reason::Retired => 3,
                },
            ),
        };
        // SAFETY: checked for null; the caller promises they are writable.
        unsafe {
            status.write(s);
            reason.write(r);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(bytes: RwBytes) -> Vec<u8> {
        // SAFETY: from Ropework, freed once.
        let copy = unsafe { std::slice::from_raw_parts(bytes.data, bytes.len) }.to_vec();
        unsafe { rw_bytes_free(bytes) };
        copy
    }

    fn empty() -> RwBytes {
        RwBytes {
            data: ptr::null_mut(),
            len: 0,
        }
    }

    #[test]
    fn a_round_trip_through_the_c_interface() {
        let (mut secret, mut card) = (empty(), empty());
        let name = c"Ana";
        assert_eq!(
            unsafe { rw_generate(name.as_ptr(), 1_000, 0, &mut secret, &mut card) },
            RW_OK
        );
        let (secret, card) = (take(secret), take(card));

        let mut file = empty();
        let cards = [card.as_ptr()];
        let lens = [card.len()];
        let data = b"hello from C";
        let result = unsafe {
            rw_encrypt(
                cards.as_ptr(),
                lens.as_ptr(),
                1,
                secret.as_ptr(),
                secret.len(),
                data.as_ptr(),
                data.len(),
                2_000,
                &mut file,
            )
        };
        assert_eq!(result, RW_OK);
        let file = take(file);

        let (mut opened, mut signed) = (empty(), 0);
        let result = unsafe {
            rw_decrypt(
                secret.as_ptr(),
                secret.len(),
                card.as_ptr(),
                card.len(),
                file.as_ptr(),
                file.len(),
                &mut opened,
                &mut signed,
            )
        };
        assert_eq!((result, signed), (RW_OK, 1));
        assert_eq!(take(opened), data);

        let mut fingerprint = [0 as c_char; 80];
        assert_eq!(
            unsafe { rw_fingerprint(card.as_ptr(), card.len(), fingerprint.as_mut_ptr()) },
            RW_OK
        );
        let text = unsafe { CStr::from_ptr(fingerprint.as_ptr()) }
            .to_str()
            .unwrap();
        assert_eq!(text, PublicKey::from_bytes(&card).unwrap().fingerprint());
    }

    #[test]
    fn errors_come_back_as_codes() {
        let mut out = empty();
        let junk = [1u8; 10];
        let lens = [junk.len()];
        let cards = [junk.as_ptr()];
        let result = unsafe {
            rw_encrypt(
                cards.as_ptr(),
                lens.as_ptr(),
                1,
                ptr::null(),
                0,
                ptr::null(),
                0,
                0,
                &mut out,
            )
        };
        assert_eq!(result, RW_ERR_INVALID_KEY);
        assert_eq!(
            unsafe {
                rw_encrypt(
                    ptr::null(),
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    0,
                    &mut out,
                )
            },
            RW_ERR_RECIPIENTS
        );
        assert_eq!(
            unsafe { rw_generate(ptr::null(), 0, 0, &mut out, &mut out) },
            RW_ERR_ARGUMENT
        );
        let message = unsafe { CStr::from_ptr(rw_error_message(RW_ERR_WRONG_SENDER)) };
        assert!(message.to_str().unwrap().contains("expected sender"));
    }
}

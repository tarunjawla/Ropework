"""Python binding for Ropework, experimental file encryption designed to survive any one of
its algorithms breaking. Uses the C library from `cargo build --release -p ropework-ffi`.

NOT PROVEN AND NOT AUDITED. Do not protect real sensitive data with it.

    import ropework
    secret, card = ropework.generate_key("Ana")
    locked = ropework.encrypt([card], b"the contract", sender=secret)
    data, signed = ropework.decrypt(secret, locked, sender=card)

The library is found through the ROPEWORK_LIBRARY environment variable, or in
target/release of this repository.
"""
import ctypes
import os
import sys
import time
from pathlib import Path

__all__ = [
    "RopeworkError", "generate_key", "lock_secret", "open_secret", "encrypt", "decrypt",
    "fingerprint", "card_status", "version",
]


class _Bytes(ctypes.Structure):
    _fields_ = [("data", ctypes.POINTER(ctypes.c_uint8)), ("len", ctypes.c_size_t)]


def _library_path():
    if "ROPEWORK_LIBRARY" in os.environ:
        return os.environ["ROPEWORK_LIBRARY"]
    name = {"win32": "ropework_ffi.dll", "darwin": "libropework_ffi.dylib"}.get(
        sys.platform, "libropework_ffi.so"
    )
    return str(Path(__file__).resolve().parents[2] / "target" / "release" / name)


_lib = ctypes.CDLL(_library_path())
_P = ctypes.POINTER
_u8p, _size, _int, _u64, _str = _P(ctypes.c_uint8), ctypes.c_size_t, ctypes.c_int, ctypes.c_uint64, ctypes.c_char_p
_signatures = {
    "rw_bytes_free": ([_Bytes], None),
    "rw_version": ([], _str),
    "rw_error_message": ([_int], _str),
    "rw_generate": ([_str, _u64, _u64, _P(_Bytes), _P(_Bytes)], _int),
    "rw_lock_secret": ([_u8p, _size, _str, _P(_Bytes)], _int),
    "rw_open_secret": ([_u8p, _size, _str, _P(_Bytes)], _int),
    "rw_encrypt": ([_P(_u8p), _P(_size), _size, _u8p, _size, _u8p, _size, _u64, _P(_Bytes)], _int),
    "rw_decrypt": ([_u8p, _size, _u8p, _size, _u8p, _size, _P(_Bytes), _P(_int)], _int),
    "rw_fingerprint": ([_u8p, _size, ctypes.c_char_p], _int),
    "rw_card_status": ([_u8p, _size, _u64, _P(_int), _P(_int)], _int),
}
for _name, (_args, _result) in _signatures.items():
    _function = getattr(_lib, _name)
    _function.argtypes, _function.restype = _args, _result


class RopeworkError(Exception):
    """A Ropework function failed. `code` is the RW_ERR_* number from ropework.h."""

    def __init__(self, code):
        self.code = code
        super().__init__(_lib.rw_error_message(code).decode())


def _check(code):
    if code != 0:
        raise RopeworkError(code)


def _buffer(data):
    """Bytes as a pointer and a length, or NULL for None."""
    if data is None:
        return None, 0
    data = bytes(data)
    # A ctypes array owns its copy, so it stays valid for the whole call.
    array = (ctypes.c_uint8 * len(data)).from_buffer_copy(data) if data else None
    return array, len(data)


def _take(result):
    """Copy bytes out of Ropework and free (and wipe) its copy."""
    try:
        return ctypes.string_at(result.data, result.len) if result.len else b""
    finally:
        _lib.rw_bytes_free(result)


def version():
    """The library version."""
    return _lib.rw_version().decode()


def generate_key(name, expires=None, now=None):
    """Create a key pair. Returns (secret, card): the private key, NOT PROTECTED (lock it
    with lock_secret before saving), and the public key card to share. `expires` is a time
    in seconds since 1970, or None for never."""
    secret, card = _Bytes(), _Bytes()
    now = int(time.time()) if now is None else now
    _check(_lib.rw_generate(name.encode(), now, expires or 0, ctypes.byref(secret), ctypes.byref(card)))
    return _take(secret), _take(card)


def lock_secret(secret, passphrase):
    """Lock a private key with a passphrase, for saving."""
    out = _Bytes()
    _check(_lib.rw_lock_secret(*_buffer(secret), passphrase.encode(), ctypes.byref(out)))
    return _take(out)


def open_secret(file, passphrase=None):
    """Read a private key file, unlocking it with `passphrase` if it has one."""
    out = _Bytes()
    phrase = passphrase.encode() if passphrase is not None else None
    _check(_lib.rw_open_secret(*_buffer(file), phrase, ctypes.byref(out)))
    return _take(out)


def encrypt(cards, data, sender=None, now=None):
    """Encrypt `data` for each key card in `cards`. Expired and revoked cards are refused.
    Give a `sender` private key to sign the file."""
    if not cards:
        raise RopeworkError(6)
    kept = [_buffer(card) for card in cards]
    pointers = (_u8p * len(kept))(*(ctypes.cast(array, _u8p) for array, _ in kept))
    lens = (_size * len(kept))(*(length for _, length in kept))
    out = _Bytes()
    now = int(time.time()) if now is None else now
    _check(_lib.rw_encrypt(pointers, lens, len(kept), *_buffer(sender), *_buffer(data), now, ctypes.byref(out)))
    return _take(out)


def decrypt(secret, file, sender=None):
    """Open a file. Returns (data, signed). With a `sender` card, the file must be signed by
    them; without one, `signed` proves nothing."""
    out, signed = _Bytes(), _int(0)
    _check(_lib.rw_decrypt(*_buffer(secret), *_buffer(sender), *_buffer(file), ctypes.byref(out), ctypes.byref(signed)))
    return _take(out), bool(signed.value)


def fingerprint(card):
    """The fingerprint of a card, to compare with its owner over another channel."""
    out = ctypes.create_string_buffer(80)
    _check(_lib.rw_fingerprint(*_buffer(card), out))
    return out.value.decode()


def card_status(card, now=None):
    """Returns "valid", "expired", or "revoked: compromised|replaced|retired"."""
    status, reason = _int(), _int()
    now = int(time.time()) if now is None else now
    _check(_lib.rw_card_status(*_buffer(card), now, ctypes.byref(status), ctypes.byref(reason)))
    if status.value == 2:
        return "revoked: " + {1: "compromised", 2: "replaced", 3: "retired"}[reason.value]
    return {0: "valid", 1: "expired"}[status.value]

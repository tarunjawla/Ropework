#!/usr/bin/env python3
"""Second implementation of SPEC.md sections 5 to 8, using Python and OpenSSL.

Builds files, keys and a signing summary from fixed inputs, and prints one line per
test vector. `vectors/format-3.txt` holds the expected values, and the Rust tests check
the same file, so the two implementations can't drift apart.

    python3 tools/check_spec.py                              # print the vectors
    python3 tools/check_spec.py --check vectors/format-3.txt # compare, exit 1 on a mismatch

The four KEMs and two signature schemes are replaced by fixed bytes here; they have their
own official test data (crates/ropework-core/tests/official_vectors.rs).
"""
import hashlib
import hmac
import shutil
import subprocess
import sys

OPENSSL = shutil.which("openssl", path="/opt/homebrew/opt/openssl@3/bin:/usr/local/opt/openssl@3/bin:/usr/bin")

PREFIX = b"ROPEWORK\x00\x03"
KDF_KEY = b"Ropework format 3 key derivation"
SIGN_LABEL = b"Ropework format 3 file signature"
BLOCK = 65536
PUBLIC_LEN = 13912


def pattern(length, start):
    return bytes((start + 7 * i + i // 256) % 256 for i in range(length))


def keystream(cipher, key, iv, length):
    if length == 0:
        return b""
    cmd = [OPENSSL, "enc", f"-{cipher}", "-K", key.hex(), "-iv", iv.hex(), "-nopad"]
    return subprocess.run(cmd, input=bytes(length), capture_output=True, check=True).stdout


def xor(*parts):
    out = parts[0]
    for part in parts[1:]:
        out = bytes(a ^ b for a, b in zip(out, part))
    return out


def mac(algorithm, key, data):
    return hmac.new(key, data, algorithm).digest()[:32]


# Fixed inputs, the same as in the Rust tests.
SECRETS = b"\x01" * 32 + b"\x02" * 32 + b"\x03" * 32 + b"\x04" * 32
RECIPIENT = pattern(PUBLIC_LEN, 1)
SENDER = pattern(PUBLIC_LEN, 7)
CIPHERTEXTS = pattern(1568, 2) + pattern(14421, 3) + pattern(384, 4) + pattern(1847, 6)


def header(signed):
    return PREFIX + bytes([signed]) + CIPHERTEXTS


def derive(head):
    """SPEC section 6."""
    message = lambda j: bytes([j]) + SECRETS + head + RECIPIENT  # noqa: E731
    return [xor(mac("sha512", KDF_KEY, message(j)), mac("sha3_256", KDF_KEY, message(j))) for j in (1, 2, 3, 4)]


def encrypt(data, signed=0):
    """SPEC section 7. Returns the whole file."""
    head = header(signed)
    k1, k2, k3, k4 = derive(head)
    out = head
    blocks = [data[i : i + BLOCK] for i in range(0, len(data), BLOCK)] or [b""]
    for i, m in enumerate(blocks):
        number = i.to_bytes(8, "big")
        a = keystream("aes-256-ctr", k1, number + bytes(8), len(m))
        b = keystream("chacha20", k2, bytes(4) + bytes(4) + number, len(m))  # counter, then nonce
        encrypted = xor(m, a, b) if m else b""
        x = number + bytes([i + 1 == len(blocks)]) + encrypted
        out += encrypted + mac("sha512", k3, x) + mac("sha3_256", k4, x)
    return out


def summary(message):
    """SPEC section 8: what both signature schemes sign."""
    x = header(1) + RECIPIENT + SENDER + message
    return SIGN_LABEL + hashlib.sha512(x).digest() + hashlib.sha3_512(x).digest()


def vectors():
    sha256 = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731
    out = {}
    for j, key in enumerate(derive(header(0)), start=1):
        out[f"key-{j}"] = key.hex()
    out["file-empty"] = sha256(encrypt(b""))
    out["file-one-byte"] = sha256(encrypt(pattern(1, 5)))
    out["file-one-block"] = sha256(encrypt(pattern(BLOCK, 5)))
    out["file-block-and-a-bit"] = sha256(encrypt(pattern(BLOCK + 1000, 5)))
    out["file-three-blocks"] = sha256(encrypt(pattern(2 * BLOCK + 7, 5)))
    out["file-signed-flag"] = sha256(encrypt(pattern(1000, 5), signed=1))
    out["summary"] = summary(pattern(100, 8)).hex()
    return out


def read(path):
    expected = {}
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].split()
            if line:
                expected[line[0]] = line[1]
    return expected


def main():
    found = vectors()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        expected = read(sys.argv[2])
        wrong = [name for name in expected.keys() | found.keys() if expected.get(name) != found.get(name)]
        for name in sorted(wrong):
            print(f"MISMATCH {name}\n  expected {expected.get(name)}\n  found    {found.get(name)}")
        print(f"{len(found) - len(wrong)} of {len(found)} vectors match")
        return 1 if wrong else 0
    for name, value in found.items():
        print(f"{name:<22} {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

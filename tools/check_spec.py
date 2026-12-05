#!/usr/bin/env python3
"""Second implementation of SPEC.md sections 5 to 7, using Python and OpenSSL.

Builds a file from fixed inputs and prints its SHA-256. The Rust test
`matches_the_python_version` must produce the same value. The four KEMs are
replaced by fixed bytes here; they have their own official test data.
"""
import hashlib
import hmac
import shutil
import subprocess

OPENSSL = shutil.which("openssl", path="/opt/homebrew/opt/openssl@3/bin:/usr/local/opt/openssl@3/bin:/usr/bin")


def pattern(length, start):
    return bytes((start + 7 * i + i // 256) % 256 for i in range(length))


def keystream(cipher, key, iv, length):
    cmd = [OPENSSL, "enc", f"-{cipher}", "-K", key.hex(), "-iv", iv.hex(), "-nopad"]
    return subprocess.run(cmd, input=bytes(length), capture_output=True, check=True).stdout


def xor(*parts):
    return bytes(a ^ b for a, b in zip(parts[0], parts[1])) if len(parts) == 2 else xor(xor(*parts[:2]), *parts[2:])


def mac(algorithm, key, data):
    return hmac.new(key, data, algorithm).digest()[:32]


PREFIX = b"ROPEWORK\x00\x03"
BLOCK = 65536
s = b"\x01" * 32 + b"\x02" * 32 + b"\x03" * 32 + b"\x04" * 32
pk = pattern(13912, 1)
c = pattern(1568, 2) + pattern(14421, 3) + pattern(384, 4) + pattern(1847, 6)
data = pattern(BLOCK + 1000, 5)

header = PREFIX + b"\x00" + c  # 0: not signed
T = header + pk
LABEL = b"Ropework format 3 key derivation"
k1, k2, k3, k4 = (
    xor(mac("sha512", LABEL, bytes([j]) + s + T), mac("sha3_256", LABEL, bytes([j]) + s + T)) for j in (1, 2, 3, 4)
)

out = header
blocks = [data[i : i + BLOCK] for i in range(0, len(data), BLOCK)] or [b""]
for i, m in enumerate(blocks):
    number = i.to_bytes(8, "big")
    a = keystream("aes-256-ctr", k1, number + bytes(8), len(m))
    b = keystream("chacha20", k2, bytes(4) + bytes(4) + number, len(m))  # counter, then nonce
    encrypted = xor(m, a, b)
    x = number + bytes([i + 1 == len(blocks)]) + encrypted
    out += encrypted + mac("sha512", k3, x) + mac("sha3_256", k4, x)

print(hashlib.sha256(out).hexdigest())

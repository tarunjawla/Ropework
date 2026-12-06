#!/usr/bin/env python3
"""Second implementation of SPEC.md sections 4 to 8, using Python and OpenSSL.

Builds files, keys and signing summaries from fixed inputs, for format 4 and for format 3
(which Ropework still opens), and prints one line per test vector. `vectors/format-4.txt`
and `vectors/format-3.txt` hold the expected values, and the Rust tests check the same
files, so the two implementations can't drift apart.

    python3 tools/check_spec.py 4                     # print the format 4 vectors
    python3 tools/check_spec.py --check vectors/*.txt # compare, exit 1 on a mismatch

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
PREFIX_4 = b"ROPEWORK\x00\x04"
WRAP_KEY = b"Ropework format 4: wrap file key"
DATA_KEY = b"Ropework format 4: file data key"
SIGN_LABEL_4 = b"Ropework format 4 file signature"
CARD_PREFIX = b"ROPEWPUB\x00\x04"
CARD_LABEL = b"Ropework key card self-signature"
REVOCATION_PREFIX = b"ROPEWREV\x00\x01"
REVOCATION_LABEL = b"Ropework key revocation by owner"
PLUGIN_PREFIX = b"ROPEWPLG\x00\x01"
PLUGIN_KEY = b"Ropework key locked by a plugin."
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


def kdf(label, secrets, transcript):
    """SPEC section 6: four 32-byte keys, each from both hash families."""
    message = lambda j: bytes([j]) + secrets + transcript  # noqa: E731
    return [xor(mac("sha512", label, message(j)), mac("sha3_256", label, message(j))) for j in (1, 2, 3, 4)]


def derive(head):
    """Format 3, SPEC appendix A."""
    return kdf(KDF_KEY, SECRETS, head + RECIPIENT)


def seal_blocks(keys, data):
    """SPEC section 7: encrypt and seal data in blocks. Returns the blocks and seals."""
    k1, k2, k3, k4 = keys
    out = b""
    blocks = [data[i : i + BLOCK] for i in range(0, len(data), BLOCK)] or [b""]
    for i, m in enumerate(blocks):
        number = i.to_bytes(8, "big")
        a = keystream("aes-256-ctr", k1, number + bytes(8), len(m))
        b = keystream("chacha20", k2, bytes(4) + bytes(4) + number, len(m))  # counter, then nonce
        encrypted = xor(m, a, b) if m else b""
        x = number + bytes([i + 1 == len(blocks)]) + encrypted
        out += encrypted + mac("sha512", k3, x) + mac("sha3_256", k4, x)
    return out


def encrypt(data, signed=0):
    """Format 3. Returns the whole file."""
    head = header(signed)
    return head + seal_blocks(derive(head), data)


# Format 4: a random file key, shared with each recipient in a stanza.
FILE_KEY = pattern(32, 9)
RECIPIENTS = [
    # (KEM secrets, KEM ciphertexts, public key)
    (SECRETS, CIPHERTEXTS, RECIPIENT),
    (
        b"\x05" * 32 + b"\x06" * 32 + b"\x07" * 32 + b"\x08" * 32,
        pattern(1568, 12) + pattern(14421, 13) + pattern(384, 14) + pattern(1847, 16),
        pattern(PUBLIC_LEN, 11),
    ),
]


def wrap_keys(which):
    secrets, ciphertexts, public = RECIPIENTS[which]
    return kdf(WRAP_KEY, secrets, PREFIX_4 + ciphertexts + public)


def stanza(which):
    """SPEC section 5: the ciphertexts, the file key XORed with w1, and its seal."""
    w1, _, w3, w4 = wrap_keys(which)
    wrapped = xor(FILE_KEY, w1)
    x = bytes(8) + b"\x01" + wrapped
    return RECIPIENTS[which][1] + wrapped + mac("sha512", w3, x) + mac("sha3_256", w4, x)


def header_4(signed, recipients=1):
    return PREFIX_4 + bytes([signed, recipients]) + b"".join(stanza(i) for i in range(recipients))


def encrypt_4(data, signed=0, recipients=1):
    head = header_4(signed, recipients)
    return head + seal_blocks(kdf(DATA_KEY, FILE_KEY, head), data)


def summary(message):
    """SPEC section 8: what both signature schemes sign."""
    x = header(1) + RECIPIENT + SENDER + message
    return SIGN_LABEL + hashlib.sha512(x).digest() + hashlib.sha3_512(x).digest()


def summary_4(message):
    x = header_4(1) + SENDER + message
    return SIGN_LABEL_4 + hashlib.sha512(x).digest() + hashlib.sha3_512(x).digest()


def signed(label, x):
    """What both signature schemes sign, for any label (SPEC sections 4.2 and 8)."""
    return label + hashlib.sha512(x).digest() + hashlib.sha3_512(x).digest()


def card_summary():
    """SPEC section 4.2: a card for "Ana", made at 1000, with no expiry."""
    u64 = lambda n: n.to_bytes(8, "big")  # noqa: E731
    card = CARD_PREFIX + bytes([3]) + b"Ana" + u64(1000) + u64(0) + pattern(PUBLIC_LEN, 1)
    return signed(CARD_LABEL, card)


def revocation_summary():
    """SPEC section 4.2: replaced at 1500, by the key with fingerprint pattern(32, 3)."""
    statement = REVOCATION_PREFIX + (1500).to_bytes(8, "big") + bytes([2]) + pattern(32, 3)
    return signed(REVOCATION_LABEL, pattern(PUBLIC_LEN, 1) + statement)


def plugin_keys():
    """SPEC section 4.3: plugin "test", argument "key-1", wrapped key pattern(32, 4)."""
    head = PLUGIN_PREFIX + bytes([4]) + b"test" + (5).to_bytes(2, "big") + b"key-1"
    head += (32).to_bytes(2, "big") + pattern(32, 4)
    return kdf(PLUGIN_KEY, pattern(32, 6), head)


def vectors_4():
    sha256 = lambda data: hashlib.sha256(data).hexdigest()  # noqa: E731
    out = {}
    for j, key in enumerate(wrap_keys(0), start=1):
        out[f"wrap-key-{j}"] = key.hex()
    out["wrapped-file-key"] = stanza(0)[len(CIPHERTEXTS) :].hex()
    for j, key in enumerate(kdf(DATA_KEY, FILE_KEY, header_4(0)), start=1):
        out[f"data-key-{j}"] = key.hex()
    out["file-empty"] = sha256(encrypt_4(b""))
    out["file-one-byte"] = sha256(encrypt_4(pattern(1, 5)))
    out["file-one-block"] = sha256(encrypt_4(pattern(BLOCK, 5)))
    out["file-block-and-a-bit"] = sha256(encrypt_4(pattern(BLOCK + 1000, 5)))
    out["file-three-blocks"] = sha256(encrypt_4(pattern(2 * BLOCK + 7, 5)))
    out["file-signed-flag"] = sha256(encrypt_4(pattern(1000, 5), signed=1))
    out["file-two-recipients"] = sha256(encrypt_4(pattern(1000, 5), recipients=2))
    out["summary"] = summary_4(pattern(100, 8)).hex()
    out["card-summary"] = card_summary().hex()
    out["revocation-summary"] = revocation_summary().hex()
    for j, key in enumerate(plugin_keys(), start=1):
        out[f"plugin-key-{j}"] = key.hex()
    return out


def vectors_3():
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


VERSIONS = {"3": vectors_3, "4": vectors_4}


def check(path):
    """Compare one vector file, named format-N.txt, with what this version computes."""
    version = path.rsplit("format-", 1)[-1].split(".")[0]
    found = VERSIONS[version]()
    expected = read(path)
    wrong = [name for name in expected.keys() | found.keys() if expected.get(name) != found.get(name)]
    for name in sorted(wrong):
        print(f"MISMATCH {name}\n  expected {expected.get(name)}\n  found    {found.get(name)}")
    print(f"{path}: {len(found) - len(wrong)} of {len(found)} vectors match")
    return not wrong


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--check":
        results = [check(path) for path in sys.argv[2:]]
        return 0 if all(results) else 1
    version = sys.argv[1] if len(sys.argv) == 2 else "4"
    for name, value in VERSIONS[version]().items():
        print(f"{name:<22} {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

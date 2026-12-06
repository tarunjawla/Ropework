# Ropework file format, version 3 (draft)

Status: experimental. Not audited, and may change without notice. The security argument is
in [docs/proof.md](docs/proof.md). Do not use it to protect real sensitive data.

Goal: a file stays confidential and tamper-evident, and its sender can be checked, if any
**one** of ML-KEM, HQC, RSA, NTRU Prime, AES, ChaCha20, ML-DSA, SLH-DSA, SHA-2 or SHA-3 is
completely broken.

Version 1 was the format of Ropework 0.1 and 0.2. It had three KEMs, no signatures, and
a single point of failure once RSA is broken. Version 2 was skipped, because 0.2 used that
number for protected private keys. This version can't open version 1 files.

## 1. Notation

- `a || b` joins bytes. `a ^ b` is XOR. `x[..32]` is the first 32 bytes.
- `u8(n)` and `u64(n)` are fixed-width big-endian integers.
- All lengths are in bytes. Every field has a fixed length unless stated.

## 2. Algorithms

| Job | Algorithm | Hash used inside | Public key | Ciphertext or signature |
|---|---|---|---:|---:|
| KEM 1 | ML-KEM-1024 (FIPS 203) | SHA-3 | 1568 | 1568 |
| KEM 2 | HQC-5, reference commit `161cd4f` (2026-02-10) | SHA-3 | 7237 | 14421 |
| KEM 3 | RSA-3072, e = 65537, OAEP with SHA-512 and MGF1-SHA-512, no label | SHA-2 | 384 | 384 |
| KEM 4 | Streamlined NTRU Prime, sntrup1277 | SHA-2 | 2067 | 1847 |
| Signature 1 | ML-DSA-87 (FIPS 204), deterministic, empty context | SHA-3 | 2592 | 4627 |
| Signature 2 | SLH-DSA-SHA2-256s (FIPS 205), deterministic, empty context | SHA-2 | 64 | 29792 |

Every KEM produces a 32-byte secret. Data uses AES-256 in counter mode, ChaCha20
(RFC 8439), HMAC-SHA-512 and HMAC-SHA3-256. The HQC standard is not final. If it changes,
the version number in section 3 must change too.

Each KEM and signature uses only one hash family. NTRU Prime and RSA cover for ML-KEM and
HQC if SHA-3 fails, and the other way around if SHA-2 fails.

## 3. Constants

```
PREFIX     = "ROPEWORK" || 0x00 0x03        (10 bytes: name, then version 3)
KDF_KEY    = "Ropework format 3 key derivation"   (32 bytes of ASCII)
SIGN_LABEL = "Ropework format 3 file signature"   (32 bytes of ASCII)
BLOCK      = 65536
SEAL       = 64
SIGNATURE  = 34419
```

Every HMAC key in this format is exactly 32 bytes. See docs/proof.md, section 2.

## 4. Keys

The public key is 13912 bytes:

```
pk = pk1 || pk2 || pk3 || pk4 || v1 || v2
```

These are the four KEM public keys in the order of section 2, then the two signature
public keys. `pk3` is the RSA modulus, big-endian, with its top bit set. The public key
file is `"ROPEWPUB" || 0x00 0x03 || pk`.

The fingerprint of a public key is `SHA-512(pk)[..16] || SHA3-256(pk)[..16]`, shown as
16 groups of 4 hexadecimal characters.

The unprotected private key file is

```
"ROPEWSEC" || 0x00 0x03 || ML-KEM seed (64) || HQC seed (32) || NTRU Prime key (3059)
          || ML-DSA seed (32) || SLH-DSA key (128) || RSA key
```

The RSA key is PKCS#8 DER and runs to the end of the file. The NTRU Prime key is the full
secret key, not a seed, because the library expands seeds with ChaCha20.

### Passphrase protection

A protected private key file encrypts the whole unprotected file, `K`:

```
P     = "ROPEWBOX" || 0x00 0x03
salt  = 32 random bytes
p1    = Argon2id(passphrase, salt), version 0x13, 256 MiB, 3 passes, 1 lane, 32 bytes
p2    = HMAC-SHA-512(key = salt, passphrase)[..32]
p3    = HMAC-SHA3-256(key = salt, passphrase)
```

Derive `k1` to `k4` as in section 6, with `s = p1 || p2 || p3` and `T = P || salt`. Then
encrypt and seal `K` as in section 7, as one block with `i = 0` and `last = 1`. `K` is not
split into blocks.

```
protected file = P || salt || C_0 || S_0
```

## 5. Sharing the key

The sender creates one 32-byte secret with each KEM: `(c1, s1)` to `(c4, s4)`. For RSA,
`s3` is 32 fresh random bytes and `c3` is its OAEP encryption.

```
signed = 1 if the file is signed (section 8), otherwise 0
s      = s1 || s2 || s3 || s4                         (128 bytes)
header = PREFIX || u8(signed) || c1 || c2 || c3 || c4  (18231 bytes)
T      = header || pk                                  (the recipient's public key)
```

## 6. Deriving the keys

For `j` = 1, 2, 3, 4:

```
k_j = HMAC-SHA-512(KDF_KEY, u8(j) || s || T)[..32] ^ HMAC-SHA3-256(KDF_KEY, u8(j) || s || T)
```

`k1` is for AES, `k2` for ChaCha20, `k3` for HMAC-SHA-512 and `k4` for HMAC-SHA3-256.

The secrets go in the message, not the HMAC key, so that every HMAC key has the same
32-byte length.

## 7. Encrypting the data

The data `D` is the file contents, followed by the signature block of section 8 if the
file is signed. Split `D` into blocks `M_0, M_1, ...` of `BLOCK` bytes. The last block
holds whatever remains, from 1 to `BLOCK` bytes. Empty data is one empty block. `last` is
1 for the final block and 0 otherwise.

```
A_i = AES-256-CTR keystream, key k1, initial counter block u64(i) || u64(0)
B_i = ChaCha20 keystream, key k2, nonce 0x00000000 || u64(i), counter 0
C_i = M_i ^ A_i ^ B_i
x_i = u64(i) || u8(last) || C_i
S_i = HMAC-SHA-512(k3, x_i)[..32] || HMAC-SHA3-256(k4, x_i)
```

The AES counter block is one 128-bit big-endian number. The keys are new for every
file, so a block number never repeats under the same key.

```
file = header || C_0 || S_0 || C_1 || S_1 || ...
```

## 8. Signing

To sign file contents `M`, the sender with public key `pk_A` computes

```
X       = header || pk || pk_A || M
summary = SIGN_LABEL || SHA-512(X) || SHA3-512(X)       (160 bytes)
sig     = ML-DSA-87.Sign(summary) || SLH-DSA.Sign(summary)
```

and encrypts `M || sig`. Both signatures use the pure (not pre-hash) mode with an empty
context string. `X` contains the header, so a signature is bound to this one file and
this one recipient. It also contains the sender's own public key.

To check the sender, the recipient takes the last `SIGNATURE` bytes of the decrypted data
as `sig`, rebuilds `summary` from the rest, and requires **both** signatures to verify.

## 9. Decrypting

1. Reject the file if it is shorter than `header` plus one seal, if `PREFIX` differs, or
   if `signed` is not 0 or 1.
2. Recover `s1` to `s4`. **No KEM may report failure.** ML-KEM, HQC and NTRU Prime return
   an unrelated secret for a bad ciphertext. If RSA-OAEP fails, use 32 fresh random bytes.
   A fixed fallback would let an attacker who has broken the other KEMs test RSA ciphertexts.
3. Derive the keys. A block is the last one if at most `BLOCK + SEAL` bytes remain.
4. Compute both halves of each seal and compare all 64 bytes in constant time **before**
   decrypting the block.
5. Reject an empty last block unless it is block 0.
6. If `signed` is 1, reject the file if the data is shorter than `SIGNATURE`.
7. Release no data until every block has passed. Blocks may be written to a temporary
   file as they pass. Delete that file if any later block fails.

Every rejection in steps 1 to 7 must return the same error. Then, if the recipient named
an expected sender, reject an unsigned file or one whose signatures don't both verify.
That error may differ, because the seals have already shown the file is intact.

## 10. Known limits

- Fatal pairs: AES with ChaCha20 (the file can be read), SHA-2 with SHA-3 (everything is
  lost), and ML-DSA or SHA-3 together with SLH-DSA or SHA-2 (the sender can be faked).
- ML-KEM and NTRU Prime are both lattice-based. A general advance against lattices could
  break both, leaving HQC and RSA.
- All secrets depend on the operating system's random number generator.
- A signed file can be shown to others as proof of who sent it. Ropework doesn't offer
  deniability.
- An unsigned file proves nothing about its sender. Anyone can encrypt to a public key.
- Someone who later steals the private key can open older files.
- A recipient can't tell if they have been sent the same signed file twice.
- File size is not hidden.
- A protected private key is only as strong as its passphrase.

## 11. Test vectors

[vectors/format-3.txt](vectors/format-3.txt) lists the inputs and expected outputs of
sections 5 to 8: the four derived keys, six whole files from 0 bytes to three blocks (one
with the signed marker), and a signing summary. The KEM ciphertexts, shared secrets and
public keys are fixed byte patterns, so the vectors test this format and not the KEMs; the
KEMs and signatures are checked against their own official test data.

Two independent implementations must reproduce every value: the Rust library
(`cargo test`) and [tools/check_spec.py](tools/check_spec.py), which uses Python and
OpenSSL:

    python3 tools/check_spec.py --check vectors/format-3.txt

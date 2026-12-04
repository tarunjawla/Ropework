# Ropework file format, version 1 (draft)

Status: experimental. Not proven, not audited, and may change without notice.
Do not use it to protect real sensitive data.

Goal: a file stays confidential and tamper-evident if any **one** of ML-KEM,
HQC, RSA, AES, ChaCha20, SHA-2 or SHA-3 is completely broken.

## 1. Notation

- `a || b` joins bytes. `a ^ b` is XOR. `x[..32]` is the first 32 bytes.
- `u8(n)` and `u64(n)` are fixed-width big-endian integers.
- All lengths are in bytes. Every field has a fixed length unless stated.

## 2. Algorithms

| Job | Algorithm | Public key | Ciphertext | Secret |
|---|---|---:|---:|---:|
| KEM 1 | ML-KEM-1024 (FIPS 203) | 1568 | 1568 | 32 |
| KEM 2 | HQC-5, reference commit `161cd4f` (2026-02-10) | 7237 | 14421 | 32 |
| KEM 3 | RSA-3072, e = 65537, OAEP with SHA-512 and MGF1-SHA-512, no label | 384 | 384 | 32 |

Data uses AES-256 in counter mode, ChaCha20 (RFC 8439), HMAC-SHA-512 and
HMAC-SHA3-256. The HQC standard is not final. If it changes, the version number
in section 3 must change too.

## 3. Constants

```
PREFIX     = "ROPEWORK" || 0x00 0x01        (10 bytes: name, then version 1)
BLOCK      = 65536
SEAL       = 64
```

## 4. Keys

The public key is 9189 bytes: `pk = pk1 || pk2 || pk3`, where `pk3` is the RSA
modulus, big-endian, with its top bit set. The public key file is
`"ROPEWPUB" || 0x00 0x01 || pk`.

The fingerprint of a public key is `SHA-512(pk)[..16] || SHA3-256(pk)[..16]`, shown as
16 groups of 4 hexadecimal characters.

The unprotected private key file is
`"ROPEWSEC" || 0x00 0x01 || ML-KEM seed (64) || HQC seed (32) || RSA key`,
where the RSA key is PKCS#8 DER and runs to the end of the file.

### Passphrase protection

A protected private key file encrypts the whole unprotected file, `K`:

```
P     = "ROPEWSEC" || 0x00 0x02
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

The sender creates one 32-byte secret with each KEM: `(c1, s1)`, `(c2, s2)`,
`(c3, s3)`. For RSA, `s3` is 32 fresh random bytes and `c3` is its OAEP encryption.

```
s      = s1 || s2 || s3                     (96 bytes)
header = PREFIX || c1 || c2 || c3           (16383 bytes)
T      = PREFIX || pk || c1 || c2 || c3
```

## 6. Deriving the keys

For `j` = 1, 2, 3, 4:

```
k_j = HMAC-SHA-512(key = s, u8(j) || T)[..32] ^ HMAC-SHA3-256(key = s, u8(j) || T)
```

`k1` is for AES, `k2` for ChaCha20, `k3` for HMAC-SHA-512 and `k4` for HMAC-SHA3-256.

## 7. Encrypting the data

Split the data into blocks `M_0, M_1, ...` of `BLOCK` bytes. The last block holds
whatever remains, from 1 to `BLOCK` bytes. Empty data is one empty block.
`last` is 1 for the final block and 0 otherwise.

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

## 8. Decrypting

1. Reject the file if it is shorter than `header` plus one seal, or if `PREFIX` differs.
2. Recover `s1`, `s2` and `s3`. **No KEM may report failure.** ML-KEM and HQC return an
   unrelated secret for a bad ciphertext. If RSA-OAEP fails, use 32 fresh random bytes.
   A fixed fallback would let an attacker who has broken the other KEMs test RSA ciphertexts.
3. Derive the keys. A block is the last one if at most `BLOCK + SEAL` bytes remain.
4. Compute both halves of each seal and compare all 64 bytes in constant time **before**
   decrypting the block.
5. Reject an empty last block unless it is block 0.
6. Release no data until every block has passed. Blocks may be written to a temporary
   file as they pass. Delete that file if any later block fails.

Every rejection must return the same error.

## 9. Known limits

- ML-KEM and HQC use SHA-3 internally, and RSA-OAEP uses SHA-2. If RSA is broken, for
  example by a quantum computer, then SHA-3 becomes a single point of failure.
- AES with ChaCha20, SHA-2 with SHA-3, and RSA with SHA-3 are the fatal pairs.
- All secrets depend on the operating system's random number generator.
- Anyone can encrypt to a public key. Version 1 does not prove who sent a file.
- Someone who later steals the private key can open older files.
- File size is not hidden.
- A protected private key is only as strong as its passphrase.

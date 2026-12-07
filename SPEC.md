# Ropework file format, version 4 (draft)

Status: experimental. Not audited, and may change without notice. The security argument is
in [docs/proof.md](docs/proof.md). Do not use it to protect real sensitive data.

Goal: a file stays confidential and tamper-evident, and its sender can be checked, if any
**one** of ML-KEM, HQC, RSA, NTRU Prime, AES, ChaCha20, ML-DSA, SLH-DSA, SHA-2 or SHA-3 is
completely broken.

Version 4 adds files for several recipients. Version 3, from Ropework 0.3, had one
recipient; it can still be opened, and appendix A describes it. Version 1 was the format
of Ropework 0.1 and 0.2, with three KEMs, no signatures, and a single point of failure once
RSA is broken; it can't be opened. Version 2 was skipped, because 0.2 used that number for
protected private keys. Private key files are unchanged since version 3 and keep that
number. Ropework 0.5 adds key cards (public keys with a name, dates and revocations,
section 4.2) and private keys locked by plugins (section 4.3).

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
| Signature 1 | ML-DSA-87 (FIPS 204), hedged, empty context | SHA-3 | 2592 | 4627 |
| Signature 2 | SLH-DSA-SHA2-256s (FIPS 205), hedged, empty context | SHA-2 | 64 | 29792 |

Both signatures are made in the hedged (randomized) variant, which mixes fresh randomness
into signing so a fault or side channel reveals less. Verifiers can't tell the difference,
and nothing else in the format depends on it. Every KEM produces a 32-byte secret. Data uses AES-256 in counter mode, ChaCha20
(RFC 8439), HMAC-SHA-512 and HMAC-SHA3-256. The HQC standard is not final. If it changes,
the version number in section 3 must change too.

Each KEM and signature uses only one hash family. NTRU Prime and RSA cover for ML-KEM and
HQC if SHA-3 fails, and the other way around if SHA-2 fails.

## 3. Constants

```
PREFIX     = "ROPEWORK" || 0x00 0x04        (10 bytes: name, then version 4)
WRAP_KEY   = "Ropework format 4: wrap file key"   (32 bytes of ASCII)
DATA_KEY   = "Ropework format 4: file data key"   (32 bytes of ASCII)
SIGN_LABEL = "Ropework format 4 file signature"   (32 bytes of ASCII)
BLOCK      = 65536
SEAL       = 64
STANZA     = 18316
SIGNATURE  = 34419
MAX        = 255                            (the most recipients one file can have)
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

A reader should refuse public keys whose parts are degenerate in a way that lets anyone,
not only the owner, recover a shared secret: Ropework refuses an ML-KEM `t` in which any
value appears more than 16 times among its 1024 coefficients, an HQC `s` with fewer than
n/4 or more than 3n/4 bits set, an RSA modulus that is even, prime (by Fermat's test
with base 2), a square, or divisible by a prime below 50 000, and an NTRU Prime `h` (decoded
with the specification's Decode) in which any value appears more than 13 times among its
1277 coefficients. A real key passes these
checks with overwhelming probability. They don't change the format.

The fingerprint of a public key is `SHA-512(pk)[..16] || SHA3-256(pk)[..16]`, shown as
16 groups of 4 hexadecimal characters.

The unprotected private key file is

```
"ROPEWSEC" || 0x00 0x03 || ML-KEM seed (64) || HQC seed (32) || NTRU Prime key (3059)
          || ML-DSA seed (32) || SLH-DSA key (128) || RSA key
```

The RSA key is PKCS#8 DER and runs to the end of the file. The NTRU Prime key is the full
secret key, not a seed, because the library expands seeds with ChaCha20.

### 4.1 Bare public keys

`"ROPEWPUB" || 0x00 0x03 || pk`: the public key alone, as written by Ropework 0.4 and
earlier. It is still read, everywhere a key card is.

### 4.2 Key cards and revocations

A key card is the public key with its owner's name and validity, signed by the key itself
with both signature schemes, as in section 8:

```
CARD_LABEL = "Ropework key card self-signature"   (32 bytes of ASCII)
body       = "ROPEWPUB" || 0x00 0x04 || u8(len(name)) || name
             || u64(created) || u64(expires) || pk
card       = body || Sign(CARD_LABEL || SHA-512(body) || SHA3-512(body))
```

`name` is UTF-8, at most 255 bytes, with no control characters (it is shown in terminals).
Times are seconds since 1970 in UTC. `expires = 0` means never; otherwise it must be later
than `created`. The signature is `SIGNATURE` bytes, made with the signing keys `v1` and `v2`
in `pk`; a reader checks it before using the card.

A revocation is a statement, signed by the key, that the key must no longer be used:

```
REVOCATION_LABEL = "Ropework key revocation by owner"   (32 bytes of ASCII)
statement = "ROPEWREV" || 0x00 0x01 || u64(time) || u8(reason) || successor (32)
revocation = statement || Sign(REVOCATION_LABEL || SHA-512(pk || statement)
                                                || SHA3-512(pk || statement))
```

Reasons: 1 compromised, 2 replaced, 3 retired. `successor` is the fingerprint of the new key
for reason 2, and 32 zero bytes otherwise. `pk` is in what is signed, so a revocation can't
be moved to another key.

A card file is a card, or a bare key (section 4.1), followed by up to 8 revocations. A
revocation can be made in advance, kept somewhere safe, and appended later. A reader checks
every signature and refuses the whole file if any is wrong.

A card's **status** at a time `t` is: *revoked*, if it has any revocation (the most serious
reason wins, compromised first, then the earliest); otherwise *expired* if `expires != 0`
and `t >= expires`; otherwise *valid*. Ropework refuses to encrypt to a card that isn't
valid, and refuses signatures from a card revoked as compromised. Expired cards and other
revocations still allow checking signatures, since files may have been signed earlier.
Decrypting never looks at cards: old files stay readable with the private key.

Renewing makes a new card for the same key with new dates. Rotating makes a new key, and
revokes the old one with reason 2 and the new key's fingerprint.

### 4.3 Private keys locked by a plugin

A plugin (docs/plugins.md) keeps a 32-byte key `U` elsewhere, such as in a cloud key
service or on a hardware token, and returns `W`, `U` wrapped by that service.

```
PLUGIN_KEY = "Ropework key locked by a plugin."   (32 bytes of ASCII)
H  = "ROPEWPLG" || 0x00 0x01 || u8(len(name)) || name || u16(len(arg)) || arg
     || u16(len(W)) || W
k1..k4 = KDF(PLUGIN_KEY, U, H)
locked file = H || C_0 || S_0
```

`name` is 1 to 32 bytes of `a-z`, `0-9` and `-`, not starting with `-`. `arg` is UTF-8 of
at most 4096 bytes with no control characters. `W` is 1 to 65535 bytes. `K`, the
unprotected file, is encrypted and sealed as one block, as in passphrase protection below.
Every byte of `H` is covered by the seal, so neither the plugin's name, its argument nor
`W` can be changed without the file being refused.

### Passphrase protection

A protected private key file encrypts the whole unprotected file, `K`:

```
P     = "ROPEWBOX" || 0x00 0x03
salt  = 32 random bytes
p1    = Argon2id(passphrase, salt), version 0x13, 256 MiB, 3 passes, 1 lane, 32 bytes
p2    = HMAC-SHA-512(key = salt, passphrase)[..32]
p3    = HMAC-SHA3-256(key = salt, passphrase)
```

Derive `k1` to `k4 = KDF(KDF_KEY_3, p1 || p2 || p3, P || salt)` with `KDF` from section 6
and `KDF_KEY_3` from appendix A. Then
encrypt and seal `K` as in section 7, as one block with `i = 0` and `last = 1`. `K` is not
split into blocks.

```
protected file = P || salt || C_0 || S_0
```

## 5. Sharing the key

The sender picks a file key `F` of 32 random bytes, and gives each recipient a copy in a
**stanza**. For a recipient with public key `pk`, create one 32-byte secret with each KEM:
`(c1, s1)` to `(c4, s4)`. For RSA, `s3` is 32 fresh random bytes and `c3` is its OAEP
encryption. Then, with `KDF` from section 6:

```
s              = s1 || s2 || s3 || s4                       (128 bytes)
c              = c1 || c2 || c3 || c4                       (18220 bytes)
w1, w2, w3, w4 = KDF(WRAP_KEY, s, PREFIX || c || pk)
W              = F ^ w1
V              = HMAC-SHA-512(w3, x)[..32] || HMAC-SHA3-256(w4, x),  x = u64(0) || u8(1) || W
stanza         = c || W || V                                (STANZA bytes)
```

`w2` is not used. `F` is padded with `w1` rather than encrypted with AES and ChaCha20:
anyone who learns `F` can make the data's seals, so if `F` depended on the ciphers,
breaking both would let an attacker change files, not only read them. `w1` stays secret
while all four KEMs or either hash family stand.

With `n` recipients, from 1 to `MAX`:

```
signed = 1 if the file is signed (section 8), otherwise 0
header = PREFIX || u8(signed) || u8(n) || stanza_1 || ... || stanza_n
```

Recipients may appear in any order. Nothing in the header says who they are.

## 6. Deriving the keys

`KDF(label, s, T)` gives four 32-byte keys. For `j` = 1, 2, 3, 4:

```
k_j = HMAC-SHA-512(label, u8(j) || s || T)[..32] ^ HMAC-SHA3-256(label, u8(j) || s || T)
```

The secrets go in the message, not the HMAC key, so that every HMAC key has the same
32-byte length. Each purpose has its own label, so keys made for one purpose never equal
keys made for another.

The keys for the data are

```
k1, k2, k3, k4 = KDF(DATA_KEY, F, header)
```

`k1` is for AES, `k2` for ChaCha20, `k3` for HMAC-SHA-512 and `k4` for HMAC-SHA3-256.
Because `T` is the whole header, removing, adding, changing or reordering any stanza
changes every key, and every seal then fails, for every recipient.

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
X       = header || pk_A || M
summary = SIGN_LABEL || SHA-512(X) || SHA3-512(X)       (160 bytes)
sig     = ML-DSA-87.Sign(summary) || SLH-DSA.Sign(summary)
```

and encrypts `M || sig`. Both signatures use the pure (not pre-hash) mode with an empty
context string. `X` contains the header, so a signature is bound to this one file and
these recipients: each stanza was made for one public key (section 5), and no stanza can
be added or removed without changing `X`. It also contains the sender's own public key.

To check the sender, a recipient takes the last `SIGNATURE` bytes of the decrypted data
as `sig`, rebuilds `summary` from the rest, and requires **both** signatures to verify.

Every recipient knows `F`, so any of them could make a different file with the same header
for the others. Only a signature shows that the contents are what the sender wrote.

## 9. Decrypting

1. Reject the file if `PREFIX` differs (but see appendix A), if `signed` is not 0 or 1, if
   `n` is 0, or if it is shorter than its header plus one seal.
2. For **every** stanza, recover `s1` to `s4`, derive `w1` to `w4`, and compare `V` in
   constant time. Use `F = W ^ w1` from the first stanza whose `V` matches; reject the
   file if none does. Every stanza is tried, so the time taken doesn't reveal which one
   matched. **No KEM may report failure.** ML-KEM, HQC and NTRU Prime return an unrelated
   secret for a bad ciphertext. If RSA-OAEP fails, use 32 fresh random bytes, chosen
   without branching on whether OAEP failed. A fixed fallback would let an attacker who
   has broken the other KEMs test RSA ciphertexts.
3. Derive the data keys. A block is the last one if at most `BLOCK + SEAL` bytes remain.
4. Compute both halves of each seal and compare all 64 bytes in constant time **before**
   decrypting the block.
5. Reject an empty last block unless it is block 0.
6. If `signed` is 1, reject the file if the data is shorter than `SIGNATURE`.
   If the reader requires a particular sender and `signed` is 0, reject the file before
   releasing any data. `signed` is authenticated only through the data keys, so check the
   first block's seal before acting on it: if the seal fails, the file is damaged (a signed
   file with `signed` changed to 0), not from another sender.
7. Release no data until every block has passed. Blocks may be written to a temporary
   file as they pass. Delete that file if any later block fails. If the data must be
   streamed, as to a pipe, the reader must be told to discard it on failure.

## 10. Known limits

- Fatal pairs: AES with ChaCha20 (the file can be read), SHA-2 with SHA-3 (everything is
  lost), and ML-DSA or SHA-3 together with SLH-DSA or SHA-2 (the sender can be faked).
- Every recipient of a file can read it, and could change it for the other recipients.
  Only a signature protects them from each other.
- Opening a file costs four decapsulations for each stanza, up to 255 of them.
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
- A key locked by a plugin is only as safe as that plugin and the service behind it, and is
  lost if the service loses its key.
- Revocation only works if the revoked card reaches the people who encrypt to the key.
  There is no key server: cards are passed around as files.
- A card with a shorter expiry date doesn't cancel an older card with a later one. To stop
  a key being used, revoke it.

## 11. Test vectors

[vectors/format-4.txt](vectors/format-4.txt) lists the inputs and expected outputs of
sections 4 to 8: the wrap keys and wrapped file key for one recipient, the data keys,
six whole files from 0 bytes to three blocks (one with the signed marker), a file for two
recipients, a signing summary, what a key card's and a revocation's signatures sign, and
the keys for a private key locked by a plugin. [vectors/format-3.txt](vectors/format-3.txt) does the
same for appendix A. The KEM ciphertexts, shared secrets, file key and public keys are
fixed byte patterns, so the vectors test this format and not the KEMs; the KEMs and
signatures are checked against their own official test data.

Two independent implementations must reproduce every value: the Rust library
(`cargo test`) and [tools/check_spec.py](tools/check_spec.py), which uses Python and
OpenSSL:

    python3 tools/check_spec.py --check vectors/format-4.txt vectors/format-3.txt

## Appendix A. Version 3

Ropework 0.3 wrote version 3 files, and later versions still open them. They have one
recipient and no file key: the KEM secrets protect the data directly.

```
PREFIX_3   = "ROPEWORK" || 0x00 0x03
KDF_KEY_3  = "Ropework format 3 key derivation"
SIGN_3     = "Ropework format 3 file signature"
header     = PREFIX_3 || u8(signed) || c1 || c2 || c3 || c4    (18231 bytes)
k1 .. k4   = KDF(KDF_KEY_3, s1 || s2 || s3 || s4, header || pk)
X          = header || pk || pk_A || M                          (for signatures, with SIGN_3)
```

The data is encrypted and sealed as in section 7, and checked as in section 9, steps 3 to
7. Passphrase-protected private keys (section 4) use `KDF_KEY_3`.

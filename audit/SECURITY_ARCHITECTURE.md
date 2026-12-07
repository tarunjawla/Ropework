# Ropework security architecture (as audited)

Audit of tag v0.5.0, branch `main`. This describes what the code does, traced from the
source. Where it differs from SPEC.md or `docs/proof.md`, the code is described and the
difference is noted. File and line references are to the audited tree.

## 1. Components

| Crate / path | Role | Trust boundary |
|---|---|---|
| `crates/ropework-core` | Format, KEMs, KDF, block cipher, signatures, cards, passphrase box, plugin lock | Library; every parser here sees attacker bytes |
| `crates/ropework-cli` | `ropework` command: keygen, encrypt, decrypt, inspect, sign/verify cards, rotate, revoke, plugins | Files, stdin/stdout, environment (`ROPEWORK_RECOVERY`), `PATH` (plugins) |
| `crates/ropework-ffi` | C ABI (`rw_*`), used by `bindings/python/ropework.py` | Raw pointers from C; returns heap buffers |
| `crates/ropework-lab` | "Failure lab": simulates broken primitives and a scripted attacker | Test tool, not shipped |
| `plugins/*` | Shell scripts `ropework-plugin-NAME` (macOS keychain, Secret Service, YubiKey, Vault, AWS KMS, GCP KMS) | Run as the user, found on `PATH` |
| `fuzz/` | 4 cargo-fuzz targets | Test tool |

## 2. Primitives and where they come from

| Purpose | Primitive | Crate (version) |
|---|---|---|
| KEM 1 | ML-KEM-1024 | `ml-kem` 0.3.4 |
| KEM 2 | HQC-256 | `hqc-kem` =0.1.0-rc.0 |
| KEM 3 | RSA-3072-OAEP (SHA-512/MGF1-SHA-512), random 32-byte secret | `aws-lc-rs` 1.19.0 / `aws-lc-sys` 0.47.0 |
| KEM 4 | sntrup1277 | `sntrup-kem` =0.1.0-rc.0, feature `force-scalar` |
| Signature 1 | ML-DSA-87, hedged, empty context | `ml-dsa` 0.1.2 |
| Signature 2 | SLH-DSA-SHA2-256s, hedged, empty context | `slh-dsa` 0.2.0 |
| Stream ciphers | AES-256-CTR (128-bit BE counter), ChaCha20 (IETF, 96-bit nonce) | `aes` 0.9.4 + `ctr` 0.10.1, `chacha20` 0.10.2 |
| MACs / KDF | HMAC-SHA-512 (truncated to 32), HMAC-SHA3-256 | `hmac` 0.13.0, `sha2` 0.11.3, `sha3` 0.12.0 |
| Passphrase | Argon2id (BLAKE2b inside) + HMAC-SHA-512 + HMAC-SHA3-256 | `argon2` 0.6.0 |
| Randomness | OS RNG | `getrandom` 0.4.3 (all KEM/signature randomness via `SysRng`) |
| Constant time | `ct_eq`, `conditional_assign` | `subtle` 2.6.1 |
| Wiping | `Zeroizing`, `ZeroizeOnDrop` | `zeroize` 1.9.2 |

## 3. Keys

* **Private key** (`keys.rs:159-175`): the four KEM secrets plus ML-DSA and SLH-DSA
  secrets. Optionally boxed by a passphrase (`passphrase.rs`) or by a plugin
  (`plugin.rs`). The public key is recomputed from the secret parts.
* **Public key** (`keys.rs:35-55`): ML-KEM ek (1568) ‖ HQC pk (7237) ‖ RSA modulus (384,
  e = 65537 implied) ‖ sntrup pk (2067) ‖ ML-DSA and SLH-DSA keys. 13 912 bytes in all.
  `PublicKey::check` validates by doing one trial encapsulation with each KEM; there is no
  structural check beyond that (see RW-AUDIT-05).
* **Card** (`card.rs`): public key + name + expiry + optional note, self-signed with both
  signature schemes over `CARD_LABEL ‖ …`. Revocations sign `REVOCATION_LABEL ‖
  H(pk ‖ statement)`. Names pass `check_name` (`card.rs:291-296`), which only refuses
  `char::is_control`.
* **Fingerprint**: derived from both SHA-2 and SHA-3 of the public key.

## 4. Format 4 encryption (`file.rs:56-118`)

```
F                 ← 32 random bytes                 (file key)
per recipient pk:
  (c_i, s_i)      ← Encaps_i(pk_i)   i = 1..4         (RSA: s3 random, c3 = OAEP(s3))
  w1..w4          = KDF(WRAP_KEY, s1‖s2‖s3‖s4, PREFIX‖c‖pk)
  W               = F ⊕ w1
  V               = HMAC-SHA512(w3, 0⁸‖01‖W)[..32] ‖ HMAC-SHA3-256(w4, 0⁸‖01‖W)
  stanza          = c ‖ W ‖ V                         (18 316 bytes)
header            = PREFIX ‖ u8(signed) ‖ u8(n) ‖ stanza_1 … stanza_n
k1..k4            = KDF(DATA_KEY, F, header)
block i           : C_i = M_i ⊕ AES-CTR(k1, i‖0) ⊕ ChaCha20(k2, 0⁴‖i)
                    S_i = HMAC-SHA512(k3, i‖last‖C_i)[..32] ‖ HMAC-SHA3-256(k4, i‖last‖C_i)
file              = header ‖ C_0 ‖ S_0 ‖ …
```

`KDF(label, s, T)_j = HMAC-SHA512(label, j‖s‖T)[..32] ⊕ HMAC-SHA3-256(label, j‖s‖T)`
(`kdf.rs:46-63`). Labels are 32-byte ASCII strings, one per purpose (V3, passphrase,
WRAP, DATA, PLUGIN).

Signed files append `sig = ML-DSA-87.Sign(summary) ‖ SLH-DSA.Sign(summary)` (34 419
bytes) to the plaintext before encryption, with
`summary = SIGN_LABEL ‖ SHA-512(X) ‖ SHA3-512(X)`, `X = header ‖ pk_A ‖ M` (`sign.rs`).

## 5. Decryption (`file.rs:150-191`, `280-356`, `451-464`)

1. `read_start` reads the prefix, version (3 or 4) and `signed` flag.
2. **Format 4**: read `n` and `n·STANZA` bytes. For each candidate key, for **every**
   stanza, decapsulate all four KEMs and compare `V` with `ct_eq`; the first match gives
   `F`. Every stanza is processed regardless of an earlier match.
3. **Format 3** (legacy, still opened): with **one** candidate key, the data keys are
   derived without any check (`file.rs:333-336`); the first block's seal then decides.
   With several keys, the first block is held and each key's seal is tried.
4. Data keys from `KDF(DATA_KEY, F, header)`.
5. `read_blocks`: for each block, both seal halves are computed and compared with
   `ct_eq` **before** decryption (`block.rs:42`); an empty non-first last block is refused.
6. **Unsigned** file: all blocks are written to `output`, then, if a sender was required,
   `WrongSender` is returned (`file.rs:159-167`).
7. **Signed** file: the `Checking` writer forwards data to `output` while holding back the
   last `SIGNATURE` bytes, feeding the hash of `X` as it goes; the signature is verified
   only after all data has been written (`file.rs:170-186`).

RSA decapsulation (`kem/rsa.rs:75-95`) always returns 32 bytes: fresh random bytes are
replaced by the OAEP output under `conditional_assign` if and only if OAEP produced
exactly 32 bytes. ML-KEM, HQC and sntrup use implicit rejection (checked in the crate
sources for HQC and sntrup).

## 6. Output handling

* **CLI** `save` (`ropework-cli/src/main.rs:788-816`): a file target goes through a
  `NamedTempFile` in the same directory and `persist_noclobber` on success; on error the
  temp file is removed (by `Drop`). Standard output (`--out -`) is streamed; on error the
  CLI prints "Throw away what was written to standard output: it is incomplete".
* **FFI** `rw_decrypt` (`ropework-ffi/src/lib.rs:291-328`): decrypts into a `Vec` sized
  to the ciphertext, then converts to a boxed slice for the caller. `rw_bytes_free` wipes
  the returned buffer.
* **Library** `decrypt()` returns `Zeroizing<Vec<u8>>`; `decrypt_stream*` write to a
  caller-supplied `Write`, documented as "discard everything written on error".

## 7. Key protection

* **Passphrase box** (`passphrase.rs`): `KDF(V3, Argon2id(pw, salt) ‖ HMAC-SHA512(salt,
  pw)[..32] ‖ HMAC-SHA3-256(salt, pw), P ‖ salt)` → AES+ChaCha+double-HMAC box. No
  Unicode normalisation of `pw`.
* **Plugin lock** (`plugin.rs`): the plugin returns a 32-byte secret `U` for a name;
  keys are `KDF(PLUGIN, U, H)`. The CLI runs `ropework-plugin-NAME lock|unlock ARG` found
  on `PATH` (`ropework-cli/src/plugin.rs`). The reference plugins store or derive `U` in
  an external secret store.

## 8. Security-relevant invariants the design relies on

| # | Invariant | Where enforced | Audit result |
|---|---|---|---|
| I1 | A file opens only with a key it was made for | `V` check per stanza | Holds (fuzzed, differential) |
| I2 | Any change to header or data is detected | DATA keys bind the header; seals bind index and `last` | Holds (malformed-input suite, fuzzing) |
| I3 | Seals commit to the key (no multi-key collisions) | Double HMAC | Holds by construction |
| I4 | No plaintext is released for a file that fails | `save`/temp file; streams documented | **Partly** — sender failure releases all data (RW-AUDIT-01) |
| I5 | `--from` means "only if they signed it" | `decrypt_stream_any` | **Violated on `--out -`** (RW-AUDIT-01) |
| I6 | Secrets and plaintext are wiped | `Zeroizing` | **Violated in FFI** (RW-AUDIT-02); heap of core paths clean |
| I7 | Every KEM contributes unless broken | Trial encapsulation | **Not checked for degenerate keys** (RW-AUDIT-05) |
| I8 | Key-finding answers are truthful | `find_key` | **Wrong for v3 single key** (RW-AUDIT-03) |
| I9 | Card names can't mislead | `check_name` | **Bidi/invisible allowed** (RW-AUDIT-04) |
| I10 | Old keys stay openable after `rotate` | plugin store | **Violated by keychain overwrite** (RW-AUDIT-06) |

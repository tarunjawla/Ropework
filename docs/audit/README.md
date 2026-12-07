# Audit package

Everything an independent reviewer needs to audit Ropework, in one place. It is written
for a security firm or a volunteer cryptographer. It is also the basis for applying for
funded audits. Drafts, none sent yet: [NLnet](nlnet-application.md) (the best fit for now),
[OTF Security Lab](otf-application.md), and [OSTIF](ostif-application.md) (for later, once
Ropework has users).

## 1. What Ropework claims

File encryption that keeps its promises if any one of its 10 algorithms breaks, or a whole
hash family (SHA-2 or SHA-3) breaks. The claims, and the conditions on each, are in the
table in [docs/proof.md section 1](../proof.md). In short:

| Property | Holds while at least one of each is unbroken |
| --- | --- |
| Secrecy | KEM (ML-KEM, HQC, RSA, NTRU Prime); hash family; cipher (AES, ChaCha20) |
| Integrity | KEM; hash family |
| Sender proof | signature (ML-DSA, SLH-DSA); hash family |

An algorithm counts as broken if the hash family it uses inside is broken.

## 2. Scope

Listed in priority order. Line counts exclude blank lines.

| Priority | What | Where | Lines |
| --- | --- | --- | --- |
| 1 | The format and the security argument | [SPEC.md](../../SPEC.md), [docs/proof.md](../proof.md) | — |
| 1 | Key combiner, stanzas, opening with several keys | `crates/ropework-core/src/file.rs`, `kdf.rs` | 780 |
| 1 | The four KEMs and their failure handling | `crates/ropework-core/src/kem.rs` | 180 |
| 2 | Data encryption and seals | `crates/ropework-core/src/block.rs`, `file.rs` | 40 + |
| 2 | Signatures | `crates/ropework-core/src/sign.rs` | 172 |
| 2 | Key files, passphrases, plugin locks | `keys.rs`, `passphrase.rs`, `plugin.rs` | 420 |
| 2 | Key cards and revocations | `crates/ropework-core/src/card.rs` | 430 |
| 3 | C interface: unsafe code and memory ownership | `crates/ropework-ffi/src/lib.rs` | 489 |
| 3 | Command-line tool, and how it runs plugins | `crates/ropework-cli/src/` | 1,060 |
| 3 | Reference plugins (shell and Python) | `plugins/` | small |

**Out of scope**:

- The algorithm libraries themselves: RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa`, `hqc-kem`
  and `sntrup-kem`, and AWS-LC through `aws-lc-rs`.
- The web lab.
- The design page for version 0.1.

How Ropework *uses* the libraries is in scope: which functions it calls, what it does on
failure, and the versions it pins.

## 3. Threat model

- **The attacker** sees every encrypted file and can ask a recipient to open files of
  their choice. They can ask senders to sign and send files of their choice, and can choose
  which algorithms are broken, up to the limits above. A broken algorithm gives up
  everything it protects (docs/proof.md section 2).
- **Trusted:** the computer doing the encryption or decryption, the operating system's
  random numbers, and the person's copy of the recipient's public key. Compare
  fingerprints to check that key.
- **Not covered:**
  - side channels other than decapsulation timing, which has tests;
  - attackers with quantum access to the hash functions;
  - plugins and the services behind them;
  - replay of a whole file;
  - anything a recipient does with a file after opening it.

## 4. What we'd most like checked

1. **The combiner.** It is the KDF in SPEC section 6, applied to `s1 || … || s4` with every
   ciphertext and the public key in the input. Is it chosen-ciphertext secure when only one
   KEM is? The Tamarin model ([proofs](../../proofs)) checks the symbolic version, and
   [proofs/README.md](../../proofs/README.md) lists what it leaves out. The computational
   argument is docs/proof.md section 3.
2. **The XOR of HMAC-SHA-512 and HMAC-SHA3-256.** Does the "independent families"
   assumption in docs/proof.md section 2 hold up? Is truncating SHA-512 to 32 bytes fine?
3. **Several recipients.** Every stanza is tried, in constant time (SPEC section 9 step 2).
   Is there an attack that moves, copies or combines stanzas between files? Can a file
   open differently for different recipients?
4. **The fallbacks.** RSA returns random bytes on failure, chosen without branching.
   ML-KEM, HQC and NTRU Prime use implicit rejection. Can any of them report failure in a
   way an attacker can see?
5. **Format parsing** of files, keys, key cards, revocations and plugin locks. Fuzzers run
   in CI, but a reviewer may find cases they miss.
6. **The C interface.** Its 55 uses of `unsafe` and its rules for freeing memory.
7. **The libraries we depend on.** Two of them are release candidates. Our checks have
   found two bugs in `sntrup-kem` so far (section 6). Would you trust these libraries, and
   what would you check next?

## 5. How to build, test and check

```bash
cargo test --workspace --release                                      # all tests
python3 tools/check_spec.py --check vectors/format-4.txt vectors/format-3.txt
python3 tools/check_ntru.py vectors/ntru-prime/sntrup1277.txt         # NTRU Prime, from the spec
tamarin-prover --prove proofs/combiner.spthy                          # the combiner model
cargo run --release --bin ropework-lab -- README.md                   # break algorithms
cargo build --release -p ropework-cli && tools/smoke.sh target/release/ropework
cd fuzz && cargo +nightly fuzz run open_file                          # fuzzing
```

All of it runs on every push in GitHub Actions ([ci.yml](../../.github/workflows/ci.yml)):

- tests on Linux (x86-64 and ARM64), macOS and Windows;
- the oldest supported Rust;
- timing tests;
- fuzzing on two architectures;
- dependency advisories and licenses.

Releases have SLSA build provenance and an SPDX SBOM (README, "Setup").

## 6. Findings so far

Findings from our own checks, before any audit:

| Date | Finding | Where | Status |
| --- | --- | --- | --- |
| Dec 2026 | `sntrup-kem` reads 4 bytes past a buffer on ARM64 (NEON) | Library | Worked around with `force-scalar` |
| Dec 2026 | `sntrup-kem` reduces -3939 mod q to 3940, so 15% of keys and ciphertexts differ from the specification | Library | Pinned; reported as [RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437); [details](ntru-prime-reduction.md) |
| Dec 2026 | A draft of format 4 encrypted the file key with the ciphers, so breaking both ciphers allowed changes | Design | Fixed before release |

The NTRU Prime reduction bug is reported upstream. The ARM64 read still needs reporting.

## 7. Known limits

See SPEC section 10 and SECURITY.md. The main ones:

- no forward secrecy (files are stored, not exchanged);
- replay of a whole file isn't detected;
- an unsigned file proves nothing about its sender;
- any recipient can change a file for the other recipients unless it is signed.

## 8. Contact

Report findings privately with GitHub's private vulnerability reporting, which is turned
on for the repository:
[report a vulnerability](https://github.com/tarunjawla/Ropework/security/advisories/new).
Findings can then be fixed before they are published. Questions that aren't findings can
go in an issue (see [SECURITY.md](../../SECURITY.md)).

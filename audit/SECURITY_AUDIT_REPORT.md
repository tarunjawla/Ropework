# Ropework v0.5.0 — independent security audit report

Date: 2026-12-06. Scope: the repository at tag v0.5.0 (`main`), macOS ARM64 (Apple M4).
Companion documents: [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md),
[THREAT_MODEL.md](THREAT_MODEL.md), [ATTACK_SURFACE.md](ATTACK_SURFACE.md),
[SECURITY_FINDINGS.md](SECURITY_FINDINGS.md). Everything here is reproducible from
`audit/` (see [README.md](README.md)); no production code or existing test was changed.

## 1. Executive summary

The audit approached Ropework as an adversary: it tried to read files without the key,
forge or alter files, impersonate senders and recover keys, both with the primitives
intact and with any of them assumed broken, and attacked the parsers, the C interface,
the CLI, the plugins and the side channels.

**The core construction held.** No way was found to read a file one was not sent, to
change a file without detection, to make `--from` accept a forged *signed* file, or to
learn anything about a private key. An independent implementation written from SPEC.md
agrees byte-for-byte with the library; OpenSSL 4.1 agrees on ML-KEM, ML-DSA and SLH-DSA.
A short coverage-guided fuzzing campaign under AddressSanitizer (8 targets, 4 of them new) found no crash.

**Six confirmed issues, none High:**

* **Medium — RW-AUDIT-01:** with `--from` and `--out -`, a file from anyone (unsigned or
  signed by someone else) is written in full to standard output before the sender check
  fails; the CLI then reports an error and calls the output "incomplete". On pipes, `--from` releases data before it decides.
* **Medium — RW-AUDIT-06:** the macOS keychain (and, by the same pattern, Secret Service)
  plugin overwrites an existing item. Rotating or locking a second key under the same item
  name — always the case when no name is given — permanently destroys the old key.
* **Low — RW-AUDIT-05:** degenerate public keys (ML-KEM with `t = 0`, a prime RSA modulus)
  are accepted; two of four stanza secrets become readable by anyone. The remaining two
  KEMs still protect the file key.
* **Low — RW-AUDIT-02:** the C interface frees an unwiped copy of the plaintext.
* **Low — RW-AUDIT-03:** `inspect --key` / `find_key` claim any key opens a format 3 file.
* **Low — RW-AUDIT-04:** card names accept bidi overrides and invisible characters.

The project's own failure-model claims (10/10, 9/9, 40/45) reproduce, but they describe
the **specification under a scripted attacker**, not the implementation, and they hide
correlation: in the lab's own model, one broken hash family takes two KEMs and a
signature with it (§7).

Absence of further findings is **not** a statement that Ropework is secure. Notable gaps
in what could be checked are listed in §11.

## 2. Threat model

See THREAT_MODEL.md. Adversaries: storage/network attacker, malicious sender, malicious
co-recipient, supplier of a crafted public key, cryptanalyst breaking any subset of the 10
components, local co-tenant (timing), after-the-fact memory reader, environment/PATH
controller. Assets: plaintext, integrity, sender authenticity, private keys, key
availability.

## 3. Scope and exclusions

In scope: `crates/ropework-core`, `-cli`, `-ffi`, `-lab`, `plugins/`, `bindings/python`
(read only), `fuzz/`, `SPEC.md`, `docs/proof.md`, `SECURITY.md`, the dependency graph.

Excluded or not possible here:
* Known issues named in the brief (sntrup barrett2 constants, NEON over-read, early
  format-4 draft).
* `web/` (WASM build, `rsa_web.rs`) — read, not tested.
* The external services behind plugins; real keychains (a stand-in was used).
* Wycheproof / KAT downloads (need permission; not fetched).
* Miri: every useful path reaches aws-lc through FFI, which Miri cannot execute.
* Linux/Windows allocators, swap, core dumps, stack residue, cache/power side channels.

## 4. Architecture assessment

The design is careful and conservative. Strong points, each checked in code:

* **Combiner:** `KDF = HMAC-SHA512 ⊕ HMAC-SHA3-256` over all four KEM secrets with the
  ciphertexts and the recipient key in the transcript; wrap and data keys are separated
  by 32-byte labels.
* **File key padding, not encryption:** `F` does not depend on AES/ChaCha (fixing the
  earlier draft), so breaking both ciphers reads but cannot forge.
* **Seals** are double HMAC over `index ‖ last ‖ C`, compared in constant time *before*
  decryption; header bound into the data keys; empty trailing block refused.
* **No KEM reports failure**; RSA falls back to random bytes with `conditional_assign`.
* **Every stanza is processed** regardless of where the match is.
* **Hedged, pure-mode dual signatures** over a dual-hash summary that binds header and
  sender key.

Weak points are at the edges, not in the core: what is released before a check
(RW-AUDIT-01), what is trusted as a key (RW-AUDIT-05), what plugins do with shared
names (RW-AUDIT-06), and what the C boundary leaves in memory (RW-AUDIT-02).

## 5. Confirmed vulnerabilities

Full write-ups, PoCs and regression tests in SECURITY_FINDINGS.md.

| ID | Sev. | Attacker needs | Breaks | PoC |
|---|---|---|---|---|
| RW-AUDIT-01 | Medium | Victim's public key; victim uses `--from --out -` | Sender authenticity on streams | `poc/f01_cli_stdout.sh`, `tests/f01_unverified_output.rs` |
| RW-AUDIT-06 | Medium | User reuses or omits a keychain item name | Availability of old keys (permanent) | `poc/f06_keychain_overwrite.sh` |
| RW-AUDIT-05 | Low | Control of a trusted public key's bytes | Two of four KEM layers | `tests/f05_degenerate_public_keys.rs`, `poc/f05_rsa_prime_modulus.py` |
| RW-AUDIT-02 | Low | Later heap disclosure in the C caller's process | Plaintext wiping claim | `tests/f02_ffi_plaintext_residue.rs` |
| RW-AUDIT-03 | Low | — | Honest key-finding output | `tests/f03_find_key_v3.rs` |
| RW-AUDIT-04 | Low | Ability to hand someone a card | Display integrity of names | `tests/f04_card_names.rs` |

## 6. Construction assessment

| Element | Attack tried | Result |
|---|---|---|
| KEM combiner | Leak any 3 of 4 secrets (lab); degenerate keys | Holds with one secret unknown and one hash family intact. Degenerate keys silently remove layers (RW-AUDIT-05) |
| KDF XOR combiner | Cross-label collisions; one half known | No collisions (distinct labels, lengths). Independence assumption **UNPROVEN** (T1) |
| Wrap (`W = F ⊕ w1`, `V`) | Stanza swap, splice, co-recipient rewrite, reuse of `w2` | All refused or documented; `w2` unused, no reuse |
| Nonces / counters | Repeat of (key, nonce) | Fresh keys per file; block index in both ciphers' nonces. Only an RNG repeat causes reuse (H5) |
| Seals | Truncation, extension, reorder, empty block, half-seal | Refused; key-committing (no multi-key collisions) |
| Signatures | Strip, replace, junk, other sender, unsigned-with-`--from` | Refused for verification, but **released first** (RW-AUDIT-01) |
| RSA fallback | Manger-style timing classes | See §9 |
| Format 3 | Single-key path | Correct for decrypt, wrong for `find_key` (RW-AUDIT-03) |
| Passphrase box | Label separation, empty passphrase | Separated; FFI allows empty (H2) |
| Plugin lock | Header tampering before unwrap | Wrong `U` or header fails the seal; no oracle found |

## 7. Failure-model challenge (Phase 7)

`audit/tests/failure_matrix.rs` drives the project's own `ropework_lab::Referee` over
more cases than the project publishes.

| Scenario | Project claim | Reproduced | New |
|---|---|---|---|
| Single failures | 10/10 survive | 10/10 | — |
| Singles after RSA falls | 9/9 | 9/9 | — |
| Pairs | 40/45 | 40/45 | — |
| Triples | not published | **82/120 survive** | 38 fatal; 2 contain no fatal pair: ML-KEM+HQC+SHA-2, RSA+NTRU+SHA-3 (read, change) |
| Pairs after RSA falls | not published | **30/36** | NTRU+SHA-3 becomes fatal |
| Lattice event (ML-KEM, ML-DSA, NTRU) + 1 | not published | **5/7** | SLH-DSA or SHA-2 fakes the sender |
| RSA + lattice event + 1 | not published | **2/6** | HQC or SHA-3 → read and change; SLH-DSA or SHA-2 → fake sender |

**Interpretation.** The lab models "a broken hash breaks the algorithms that use it": SHA-2
takes RSA-OAEP, NTRU Prime and SLH-DSA with it; SHA-3 takes ML-KEM, HQC and ML-DSA. A
single hash break is therefore four component failures, and "40/45 pairs" includes pairs
that are really five or six simultaneous failures — or, read the other way, the fatal
triples above are only *two independent events*. The headline numbers are correct but
read best as "independent events", and the correlated cases (lattice + quantum) leave
one or two single points of failure, which the README should state.

**Limits of the lab as evidence.**
* The attacker is a single scripted strategy against one recipient, one block, unsigned
  (plus a signed target for faking). It does not search; it cannot find an attack the
  author did not write.
* `ropework-lab/src/crypto.rs` re-implements the spec. It shows the *spec's* argument
  holds under the model, not that `ropework-core` implements it — that is what the
  audit's differential tests (`tests/differential*.rs`) add.
* "Broken" means "hands over everything it protects". Partial breaks (bias, related-key
  distinguishers, a hash that is collision-broken but still a PRF as HMAC) are not
  modelled; most real breaks are partial, so the matrix is pessimistic for those but says
  nothing about combinations of partial breaks.
* The RNG, Argon2/BLAKE2b, and implementation bugs are outside the model.

## 8. Attack coverage

| Area | Harness | Result |
|---|---|---|
| Differential vs. independent spec implementation | `tests/differential.rs` | Agree both ways (3 tests) |
| Differential vs. OpenSSL 4.1 (ML-KEM, ML-DSA, SLH-DSA) | `tests/differential_openssl.rs` | Agree |
| Malformed files, splicing, truncation, swaps, I/O failures | `tests/malformed_inputs.rs` | 10 tests pass; all edits refused |
| Wrong-sender release | `tests/f01_*`, `poc/f01_*` | RW-AUDIT-01 |
| Heap zeroization survey (6 key parts, core/FFI/stream) | `tests/zeroization_survey.rs` | Clean except RW-AUDIT-02 |
| Failure matrix extension | `tests/failure_matrix.rs` | §7 |
| Mutation testing (16 security mutants) | `mutation/run_mutants.py` | 12/16 killed; see below |

**Mutation testing** (`audit/mutation/run_mutants.py`, scratch copy of the repository):

16 hand-written mutants of security checks, each run against the project's own tests
(core, CLI, FFI; baseline 86 s; total 628 s):

| Mutant | Breaks | Result |
|---|---|---|
| M01 | block seal not checked | killed |
| M02 | only the SHA-2 half of the block seal compared | killed |
| M03 | `last` flag left out of every seal | killed |
| M04 | block index left out of every seal | killed |
| M05 | empty trailing block accepted | **survived** |
| M06 | header not bound into the data keys | killed |
| M07 | signature length unchecked (signed file shorter than a signature) | **survived** |
| M08 | signature verification result ignored | killed |
| M09 | unsigned file accepted when a sender is required | killed |
| M10 | only ML-DSA verified | killed |
| M11 | RSA fallback fixed instead of random | killed |
| M12 | stanza loop stops at the first match | **survived** (only the ignored timing tests could catch it) |
| M13 | KDF drops the SHA-3 half | killed |
| M14 | every block marked last | killed |
| M15 | stanza seal not checked | killed |
| M16 | recipient public key left out of the wrap transcript | **survived** |

12/16 killed. The four survivors are checks the test suite does not exercise (H9). M05
and M07 are covered by the audit's `malformed_inputs.rs`; M16 matters for the security
argument (the wrap keys bind the recipient key so a stanza cannot be re-targeted) and has
no test anywhere; M12 is a timing property.

## 9. Fuzzing and side channels

**Fuzzing** (`audit/fuzz/run_all.sh`, AddressSanitizer, libFuzzer, 120 s per target on
this run; corpora kept under `audit/fuzz/`, never in `fuzz/corpus`):

| Target | Origin | Executions | Coverage (edges) | Result |
|---|---|---|---|---|
| `open_file` | project | 6 518 | 2 757 | no crash |
| `open_signed_file` | project | 6 365 | 3 525 | no crash |
| `read_keys` | project, as configured | 44 512 503 | **41** | no crash — but see below |
| `read_cards` | project, as configured | 29 350 260 | **50** | no crash — but see below |
| `read_keys` | project, seeded by the audit | 13 847 | 3 478 | no crash |
| `read_cards` | project, seeded by the audit | 14 197 | 2 234 | no crash |
| `seal_semantics` | audit (differential vs. spec reimplementation) | 1 432 | 3 074 | no crash, no disagreement |
| `open_multi` | audit (3 recipients, 2 candidate keys) | 431 | 3 622 | no crash; header refusals wrote nothing |
| `open_v3` | audit (format 3, 1 and 2 keys) | 867 | 4 337 | no crash |
| `ffi_boundary` | audit (C ABI) | 3 230 | 2 889 | no `RW_ERR_PANIC` |

No crash, leak, timeout or out-of-memory artifact was produced. **The project's `read_keys`
and `read_cards` targets are ineffective as configured** (H10): their seed corpora hold
1–10 byte inputs and libFuzzer's default length limit is 4 096 bytes, but a public key is
13 912 bytes and a card ~47 KB, so the fuzzer cannot build an input that passes the length
check. 44 million executions reached 41 edges. Seeded with real (throwaway) keys, cards and
revocations and `-max_len=100000`, the same targets reach 2 000–3 500 edges. The file
targets (`open_file`, `open_signed_file`) avoid this by patching a real file and are
effective. The runs are short (120 s per target): decapsulating a stanza is slow under
AddressSanitizer, so the file targets manage only ~3–50 executions per second. This is a
smoke test, not a campaign; a longer run on CI hardware is recommended.

**Timing** (Welch t-test, dudect threshold |t| < 4.5, release build, machine otherwise idle):

| Measurement | Classes | Samples | |t| | Verdict |
|---|---|---|---|---|
| ML-KEM decapsulation (project) | fixed vs varied / valid vs damaged | 360 787 / 361 257 | 1.10 / 0.10 | no leak detected |
| HQC decapsulation (project) | same | 8 525 / 8 813 | 0.33 / 0.44 | no leak detected |
| NTRU Prime decapsulation (project) | same | 16 706 / 16 709 | 1.27 / 0.33 | no leak detected |
| RSA decapsulation (project) | same | 19 530 / 19 588 | 0.60 / 1.12 | no leak detected |
| RSA-OAEP, Manger classes (audit) | invalid with leading 0x00 vs invalid non-zero | 39 016 | 0.56 | no leak detected |
| Stanza position (audit) | Ben's stanza first vs last of four, whole `decrypt` | 1 990 | 0.83 | no leak detected |

All below the dudect threshold of 4.5. Limits: one machine (Apple M4, macOS), wall-clock
timer, about a minute per class pair, a replica of `Rsa::decapsulate` (the original is
crate-private) for the Manger test, and the stanza test has few samples because each
`decrypt` costs ~5 ms. A pass means no difference was *detected* here, not that none
exists; it says nothing about cache or power channels or other CPUs.

**Error and behaviour differences.** All cryptographic failures return the same
`DecryptionFailed`; no padding or format oracle was found. The one observable difference is
RW-AUDIT-01 (data released before `WrongSender`).

**Zeroization.** Heap scan after the core, streaming and FFI paths, for the ML-KEM seed,
HQC seed, NTRU Prime `f` and `1/g`, ML-DSA seed and RSA key: clean. Plaintext: one unwiped
copy freed by `rw_decrypt` (RW-AUDIT-02). Stack, swap and core dumps were not examined.

**Resource cost** (`tests/dos_cost.rs`):

| Header | Bytes | One key | Four keys |
|---|---|---|---|
| 1 random stanza | 18 392 | 4.6 ms | 17.7 ms |
| 255 random stanzas | 4 670 656 | 974.5 ms | 4 226.7 ms |

A 4.7 MB file of random bytes costs about one second of CPU per candidate key before it is
refused, and nothing can be rejected earlier without revealing which stanza matched
(SPEC §10 documents this). A service that opens untrusted files with several keys should
limit input size or rate. Memory stays bounded (the header is read once; blocks are
64 KiB).

## 10. Dependency assessment

* `cargo deny --frozen check advisories bans sources` against the local RustSec database
  (last updated 2026-12-05): **advisories ok, bans ok, sources ok**. Only duplicate
  `windows-sys` versions (not used on this platform).
* **Pre-release, exact-pinned crypto:** `hqc-kem =0.1.0-rc.0`, `sntrup-kem =0.1.0-rc.0`
  (with the known barrett2 issue and NEON workaround). These are the least-reviewed code
  in the product, and two of the four KEM layers. Implicit rejection was checked by
  reading; no KATs were run here.
* `ml-dsa 0.1.x`, `slh-dsa 0.2.x`, `ml-kem 0.3.x` are young RustCrypto crates; the
  OpenSSL differential gives independent agreement for keygen, verify and decapsulation.
* `aws-lc-rs` provides RSA; OAEP decoding constant-time behaviour is trusted to aws-lc.
* `rand_chacha` (via sntrup) is present but unused on Ropework's paths.

## 11. Unverified assumptions

1. The XOR-of-HMACs combiner is secure when one hash is broken in a way correlated with
   the other (T1).
2. HQC and sntrup crates implement implicit rejection and decapsulation correctly for all
   inputs (T4); no official vectors were run.
3. aws-lc's OAEP decode is constant time beyond what the timing test can resolve.
4. The OS RNG never repeats or biases (H5).
5. Stack copies of secrets do not persist (T5).
6. Results on macOS ARM64 transfer to x86-64, Linux, Windows and WASM.
7. The proof in `docs/proof.md` (classical ROM) was read and its reductions sanity-checked,
   not machine-verified; `proofs/` was not re-run.

## 12. Remediation order

1. **RW-AUDIT-01** — refuse unsigned files before reading data when a sender is given;
   buffer `--from --out -` until verified; fix the "incomplete" message.
2. **RW-AUDIT-06** — make plugin `wrap` refuse existing items or use unique names; make
   `rotate` refuse reusing the old key's lock; warn users who already did this (old keys
   may already be unrecoverable).
3. **RW-AUDIT-05** — structural public-key validation for all four KEMs.
4. **RW-AUDIT-02** — exact-size, wiped copy in `rw_decrypt`.
5. **RW-AUDIT-03, -04** — check v3 seal in `find_key`; refuse Cf/Zl/Zp in names.
6. Hardening H1–H9; close the mutation-testing gaps (§8); run KATs for HQC/sntrup.

## 13. Residual risks

* Two of four KEM layers rest on release-candidate crates.
* Correlated failures (a lattice break plus a quantum computer) leave HQC and SHA-3 as
  single points of failure for confidentiality, and SLH-DSA/SHA-2 for authenticity.
* Every recipient can rewrite unsigned files for the others (documented); `--from` is the
  only protection, and today it releases data before deciding on pipes (RW-AUDIT-01).
* The RNG and the key generator are trusted absolutely.
* Plugin-locked keys inherit every weakness of the plugin and its service.

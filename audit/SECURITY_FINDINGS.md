# Ropework security findings

> **Status (2026-12-07):** these are the findings as audited on v0.5.0. Fixes, regression
> tests and what remains open are in [SECURITY_REMEDIATION.md](SECURITY_REMEDIATION.md).

Audit of v0.5.0 (`main`). No production code or existing test was changed during the audit. Every
confirmed finding has a proof of concept under `audit/` that runs against the unmodified
tree and passes while the weakness exists, plus an ignored `regression_*` test that
describes the fixed behaviour and fails today.

Severity scale: **High** — breaks a core goal (confidentiality, integrity, authenticity)
for a realistic attacker. **Medium** — breaks a documented guarantee or loses data under
realistic conditions, with limiting prerequisites. **Low** — needs an unusual
prerequisite or affects only a secondary property. **Info** — hardening.

Known issues excluded by the brief and not re-reported: the `sntrup-kem` barrett2
constants (RustCrypto/KEMs#437), the NEON out-of-bounds read worked around with
`force-scalar`, and the early format-4 draft that encrypted the file key with the ciphers.

## Summary

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| RW-AUDIT-01 | Medium | core `decrypt_stream_any`, CLI `decrypt --from --out -` | Plaintext from the wrong sender is released before the sender check | Confirmed |
| RW-AUDIT-06 | Medium (availability) | `plugins/ropework-plugin-macos-keychain`, `-secret-service` | Locking a second key under the same item name destroys the first key | Confirmed (keychain, mocked); likely (Secret Service) |
| RW-AUDIT-05 | Low | core `PublicKey::check` | Degenerate KEM public keys accepted; their stanza secrets are public | Confirmed |
| RW-AUDIT-02 | Low | FFI `rw_decrypt` | An unwiped copy of the plaintext is freed | Confirmed (allocator-dependent) |
| RW-AUDIT-03 | Low | core `find_key`, CLI `inspect --key` | Any single key is reported as opening any format 3 file | Confirmed |
| RW-AUDIT-04 | Low | core `card::check_name` | Bidi overrides, invisible and separator characters allowed in card names | Confirmed |

No finding breaks confidentiality or integrity of a correctly made file against an outside
attacker. Nothing was found that lets an attacker read a file they were not sent, forge a
file another recipient accepts with `--from`, or recover a key.

---

## Confirmed

### RW-AUDIT-01 — Plaintext from the wrong sender is released before the sender check

* **Severity:** Medium. **Confidence:** High.
* **Component / files:**
  `crates/ropework-core/src/file.rs:150-191` (`decrypt_stream_any`; unsigned branch
  159-167, signed branch 170-186); `crates/ropework-cli/src/main.rs:78` (help text
  "Opens the file only if they signed it"), `:281-326` (decrypt), `:788-816` (`save`,
  message at 796).
* **Prerequisites:** the attacker knows the victim's public key (public by design) and
  can get a file to them. The victim decrypts with `--from SENDER.pub` to standard output
  (`--out -`), or a library user passes a streaming `Write` and acts on it.
* **Procedure:** Eve encrypts any payload to Ben, unsigned (or signed with her own key,
  or with a junk 34 419-byte "signature"). Ben runs
  `ropework decrypt evil.rope --key ben.key --from ana.pub --out - | consumer`.
* **PoC:** `audit/poc/f01_cli_stdout.sh` (CLI), `audit/tests/f01_unverified_output.rs`
  (`poc_unsigned_file_is_written_out_before_wrong_sender`,
  `poc_file_signed_by_someone_else_is_written_out_before_wrong_sender`,
  `poc_junk_signature_is_written_out_before_wrong_sender`).
* **Expected:** with `--from`, nothing is written unless Ana signed the file. At minimum,
  an unsigned file is refused before any data is read — the header's `signed` byte gives
  the answer before the first block.
* **Actual:** all 47 bytes of Eve's payload reach the pipe; then the CLI exits 1 with
  "the file wasn't signed by that sender … Throw away what was written to standard
  output: it is incomplete". The output is not incomplete: it is the complete, intact
  file from the wrong sender. With `--out FILE` nothing is kept (checked: no file, no
  temp file).
* **Impact:** sender authentication with `--from` fails open on streams. A consumer that
  acts as it reads (`| sh`, `| tar x`, a parser, a log shipper) runs attacker data that the
  user asked to accept only from Ana. Confidentiality and integrity of genuine files are
  not affected.
* **Root cause:** the sender verdict is applied after `read_blocks` has written the data.
  For unsigned files the verdict is known from the header and is still deferred. For
  signed files, verification is necessarily at the end, but `Checking` forwards data
  immediately. SPEC §9 step 7 allows streaming "if the reader is told to discard it", and
  the library documents this; the CLI's message misdescribes it, and the `--from` help
  promises more than the stream path delivers.
* **Remediation (in order):**
  1. In `decrypt_stream_any`, return `WrongSender` before reading any block when a sender
     is given and `signed == 0`. *(Remediation note: as written this trusts an
     unauthenticated byte; the fix checks the first block's seal first. See
     SECURITY_REMEDIATION.md, RW-AUDIT-01.)*
  2. In the CLI, when `--from` is given with `--out -`, buffer to a temporary file and
     copy to stdout only after verification (or refuse the combination).
  3. Correct the message: say the data was not from the named sender and must not be used.
  4. Consider a library entry point that verifies before releasing (temp-file or
     two-pass), and make it the default for `sender = Some`.
* **Regression tests:** `regression_nothing_is_written_when_the_sender_check_fails`,
  `regression_unsigned_file_is_refused_before_any_block_is_read` (ignored; failing now).
* **Not affected:** `decrypt()` (in memory, no sender), FFI `rw_decrypt` and the Python
  binding (they buffer and wipe on error), `--out FILE`.

### RW-AUDIT-06 — Locking a second key under the same plugin item name destroys the first

* **Severity:** Medium (availability, permanent loss of access). **Confidence:** High for
  the macOS keychain plugin (reproduced against a stand-in `security`); Likely for the
  Secret Service plugin (same pattern, not executed).
* **Component / files:** `plugins/ropework-plugin-macos-keychain:11,18`
  (`account=${2:-ropework}`; `add-generic-password -U`),
  `plugins/ropework-plugin-secret-service:10,14` (`secret-tool store` replaces an item
  with the same attributes); `crates/ropework-cli/src/main.rs:673-676` (an empty argument
  is passed when `--lock-with NAME` has no `:ARG`).
* **Prerequisites:** the user locks two keys with the same item name. This happens with
  the documented example name reused (`--lock-with macos-keychain:me` on `keygen` and
  then on `rotate` or `lock`), and **always** when no item name is given
  (`--lock-with macos-keychain`), because every key then uses the item `ropework`.
* **Procedure / PoC:** `audit/poc/f06_keychain_overwrite.sh`. A stand-in `security` on
  `PATH` keeps items as files (the real keychain is never touched). `keygen --out old
  --lock-with macos-keychain:me`; a file to `old.pub` opens; `rotate --key old.key
  --out new --lock-with macos-keychain:me` prints "Keep old.key to open files sent to the
  old key" while the mock reports "item 'me' replaced"; `decrypt --key old.key` then fails
  with "the plugin gave back the wrong key".
* **Expected:** wrapping a new key never destroys an existing unlock secret; at least,
  the plugin refuses to replace an existing item.
* **Actual:** the old unlock secret is overwritten. `old.key` can never be opened again;
  every file sent to it is lost. The CLI's advice to keep `old.key` is then useless.
* **Root cause:** `-U` (update if exists) and `secret-tool store` semantics; no
  per-key uniqueness in the item name; empty argument defaults to a shared name.
* **Remediation:** make `wrap` fail if the item exists (drop `-U`; check with
  `secret-tool lookup` first), or derive a unique item name (e.g. include the key's
  fingerprint or a random suffix, returned in the wrapped blob). Have `rotate` refuse a
  `--lock-with` spec equal to the one locking the old key. Refuse an empty item name.
* **Regression test:** the PoC script prints `RESULT: not reproduced` once fixed.

### RW-AUDIT-05 — Degenerate KEM public keys are accepted

* **Severity:** Low. **Confidence:** High.
* **Component / files:** `crates/ropework-core/src/keys.rs:43-55` (`PublicKey::check`:
  "Using each key-sharing part once confirms that all four are valid").
* **Prerequisites:** the attacker controls the bytes of a public key that the sender
  already trusts: a malicious or buggy key generator, a malicious recipient (who could
  read the file anyway, but makes a co-recipient's or third party's ciphertext readable),
  a recovery key injected via `ROPEWORK_RECOVERY`, or a card the user was tricked into
  trusting.
* **Procedure / PoC:**
  * `audit/tests/f05_degenerate_public_keys.rs::poc_ml_kem_key_with_zero_t_leaks_its_secret_to_anyone`:
    an ML-KEM-1024 key with `t = 0` (valid `ρ`) passes the ml-kem crate's checks. The
    ciphertext's `v` part then encodes `m` with only compression noise; decoding
    `ct[1408..1568]` recovers `m`, and `K = SHA3-512(m ‖ SHA3-256(ek))[..32]`. Verified
    20/20 against the crate's own encapsulation.
  * `poc_ropework_accepts_and_encrypts_to_degenerate_keys`: `PublicKey::from_bytes`
    accepts a key with `t = 0` and a prime "RSA modulus", and `encrypt` uses it.
  * `audit/poc/f05_rsa_prime_modulus.py` with `audit/fixtures/prime3072.hex`: through
    the real CLI, `encrypt --to weak.pub` succeeds; from the output file alone,
    `d = 65537⁻¹ mod (p−1)` decrypts `c3`, the OAEP structure checks, and `s3` is
    recovered.
* **Expected:** keys whose KEM parts are degenerate are refused, so "four KEMs protect
  each stanza" holds for every accepted key.
* **Actual:** two of four KEM secrets in every stanza for such a key are readable by
  anyone. With the other two (HQC, sntrup) intact the file key remains protected — the
  combiner does its job — so this lowers the margin rather than breaking a file by itself.
* **Root cause:** validation is "parses and encapsulates", not "is well-formed".
* **Remediation:** for ML-KEM, refuse `t` with too few non-zero coefficients (or require
  the FIPS 203 modulus check plus a sanity bound); for RSA, require an odd composite
  modulus of exactly 3072 bits with no small factors (trial division and a Fermat / Miller–
  Rabin check that it is *not* prime); for HQC/sntrup, reject all-zero / low-weight
  public polynomials. Document that keys are only as good as their generator.
* **Regression test:** `regression_degenerate_keys_are_refused` (ignored; failing now).

### RW-AUDIT-02 — FFI `rw_decrypt` frees an unwiped plaintext copy

* **Severity:** Low. **Confidence:** High that Ropework frees the copy unwiped; whether it
  is readable afterwards depends on the allocator.
* **Component / files:** `crates/ropework-ffi/src/lib.rs:312-326` (`Vec::with_capacity
  (file.len())`), `:27-31` (`from_vec` → `into_boxed_slice`), `SECURITY.md:59-60`
  ("wipes the buffers it returns when they are freed").
* **Prerequisites:** a later memory disclosure in the same process (heap read bug, core
  dump, swap).
* **PoC:** `audit/tests/f02_ffi_plaintext_residue.rs::poc_rw_decrypt_frees_an_unwiped_plaintext_copy`
  wraps the global allocator and flags any freed or realloc-moved block still containing
  a plaintext marker. Rust API (`decrypt`): 0 such blocks. C API (`rw_decrypt`): 1 block
  for a 4 KiB plaintext. For 128 KiB the shrink happened in place on macOS, so the effect
  is size- and platform-dependent.
* **Expected:** no plaintext copy is freed without wiping (as for the core `decrypt`).
* **Actual:** the capacity is always larger than the plaintext (header + seals), so
  `into_boxed_slice` reallocates; when the allocator moves the block, the old one is freed
  with the plaintext intact.
* **Remediation:** copy into an exact-size buffer and `zeroize` the `Vec` before dropping
  it, or allocate with a custom zeroizing shrink; avoid `into_boxed_slice` on secret data.
* **Regression test:** the PoC inverted (expect 0 blocks) once fixed.

### RW-AUDIT-03 — `find_key` / `inspect --key` report any single key for format 3 files

* **Severity:** Low. **Confidence:** High.
* **Component / files:** `crates/ropework-core/src/file.rs:194` (`find_key`),
  `:328-336` (one candidate: keys derived "without checking anything").
* **PoC:** `audit/tests/f03_find_key_v3.rs::poc_an_unrelated_key_is_reported_as_opening_a_v3_file`:
  `find_key(&[&stranger], v3_file)` returns `Some(0)`. CLI: `ropework inspect
  unsigned.rope --key stranger.key` prints "Opens with: …stranger.key"; decrypt then
  fails. With two keys the answer is correct.
* **Impact:** wrong information for key-selection tooling and users; no data exposure.
* **Remediation:** in `find_key`, always check the first block's seal for v3, as the
  multi-key branch does.
* **Regression test:** `regression_find_key_checks_v3_files_with_one_key` (ignored).

### RW-AUDIT-04 — Card names accept bidi overrides, invisible and separator characters

* **Severity:** Low. **Confidence:** High.
* **Component / files:** `crates/ropework-core/src/card.rs:291-296` (`char::is_control`,
  Unicode Cc only); `SECURITY.md:50` ("Names with control characters are refused, so a
  card can't rewrite what a terminal shows").
* **PoC:** `audit/tests/f04_card_names.rs::poc_bidi_invisible_and_separator_characters_are_accepted`
  (U+202E, U+2066/U+2069, U+200B, U+2028, U+FEFF accepted and signed; C0/C1 refused).
  The CLI `keygen --name` accepted an RLO name.
* **Impact:** display confusion in bidi-aware terminals and GUIs; two cards can look
  identical. Names are self-asserted anyway (the fingerprint is the identity), which caps
  severity.
* **Remediation:** refuse general categories Cf, Zl, Zp (and arguably Co, Cn), or show
  names escaped; show the fingerprint next to every name.
* **Regression test:** `regression_format_and_separator_characters_are_refused` (ignored).

---

## Likely (not fully demonstrated)

* **RW-AUDIT-06 on Linux (Secret Service).** Same structure as the keychain plugin; not
  executed because `secret-tool` and a keyring daemon are not available here.

## Theoretical (UNPROVEN; no attack found, no proof either)

* **T1 — XOR combiner independence.** `KDF = HMAC-SHA512 ⊕ HMAC-SHA3-256` is a PRF if
  either is, *provided the broken one's output is independent of the other's*. The proof
  assumes the adversary against a broken hash cannot query the unbroken one. A break that
  makes one HMAC's output predictable *as a function of the other's* (rather than merely
  predictable) is outside the proof. SHA-2 and SHA-3 share no structure, and no such
  correlation is known.
* **T2 — Fingerprint with one hash broken.** The fingerprint's collision resistance drops
  to the remaining hash's truncated length (≈ 2⁶⁴ collision work for a 128-bit half). A
  second-preimage on a *specific* card stays infeasible.
* **T3 — QROM.** The proof is in the classical random-oracle model.
* **T4 — Pre-release KEM crates.** `hqc-kem` and `sntrup-kem` are `=0.1.0-rc.0`. Implicit
  rejection was read in source; only ML-KEM was differential-tested against OpenSSL.
  No KAT or Wycheproof vectors were run for HQC/sntrup (downloading them needs permission).
* **T5 — Stack copies of secrets.** The heap survey is clean, but `ml-kem`'s `SharedKey`
  and intermediate arrays are on the stack without zeroization; not measured.

## Hardening / informational

* **H1** A private key file with trailing bytes is accepted (non-canonical encoding).
* **H2** `rw_lock_secret` (`ropework-ffi/src/lib.rs:180`) accepts an empty passphrase;
  the CLI refuses one (`ropework-cli/src/main.rs:724`).
* **H3** Passphrases are not Unicode-normalised; the same passphrase typed on two systems
  may not open the key.
* **H4** `ROPEWORK_RECOVERY` silently adds recipients to every `encrypt` (it is printed
  to stderr). An attacker who can set the environment can add themselves.
* **H5** The OS RNG is a single point of failure: a repeated output gives the same `F`,
  identical headers and keystream reuse. Not in the failure model.
* **H6** Argon2id/BLAKE2b protect passphrase keys and are outside the failure model.
* **H7** `--out FILE` uses a temp file that a SIGKILL or power loss leaves behind with
  verified-so-far plaintext.
* **H8** Opening a file with 255 garbage stanzas costs 1 020 decapsulations per key
  before rejection (documented): measured 0.97 s with one key and 4.2 s with four for a
  4.7 MB input (`audit/tests/dos_cost.rs`).
* **H9** Test-suite gaps found by mutation testing (SECURITY_AUDIT_REPORT.md §8): 4 of 16
  security mutants survive the project's tests — empty trailing block accepted (M05),
  signature length unchecked (M07), stanza loop exits early (M12, timing), recipient key
  dropped from the wrap transcript (M16).
* **H10** The project's `read_keys` and `read_cards` fuzz targets cannot reach past the
  length check (1–10 byte seeds, 4 096-byte default limit, 13 912-byte keys): 44 million
  executions covered 41 edges. Seeded runs reach ~3 500. Add real seeds and `-max_len`
  to `fuzz/` and CI.

## False positives and non-findings (checked and ruled out)

* **Plugin argument injection.** Arguments are restricted (no control characters; the
  keychain plugin also restricts its item name) and passed as argv, not through a shell;
  the reference plugins pass the secret on stdin. No exfiltration path found.
* **sntrup keygen through ChaCha20Rng.** `rand_chacha` is pulled in, but only
  `generate_key_deterministic` uses it; Ropework calls `generate_key(SysRng)`. The comment
  in `kem.rs` is correct.
* **Invisible salamanders / multi-key collisions.** Seals are HMACs keyed by the derived
  keys, so they commit to the key; a file that opens to different plaintexts for two
  recipients needs a seal collision. The co-recipient *rewrite* (one recipient re-sealing
  data for others) works, but is documented in SPEC §10 and blocked by `--from`.
* **Cross-purpose KDF collisions.** The V3, passphrase, WRAP, DATA and PLUGIN labels are
  distinct and inputs have different lengths; no collision between purposes.
* **Error oracles.** All cryptographic failures return `DecryptionFailed`; `WrongSender`
  only follows a structurally valid file. No padding/format oracle found.
* **Stanza splicing, block reordering, truncation, extension, empty trailing block,
  signature stripping with `--from`.** All refused (`audit/tests/malformed_inputs.rs`).
* **First zeroization survey hit on NTRU.** Was the public part of the sntrup secret
  key, not a secret; the needle was moved and the survey is clean.

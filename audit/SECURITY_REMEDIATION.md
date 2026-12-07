# Ropework security remediation

Fixes for the confirmed findings in [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md). Each
finding was reproduced with its audit proof of concept before any change, a failing
regression test was added to the project's own test suite, and the finding is marked
resolved only once that test, and the original proof of concept, show the attack no longer
works.

**No change to the cryptographic construction or the file format.** No primitive was
replaced, no format version added, and every published test vector still matches
(`tools/check_spec.py`: 23/23 and 11/11). Files made before the fixes open exactly as
before. Two changes refuse inputs that used to be accepted (degenerate public keys, card
names with format characters); both are described below with their compatibility impact.

Nothing has been committed.

## Summary

| ID | Severity | Status | Fix |
|---|---|---|---|
| RW-AUDIT-01 | Medium | **Resolved for every public interface that takes a sender** (CLI, Rust `decrypt_verified`, C library, Python) | New `decrypt_verified` / `decrypt_verified_any` hold the data (memory up to a limit, or an anonymous temporary file) and release it only once every block and the signature are checked; the CLI uses it. Unsigned files are refused before any data is released (after the first block's seal authenticates the header). `decrypt_stream` keeps its documented streaming behaviour and now points to `decrypt_verified`; verified *streaming* is left to a planned format 5 |
| RW-AUDIT-06 | Medium | **Resolved** | Keychain and keyring plugins refuse to replace an existing item and read the item back |
| RW-AUDIT-05 | Low | **Resolved for keys that are visibly broken (heuristic; see remaining concerns)** | Structural checks on all four public-key parts: ML-KEM, HQC, RSA and NTRU Prime |
| RW-AUDIT-02 | Low | **Resolved** | FFI copies to an exact-size buffer and wipes the original |
| RW-AUDIT-03 | Low | **Resolved** | `find_key` checks the first block of a format 3 file even with one key |
| RW-AUDIT-04 | Low | **Resolved** | Card names refuse Unicode format characters (Cf, except ZWNJ/ZWJ) and separators (Zl, Zp) |
| H9 (test gaps) | Info | **Resolved** | Unit tests for the empty trailing block, short signed data and the recipient-key binding |

**Verification in short.** Every confirmed finding's regression test failed before its fix
and passes after; every applicable audit PoC now fails (the five library PoCs) or reports
"not reproduced" (the three CLI PoCs). The full workspace suite (152 tests), clippy
(native and wasm32, `-D warnings`), rustdoc, `check_spec` (23/23, 11/11), the Python
bindings (9/9, including Rust ↔ Python interoperability) and the release smoke test pass.
Fuzzing the final tree found nothing; fuzzing an intermediate tree found a flaw in the
first RW-AUDIT-01 fix, now fixed and covered by a test and a mutant. Every security mutant
that applies to the final code is killed except M12, a timing-only change covered by the
dudect measurements instead. Details in [Verification](#verification).

**This does not make Ropework cryptographically secure.** Tests, fuzzing and mutants show
that these specific attacks no longer work and that the tests would notice them coming
back. They say nothing about attacks no one has tried. The construction is still
unproven, its combination of primitives has had no external cryptanalysis, and the audit
was one reviewer's work.

---

## RW-AUDIT-01 — Plaintext from the wrong sender released before the sender check

**Original vulnerability.** `ropework decrypt FILE --key K --from SENDER.pub --out -`
wrote every byte of a file from anyone (unsigned, or signed by someone else) to standard
output, then failed. The library's `decrypt_stream` did the same for any `Write`.

**Root cause.** For unsigned files, the sender verdict was known from the header's
`signed` byte but applied only after all blocks had been written. For signed files, the
signature can only be checked after the last block, and the CLI streamed to stdout
regardless.

**Fix.** Option 1 of the two proposed in the first draft of this record (buffer before
release, no format change), approved by the user; option 2 (format 5) is being designed
separately and is not part of this remediation.
* `crates/ropework-core/src/file.rs`, new public API: `decrypt_verified(key, sender, input,
  output, hold)` and `decrypt_verified_any(keys, …)`, with `enum Hold { Memory { limit },
  TemporaryFile }`. They run the existing `decrypt_stream_any` into the holding place and
  copy to `output` only after it returns `Ok`, so nothing at all is written to `output`
  when any check fails (damage, truncation, wrong or missing signature, wrong sender).
  * `Hold::Memory { limit }`: a `Zeroizing<Vec<u8>>` that grows by copying into a new
    zeroizing buffer, so no earlier buffer is freed unwiped (a plain `Vec` would leave each
    reallocated buffer behind, the RW-AUDIT-02 pattern). Data past `limit` fails with
    `Error::Io(ErrorKind::FileTooLarge)` (no new `Error` variant, so no breaking change), and
    nothing is released. The buffer is wiped when dropped, on success and on failure.
  * `Hold::TemporaryFile` (not on wasm32): `tempfile::tempfile()`, created mode 0600 with
    `O_EXCL` and unlinked at once (or `O_TMPFILE` on Linux), so no other process can open it
    by name and the system frees it on close, also after a crash. Copied out through a
    zeroizing 64 KiB buffer rather than `std::io::copy`, whose buffer isn't wiped. On
    failure the file is dropped (discarded), not overwritten: on copy-on-write and
    flash storage an overwrite would not reach the old blocks anyway.
  * The `decrypt_stream` and `decrypt_stream_any` docs now say plainly that they write a
    signed file's data before its signature is checked, that it is all there even when the
    result is `WrongSender`, and that with a sender `decrypt_verified` is the one to use.
* `crates/ropework-core/src/file.rs` (`decrypt_stream_any`, new `refuse_unsigned`): if a
  sender is required and the header says the file is unsigned, check the first block's
  seal without writing anything, then return `WrongSender` (seal intact) or
  `DecryptionFailed` (seal broken). At most the first block and the read-ahead (2 × 65 600
  bytes) are read; nothing is released. The seal check is needed because the `signed` byte
  is authenticated only through the data keys, which are derived from the whole header.
  The first version of this fix, as the audit recommended, refused on the byte alone. The
  project's own fuzz target `open_signed_file` found the flaw in 5 executions: a genuine
  file from Ana with that byte flipped to 0 was reported as `WrongSender` ("not from Ana")
  instead of `DecryptionFailed` ("damaged"). Nothing was released, but the verdict was
  wrong, and it broke the target's invariant that any change to a signed file is reported
  as damage. Crash input: `audit/fuzz/artifacts/open_signed_file/crash-8ba7fa1a…` (3 bytes:
  flip byte 10 with 0x01).
* `crates/ropework-cli/src/main.rs` (decrypt): with `--from` and `--out -`, call
  `decrypt_verified_any(…, Hold::TemporaryFile)`. (An earlier draft of the fix did the same
  buffering inline in the CLI; it now uses the library so there is one implementation.)
  Without `--from`, or to a file, behaviour is unchanged: `--out FILE` already writes to a
  temporary file next to the output and deletes it on failure.
* The stdout error message now says "Throw away anything already written to standard
  output" instead of calling the output "incomplete".
* `crates/ropework-core/Cargo.toml`: `tempfile = "3.27.0"` for non-wasm targets. The CLI
  already depended on it at that version, so `Cargo.lock` gains only the edge and nothing
  is downloaded; the shipped binary's dependency set is unchanged. Library users on
  native targets now build `tempfile` too.
* The C library and Python needed no change: `rw_decrypt` already decrypts into a buffer
  of the file's size and returns it only on success, wiping it on failure.

**Construction impact.** None: no format, KDF or primitive change, and the new functions
call the same verification code. SPEC §9 step 7 already allowed holding data until every
block passed; `decrypt_verified` is that, applied to the signature as well. SPEC §9 step 6 gains the rule "if the reader requires a
particular sender and `signed` is 0, reject before releasing any data, after checking the
first block's seal". No verdict changes: every file that was accepted is still accepted,
every refused file is refused with the same error, and the only difference is that an
unsigned file opened with a sender is refused after one block instead of after all of them.

**Regression tests.**
* `crates/ropework-core/tests/security.rs`:
  `rw_audit_01_unsigned_file_is_refused_before_any_data_when_a_sender_is_expected`
  (nothing written; nothing read past the first block and the read-ahead of a 290 KB file),
  `rw_audit_01_a_signed_file_marked_unsigned_is_damaged_not_from_someone_else` (the fuzz
  crash, as a test: failed with `WrongSender` before the seal check was added),
  `rw_audit_01_files_signed_by_someone_else_are_still_refused`,
  `rw_audit_01_decrypt_verified_releases_nothing_that_fails_a_check` (both holds; unsigned,
  signed by Eve, Ana's cut short, Ana's last byte changed, a damaged file without a
  sender: zero `write` calls on the output; Ana's 280 KB file released whole),
  `rw_audit_01_decrypt_verified_in_memory_keeps_to_its_limit` (200 000 bytes: refused at a
  limit of 199 999 with nothing written, released at 200 000),
  `rw_audit_01_decrypt_verified_any_reports_the_key`, and
  `decrypt_stream_writes_signed_data_before_checking_it_as_documented` (the record of the
  documented streaming behaviour).
* `crates/ropework-cli/tests/security.rs`:
  `rw_audit_01_nothing_reaches_standard_output_from_the_wrong_sender` (unsigned and
  signed-by-Eve files: empty stdout; Ana's file: streams in full).
* `bindings/python/test_ropework.py`:
  `test_an_unsigned_file_is_refused_when_a_sender_is_required`,
  `test_files_move_between_python_and_the_command_line`.
* Audit: `audit/tests/f01_unverified_output.rs`: both `regression_*` tests run by default
  and pass; `regression_nothing_is_written_when_the_sender_check_fails` now goes through
  `decrypt_verified` with both holds, for the unsigned, signed-by-Eve and junk-signature
  files. `poc_unsigned_file_is_written_out_before_wrong_sender` fails (attack gone); the two
  signed-file `poc_*` tests still pass against `decrypt_stream`, as the record of its
  documented behaviour. `audit/poc/f01_cli_stdout.sh` reports nothing written.

**New attack surface reviewed.**
* *Disk:* with `Hold::TemporaryFile` (and so `ropework decrypt --from … --out -`), the
  plaintext reaches the system temporary folder's disk and is not wiped there. That is no
  worse than `--out FILE`, which already writes a temporary file next to the output, and
  better on crash (the file has no name from the start). On a system whose temporary
  folder is not encrypted, plaintext of signed files opened this way now reaches that
  disk; before, it reached a pipe. `Hold::Memory` avoids the disk, and the docs say so.
* *Memory exhaustion:* `Hold::Memory` is bounded by the caller's `limit`. It grows by
  doubling, so it can briefly hold two copies (up to 1.5 × `limit` in all, the old copy
  wiped on drop). `Hold::TemporaryFile` is bounded by disk space, as `--out FILE` is.
* *Latency, not new data:* nothing is released until the end of the file, so a consumer
  that needed the first bytes early must now wait, or use `decrypt_stream` and accept its
  documented behaviour. Nothing leaves sooner than before.
* *Error paths:* a write to `output` that fails *after* verification returns
  `Error::Io`; the data written by then is verified, so nothing unverified can leak. The
  limit error is an `Io` kind, so code that treats any `Io` error as "retry" could retry a
  file that will never fit; the docs name the kind.
* *Concurrency:* the temporary file is private to the process (anonymous, 0600); nothing
  else can open or replace it. The decrypt and the copy run in one call, so another
  thread can't race between verify and release.

The audit's `regression_unsigned_file_is_refused_before_any_block_is_read` passes; its
"nothing past the header" bound was corrected to "nothing released, nothing past the first
block", for the reason above.

**Remaining concerns.**
* `decrypt_stream` / `decrypt_stream_any` are unchanged in what they release: with a sender
  they still write a *signed* file's data before its signature is checked. That is now a
  documented property of a lower-level function with a safe alternative, not the only way
  to check a sender. It is still a trap for a caller who doesn't read the docs. Making
  `decrypt_stream` refuse a `sender` would break existing callers (the project's own tests,
  `ropework-lab`'s referee) and was not done; the maintainer may want to deprecate the
  `sender` argument there in a later release.
* Verified *streaming*, with release of data as it arrives, needs a format that commits to
  the data before it: **format 5 (signed header plus per-recipient block tags) is planned
  and being designed separately**, for review. It is not part of this remediation; the
  format, SPEC sections 7–9, `docs/proof.md` and `proofs/` were not touched.
* `Hold::Memory` reallocation wiping is reasoned from the code (each old buffer is a
  `Zeroizing<Vec>` dropped after the copy) and not observed with an allocator hook as
  RW-AUDIT-02's test does for the FFI.
* The temporary file's plaintext is not wiped from disk (see above).

## RW-AUDIT-06 — Locking a second key under the same plugin item destroyed the first

**Original vulnerability.** `ropework-plugin-macos-keychain` used `security
add-generic-password -U` (update if present), and `ropework-plugin-secret-service` used
`secret-tool store`, which replaces an item with the same attributes. Rotating a key with
the same `--lock-with macos-keychain:NAME`, or locking two keys with no item name (both
defaulting to `ropework`), overwrote the first key's unlock secret: the older key, and every
file sent to it, became unrecoverable.

**Root cause.** Item names were used as unique identifiers without checking uniqueness;
`-U` and `store` replace silently.

**Fix.** `plugins/ropework-plugin-macos-keychain`, `plugins/ropework-plugin-secret-service`:
`wrap` first looks the item up and refuses (exit 1, message "already has an item named …:
choose another name") if it exists; adds it without `-U`; then reads it back and fails
unless the stored value is the one just given (`security -i` does not report a failed
command in its exit status). Ropework's CLI already refuses to write any key file when the
plugin fails, and `rotate` makes the new key before writing the revocation, so a refused
`rotate` leaves no `new.key`, `new.pub` or `new.replaces.pub`. `docs/plugins.md` says each
key needs a new item name.

**Construction impact.** None (plugins are outside the format).

**Regression tests.** `crates/ropework-cli/tests/security.rs`:
`rw_audit_06_macos_keychain_plugin_never_replaces_an_item`,
`rw_audit_06_secret_service_plugin_never_replaces_an_item`. They run the **real** plugin
scripts against stand-ins for `security` and `secret-tool` that behave like the real tools
on the calls made (adding an existing item without `-U` fails, `security -i` continues
after a failed command, a missing lookup fails). Covered: rotate with a reused name is
refused and the old key still opens; a second key with the default name is refused;
rotate with a new name works and both keys open. Audit:
`audit/poc/f06_keychain_overwrite.sh` now reports "not reproduced".

**New attack surface reviewed.** The look-up before adding is a check-then-act race: if
another process creates the item in between, the add fails (no `-U`) and the read-back
detects the mismatch, so nothing is overwritten and no key file is written. The read-back
puts the unlock secret in a shell variable, where it already was. The error message names
the item, which is not secret (it is stored in the key file in the clear).

**Remaining concerns.** Not tested against the real macOS keychain or a real Secret
Service daemon (the project's plugins never were). Users who already rotated with a
reused name have lost the old key's unlock secret; no fix can recover it. SECURITY.md now
tells them to check.

## RW-AUDIT-05 — Degenerate KEM public keys accepted

**Original vulnerability.** `PublicKey::check` only ran one trial encapsulation per KEM, so
an ML-KEM key with `t = 0` and an RSA "modulus" that is a prime were accepted; anyone who
saw a file could recover those stanza secrets.

**Root cause.** Validation meant "parses and encapsulates", not "is not degenerate".

**Fix.** New module `crates/ropework-core/src/kem/sanity.rs`, called from
`PublicKey::check` (`keys.rs`) before the trial encapsulations:
* **ML-KEM-1024:** refuse if any value appears more than 16 times among the 1024
  coefficients of `t` (a real key: probability below 2^-60). Catches zero, constant,
  sparse and small-alphabet `t`.
* **HQC-256:** refuse if `s` has fewer than n/4 or more than 3n/4 bits set (a real key has
  ~n/2 ± a few hundred). Catches zero and all-ones `s`, which leave the message codeword
  with a removable error. HQC was not part of the original finding; this applies the same
  root-cause fix.
* **RSA-3072:** refuse a modulus that is even, not exactly 3072 bits, divisible by a prime
  below 50 000, a base-2 Fermat probable prime, or a perfect square. Uses `crypto-bigint`
  0.7.11 (already in `Cargo.lock` through `rsa`; added as a direct dependency of
  `ropework-core`, no new crate downloaded).
* **sntrup1277** (added after the first remediation): decode `h` with the NTRU Prime
  specification's Decode (round 3, section 3.5), written into `sanity.rs` because the
  library's decoder is private, and refuse if any value appears more than 13 times among
  its 1277 coefficients mod q = 7879 (a real key: probability below 2^-60; the 8 keys in
  `vectors/ntru-prime/sntrup1277.txt` have at most 4). Catches zero, constant, sparse and
  small `h`, which can let anyone recover `r` from the ciphertext Round(hr). Keys written
  by the library's known reduction bug (docs/audit/ntru-prime-reduction.md) decode to `h`
  with one coefficient off by one, and pass.

**Construction impact.** None to the format or the KDF. SPEC §4 now states the checks as
reader guidance. A key that fails them was never produced by Ropework's key generator.
Existing cards with such keys (none expected) would no longer be readable.

**Regression tests.** `crates/ropework-core/tests/security.rs`:
`rw_audit_05_degenerate_public_keys_are_refused` (ML-KEM `t` zero, constant and sparse;
HQC `s` zero; RSA prime, `2^3072 − 1`, even), `rw_audit_05_real_keys_pass_the_checks`
(20 fresh keys), and an all-zero NTRU Prime `h`, which the library accepts on its own
(checked by removing the new check: the test then fails). Unit tests in `kem::sanity`:
`the_sieve_finds_the_primes`; `decode_undoes_encode` (round trips, and the specification's
sizes 2067 and 1815); `decode_matches_the_second_implementation` (the SHA-256 of every
decoded coefficient of the 8 vector keys equals the one from `tools/check_ntru.py`, written
separately from the specification); `degenerate_ntru_keys_are_refused` (zero, constant 2,
2x^5, a small `h`, and 14 repeats of one value). Audit:
`regression_degenerate_keys_are_refused` passes; `audit/poc/f05_rsa_prime_modulus.py` is
refused at `encrypt`.

**New attack surface reviewed.** The checks run on public data only, so their timing is
irrelevant. Cost per key read: about 9.4 ms more (`PublicKey::from_bytes`: 2.4 ms on v0.5.0, 11.8 ms
with the checks; release build, idle Apple Silicon machine, 100 reads of 20 keys, two runs
each, `audit/tests/key_check_cost.rs`). Almost all of it is the 3072-bit Fermat test and
the trial division. That is paid once per card read, not per file byte. They can only refuse, never accept
something that was refused before. False refusal of a real key is below 2^-60 per check.

**Remaining concerns.** These are heuristics against *visibly* broken keys.
They cannot detect a key whose generator is dishonest: anyone who makes a key can make one
that looks random and still leaks (e.g. keep a copy of the secret, or choose an RSA modulus
with a 100-bit factor, or a higher prime power, or an NTRU Prime `h` built to leak with
few repeats). The sntrup1277 check was added later, with its own decoder. Its cost is not
re-measured; decoding 2067 bytes is far cheaper than the RSA checks. Full validation of a key requires its
secret; the honest statement, now in SECURITY.md, is that a key is only as trustworthy as
its owner.

## RW-AUDIT-02 — FFI freed an unwiped plaintext copy

**Original vulnerability.** `rw_decrypt` collected plaintext in a `Vec` with spare
capacity; `RwBytes::from_vec` called `into_boxed_slice`, which reallocated and freed the
old block with the plaintext still in it.

**Root cause.** `into_boxed_slice` shrinks by reallocation when `capacity > len`.

**Fix.** `crates/ropework-ffi/src/lib.rs` (`RwBytes::from_vec`): when `capacity != len`,
copy into an exact-size boxed slice and `zeroize` the original `Vec` (which wipes its whole
capacity) before it is dropped. Applies to every buffer the C library returns.

**Construction impact.** None.

**Regression tests.** `crates/ropework-ffi/tests/wiping.rs`:
`rw_audit_02_rw_decrypt_leaves_no_unwiped_plaintext_behind` (wrapping allocator; plaintext
of 16 B, 4 KiB, 100 KB, 300 KB; zero unwiped blocks freed). Audit:
`audit/tests/f02_ffi_plaintext_residue.rs` now finds 0 blocks (its `poc_` assertion fails,
as intended).

**New attack surface reviewed.** One extra copy and allocation per returned buffer; both
copies are wiped. The returned buffer is still wiped by `rw_bytes_free`.

**Remaining concerns.** Allocator behaviour outside Ropework (the C or Python caller's own
copies; Python `bytes` objects cannot be wiped, already documented).

## RW-AUDIT-03 — `find_key` / `inspect --key` reported any key for format 3 files

**Original vulnerability.** For a format 3 file and one candidate key, `find_header_key`
returned the key without checking, so `find_key` and `ropework inspect --key` reported a
match for any key.

**Root cause.** A shortcut meant for `decrypt` (which checks the first block while reading)
was shared with `find_key` (which reads nothing afterwards).

**Fix.** `crates/ropework-core/src/file.rs`: `find_header_key` takes `check_alone`;
`find_key` passes `true`, so a single key is checked against the first block's seal like
several keys are; `decrypt_stream_any` passes `false` (unchanged behaviour).

**Construction impact.** None.

**Regression tests.** `crates/ropework-core/tests/security.rs`:
`rw_audit_03_find_key_checks_format_3_files_with_one_key`;
`crates/ropework-cli/tests/security.rs`:
`rw_audit_03_inspect_does_not_claim_a_wrong_key_opens_a_format_3_file`. Audit:
`regression_find_key_checks_v3_files_with_one_key` passes.

**New attack surface reviewed.** `find_key` on a format 3 file with one key now reads the
first block (up to 64 KiB) and derives keys once, as it already did with two keys.

**Remaining concerns.** None.

## RW-AUDIT-04 — Card names accepted bidi overrides and invisible characters

**Original vulnerability.** `check_name` refused only `char::is_control` (Unicode Cc), so
U+202E and other bidirectional controls, U+200B, U+FEFF, U+2028/2029 were signed into cards
and printed.

**Root cause.** "Control character" was implemented as category Cc only.

**Fix.** `crates/ropework-core/src/card.rs`: new `Card::is_allowed_name`, used by
`check_name` (for both `Card::new` and `Card::from_bytes`) and by the CLI's `keygen`. It
refuses Cc, Zl, Zp and every Cf character (Unicode 16.0 list) except U+200C ZWNJ and U+200D
ZWJ, which Persian, Indic scripts and emoji need and which cannot reorder or break a line.
The CLI message still mentions control characters and now also invisible characters and
text-direction marks.

**Construction impact.** None to the format. Cards whose names hold the refused characters
no longer read; none are expected (the CLI never offered them on purpose).

**Regression tests.** `crates/ropework-core/tests/security.rs`:
`rw_audit_04_card_names_refuse_bidi_invisible_and_separator_characters` (13 refused, 6 real
names accepted, including Persian with ZWNJ and an emoji ZWJ sequence);
`crates/ropework-cli/tests/security.rs`: `rw_audit_04_keygen_refuses_a_name_that_reverses_text`;
Python `test_names_that_hide_or_reorder_text_are_refused`. Audit:
`regression_format_and_separator_characters_are_refused` passes.

**New attack surface reviewed.** None; the check only refuses more.

**Remaining concerns.** Names can still look alike (homoglyphs from different scripts,
ZWNJ/ZWJ); the fingerprint identifies a key, as SECURITY.md says. The plugin argument shown
by `inspect` still refuses only Cc; it comes from the user's own key file.

## H9 — Test-suite gaps found by mutation testing

Unit tests in `crates/ropework-core/src/file.rs`: `a_stanza_binds_the_recipient_key` (M16),
`a_signed_file_shorter_than_a_signature_is_refused` (M07),
`an_empty_block_after_the_first_is_refused` (M05). M12 (early exit from the stanza loop) is a
timing property, caught only by the ignored timing tests; unchanged.

## Not changed

* H10 (ineffective `read_keys`/`read_cards` fuzz seeds): the project's `fuzz/` corpus and
  CI were not changed. The audit's seeded runs are in `audit/fuzz/run_all.sh`; adding real
  seeds and `-max_len` to `fuzz/` and CI is recommended.
* Other hardening items (H1–H8) and theoretical concerns (T1–T5): not in scope of this
  remediation; listed in SECURITY_FINDINGS.md.

## Files changed

Production code (changed):

| File | Finding |
|---|---|
| `crates/ropework-core/src/file.rs` | RW-AUDIT-01 (`decrypt_verified`, `decrypt_verified_any`, `Hold`; unsigned refused after the first block's seal; API docs), RW-AUDIT-03 (`check_alone`); H9 unit tests |
| `crates/ropework-core/src/lib.rs` | RW-AUDIT-01 (exports the new API) |
| `crates/ropework-cli/src/main.rs` | RW-AUDIT-01 (`--from --out -` through `decrypt_verified_any`; stdout message), RW-AUDIT-04 (name check) |
| `crates/ropework-ffi/src/lib.rs` | RW-AUDIT-02 (`RwBytes::from_vec`) |
| `crates/ropework-core/src/card.rs` | RW-AUDIT-04 (`Card::is_allowed_name`, Cf/Zl/Zp list) |
| `crates/ropework-core/src/keys.rs` | RW-AUDIT-05 (calls the checks) |
| `crates/ropework-core/src/kem.rs` | RW-AUDIT-05 (declares the module) |
| `crates/ropework-core/src/kem/sanity.rs` (new) | RW-AUDIT-05 (the checks, and the NTRU Prime decoder) |
| `crates/ropework-core/Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock` | RW-AUDIT-05 (`crypto-bigint` 0.7.11), RW-AUDIT-01 (`tempfile` 3.27.0, non-wasm): both already locked by the workspace at those versions; `fuzz/Cargo.lock` gains `tempfile` and its 8 dependencies at the workspace's exact versions, resolved offline |
| `plugins/ropework-plugin-macos-keychain`, `plugins/ropework-plugin-secret-service` | RW-AUDIT-06 |

Documentation (changed): `SECURITY.md`, `SPEC.md` (§4 key checks, §9 step 6 sender rule;
no format change; §7–9's construction untouched), `README.md` (points senders to
`decrypt_verified`), `docs/plugins.md`.

Tests (new or added to):

| File | Tests |
|---|---|
| `crates/ropework-core/tests/security.rs` (new) | RW-AUDIT-01 (including `decrypt_verified` and the record of `decrypt_stream`), -03, -04, -05 |
| `crates/ropework-core/tests/data/prime3072.hex` (new) | fixture for RW-AUDIT-05 |
| `crates/ropework-cli/tests/security.rs` (new) | RW-AUDIT-01, -03, -04, -06 through the real command and plugins |
| `crates/ropework-ffi/tests/wiping.rs` (new) | RW-AUDIT-02 |
| `bindings/python/test_ropework.py` (3 tests added) | RW-AUDIT-01, -04, Rust ↔ Python interoperability |
| `crates/ropework-core/src/file.rs` (test module), `src/kem/sanity.rs` (test module) | H9, sieve |

No existing test was changed. One existing assertion (`lifecycle.rs`: the keygen error
mentions "control characters") constrained the new CLI message, which was worded to keep
it true.

Audit record (`audit/`): the two CLI PoCs were adjusted so they report a refusal instead of
crashing (`f05_rsa_prime_modulus.py`), and so the stand-in `security` behaves like the
real one on a missing item and on a failed command in `-i` mode
(`f06_keychain_overwrite.sh`; before, it answered every lookup with success, which the
unfixed plugin never asked). The mutation runner gained eight mutants that undo the fixes
(M09b, M17–M23) and a `MUTANTS=` filter. The `regression_*` tests for RW-AUDIT-01, -03,
-04 and -05 are no longer `#[ignore]`d; `regression_nothing_is_written_when_the_sender_check_fails`
now goes through `decrypt_verified`, and the unsigned-file bound was corrected (see
RW-AUDIT-01). `audit/SECURITY_FINDINGS.md` gained one remediation note (its recommended
unsigned check trusted an unauthenticated byte).

## Verification

All runs on macOS 26 (Darwin 25.6), Apple Silicon, Rust stable (MSRV 1.89), offline,
with the lockfiles (`--locked`).

| Check | Command | Result |
|---|---|---|
| New regression tests, before fixes | each test against the unfixed code | all fail (RW-AUDIT-01 tests: data released, or `WrongSender` for the flag flip; -02: unwiped copies found; -03: `Some(0)` for a stranger's key; -04: names accepted; -05: degenerate keys accepted; -06: rotate succeeds and the old key no longer opens) |
| Workspace tests | `cargo test --workspace --release --locked` | 152 passed, 0 failed, 4 ignored (measurements) |
| Core security tests | `cargo test -p ropework-core --test security` | 11 passed |
| CLI security tests | `cargo test -p ropework-cli --test security` | 5 passed (with stand-ins for `security` and `secret-tool`) |
| FFI wiping test | `cargo test -p ropework-ffi --test wiping` | passed (16 B to 300 KB) |
| Formatting | `cargo fmt --all --check`, fuzz crate too | clean |
| Clippy | `cargo clippy --workspace --all-targets --locked -- -D warnings`; `--target wasm32-unknown-unknown -p ropework-web` | clean, both |
| Docs | `RUSTDOCFLAGS=-D warnings cargo doc --no-deps` | clean |
| Published vectors | `python3 tools/check_spec.py --check vectors/format-4.txt vectors/format-3.txt` | 23 of 23, 11 of 11 |
| Python bindings | `python3 bindings/python/test_ropework.py` (release FFI) | 9 of 9, including files moving between Python and the CLI both ways |
| Smoke test | `tools/smoke.sh target/release/ropework` | passed |
| Audit PoCs (library) | `cd audit && cargo test` | the five `poc_*` tests for fixed attacks fail, by design; every `regression_*` test passes (none ignored now); the two signed-file `poc_*` tests pass, recording `decrypt_stream`'s documented behaviour |
| Audit PoCs (CLI) | `audit/poc/f01_cli_stdout.sh`, `f05_rsa_prime_modulus.py`, `f06_keychain_overwrite.sh` | `RESULT: not reproduced` (f01: 0 bytes reached the consumer) |
| Fuzzing | `SECONDS_PER_TARGET=60 audit/fuzz/run_all.sh`, ASan, 10 runs | Final tree: all exit 0, no artifacts. Intermediate tree: `open_signed_file` crash, fixed (RW-AUDIT-01). `audit/fuzz/results-after-fixes.txt` |
| Mutation | `audit/mutation/run_mutants.py` | 22 of 23 applicable mutants killed; M12 (timing only) survives as before; M09 superseded by M09b. All eight that undo a fix (M09b, M17–M23) are killed. `audit/mutation/results-after-fixes.txt` |
| Timing | dudect, `audit/tests/timing_extra.rs` | not re-run: no change touches decapsulation, seals or the stanza loop; values in the audit report stand |
| Key-check cost | `audit/tests/key_check_cost.rs` | 2.4 → 11.8 ms per public key read |

**Not verified.**
* The real macOS `security` and Linux `secret-tool` with the changed plugins: only
  stand-ins that imitate their documented behaviour. Run
  `audit/poc/f06_keychain_overwrite.sh` against a throwaway login keychain, and the same
  rotation on a Linux desktop, before release.
* Windows: `Hold::TemporaryFile` relies on `tempfile`'s Windows path (delete-on-close
  handle), not run here; CI runs the workspace tests on Windows.
* Linux: `O_TMPFILE` and the Secret Service plugin, not run here.
* `Hold::Memory`'s wiping on growth is reasoned from the code, not observed.

## Unresolved findings and residual risk

* **RW-AUDIT-01 (by design, documented):** `decrypt_stream` still streams a signed file's
  data before its signature is checked. Every interface that takes a sender now has a
  verified path, and the docs send senders there. Verified *streaming* awaits format 5,
  being designed separately.
* **RW-AUDIT-05 (heuristic):** degenerate-key checks are heuristics. A dishonest key owner
  can still publish a key that leaks. All four key-sharing parts are now checked.
* **Not findings, still risks:** the hardening items H1–H8 and H10 and the theoretical
  concerns T1–T5 in SECURITY_FINDINGS.md were out of this remediation's scope and are
  unchanged. Among them: a 255-stanza header costs about 1 s per key to reject (H8), and
  the timing results are evidence on one machine, not proof.
* The new temporary-file holding puts plaintext on the temporary folder's disk.

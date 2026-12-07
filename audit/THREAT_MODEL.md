# Ropework threat model (audit)

This is the model the audit attacked against. It is broader than SPEC.md section 10 and
`docs/proof.md`, which reason only about broken primitives.

## 1. Assets

| Asset | Why it matters |
|---|---|
| File plaintext `M` | Confidentiality goal |
| File integrity | A recipient must not accept a changed file |
| Sender authenticity | `--from` / `sender` must mean the named person wrote it |
| Private keys (all six parts) | Long-term; compromise opens every past file (no forward secrecy, documented) |
| File key `F`, stanza secrets `s1..s4`, wrap keys | Per-file; `F` also allows forging seals |
| Plugin secret `U`, passphrase | Unlock the private key |
| Availability of old keys | A lost key loses every file sent to it |

## 2. Adversaries

| ID | Adversary | Capabilities |
|---|---|---|
| A1 | Network / storage attacker | Reads, drops, reorders, edits any file bytes; can submit files to the victim's decrypt |
| A2 | Malicious sender | Encrypts anything to anyone; chooses headers, stanzas, block contents, signatures |
| A3 | Malicious co-recipient | Knows `F` for files sent to them and others; can reseal data |
| A4 | Key-supplier attacker | Hands the victim a crafted public key or card (e.g. "encrypt to me") |
| A5 | Cryptanalyst | Breaks some primitives (the lab's model): any subset of 10 components |
| A6 | Local co-tenant | Same machine, different user: timing, cache, leftover files |
| A7 | Memory attacker | Reads freed heap / swap / core dumps after the fact |
| A8 | Environment attacker | Controls `PATH`, environment variables, plugin outputs |
| A9 | Supply-chain | A bug in a dependency (in scope only as "is it integrated correctly") |

Out of scope: an attacker with live code execution as the user, hardware faults, the
OS RNG being malicious (noted as a single point of failure), attacks on external
services the plugins talk to.

## 3. Security goals and what breaks them

| Goal | Holds against | Fails against (by design, documented) | Fails against (found) |
|---|---|---|---|
| G1 Confidentiality | A1, A2, A3 (for others' files), A5 for all single failures | Fatal pairs (AES+ChaCha, SHA-2+SHA-3), co-recipients | A4 with a degenerate key leaks stanza secrets (RW-AUDIT-05); see §4 |
| G2 Integrity | A1, A5 singles | Co-recipients can change files for each other (unsigned) | — |
| G3 Authenticity with `--from` | A1, A2, A3 | Fatal signing pairs | Unverified data reaches stdout/`Write` before the sender check (RW-AUDIT-01) |
| G4 No release on failure | A1 (file output) | Streams (documented) | Sender failure after a complete, valid stream (RW-AUDIT-01) |
| G5 Key secrecy | A1, A2 (no oracle found), A6 (no timing leak measured) | Thief of key file | Plaintext residue in FFI heap (RW-AUDIT-02) |
| G6 Key availability | — | Plugin service loses its key | Rotate with same keychain name destroys old key (RW-AUDIT-06) |
| G7 Honest UI | — | — | `inspect --key` false positive (RW-AUDIT-03), spoofable names (RW-AUDIT-04) |

## 4. Assumptions the audit treated as unverified

* **XOR combiner independence.** The KDF output is `HMAC-SHA512 ⊕ HMAC-SHA3`. The proof
  argues it is a PRF if either is; this requires the broken half to be *independent* of
  the unbroken one. That is a modelling assumption, not a theorem about these hashes
  (UNPROVEN, not refuted).
* **All four KEMs contribute.** True only if the recipient's public key is honest. Nothing
  checks that each component is a well-formed, non-degenerate key (RW-AUDIT-05).
* **Implicit rejection is correct in the pre-release crates** (`hqc-kem`, `sntrup-kem`
  rc.0). Inspected, differential-tested only for ML-KEM against OpenSSL.
* **RSA fallback is branch-free.** The Ropework part is; aws-lc's OAEP decode is
  trusted. A timing test for Manger's distinction was added (`audit/tests/timing_extra.rs`).
* **OS RNG.** Single point of failure; a repeated RNG output gives identical `F` and
  keystream reuse across files. Outside the lab's model.
* **Argon2id / BLAKE2b** are outside the failure model.
* **QROM.** The proof is in the classical ROM for the hashes.

## 5. Trust in the "failure model" numbers

The project claims 10/10 single failures, 9/9 single failures after RSA is gone, and
40/45 pairs survive. These are reproduced in `audit/tests/failure_matrix.rs`, together
with triples and correlated events the project does not report. The lab's attacker is a
scripted strategy against a single-recipient, single-block, unsigned file, and its
"crypto" module re-implements the spec — so it tests the spec's argument, not the
production code. See SECURITY_AUDIT_REPORT.md §7.

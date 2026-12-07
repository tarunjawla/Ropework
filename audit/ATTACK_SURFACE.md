# Ropework attack surface (audit)

Every place attacker-influenced bytes or state enter, what the audit did to it, and the
result. "Fuzzed" means under AddressSanitizer with libFuzzer (`audit/fuzz/run_all.sh`).

## 1. Parsers

| Entry point | Input | Attacker | Tested by | Result |
|---|---|---|---|---|
| `decrypt`, `decrypt_stream(_any)` v4 | whole file | A1, A2, A3 | `fuzz/open_file`, `open_signed_file`, `audit/fuzz/open_multi`, `seal_semantics`, `audit/tests/malformed_inputs.rs` | No crash; all edits rejected; RW-AUDIT-01 on sender path |
| Same, format 3 | v3 file | A1, A2 | `audit/fuzz/open_v3`, `f03_find_key_v3.rs` | No crash; RW-AUDIT-03 |
| `find_key`, `inspect` | file | A1 | `f03_find_key_v3.rs` | RW-AUDIT-03 |
| `PublicKey::from_bytes` / `check` | public key, card | A4 | `fuzz/read_keys`, `read_cards`, `f05_degenerate_public_keys.rs` | No crash; degenerate keys accepted (RW-AUDIT-05) |
| `SecretKey::from_bytes` | key file | A8 (swapped file) | `fuzz/read_keys`, `malformed_inputs.rs` | No crash; trailing bytes accepted (info) |
| `Card::from_bytes`, revocations | card | A4 | `fuzz/read_cards`, `f04_card_names.rs` | No crash; RW-AUDIT-04 |
| Passphrase box `open_key` | key file + passphrase | A1 | `fuzz/read_keys` | No crash |
| Plugin-locked key `from_plugin_bytes` | key file, plugin output | A8 | code review | Header authenticated only after unwrap (by design: wrong `U` fails the seal) |
| FFI `rw_*` | raw buffers | A1, A2 | `audit/fuzz/ffi_boundary` | No `RW_ERR_PANIC`; RW-AUDIT-02 |

## 2. Cryptographic oracles

| Oracle | Question | Result |
|---|---|---|
| Stanza `V` check | Does time or error reveal which stanza matched? | Every stanza processed; timing test added (`timing_extra.rs`) |
| RSA OAEP | Manger-style "leading zero" distinction | Branch-free selection in Ropework; measured on replica |
| Seal comparison | Early exit? | `ct_eq` over 64 bytes before decryption |
| Errors | Distinct errors per failure reason? | `DecryptionFailed` for all crypto failures; `WrongSender` only after a valid file |
| KEM decapsulation | Do KEMs report failure? | No (implicit rejection / random fallback) |

## 3. Output and filesystem

| Path | Risk | Result |
|---|---|---|
| CLI `--out FILE` | Partial plaintext left on failure | Temp file + `persist_noclobber`; nothing left after an error (checked); SIGKILL leaves a temp file (info) |
| CLI `--out -` | Unverified plaintext on a pipe | **RW-AUDIT-01** |
| Library `decrypt_stream` | Same | Documented contract, but the sender verdict is known before the first block for unsigned files |
| FFI `rw_decrypt` | Plaintext residue | **RW-AUDIT-02** |
| Key files | Permissions, overwrite | `persist_noclobber`; not further audited |

## 4. Environment and processes

| Path | Risk | Result |
|---|---|---|
| `ROPEWORK_RECOVERY` | Silently adds recipients | Printed to stderr; hardening item |
| Plugins on `PATH` | Substituted plugin | Out of scope (A8 with PATH control = code execution) |
| Plugin arguments | Injection into `security`/`secret-tool`/cloud CLIs | No exfiltration path found in the reference plugins |
| Keychain / Secret Service plugins | Item overwrite | **RW-AUDIT-06** |

## 5. Side channels

| Channel | Coverage |
|---|---|
| KEM decapsulation timing (valid vs invalid) | Project's dudect tests (`timing.rs`), re-run by the audit |
| RSA Manger classes | `audit/tests/timing_extra.rs` |
| Stanza position | `audit/tests/timing_extra.rs` |
| Heap residue | `audit/tests/zeroization_survey.rs`, `f02_ffi_plaintext_residue.rs` |
| Stack residue, swap, core dumps | Not measured (limitation) |
| Cache / power / EM | Out of scope |

## 6. Resource exhaustion

| Input | Cost | Source |
|---|---|---|
| 255 random stanzas | 255 × 4 decapsulations per candidate key, before any rejection | `audit/tests/dos_cost.rs` (by design, SPEC §10) |
| Huge file | Streamed in 64 KiB blocks; `decrypt()` / FFI hold whole file | By design |

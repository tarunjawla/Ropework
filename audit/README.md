# Audit workspace

Independent security audit of Ropework v0.5.0, and the record of its remediation. Nothing
here is used by Ropework. The audit changed nothing outside `audit/`; the fixes that
followed are listed in [SECURITY_REMEDIATION.md](SECURITY_REMEDIATION.md). All keys are
generated on the fly or are throwaway fixtures; no real keys or keychains are touched.

## Documents

| File | Contents |
|---|---|
| [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) | The report: summary, assessment, coverage, results, remediation order |
| [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) | Each finding with PoC, root cause, remediation, regression test |
| [SECURITY_REMEDIATION.md](SECURITY_REMEDIATION.md) | What was fixed, how it was verified, what remains open |
| [FORMAT5_DESIGN_REVIEW.md](FORMAT5_DESIGN_REVIEW.md) | Attack on the proposed format 5 design and its Tamarin model; model variants in `format5/` |
| [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) | What the code does, traced from source |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, adversaries, goals, unverified assumptions |
| [ATTACK_SURFACE.md](ATTACK_SURFACE.md) | Every input, what was done to it, result |

## Layout

* `src/lib.rs` — an independent implementation of SPEC.md (KDF, seals, ciphers, stanza
  opening) used to build attacker files and for differential tests.
* `tests/` — PoCs (`f0N_*`, `poc_*` tests pass while the weakness exists; `regression_*`
  tests describe the safe behaviour; they were ignored until the fixes), differential tests, malformed inputs,
  zeroization survey, failure matrix, timing and DoS measurements (ignored by default).
* `poc/` — command-line PoCs against the release `ropework` binary.
* `fuzz/` — four new libFuzzer targets and `run_all.sh`, which runs them and the project's
  four under AddressSanitizer without touching `fuzz/corpus`.
* `mutation/run_mutants.py` — hand-written security mutants (16 from the audit, 8 that
  undo the fixes) run against the project's tests in a scratch copy of the repository.
* `fixtures/` — a 3072-bit prime for the RSA PoC; `fuzz/seeds/` — throwaway keys, cards
  and a revocation to seed the key and card fuzzers.
* `*/results-before-fixes.txt`, `*/results-after-fixes.txt` — fuzzing and mutation results
  on v0.5.0 and after remediation.

Since the fixes, the `regression_*` tests are no longer ignored and all pass, and five
`poc_*` tests **fail** because their attacks no longer work. The two `poc_*` tests for
*signed* files in `f01_unverified_output.rs` still pass: they record `decrypt_stream`'s
documented behaviour (it streams a signed file's data before checking the signature; the
fix is the new `decrypt_verified`, see RW-AUDIT-01 in SECURITY_REMEDIATION.md). So
`cargo test` in `audit/` reports those five failures by design. The CLI PoCs print
`RESULT: not reproduced`.

## Running

From the repository root:

```bash
cargo build --release -p ropework-cli
```

```bash
cd audit && cargo test --offline
```

```bash
cd audit && cargo test --offline regression_   # pass since the fixes
```

```bash
bash audit/poc/f01_cli_stdout.sh
```

```bash
bash audit/poc/f06_keychain_overwrite.sh
```

```bash
python3 -I audit/poc/f05_rsa_prime_modulus.py
```

```bash
cd audit && cargo test --release --offline --test timing_extra -- --ignored --nocapture --test-threads=1
```

```bash
cd audit && cargo test --release --offline --test dos_cost -- --ignored --nocapture
```

```bash
SECONDS_PER_TARGET=120 audit/fuzz/run_all.sh
```

```bash
python3 audit/mutation/run_mutants.py "$TMPDIR/ropework-mutants" results.txt
```

Costs: the test suite ~1-2 min; timing ~90 s; fuzzing ~8 × `SECONDS_PER_TARGET` plus a
build; mutation ~3 min plus 1-2 min per mutant.

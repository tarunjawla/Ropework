#!/usr/bin/env python3
"""Hand-picked security mutants, run against the project's own tests.

The production tree is never touched: the repository is copied to a scratch folder
(argument 1, default $TMPDIR/ropework-mutants) and each mutant is applied there, tested
with `cargo test --release` on the core, CLI and FFI crates, then reverted.

A mutant is "killed" if some test fails, "SURVIVED" if every test still passes. A
surviving mutant marks a security property the test suite does not check.

Cost: one release build of the workspace (~3 min) plus ~1-2 min per mutant.
"""
import os, shutil, subprocess, sys, time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WORK = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                       os.path.join(os.environ.get("TMPDIR", "/tmp"), "ropework-mutants"))
OUT = os.path.join(os.path.dirname(__file__), sys.argv[2] if len(sys.argv) > 2 else "results.txt")

CORE = "crates/ropework-core/src/"
# (id, what it breaks, [(file, old, new), ...])
MUTANTS = [
    ("M01", "block seal not checked at all",
     [(CORE + "block.rs", "if !bool::from(seal(keys, index, last, data).as_slice().ct_eq(given)) {",
       "if false && !bool::from(seal(keys, index, last, data).as_slice().ct_eq(given)) {")]),
    ("M02", "only the SHA-2 half of the block seal is compared",
     [(CORE + "block.rs", "if !bool::from(seal(keys, index, last, data).as_slice().ct_eq(given)) {",
       "if given.len() != 64 || !bool::from(seal(keys, index, last, data)[..32].ct_eq(&given[..32])) {")]),
    ("M03", "`last` flag left out of every seal (truncation undetectable)",
     [(CORE + "block.rs", "let parts: [&[u8]; 3] = [&index, &last, encrypted];",
       "let _ = last; let last = [0u8]; let parts: [&[u8]; 3] = [&index, &last, encrypted];")]),
    ("M04", "block index left out of every seal (reordering undetectable)",
     [(CORE + "block.rs", "let parts: [&[u8]; 3] = [&index, &last, encrypted];",
       "let _ = index; let index = [0u8; 8]; let parts: [&[u8]; 3] = [&index, &last, encrypted];")]),
    ("M05", "empty trailing block accepted",
     [(CORE + "file.rs", "if !open(keys, index, last, data, seal) || (data.is_empty() && index > 0) {",
       "if !open(keys, index, last, data, seal) {")]),
    ("M06", "header not bound into the data keys (both sides)",
     [(CORE + "file.rs", "let keys = derive(DATA, &[&file_key], &[&header]);",
       "let keys = derive(DATA, &[&file_key], &[&header[..START]]);"),
      (CORE + "file.rs", "let keys = derive(DATA, &[&file_key], &[&bytes]);",
       "let keys = derive(DATA, &[&file_key], &[&bytes[..START]]);")]),
    ("M07", "signed file with short data accepted (signature length unchecked)",
     [(CORE + "file.rs", "if signature.len() != SIGNATURE {", "if false {")]),
    ("M08", "signature verification result ignored",
     [(CORE + "file.rs", "if !verify(sign, summary, &signature) {", "if false && !verify(sign, summary, &signature) {")]),
    ("M09", "unsigned file accepted when a sender is required",
     [(CORE + "file.rs", "Some(_) => Err(Error::WrongSender),",
       "Some(_) => Ok(Opened { key: header.key, signed: false }),")]),
    ("M10", "only ML-DSA verified (SLH-DSA ignored)",
     [(CORE + "sign.rs", "        slh_dsa\n            .verify(&message, &SlhDsaSignature::try_from(sig2).ok()?)\n            .ok()",
       "        let _ = (slh_dsa, sig2);\n        Some(())")]),
    ("M11", "RSA fallback fixed (all zero) instead of random",
     [(CORE + "kem/rsa.rs", "let mut secret = random::<32>()?;",
       "let mut secret = random::<32>()?;\n        secret.iter_mut().for_each(|b| *b = 0);")]),
    ("M12", "stanza loop stops at the first match (timing reveals position)",
     [(CORE + "file.rs", "if file_key.is_none() {\n                    file_key = found;\n                }",
       "if found.is_some() {\n                    file_key = found;\n                    break;\n                }")]),
    ("M13", "KDF drops the SHA-3 half",
     [(CORE + "kdf.rs", "out.iter_mut().zip(other.iter()).for_each(|(a, b)| *a ^= b);", "let _ = other;")]),
    ("M14", "every block marked last on both sides",
     [(CORE + "file.rs", "handle(index, next_len == 0, &mut block[..len])?;", "handle(index, true, &mut block[..len])?;")]),
    ("M15", "stanza seal not checked (first stanza always used)",
     [(CORE + "file.rs", "Ok(bool::from(intact).then(|| pad(&keys, wrapped)))",
       "let _ = intact; Ok(Some(pad(&keys, wrapped)))")]),
    ("M16", "recipient public key left out of the wrap transcript (both sides)",
     [(CORE + "file.rs", "&[PREFIX, &ciphertexts, &recipient.0],", "&[PREFIX, &ciphertexts],"),
      # Anchored by indentation: a unit test recomputes the same transcript on purpose.
      (CORE + "file.rs", "\n    let keys = derive(WRAP, &secrets.each_ref(), &[PREFIX, ciphertexts, recipient]);",
       "\n    let keys = derive(WRAP, &secrets.each_ref(), &[PREFIX, ciphertexts]); let _ = recipient;")]),
    # Added after remediation: each undoes one fix, and the new regression tests must
    # notice. M09 no longer applies to the fixed code; M09b is its equivalent.
    ("M09b", "unsigned file accepted when a sender is required (fixed code)",
     [(CORE + "file.rs", "if sender.is_some() {\n            return Err(Error::WrongSender);",
       "if false {\n            return Err(Error::WrongSender);")]),
    ("M17", "RW-AUDIT-03 undone: find_key trusts a single format 3 key",
     [(CORE + "file.rs", "if candidates.len() == 1 && !check_alone {", "if candidates.len() == 1 {")]),
    ("M18", "RW-AUDIT-05 undone: public key sanity checks skipped",
     [(CORE + "keys.rs", "if !sound {", "if false && !sound {")]),
    ("M19", "RW-AUDIT-04 undone: only control characters refused in names",
     [(CORE + "card.rs", "name.len() <= MAX_NAME && !name.chars().any(hides_or_moves_text)",
       "name.len() <= MAX_NAME && !name.chars().any(char::is_control)")]),
    ("M20", "RW-AUDIT-02 undone: FFI shrinks without wiping",
     [("crates/ropework-ffi/src/lib.rs", "let boxed: Box<[u8]> = if bytes.len() == bytes.capacity() {",
       "let boxed: Box<[u8]> = if true {")]),
    ("M21", "unsigned-file refusal trusts the unauthenticated `signed` byte",
     [(CORE + "file.rs", "Err(if open(keys, index, last, data, seal) {", "Err(if true {")]),
    ("M22", "decrypt_verified (in memory) streams to the output before checking",
     [(CORE + "file.rs", "let opened = decrypt_stream_any(keys, sender, input, &mut held)?;\n            output.write_all(&held.data)?;",
       "let opened = decrypt_stream_any(keys, sender, input, &mut output)?;\n            output.write_all(&held.data)?;")]),
    ("M23", "decrypt_verified (temporary file) streams to the output before checking",
     [(CORE + "file.rs", "let opened = decrypt_stream_any(keys, sender, input, &mut held)?;\n            held.seek(",
       "let opened = decrypt_stream_any(keys, sender, input, &mut output)?;\n            held.seek(")]),
]
# MUTANTS=M16,M21 runs only those.
if os.environ.get("MUTANTS"):
    MUTANTS = [m for m in MUTANTS if m[0] in os.environ["MUTANTS"].split(",")]


def sh(cmd, cwd, log):
    with open(log, "a") as f:
        f.write(f"\n$ {' '.join(cmd)}\n")
        f.flush()
        return subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT).returncode


def main():
    if not os.path.isdir(WORK):
        ignore = shutil.ignore_patterns("target", ".git", "audit", "corpus", "artifacts", "pkg", "node_modules")
        shutil.copytree(REPO, WORK, ignore=ignore)
    env_target = os.path.join(WORK, "target")
    os.environ["CARGO_TARGET_DIR"] = env_target
    log = os.path.join(WORK, "mutants.log")
    test = ["cargo", "test", "--release", "--offline", "--locked",
            "-p", "ropework-core", "-p", "ropework-cli", "-p", "ropework-ffi"]
    results = []
    t0 = time.time()
    base = sh(test, WORK, log)
    results.append(f"baseline: {'pass' if base == 0 else 'FAIL'} ({time.time() - t0:.0f} s)")
    print(results[-1], flush=True)
    if base != 0:
        sys.exit("baseline fails; mutants would mean nothing")
    for mid, what, edits in MUTANTS:
        saved = {}
        ok = True
        for path, old, new in edits:
            full = os.path.join(WORK, path)
            text = open(full).read()
            saved.setdefault(full, text)
            if text.count(old) != 1:
                ok = False
                break
            open(full, "w").write(text.replace(old, new))
        if not ok:
            verdict = "NOT APPLIED (pattern not found once)"
        else:
            t = time.time()
            if sh(test + ["--no-run"], WORK, log) != 0:
                verdict = "BUILD FAILED (mutant invalid)"
            else:
                code = sh(test, WORK, log)
                verdict = ("killed" if code != 0 else "SURVIVED") + f" ({time.time() - t:.0f} s)"
        for full, text in saved.items():
            open(full, "w").write(text)
        results.append(f"{mid} {verdict:<28} {what}")
        print(results[-1], flush=True)
        with open(OUT, "w") as f:
            f.write("\n".join(results) + "\n")
    results.append(f"total {time.time() - t0:.0f} s")
    with open(OUT, "w") as f:
        f.write("\n".join(results) + "\n")


if __name__ == "__main__":
    main()

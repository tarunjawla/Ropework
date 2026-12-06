# Security

Ropework is an experiment. It has a written security argument, in
[docs/proof.md](docs/proof.md), but no independent audit and no machine-checked proof.

See section 10 of [SPEC.md](SPEC.md) for known limits. Side-channel protection, such as
resistance to timing attacks, depends on the libraries used. The HQC and NTRU Prime
libraries are release candidates. The web lab uses a different RSA library with weaker
timing protection, which doesn't matter there because its keys are thrown away.

## Found so far

- **December 2026: out-of-bounds read in sntrup-kem 0.1.0-rc.0 on ARM64.** Found by the
  `open_file` fuzzer under AddressSanitizer. The NEON polynomial multiply loads 8 bytes
  where it uses 4, reading 4 bytes past a buffer during every NTRU Prime decapsulation on
  ARM64, including Apple Silicon. The extra bytes are discarded, so results were correct
  and nothing leaked, but it is undefined behaviour. Ropework now turns on the crate's
  `force-scalar` feature, which uses its plain Rust code on every system, until a fixed
  release is out. x86-64 builds were not affected.

- **December 2026: a design flaw caught before release.** The first draft of format 4
  encrypted the file key with AES and ChaCha20. The lab showed that breaking both ciphers
  would then let an attacker change files, not just read them, because the file key gives
  the seal keys. The released format pads the file key with a derived key instead. No
  released version had the flaw.
- **December 2026: hardening.** The RSA fallback now chooses between the real and random
  secret without branching. Signatures are hedged. Timing tests for all four
  decapsulations run in CI; they pass, which is evidence against measurable leaks on the
  test machines, not proof that none exist. HQC has a history of timing attacks on its
  implementations, and the `hqc-kem` crate is unaudited.

## Keys and plugins

- **Key cards** bind a name and expiry date to a key with the key's own signatures. They
  don't prove who the owner is: compare fingerprints with them over another channel.
  Names with control characters are refused, so a card can't rewrite what a terminal shows.
- **Revocations** are signed by the key they revoke, and include it in what is signed, so
  only the key's owner can make one and it can't be moved to another key. They only help
  if the revoked card reaches the people who use it; there is no key server.
- **Plugins** run as separate programs, found on the `PATH` under a fixed name prefix,
  with names limited to `a-z`, `0-9` and `-`. The unlock key passes through their standard
  input and output, never their command line. A plugin, and the account it uses, can open
  the private key: treat them as part of the key's protection. The reference plugins in
  `plugins/` are tested only against a stand-in service.
- **The C library** catches panics at the boundary, wipes the buffers it returns when they
  are freed, and needs its callers to keep to the pointer rules in `ropework.h`. Python
  can't wipe its own copies of keys.

## Reporting

Found a problem? Please open an issue. There are no real users to protect yet, so public
reports are welcome.

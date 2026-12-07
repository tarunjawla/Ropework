# Security

Ropework is an experiment. It has a written security argument, in
[docs/proof.md](docs/proof.md), and a symbolic model of its key combiner checked by the
Tamarin prover ([proofs](proofs)), but no independent audit. The material for an audit is
in [docs/audit](docs/audit).

See section 10 of [SPEC.md](SPEC.md) for known limits. Side-channel protection, such as
resistance to timing attacks, depends on the libraries used. The HQC and NTRU Prime
libraries are release candidates. The web lab uses a different RSA library with weaker
timing protection, which doesn't matter there because its keys are thrown away.

## Found so far

- **December 2026: sntrup-kem 0.1.0-rc.0 reduces mod q wrongly for sntrup1277.** Found by
  a second implementation of NTRU Prime written from the specification
  ([tools/check_ntru.py](tools/check_ntru.py)). One of the library's reduction constants
  is 34064 where it should be 34070, so -3939 mod q comes out as 3940. About 15% of
  NTRU Prime keys and ciphertexts therefore differ from the specification. Ropework's
  files are not affected, because the sender and the recipient use the same library, and
  this is not a known weakness. But a fixed library would not open about one file in seven
  that the current one made. So Ropework pins this exact version until it can keep the old
  one for opening existing files. Reported upstream as
  [RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437). Details:
  [docs/audit/ntru-prime-reduction.md](docs/audit/ntru-prime-reduction.md).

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
- **December 2026: independent security audit.** Six findings, all fixed. Details and proofs of concept are in
  [audit/SECURITY_FINDINGS.md](audit/SECURITY_FINDINGS.md) and
  [audit/SECURITY_REMEDIATION.md](audit/SECURITY_REMEDIATION.md). The two medium ones:
  `decrypt --from ... --out -` wrote a file from anyone to standard output before finding
  it wasn't from the named sender; and the macOS keychain and Linux keyring plugins
  replaced an existing item, so rotating a key under the same item name made the old key
  impossible to open. If you rotated a plugin-locked key this way, check that the old key
  still opens. The low ones: degenerate public keys were accepted, the C library freed an
  unwiped copy of decrypted data, `inspect --key` said any one key opened a format 3 file,
  and card names could hold text-direction and invisible characters. For Rust programs,
  the new `decrypt_verified` releases data only once the file and its sender are checked;
  `decrypt_stream` still streams a signed file's data before its signature can be
  checked, as a single pass of format 4 must, and says so. A later format may sign the
  data up front so that it can be checked as it streams.
- **December 2026: hardening.** The RSA fallback now chooses between the real and random
  secret without branching. Signatures are hedged. Timing tests for all four
  decapsulations run in CI; they pass, which is evidence against measurable leaks on the
  test machines, not proof that none exist. HQC has a history of timing attacks on its
  implementations, and the `hqc-kem` crate is unaudited.

## Keys and plugins

- **Key cards** bind a name and expiry date to a key with the key's own signatures. They
  don't prove who the owner is: compare fingerprints with them over another channel.
  Names with control characters, bidirectional overrides, invisible format characters or
  line and paragraph separators are refused, so a card can't rewrite, reorder or hide what
  a terminal shows. The zero-width joiner and non-joiner are allowed, because some
  scripts need them; names can still look alike (as with similar letters from different
  alphabets), so the fingerprint, not the name, identifies a key.
- **Public keys** are checked when read. Parts whose secret anyone could recover from a
  file are refused: an ML-KEM key whose `t` is degenerate, an HQC key whose `s` has far too
  few or too many bits set, an RSA modulus that is even, prime, a square, or has a
  factor below 50 000, and an NTRU Prime key whose `h` repeats a value more than 13 times.
  These checks catch broken keys, not dishonest ones: whoever makes a
  key can always make one that leaks, so a key is only as trustworthy as its owner.
- **Revocations** are signed by the key they revoke, and include it in what is signed, so
  only the key's owner can make one and it can't be moved to another key. They only help
  if the revoked card reaches the people who use it; there is no key server.
- **Plugins** run as separate programs, found on the `PATH` under a fixed name prefix,
  with names limited to `a-z`, `0-9` and `-`. The unlock key passes through their standard
  input and output, never their command line. A plugin, and the account it uses, can open
  the private key: treat them as part of the key's protection. The reference plugins in
  `plugins/` are tested only against a stand-in service. The keychain and keyring plugins
  refuse to reuse an item name, so locking a new key can never replace the item that
  unlocks an older one.
- **The C library** catches panics at the boundary, wipes the buffers it returns when they
  are freed, wipes the working copies it makes on the way, and needs its callers to keep to
  the pointer rules in `ropework.h`. Python can't wipe its own copies of keys.
- **Checking the sender.** A signature can only be checked at the end of a file, so with
  a sender every interface holds the data until it is checked: `ropework decrypt --from`
  (in a temporary file that the system deletes when it is closed, for `--out -`), the
  Rust function `decrypt_verified` (in memory up to a limit, or in such a temporary file),
  and the C library and Python (in memory). If any check fails, nothing is released. The
  temporary file's contents reach the disk and are not wiped there. The Rust function
  `decrypt_stream` is the exception: it writes a signed file's data before checking the
  signature, so with a sender use `decrypt_verified` unless the data is needed sooner
  and can be thrown away. A file that isn't signed is refused before any of it is
  released, once the first block's seal shows the header wasn't changed.

## Reporting

Found a problem? There are no real users to protect yet, so public issues are welcome.

To report a vulnerability privately, use GitHub's private vulnerability reporting: the
[report a vulnerability](https://github.com/tarunjawla/Ropework/security/advisories/new) page, or the
Security tab, then "Report a vulnerability". Only you and the maintainer see the report.
Once a fix is out, it can be published as a security advisory. Please report this way
during a paid audit, or if a weakness could affect files people have already made.

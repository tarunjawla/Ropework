# Draft: OTF Security Lab request

**Not sent. Notes for the maintainer, not finished text.** The Open Technology Fund's
Security Lab (formerly the Red Team Lab) funds free security audits and design reviews for
internet freedom projects. Its application form is at https://apply.opentech.fund/security-lab/
and needs a login, so the exact questions weren't visible. Adjust these notes to the form
when you see it. These notes were prepared with an AI assistant: write the final text in
your own words, and say so if the form asks.

What's known from the lab's public pages, checked on 2026-12-06:

- It funds "software security audits", "expert help with tackling known security issues",
  and "security architecture and design reviews". The page says "Get a free audit".
- Eligibility: "If your tool contributes to internet freedom anywhere in the world, we'd
  love to hear from you." Projects OTF doesn't fund may apply. Individuals must be 18 or
  older.
- Results are published after a responsible-disclosure period.
- Its auditors include Radically Open Security, Include Security, SRLabs, 7ASecurity,
  Subgraph and others.
- No deadline is published. Applications appear to be accepted at any time.

## Be realistic

The lab favours tools that people at risk already use. Ropework has no users yet, and its
README tells people not to protect real files with it until it's audited. That is the
honest position, and the form should say so. The strongest request is therefore a
**security architecture and design review** of the cryptography, which suits an
early-stage project better than a full code audit, rather than a code audit alone.

## Points for each likely section

### The project

- File encryption in Rust: a command-line tool, a library, a C library and Python bindings.
- Every layer uses two or more unrelated algorithms, so a file stays secret, unchanged and
  provably from its sender if any one of 10 algorithms breaks, or a whole hash family does:
  - key sharing: ML-KEM-1024, HQC-5, RSA-3072 and NTRU Prime;
  - key derivation and seals: HMAC-SHA-512 and HMAC-SHA3-256;
  - encryption: AES-256 and ChaCha20;
  - signatures: ML-DSA-87 and SLH-DSA.
- Repository: https://github.com/tarunjawla/Ropework. Licence: MIT or Apache-2.0.

### Why it matters for internet freedom

- **"Harvest now, decrypt later."** Adversaries can store encrypted files today and read
  them once quantum computers or new attacks arrive. Journalists' source material,
  activists' records and human-rights documentation need to stay secret for decades, long
  after today's algorithms may fall.
- **New algorithms are young.** SIKE was broken in 2022 on a laptop while it was a
  finalist in the US standards process. Ropework's design means one surprise break,
  including of a whole hash family, doesn't expose files.
- **Open and checkable.** Everything is public: the specification, a security argument,
  machine-checked models, test vectors reproduced by a second implementation, and a lab
  that breaks algorithms on purpose.
- Be careful not to overclaim. It is a tool for the future, not one in use today.

### What review is wanted

In priority order (full scope and questions in docs/audit/README.md):

1. **Design review of the cryptography:**
   - the key combiner: is it secure against chosen-ciphertext attacks when only one of the
     four KEMs is?
   - the proposed format 5 streaming sender check (docs/design/format-5.md);
   - the failure model behind "survives any one break".
2. **Code review of the core:**
   - the key combiner and file handling, about 1,000 lines of Rust;
   - KEM failure handling;
   - signatures and key cards.
3. The C interface and the command-line tool, if time allows.

### Security work so far

- A written security argument (docs/proof.md).
- Tamarin models: 5 verified lemmas for the format 4 combiner, and 6 for the proposed
  format 5 sender check, with weakened versions shown to fail.
- Test vectors reproduced by an independent Python implementation, and a second
  implementation of NTRU Prime decapsulation.
- Fuzzing under AddressSanitizer on x86-64 and ARM64, dudect-style timing tests, and
  mutation testing.
- An internal adversarial audit (audit/) that found 6 issues: 2 medium and 4 low. All are
  fixed, each with a regression test; the public-key checks are heuristics that catch
  visibly broken keys. It found no way to read a file without the key, forge a file, or
  recover a key.
- Two bugs found in a dependency, RustCrypto's NTRU Prime crate: an out-of-bounds read on
  ARM64, and a wrong reduction constant, reported as
  https://github.com/RustCrypto/KEMs/issues/437.
- Private vulnerability reporting is turned on for the repository.

### Who is behind it

_In your own words: your background, that you are the sole maintainer, and how to reach
you. Say that the code was written with an AI coding assistant and how it is checked (see
"Security work so far")._

### After the review

- Fix the findings and publish the report with the fixes.
- Change the README's "don't use it for real files" warning only after the review, the
  fixes and a re-check, and say plainly what was reviewed.

## Before sending

- Commit the internal audit, its fixes, and the format 5 design and its review, so the
  reviewers can see them.
- If OTF says Ropework is too early, ask whether a design review alone is possible, and
  apply to NLnet (nlnet-application.md) in the meantime.

# Draft: request for a funded audit

**Not sent.** This is a draft of what an application to an audit-funding body would say:
for example OSTIF (Open Source Technology Improvement Fund), or a security firm's
open-source program. Each program has its own form; copy the parts it asks for. The
maintainer fills in the contact details and decides where, and whether, to apply.

---

**Project.** Ropework, https://github.com/tarunjawla/Ropework. Experimental post-quantum
file encryption in Rust. Licence: as in the repository.

**Maintainer.** _(name and contact, filled in by the maintainer)_

**What it is.** A file format, Rust library, command-line tool and C interface. Every
cryptographic layer has two or more algorithms, from both the SHA-2 and SHA-3 families:

- key sharing: ML-KEM-1024, HQC-5, RSA-3072 and NTRU Prime;
- key derivation and seals: HMAC-SHA-512 and HMAC-SHA3-256;
- encryption: AES-256 and ChaCha20;
- signatures: ML-DSA-87 and SLH-DSA.

A file stays secret, unchanged and provably from its sender if any one algorithm breaks,
or all of one hash family. A "break it" lab tests this against the real code.

**Why an audit now.** Post-quantum migration is happening now, and hybrid designs are
becoming common (age, OpenPGP RFC 9980, TLS). Ropework explores the far end of that: what
it takes to survive an unexpected break of a new algorithm *or* a hash family, and what
that costs in size and speed. The design is complete and documented, and our own checking
is as far as we can take it alone:

- a written security argument in the random oracle model (docs/proof.md);
- a Tamarin model of the key combiner (proofs/);
- test vectors rebuilt by an independent Python implementation of the format, and a
  second, independent implementation of NTRU Prime decapsulation;
- fuzzing on x86-64 and ARM64, timing tests for every decapsulation, and CI on Linux,
  macOS and Windows;
- releases with build provenance and an SBOM.

Those checks have already found two bugs in a dependency, the `sntrup-kem` NTRU Prime
library (docs/audit/README.md, section 6). They can't find mistakes in our own reasoning,
which is what we most need a reviewer for.

**Scope.** Priority 1, about 1,000 lines of Rust plus the specification and the proof:

- the format (SPEC.md) and the security argument (docs/proof.md);
- the key combiner and file handling;
- how the four KEMs are used and how their failures are handled.

Priority 2 (about 1,100 lines): signatures, key files, passphrases, plugin locks, key
cards. Priority 3 (about 1,550 lines): the C interface and the command-line tool. The full
scope, threat model and list of questions are in docs/audit/README.md.

**Deliverables wanted.**

- A report on the design and the code, published with the fixes.
- An opinion on the combiner: does it keep chosen-ciphertext security when only one of
  the four KEMs is secure?

**Users.** None that depend on it yet. The README tells people not to protect real files
with it until it has been audited. The audit decides whether that can change.

**Funding requested.** _(to be filled in after a quote from an audit firm)_

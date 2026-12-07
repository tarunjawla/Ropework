# Draft: NLnet proposal (Restack fund)

**Not sent. Notes for the maintainer to write the proposal from, not finished text.**
NLnet's form asks "Did you use generative AI in writing this proposal?" and says proposals
"should be made by humans, not AI". These notes were prepared with an AI assistant. Write
the answers in your own words, and answer the AI questions honestly (section 4).

- **Fund:** Restack (https://nlnet.nl/restack/). Its scope includes "full stack security"
  and "trust enhancing technologies", and its eligible activities include "formal security
  proofs, security audits". CodeSupply, the other open call, is about software metadata
  and doesn't fit.
- **Deadline:** 3 January 2027, 12:00 CET. Calls close on the 3rd of every odd month, so 3
  March 2027 is the fallback.
- **Before you start:** the form needs a security token. Email `token-request@nlnet.nl`;
  the token arrives in about 15 minutes.
- **Amount:** a first proposal can ask for €5,000 to €50,000. NLnet pays cost-recovery
  rates, not commercial ones.
- **European dimension:** Restack expects at least 60% of the money to go to people from
  Horizon Europe-eligible countries. Exceptions are possible for exceptional quality or
  unique expertise. If you live outside those countries, say how the project serves
  Europe, or bring in a European collaborator.
- **Security audit:** NLnet grantees can ask Radically Open Security for an audit as a free
  support service, first come, first served. It isn't part of the grant amount, but say in
  the proposal that you want one.

Checked on 2026-12-06 from nlnet.nl. Check again before submitting.

## 1. Form fields

### Proposal title

Suggestion: *Ropework: file encryption that survives a broken algorithm, ready for audit*.

### Project website(s) / repositories

https://github.com/tarunjawla/Ropework

### Summary (max 1,000 characters)

Points to make:

- Ropework is file encryption in Rust where every layer uses two or more unrelated
  algorithms, from both the SHA-2 and SHA-3 families. A file stays secret, unchanged and
  signed if any one of its 10 algorithms breaks, or a whole hash family does.
- Why it matters: post-quantum algorithms are young (SIKE and Rainbow fell in 2022), and
  files stored today can be decrypted later. age and OpenPGP RFC 9980 survive one of two
  key algorithms failing, but not a hash family or a cipher.
- The project: finish format 5, which lets readers check the sender of each block as it
  streams, and switch to a specification-compliant NTRU Prime. Prove both, then have the
  whole design audited.
- Expected results: format 5 with a written proof and a machine-checked model, test
  vectors with a second implementation, compliant NTRU Prime with key migration, an
  independent audit report with fixes, and a stable 1.0 format.

### Requested amount

_Fill in after deciding your rate and the tasks below._

### Budget breakdown (max 4,000 characters)

The form asks which tasks you'll do, roughly how long each takes, the rate you used, and
any expenses. Suggested tasks, with effort estimates to adjust:

| # | Task | Result | Effort (days) |
|---|---|---|---|
| 1 | Format 5 design: resolve review findings and open questions, full proof in docs/proof.md, Tamarin model with several recipients | Reviewed design, proof, model in CI | 10–15 |
| 2 | Implement format 5: reader for formats 3, 4 and 5, writer for 5, verified streaming in the CLI, C library and Python | Release with format 5 | 15–20 |
| 3 | Format 5 test vectors and the Python second implementation | Vectors reproduced by two implementations | 5–8 |
| 4 | Compliant NTRU Prime: switch the library (or carry a patched copy), key card version 5, `ropework key upgrade`, migration guide | Keys and files that match the specification | 8–12 |
| 5 | Prepare for and support the audit: scope, answer questions, fix findings, re-test | Published audit report with fixes | 10–15 |
| 6 | Remaining hardening from the internal audit (H1–H10), checks on NTRU Prime public keys, plugin tests on real Linux and Windows | Closed findings | 5–8 |
| 7 | Stable 1.0 format, documentation, packaging for crates.io, Homebrew and winget | 1.0 release | 5–8 |

Rate: _your cost-recovery day rate_. Expenses: probably none, or CI time. If NLnet's
support service covers the audit, it isn't a cost here.

### Comparison with other efforts (max 4,000 characters)

Facts to draw on (docs/comparison.md has the full table):

- **age** with hybrid keys (ML-KEM-768 + X25519): mature, audited, about 1.5 KB per
  recipient. Readable if ML-KEM breaks after quantum computers arrive, or if
  ChaCha20-Poly1305 breaks. Not designed to survive a hash family breaking. No built-in
  signatures.
- **OpenPGP with RFC 9980**: an IETF standard with several implementations. ML-KEM and
  ML-DSA are each paired with an elliptic curve, and the data uses one AEAD.
- **Saltpack** (Keybase): per-recipient tags on each block, which format 5 adapts. Not
  post-quantum.
- **Hybrid KEM combiners** (X-Wing, the KEM combiner paper by Giacon, Heuer and Poettering,
  and NIST SP 800-227): combine two KEMs. Ropework combines four, across both hash
  families.
- **Trident** and **Q-Periapt**: other multi-algorithm projects.
- What only Ropework does: survives either hash family breaking, has a lab that breaks
  algorithms against the real code, and has a machine-checked model of its combiner.
- What it costs: about 18 KB per recipient, and more code that can have bugs. Say this
  plainly. Reviewers value honesty about trade-offs.

### Technical challenges (max 4,000 characters)

- Proving format 5's streaming sender check, and getting Tamarin to finish with several
  recipients. XOR makes proofs slow: a stronger format 4 lemma didn't finish in 15
  minutes.
- Moving to compliant NTRU Prime without stranding users. About one existing key in seven
  has to be rotated, and older files must keep opening.
- Constant-time behaviour across four KEMs from different libraries, two of them release
  candidates. Timing tests exist (dudect-style), but they can't prove the absence of side
  channels.
- HQC's standard isn't final, so the format must change if HQC does.
- Keeping the Rust code and a second implementation in step with the specification.

### Ecosystem (max 2,000 characters)

- Builds on RustCrypto. Ropework's own checks found two bugs in RustCrypto's NTRU Prime
  crate: an out-of-bounds read on ARM64, found by fuzzing, and a wrong reduction constant,
  reported upstream as https://github.com/RustCrypto/KEMs/issues/437. Results go back
  upstream.
- Audience: people who keep data for decades (archives, backups, legal and medical
  records, journalists' sources), and developers who want to study or reuse a
  multi-algorithm design.
- Reaches other languages through a C library and Python bindings.
- Everything is public: the specification, proof, Tamarin models, test vectors, an internal
  audit with fixes (audit/), and a browser lab.
- Plans for engagement: publish the audit, post a review request on r/crypto and the Rust
  forum, and report to the post-quantum community.

### Background: why you (max 2,000 characters)

_In your own words._ Things worth mentioning: you built the whole stack (specification,
proof, Rust, Python second implementation, Tamarin models, lab), found and reported a
library bug, and ran and fixed an adversarial audit. Add your relevant work experience.

### Other funding sources (max 1,000 characters)

_Fill in. If none: "None so far; the project has been self-funded."_

## 2. Attachments

Optional; NLnet says they aren't needed. If you add any: docs/audit/README.md (audit
package), docs/design/format-5.md, and the internal audit summary.

## 3. What to have ready in the repository first

- Commit the internal audit and its fixes (audit/), so reviewers can see them.
- Commit the format 5 design and its review.
- Make sure the README's warning and roadmap match the proposal.

## 4. The AI questions, answered honestly

- "Did you use generative AI in writing this proposal?" Yes, if you use these notes. You
  then paste the prompts and interactions (up to 8,000 characters) or upload them.
- "Does your project build on an existing codebase that already includes AI-generated
  code?" Yes: much of Ropework was written with an AI coding assistant. Say how it is
  checked: a written specification, a second implementation that must reproduce test
  vectors, Tamarin proofs, fuzzing, mutation testing, an adversarial audit, and human
  review.

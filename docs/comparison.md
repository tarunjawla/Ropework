# Ropework, age and OpenPGP

Post-quantum file encryption is already here. **age** has native hybrid keys that combine
X25519 with ML-KEM-768. **OpenPGP** has a post-quantum extension, published as RFC 9980,
with ML-KEM and ML-DSA each paired with an elliptic curve, plus SLH-DSA on its own. Both
are mature, widely used, and the better choice for protecting real files today.

So "post-quantum" alone is not what Ropework is for. This page says what it does
differently, and what that costs.

## What each one survives

Here, an algorithm counts as broken when anything it protects can be recovered, and a hash
family counts as broken when every algorithm using it is broken too. That matches Ropework's
lab and [docs/proof.md](proof.md).

| If this breaks | age, hybrid keys | OpenPGP with RFC 9980 | Ropework |
| --- | --- | --- | --- |
| ML-KEM | Safe: X25519 still holds (until quantum computers) | Safe: the curve still holds (until quantum computers) | Safe: HQC, RSA and NTRU Prime |
| The elliptic curve or RSA, e.g. to a quantum computer | Safe: ML-KEM | Safe: ML-KEM | Safe: three other KEMs |
| ML-KEM *and* quantum computers arrive | **Readable** | **Readable** | Safe: HQC and NTRU Prime |
| The data cipher | **Readable** (ChaCha20-Poly1305 only) | **Readable** (one AEAD, usually AES) | Safe: AES and ChaCha20 are both used |
| SHA-2 | Depends on where it's used: payload keys come from HKDF-SHA-256 | Depends on the algorithms chosen | Safe: SHA-3 covers every layer (lab: 10 of 10) |
| SHA-3 | Depends on where it's used: ML-KEM uses it inside | Depends on the algorithms chosen | Safe: SHA-2 covers every layer |
| One signature | No signatures (sign separately) | Composite ML-DSA needs both halves; SLH-DSA is a separate choice | Safe: ML-DSA and SLH-DSA are both required |

"Depends on where it's used" is honest rather than evasive. Both formats use SHA-2 or SHA-3
in places where a full break of that family would matter, and neither was designed to
survive one. Neither claims to.

## What only Ropework does

- **Survive any one of its 10 algorithms breaking, either hash family included.** Each
  layer has algorithms from both hash families, so even a SHA-2 or SHA-3 break leaves every
  layer with a working algorithm. A lab tests this against the real code: 10 of 10 single
  breaks and 40 of 45 pairs are survived.
- **Show it.** The lab, in the terminal or [in a browser](../web), lets anyone break
  algorithms and watch what still holds.
- **Check it by machine.** The key combiner has a symbolic proof in Tamarin
  ([proofs](../proofs)), and every layer has a written argument ([docs/proof.md](proof.md)).

## What it costs

| | age | OpenPGP (RFC 9980) | Ropework |
| --- | --- | --- | --- |
| Status | Stable, audited, widely used | IETF standard, several implementations | Experimental, **not audited** |
| Size per recipient | About 1.5 KB with ML-KEM-768 (base64 text) | About 1.6 KB with ML-KEM-1024 | About 18 KB |
| Signed file overhead | No signatures | Several KB, by algorithm | About 34 KB |
| Speed | One cipher; not measured here | One cipher; not measured here | About 490 MB/s on one Apple M4 core: two ciphers and two seals |
| Implementations | Go, Rust (rage), others | GnuPG, Sequoia, OpenPGP.js and others | One, plus a Python checker of the format |
| Algorithms in use | 3 to 4 | 4 to 6 | 10, including two (HQC and NTRU Prime) whose Rust libraries are release candidates |

The last row matters most. More algorithms means more code that can have bugs. That is
not theoretical: Ropework's own checks found two in the NTRU Prime library it uses. One
was a buffer over-read on ARM64, found by fuzzing
([SECURITY.md](../SECURITY.md)). The other was a reduction bug that makes 15% of keys and
ciphertexts differ from the specification
([docs/audit/ntru-prime-reduction.md](audit/ntru-prime-reduction.md)). Ropework's design
means a broken library costs one strand, not the rope, but each one has to be found and
fixed.

## Which to use

- **For real files today:** age with hybrid keys, or OpenPGP with RFC 9980 if you need
  OpenPGP's ecosystem.
- **For data that must stay secret for decades, where a surprise break of ML-KEM or a hash
  family is in your threat model:** Ropework's design is aimed at you. But wait for an
  independent audit before relying on the implementation.
- **For learning or research on how to combine algorithms:** Ropework's spec, proof, lab
  and test vectors are meant to be read and broken.

## Sources

- age man page, native hybrid keys: https://man.archlinux.org/man/age.1.en.txt, and
  `pq.go` in the reference implementation.
- OpenPGP PQC: https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/ (published as
  RFC 9980).

Sizes for age and OpenPGP are approximate, from the ML-KEM ciphertext and curve point
sizes. Corrections are welcome as issues.

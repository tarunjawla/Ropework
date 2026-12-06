# Request for review

A draft post asking cryptographers to review Ropework. Places to share it include
r/crypto, the Rust users forum, and Hacker News as a "Show HN".

---

**Ropework: file encryption meant to survive any one of its 10 algorithms breaking.
Looking for people to break it.**

I built Ropework as a learning project. It is file encryption where every layer has a
backup, so that one algorithm failing, whether through a quantum computer or a surprise
attack, doesn't expose a file.

- **Key sharing:** ML-KEM-1024, HQC-5, RSA-3072 and NTRU Prime, combined so that one secure
  KEM is enough.
- **Key derivation:** HMAC-SHA-512 and HMAC-SHA3-256, XORed.
- **Data:** AES-256-CTR and ChaCha20, XORed, in 64 KiB blocks.
- **Tamper detection:** an HMAC-SHA-512 and an HMAC-SHA3-256 seal on every block.
- **Sender proof:** ML-DSA-87 and SLH-DSA-SHA2-256s, both required.

Each KEM and signature uses only one hash family inside, and each layer has an algorithm
from each family. So it also survives SHA-2 or SHA-3 failing, which breaks every algorithm
that uses it. A "break it" lab tests this against the real code: 10 of 10 single failures
and 40 of 45 pairs are survived. You can try it in a browser.

What I'd most like checked:

1. The KEM combiner in section 3 of the proof. Is putting every ciphertext into the KDF
   input enough for chosen-ciphertext security?
2. The choice to make every HMAC key 32 bytes, so HMAC can be treated as a random oracle.
3. The leak model in section 2. Is "a broken algorithm gives away everything it protects"
   strong enough?
4. The sign-then-encrypt binding in section 4, now that the recipient's key is bound
   through the stanzas rather than put in the signed data directly.
5. Padding the file key with a derived key instead of encrypting it (SPEC section 5).

To make checking easier, the format has published test vectors that a second
implementation in Python reproduces, the parser is fuzzed, and every push runs the tests on
Linux, macOS and Windows. Fuzzing has already found one bug, in a dependency: an
out-of-bounds read in the NTRU Prime library's ARM64 code (details in SECURITY.md).

It is not audited, and I don't recommend it for real data.

- Code and spec: https://github.com/tarunjawla/Ropework
- Security argument: docs/proof.md
- Test vectors: vectors/format-4.txt
- Web lab: (link once published)

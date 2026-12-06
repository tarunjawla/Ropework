# A FIPS 140-3 profile for Ropework (design, not built)

Some organisations can only use cryptography from a FIPS 140-3 validated module, in its
approved mode. Ropework today is not that, and doesn't claim to be. This page sets out
what a FIPS profile would need, what it would cost, and what only a testing lab can
decide. It is a design for discussion. Nothing here is implemented, and none of it is legal
or compliance advice.

## The short answer

A FIPS profile is possible without giving up Ropework's main idea. The rules NIST
published in 2025 allow a key combiner to take secrets from algorithms that aren't
approved, as long as one secret comes from an approved KEM and an approved key-derivation
method does the combining (SP 800-227, section 4.6.2). So ML-KEM can be the approved
algorithm, with HQC and NTRU Prime still in the mix. The profile would still need a
**new file format version**, for three reasons:

1. The key derivation has to follow SP 800-56C's exact encoding.
2. The file key has to be wrapped by an approved method.
3. The approved algorithms have to run inside the validated module.

Files made by the profile would open in normal Ropework too.

What Ropework could then honestly say is: "in FIPS mode, every security claim rests on
approved algorithms from a validated module (AWS-LC), and the other algorithms are extra
layers with no security claimed for them." Ropework itself would not be "FIPS validated".
Only modules are validated, and Ropework would be an application using one.

## Where each algorithm stands

| Job | Ropework today | Approved? | In the profile |
| --- | --- | --- | --- |
| KEM | ML-KEM-1024 (RustCrypto `ml-kem`) | Yes, FIPS 203 | From AWS-LC through `aws-lc-rs` with its `fips` feature |
| KEM | RSA-3072 OAEP, SHA-512 (`aws-lc-rs`) | Yes, SP 800-56B key transport | Same, inside the module |
| KEM | HQC-5 (`hqc-kem`) | No; selected in 2025, standard not final | Extra secret in the combiner |
| KEM | NTRU Prime sntrup1277 (`sntrup-kem`) | No | Extra secret in the combiner |
| Key derivation | HMAC-SHA-512 XOR HMAC-SHA3-256 | The HMACs yes; the encoding isn't SP 800-56C | SP 800-56C one-step KDF, see below |
| File key | `W = F XOR w1` | Not an approved key-wrap | AES key wrap, see below |
| Data | AES-256-CTR XOR ChaCha20 | AES-CTR yes; ChaCha20 no | AES-CTR from the module; ChaCha20 an extra layer |
| Seals | HMAC-SHA-512[..32] and HMAC-SHA3-256 | Yes (truncation allowed) | From the module |
| Signature | ML-DSA-87 (RustCrypto `ml-dsa`) | Yes, FIPS 204 | From the module |
| Signature | SLH-DSA-SHA2-256s (RustCrypto `slh-dsa`) | Yes, FIPS 205 | Only if the module has it; otherwise an extra layer |
| Passphrase | Argon2id | No | PBKDF2-HMAC-SHA-512 (SP 800-132) in front, Argon2id kept as an extra step |
| Randomness | Operating system (`getrandom`) | Needs the module's DRBG | `aws_lc_rs::rand` in FIPS mode |

### The module

`aws-lc-rs` with the `fips` feature builds on AWS-LC-FIPS. Two things are certain:

- The current crate binds the 4.x module.
- AWS-LC 4 has FIPS 140-3 certificates [#5595 (dynamic)][5595] and [#5596 (static)][5596].

Certificate #5595 lists ML-DSA. AWS-LC FIPS 3.0 was the first validated module to include
ML-KEM ([AWS][aws-mlkem]). Before relying on any algorithm, check it against the
certificate's own algorithm list and security policy. In particular, I could not confirm
SLH-DSA or HMAC-SHA3 in this module or in `aws-lc-rs`'s API.

## The changes, one by one

**Key derivation.** SP 800-56C's one-step method with HMAC computes
`HMAC(salt, u32(counter) || Z || FixedInfo)`. Ropework would use:

- `salt` = the 32-byte label, as now;
- `Z` = `s1 || s2 || s3 || s4`, with ML-KEM's secret first;
- `FixedInfo` = `u8(j) || PREFIX || c || pk`.

That changes `u8(j)` to `u32(1) || … || u8(j)`. SP 800-227 approves this combiner when at
least one secret in `Z` comes from an approved scheme, and here ML-KEM's and RSA's both
do. It also keeps what makes the combiner secure, since every ciphertext and the public key
are inside (SP 800-227 section 4.6.3).

**The XOR of the two hash families.** SP 800-133 approves combining two keys by XOR if each
was made by an approved method. With HMAC-SHA-512 and HMAC-SHA3-256 both used as
SP 800-56C KDFs, the XOR qualifies, provided both run inside the module. If the module
offers only HMAC-SHA-512, the profile has two options:

- use HMAC-SHA-512 alone as the approved KDF, and add the SHA-3 half as a layer with no
  security claimed; or
- ask the lab how that layer may be added.

**The file key.** `W = F XOR w1` is a one-time pad, but it isn't an approved way to send a
key. The profile would use `W = AES-KW(w1, F XOR w2)`, AES key wrap from SP 800-38F. The
approved wrap protects F. The pad with `w2` sits inside it, as a layer that claims nothing
for FIPS purposes but keeps today's property: if AES were broken, `F XOR w2` would leak,
not F, and `w2` comes from the KEM and hash layers. `W` grows by 8 bytes, to 40.

**Data and seals.** No change in format. The profile computes AES-CTR and both HMACs in the
module, and ChaCha20 outside it as a layer with no security claimed. Whether a lab accepts
a layer like that next to an approved one is decided case by case, under the
implementation guidance on non-approved algorithms. That is the profile's biggest open
question.

**Keys.** The profile would make the ML-KEM, ML-DSA and RSA keys inside the module and store
them as the module exports them. A key made outside the module can't be used in approved
mode, so existing Ropework keys would need new ML-KEM and ML-DSA parts. A key card could
carry both.

**What can't be in it.**

- The browser lab: WebAssembly builds can't use the module.
- Plugins whose services aren't validated. AWS KMS and Google Cloud HSM keys have their own
  validations; a plugin is only as approved as the service behind it.

## What it would take

1. A `fips` build feature that switches ML-KEM, ML-DSA, RSA, AES, HMAC and randomness to
   `aws-lc-rs` with `fips`, and fails to build otherwise.
2. Format version 5-FIPS, with its own `PREFIX`. It holds the KDF encoding and the key wrap
   above, plus test vectors that `tools/check_spec.py` rebuilds.
3. A self-check at start-up that the module reports approved mode.
4. Known-answer tests for each approved algorithm, run against the module.
5. A written security policy for Ropework's use of the module, for a lab or an
   organisation's compliance team to review.

Steps 1 to 4 are engineering work. Step 5, and the questions above about extra layers, need
a FIPS testing lab.

## Sources

- NIST SP 800-227, *Recommendations for Key-Encapsulation Mechanisms* (September 2025),
  sections 4.6.2 and 4.6.3: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf
- NIST SP 800-56C Rev. 2 (key derivation), SP 800-133 Rev. 2 (key combination),
  SP 800-38F (key wrap), SP 800-132 (password-based key derivation).
- `aws-lc-rs` README, "fips" feature: https://github.com/aws/aws-lc-rs
- CMVP certificates: [5595], [5596].

[5595]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595
[5596]: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596
[aws-mlkem]: https://aws.amazon.com/blogs/security/aws-lc-fips-3-0-first-cryptographic-library-to-include-ml-kem-in-fips-140-3-validation

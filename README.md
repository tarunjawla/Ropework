# Ropework

**Experimental file encryption designed to survive any one of its algorithms breaking.**

![Five ropes, one for each layer of Ropework. The ML-KEM strand is cut, and the rope still holds.](docs/images/rope.svg)

Post-quantum file encryption already exists: [age](https://age-encryption.org) pairs
ML-KEM with X25519, and OpenPGP has RFC 9980. Both survive *either* of their two key
algorithms failing. Ropework goes further. It works like a rope: every layer has more than
one strand, and the strands use different hash families. So it survives the break of any
one of its 10 algorithms, **including all of SHA-2 or all of SHA-3**. A lab lets you
break algorithms and watch what still holds. See [how it compares](docs/comparison.md).

> [!WARNING]
> Ropework has a written security argument and a machine-checked model of its key
> combiner, but no independent audit. Don't protect real sensitive files with it. For real
> files today, use age or OpenPGP.

## How it works

```mermaid
flowchart TD
    PK["Each recipient's public key"] --> A["ML-KEM-1024"] & B["HQC-5"] & C["RSA-3072"] & N["NTRU Prime"]
    A & B & C & N -->|1 secret each| W["Mix with SHA-2 and SHA-3"]
    W -->|their copy of the file key| D["Mix the file key and header with SHA-2 and SHA-3"]
    D -->|2 keys| E["Encrypt with AES-256 and ChaCha20"]
    D -->|2 keys| F["Seal with SHA-2 and SHA-3"]
    M["Your file"] --> S["Sign with ML-DSA and SLH-DSA (optional)"] --> E
    E -->|encrypted blocks| F
    F --> O["Encrypted file"]
```

1. **Share the key.** A random file key is sent to each recipient. Four algorithms, each
   based on different math, deliver one secret each, and all four protect that copy.
2. **Derive keys.** Two hash families mix the file key and the whole header into four keys.
3. **Encrypt data.** Two ciphers scramble each 64 KiB block, each with its own key.
4. **Detect tampering.** Two seals protect each block. Both must match before it's opened.
5. **Prove the sender.** Two signatures, inside the encryption, show who sent the file.

To defeat a layer, an attacker must break every algorithm in it. The exact format is in
[SPEC.md](SPEC.md), and the argument for why it's secure is in
[docs/proof.md](docs/proof.md).

## What it survives

The "break it" lab tests this against the real code. It gives an attacker everything the
broken algorithms were protecting, then checks whether they can read a file, change it
unnoticed, or fake who sent it.

| Algorithms broken | Cases survived |
|---|---|
| Any one | 10 of 10 |
| Any one, after quantum computers break RSA | 9 of 9 |
| Any two | 40 of 45 |

The fatal pairs are AES-256 with ChaCha20, SHA-2 with SHA-3, and three pairs that let an
attacker fake the sender: ML-DSA with SLH-DSA, ML-DSA with SHA-2, and SLH-DSA with SHA-3.

```bash
cargo run --release --bin ropework-lab -- README.md
```

You can also break algorithms in your browser with the [web lab](web).

**What changed in version 0.3.** ML-KEM and HQC both use SHA-3 inside. In earlier versions,
once quantum computers broke RSA, SHA-3 became a single point of failure. Version 0.3 adds
NTRU Prime, which uses SHA-2, so that weak spot is gone.

## Setup

Download the `ropework` command for your system from the
[releases page](https://github.com/tarunjawla/Ropework/releases), or build it yourself.
Each download comes with a signed record of the commit and workflow that built it, and a
signed list of the packages in it (an SBOM). Check both with the GitHub CLI:

```bash
gh attestation verify ropework-v0.5.0-macos-arm64.tar.gz --repo tarunjawla/Ropework
```

Building needs [Rust](https://rustup.rs) 1.89 or newer and a C compiler. On a Mac, run
`xcode-select --install` to get the compiler.

```bash
git clone https://github.com/tarunjawla/Ropework.git
cd Ropework
cargo test --release
cargo install --locked --path crates/ropework-cli
```

## Encrypt a file

```bash
ropework keygen --out ben
ropework encrypt report.pdf --to ben.pub
ropework decrypt report.pdf.rope --key ben.key --out opened.pdf
```

`keygen` asks for a passphrase and creates two files. Share `ben.pub`, a **key card**
with your public key, your name and an expiry date, all signed by the key. Keep `ben.key`
private. Before encrypting to someone's key, run `ropework fingerprint ben.pub` and compare
the result with them in person or by phone.

To prove you sent a file, sign it with your own private key. The recipient names your
public key, and the file opens only if you signed it:

```bash
ropework encrypt report.pdf --to ben.pub --from ana.key
ropework decrypt report.pdf.rope --key ben.key --from ana.pub
```

A file can have up to 255 recipients, and each opens it with their own key. Add your own
public key to be able to open what you sent:

```bash
ropework encrypt report.pdf --to ben.pub --to cleo.pub --to ana.pub
```

Every recipient can read the file, so any of them could change it for the others. Sign
files sent to several people, so each recipient can check the contents are yours.

Use `-` to read from standard input or write to standard output, for example in backups:

```bash
tar -cz photos | ropework encrypt - --to ben.pub > photos.tar.gz.rope
ropework decrypt photos.tar.gz.rope --key ben.key --out - | tar -xz
```

Data written to standard output can't be taken back. Each block is checked before it is
written, but if the end of a file is missing or a signature fails, the command exits with
an error, and you should throw away what it wrote.

Scripts can give the passphrase with `--passphrase-file`, reading the first line of a file
that only you can read. Avoid the `ROPEWORK_PASSPHRASE` environment variable outside tests:
other programs run by the same user can often read it.

Files from Ropework 0.3 still open.

## Speed

Measured with a 1 GiB file on one Apple M4 core:

| | Speed |
|---|---|
| Encrypt | 494 MB/s |
| Decrypt | 480 MB/s |

The design estimated 535 MB/s. The command used about 3 MB of memory for the same file size.
Signing adds about 0.15 seconds per file. Each file grows by about 18 KB per recipient,
plus 64 bytes per 64 KiB block, plus 34 KB if signed. To measure your own computer, run
`cargo run --release --example speed`.

## Use it in Rust

```rust
use ropework_core::{SecretKey, decrypt, encrypt, encrypt_stream};

let ben = SecretKey::generate()?;
let locked = encrypt(&ben.public_key(), b"the contract")?;
let opened = decrypt(&ben, &locked)?;

// Several recipients, signed by Ana, without loading the file into memory:
encrypt_stream(&[&ben.public_key(), &cleo.public_key()], Some(&ana), input, output)?;
```

`Card` reads key cards and their status, `revoke` makes revocations, and
`decrypt_stream_any`, `find_key` and `inspect` help with several keys and unknown files.
To accept a file only from a particular sender, use `decrypt_verified`: it releases the
data only once the signature is checked. `decrypt_stream` writes a signed file's data
before its signature can be checked.

## Use it from C, Python and other languages

`cargo build --release -p ropework-ffi` builds a C library, `libropework_ffi`, with the
header [bindings/c/ropework.h](bindings/c/ropework.h). Any language that can call C can use
it. [bindings/python/ropework.py](bindings/python/ropework.py) wraps it for Python:

```python
import ropework

secret, card = ropework.generate_key("Ana", expires=None)
locked = ropework.encrypt([card], b"the contract", sender=secret)
data, signed = ropework.decrypt(secret, locked, sender=card)
saved = ropework.lock_secret(secret, "a long passphrase")
```

Release downloads include the library, the header and the Python file.

## How it's tested

- 1,000 random files are encrypted and opened again.
- Every byte of an encrypted file is changed in turn, and every change must be rejected.
- Blocks are removed, swapped, repeated and mixed between files.
- Thousands of randomly damaged files and keys are tried. No damaged file may open, and
  none may cause a crash.
- Signed files must open only with the real sender's public key.
- Key cards and revocations must be refused if any byte changes, if they are signed by
  another key, or if a name contains control characters. Expired and revoked cards must be
  refused for new files, and old files must still open.
- Private keys locked by a plugin are tested through the plugin protocol with a stand-in
  key service, including wrong answers and failures.
- The C library is tested from C and from Python on Linux and macOS.
- ML-KEM and HQC are checked against official test data. NTRU Prime has none for the size
  Ropework uses, so [a second implementation in Python](tools/check_ntru.py), written from
  the specification, decapsulates [fixed vectors](vectors/ntru-prime) made by the library.
  This found [a bug in that library](docs/audit/ntru-prime-reduction.md).
- The key combiner is [modelled in Tamarin](proofs), which proves the file key stays
  secret unless all four KEMs or both hash families are broken.
- [Test vectors](vectors) are published for the current format and the one before, and two
  implementations must match them: the Rust code and
  [a second version in Python](tools/check_spec.py), written from the spec using OpenSSL.
- Real files made by Ropework 0.3 are kept, and must still open.
- [Timing tests](crates/ropework-core/src/timing.rs) time thousands of decapsulations by
  each KEM, of valid and damaged ciphertexts in random order, and fail if the time depends
  on the input (Welch's t-test, as in dudect).
- [Fuzzers](fuzz) feed random files, signed files, keys, key cards and plugin-locked keys
  to the library under
  AddressSanitizer, on x86-64 and ARM64.
- The command is run as a person would use it, by [a smoke test](tools/smoke.sh), on Linux,
  macOS and Windows, and every release download passes it before upload.
- The lab's results are checked against the security argument on every push.
- Dependencies are checked for security advisories, licenses and sources with
  [cargo-deny](deny.toml).

Every push and pull request runs all of this in
[GitHub Actions](.github/workflows/ci.yml), along with the oldest supported Rust version
and the browser build. To run the main checks yourself:

```sh
cargo test --workspace --release
python3 tools/check_spec.py --check vectors/format-4.txt vectors/format-3.txt
python3 tools/check_ntru.py vectors/ntru-prime/sntrup1277.txt
tamarin-prover --prove proofs/combiner.spthy
cargo build --release -p ropework-cli && tools/smoke.sh target/release/ropework
```

## Project layout

| Path | What it is |
|---|---|
| [SPEC.md](SPEC.md) | Exact file format and known limits |
| [docs/proof.md](docs/proof.md) | Why it's secure, and what that argument doesn't cover |
| [proofs](proofs) | Tamarin model of the key combiner |
| [docs/comparison.md](docs/comparison.md) | How it compares with age and OpenPGP |
| [docs/audit](docs/audit) | Material for an independent audit, and findings so far |
| [docs/fips.md](docs/fips.md) | Design for a FIPS 140-3 profile |
| [crates/ropework-core](crates/ropework-core) | The encryption library |
| [crates/ropework-cli](crates/ropework-cli) | The `ropework` command |
| [crates/ropework-ffi](crates/ropework-ffi) | The C library, for other languages |
| [bindings](bindings) | C header and test, and the Python binding |
| [plugins](plugins), [docs/plugins.md](docs/plugins.md) | Plugins for key services, tokens and keychains |
| [packaging](packaging) | How releases reach crates.io, Homebrew and winget |
| [crates/ropework-lab](crates/ropework-lab) | The "break it" lab |
| [crates/ropework-web](crates/ropework-web), [web](web) | The lab in a browser. Build it with `web/build.sh` |
| [vectors](vectors) | Test vectors for the file format |
| [tools/check_spec.py](tools/check_spec.py) | Second version of the format, in Python |
| [tools/check_ntru.py](tools/check_ntru.py) | Second version of NTRU Prime decapsulation, in Python |
| [tools/smoke.sh](tools/smoke.sh) | End-to-end test of a built `ropework` command |
| [fuzz](fuzz) | Fuzzing targets for cargo-fuzz |
| [docs/design](docs/design) | The original design page, for version 0.1 |
| [SECURITY.md](SECURITY.md) | Security status and how to report problems |

## Roadmap

- [x] **Phase 1:** specification, core library and tests
- [x] **Phase 2:** command-line tool, "break it" lab and benchmarks
- [x] **Phase 3:** security argument, NTRU Prime, signatures and web lab
- [x] **Phase 4:** review readiness: test vectors, fuzzing, checks on four systems, and
  the first fix fuzzing found (see [SECURITY.md](SECURITY.md))
- [x] **Phase 5:** files for several recipients (format 4), pipes, passphrase files,
  hedged signatures, constant-time RSA fallback, timing tests, and release provenance
- [x] **Phase 6:** key cards with names and expiry dates, revocation, renewal and rotation;
  several keys and recovery keys; plugins for key services, hardware tokens and keychains;
  C and Python bindings; SBOMs, and packaging for crates.io, Homebrew and winget
- [ ] **Phase 7:** trust: a Tamarin model of the key combiner, a second NTRU Prime
  implementation, an audit package, a FIPS 140-3 profile design, and an independent audit
- [ ] **Next:** fixes for what review finds

## Found a problem?

Please [open an issue](https://github.com/tarunjawla/Ropework/issues/new/choose). Flaws in
the design or the proof are as welcome as bugs in the code. To report a vulnerability
privately, use [private vulnerability reporting](https://github.com/tarunjawla/Ropework/security/advisories/new).

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your choice.

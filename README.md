# Ropework

**Experimental file encryption designed to survive any one of its algorithms breaking.**

![Four joined ropes, one for each layer. The ML-KEM strand is cut, and the rope still holds.](docs/images/rope.svg)

Most encryption fails if one key algorithm fails. Ropework works like a rope: every layer
has more than one strand, so cutting one doesn't break it.

> [!WARNING]
> Ropework has no security proof and no independent audit. Don't protect real sensitive
> files with it.

## How it works

```mermaid
flowchart TD
    PK["Recipient's public key"] --> A["ML-KEM-1024"] & B["HQC-5"] & C["RSA-3072"]
    A & B & C -->|3 secrets| D["Mix with SHA-2 and SHA-3"]
    D -->|2 keys| E["Encrypt with AES-256 and ChaCha20"]
    D -->|2 keys| F["Seal with SHA-2 and SHA-3"]
    M["Your file"] --> E
    E -->|encrypted blocks| F
    F --> O["Encrypted file"]
```

1. **Share the key.** Three algorithms, each based on different math, deliver one secret each.
2. **Derive keys.** Two hash families mix the secrets into four keys.
3. **Encrypt data.** Two ciphers scramble each 64 KiB block, each with its own key.
4. **Detect tampering.** Two seals protect each block. Both must match before it's opened.

To read a file, an attacker must defeat every algorithm in a layer. The exact format is in
[SPEC.md](SPEC.md).

## What it survives

These figures come from a model of the design. Testing them against the real code is part
of phase 2.

| Algorithms broken | Cases survived |
|---|---|
| Any one | 7 of 7 |
| Any two | 18 of 21 |

The three fatal pairs are AES-256 with ChaCha20, SHA-2 with SHA-3, and RSA with SHA-3.

**Main weak spot:** ML-KEM and HQC both use SHA-3 internally. Once quantum computers can
break RSA, SHA-3 becomes a single point of failure. Fixing that is an open problem.

## Setup

You need [Rust](https://rustup.rs) 1.88 or newer and a C compiler. On a Mac, run
`xcode-select --install` to get the compiler.

```bash
git clone https://github.com/tarunjawla/Ropework.git
cd Ropework
cargo test --release
```

Then encrypt a file in memory, open it again, and watch a tampered copy get rejected:

```bash
cargo run --release --example roundtrip -- README.md
```

## Use it in Rust

```rust
use ropework_core::{SecretKey, decrypt, encrypt};

let ben = SecretKey::generate()?;
let locked = encrypt(&ben.public_key(), b"the contract")?;
let opened = decrypt(&ben, &locked)?;
```

## How it's tested

- 1,000 random files are encrypted and opened again.
- Every byte of an encrypted file is changed in turn, and every change must be rejected.
- Blocks are removed, swapped, repeated and mixed between files.
- ML-KEM and HQC are checked against official test data.
- [A second version in Python](tools/check_spec.py), written from the spec, must produce
  the same output as the Rust code.

## Project layout

| Path | What it is |
|---|---|
| [SPEC.md](SPEC.md) | Exact file format and known limits |
| [crates/ropework-core](crates/ropework-core) | The encryption library |
| [tools/check_spec.py](tools/check_spec.py) | Second version of the format, in Python |
| [docs/design](docs/design) | Full design page. Open `index.html` in a browser |
| [SECURITY.md](SECURITY.md) | Security status and how to report problems |

## Roadmap

- [x] **Phase 1:** specification, core library and tests
- [ ] **Phase 2:** command-line tool, "break it" lab and benchmarks
- [ ] **Phase 3:** security proof, web demo and public review

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your choice.

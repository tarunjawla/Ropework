# Releasing and packaging

Pushing a tag `vX.Y.Z` that matches the version in `Cargo.toml` runs
[the release workflow](../.github/workflows/release.yml). It tests everything again, builds
and smoke-tests the command on four systems, and attaches to a draft release:

- `ropework-vX.Y.Z-SYSTEM.tar.gz` (or `.zip`) and its `.sha256`, with the command, the C
  library, its header and the Python binding;
- `ropework-vX.Y.Z.spdx.json`, the SBOM: every Rust package in `Cargo.lock`;
- signed attestations, for each download, of where it was built and of the SBOM;
- `ropework.rb`, the Homebrew formula, and the three `tarunjawla.Ropework.*.yaml` winget
  manifests, written by [tools/package.py](../tools/package.py) from the checksums.

Nothing is published anywhere else automatically. After checking the draft and
publishing it on GitHub:

## crates.io

`ropework-core` (the library) and `ropework-cli` (the `ropework` command) are published;
the lab, web and C library crates aren't. CI runs `cargo package` on both on every push.

```bash
cargo publish -p ropework-core
cargo publish -p ropework-cli
```

Then `cargo install ropework-cli` installs the command.

## Homebrew

Homebrew installs formulas from a tap: a repository named `homebrew-SOMETHING`. Create
`tarunjawla/homebrew-tap` once, then for each release add the formula from the release as
`Formula/ropework.rb`. People install with:

```bash
brew install tarunjawla/tap/ropework
```

The formula's `test` block keygens, encrypts and decrypts; check it with
`brew test ropework` after installing.

## winget

Submit the three manifests from the release as a pull request to
[microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs), under
`manifests/t/tarunjawla/Ropework/X.Y.Z/`. Check them first on Windows:

```powershell
winget validate --manifest .\manifests\
winget install --manifest .\manifests\
```

People then install with `winget install tarunjawla.Ropework`.

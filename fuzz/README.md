# Fuzzing

Feeds random and mutated bytes to the parts of Ropework that read untrusted input. Each
target asserts more than "doesn't crash":

| Target | Checks |
|---|---|
| `open_file` | `decrypt` refuses any input with the single generic error, and refuses every change to a real file |
| `open_signed_file` | streaming decryption with an expected sender never accepts a changed signed file |
| `read_keys` | any bytes either fail as `InvalidKey` or load as a key that saves and loads back to the same key |

It needs nightly Rust and `cargo-fuzz`:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cargo +nightly fuzz run open_file -- -max_total_time=300
```

CI runs each target for 60 seconds on every push and pull request, on x86-64 and ARM64,
and for 10 minutes each in the weekly run. Longer runs find more; please report
anything they turn up as an issue.

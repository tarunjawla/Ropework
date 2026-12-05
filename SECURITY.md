# Security

Ropework is an experiment. It has a written security argument, in
[docs/proof.md](docs/proof.md), but no independent audit and no machine-checked proof.

See section 10 of [SPEC.md](SPEC.md) for known limits. Side-channel protection, such as
resistance to timing attacks, depends on the libraries used. The HQC and NTRU Prime
libraries are release candidates. The web lab uses a different RSA library with weaker
timing protection, which doesn't matter there because its keys are thrown away.

Found a problem? Please open an issue. There are no real users to protect yet, so public
reports are welcome.

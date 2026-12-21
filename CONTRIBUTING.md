# Contributing to Ghosts-I2P

Thanks for helping improve Ghosts-I2P! This is an experimental pure-Rust I2P router
for Linux across multiple architectures. Please read the project boundaries
before opening a pull request.

## Ground rules

- **Pure Rust only.** Application code must be Rust, with no project-authored
  `unsafe`, no C/C++/FFI wrappers, no native TLS, `ring`, `aws-lc`, or assembly
  protocol backends. New external crates require a review record in
  [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md) and must follow
  [docs/PURE_RUST.md](docs/PURE_RUST.md).
- **Linux scope.** Support Linux architectures and package formats; do not add
  Windows/macOS/Haiku/BSD targets.
- **Offline by default.** Ordinary tests must not contact the public network or
  use real identities/secrets. Reference tests are loopback-only and gated by
  `GHOSTS_I2P_RUN_REFERENCE_TESTS=1`.
- **Do not submit Ghosts-I2P work upstream to i2pd.** See [NOTICE.md](NOTICE.md).
- Original Ghosts-I2P work is MIT-licensed; upstream-derived material retains its
  BSD-3-Clause attribution in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
- Keep changes in bounded, tested batches. Update [docs/PROGRESS.md](docs/PROGRESS.md)
  and any affected documentation when behavior or support status changes.
- UI polish is currently deferred while router/daemon parity work continues.
  Changes to shared control/API contracts should still keep the Slint client
  compatible and tested.

## Development checks

From the repository root:

```bash
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --release --workspace
mdbook build .
```

If crates are available in the local registry cache, `--offline` can be added.
Packages are not built by tests or ordinary builds; package generation is
explicit through `cargo run --locked -p xtask -- package-all`; cross-architecture
packages use `--target TRIPLE` with installed Rust target std libraries and
cross linkers (maintainers usually do this separately before a release).

Optional local reference tests (never public network):

```bash
unshare -rn sh -c 'ip link set lo up; ip addr add 8.8.8.8/32 dev lo; GHOSTS_I2P_RUN_REFERENCE_TESTS=1 cargo test --locked --test reference_i2pd'
GHOSTS_I2P_RUN_REFERENCE_TESTS=1 cargo test --locked --test reseed_tls
```

## Where to start

- Check [docs/FULL-PARITY.md](docs/FULL-PARITY.md) for planned pure-Rust i2pd
  parity phases.
- Check [docs/M04.md](docs/M04.md) and [docs/guide/configuration.md](docs/guide/configuration.md)
  for deferred configuration keys; deferred keys fail closed until implemented.
- Check [docs/PROGRESS.md](docs/PROGRESS.md) for current verified state and next
  independent tasks.
- Keep commits focused. Explain what changed, how it was tested, and what
  remains deferred. Do not claim completion beyond recorded test evidence.

## Reporting bugs and security issues

- Use GitHub issue templates for ordinary bugs and feature requests. Redact
  keys, passwords, identity files, private paths and other sensitive material.
- Report security vulnerabilities privately as described in
  [SECURITY.md](SECURITY.md), not in public issues.

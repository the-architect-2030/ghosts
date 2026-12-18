# Building and testing

All normal checks work offline with the locked dependency set. Run them from
the repository root:

```bash
cargo fmt --all -- --check
cargo test --locked --offline --workspace --all-targets
cargo test --locked --offline --workspace --doc
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo build --locked --offline --release --workspace
```

The current ledger records **599 passed, 3 ignored** workspace tests and
**6 doctests**, with strict Clippy, formatting and release build passing.

## Test categories

- **Unit/codec tests:** wire truncation, encodings, crypto vectors, config
  bounds, storage permissions/corruption, protocol state transitions.
- **Loopback integration tests:** two or three live nodes exchanging NTCP2/SSU2
  frames, RouterInfo, tunnels, destinations, streaming, datagrams and client
  listeners on local sockets only.
- **Control/config tests:** JSON-RPC validation, revisioned snapshots, reload
  and restart classification, trust/hidden policy and persistence.
- **Opt-in local reference tests:** loopback i2pd/OpenSSL comparison and local
  TLS reseed paths behind explicit environment variables, never public-network
  traffic.

Example opt-in local reference commands (run only in an isolated network
namespace with loopback configured):

```bash
unshare -rn sh -c 'ip link set lo up; ip addr add 8.8.8.8/32 dev lo; GHOSTS_RUN_REFERENCE_TESTS=1 cargo test --locked --offline --test reference_i2pd'
GHOSTS_RUN_REFERENCE_TESTS=1 cargo test --locked --offline --test reseed_tls
```

## Documentation book

The repository is configured as an mdBook source tree (`book.toml`, sources in
`docs/`, generated output in ignored `book/`):

```bash
# Install mdBook separately if needed, e.g. `cargo install mdbook`
mdbook serve . --open
# or build static HTML
mdbook build .
```

`mdbook` is a documentation tool only and is not a workspace runtime
dependency. The book includes this guide plus the existing module/design docs
directly from `docs/`.

## Packaging checks

Package generation is separate from the workspace test suite:

```bash
cargo run --locked --offline -p xtask -- package-all
```

Packages are written under `target/package/`; build them explicitly when you
want to install or examine artifacts. Do not claim package installation or
signing from a source-tree test run.

## Batch workflow

`AGENTS.md` records the project workflow: keep changes in the standalone
`ghosts` repository, update `docs/PROGRESS.md` with actual evidence, and commit
each verified batch. Unsupported security options fail closed; do not add
native fallbacks or skip gates to make progress appear faster.

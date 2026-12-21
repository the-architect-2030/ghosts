# Building and testing

## The problem

A pure-Rust router rewrite has many protocol layers, cryptographic boundaries
and live socket paths. Bugs are often at edges: truncation, malformed lengths,
replay, state-machine timeouts, deadlocks in shutdown, config downgrades or
permission mistakes. Testing only happy-path live nodes is not enough, and
ordinary tests must not depend on public network access or production keys.

We need a repeatable workflow that keeps protocol logic deterministic, checks
the same invariants across crates, and records actual evidence honestly.

## How Ghosts-I2P solves it

### Offline verification commands

Run from the repository root:

```bash
cargo fmt --all -- --check
cargo test --locked --offline --workspace --all-targets
cargo test --locked --offline --workspace --doc
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo build --locked --offline --release --workspace
```

The current ledger records **761 passed, 3 ignored** workspace tests and
**14 doctests**, with strict Clippy, formatting and release build passing.

### Test layers

- **Unit and vector tests:** wire endianness/truncation, encodings, crypto
  known-answer/tamper tests, config bounds, private storage permission/corruption,
  runtime channels/budgets, compression/archive safety and protocol codecs.
- **State-machine tests:** NetDb requests/publication, tunnel build/pools/
  transit, streaming windows/reassembly/close, SSU2 handshake/data/relay/
  PeerTest, destination sessions and trust policy, using virtual clocks and
  scripted transports where possible.
- **Loopback live tests:** two or three `LiveNode`s/exchanges over real local
  TCP/UDP/Unix sockets: NTCP2/SSU2 handshakes and data, NetDb, tunnel builds,
  destinations, ratchet/garlic, streaming, client adapters, persistence,
  config reload, trust/hidden mode and NAT/relay flows.
- **Opt-in local reference tests:** loopback i2pd/OpenSSL comparison and local
  TLS reseed paths behind explicit environment variables, never public-network
  traffic.

Example isolated loopback reference commands:

```bash
unshare -rn sh -c 'ip link set lo up; ip addr add 8.8.8.8/32 dev lo; GHOSTS_I2P_RUN_REFERENCE_TESTS=1 cargo test --locked --offline --test reference_i2pd'
GHOSTS_I2P_RUN_REFERENCE_TESTS=1 cargo test --locked --offline --test reseed_tls
```

The opt-in public-network probe is separate and requires an explicitly prepared
preseeded live store plus public listen/advertise endpoints; it never runs from
ordinary offline tests:

```bash
GHOSTS_I2P_RUN_PUBLIC_TESTS=1 GHOSTS_I2P_PUBLIC_STORE=/abs/store \
  GHOSTS_I2P_PUBLIC_LISTEN=0.0.0.0:4567 GHOSTS_I2P_PUBLIC_ADVERTISE=PUBLIC_IP:4567 \
  GHOSTS_I2P_PUBLIC_TARGET=stats.i2p cargo test --test public_interop -- --nocapture
```

### Packaging and documentation

See [Building and packaging](../guide/build-and-package.md) for complete build
and per-format packaging instructions. Packages are generated explicitly with
`xtask`, separate from ordinary builds:

```bash
cargo run --locked --offline -p xtask -- package-all
```

Outputs go under `target/package/`. Build them when preparing a release; do
not claim package installation/signing from source-tree tests.

The documentation book uses `book.toml` and `docs/` as its source:

```bash
mdbook build .
mdbook serve . --open
```

`mdbook` is a documentation tool installed separately, not a runtime
dependency. Verify local Markdown links and summary targets whenever chapters
are added or renamed. Rust API docs and their compiled examples can be checked
with:

```bash
cargo doc --locked --offline --workspace --no-deps
cargo test --locked --offline --workspace --doc
```

Generated rustdoc HTML goes under `target/doc/` and is not committed. See
[Reading the Ghosts-I2P code](reading-the-code.md) for documentation conventions
and reading paths for beginners and experienced Rust developers.

### Batch discipline

`AGENTS.md` defines the workflow: keep work in the standalone `ghosts-i2p`
repository, make bounded changes, update `docs/PROGRESS.md` with observed
commands/results, and commit each verified batch. Unsupported security options
fail closed; do not add native fallbacks or skip tests to make progress look
complete.

## Limits and failures

- Offline tests cannot prove public-network interoperability, anonymity or
  production security; those remain external gates.
- Optional reference tests need a configured loopback network namespace and
  may require privileges; failing to run them must be reported, not hidden.
- When a test fails, keep the failure/ledger entry explicit rather than
  weakening assertions or skipping a gate.

See [Progress ledger](../PROGRESS.md), [Pure-Rust policy](../PURE_RUST.md) and
[Parity review](../PARITY-REVIEW.md).

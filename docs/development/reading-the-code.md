# Reading the Ghosts-I2P code

## The problem

Ghosts-I2P is a large Rust workspace that speaks many I2P protocols at once. A new
reader has to learn unfamiliar terms (identity, destination, LeaseSet, NetDb,
tunnel, garlic, ratchet), move between a dozen crates, and notice security rules
such as bounded parsing and fail-closed configuration. At the same time,
experienced Rust developers need exact wire formats, invariants, error behavior
and performance or side-channel caveats.

Good documentation should serve both readers without making either one wade
through material written only for the other. This chapter explains how to
navigate the source and rustdoc, what each type of documentation is for, and
how to keep explanations accurate as the code changes.

## How to read Ghosts-I2P

### Pick a reading path

**New to I2P or Rust:** start with [How I2P works](../i2p/overview.md), then
[Architecture overview](../architecture/overview.md). Read the crate-level
`lib.rs` docs for `ghosts-i2p-core`, `ghosts-i2p-crypto` and `ghosts-i2p-protocol`, and use
the glossary below when a protocol term appears. When opening a module, read
its `//!` block first, then the doc comment on the main public type or function,
then the tests at the bottom of the file.

**Experienced Rust developer:** go straight to
[Workspace and crates](../architecture/workspace.md) and the crate-level
rustdoc. Public items use standard Rustdoc sections: a plain-language summary
first, then formats/invariants, `# Errors` behavior and `# Security notes` where
relevant. Runnable `# Example` blocks are compiled by `cargo test --doc`.

**Operator or contributor fixing a bug:** start from the symptom in
[Live runtime notes](../LIVE-RUNTIME.md) or the user guide, find the owning
module in the crate table, then trace the data flow below. Check
[Progress ledger](../PROGRESS.md) and the module page for known limits before
assuming a behavior is unintentional.

### Source map at a glance

Protocol crates depend downward on shared foundations, while the root daemon
composes them and the UI stays in a separate process:

```text
ghosts-i2p-ui (separate process) --Unix-socket JSON-RPC--> ghosts-i2p daemon
                                                         |
   +-----------------------------------------------------+
   |  ghosts-i2p-netdb / ghosts-i2p-tunnel / ghosts-i2p-destination   |
   |  ghosts-i2p-transport / ghosts-i2p-client                    |
   |            |                                         |
   |            +--> ghosts-i2p-protocol --> ghosts-i2p-crypto ---+
   |                                          |            |
   +------------------------------------------+--> ghosts-i2p-core
                                                         |
xtask (packaging tooling, not a runtime dependency)     checks/builds outputs
```

| Crate | Start reading here | What it owns |
| --- | --- | --- |
| `ghosts-i2p-core` | `src/lib.rs`, `wire`, `time`, `config`, `storage` | Safe byte parsing, clocks, configuration schema, private storage, budgets, cooperative runtime and compression/HTTP/ZIP helpers |
| `ghosts-i2p-crypto` | `src/lib.rs`, `symmetric`, `noise`, `modern` | Hashing/ciphers, Noise transcripts, X25519/Ed25519/RedDSA, and documented pure-Rust legacy/GOST/ML-KEM implementations |
| `ghosts-i2p-protocol` | `src/lib.rs`, `identity`, `router_info`, `lease_set`, `i2np` | Serialized I2P objects, certificate/key-type tables, signing/verification and framing |
| `ghosts-i2p-netdb` | `src/lib.rs`, `store`, `dht`, `reseed` | Validated record store, Kademlia routing/lookup, profiles, trust selection and bootstrap policy |
| `ghosts-i2p-transport` | `src/lib.rs`, `ntcp2/handshake.rs`, `ssu2/handshake.rs` | NTCP2 and SSU2 handshakes, data-phase state, NAT/relay messages and supervision |
| `ghosts-i2p-tunnel` | `src/lib.rs`, `crypto`, `build`, `pool`, `transit` | Layered tunnel encryption, build protocol, pools, gateway/endpoint and transit forwarding |
| `ghosts-i2p-destination` | `src/lib.rs`, `ratchet`, `garlic`, `streaming`, `datagram` | Destination sessions, garlic cloves, reliable streams and datagrams |
| `ghosts-i2p-client` | `src/lib.rs`, `manager`, `sam.rs`, `http_proxy.rs` | Local client services: proxies, SAM/I2CP, forwarders, BOB, torrents and daemon IPC client |
| root `ghosts-i2p` | `src/lib.rs`, `engine.rs`, `live.rs`, `control.rs` | CLI, daemon lifecycle, live event loop, control socket and OS adapters |
| `ghosts-i2p-ui` | `src/lib.rs`, `ui/`, `model.rs` | Separate Slint desktop client and headless benchmark model |
| `xtask` | `src/main.rs` | Native package generation for Arch/Debian/RPM/tarball |

### Trace one path end to end

A useful way to learn the codebase is to follow a single message instead of
reading every file alphabetically:

1. **Inbound transport bytes:** start in `ghosts-i2p-transport/src/ntcp2` or `ssu2`
   (handshake/frame parsing), then `ghosts-i2p-protocol/src/i2np` (message decode),
   then `src/live.rs` (routing decision: store, lookup answer, tunnel forward or
   destination delivery).
2. **Outbound application traffic:** start in a local service such as
   `ghosts-i2p-client/src/socks_proxy.rs`, follow the destination stream in
   `ghosts-i2p-destination/src/streaming.rs`, then the ratchet/garlic layers in
   `ghosts-i2p-destination/src/ratchet` and `garlic.rs`, then an outbound tunnel in
   `ghosts-i2p-tunnel`.
3. **Configuration change:** start at `ghosts-i2p-core/src/config`, see how the key
   is validated and whether it is live-reloadable, then follow the typed value
   through `src/control.rs` and `src/live.rs`.
4. **UI action:** start at the Slint callback in `ghosts-i2p-ui`, follow the bounded
   JSON-RPC request through `ghosts-i2p-client/src/daemon_client.rs`, then
   `src/control.rs` to the runtime action and the next revisioned snapshot.

### Terms you will meet

- **Identity:** a router or destination public key container plus certificate
  and signing/crypto key types. The identity hash is SHA-256 of its serialized
  bytes.
- **RouterInfo:** a signed record describing a router identity, addresses,
  options and transport keys.
- **Destination:** an application endpoint independent of any single router.
  Its hash is used for addressing and LeaseSet lookup.
- **LeaseSet:** signed information telling peers which inbound tunnel gateways
  currently deliver traffic to a destination. Variants include standard,
  encrypted and meta LeaseSets.
- **NetDb:** the distributed hash table where routers store and look up
  RouterInfo and LeaseSet records.
- **Tunnel:** a layered path through routers. Each hop decrypts one layer and
  learns only the next hop.
- **Garlic message:** an I2P message carrying one or more encrypted "cloves"
  (for example destination payloads, LeaseSets and receipts).
- **Ratchet:** the ECIES-X25519-AEAD destination encryption/session mechanism;
  ML-KEM hybrid variants add a post-quantum key-encapsulation frame.
- **Lease / LeaseSet offline key:** a short-lived authorization to publish
  LeaseSets without holding the long-term destination key.
- **Fail closed:** on invalid, unsupported or ambiguous input, return an error
  and refuse the action instead of guessing or silently downgrading security.

## How the code and rustdoc are written

### Module-level explanations

Every module begins with `//!` documentation. For protocol and crypto modules,
the first paragraphs explain what problem the module solves in plain language,
then list wire formats or supported variants, then record security notes,
limits and a small compiled example where it fits. If you change a public
behavior, update that module block as well as the function comments.

### Public API doc comments

Public types, constants, enum variants, fields and functions carry `///` doc
comments. The convention is:

1. **Plain summary first:** one or two sentences saying what the item does and
   what it is used for.
2. **Inputs and byte formats:** lengths, endianness, prefixes, accepted ranges
   and which key/curve/hash a value belongs to.
3. **Errors and failure behavior:** which error variants are returned, and
   whether verification-style functions return `false` instead of an error.
4. **Invariants and state:** what a type guarantees after construction, whether
   it consumes state, and whether a failed attempt requires a fresh key.
5. **Security and compatibility notes:** constant-time caveats, zeroization
   limits, legacy compatibility status and which peers/interops remain external
   validation gates.
6. **Example where useful:** a short `# Example` that compiles and runs offline
   (`no_run` if it would touch live network or expensive resources).

Use intra-doc links such as [`IdentityEx::verify`] so readers can jump between
layers. Keep language direct: prefer "returns `false` for a wrong length" over
"invalid input is not accepted". Explain abbreviations once (for example,
"ML-KEM (formerly Kyber), a post-quantum key-encapsulation mechanism").

### Internal comments and tests

Non-obvious constants, state transitions and protocol ordering deserve a short
`//` comment explaining *why*, especially where a value mirrors a pinned i2pd
definition or prevents a security mistake. Do not restate what the next line
already says. Tests are part of the documentation: positive, negative, boundary
and tamper cases show how callers are expected to use the API and what must be
rejected.

### Build and preview API documentation

From the repository root:

```bash
# Build rustdoc for every workspace crate (no external crate docs)
cargo doc --locked --offline --workspace --no-deps

# Open the generated documentation (workspace root starts at target/doc/ghosts-i2p)
cargo doc --locked --offline --workspace --no-deps --open

# Compile and run the documentation examples only
cargo test --locked --offline --workspace --doc
```

The generated HTML is written under `target/doc/` and is not committed. The
Markdown book uses `mdbook`:

```bash
mdbook build .
mdbook serve . --open
```

### Keep docs truthful

- Treat [`docs/PROGRESS.md`](../PROGRESS.md) as the canonical status ledger.
  Snapshot counts in the README and introduction are updated after verified
  batches, not guessed.
- Do not describe a compatibility path as constant-time or independently
  reviewed when its module documents residual risk.
- Do not claim public-network interoperability from offline or loopback tests;
  those remain explicit external gates.
- When adding or renaming a book chapter, update
  [`docs/SUMMARY.md`](../SUMMARY.md) and verify links with `mdbook build .`.
- When changing tests or doctests, re-run the standard offline checks in
  [Building and testing](building-and-testing.md) and record the observed
  numbers in the progress ledger.

## Limits and reader expectations

The codebase is intentionally explicit rather than clever: most protocol layers
are bounded state machines with typed errors, and live socket coupling is kept
near the daemon boundary. Reading one crate at a time is feasible, but
cryptographic compatibility paths have documented non-constant-time caveats and
public-network behavior is still an external validation gate. For security
assumptions and known gaps, continue with
[Security model and limitations](security-model.md), [Pure-Rust policy](../PURE_RUST.md)
and [Dependencies](../DEPENDENCIES.md).

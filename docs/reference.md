# Documentation map

This book keeps the existing project documents as the source of truth for
module contracts, evidence and open gates, while adding explanatory chapters
that start with the problem and then show the I2P/Ghosts-I2P solution. The
explanatory architecture chapters cover the daemon composition, event loop,
config/persistence, NetDb, transports, tunnels, destinations/streaming, local
client services, NAT/reseed and UI/control boundaries.

## Reference documents

- [Feature and module checklist](feature-checklist.md): dedicated implemented/remaining checklist for all 49 modules, features, compatibility gates and external validation.
- [Full i2pd parity roadmap](FULL-PARITY.md): expanded pure-Rust router scope, phases and retired features to restore.
- [Progress ledger](PROGRESS.md): canonical module counts, completed batches,
  verification commands and next tasks.
- [Parity review](PARITY-REVIEW.md): upstream i2pd comparison and cross-module
  behavioral gaps.
- [Live runtime notes](LIVE-RUNTIME.md): live daemon behavior, transports,
  tunnels, destinations, client services and control integration.
- [Desktop architecture](UI-ARCHITECTURE.md): daemon/UI separation, control
  protocol, pages and UI workstream history.
- [Implementation plan](PLAN.md): module roadmap, milestones and effort model.
- [Module catalog](MODULES.md): all 49 module IDs with status, source mapping,
  targets, slices and exit criteria.
- [Reading the Ghosts-I2P code](development/reading-the-code.md): crate map,
  protocol glossary, API-documentation conventions, tracing a message and
  previewing rustdoc/Markdown docs.
- [Building and packaging guide](guide/build-and-package.md): build commands,
  individual package formats, reproducibility options and installation.
- [Packaging reference](PACKAGING.md): package contents, install paths and
  release guidance.
- [Dependencies](DEPENDENCIES.md): reviewed crates and backend justification.
- [Pure-Rust policy](PURE_RUST.md): rules for allowed Rust dependencies and
  forbidden foreign/native/unsafe implementations.
- [Source inventory](INVENTORY.md): baseline C++ file/line inventory and module
  ownership.
- [Historical daily workflow](DAILY.md): original daily session protocol and
  task decomposition.

## Module specifications

The module pages follow the stable IDs in `MODULES.md`. Some module IDs
represent multiple design slices; the module page records tests, boundaries and
remaining external gates. Restricted or out-of-scope pieces are called out in
the [status and scope](status-and-scope.md) chapter rather than being marked
complete silently.

## Documentation conventions

- Write all documentation in Markdown; do not add foreign implementation
  languages for tooling.
- Update `docs/PROGRESS.md` after each verified implementation batch with the
  commands and outcomes actually observed.
- Keep security-sensitive settings fail-closed and document any unsupported
  option explicitly.
- Preview locally with `mdbook serve . --open`; generated HTML is written to the
  ignored `book/` directory.

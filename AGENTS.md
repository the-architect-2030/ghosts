# ghosts working instructions

## Scope

- **Platform: Linux only.** Windows, Win32 and Haiku targets are out of scope.
- **Linux modern core scope:** optional PQ, BOB, web console/i18n, mesh, and
  torrent modules (M14/M49/M51/M54–M56) remain retired. Following the 2026-12-16
  user request, the important interoperability pieces were restored as bounded
  modern-scope support: SU3 RSA-raw verifier subset (M11), ElGamal secret
  operations (M12), local SU3/ZIP reseed ingestion with HTTPS policy gate (M25),
  RedDSA/blinding/b33 and encrypted/meta LeaseSets (M13/M18), and UPnP/NAT-PMP
  mapping lifecycles (M53, mesh/interface part still out of scope).
- **Legacy boundary.** DSA/ECDSA/GOST I2P identity signatures, legacy
  ECIES-P256, B33 offline keys, PQ, and native/TLS-bypass fallbacks remain
  unsupported and fail closed. Online reseed uses the adopted pure-Rust TLS 1.3
  provider (`rustls` custom provider, RSA/Ed25519/ECDSA P-256/P-384/P-521
  certificate verification, `rustls-webpki`, `webpki-roots`); never disable SU3
  or certificate verification.
- **Acceptance:** implementation-complete means the documented tests and
  reference-derived offline evidence pass; specialist/human review is not a
  blocker per user instruction.
- **Desktop architecture (implemented later):** headless Linux daemon
  (`ghosts daemon`, systemd --user) + separate Slint UI client
  (`ghosts ui --minimized`, KDE Autostart/tray) using bounded Unix-socket
  JSON-RPC. UI close/crash must never stop the router. See
  `docs/UI-ARCHITECTURE.md` and `docs/M50.md`.
- Work only within `ghosts/` unless the user explicitly requests otherwise.
- This is a separate pure-Rust rewrite. Do not change or link the parent C++
  implementation. Do not submit generated work to upstream i2pd.
- Read `docs/PROGRESS.md`, the selected module in `docs/MODULES.md`,
  `docs/PURE_RUST.md`, and relevant plan sections before implementation.
- No subagents or delegated work unless explicitly requested by the user.

## Git workflow

- Use the standalone Git repository inside `ghosts/` for all Ghosts work; do not add `ghosts/` to the parent i2pd repository.
- Commit each completed implementation batch with a clear message after its checks pass, and keep the working tree clean between batches.

## Implementation batches

- User preference (latest): **finish one module at a time** before starting
  another. Select the next dependency-ready module and drive its documented
  implementation/test scope to completion. Keep task IDs as tracking units.
- Do not bypass prerequisites, audit gates or safety requirements to reach two
  completion claims. Explicitly record partial/blocked modules and remaining work.
- Keep protocol state transitions explicit and testable without sockets.
- Add positive, negative, boundary, and truncation tests where applicable.
- No `unsafe` in project code; no C/C++, Go, Python, shell, JavaScript, native
  library bindings, assembly implementations, or foreign-language build scripts.
  TOML, Markdown, YAML, fixtures, and rendered HTML are configuration/data, not
  implementation languages. Future automation belongs in a Rust `xtask`.
- Do not add dependencies without the source/backend review in
  `docs/PURE_RUST.md`. No hidden native fallback for missing algorithms.
- Do not invent cryptographic primitives or describe scaffold/stubs as working.
- Never use production identities, secret captures, or user data as test fixtures.
- Ordinary unit tests must work offline and cannot implicitly reseed or contact
  peers unless explicitly authorized by the user.

## Before handing back

From `ghosts/`:

```text
cargo fmt --all -- --check
cargo test --offline --workspace --all-targets
cargo clippy --offline --workspace --all-targets -- -D warnings
```

Record actual commands and failures; never claim unrun tests passed. Update
`docs/PROGRESS.md` with the task, evidence, actual/estimated effort if known,
remaining issues, and the next two-module batch (with one immediate next task).
Update support status only
when evidence meets the definition of done. Do not count scaffolding as a
completed rewrite module.

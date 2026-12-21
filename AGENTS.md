# ghosts-i2p working instructions

## Scope

- **Platform: Linux only.** Windows, Win32 and Haiku targets are out of scope.
- **Full pure-Rust router parity:** the target is now full i2pd feature parity
  for the router/daemon, implemented only in Rust. Previously retired/out-of-
  scope areas (web console/i18n, torrents, BOB, GOST/PQ, legacy DSA/ECDSA/RSA,
  ECIES-P256, B33 offline keys, mesh/Yggdrasil and full config compatibility)
  are planned in `docs/FULL-PARITY.md` and must use reviewed pure-Rust providers.
- **UI deferred:** keep the Slint UI for later; do not work on UI changes until
  router/daemon parity is solid.
- **Legacy boundary.** Native/TLS-bypass fallbacks remain forbidden. Legacy
  algorithms are only added through approved pure-Rust crates/providers with
  dependency review; until implemented those settings fail closed. Online
  reseed uses the pure-Rust TLS 1.3/1.2 provider; never disable SU3 or
  certificate verification.
- **Acceptance:** implementation-complete means the documented tests and
  reference-derived offline evidence pass; specialist/human review is not a
  blocker per user instruction.
- **Desktop architecture (implemented later):** headless Linux daemon
  (`ghosts-i2p daemon`, systemd --user) + separate Slint UI client
  (`ghosts-i2p ui --minimized`, KDE Autostart/tray) using bounded Unix-socket
  JSON-RPC. UI close/crash must never stop the router. See
  `docs/UI-ARCHITECTURE.md` and `docs/M50.md`.
- Work only within `ghosts-i2p/` unless the user explicitly requests otherwise.
- This is a separate pure-Rust rewrite. Do not change or link the parent C++
  implementation. Do not submit generated work to upstream i2pd.
- Read `docs/PROGRESS.md`, the selected module in `docs/MODULES.md`,
  `docs/PURE_RUST.md`, and relevant plan sections before implementation.
- No subagents or delegated work unless explicitly requested by the user.

## Git workflow

- Use the standalone Git repository inside `ghosts-i2p/` for all Ghosts-I2P work; do not add `ghosts-i2p/` to the parent i2pd repository.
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

## Continuous development mode

When the user asks to continue without stopping (for example “continue
development until you finish” or “do not stop”), treat each turn as a
multi-batch work session rather than stopping after one batch:

1. Finish the current verified batch, commit it, and update `docs/PROGRESS.md`
   with actual commands, outcomes, remaining work and the next ready task.
2. Immediately select the next independent ready task from the ledger,
   parity review, deferred configuration catalog or remaining UI polish. Do not
   ask the user to say “continue” again while a safe, testable task remains.
3. Verify every batch with the standard offline checks, formatting, strict
   Clippy, doctests and release build; run `mdbook build .` when docs change.
4. Move to an independent task when a gate is externally blocked, recording the
   blocker and remaining scope rather than silently skipping it.
5. Stop only at a real blocker that requires external authorization/environment,
   a failed check the user must decide how to resolve, or when all in-scope
   implementation work is exhausted. Never claim completion beyond ledger
   evidence.
6. Preserve user constraints: do not rebuild package artifacts, do not add
   subagents unless explicitly requested, do not use native/unsafe fallbacks,
   and keep all work in the standalone `ghosts-i2p` repository.

A recurring automation may resume a stopped session, but usage limits and
permission prompts can still interrupt it; never promise infinite unattended
execution.

## Before handing back

From `ghosts-i2p/`:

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

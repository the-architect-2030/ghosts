# Working on ghosts-i2p a small part every day

> Historical planning and daily-workflow notes. Current status, completed
> batches and remaining work are tracked in [PROGRESS.md](PROGRESS.md) and
> [FULL-PARITY.md](FULL-PARITY.md); older task wording below is not current
> state.

## Session size and expectations

**Current user preference: work in two-module batches per continuation.**
The 1–3-hour slices below remain planning/tracking units, not a session limit.
A batch includes reference study, implementation, review, tests and handoff.
Blocked/partial modules must remain explicitly incomplete. AI assistance does
not replace independent human protocol/security review.

The first 30 sessions focus on trustworthy foundations. They are not a promise
of a working router in 30 days. Sessions below assume roughly 1–3 hours each;
their task budgets are narrower initial subtasks, not replacements for complete
module estimates. Remaining module work is explicitly tracked in the ledger.

## A repeatable daily protocol

1. **Resume:** read `AGENTS.md`, `PROGRESS.md`, the next two module entries and
   relevant decision/spec/fixture notes. Honor the two-module batch preference.
2. **Bound:** state one behavior, input/output contract, limits, source references,
   non-goals and tests. If the scope exceeds the session, narrow it before coding.
3. **Specify:** write at least one independently expected example and one failure
   case. Do not derive all expected bytes using the implementation under test.
4. **Implement:** small Rust-only change, no speculative neighboring module stubs.
   Introduce a crate only when this task needs real code in it.
5. **Review:** offsets/lengths/overflow/state changes, cancellation, secrets,
   allocation/work limits, dependency features, and error behavior.
6. **Verify:** format, offline unit/integration tests, Clippy and relevant extra
   checks. Network tests are separate, opt-in work requiring approval.
7. **Handoff:** update the ledger with evidence, open questions, measured effort
   if available, the next batch and one immediate next task. A stopped mid-task session
   should leave the branch compiling or clearly explain the outstanding failure.

Do not auto-commit or change upstream code. Keep each task as one reviewable diff;
the user can choose when to commit. Never schedule tasks to run autonomously on
future days: each new session needs the user's request and current context.

## First 30 sessions

**Current implementation progress: D01–D14 complete (M01/M02); independent human
review remains pending.** D15 dependency/provider investigation is still open.
M03 has offline time engines (D16–D20 scope) but lacks its live adapter; M04 has
typed core parsing/precedence/diagnostics but not all D21/D22 compatibility work.
M04 now has expanded destination/TCP/ACL schemas and stored snapshot validation.
M05's initial Linux backend covers D26–D28 and its remaining failure tests;
cross-platform and independent review remain open. M06 and M08 are now implemented;
M07 has an offline cooperative kernel (bounded async send, sendable CPU submitter)
but no I/O reactor/driver. Next batch: M07 and M09, with dependency/provider review
before introducing external crates. M03's network adapter remains blocked until
M07/M26; do not silently bypass it.

Each task requires the previous task unless specified otherwise. They are a
starting queue; update task subdivisions with actual effort rather than rushing.

| ID | Module / concrete task | Acceptance evidence and boundary |
| --- | --- | --- |
| D01 | M01.1: create `ghosts-i2p-core`; checked byte cursor and truncation error | Empty/exact/overread/zero-length reads; failed-read position documented; standard library only. No endian/encoding work. |
| D02 | M01.1: cursor checkpoint/subslice and complete-consumption API | Nested bounded slice cannot read outside field; trailing bytes rejected when requested. No parsing framework. |
| D03 | M01.2: unsigned big-endian u16/u32 reads | Fixed independent bytes, every truncation boundary, no advance on failed reads if that is D01's contract. |
| D04 | M01.2: unsigned u64 and needed little-endian reads | High-bit/max values, byte-order distinction and conversion limits; no implicit host endian. |
| D05 | M01.2: bounded output buffer and integer writers | Exact expected bytes; output limit failure leaves documented state; no arbitrary packet allocation. |
| D06 | M01.2: bounded length-prefixed fields | Zero/max/oversize/overflow inputs and output sizes, field-specific limits. |
| D07 | M01.3: fixed-size identifier/hash byte types | Distinct router/tunnel/hash types where useful; length mismatch tests; no secret-bearing type with automatic debug. |
| D08 | M01 audit/checkpoint | Rust-only exhaustive truncation/mutation loops; review API/errors/limits; list remaining M01 exits, do not assume module complete. |
| D09 | M02.1: specify I2P Base64 examples and limits | Record alphabet differences, source/license and expected bytes; empty, 1/2/3-byte and multi-block examples. |
| D10 | M02.1: Base64 encoder | All D09 vectors; checked sizing; no standard-alphabet substitution or new dependency. |
| D11 | M02.1: Base64 decoder | Vectors and rejected alphabet/padding/length cases; bounded output and canonicalization per spec. |
| D12 | M02.2: Base32 encoder | Independently expected bit-boundary cases and hash formatting. |
| D13 | M02.2: Base32 decoder | Case/padding/trailing-bit policy, hostile length limits; no name resolution or network access. |
| D14 | M02.3: encoding review and fixtures | Port relevant upstream Base64 cases with attribution; independent vectors and deterministic mutation tests; track remaining exits. |
| D15 | Cross-cutting G1 dependency/TLS feasibility record | Inspect provider/transitive source information if access is approved; otherwise record unresolved evidence. No dependency installation or native fallback. Modern crypto/TLS/entropy candidate table with explicit unknowns. |
| D16 | M03.1: clock traits and test clock | Separate wall and monotonic readings; deterministic advancement; no sockets/NTP. |
| D17 | M03.1: timestamp units and checked conversion | Seconds/milliseconds boundaries, pre-epoch/error policy, overflow and endianness examples. |
| D18 | M03.2: expiry/skew validation helpers | Exact boundary, expired/future and wall-clock jumps; timers never use wall time. |
| D19 | M03.2: virtual deadline tests | Deadline cancellation/replacement primitives without a production runtime; avoid overdesigning an async scheduler. |
| D20 | M03 review and future sync policy | Document peer/NTP trust limits and remaining async integration. Do not claim network-time implementation complete. |
| D21 | M04.1: general/config/path/transport option inventory | Table maps baseline names/defaults/semantics to supported/renamed/deferred/ignored/rejected status; no pretend support. |
| D22 | M04.1: client/tunnel/control option inventory | Include option handling outside `Config.cpp`; references and remaining gaps recorded. |
| D23 | M04.2: minimal typed offline config and validation | Data directory, network ID and limits only; defaults and invalid range tests; no full configuration-language implementation yet. |
| D24 | M04.2: CLI/config merge semantics for that subset | CLI-over-file tests, unknown option errors and secret-redaction policy. Adopt a parser only after review if truly needed. |
| D25 | M04 checkpoint and unsupported-option diagnostics | Security-sensitive deferred options fail explicitly; list unimplemented file/tunnel/reload schema work. |
| D26 | M05.1: ghosts-i2p data-root and safe relative paths | Root escape, absolute path, traversal and invalid component tests; temp fixtures only, no real user data. |
| D27 | M05.1: minimal storage abstraction and isolated fixtures | Read/write corruption/missing-file cases; no production keys; define platform permission/locking limitations. |
| D28 | M05.2: atomic replace prototype on the test platform | Interrupted-write/error behavior and documented durability guarantees; do not claim cross-platform correctness. |
| D29 | Foundation integration checkpoint | CLI exercise of implemented offline APIs only; regression tests, no external I/O or ports; reconcile task/module/support status. |
| D30 | Estimate calibration and next vertical slice selection | Compare actual effort to estimates, resolve open contracts, list deficits and choose exactly one ready continuation. Do not jump to NTCP2 just to show traffic. |

D15 is an investigation task, not permission to add a speculative TLS stack.
Network/source retrieval that requires permissions must respect them. It can
record a blocker and still allow D16. D21/D22 are inventory work, not assertions
that the represented services exist. D26–D28 use only the implemented M04 subset.

## After session 30

Finish outstanding foundation exits and approve dependencies before beginning
modern crypto/data formats. Then follow the implementation waves in `PLAN.md`.
For every module, turn the next numbered slice in `MODULES.md` into small tasks:

```text
Mxx.a — reference/spec inventory and one wire fixture
Mxx.b — bounded types/codec for one message or field
Mxx.c — positive + truncation/negative vectors
Mxx.d — one explicit state transition and its rejection paths
Mxx.e — timer/loss/cancellation/resource-limit behavior
Mxx.f — module integration using injected fake handles
Mxx.g — opt-in reference interop, if relevant and approved
Mxx.h — review, documentation, support matrix and remaining work
```

These are patterns, not eight fixed days per module. A ratchet, SSU2 reliability
or streaming module may need dozens of such tasks; a small encoding helper may
need fewer. Give each task a stable ID in the ledger and preserve it if delayed.

Every fifth implementation session: reserve time for accumulated integration,
review and refactoring, not only new code. Every 20 sessions and milestone:
re-estimate based on actual evidence. If a task touches several unimplemented
protocol layers, narrow it to an interface/fixture or declare it blocked.

## Copyable request for a future day

> Continue ghosts-i2p in the next two-module batch. Read ghosts-i2p/AGENTS.md,
> ghosts-i2p/docs/PROGRESS.md, ghosts-i2p/docs/PURE_RUST.md and the selected modules.
> Use Rust only; no native backends or live-network tests. Respect prerequisites,
> add positive/negative/boundary tests, run formatting/tests/Clippy, and update
> PROGRESS.md with evidence, incomplete/blocked work, the next batch and immediate task.
> Do not modify the parent C++ project or claim unimplemented features work.

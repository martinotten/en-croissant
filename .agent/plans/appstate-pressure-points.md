# AppState pressure points — fix plan

**Status:** implemented (P3 → P1 → P4 → P2), reviewed — approve with fixes, all applied
**Date:** 2026-12-10
**Input:** the AppState deep dive and its Opus validation (`.agent/findings.md`,
"AppState god-node validation", commit `e3ade5cb`). Graph baseline: 2813 nodes
/ 7691 edges / 121 communities; AppState is the #1 god node (78 edges).

## Premise

`AppState` (`src-tauri/src/main.rs:77`) is a composition root, not a god
object: zero `impl` blocks, 10 fields, one construction site
(`AppState::default()` + `.manage()`). Its fan-in is Tauri's DI convention —
43 command handlers take `State<AppState>` — plus 16 module-import edges that
duplicate the function edges from the same files (deduplicated, the fan-in
reads as 62) and the `db/pool.rs` accessor family.

The pressure points are therefore not the edge count. They are four concrete
defects the validation surfaced, each with a small, behavior-preserving fix.

## Work items

### P1 — `EngineRegistry` façade over the two engine fields

**Problem.** The engine lifecycle is the only subsystem without a façade.
`engine_processes` + `analysis_cancel_flags` receive **16 production accesses
across 9 functions**: `chess/commands.rs` ×12 (`get`/`get_mut`/`insert`/
`remove`/`contains_key` inlined in five handlers), the `main.rs` exit hook,
and `chess/analysis.rs` ×3 (flag lookup, insert, ptr-eq `remove_if`).
`EngineProcess` itself is encapsulated; the inlined part is keyed lookup +
lifecycle.

**Change.** New `src-tauri/src/chess/registry.rs`: `EngineRegistry` owning
both DashMaps, with intent-named methods:

- `process(key)`, `process_mut(key)`, `contains(key)`, `insert(key, process)`,
  `remove(key)` — replaces the raw map calls in `chess/commands.rs`
- `request_cancel(id)`, `insert_cancel_flag(id, flag)`,
  `remove_cancel_flag_if(id, &flag)` — replaces the three `analysis.rs` sites
- `shutdown_all()` — the exit hook (`main.rs:328`), replacing the direct
  `iter()` + `kill_sync` loop

`AppState`'s two engine fields become one `engine_registry: EngineRegistry`.
Tests assert through registry accessors (`len`, `is_empty`).

**Effect.** 16 inline accesses → one subsystem, mirroring `db/pool.rs` (DB)
and `GameController.generation` (phase 5). In the graph, AppState points at
`EngineRegistry` as a type; `EngineProcess` hangs off the registry.

**Gates.** Behavior-preserving; all engine-command tests unchanged;
`cargo test` ≥ 301; clippy ≤ 58.

### P2 — Lazy socket bind in `AuthState`

**Problem.** `AppState::default()` binds a loopback `TcpListener`
(`oauth.rs:31-61`) although nothing needs the port until `authenticate` runs.
The chess/game test fixture works around it with a full struct literal
(`game/testutil.rs:204-241`), including a hand-built `BasicClient` — the
fixture mirrors private field layout and breaks on any field change.

**Change.** Make `AuthState::default()` side-effect-free. Defer
`get_available_addr()` + `create_client(redirect_url)` into a lazily
initialized context (`Arc<OnceLock<AuthContext>>` or an explicit
`prepare()` — the field must stay `Clone`-able; decide at implementation).
`authenticate` builds the context before opening the URL and before spawning
`run_server`; `run_server` and `authorize` read it from there.

**Effect.** Construction performs no I/O. The fixture collapses to
`AppState::default()` with the `game_manager` override it actually needs —
no more private-shape mirror.

**Gates.** OAuth flow tests; fixture simplification stays green; a test (or a
reviewed call-site assertion) proves the only `TcpListener::bind` path runs
on first `authenticate`.

### P3 — Complete the DB/PGN façade

**Problem.** Three accesses bypass `db/pool.rs`, so "the DB fields sit behind
the pool.rs façade" is only mostly true:

- `duckdb_connection_pool.entry(...)` in `db/maintenance.rs:43` — the
  compaction inspects `strong_count`/`connections` directly
- `aixchess_extension_path` written in `db/search.rs:433,503` and
  `main.rs:281-284`
- `pgn_offsets` is the PGN reader's offset cache (`pgn.rs:37,181`), not a DB
  resource — the field's position invites the wrong reading

**Change.** Move the compaction entry logic into `pool.rs`
(`compact_pool_if_unused(file)` or similar, returning the compaction
outcome) and call it from `maintenance.rs`. Add `pool.rs` accessors for the
extension path (get + set). Document `pgn_offsets` as the PGN reader's
offset cache in a doc comment; keep the plain field (a newtype for three
accesses in one file is ceremony, and `pgn.rs` already owns every access).

**Effect.** The façade claim becomes true; AppState's DB family reads as one
subsystem.

**Gates.** DB maintenance and search tests unchanged; `cargo test` ≥ 301.

### P4 — Explicit `AppState` imports

**Problem.** Nine handlers write `State<'_, crate::AppState>` without a
`use` (7 in `game/commands.rs`, 2 in `progress.rs`). The extractor records
their edges INFERRED and adds no import edge — an avoidable blind spot.

**Change.** `use crate::AppState;` + `State<'_, AppState>` in both files.

**Effect.** Nine INFERRED edges become EXTRACTED; two `imports_from` edges
appear; the graph topology matches the source.

**Gates.** Trivial; full test run.

## Non-goals

- **Reducing AppState's edge count.** The DI root keeps its fan-in by design;
  handlers will always take `State<AppState>`. The fixes target access
  consolidation, side effects, and graph honesty — not the node's rank.
- **`imports_from` double-counting.** Extraction modeling, not code; stays
  an analysis note (findings.md).
- **R-10 lossy path-string keys.** Audit item, deferred (needs its own
  key-normalization design).
- **The `commands` god node.** Generated bindings, unrelated.

## Sequencing and coordination

Order small → structural: **P4 → P2 → P3 → P1**, one commit each.

**Coordination:** the concurrent gate session currently holds uncommitted
changes in `src-tauri/src/game/commands.rs`, `game/testutil.rs`,
`progress.rs` and `engine/*` — the files P2 and P4 edit. Land or merge that
work first; never commit its files.

## Verification

- Per commit: `cargo fmt --check`, `cargo test` (≥ 301), `cargo clippy
  --all-targets` (≤ 58 warnings), `git diff --check`.
- P2 pin: `AppState::default()` performs no bind; the fixture reduction is
  the regression check.
- Re-run graphify (detect → `.graphify_filter.py` → `.graphify_label.py`):
  **done** — pure-app graph 2850 nodes / 7771 edges / 124 communities, 0
  non-app leaks. `EngineRegistry` node present; `AppState → EngineRegistry`
  EXTRACTED (`field`, `main.rs:85`); the nine P4 handler edges EXTRACTED; two
  new `imports_from` edges (`game/commands.rs`, `progress.rs`). AppState's
  own edge count is 83 (references 64 + imports 18 + contains 1) — the
  handlers keep their `State` edges, which is the point.
- Opus review round on the plan and the implementation (same review thread),
  verdict recorded here.

**Baseline note.** The tree runs **299** Rust tests, not the 308 this plan
first recorded: `HEAD` before these changes has the identical 311 `#[test]` /
`#[tokio::test]` attributes, so 308 was a stale count from an earlier tree,
not a regression. The gate is the measured count: 299 before, 301 after P2's
two new tests.

## Implementation record

Shipped in order **P3 → P1 → P4 → P2** instead of P4 → P2 → P3 → P1: the
other session held `game/commands.rs`, `game/testutil.rs` and `progress.rs`
uncommitted, which blocked P4 and P2 (P1's fixture edit too) while P3/P1's
remaining files were clean. That session's diffs turned out to be pure
`cargo fmt` output and landed first as `style(rust)`.

| # | Commit | Gate |
|---|--------|------|
| P3 | `refactor(db): complete the DB/PGN façade (P3)` | 299 tests; 51 clippy warnings |
| P1 | `refactor(chess): give the engine sessions a registry (P1)` | 299 tests; 51 |
| P4 | `refactor(commands): import AppState explicitly in the nine handlers (P4)` | 299 tests; 51 |
| P2 | `refactor(oauth): bind the callback port on first use (P2)` | 301 tests; 51 |

Deviations from the sketches above:

- **P1:** `process_mut` was dropped — every mutation goes through the inner
  `Mutex`, so returning a cloned `Arc` is enough and stays valid across
  `await`. Added `kill_tab` (the `kill_engines` loop, keyed by tab prefix),
  which keeps the kill logic inside the registry instead of the command.
  `shutdown_all` and the flag methods match the plan.
- **P2:** `Arc<OnceLock<AuthContext>>` (open decision resolved); the fixture
  is now literally `AppState::default()`.
- **P3:** `with_pool_compaction` (not `compact_pool_if_unused`) wraps the
  closure and returns its `Result` — the caller keeps deciding what to
  compact. `aixchess_extension_path` also gained callers in `db/testutil.rs`,
  so every read/write now goes through `pool.rs`.

## Open decisions

Resolved during implementation: P2 uses `Arc<OnceLock<AuthContext>>`; P3's
compaction wrapper returns the closure's `Result` (see the deviations in the
Implementation record).

## Review round (Opus, same thread)

**Verdict: approve with fixes.** No blockers; the reviewer confirmed the
façade boundaries (only `pgn.rs` still touches a field directly, as
designed), P4's remaining `crate::AppState` mentions are test-only, `bind` is
the single caller of `get_available_addr`, and `with_pool_compaction` is the
old body moved verbatim.

Applied after the review:

- **P1 concurrency:** the two `get_best_moves` re-lookups no longer
  `expect`; a session that ends during `stop()` or the 50 ms sleep now
  returns `Ok(None)` instead of panicking. Cloned `Arc`s mean a concurrent
  `remove` can run where the old DashMap guard blocked it.
- **P1 tests:** `kill_tab` tolerates a vanished session and
  `request_cancel`/`remove_cancel_flag_if` tolerate unknown ids.
- **P2 test:** the context initializes once (same instance, same port).
- **Fixture names:** `game_manager_app_state`/`app_state` were identity
  wrappers once P2 removed the socket work; both are gone, callers use
  `AppState::default()`.
- **Docs:** `is_empty` documents that it covers sessions *and* flags; the
  compaction doc names the held shard lock as the marker mechanism; the
  `chess` module map no longer says the commands are colocated with the
  registry.
- **Correction:** P3's commit message says the extension path was written
  from "three places"; it was four (`main.rs`, two `search.rs` test sites,
  `db/testutil.rs`). The message stands; the plan record is the correction.

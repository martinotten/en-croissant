# Decisions

## db module split (branch `refactor/db-module-split`, worktree `350a26/db-module-split`)

Goal was to split the 2,553-line `src-tauri/src/db/mod.rs` into focused
modules. Commits: `f71d1943` (pool/schema/filters extraction), `9599e370`
(per-domain split + facade), `5cbcbfce` (cleanups, unification, renames),
`e9c7cc63` (docs: module map + mutation verification), plus a review-fix
commit narrowing visibility and making the facade exports explicit.

### Module map (`src-tauri/src/db/`)

- `mod.rs` — 55-line facade: module map doc comment, `mod` declarations,
  `pub use` re-exports. Mirrors the `game/` module pattern so `main.rs`
  (`collect_commands!`/`collect_events!`), `chess.rs` and `puzzle.rs` keep
  their import paths. The models DTOs are re-exported by explicit name, not
  by glob: exactly the four used outside `db` —
  `DatabaseProgress` (main.rs events), `GameQuery` + `PositionQueryJs`
  (chess.rs) and `Puzzle` (puzzle.rs).
- `models.rs` — the single types module: every Tauri boundary DTO (query
  inputs, results, events, `PositionQueryJs`/`PositionStats`).
  `DatabaseInfo` fields are `pub` so `legacy.rs` can construct it.
- `pool.rs` — connection pools and per-database caches, including the
  `position_cache` accessor (cache lifecycle).
- `schema.rs` — `games` table layout: `INIT_SCHEMA_SQL`, `GAME_COLUMNS`,
  `GAME_SELECT_COLUMNS`, `game_appender`, `parse_normalized_game` (the row
  mapper shared by the query, export and collection paths), and the
  `db_info` helpers (`ensure_db_info_table`, `read_db_info`,
  `write_db_info` — info.rs uses all three).
- `filters.rs` — SQL clause builders for the query commands.
- `games.rs`, `players.rs`, `tournaments.rs`, `stats.rs`, `info.rs` — one
  module per resource; Tauri commands are colocated with the domain
  functions (collection.rs precedent), not a separate commands.rs.
- `import.rs`, `export.rs`, `maintenance.rs` — file-level operations;
  `prepare_pgn_import` (table setup + title/description for a new database)
  lives in import.rs, its only caller.
- `search.rs` — position search; still owns the `PositionCache` struct
  (domain logic), while its cache lifecycle lives in `pool.rs`.
- `legacy.rs`, `legacy_encoding.rs` — the released SQLite format
  (pre-existing modules, untouched by the split).
- `collection.rs` — selected-game collections.
- `annotations.rs`, `parse.rs` — move-text encoding and PGN parsing.
  `parse.rs` was `pgn.rs` (renamed); `Progress` in `import.rs` was renamed
  `ImportProgress`. `PgnProcessor` and `DatabaseProgress` kept their names.

### Clause builders (`filters.rs`)

`build_game_where_clauses` and `build_position_where_clauses` stay separate
entry points because their semantics genuinely differ (`wanted_result`,
Any-sides AND-pair, `COALESCE(fen, INITIAL_FEN)`), but both are built from
the same `push_*` helpers. Two snapshot tests pin the exact clause order and
wording, so future refactors must keep the generated SQL byte-identical.

### Tests

- Unit tests live beside their functions; cross-cutting round-trip tests
  (import → edit → export, compaction ID stability, pool reuse) live in
  `db/tests.rs`; fixtures in `db/testutil.rs` (precedent:
  `game/testutil.rs`), including the shared `game_query()` fixture —
  using it instead of inline `GameQuery::default()` keeps clippy's
  `field_reassign_with_default` quiet.
- `tests.rs` depends on a `pub(super)` visibility contract: `update_game`
  (games.rs), `compact_db` (maintenance.rs), `read_database_info` (info.rs),
  `export_game` (export.rs), `get_or_create_database_pool` (pool.rs),
  `game_appender`/`parse_normalized_game`/`INIT_SCHEMA_SQL`/
  `GAME_SELECT_COLUMNS` (schema.rs). Everything else in `db` is either
  file-private or re-exported by the facade; `query_games` (games.rs),
  `create_duckdb_pool` and `load_aixchess_extension` (pool.rs) have no
  callers outside their own file and are private `fn`s.

### Scope and gates

- Intentional SQL exception to the behaviour-preserving claim: `f71d1943`
  moved the `db_info` reads and writes from literal keys
  (`WHERE name = 'title'`) into `read_db_info`/`write_db_info` with bind
  parameters (`WHERE name = ?`), and made table creation
  `CREATE TABLE IF NOT EXISTS`. Behaviour is identical (tests pin it), but
  the SQL text differs from the base.
- `parse.rs` (655) and `legacy_encoding.rs` (603) exceed the ~400-line
  target but were already standalone modules before the split; they were
  deliberately left as-is. `filters.rs` (749) and `search.rs` (550) are
  over 400 only because of their large inline test modules (~447 and ~338
  test lines).
- Known warnings left alone: `Error::NotDistinctPlayers` unused variant
  (error.rs), `field_reassign_with_default` in collection.rs tests and
  `too_many_arguments` in fs.rs — all pre-existing on master.
- Bindings regenerate via `cargo run` in `src-tauri/` (debug, export runs
  in `main()` before window creation); `cargo test` does not regenerate.
  The branch's `generated.ts` diff vs master is the `getPlayer` removal
  plus two DTO doc comments that models.rs had gained earlier without a
  regeneration.
- Merge state: merged into master as `49c8ef75`. Master's files campaign
  (`21ca8e4e`, `78c538fb`, `1f3ae4f0`) landed first, so the merge kept
  master's newer coverage state in `current-task.md` verbatim and added the
  split as a one-line entry; MUTATION-TESTING.md auto-merged with both the
  files-campaign content and the `db/filters.rs` row intact.

## chess module split (branch `refactor/chess-module-split`, worktree `350a26/chess-module-split`)

Goal was to split the 964-line `src-tauri/src/chess.rs` into focused
modules, then raise the new modules to full coverage. Commits:
`84493bec` (types/eval/uci/process extraction, tests move with code),
`a6a52b75` (analysis + commands split, `build_analysis_fens`
extraction + 5 new tests), `b8ecefbe` (coverage push: fake UCI engines,
300 tests, chess 46.5% → 99.2% lines), `2d419788` (review fixes:
visibility tightening, the four uncovered branches, MultiPV=2 spawn
test — chess → 99.5%), plus docs entries. Plan and
full verification numbers: `.agent/plans/chess-module-split.md`.

### Module map (`src-tauri/src/chess/`)

- `mod.rs` — 37-line facade: module-map doc comment, `mod` declarations,
  explicit `pub use` re-exports of exactly what `main.rs` imports
  (`BestMovesPayload`, `EngineProcess`, the 8 commands).
  `src/bindings/generated.ts` is byte-identical to master; `main.rs`
  changed by 5 lines (the turbofish registration, see scope notes).
- `types.rs` — the six Tauri-boundary DTOs; derives and serde names
  unchanged. `BestMoves`/`MoveAnalysis` fields are `pub(super)` (only the
  chess tree touches them); `EngineOptions`/`AnalysisOptions`/`EngineConfig`
  keep `pub` fields.
- `eval.rs` — the naive static evaluator; `piece_value`, `count_material`
  and `qsearch` are module-private (only the in-module tests touch them),
  `naive_eval` is the `pub(super)` entry point `analysis.rs` uses.
  100% line coverage.
- `uci.rs` — `parse_uci_attrs` (`pub(super)`) and module-private
  `invert_score`. 100% lines.
- `process.rs` — the `EngineProcess` wrapper. `kill_sync` stays `pub`
  (`main.rs` shutdown calls it); everything else cross-module is
  `pub(super)`.
- `analysis.rs` — `analyze_game`/`cancel_analysis` (commands colocated
  with their domain, db precedent) plus `build_analysis_fens`, the pure
  move-list → positions expansion with sacrifice flags, extracted so it
  gets direct tests (prefix accumulation, hanging-queen flag, mate
  cutoff, unplayable move).
- `commands.rs` — the six engine-session commands, colocated with the
  `AppState.engine_processes` registry they drive.
- `testutil.rs` — the `#[cfg(test)]` fixtures: the shared `pos()` helper,
  the fake `/bin/sh` UCI engine scripts (search/analysis/slow/config) and
  the mock app with `AppState`, events and IPC-registered commands.

### Scope notes

- Behaviour-preserving: no signature or logic changes beyond the
  `build_analysis_fens` extraction (same code, moved verbatim; the
  `options.moves.clone().into_iter().take(i+1)` became
  `moves.iter().take(i+1).cloned()`).
- `src/bindings/generated.ts` is byte-identical to master — verified by
  exporting the bindings from scratch copies of both trees (a probe test
  runs `tauri_specta::Builder::<Wry>` over the real commands; the
  checked-in file is only regenerated by `main()` under
  `#[cfg(debug_assertions)]`, which `cargo test` never runs, so the empty
  `git diff` alone proved nothing). `main.rs`
  changed by 5 lines: `get_best_moves`/`analyze_game` became generic
  over `tauri::Runtime` so the mock-runtime tests can call them with
  `AppHandle<MockRuntime>`, and `collect_commands!` registers them as
  `::<tauri::Wry>` (tauri-specta strips the turbofish for
  `generate_handler!`, so the IPC surface is unchanged).
- `cargo llvm-cov` lines: crate 74.98% → 81.7%; chess module 37.74% →
  99.5% (eval/process/testutil/uci 100%, analysis 99.5%, commands 98.8%;
  the 9 remaining lines are 8 `#[tauri::command]` attribute lines and one
  closing-brace region artifact with no line mapping). 300 tests pass
  (263 baseline + 37 new). Test fixtures: fake `/bin/sh` UCI engines and a
  mock app with IPC-registered commands in `chess/testutil.rs`;
  `db::testutil::reference_db` (file-based duckdb) reused via `pub(crate)`
  re-exports from `db/` and `game/`.
- rustfmt drift: `cargo fmt` with rustfmt 1.11.0 also wants to reformat
  11 pre-existing files (engine/, game/, progress.rs, sound.rs); those
  changes were reverted to keep the branch diff focused. It also
  mangles long `\`-continued string literals — the fake-engine scripts
  are built from an array of lines instead.
- Merge state: merged into master as `3aaa5e75` (no-ff, per the db-split
  precedent), after the review round `2d419788` applied all its findings.
  The branch `refactor/chess-module-split` is kept; the task worktree is
  removed. `current-task.md` keeps the coverage/mutation campaign state
  with the split as a one-line entry, like the db merge.

## TS chess helpers: concept modules, no barrel (planned 2026-12-07)

`src/utils/chess.ts`, `misc.ts` and `score.ts` are dissolved into modules that
each hold one concept; plan and module table in
`.agent/plans/chess-ts-split-target.md`, diagrams in
`.archify/architecture-chess-split-20261207-135629/chess-target-*.html`.

- **No `index.ts`/facade.** Callers import the module they use (house style:
  `no-state-atoms-barrel`). The facade plan in `chess-ts-split-review.md` is superseded.
- **No misc/utility grab-bags.** A helper with one caller moves to that caller;
  a shared helper gets a module named for its concept. Test: a module's
  functions must form one call-graph group, or share one narrow, nameable concept.
  The earlier `notation.ts` (4 groups) and `stats.ts` (2 groups) failed this.
- **Strict move notation:** `domain/chess/san.ts` (parseSanOrUci) and
  `domain/chess/lan.ts` (makeLan) are separate; uciNormalize lives in
  `tree/line.ts` (clustering: no link to parseSanOrUci); parseKeyboardMove lives
  beside MoveInput (input leniency is a UI rule).
- **Pure logic goes to `src/domain`** (tree, chess, pgn, score); `score.ts` is
  split into format / evaluation / gameStats so PGN export and game stats can
  move to the domain in one step. `getOpening` goes to `src/adapters/tauri`.
- **PGN import = port + use case + adapter:** `application/pgn/importPgn.ts`
  (lex via the injected `PgnLexer` port, parse via `domain/pgn`) is shared by
  `openFile` and `parsePGN`; `utils/pgnImport.ts` only wires the Tauri lexer
  and `unwrap` feedback. The parser stays pure in `domain/pgn` — moving it to
  the adapter would make `application` depend on `adapters` (forbidden).
- **NAG tables are PGN rules:** `NAG_INFO`/`ANNOTATION_NAGS` move from
  `domain/tree/annotation.ts` to `domain/pgn/nag.ts`. Score stays its own
  package; merging it into pgn/tree would rebuild a hub.
- **No shared type file:** `domain/tree/types.ts` is split by concept —
  `tree/node.ts` (TreeNode, TreeState, ReportState), `tree/shape.ts`,
  `game/headers.ts` (+ getGameName), `score/types.ts`, `annotation/annotation.ts`.
  Package order stays acyclic: pgn → tree → score → annotation; game, chess
  are bases. Hence `gameStats` lives in `domain/tree`, not `domain/score`.
  `addPieceSymbol` (figurine display) moves to `domain/chess/figurine.ts`.
- **Clustering-backed adjustments** (`.agent/plans/chess-ts-split-clustering-report.md`):
  getNodeAtPath → tree/path; isBasicAnnotation derived from ANNOTATION_GROUPS;
  forceEnPassant beside Board; lan and figurine stay separate despite shared UI callers.

## Implicit state machine recommendations (2026-12-08, rev. 3)

The five recommendations from `reports/implicit-state-machines.md` (Sol-review
derived) are implemented. Durable choices:

- **Game lifecycle reducer** — `src/application/game/lifecycle.ts` owns the
  frontend representation of Rust's `GameStatus`: a pure `nextGamePhase(phase,
  event)` table where unreachable cells are no-ops (each event only fires from
  the phase its UI path renders). All four production writers (`useStartGame`,
  `useLiveGame` finish, `GameSidePanel` abort/newGame) write through it with
  functional sets; `currentGameStateAtom` is typed by `GamePhase` /
  `INITIAL_GAME_PHASE`. The Tauri adapter boundary is untouched. `useGameTimer`
  was deleted instead of wired up — flag fall is Rust's `tick_clock`, and the
  hook's only callers were tests.
- **Result-variant contract** — `gameResultOutcome` (`application/game/liveGame.ts`)
  is an exhaustive switch over `LiveGameResult`. The adapter keeps only
  `result.type`, so a new Rust result *variant* fails the build (TS2366,
  verified with a temporary fourth variant); a new end *reason* needs no change.
- **Puzzle session object** — playback state (`isPlayingSolution` + the abort
  controller) and the actual runner (`showHint`, `playSolution`) live in
  `usePuzzlesSession`; every session mutation (`clearSession`, `confirmDelete`,
  `selectPuzzle`, `loadPuzzleAt`, `generatePuzzle`) aborts the running loop, and
  an aborted runner returns instead of clearing a newer run's playback flag.
  `PuzzleSolutionControls` is presentation-only. Per-puzzle sessionStorage
  data, per-tab timer atoms, per-position hint shapes and the `ended` latch
  stay where they were.
- **Conversion recovery = accept-idle-after-reload** — the Rust import runs
  inside the command call with no job id, checkpoint or reattachment, so a
  reload orphans the job. `recoverConversionState` (`state/atoms/databases.ts`)
  resets a persisted `inProgress` at startup in `useAppStartup`; the atom reads
  sessionStorage on mount (`getOnInit` + a subscribing hook — `useSetAtom` never
  mounts the storage read). Closes invariant S-22. A persisted phase is worth
  designing only once Rust exposes a resumable job.
- **Analysis cancel cleanup** — `analyze_game` (`src-tauri/src/chess/analysis.rs`)
  removes the cancel-registry entry after the analysis body (async-block
  extraction). The two pre-refactor removal expressions were on disjoint normal
  paths — the old cancel branch returned immediately after its removal, the
  success tail had its own — so the extraction consolidated them into one
  removal rather than fixing a same-invocation double removal; the four
  error-path tests assert it. Rev. 4 made that removal ownership-checked
  (`remove_if` with `Arc::ptr_eq`, so a replaced same-id run keeps its own
  entry) and added a cancel check after the final search; the cleanup claim is
  scoped to completed futures — a dropped outer future skips the cleanup.

Rev. 4 applies the Sol implementation review
(`reports/implicit-state-machines-implementation-review.md`, request-changes —
4 blockers, 5 should-fix, 2 nits) on top of the rev. 3 entries. Additional
durable choices:

- **Puzzle ownership** — only the controller that owns the abort ref clears the
  playback flag, including after the final delay; a generation ticket invalidates
  superseded `getPuzzle` responses *and* any action that replaces or discards the
  session (clear, delete, select, cached load, unmount), so a pending response
  cannot undo Clear Session (rev. 5); an accepted replacement aborts playback
  started on the old board; unmount aborts the runner; `confirmDelete` checks
  the command result before clearing the session. Hints use a new
  `tree.replaceShapes` action (wholesale current-node write) because the board's
  `setShapes` toggles a single converted shape.
- **Conversion busy flag** — explicit starts own `inProgress`; `convert_progress`
  events only refresh display data while a job is busy (rev. 5: idle ignores
  them entirely, so late events neither re-open the job nor repopulate stale
  counts); recovery now resets the whole state to
  `IDLE_CONVERSION_STATE` (`state/atoms/databases.ts`).
- **Bindings freshness gate** — `build_specta()` is extracted in `main.rs` and a
  `cargo test` regenerates the TypeScript bindings to a temp path and compares
  them to the committed `src/bindings/generated.ts`, closing the "run the debug
  binary to refresh" gap. `liveGameChain.test.tsx` drives typed `GameOverEvent`s
  through the real adapter → use case → hook with only the transport mocked.
- **Deferred tab writes are characterization, not identity** — `tabValue`
  resolves the active tab at write time (existing behavior), so a deferred
  start/abort resolving after a tab switch lands on the new tab, where the phase
  guard is a guarded no-op; deferred start/abort tests pin this and the
  lifecycle module comment documents it. Binding deferred responses to the
  originating tab and game stays a follow-up.

Rev. 5 closes the re-review of the fix round (verdict appended to the
implementation review): generation invalidation on session replacement, idle
progress ignored, the event-chain fixture typed with `GameOverEvent`, and the
Rust cancellation tests synchronized on engine milestones instead of fixed
sleeps.

## Node-creation boundary — aggregate phase 1 (2026-12-09)

- **`createChildNode` is the only guarded insertion site** — in
  `src/domain/tree/tree.ts` (domain, not the store: the PGN parser retargets onto
  it too, and domain must not import state). Checks first, one commit last; the
  only tree mutation is the final unshift/push. Rejection is `null` — a silent
  no-op matching the store's convention; no invalid result is ever produced.
  Detail plan: `.agent/plans/ddd-aggregates-phase1-create-child-node.md`
  (Opus 5.5 reviewed, approve-with-fixes). Commits `0ebb596b` + `4e748c1c`.
- **The dedup key is SAN, not geometry** — with `isLegal` gated first, SAN is
  unique among legal standard-chess siblings; geometry is not: castling arrives
  as both `e1g1` (UCI, tablebase, board drags) and `e1h1` (`parseSan`), and both
  render `O-O`. This replaced `addBestMoveVariation`'s geometry key, which today
  misses castling duplicates. `makeMove`'s SAN key is unchanged.
- **`defaultTree` owns the root-halfMoves derivation** — the shared
  `rootHalfMovesFromSetup` is the parser formula's only site (T-23); the parser's
  inline formula and its `parseFen` unwrap are gone (a garbage FEN now yields
  halfMoves 0 instead of throwing); the variation recursion passes
  `prevNode.halfMoves`, fixing the off-by-one parity for a variation before the
  first move. Unparseable FENs keep the `0` fallback (C-39 soft edge, pinned).
- **`parser.ts:136` stays the fourth insertion site** — merging a duplicate
  variation (its continuation subtree and `startingComments`) is a separate
  decision; the audit closes T-3/T-7 with that noted.
- **`makeMoves` gates `isLegal` before `pos.play`** — otherwise a
  boundary-rejected move drifts the local position ahead of the tree and later
  tokens parse against the wrong position.
- **Legality now runs through every writer** — `isLegal` subsumes the old `"--"`
  guard (empty or wrong-colour origin ⇒ empty `dests`), rejects unpromoted
  back-rank pawns and illegal UCI tokens; the `addBestMoveVariation` PV loop
  breaks (not continues) on a rejected or unparseable token, since the rest of
  the PV would be tested against the wrong side to move.
- **Implementation-review round (2026-12-09)** — approve-with-fixes, all
  applied: the `makeMoves` pin re-fitted (the old payload passed with or
  without the gate), three behaviour pins added (parser illegal-UCI skip,
  leading-variation parity, PV break on an illegal token), and the nits
  (`import type`, the alias drop, the SetUp assertion, the castling pin's
  `??`). Drops are rejected — chessops `Chess` has no pockets; nothing sends
  drops.

## Clock unit lattice — aggregate phase 2 (2026-12-09)

- **Brands at the boundary, honest names everywhere** — `Milliseconds`/`Seconds`
  brand `number` over one `unique symbol` (mutually unassignable, both
  assignable to `number`, so Rust bindings and display math stay untouched);
  `toSeconds` is the single ms→s division; `TimeControlField.milliseconds`
  ends the name lie (C-4). The VO + `parseTimeControl`/`parseFirstTimeControl`
  live in `src/domain/time/timeControl.ts` (imports nothing — the domain
  rules). Commits `a9aa7053` + `fddf49a6`; plan
  `.agent/plans/ddd-aggregates-phase2-time-control.md` (Opus-reviewed,
  approve-with-fixes, verdicts recorded there).
- **Persisted data is a site tsc cannot see** — the rename changed the shape
  of saved player settings; old `{seconds}` data broke game start (serde
  rejects a missing `initial_time`). The read-side migration in
  `state/atoms/game.ts` converts on storage read (pinned). Lesson for the
  remaining phases: renaming a persisted field needs a migration + a pin —
  phase 4's session shapes are the next candidate (S-31/S-32's version
  contract).
- **NaN and the lying `[0]`** — `Number.isFinite` guards both `ClockInfo.value`
  sites (C-9); `parseFirstTimeControl` is the honest `[0]` (C-10). T-6/P-24
  close with the single conversion site.

## Guard placement + the coverage transaction — aggregate phase 3 (2026-12-09)

- **The invalidation guard brackets every write** — `DatabaseCacheInvalidation`
  is created before `delete_ids`/`copy_ids` (the two collection sites that
  followed the commit — R-13's refutation) and compaction holds one across
  `compact_db` (its Drop re-removes caches created mid-compaction;
  belt-and-braces — same-shard callers block on the entry lock). The
  tautological catalog `expect` is gone; the `None`-marker, key-granularity
  and count-vs-list contracts are stated in code (R-11…R-15). Commit
  `56a52bf7`.
- **`computeTreeCoverage` is one guarded transaction** — C-31/C-33 stated at
  the transaction and the cache sites; C-32's `resolveStartPath` resolves the
  start to the nearest real path so the written keys always match the tree
  (all three readers agree); C-34's `inFlightFens` set turns the
  ancestor-cycle hang into a recompute (added before caching, removed on both
  settle paths — `then(f, r)` leaks no rejection). Commit `c08c9b5b`. Plan
  `.agent/plans/ddd-aggregates-phase3-guards-coverage.md` (Opus-reviewed,
  approve-with-fixes — the one fix: the R-13 note claimed a `search.rs`
  staleness doc that didn't exist; the comment now sits at the `Arc` clone).
- **Documentary closures are a real category** — R-11/R-12/R-14/R-15 and
  C-31/C-33 close as *stated* contracts, not enforced ones; the phase-6
  re-tally counts them separately (the counting rule lives in the phase-6
  plan). A note that claims "documented" must point at a comment that exists.

## Tab and session boundaries — aggregate phase 4 (2026-12-09)

- **Selection validity gates per-tab access** — a dangling or null
  `activeTab` is repaired at boot (`useRepairedActiveTab`, harness-pinned)
  and `cycleTabs` guards the index; the `currentTabAtom` setter no-ops on
  both paths and its updater never sees `undefined`; `useStartGame`'s
  tab-scoped writes target the **captured** tab id (switching tabs
  mid-await lands players/game-id/phase on the originating tab), and a
  null captured tab starts nothing (the old throw-before-backend outcome).
  Commits `5f3e899b` + review fix `b15e4da0`.
- **Publish takes the tree** — `TabPublicationPort.publish(tab, tree)`
  seeds before it places: U-50's ordering is structural, not
  statement-order luck. `ImportModal` seeds through `tabSessionStore.seed`
  outside its updater; `duplicateTab` loads pending-first. `createTab`
  (callback-based, no port) keeps its seed-then-place order with the
  U-50 note. Commit `db4948f9`.
- **One version contract** — `TREE_SESSION_VERSION` + `newTreeSessionValue`
  are the only seed shape; persist carries the constant;
  `seedTreeSession` drops a pending write for its id first; `getItem`'s
  parse is guarded (a truncated entry reads as null → defaultTree).
  S-30…S-32 close.
- **A pin must test the boundary it names** — the review caught the boot
  pin calling the helper by hand (green without the effect): the repair
  moved into a hook and the harness pins the mount. Same lesson as
  phase 2's persisted-data catch — tsc and pins must see the real wiring.
  Plan `.agent/plans/ddd-aggregates-phase4-tab-session.md` (Opus-reviewed,
  approve-with-fixes — verdicts recorded there).

## Process contracts — aggregate phase 5 (2026-12-10)

- **Replies are versioned by generation, not turn** — `GameController.generation`
  bumps on every applied move and take-back; `EngineRequest` carries it and
  both reply paths (engine + book) check `engine_reply_is_current`. An
  even-ply take-back restores the turn, so the old turn check let a stale
  reply apply — the generation is the version. Commit `168a4204`.
- **Analysis lines correlate by search id** — the id is the request's
  identity: client-generated (module-level counter, unique across remounts),
  passed to `get_best_moves`, and — the review's blocker — stored on
  `EngineProcess` and echoed from there, because a re-search reuses the
  first call's reader loop. Stale lines carry the old id and are dropped.
  Commits `80560556` + `8dd4c057`.
- **Downloads are awaited and serialized** — clear → append, each awaited;
  a rejected write surfaces to the use case instead of vanishing into a
  dropped promise. Commit `e4ba3fef`.
- **One FEN→turn derivation** — `sideToMoveFromFen` in the domain; Clock's
  `fen` argument is exactly equivalent to the old `pos` (it already derived
  from `currentNode.fen`); EvalChart's label logic is extracted so the
  shared-fixture pin exercises both readers. Commit `4847f913`.
- **The pattern this phase teaches:** a version/id that lives in the wrong
  frame is a stale version — both review blockers of the whole effort
  (phase 2's persisted shape, phase 5's first-call echo) were runtime breaks
  the type system and the tests-as-written could not see. Plan
  `.agent/plans/ddd-aggregates-phase5-process-contracts.md` (Opus-reviewed:
  rework-commit-2; the fix round `8dd4c057` was applied and gate-verified
  but not re-reviewed — verdicts recorded in the plan).

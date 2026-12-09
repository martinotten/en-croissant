# Split `src-tauri/src/chess.rs` into `src-tauri/src/chess/`

Status: **complete** (branch `refactor/chess-module-split`, commits `84493bec` +
`a6a52b75` + `b8ecefbe` coverage push + `2d419788` review fixes + docs;
plan written 2026-12-06, executed 2026-12-07)

Precedents: `game/` split (`GAME-MODULE-SPLIT.md`, branch `refactor/game-module-split`),
`db/` split (`.agent/decisions.md`, branch `refactor/db-module-split`). Same rules:
behavior-preserving, facade re-exports keep `main.rs` byte-identical, each phase gated
by the full Rust suite.

## Why

`chess.rs` is 964 lines holding six unrelated concerns:

1. wire/boundary types (`BestMoves`, `BestMovesPayload`, `EngineOptions`, `MoveAnalysis`,
   `AnalysisOptions`, `EngineConfig`),
2. the engine-process wrapper (`EngineProcess`),
3. UCI info-line parsing (`invert_score`, `parse_uci_attrs`),
4. the naive static evaluator (`piece_value`, `count_material`, `qsearch`, `naive_eval`),
5. the game-analysis pipeline (`analyze_game`, `cancel_analysis`, incl. the inline
   fen-expansion loop with sacrifice detection),
6. the engine-session Tauri commands (`get_best_moves`, `kill_engines`, `kill_engine`,
   `stop_engine`, `get_engine_logs`, `get_engine_config`).

Repowise flags the file as a hotspot; every engine/eval/analysis change lands in one
place and reviewers scroll through unrelated concerns. The crate already uses the
`game/` and `db/` directory-module pattern, so this finishes the consistency story.

## Target layout

```
src-tauri/src/chess/
├── mod.rs        (~40)  facade: module-map doc comment, mod declarations,
│                                  pub-use re-exports → main.rs import paths kept
├── types.rs      (~80)  BestMoves, BestMovesPayload, EngineOptions, MoveAnalysis,
│                                  AnalysisOptions, EngineConfig (all #[derive]s unchanged)
├── eval.rs       (~90)  piece_value, count_material, qsearch, naive_eval + tests
├── uci.rs        (~90)  invert_score, parse_uci_attrs + tests
├── process.rs    (~120) EngineProcess + impl
├── analysis.rs   (~200) cancel_analysis, analyze_game, build_analysis_fens + tests
├── commands.rs   (~140) get_best_moves, kill_engines, kill_engine, stop_engine,
│                                  get_engine_logs, get_engine_config
└── testutil.rs   (~15)  #[cfg(test)] shared fixture: pos(fen) (Chess960-from-setup)
```

Naming mirrors `engine/{mod,process,types,uci}.rs` — the chess module pairs with the
engine module the way `game::engine` does. Tauri commands are colocated with their
domain (db precedent): the six engine-session commands in `commands.rs`, the two
analysis commands in `analysis.rs` (its only caller).

## Dependency graph (acyclic)

```
types ◄── eval
types ◄── uci
types ◄── process
eval  ◄── analysis        (naive_eval drives the sacrifice flags)
uci   ◄── analysis        (parse_uci_attrs)
process ◄── analysis
uci   ◄── commands        (parse_uci_attrs in get_best_moves)
process ◄── commands
```

No module imports a sibling's internals beyond `pub(super)` items; `types` is the
shared leaf.

## Visibility contract

- `mod.rs` re-exports exactly what `main.rs` imports today:
  `BestMovesPayload`, `EngineProcess` (used in `AppState`), and the 8 commands
  (`analyze_game`, `cancel_analysis`, `get_best_moves`, `get_engine_config`,
  `get_engine_logs`, `kill_engine`, `kill_engines`, `stop_engine`). No globs for the
  DTOs (db-split rule: explicit names).
- Cross-sibling items inside `chess/`: `pub(super)` (`EngineProcess` fields touched by
  commands/analysis, `parse_uci_attrs`, `naive_eval`, the types).
- Nothing new becomes `pub` at crate level beyond today's surface;
  `src/bindings/generated.ts` must come out byte-identical (type names, not paths).

## Extraction details worth pinning down

- **`build_analysis_fens`**: the `options.moves → Vec<(Fen, Vec<String>, bool)>`
  expansion inside `analyze_game` (lines 507–538, incl. the `reversed` handling) is a
  pure function of `(fen, moves)` + the evaluator. Extract it as a named helper in
  `analysis.rs` so it gets direct tests (sacrifice flag, move-prefix accumulation,
  reversal). `analyze_game` keeps only orchestration (cancel flag, progress, engine
  loop, novelty annotation).
- **Progress computation** in `get_best_moves` (`GoMode` → percent) stays inline: it
  reads `proc` state (elapsed, multipv bookkeeping) and has no life outside the loop.
- The `assert_eq!(proc.best_moves.len(), proc.real_multipv)` invariant in `analyze_game`
  moves verbatim.

## Test coverage

- All 21 existing tests move with their subject: 15 → `eval.rs`, 6 → `uci.rs`
  (3 `invert_score`, 3 `parse_uci_attrs`). Shared `pos()` fixture → `testutil.rs`.
- New tests for `build_analysis_fens`: starting position expansion, sacrifice detection
  (a losing move sets the flag), prefix accumulation, mate cutoff, unplayable move.
- **Coverage push (`b8ecefbe`)** drove the engine-spawn code to near-100% with fake
  `/bin/sh` UCI engines (see Verification): every `EngineProcess` transition, all six
  engine-session commands, the full `analyze_game` pipeline (incl. novelty annotation
  against a real duckdb and mid-analysis cancellation), and an IPC smoke test for all
  eight `#[tauri::command]` wrappers. Chess module 46.5% → **99.2%** lines.
- Gates per phase: `cargo fmt --check`, `cargo clippy`, `cargo test` in `src-tauri`;
  at the end `cargo llvm-cov` line coverage ≥ the pre-split baseline
  (`coverage/rust/summary.json`), and `git diff --stat src/bindings/generated.ts` empty.

## Commits (each gated by the full suite)

1. `refactor(chess): extract types, eval, uci and process modules` —
   `chess.rs` → `chess/mod.rs` facade + the four pure modules; tests move with code.
   Done as `84493bec` (phase 1 kept the commands in `chess.rs`, which then acted
   as the facade; the file became `chess/mod.rs` in phase 2).
2. `refactor(chess): split commands into analysis and engine-session modules` —
   `analysis.rs` + `commands.rs`, delete the old body; add `build_analysis_fens` tests.
   Done as `a6a52b75`.
3. `docs(agent): record the chess module split` — plan status, `decisions.md` entry,
   coverage/mutation verification notes.
4. `test(chess): cover the engine process, commands and analysis end to end` —
   coverage push `b8ecefbe` (fake UCI engines, +32 tests, chess 46.5% → 99.2%).
5. `docs(agent): record the chess coverage push` — `ba23643c`.
6. `test(chess): close the review findings on visibility, fixtures and coverage` —
   review round `2d419788`: visibility tightening, the four uncovered branches,
   MultiPV=2 spawn test (chess → 99.5%).

## Verification (2026-12-07, rustc 1.100.1 / rustfmt 1.11.0, Homebrew)

- `cargo test`: **300 passed, 0 failed** (263 baseline + 5
  `build_analysis_fens` + 32 engine/IPC tests from the coverage push
  `b8ecefbe`); all 21 pre-existing chess tests pass under their
  new homes (`chess::eval::tests`, `chess::uci::tests`,
  `chess::analysis::tests`).
- `cargo clippy --all-targets`: no new warnings (the 4 remaining are pre-existing:
  `sound.rs` dead code, `fs.rs` too-many-arguments, `db/collection.rs` field
  assignment, unused deps).
- `git diff` empty for `src/bindings/generated.ts`. Note: an empty diff alone
  proves nothing — the specta export lives in `main()` under
  `#[cfg(debug_assertions)]` and `cargo test` never runs `main()`, so the
  checked-in file was simply never regenerated. The real evidence: exporting
  the bindings from scratch copies of master and of the branch (each with a
  probe test that runs `tauri_specta::Builder::<Wry>` over the real commands,
  the branch copy through the `::<tauri::Wry>` turbofish) produced
  byte-identical 116-line outputs. `main.rs` gained a 5-line turbofish
  registration
  (`get_best_moves::<tauri::Wry>`, `analyze_game::<tauri::Wry>`) because both
  commands are now generic over `tauri::Runtime` so the mock-runtime tests can
  call them; tauri-specta strips the turbofish for `generate_handler!`.
- `cargo llvm-cov --summary-only` (same tooling before/after):
  - phase 1+2: crate lines **74.98% → 75.41%**; chess module 37.74% → 46.5%.
  - coverage push `b8ecefbe`: chess module **46.5% → 99.2%** lines —
    eval.rs / process.rs / testutil.rs / uci.rs **100%**, analysis.rs 99.3%,
    commands.rs 98.3%; crate lines **74.98% → 81.74%**.
  - review round `2d419788`: chess module **99.2% → 99.5%** lines —
    analysis.rs 99.53%, commands.rs 98.83%, everything else **100%**; crate
    81.7% (±0.05 wobble outside chess from timing-dependent tests). The four
    non-attribute branches the review found are now covered (out-of-order
    multipv skip, rate-limiter suppression, stale-batch skip, non-MultiPV
    option pass-through), plus the inner-batch skip — which needed MultiPV=2
    in the spawn test, because without it `real_multipv` is 1 and every
    passing line completes its batch immediately. The 9 remaining uncovered
    lines: 8 `#[tauri::command]` attribute lines (they map to the generated
    IPC wrapper, not the function body, and stay 0 even through the IPC
    test) and 1 closing-brace region artifact with no line mapping.
- Review round `2d419788` beyond coverage: `piece_value`/`count_material`/
  `qsearch`/`invert_score` back to module-private (only `naive_eval`/
  `parse_uci_attrs` stay `pub(super)`); `process.rs` imports via `super::`;
  the `db/mod.rs` test re-export below the alphabetical `pub use` block;
  `MoveAnalysis` derives in master's order; `config_engine_script` deduped
  through `write_engine_script` and now really writes its log path.
  Observed once: the full suite hung ~20 min in
  `get_best_moves_spawns_reads_the_search_and_cleans_up` with the fake
  engine already exited (tokio park, no pending timers); every rerun
  passed (22 s / 25 s). **Unexplained, not a load flake**: load slows a
  test, it cannot park it with nothing left to wake it. A spawned
  `get_best_moves` returns only on stdout EOF, so the likely class is a
  pipe write end still held elsewhere — e.g. inherited by a child of a
  concurrently spawning test (unverified: macOS may set CLOEXEC on new
  pipes non-atomically). Both spawn tests now wrap the call in a 10 s
  `within_eof_deadline`, so a repeat fails fast instead of hanging.
  If it recurs: `lsof -p <test pid>` to find the stdout pipe, then
  `lsof | grep <pipe address>` to see which other process holds its
  write end.
- Test infrastructure (`b8ecefbe`): fake `/bin/sh` UCI engines in
  `chess/testutil.rs` (search/analysis/slow/config variants), mock app with
  `AppState` + events + IPC-registered commands; `db::testutil::reference_db`
  (file-based duckdb with one game, reused via `pub(crate)` re-exports from
  `db/` and `game/`). Gotchas learned:
  - `kill_engines` drops the registry entry → `BaseEngine::drop` SIGKILLs the
    shell; hold an extra `Arc` when asserting on the engine log.
  - the mock app has no capabilities: invoke requests must use a local URL
    (`tauri://localhost`, not `http://tauri.localhost`) or the ACL rejects.
  - `cargo fmt` (1.11) mangles long `\`-continued string literals — build the
    fake-engine scripts from an array of lines instead.
- Final module sizes (incl. in-module tests): mod.rs 40, types.rs 67,
  eval.rs 183, uci.rs 194, process.rs 422, analysis.rs 582, commands.rs 731,
  testutil.rs 173. Production code per module: 40–292 lines, vs the original
  single 964-line file.
- Note: a crate-wide `cargo fmt` with rustfmt 1.11.0 also wants to reformat 11
  pre-existing files (rustfmt drift vs master); reverted to keep the branch
  diff focused — not a regression introduced here.
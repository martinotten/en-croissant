# Split `src-tauri/src/chess.rs` into `src-tauri/src/chess/`

Status: **complete** (branch `refactor/chess-module-split`, commits `84493bec` +
`a6a52b75`; plan written 2026-12-06, executed 2026-12-07)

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
├── mod.rs        (~35)  facade: module-map doc comment, mod declarations,
│                                  pub-use re-exports → main.rs untouched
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
  (a losing move sets the flag), prefix accumulation, `reversed` ordering.
- Commands and `EngineProcess` stay integration-shaped (they need a spawned engine);
  their coverage story is unchanged from today (mutation-verified via the existing
  cargo-mutants runs, not new unit tests).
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

## Verification (2026-12-07, rustc 1.100.1 / rustfmt 1.11.0, Homebrew)

- `cargo test`: **268 passed, 0 failed** (263 baseline + 5 new
  `build_analysis_fens` tests); all 21 pre-existing chess tests pass under their
  new homes (`chess::eval::tests`, `chess::uci::tests`, `chess::analysis::tests`).
- `cargo clippy --all-targets`: no new warnings (the 4 remaining are pre-existing:
  `sound.rs` dead code, `fs.rs` too-many-arguments, `db/collection.rs` field
  assignment, unused deps).
- `git diff` empty for `src-tauri/src/main.rs` and `src/bindings/generated.ts`
  (specta export re-ran during the debug test build and produced identical output).
- `cargo llvm-cov --summary-only` (same tooling before/after):
  crate lines **74.98% → 75.41%**; chess module lines **37.74% → 46.5%**
  (eval.rs 100%, uci.rs 99.2%, testutil.rs 100%; commands.rs/process.rs 0% —
  engine-spawn integration code, same as pre-split `chess.rs`).
- Final module sizes: mod.rs 37, types.rs 67, eval.rs 183, uci.rs 178,
  process.rs 125, analysis.rs 292, commands.rs 257, testutil.rs 9 (max 292 vs
  the original 964-line file).
- Note: a crate-wide `cargo fmt` with rustfmt 1.11.0 also wants to reformat 11
  pre-existing files (rustfmt drift vs master); reverted to keep the branch
  diff focused — not a regression introduced here.
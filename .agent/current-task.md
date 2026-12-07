# Current task

## Goal

Refactor `src-tauri/src/chess.rs` (964 lines) into smaller modules with low
coupling and high cohesion, on a dedicated worktree/branch, with test coverage
raised to full where possible.

## Current state

- **Done.** Branch `refactor/chess-module-split` (worktree
  `350a26/chess-module-split`), 7 commits on top of master `f85894c2`:
  `84493bec` (types/eval/uci/process extraction), `a6a52b75` (analysis +
  commands split, `build_analysis_fens` + 5 tests), `b8ecefbe` (coverage
  push: fake UCI engines, +32 tests), `3010f320`/`ba23643c` (docs),
  `2d419788` (review fixes: visibility tightening, the four uncovered
  branches, MultiPV=2 spawn test) + docs. Reviewed; not yet merged.
- `chess.rs` → `chess/{mod,types,eval,uci,process,analysis,commands,testutil}.rs`;
  production code per module 40–292 lines. Facade re-exports keep
  `main.rs` import paths and `src/bindings/generated.ts` byte-identical
  (main.rs gained a 5-line `::<tauri::Wry>` turbofish: the two commands that
  take an `AppHandle` are now generic over `tauri::Runtime` for tests).
- Tests: **300 pass** (263 baseline + 37 new). Clippy clean (no new warnings).
- Coverage (cargo llvm-cov, same tooling before/after): crate lines
  **74.98% → 81.7%**; chess module **37.74% → 99.5%** lines — eval/process/
  testutil/uci at **100%**, analysis 99.5%, commands 98.8%. The 9 remaining
  lines are 8 `#[tauri::command]` attribute lines (uncoverable even via the
  IPC test) and 1 closing-brace region artifact with no line mapping.
- Plan + verification: `.agent/plans/chess-module-split.md`; module map,
  visibility contract and scope notes in `.agent/decisions.md`
  ("chess module split").

## Next steps

1. Review/merge `refactor/chess-module-split` into master (human merges, per
   the db-split precedent). The review round is done and its findings are
   applied (`2d419788`).
2. If a confirming run is wanted: cargo-mutants on the chess modules
   (`scripts/mutate-rust.mjs`) — the split is behaviour-preserving and the
   coverage push added strong behavioural assertions, so this is optional.
3. Resume the coverage/mutation campaign (previous task): ui coverage at 65.8%
   floor, 301 mutation survivors — state recorded in `MUTATION-TESTING.md` and
   the previous revision of this file (see git history of `.agent/current-task.md`
   on master).

## Relevant files

- `src-tauri/src/chess/` — the split modules; `mod.rs` carries the module-map
  doc comment; `testutil.rs` the fake-engine fixtures.
- `.agent/plans/chess-module-split.md` — plan, verification numbers, gotchas.
- `.agent/decisions.md` — module map, visibility contract, scope notes.
- `src-tauri/src/main.rs` — turbofish registration of the two generic commands.
- `src-tauri/src/db/testutil.rs` — `reference_db` fixture (novelty test).
- Worktree build inputs: `dist/` and `aixchess.duckdb_extension` are symlinks
  to the main workspace (gitignored); cargo target dir is shared with the main
  workspace via `CARGO_TARGET_DIR`.
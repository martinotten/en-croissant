# Current task

## Goal

Refactor `src-tauri/src/chess.rs` (964 lines) into smaller modules with low
coupling and high cohesion, on a dedicated worktree/branch, with test coverage.

## Current state

- **Done.** Branch `refactor/chess-module-split` (worktree
  `350a26/chess-module-split`), 3 commits on top of master `f85894c2`:
  `84493bec` (types/eval/uci/process extraction), `a6a52b75` (analysis +
  commands split, `build_analysis_fens` + 5 new tests), `828e7d84` (docs).
  Not yet merged.
- `chess.rs` → `chess/{mod,types,eval,uci,process,analysis,commands,testutil}.rs`;
  largest module 292 lines. Facade re-exports keep `main.rs` and
  `src/bindings/generated.ts` byte-identical.
- Tests: **268 pass** (263 baseline + 5 new `build_analysis_fens` tests); all 21
  old chess tests moved with their subjects. Clippy clean (no new warnings).
- Coverage (cargo llvm-cov, same tooling before/after): crate lines
  **74.98% → 75.41%**; chess module **37.74% → 46.5%** (eval 100%, uci 99.2%;
  commands/process at 0% — engine-spawn integration code, unchanged story).
- Plan + verification: `.agent/plans/chess-module-split.md`; module map and
  scope notes in `.agent/decisions.md` ("chess module split").

## Next steps

1. Review/merge `refactor/chess-module-split` into master (human merges, per
   the db-split precedent).
2. If a confirming run is wanted: cargo-mutants on the chess modules
   (`scripts/mutate-rust.mjs`) — the pre-split `chess.rs` was mutation-verified,
   the split is behaviour-preserving, so this is optional.
3. Resume the coverage/mutation campaign (previous task): ui coverage at 65.8%
   floor, 301 mutation survivors — state recorded in `MUTATION-TESTING.md` and
   the previous revision of this file (see git history of `.agent/current-task.md`
   on master).

## Relevant files

- `src-tauri/src/chess/` — the split modules; `mod.rs` carries the module-map
  doc comment.
- `.agent/plans/chess-module-split.md` — plan, verification numbers.
- `.agent/decisions.md` — module map, visibility contract, scope notes.
- `src-tauri/src/main.rs` — untouched; imports resolve through the facade.
- Worktree build inputs: `dist/` and `aixchess.duckdb_extension` are symlinks
  to the main workspace (gitignored); cargo target dir is shared with the main
  workspace via `CARGO_TARGET_DIR`.
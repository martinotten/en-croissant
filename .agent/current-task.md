# Current task

## Goal

Add TypeScript test coverage for en-croissant one file at a time, extracting seams / refactoring where a module is not testable. (Earlier session goal — Rust coverage + mutation testing — is finished for the files listed below and superseded by this TS work.)

## Current state

Worktree: `.worktrees/ts-coverage` (branch in this worktree, `node_modules` symlinked to the main checkout).

Coverage (`npx vitest run --coverage`): **82.9 % statements / 80.4 % branches / 84.9 % functions / 84.2 % lines**, 80 test files, 882 passed + 2 expected fail.

Per-module status:
- Everything under `src/utils`, `src/domain`, `src/presentation`, `src/state` and most `src/adapters` is ≥ 95 %.
- Remaining gaps are edge branches only: `src/state/store/tree.ts` 92 %, `src/adapters/feedback/mantineFeedback.tsx` 72 %, `src/state/atoms/engines.ts` 84 %, `src/application/game/startGame.ts` 87 %, `src/utils/files.ts` 90 %, `src/adapters/tauri/databases.ts` 90 %, `src/application/databases/databaseCatalog.ts` 83 %, `src/adapters/tauri/pgnLexer.ts` 75 %, `src/adapters/chessground/shapes.ts` 83 %.
- Not coverable by design: `src/bindings/generated.ts` (0.9 %, every export is a Tauri `invoke` wrapper) and `scripts/*.mjs` (node build scripts, not part of the TS app).

Recent commits (newest first): `test(game): cover start game headers and clock fallbacks`, `48b3ac80 test: cover feedback port, master games params, live game outcomes and game start wiring`, `dbec9073 test: cover zod storage, tcn decoding, account downloads, game import wiring and score/launch gaps`, `60080316 test(adapters): cover timers, chess.com downloads, http port, tab atoms and engine schemas`, `cde1d063 test(boards): cover live game hook bindings and clocks`, `672ba195 test(files): cover opening deck building, scheduling and sync`, `b8f108a0 test(state): cover tree store navigation, makeMove results and analysis variations`.

Earlier (Rust) work, unchanged: `db/search.rs` 95 % regions with 30/38 mutants killed, `engine/types.rs` 100 %.

## Next steps

1. Optional: close the remaining edge branches listed above (each 1–6 statements; `tree.ts` and `mantineFeedback.tsx` are the only ones with more than a handful).
2. Run `npx tsc --noEmit && npx oxlint` before every commit (both are green now); the full `lint:ci` script needs `pnpm`, which the sandbox blocks.
3. Merge/rebase the branch onto `main` when the coverage work is accepted.

## Relevant files

- Tests: `src/utils/tests/*.test.ts`, `src/state/tests/*`, `src/application/game/tests/*`, `src/domain/*/tests/*`, `src/components/**/tests/*`, plus co-located `*.test.ts(x)` next to small adapters.
- Config: `vitest.config.ts` (jsdom + node projects), `package.json` scripts `test`, `lint`.
- Worktree notes: `.agent/findings.md`.

# Current task

## Goal

Add TypeScript test coverage for en-croissant one file at a time, extracting seams / refactoring where a module is not testable. (Earlier session goal — Rust coverage + mutation testing — is finished for the files listed below and superseded by this TS work.)

## Current state

**Merged into `master`** (fast-forward to `cdfd689c`, 26 commits, 42 files, +4402/−58). The work started in worktree `.worktrees/ts-coverage` (branch `test/ts-coverage`); that branch still exists but is superseded by master.

That branch originally carried `.repowise/` cache churn in 7 of its commits. The merge was done from a rewritten branch that dropped those paths entirely (commit-tree replay of the non-`.repowise` diffs), so master's history is free of binary cache churn; the old branch keeps the original commits.

Local main-worktree changes that are **not** part of the merge and were left alone: `.claude/CLAUDE.md`, `.gitignore`, `.pi/sandbox.json`, `.vscode/extensions.json`, untracked `.codex/` and `bun.lock`. The previous `.agent/current-task.md` (quality-gates session) is saved as `stash@{0}` — pop it deliberately if that work resumes.

Coverage (`npx vitest run --coverage`): **82.9 % statements / 80.4 % branches / 84.9 % functions / 84.2 % lines**, 80 test files, 885 passed + 2 expected fail.

Verified on master: `npx tsc --noEmit` clean, `npx oxfmt --check` clean for all tracked files, `npx vitest run` exits 0.

Per-module status:
- Everything under `src/utils`, `src/domain`, `src/presentation`, `src/state` and most `src/adapters` is ≥ 95 %.
- Remaining gaps are edge branches only: `src/state/store/tree.ts` 92 %, `src/adapters/feedback/mantineFeedback.tsx` 72 %, `src/state/atoms/engines.ts` 84 %, `src/application/game/startGame.ts` 87 %, `src/utils/files.ts` 90 %, `src/adapters/tauri/databases.ts` 90 %, `src/application/databases/databaseCatalog.ts` 83 %, `src/adapters/tauri/pgnLexer.ts` 75 %, `src/adapters/chessground/shapes.ts` 83 %.
- Not coverable by design: `src/bindings/generated.ts` (0.9 %, every export is a Tauri `invoke` wrapper) and `scripts/*.mjs` (node build scripts, not part of the TS app).

Recent commits (newest first): `cdfd689c fix(tests): satisfy CI gates and fix two path/format bugs`, `538d32e3 docs(agent): record ts coverage state and test conventions`, `5984501c test(game): cover start game headers and clock fallbacks`, `48b3ac80 test: cover feedback port, master games params, live game outcomes and game start wiring`, `dbec9073 test: cover zod storage, tcn decoding, account downloads, game import wiring and score/launch gaps`.

Earlier (Rust) work, unchanged: `db/search.rs` 95 % regions with 30/38 mutants killed, `engine/types.rs` 100 %.

## Next steps

1. Optional: close the remaining edge branches listed above (each 1–6 statements; `tree.ts` and `mantineFeedback.tsx` are the only ones with more than a handful).
2. Before every commit run all three gates the branch is judged on: `npx tsc --noEmit`, `npx oxfmt --check` (or just `npx oxfmt`), `npx oxlint`. `npx vitest run` must exit 0 — an unmocked Tauri `plugin-log` call passes all assertions but still exits 1.
3. `pnpm lint:ci` itself cannot run in the sandbox (`pnpm` is unavailable), so reproduce its steps individually. The e2e half cannot be reproduced locally either: `npx tsc --noEmit -p e2e` fails with `Cannot find module '@playwright/test'` in both worktrees because the e2e dev deps are not installed — CI installs them, so trust CI for that step.

Done: merged into `master` at `cdfd689c`.

## Relevant files

- Tests: `src/utils/tests/*.test.ts`, `src/state/tests/*`, `src/application/game/tests/*`, `src/domain/*/tests/*`, `src/components/**/tests/*`, plus co-located `*.test.ts(x)` next to small adapters.
- Config: test setup in `vite.config.ts` (`test.environment: "jsdom"`), scripts in `package.json` (`test`, `lint`, `lint:ci`). There is no `vitest.config.ts`.
- Worktree notes: `.agent/findings.md`.

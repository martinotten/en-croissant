# Current task

## Goal

Add TypeScript test coverage for en-croissant one file at a time, extracting seams / refactoring where a module is not testable. (Earlier session goal — Rust coverage + mutation testing — is finished for the files listed below and superseded by this TS work.)

## Current state

Coverage gates live in `vite.config.ts` (`coverage.include` covers all of `src/`,
`src/bindings/**` and generated/typed files excluded) with two glob thresholds:
logic layer (`src/{utils,domain,application,state,adapters,presentation}/**`) at
95 % statements/branches/functions/lines, UI layer
(`src/{components,routes,hooks,chessground,styles,translation}/**`) at a 1 % floor.
`src/{App.tsx,index.tsx}` thresholds of 0 only keep those entry files out of the
other groups.

CI enforces the gates: `.github/workflows/test.yml` runs `pnpm test:coverage`
(not the bare `pnpm test`).

Updated numbers (`npx vitest run --coverage`, 93 files, 1105 tests, exit 0):
- logic layer 97.9 % statements / 95.3 % branches
- UI layer ~1.3 % statements (no UI tests yet)
- whole `src/` 15.1 % statements / 13.1 % branches

Test fixtures must match runtime shapes: Tauri IPC returns JSON, so a
`bigint`-typed field such as `DatabaseInfo.storage_size` arrives as a `number`.
Fixtures use a cast helper (`storageSize(n)`) instead of `BigInt(n)`; a real
`BigInt` only exists in TypeScript because `src-tauri/src/main.rs` exports
bindings with `BigIntExportBehavior::BigInt`. `activeDatabaseViewStore` persists
the whole state (including the active database) so a webview reload restores it.

Bug found while strengthening a test: in `deleteMove` (`src/state/store/tree.ts`)
`getNodeAtPath` returns the closest reachable node, so an empty path — and any path
past the last move — resolves the parent to the node itself, `findIndex` returned
`-1` and `splice(-1, 1)` deleted the last mainline child. Reachable from the Delete
hotkey whenever `state.position` is stale. Guarded with `if (index === -1) return;`
after the `findIndex`, covered by `src/state/tests/storeEdges.test.ts` for both `[]`
and `[5]`.

Mutation testing: `stryker.config.logic.json` mutates the whole logic layer,
`pnpm test:mutation:logic`. First full run: **82.49 % score** (5142 killed, 55 timeout,
1046 survived, 57 no-coverage, 6313 mutants, ~20 min). After pinning the shape tables in
`src/presentation/annotation.ts`, `src/state/keybinds.ts` and
`src/application/feedback/feedback.ts` those three files are at **100 %** (352/352
killed). Remaining survivors concentrate in `src/state/store/tree.ts` (141, mostly
conditional/boolean), `src/utils/chess.ts` (80), `src/utils/repertoire.ts` (77),
`src/utils/lichess/explorer.ts` (52), `src/state/atoms/engineAnalysis.ts` (40),
`src/domain/pgn/parser.ts` (39).

## Next steps

1. Optional: close the remaining edge branches listed above (each 1–6 statements; `tree.ts` and `mantineFeedback.tsx` are the only ones with more than a handful).
2. Before every commit run all three gates the branch is judged on: `npx tsc --noEmit`, `npx oxfmt --check` (or just `npx oxfmt`), `npx oxlint`. `npx vitest run` must exit 0 — an unmocked Tauri `plugin-log` call passes all assertions but still exits 1.
3. `pnpm lint:ci` itself cannot run in the sandbox (`pnpm` is unavailable), so reproduce its steps individually. The e2e half cannot be reproduced locally either: `npx tsc --noEmit -p e2e` fails with `Cannot find module '@playwright/test'` in both worktrees because the e2e dev deps are not installed — CI installs them, so trust CI for that step.

Done: merged into `master` at `cdfd689c`.

## Relevant files

- Tests: `src/utils/tests/*.test.ts`, `src/state/tests/*`, `src/application/game/tests/*`, `src/domain/*/tests/*`, `src/components/**/tests/*`, plus co-located `*.test.ts(x)` next to small adapters.
- Config: test setup in `vite.config.ts` (`test.environment: "jsdom"`), scripts in `package.json` (`test`, `lint`, `lint:ci`). There is no `vitest.config.ts`.
- Worktree notes: `.agent/findings.md`.

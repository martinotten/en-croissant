# Current task

## Goal

Add TypeScript test coverage for en-croissant one file at a time, extracting seams / refactoring where a module is not testable. (Earlier session goal — Rust coverage + mutation testing — is finished for the files listed below and superseded by this TS work.)

## Current state

Coverage gates live in `vite.config.ts` (`coverage.include` covers all of `src/`,
`src/bindings/**` and generated/typed files excluded) with two glob thresholds:
logic layer (`src/{utils,domain,application,state,adapters,presentation}/**`) at
95 % statements/branches/functions/lines, UI layer
(`src/{components,routes,hooks,chessground,styles,translation}/**`) at a floor of
25 % statements / 23 % branches / 24 % functions / 27 % lines
(set 2026-12: layer sits at ~27.7 % statements / 23.8 % branches / 24.7 % functions /
28.7 % lines; branches are the tight metric, so the floor is set just under it).
`src/{App.tsx,index.tsx}` thresholds of 0 only keep those entry files out of the
other groups.

CI enforces the gates: `.github/workflows/test.yml` runs `pnpm test:coverage`
(not the bare `pnpm test`).

Updated numbers (`npx vitest run --coverage`, 147 files, 1471 tests, exit 0):
- whole `src/` 37.75 % statements / 32.87 % branches / 42.14 % functions / 43.25 % lines
- logic layer still above the 95 % gate; UI layer well above the 25/23/24/27 floor (board components and shared chrome now covered)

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

1. Keep going file-by-file on the UI layer: biggest gaps from the last coverage run are `src/components/tabs/*` (BoardTab 0 %, BoardsPage 0 %, NewTabsModal 0 %, RepertoireModal 0 %, ImportModal 0 %), `src/routes/__root.tsx` (0 %), `src/styles/theme.ts` (0 %), `src/components/tests/` is in place for shared chrome.
2. Optional: close the remaining logic-layer edge branches listed above (`tree.ts` and `mantineFeedback.tsx` are the only ones with more than a handful).
3. Before every commit run all three gates: `npx tsc --noEmit`, `npx oxfmt --check` (or just `npx oxfmt`), `npx oxlint`. `npx vitest run` must exit 0 — an unmocked Tauri `plugin-log` call passes all assertions but still exits 1. `pnpm lint:ci` itself cannot run in the sandbox (`pnpm` is unavailable); the e2e half cannot be reproduced locally (missing `@playwright/test` dev dep) — CI installs them.
4. Flaky once: a single EvalListener assertion failed in one full-coverage run; it passed standalone 5/5 and in 3 subsequent full runs. Watch for it, not a blocker.

Done: merged into `master` at `cdfd689c`.

## Relevant files

- Tests: `src/utils/tests/*.test.ts`, `src/state/tests/*`, `src/application/game/tests/*`, `src/domain/*/tests/*`, `src/components/**/tests/*`, plus co-located `*.test.ts(x)` next to small adapters.
- Config: test setup in `vite.config.ts` (`test.environment: "jsdom"`), scripts in `package.json` (`test`, `lint`, `lint:ci`). There is no `vitest.config.ts`.
- Worktree notes: `.agent/findings.md`.

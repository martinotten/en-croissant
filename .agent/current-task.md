# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **Coverage**: logic **98.94% stmts / 97.24% branches** (gate 95). ui **53.01% stmts /
  46.43% branches** — the floor is a ratchet, raised from 47.64% by covering
  `SelectedDatabasePanel` (0% → 95%), `GameFilters` and `Modals`.
- **Logic mutation**: baseline 5401 killed (85.74%) → **419 survivors killed** across seven
  subset-verified batches, ~**92%** (~480 unresolved). Latest: parser/chessops/engineAnalysis/
  chessdb-api/tauri-databases +100 (`e0dc9734`), store/tree.ts +52 (`19957781`, 90.52%).
  Rust mutation 100%.
- Full suite: **187 files, 1946 passed + 2 expected fail**; tsc/oxlint/oxfmt clean.
- **Justified-gaps report**: `MUTATION-TESTING.md` — per-file kill table, totals and a
  22-row category table; up to date through the tree.ts batch and the new ui floor.

## Next steps

1. **Coverage (ui)** — still 84 files at 0%. Biggest remaining: `DirectoryTree` (350),
   `BoardsPage` (339), `Puzzles` (317), `ImportModal` (225), `OverviewPanel` (218),
   `FilesPage` (201), `Accounts` (195), `usePuzzlesSession` (193), `ReportModal` (172),
   `ConditionCard` (169), `PlayerTable` (165). The rest of the `databases` cluster
   (`AddDatabase`, `DatabaseListPanel`, `GameTable`, `PlayerTable`, `TournamentCard`,
   `TournamentTable`, `ScoutfishQueryModal`) is the most tractable — same pattern as
   `SelectedDatabasePanel.test.tsx`.
2. **Mutation long tail** — 242 unresolved across 87 untouched files:
   `application/game/liveGame.ts` (14), `application/game/startGame.ts` (13),
   `adapters/chessground/shapes.ts` (13), `utils/timeControl.ts` (11), `utils/files.ts` (11),
   `state/atoms/engines.ts` (10), `utils/treeReducer.ts` (9), `state/atoms/practice.ts` (9),
   `state/utils.ts` (9). Subset-measure with `--mutate`, classify with
   `node scripts/dump-survivors.mjs`.
3. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.
4. Optionally one confirming full Stryker run (~30 min).

## Relevant files

- `MUTATION-TESTING.md` — the justified-gap budget. `scripts/coverage.mjs`,
  `scripts/dump-survivors.mjs` (survivor classifier), `coverage-thresholds.json`,
  `vite.config.ts`, `stryker.config.logic.json`.
- `reports/mutation/mutation.json` — overwritten by every subset run (now `store/tree.ts`).
- `src/tests/harness.tsx` — the DOM harness (`render`, `act`, `click`, `setInputValue`,
  `text`, `waitFor`). Mantine portals render into `document.body`, so component tests must
  query the body, not the container, and flush dropdowns with a `setTimeout` inside `act`.
- `src/components/databases/tests/{SelectedDatabasePanel,GameFilters}.test.tsx`,
  `src/components/files/tests/Modals.test.tsx` — the ui test patterns.
- `src/state/store/tree.ts` + `src/{utils/tests/store.test.ts,state/tests/storeEdges.test.ts,
  state/tests/deleteMove.test.ts}`.
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
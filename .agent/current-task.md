# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **TS ui coverage 47.64% stmts** (42.15 branches — floor raised to match, `99de43ac`).
  **Logic 98.94% stmts / 97.24% branches** (gate 95).
- **Logic mutation**: baseline 5401 killed (85.74%) → batches since, all subset-verified:
  tree.ts +7 · utils +34 · repertoire 77→11 (`04a0d223`) · chess 77→20 (`0704ad6d`) ·
  clock/format/database/phase/score +75 (`decec3ab`) · parser/chessops/engineAnalysis/
  chessdb-api/tauri-databases +100 (`e0dc9734`) · **store/tree.ts +52** (`19957781`,
  542 → 594 killed = 90.52%, 125 → 65 survivors + 46 timeouts) → **419 killed, ~92%**
  (~480 unresolved). Rust mutation 100%.
- Full suite: **184 files, 1905 passed + 2 expected fail**; tsc/oxlint/oxfmt clean.
- **Justified-gaps report**: `MUTATION-TESTING.md` — per-file kill table, totals and a
  22-row category table; up to date through `db6cd77d`.

## Next steps

1. **Coverage (ui)** — 87 files sit at 0% (8600 of 20737 stmts). Biggest:
   SelectedDatabasePanel (384), GameFilters (362), DirectoryTree (350), BoardsPage (339),
   Puzzles (317), Modals (252), ImportModal (225), OverviewPanel (218). The `databases`
   cluster alone is ~1900 stmts. Pattern: `vi.hoisted` mocks + stubbed children +
   `render`/`text` from `@/tests/harness` (see `panels/database/tests/DatabasePanel.test.tsx`).
2. **Mutation long tail** — 242 unresolved across 87 untouched files:
   `application/game/liveGame.ts` (14), `application/game/startGame.ts` (13),
   `adapters/chessground/shapes.ts` (13), `utils/timeControl.ts` (11), `utils/files.ts` (11),
   `state/atoms/engines.ts` (10), `utils/treeReducer.ts` (9), `state/atoms/practice.ts` (9),
   `state/utils.ts` (9). Subset-measure with `--mutate` and classify with
   `node scripts/dump-survivors.mjs`.
3. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.
4. Optionally one confirming full Stryker run (~30 min).

## Relevant files

- `MUTATION-TESTING.md` — the justified-gap budget. `scripts/coverage.mjs`,
  `scripts/dump-survivors.mjs` (survivor classifier), `coverage-thresholds.json`,
  `vite.config.ts`, `stryker.config.logic.json`.
- `reports/mutation/mutation.json` — overwritten by every subset run (now `store/tree.ts`).
- `src/state/store/tree.ts` + `src/{utils/tests/store.test.ts,state/tests/storeEdges.test.ts,
  state/tests/deleteMove.test.ts}`.
- `src/tests/harness.tsx` — the DOM harness (`render`, `act`, `click`, `setInputValue`,
  `advance`, `text`, `waitFor`).
- `src/components/{databases,files,puzzles,panels}/tests/*` (coverage).
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
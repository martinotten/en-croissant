# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **TS ui coverage 47.64% stmts** (42.15 branches — floor raised to match, `99de43ac`).
  **Logic 98.90% stmts / 97.06% branches** (gate 95).
- **Logic mutation**: baseline 5401 killed (85.74%) → batches since, all subset-verified:
  tree.ts +7 · utils +34 · repertoire 77→11 (`04a0d223`) · chess 77→20 (`0704ad6d`) ·
  clock/format/database/phase/score +75 (`decec3ab`) · **parser/chessops/engineAnalysis/
  chessdb-api/tauri-databases +100** (`e0dc9734`, those five files 130 → 42 survivors,
  `adapters/tauri/databases.ts` at 100%) → **367 killed, campaign ~91% (~530 unresolved)**.
- Full suite: **184 files, 1877 passed + 2 expected fail**; tsc/oxlint/oxfmt clean.
- **Justified-gaps report**: `MUTATION-TESTING.md` — per-file kill table, totals and a
  20-row category table; up to date through the `e0dc9734` batch.

## Next steps

1. **Mutation** — `src/state/store/tree.ts` is the last big block (**125 survivors + 36
   timeouts** of 707 mutants). Subset-measure it, classify with
   `node scripts/dump-survivors.mjs`, kill what is killable, document the rest.
2. **Coverage** — the remaining low UI clusters: SelectedDatabasePanel (384 stmts),
   GameFilters (362), DirectoryTree (350), BoardsPage (339), Puzzles (317), Modals (252).
3. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.
4. Optionally one confirming full Stryker run (~30 min) to refresh the headline number.

## Relevant files

- `MUTATION-TESTING.md` — the justified-gap budget. `scripts/coverage.mjs`,
  `scripts/dump-survivors.mjs` (survivor classifier), `coverage-thresholds.json`,
  `vite.config.ts`, `stryker.config.logic.json`.
- `reports/mutation/mutation.json` — overwritten by every subset run.
- `src/state/store/tree.ts` + `src/state/tests/{store,storeEdges,deleteMove}.test.ts`.
- `src/components/{databases,files,puzzles,panels}/tests/*` (coverage).
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
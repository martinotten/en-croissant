# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **TS ui coverage 39.04 → 42.78% stmts** (34.16 → 37.30 branches, 34.74 → 38.64 funcs,
  40.15 → 43.80 lines). Logic 98.6% stmts / **95.6% branches** (gate 95).
- **Logic mutation**: baseline 85.74% (5401/6299) → **~87.1% (~5485/6299), ~688 survivors**.
  **84 survivors killed** in two scoped batches: chess 77→61, engineAnalysis 39→25,
  parser 39→30, score 24→19, repertoire 77→71 (50, full-run-confirmed at 86.54%), then
  explorer 30→1, chessdb/api 28→25, chessops (NoCov 6→1) (34, subset-verified). A full
  re-run confirming the ~87% total is in flight. Rust mutation 100%.
- Full suite: **180 files, 1763 passed + 2 expected fail**; tsc/oxlint/oxfmt clean; both
  gates pass with no headroom (UI floor 42.78/37.30/38.64/43.80).
- **Justified-gaps report**: `MUTATION-TESTING.md` ("Logic-layer campaign and the
  justified-gap budget") — per-file kill table, why the rest survive, the coverage gaps.

Committed this session (13): engines(99%) · bun.lock/.archify · databases(2.7→14%) ·
chess · engineAnalysis · files(11→22%) · floors · puzzles(PuzzleStats) · repertoire ·
score · parser(tree addAnalysis) · **utils batch (explorer/chessdb/chessops, 34 kills)** ·
**panels (NoDatabaseWarning, EngineSelection)**.

## Next steps

1. Read the in-flight full Stryker run; fix the ~87% aggregate in the report if it differs.
2. **Mutation** — `tree.ts` (132 survivors; equivalent `&&`-chains + 36 navigation-loop
   timeouts — needs branch-targeted fixtures, not happy-path), then `chessops.ts` leftovers,
   `lichess/api.tsx`, `phase.ts`, `repertoire.ts` (71). Subset-verify with `--mutate`.
3. **Coverage** — finish `panels` (PracticePanel 371, DatabasePanel 240, BestMoves 207,
   AnalysisPanel 204 — the big mock-heavy ones), then `databases` (SelectedDatabasePanel/
   GameFilters/tables), `files` (DirectoryTree/Modals/FilesPage), `puzzles`, `tabs`.
4. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.

## Relevant files

- `MUTATION-TESTING.md` — the justified-gap budget. `scripts/coverage.mjs`,
  `coverage-thresholds.json`, `vite.config.ts`, `stryker.config.logic.json`.
- `src/utils/tests/{chess,repertoire,score,chessops,lichessExplorer}.test.ts`,
  `src/utils/chessdb/tests/api.test.ts`, `src/state/tests/engineAnalysis.test.ts`,
  `src/utils/tests/store.test.ts` (mutation); `src/components/{databases,files,puzzles,panels}/tests/*` (coverage).
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
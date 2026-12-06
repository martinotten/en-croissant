# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **TS ui coverage 39.04 → 42.40% stmts** (34.16 → 36.95 branches, 34.74 → 38.3 funcs,
  40.15 → 43.47 lines). Logic 98.5% stmts / 95.4% branches (gate 95).
- **Logic mutation**: baseline 85.7% kill (6299 mutants) → ~86.5% after **50 survivors
  killed** (chess 77→61, engineAnalysis 39→25, parser 39→30, score 24→19, repertoire
  77→71), plus a tree.ts test started. Rust mutation 100%.
- Full suite: **178 files, 1747 passed + 2 expected fail**; tsc/oxlint/oxfmt clean; both
  gates pass with no headroom.
- **Justified-gaps report written** to `MUTATION-TESTING.md` ("Logic-layer campaign and the
  justified-gap budget"): what was killed (per-file table), why the remaining ~700 survive
  (equivalent arithmetic, guarded boundaries, re-derived cache writes, mock-ignored args,
  separator literals, NoCoverage, timeouts), and the integration-shaped coverage gaps.

Committed this session (newest first): `48d16794` test(tree) · `99b86d48` docs justified-gaps
· `chore` floor 42.40 · `4e879b98` test(puzzles) · `be9e69d5` test(repertoire) · `135c870e`
floor 41.91 · `ed257a1d` test(files) · `b49e8e33` test(engineAnalysis) · `9569bc45`
test(chess) · `e9ee32d2` test(databases) · `a0494bfa` chore bun.lock/.archify.

Two Stryker runs are confirming in the background: the full logic campaign (aggregate) and a
`--mutate src/state/store/tree.ts` subset (the new addAnalysis test).

## Next steps

1. Read the two Stryker results; fold the exact tree.ts gain + aggregate into the report.
2. **Mutation** — finish `tree.ts` (132 survivors, 36 timeouts at the L190–269 analysis /
   variation loops; the analysis cluster L742/L817/L850/L863 is now partly addressed), then
   `chessops.ts` (27), `lichess/explorer.ts` (30), `chessdb/api.ts` (28), `format.ts` /
   `clock.ts` (~21 each, regex/equivalent-heavy). Verify with `--mutate "<file>"` subset runs.
3. **Coverage** — `panels` (3449 missing, biggest), the rest of `databases`
   (SelectedDatabasePanel/GameFilters/tables), `files` (DirectoryTree/Modals/FilesPage/
   FileCard), `puzzles` (PuzzleSolutionControls/PuzzleBoard/AddPuzzle/usePuzzlesSession/Puzzles),
   `tabs` (BoardsPage/ImportModal/BoardTab). These are the mock-heavy components.
4. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.

## Relevant files

- `MUTATION-TESTING.md` — the justified-gap budget (campaign tables + survivor justifications).
- `scripts/coverage.mjs`, `coverage-thresholds.json`, `vite.config.ts` (gates + discovery).
- `stryker.config.logic.json`; reports in `reports/mutation/`.
- `src/utils/tests/{chess,repertoire,score,store}.test.ts`, `src/state/tests/engineAnalysis.test.ts`
  (mutation work); `src/components/{databases,files,puzzles}/tests/*` (coverage work).
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
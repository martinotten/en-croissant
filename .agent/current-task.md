# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **TS ui coverage 39.04 → 47.64% stmts** (42.15 branches, 40.87 funcs, 48.47 lines —
  floor raised to match, committed `99de43ac`). Logic 98.6% stmts / 95.6% branches (gate 95).
- **Logic mutation**: baseline 85.74% → full run **5485 killed (87.08%) / 688 survivors**
  (confirmed, `mutation-logic-full2.json` in opencode temp). Batches since (subset-verified):
  tree.ts +7 (`a4b51fa1`), utils +34, **repertoire 77→11** (transposition fixture, parity
  flips, tie-breaks; `04a0d223`), **chess 77→20+4 timeouts** (getMoveText/getPGN gates,
  anchored castling, replay-then-normalise; `0704ad6d`) → ~192 killed, campaign ~**88.8%**
  (~580 survivors). Rust mutation 100%.
- Full suite: **184 files, 1822 passed + 2 expected fail**; tsc/oxlint/oxfmt clean.
  All four big panels covered: DatabasePanel 90%, AnalysisPanel 90%, BestMoves 94%,
  PracticePanel 74% (waiting/incorrect phases included).
- **Justified-gaps report**: `MUTATION-TESTING.md` — per-file kill table + why the rest
  survive; up to date through the repertoire/chess batches (192 killed, ~88.8%).

Committed this session (20+): engines(99%) · bun.lock/.archify · databases · chess ·
engineAnalysis · files · floors · puzzles · repertoire · score · parser · utils batch ·
panels (NoDatabaseWarning, EngineSelection, DatabasePanel, AnalysisPanel, BestMoves,
PracticePanel) · tree.ts branch-targeted mutation · report updates.

## Next steps

1. **Mutation** — next batch: `clock.ts` (23), `format.ts` (21), `state/store/database.ts`
   (21), `phase.ts` (16), `score.ts` (19). Then `parser.ts` (30), `chessops.ts` (30),
   `engineAnalysis.ts` (25), `chessdb/api.ts` (25), `tauri/databases.ts` (20), then
   `tree.ts` (125 + 36 timeouts). Subset-verify with `--mutate`.
2. **Coverage** — the remaining 0%/low UI clusters: SelectedDatabasePanel (384 stmts),
   GameFilters (362), DirectoryTree (350), BoardsPage (339), Puzzles (317), Modals (252).
3. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.
4. Consolidate the justified-gaps write-up in `MUTATION-TESTING.md`.

## Relevant files

- `MUTATION-TESTING.md` — the justified-gap budget. `scripts/coverage.mjs`,
  `coverage-thresholds.json`, `vite.config.ts`, `stryker.config.logic.json`.
- `src/utils/tests/{chess,repertoire,score,chessops,lichessExplorer}.test.ts`,
  `src/utils/chessdb/tests/api.test.ts`, `src/state/tests/engineAnalysis.test.ts`,
  `src/utils/tests/store.test.ts` (mutation); `src/components/{databases,files,puzzles,panels}/tests/*` (coverage).
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
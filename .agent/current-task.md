# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

Baselines → now:

- **TS ui coverage 39.04 → 41.91% stmts** (34.16 → 36.37 branches, 34.74 → 38 funcs,
  40.15 → 42.99 lines). Logic 98.5% stmts / 95.4% branches (gate 95).
- **Logic mutation**: ~86% kill (6299 mutants). Per-file gains — chess.ts 85→89%,
  engineAnalysis.ts 77→85%, parser.ts 80→85%, score.ts 80→84%. **~45 survivors killed.**
- **Rust mutation 100%** (cargo-mutants). Rust coverage 76% lines (unchanged this session).
- Full suite: **177 files, 1730 passed + 2 expected fail**; tsc/oxlint/oxfmt clean; both
  coverage gates pass with no headroom.

Committed this session:

- `e9ee32d2` test(databases) — six suites; databases cluster 2.7% → 14%; + exclude
  `.stryker-tmp/**` from vitest discovery.
- `9569bc45` test(chess) — 16 mutation survivors killed.
- `b49e8e33` test(engineAnalysis) — 15 survivors killed.
- `ed257a1d` test(files) — FilesToolbar / FilesSelectedPanel / file.ts; cluster 11% → 22%.
- `135c870e` chore(coverage) — UI floor raised to 41.91/36.37/38/42.99.
- `7c482c26` test(pgn) — 9 parser survivors killed (rating boundary, outcome literals,
  Outcome-token branch, late-fullmove halfMoves, fen trimming).
- `f998a061` test(score) — 5 survivors killed (INITIAL_SCORE assertion, level-cp format).

## Next steps

The easy mutation clusters are done; what remains is harder:

1. **Mutation** — `state/store/tree.ts` (132, incl. 36 timeouts to triage),
   `utils/repertoire.ts` (77 — async transposition cache L77/L86 + minGames filter L121 +
   gap-detection L251/L261), `utils/chessops.ts` (27), `utils/lichess/explorer.ts` (30),
   `utils/chessdb/api.ts` (28), `utils/format.ts` / `utils/clock.ts` (~21 each, mostly
   regex/equivalent). Verify each with `stryker run stryker.config.logic.json --mutate "<f>"`.
2. **Coverage** — `panels` (3449 missing, biggest cluster), `puzzles` (870, needs
   chessground/jotai/zustand mocks), `tabs` (845), the rest of `databases`
   (SelectedDatabasePanel/GameFilters/tables) and `files` (DirectoryTree/Modals/FilesPage/
   FileCard). These are the mock-heavy components.
3. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.
4. Write up the **justified gaps**: equivalent mutants (`*1`→`/1`, `cp*=-1`→`/=-1`, the
   neutral-score type fallback), NoCoverage/defensive branches, and integration-only UI
   (chessground bindings, routes) — a short doc or notebook section.

## Relevant files

- `scripts/coverage.mjs`, `coverage-thresholds.json`, `vite.config.ts` (gates + discovery).
- `stryker.config.logic.json`; reports in `reports/mutation/` (full-run backup in the
  opencode temp dir as `mutation-logic-full.json`).
- `src/utils/tests/chess.test.ts`, `src/state/tests/engineAnalysis.test.ts` (mutation work).
- `src/components/{databases,files}/tests/*` (coverage work), `src/tests/harness.tsx`.
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
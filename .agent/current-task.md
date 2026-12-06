# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

Baselines (commit `6727f879`+):

- **TS coverage** — logic 98.5% stmts / 95.3% branches (gate 95, passes); ui 39.0% (at its
  floor); rust 76.2% lines / 70.3% functions.
- **Mutation (Rust)** — cargo-mutants 100% caught (`mutants.out`, commit `c6a66e20`).
- **Mutation (TS logic)** — full Stryker run `stryker.config.logic.json`: **6299 mutants,
  5401 Killed, 766 Survived, 59 Timeout, 57 NoCoverage, 16 RuntimeError → 85.7% kill rate**
  (thresholds high:80/break:null, so passing). Report: `reports/mutation/mutation.json`
  (backup of the full run in the opencode temp dir as `mutation-logic-full.json`).
  - Survivors cluster: `state/store/tree.ts` 132, `utils/chess.ts` 77, `utils/repertoire.ts`
    77, `domain/pgn/parser.ts` 39, `state/atoms/engineAnalysis.ts` 39, then a long tail.
  - By mutator: ConditionalExpression 260, StringLiteral 121, EqualityOperator 90,
    LogicalOperator 45, Regex 35, ObjectLiteral 32, ArithmeticOperator 31, BooleanLiteral 28…
    Most are killable branch/condition gaps, not pure equivalents.

Done and committed:

- `6727f879` test(engines) — engines subtree 40% → 99% (previous task).
- `a0494bfa` chore — track `bun.lock`, gitignore `.archify/`.
- `e9ee32d2` test(databases) — six new suites (scoutfishQuery, DatabaseCard, PieceInput,
  SideInput, EventSearchInput, PlayerSearchInput); databases cluster 2.7% → 14% stmts, +56
  tests. Also excludes `.stryker-tmp/**` from vitest discovery (a Stryker run in flight was
  double-counting and spuriously failing its sandbox copies).

In progress (uncommitted):

- `src/utils/tests/chess.test.ts` — added a full material-advantage `getMaterialDiff` case
  (kills the L507 arithmetic survivors) and length-boundary/divergence `hasMorePriority`
  cases (L523). A subset Stryker run (`--mutate src/utils/chess.ts`) is verifying the kills.

## Next steps

1. Confirm the chess.ts subset mutation run, commit the chess assertion strengthening.
2. Keep killing logic-layer survivors, highest-yield first: `tree.ts` (132, incl. 36 timeouts
   to triage), `repertoire.ts` (77 — transposition-cache L77/L86 + minGames filter L121),
   `parser.ts` (39), `engineAnalysis.ts` (39). Verify with subset `--mutate` runs, then one
   full run.
3. Continue UI coverage on the big clusters: panels (3449 missing), files (1027), puzzles
   (870), tabs (845), and the rest of databases (SelectedDatabasePanel/GameFilters/tables).
4. Close the logic-layer branch gaps (`tree.ts` 20, `databases.ts`, `chessops.ts`, …).
5. Raise the UI floor (`node scripts/coverage.mjs --ts --update-floor`) once coverage climbs.
6. Write up the **justified gaps** (equivalent mutants, NoCoverage/defensive branches,
   integration-only UI) — likely a short section in a doc or the notebook.

## Relevant files

- `scripts/coverage.mjs`, `coverage-thresholds.json`, `vite.config.ts` (coverage gates).
- `stryker.config.{logic,tabs}.json`, `scripts/mutate-rust.mjs`; reports in `reports/mutation/`.
- `src/utils/tests/chess.test.ts` (in progress), `src/utils/repertoire.ts`, `src/state/store/tree.ts`.
- `src/components/databases/tests/*` (new), `src/tests/harness.tsx` (test helpers).
- `.agent/findings.md` — Mantine/jsdom gotchas, coverage/mutation workflow notes.
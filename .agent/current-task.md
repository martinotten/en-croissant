# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **chess module split**: merged into master (`3aaa5e75`); `chess.rs` →
  `chess/{mod,types,eval,uci,process,analysis,commands,testutil}.rs`,
  rust crate lines 74.98% → 81.7%, chess module 37.74% → 99.5%, 300 rust
  tests pass. Module map, visibility contract and verification numbers in
  `.agent/decisions.md` and `.agent/plans/chess-module-split.md`. Optional:
  a confirming cargo-mutants run on the chess modules
  (`scripts/mutate-rust.mjs`).
- **db module split**: merged into master; module map and visibility contract
  in `.agent/decisions.md`.
- **Coverage**: logic **99.08% stmts / 97.90% branches** (gate 95). ui **65.8% stmts /
  58.72% branches** — the floor is a ratchet, raised from 62.18% by the files campaign.
- **Files UI cluster**: 77.55% → **99.13% statements** (1144/1154, 125 tests in
  `src/components/files/tests/`). `DirectoryTree` 56.57% → 99.71%, `FileCard` 0% → 100%,
  `FilesPage` 98.5. Commit `21ca8e4e`, floor ratchet `78c538fb`.
- **Databases UI cluster**: 47% → **98.04% statements** (2759/2814, 291 tests in
  `src/components/databases/tests/`). Only `useGameCollection` is below 98 (93.9, swr error
  paths). Commits `d1de43f2`, `83a6ecec`, `20b166b9`, `4c38abfa`, `37d9fa8b`, `4ac23a3f`.
- **Logic mutation**: confirmed full run **6299 mutants → 5909 killed + 59 timeouts
  (95.02%)**, 301 survived, 18 uncovered, 12 import-time errors. Rust mutation 100%.
- Long-tail batch (`7ce53f0b`, `3ee55e44`): the nine previously untouched logic files are at
  494 killed + 12 timeouts (98.25%), 13 unresolved; five at 100%.
- Full suite: **203 files, 2165 passed + 2 expected fail**; tsc/oxlint/oxfmt clean.
- **Justified-gaps report**: `MUTATION-TESTING.md` — per-file kill table, totals, the
  category table and the coverage section are up to date through the databases campaign.

## Next steps

1. **Coverage (ui)** — 80 files still at 0%. Biggest: `BoardsPage` (339), `Puzzles` (317),
   `ImportModal` (225), `OverviewPanel` (218), `Accounts` (195), `usePuzzlesSession` (193),
   `ReportModal` (172), `PracticeSessionPanels` (165), `InfoPanel` (158), `PracticeModals`
   (144), `BoardTab` (136), `FenSearch` (132), `ReportPanel` (130), `AnnotationEditor`
   (128), `TablebaseInfo` (123), `LichessOptionsPanel` (121), `DetachedEval` (120),
   `PgnInput` (119). The databases/files pattern applies: mock the heavy leaf components,
   render the real parent, assert through the props/callbacks it hands down.
2. **Mutation long tail** — 301 survivors; `state/store/tree.ts` alone holds 65 (+37
   timeouts). Next blocks: `utils/chess.ts` (20), `utils/clock.ts` (16), `chessdb/api.ts`
   (14), `chessops.ts` (12), `repertoire.ts` (11), `application/accounts/downloadGames.ts`
   (8), `utils/fideMatch.ts` (8). Subset-measure with `--mutate`, classify with
   `node scripts/dump-survivors.mjs`.
3. Re-run `node scripts/coverage.mjs --ts --update-floor` after coverage climbs; commit.
4. Optionally one confirming full Stryker run (~37 min) after further kills.

## Relevant files

- `MUTATION-TESTING.md` — the justified-gap budget. `scripts/coverage.mjs`,
  `scripts/dump-survivors.mjs` (survivor classifier), `coverage-thresholds.json`,
  `vite.config.ts`, `stryker.config.logic.json`.
- `reports/mutation/mutation.json` — overwritten by every subset run.
- `src/tests/harness.tsx` — the DOM harness (`render`, `renderHook`, `act`, `click`,
  `keydown`, `setInputValue`, `selectOption`, `text`, `waitFor`, `flush`, `advance`).
  Mantine portals render into `document.body`, so component tests must query the body, not
  the container, and flush dropdowns with a `setTimeout` inside `act`.
- `src/components/databases/tests/*.test.tsx` and `src/components/files/tests/*.test.tsx` —
  the reference ui tests. `DatabasesPage.test.tsx` is the plainest pattern (mocked child
  components capturing their props); `DirectoryTree.test.tsx` adds the three stubs that make
  a drag-and-drop tree testable (react-draggable, mantine-contextmenu, per-key jotai atoms).
- `src/state/store/tree.ts` + `src/{utils/tests/store.test.ts,state/tests/storeEdges.test.ts,
  state/tests/deleteMove.test.ts}`.
- `.agent/findings.md` — "Mutation testing workflow" + "Mantine 9 + jsdom gotchas".
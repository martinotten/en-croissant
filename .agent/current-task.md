# Current task

## Goal

Use `node scripts/coverage.mjs` coverage **and** mutation testing (Stryker + cargo-mutants)
to find gaps in the unit tests and close them until only **justified** gaps remain
(equivalent mutants, defensive/unreachable branches, integration-only components).

## Current state

- **TS chess helpers split (planned, not started)**: target, phases and gates in
  `.agent/plans/chess-ts-split-target.md`; decision in `.agent/decisions.md`
  ("TS chess helpers"). Implementation goes to an OpenCode sub-agent on
  Qwen4-35B-A3B-oQ6e, one phase per run, in worktree `.worktrees/chess-ts-split`
  (branch `refactor/chess-ts-split`, node_modules symlinked). Phase 0 done and
  verified: `.agent/plans/chess-ts-split-baseline.md` (all gates green; 611 cases;
  mutation 1177 mutants, 1112 killed / 50 survived / 14 timeout / 1 no-cov, raw JSON
  `chess-ts-split-baseline-mutation.json`). Phase 1 (split domain/tree types, NAG →
  pgn/nag, figurine, game/headers, drop tree/chess/pgn barrels + utils/annotation.ts)
  done and verified at `f7c4bdf4` (3 commits; 208 files, 2229 passed + 2 xfail; lint,
  lint:deps, oxfmt green). Phases 1b + 2 done and verified at `14a1088f` (getOpening
  byte-identical in adapters/tauri/openingLookup.ts; waiver deleted, 51 legacy edges;
  209 files, 2229 + 2 xfail; 239 oxlint warnings). Phase 3 done and verified at
  `b0800814` (tree/path; getNodeAtPath has no direct unit test — watch in phase 9
  mutation). Phases 4+5 (chess/san, tree/line, chess/lan, chess/material, stripClock,
  boards helpers, getTreeStructureHash → test) done and verified at `aa4b61bb`
  (bodies unchanged; 215 files, 2229 + 2 xfail; 239 warnings; 51 legacy edges).
  Open, outside plan: `utils/chessops.ts:16–17` still re-exports positionFromFen
  (20 callers) — raise with user. Phase 6 (score/format + evaluation, tree/gameStats,
  evalChartRange, delete score.ts/misc.ts + waiver) done and verified at `1a234df5`
  (217 files, 2229 + 2 xfail; 238 warnings; 50 legacy edges). Phases 7 (pgn/export with
  ANNOTATION_NAGS) + 8 (application/pgn/importPgn, utils/pgnImport, mocks, delete
  chess.ts) done and verified at `8d2e952b` (utils/chess.ts deleted; 220 files,
  2232 + 2 xfail; 238 warnings; 50 legacy edges; build-vite ok). Phase 9 (merge
  presentation NAG test file, coverage, scoped Stryker reconciled vs baseline,
  MUTATION-TESTING.md) launched; report `chess-ts-split-phase9.md`, after-JSON
  `chess-ts-split-after-mutation.json`. Phase 9 done: 0 mutation regressions (matched
  scope K 1061→1059 + T 11→10, S 50→50), coverage 100% on 26/28 modules, build ok;
  HEAD `dab8cb32` (docs commit amended to drop worktree .agent edits).
  GPT-6.2 Sol review (`chess-ts-split-final-review.md`): request-changes — 2 blockers
  (PGN export unknown annotation, clamp default), 3 should-fix (formatScore never-check,
  isBasicAnnotation own-keys set, positionFromFen re-export), 2 nits. Fix run launched;
  report `chess-ts-split-review-fixes.md`. Next: verify fixes, optional re-review, then ask
  user to merge into master.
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
- **Implicit state machines (2026-12-08, rev. 5)**: inventory of 20 entries (14 frontend,
  3 cross-boundary, 3 backend) at `0edb953d` — `reports/implicit-state-machines.md`;
  GPT-6.2 Sol review applied (rev. 2, `reports/implicit-state-machines-review.md`);
  five recommendations implemented (rev. 3, decisions in `.agent/decisions.md`):
  game-lifecycle reducer `src/application/game/lifecycle.ts` (all four writers go
  through `nextGamePhase`; `useGameTimer` deleted — flag fall is Rust `tick_clock`),
  exhaustive `gameResultOutcome` switch (a new result variant fails tsc), puzzle
  playback coordinated in `usePuzzlesSession`, conversion recovery =
  accept-idle-after-reload (closes invariant S-22), analysis cancel-registry
  cleanup. Sol's implementation review (request-changes: 4 blockers, 5 should-fix,
  2 nits — `reports/implicit-state-machines-implementation-review.md`) applied
  (rev. 4): puzzle playback/generation ownership, conversion busy flag owned by
  explicit starts, a committed-bindings freshness gate (`build_specta` +
  cargo-test comparison; `liveGameChain.test.tsx` drives typed `GameOverEvent`s
  through the real chain), ownership-checked cancel-registry removal
  (`remove_if`/`Arc::ptr_eq`) + post-search cancel check, and characterization
  tests for tab-retargeted deferred start/abort writes. The re-review of that
  round (verdict appended to the same report) applied as rev. 5: the generation
  ticket is invalidated when the session is replaced or discarded (a pending
  response can no longer undo Clear Session), idle conversion ignores late
  progress events entirely, the chain fixture is typed with `GameOverEvent`, and
  the Rust cancellation tests synchronize on engine milestones.
  Gates: 2253 passed + 2 xfail in 208 TS files, 303 Rust tests, tsc/oxlint/oxfmt/
  dep-lint green (oxlint 249 = baseline 247 + 2 style-consistent test mocks).
  Page:
  `.archify/explainer-implicit-state-machines-20261208-121256/implicit-state-machines.html`.
- **Invariant audit + six-reviewer validation** (`reports/invariant-audit.md`, 2026-12-08):
  249 numbered entries → **248 valid (244 distinct) / 226 unenforced (91%) / 22 guarded**.
  Six GPT-6.2-Sol reviewers re-read every entry against the source
  (`reports/validation/{T,C,P,R,S,U,themes}.md`): **66 confirmed / 176 revised / 7 refuted**
  (T-10, T-22, C-16, R-13, S-33, U-23, U-59) / 0 doubtful — overstatements, not inventions.
  Audit amended inline (validation notes on T-2, T-10, T-22, T-23, C-13, C-16, C-34, R-13,
  R-52, S-22, S-32, S-33, S-35, P-27, P-28, U-23, U-51, U-56, U-59, plus themes C/F/G and
  the enforcement list). Key corrections: T-23's blast radius is parity-safe (only the
  exported move number breaks); T-10's `!node` guards are live (`getNodeAtPath` is partial —
  negative/fractional indices); T-22's `"--"` = missing origin piece, not illegality; S-22's
  lockout is recoverable (and closed by rev. 3's `recoverConversionState`); C-34 needs a
  repeated-FEN leaf; R-52 has no frontend caller; S-14's start-game race sharpened.
  Graphical report:
  `.archify/explainer-invariant-audit-20261208-155039/invariant-audit.html`.
- **DDD aggregate analysis + persisted plan** (2026-12-08): the audit's dominant
  pathologies (themes A/B/F) are boundary pathologies; aggregates land as store
  boundaries + pure write paths, not Evans' rich objects. Six true aggregates (game
  tree, tab state, DB file, live game, engine session, repertoire) + persisted session
  (repository) + PGN document (anti-corruption layer); six value objects (`TimeControl`,
  `ScoreValue`, FEN `Position`, NAG, `TabId`, `RatingRange`); five cross-boundary
  contracts. Eight checked-together clusters; the node-creation cluster is the flagship
  (subsumes T-3/T-4/T-5/T-7/T-18/T-22 + T-23). Execution plan:
  `.agent/plans/ddd-aggregates-target.md`; page
  `.archify/explainer-ddd-aggregates-20261208-162844/ddd-aggregates.html`.

## Next steps

0. **After the TS chess split is merged: reorganize the callers (UI).**
   `components/common` (26 files) is the UI's misc grab-bag: 11 files have a single
   using folder (AccountCards, ChallengeHistory, DetachedEval, ShowMaterial, EvalChart,
   MoveCell, OpeningName, ToggleButtonGroup, InlineInput, Comment, CompleteMoveCell —
   verify), 5 are generic widgets (ConfirmModal, GenericCard, FileInput, ProgressButton,
   OpenFolderButton), GameNotation/MoveControls/GameInfo form a game-display group,
   TreeStateContext is the UI hub (12 folders). `boards` (27) and `panels/*` unchecked.
   Method: same as the chess split — graph over `src/components` + `hooks` + `state`
   (imports, co-usage, shared jotai atoms), clustering with the method in
   `.agent/plans/chess-ts-split-clustering-report.md` (its ts-morph + networkx scripts
   were in the session scratchpad and may be gone — rebuild or move them to
   `scripts/` if kept), feature-folder target with
   archify diagrams for user validation, then phases via the Qwen sub-agent.
   Not in parallel with the chess split (same 30 callers; would blur mutation parity).
   UI coverage is ~66% stmts, so moves need test care.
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
5. **Invariant follow-ups (optional, user picks)** — audit artifacts committed
   (`8c81d1a9`). The execution plan is `.agent/plans/ddd-aggregates-target.md`
   (aggregate boundaries; phase 1 = the node-creation boundary, which subsumes
   T-3/T-4/T-5/T-7/T-18/T-22 + T-23; phase 2 = the `TimeControl` VO = C-4). If picked
   standalone instead: T-10 (make `getNodeAtPath` total or widen its return type), T-2
   (bound the annotation scan), S-14 (start-game race), U-7 (sidecar helper), R-52
   (pgn-less fallback); then theme work (C-34 in-flight-FEN guard, R-31/R-32 single
   lookups, U-47 awaited writes, theme-A key helpers, theme-G zod rehydration). S-22 is
   done (rev. 3).
6. **Game lifecycle follow-up (Sol re-review, rev. 5)** — bind deferred start/abort
   responses and their side effects (clocks, tree, tab rename) to the originating
   tab and game instead of the tab selected at completion; the deferred start/abort
   characterization tests pin the current behavior.

## Relevant files

- `reports/implicit-state-machines.md` — implicit state machine inventory, transition
  sites per machine, near misses and recommendations (2026-12-08);
  `reports/implicit-state-machines-implementation-review.md` — Sol's review of the
  implementation that rev. 4 applies.
- `reports/invariant-audit.md` — the invariant audit (amended with inline validation notes):
  unenforced invariants with file:line evidence, categories, failure modes, themes (2026-12-08).
- `reports/validation/` — per-section validation verdicts (`T/C/P/R/S/U.md`, `themes.md`) by
  six GPT-6.2-Sol reviewers (2026-12-08).
- `.archify/explainer-invariant-audit-20261208-155039/invariant-audit.html` — the graphical
  invariant-audit report (charts, T-23 diagram, next-steps checklist).
- `.agent/plans/ddd-aggregates-target.md` — the persisted plan for the aggregate-boundary
  work: target map, phases, gates (2026-12-08).
- `.archify/explainer-ddd-aggregates-20261208-162844/ddd-aggregates.html` — the aggregate
  explainer (map tree, checked-together clusters, next steps).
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
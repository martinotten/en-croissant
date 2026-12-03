# Current task

## Goal

Close the five Fix-first findings in this session. Work in `.worktrees/fix-first` on branch `refactor/fix-first`.

## Current state

Done and verified (full vitest 156 files / 1547 tests green; tsc clean; oxfmt clean;
oxlint has no warnings in the changed files (only the inherent set-state-in-effect
warnings in useRepertoireData, the same pattern the old file had);
repowise health re-ingested and re-indexed; `repowise next` no longer lists any of the five):

- **MovesView** (RepertoireInfo.tsx) — split into `MovesView/{MovesView,MoveRows,MovesHeader,MoveRow,GapPanel,GapButton,TreeStatsBar,movesHelpers}.tsx`; CCN 41→7, 255→119 lines; 10 pure + 6 component tests.
- **RatingsPanel** — split into `ratings/{ratingData,RatingChart,RatingSummary}.tsx`; CCN 37→8, 227→136 lines; 10 pure + 4 component tests.
- **EngineSettings** (EnginesPage.tsx) — split into `settings/{settingsHelpers,EngineSettings,EngineOptionFields,JSONModal,EngineName}.tsx`; CCN 26→10, 300→220 lines; 14 pure + 6 component tests. Also fixed a latent bigint-crash in the merge/reset helpers (spin defaults are bigint; `JSON.stringify(engine)` would throw).
- **explorer.ts** — tidied into appendValue/appendList/appendCount helpers; CCN 16→4, 107→122 lines; 15 tests.
- **tree.ts** — deleteMove split into resolveDeleteTarget / shiftPositionAfterDeletion / shiftStartAfterDeletion (strict resolution, pure shifts); 8 regression tests in src/state/tests/deleteMove.test.ts; root cause recorded in findings.md. Churn/ownership are history-based and cannot be rewritten.

RepertoireInfo.tsx itself is now 6.69 (CCN 10, 118 lines) after extracting
useRepertoireData/useRepertoireGaps/RepertoireBody/papers — a bonus split on a file this session changed.

## Next steps

1. Merge `refactor/fix-first` into the branch you want; CI will re-check health.
2. tree.ts: bug-fix commits should slow down; watch for new fixes.

## Relevant files

- src/components/panels/practice/RepertoireInfo.tsx, RepertoireBody.tsx, useRepertoireData.ts, useRepertoireGaps.ts, papers.tsx
- src/components/panels/practice/MovesView/*
- src/components/home/PersonalCardPanels/RatingsPanel.tsx, ratings/*
- src/components/engines/EnginesPage.tsx, settings/*
- src/utils/lichess/explorer.ts
- src/state/store/tree.ts, src/state/tests/deleteMove.test.ts

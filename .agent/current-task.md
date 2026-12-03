# Current task

## Goal

Close the five Fix-first findings in this session (MovesView, explorer.ts, RatingsPanel,
EngineSettings, tree.ts review). Work in `.worktrees/fix-first` on branch `refactor/fix-first`.

## Current state

- explorer.ts: tidied (appendValue/appendList/appendCount helpers, hoisted formatMasterDate);
  15 tests pass in src/utils/tests/lichessExplorer.test.ts.
- tree.ts: deleteMove split into resolveDeleteTarget / shiftPositionAfterDeletion /
  shiftStartAfterDeletion; regression tests in src/state/tests/deleteMove.test.ts (8 tests).
- MovesView / RatingsPanel / EngineSettings: subagents in flight.

## Next steps

1. Merge subagent results; run full gates (tsc, oxlint, oxfmt, vitest, coverage).
2. Verify health findings are closed (repowise reports).

## Relevant files

- src/components/panels/practice/RepertoireInfo.tsx
- src/components/home/PersonalCardPanels/RatingsPanel.tsx
- src/components/engines/EnginesPage.tsx
- src/utils/lichess/explorer.ts
- src/state/store/tree.ts

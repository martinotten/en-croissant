# Repo report: en-croissant

master @ 95f8c2e5 · indexed 2026-11-30 · 287 files · health 4.6/10 (Needs work)

Written by opencode-go/deepseek-v4.1-flash from the index findings. Paths, links and prompts come from the findings, not the model.

Start with the people risk: 18 of the 21 components are owned by a single contributor, so one person leaving takes most of the codebase context with them. Then break up Page in SettingsPage.tsx, at CCN 31 and 807 lines the busiest of the twelve oversized components, with 7 changes in the last 90 days. Third, check useGameTimer.ts, a 105 line file that looks unreachable, before you delete it. The repo scores 4.63, needs work, across 287 files on master.

5 of the 20 lowest-health files had a bug fix in the last 6 months, 4.13x the 6% baseline. (measured)

## Do these first

1. Ownership: 18 of 21 components rest on one person. Pair a second reviewer on them. [Open](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/ownership)
2. Code health: Split Page in SettingsPage.tsx: it runs at CCN 31 across 807 lines, has 7 changes in 90 days and 1 file importing it. That churn on that much branching makes it the highest value refactor in the section, and it is a medium sized job. (`src/components/settings/SettingsPage.tsx:156`) [Open](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/settings/SettingsPage.tsx?line=156)
3. Dead code: Check useGameTimer.ts first before removing it: the 105 line file looks unreachable, but confirm nothing loads it before you delete. It is a small job, and the verification is the whole cost. (`src/hooks/useGameTimer.ts`) [Open](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/hooks/useGameTimer.ts)

## 1. Security

This pass found no secrets or security findings, and none carried over from git history. Nothing to do here.

## 2. Code health: refactor first

Twelve of the 23 findings are shown below, all oversized components and functions that need splitting. The defect model was worth trusting here: across the 180 day window it scored 248 files and the top 20 caught 5 defects, a precision of 0.25 against a base rate of 0.0605, a lift of 4.13. Start with the ones that change often, because that is where the complexity costs you.

- Split Page in SettingsPage.tsx: it runs at CCN 31 across 807 lines, has 7 changes in 90 days and 1 file importing it. That churn on that much branching makes it the highest value refactor in the section, and it is a medium sized job.
  [`src/components/settings/SettingsPage.tsx:156`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/settings/SettingsPage.tsx?line=156) (Page)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/settings/SettingsPage.tsx?line=156)
- Split Board into 2 helpers: it is CCN 86, 395 lines and nests 8 deep, with 2 importers and 6 changes in 90 days. Deep nesting is what makes this one hard to follow, so pull the inner branches out first.
  [`src/components/boards/Board.tsx:88`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/boards/Board.tsx?line=88) (Board)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/boards/Board.tsx?line=88)
- Break up BoardGame: at CCN 91 across 448 lines and nesting 4 deep, it is the most branch-heavy function listed, with 1 importer and 2 changes in 90 days. Do it after Board, since the shape is similar and the patterns will carry over.
  [`src/components/boards/BoardGame.tsx:87`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/boards/BoardGame.tsx?line=87) (BoardGame)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/boards/BoardGame.tsx?line=87)
- Break up Puzzles: CCN 69 over 519 lines, with 1 importer and 2 changes in 90 days. It is quieter than the top three, so treat it as a medium job to schedule rather than an urgent one.
  [`src/components/puzzles/Puzzles.tsx:65`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/puzzles/Puzzles.tsx?line=65) (Puzzles)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/puzzles/Puzzles.tsx?line=65)
- Break up GameInfo: CCN 43 across 214 lines, with 3 files importing it and 2 changes in 90 days. The 3 importers make it the widest reach in this group, so keep its public interface stable while you split the body.
  [`src/components/common/GameInfo.tsx:20`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/common/GameInfo.tsx?line=20) (GameInfo)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/common/GameInfo.tsx?line=20)
- Break up stateCreator in tree.ts: CCN 39 across 295 lines, with 7 files importing it and 1 change in 90 days. It has the most importers of any finding here, so any restructuring ripples widely even though it changes rarely.
  [`src/state/store/tree.ts:96`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/state/store/tree.ts?line=96) (stateCreator)
  verify: `npm test -- src/utils/tests/tabs.test.ts`
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/state/store/tree.ts?line=96)
- Break up DatabasesPage: CCN 45 across 450 lines, with 1 importer and 2 changes in 90 days. The branch count is high for a single page, so separate the data handling from the rendering.
  [`src/components/databases/DatabasesPage.tsx:54`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/databases/DatabasesPage.tsx?line=54) (DatabasesPage)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/databases/DatabasesPage.tsx?line=54)
- Break up PracticePanel: CCN 44 across 515 lines, with 1 importer and 1 change in 90 days. Low churn means you can do this without coordinating with other work.
  [`src/components/panels/practice/PracticePanel.tsx:67`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/panels/practice/PracticePanel.tsx?line=67) (PracticePanel)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/panels/practice/PracticePanel.tsx?line=67)
- Break up TableNotation in GameNotation.tsx: CCN 30 across 214 lines, nesting 6 deep, with 4 files importing it and 1 change in 90 days. The 6 levels of nesting and 4 importers are the real cost here, not the branch count.
  [`src/components/common/GameNotation.tsx:284`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/common/GameNotation.tsx?line=284) (TableNotation)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/common/GameNotation.tsx?line=284)
- Break up BestMovesComponent in BestMoves.tsx: CCN 40 across 240 lines, with 2 importers and 2 changes in 90 days. It is a medium sized split and a good candidate to pair with the GameInfo work.
  [`src/components/panels/analysis/BestMoves.tsx:68`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/panels/analysis/BestMoves.tsx?line=68) (BestMovesComponent)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/panels/analysis/BestMoves.tsx?line=68)
- Break up FilesPage (CCN 38, 284 lines). Complex method; 1 file imports it.
  [`src/components/files/FilesPage.tsx:78`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/files/FilesPage.tsx?line=78) (FilesPage)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/files/FilesPage.tsx?line=78)
- Break up MovesView in RepertoireInfo.tsx: CCN 41 across 255 lines, with 1 importer and 1 change in 90 days. It is a small, contained job you can clear without blocking anything else.
  [`src/components/panels/practice/RepertoireInfo.tsx:381`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/panels/practice/RepertoireInfo.tsx?line=381) (MovesView)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/panels/practice/RepertoireInfo.tsx?line=381)

[11 more in the app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/code-health).

## 3. Tests and coverage

Coverage is thin: 204 files were measured at 5.27 percent line and 3.46 percent branch, from lcov output. Treat any refactor of the components above as unguarded until you add tests around it first.

## 4. Dead code

Seven items are listed from 19 open findings, with 10 not shown. There are 7 exports that are safe to delete and 2 files that look unreachable. Clearing the small ones is quick, so start there and free up attention for the two you need to verify by hand.

- Check useGameTimer.ts first before removing it: the 105 line file looks unreachable, but confirm nothing loads it before you delete. It is a small job, and the verification is the whole cost.
  [`src/hooks/useGameTimer.ts`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/hooks/useGameTimer.ts)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/hooks/useGameTimer.ts)
- Delete misc.ts, which holds 1 symbol across 27 lines and nothing imports. It is a quick cleanup with no risk.
  [`src/utils/misc.ts`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/utils/misc.ts) (useLocalFile)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/code-health?tab=dead-code)
- Delete format.ts, which holds 2 symbols across 26 lines with no importers. Do it in the same pass as the other small file removals.
  [`src/utils/format.ts`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/utils/format.ts) (formatDuration, formatMove)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/code-health?tab=dead-code)
- Delete utils.ts, which holds 1 symbol across 15 lines and nothing imports. Small and safe.
  [`src/state/utils.ts`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/state/utils.ts) (fileStorage)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/code-health?tab=dead-code)
- Delete api.tsx, which holds 1 symbol across 15 lines and has no importers. Check the name is not shadowing a live module before you remove it.
  [`src/utils/lichess/api.tsx`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/utils/lichess/api.tsx) (getPlayerGames)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/code-health?tab=dead-code)
- Delete RatingsPanel.styles.ts, which holds 2 symbols across 11 lines with no importers. Confirm the panel does not load the styles under another name, then remove it.
  [`src/components/home/PersonalCardPanels/RatingsPanel.styles.ts`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/home/PersonalCardPanels/RatingsPanel.styles.ts) (gradientStops, linearGradientProps)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/code-health?tab=dead-code)
- Check theme.ts before removing it: the 8 line file looks unreachable, but theme definitions are often pulled in by build config rather than imports. Verify that first, then delete.
  [`src/styles/theme.ts`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/styles/theme.ts)
  inferred · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/styles/theme.ts)

## 5. Repo hygiene

Three import cycles are open. Each one is a medium sized job, and breaking a cycle means moving the shared piece into its own module rather than editing the imports in place.

- Break the import cycle in EnginesSelect.tsx, which spans 4 files. Pull the shared code into a separate module so the cycle has nothing left to loop through.
  [`src/components/boards/EnginesSelect.tsx`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/boards/EnginesSelect.tsx) · [`src/components/boards/OpponentForm.tsx`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/boards/OpponentForm.tsx) · [`src/components/panels/analysis/EngineSettingsForm.tsx`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/panels/analysis/EngineSettingsForm.tsx) · [`src/state/atoms.ts`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/state/atoms.ts)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/boards/EnginesSelect.tsx)
- Break the import cycle in mod.rs, which spans 2 files. Two file cycles are usually the cheaper ones to untangle, so start here.
  [`src-tauri/src/engine/mod.rs`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src-tauri/src/engine/mod.rs) · [`src-tauri/src/engine/process.rs`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src-tauri/src/engine/process.rs)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src-tauri/src/engine/mod.rs)
- Import cycle between 2 files. Move what they share into a module neither imports back.
  [`src/components/engines/EnginesPage.tsx`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/engines/EnginesPage.tsx) · [`src/routes/engines.tsx`](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/routes/engines.tsx)
  inferred · high confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/files/src/components/engines/EnginesPage.tsx)

## 6. Ownership

Of the 21 components analysed, 18 have a bus factor of 1. That is the largest single risk in this report and it needs no code change, only spreading review and ownership.

- 18 of 21 components rest on one person. Pair a second reviewer on them.
  measured · medium confidence · [Open in app](http://localhost:3004/repos/6b61258528324953aaa357ff93b788b9/ownership)

## Turn on more

- Check 21 background records on the busiest files: `repowise decision discover`

---

Report at 95f8c2e5. Since then: `repowise report repo --since-last`

# Current task

## Goal

Split `RootLayout` (Repowise Fix-first #1: CCN 26, no tests) out of `src/routes/__root.tsx`.

## Current state

Done, merged to master (`6838d402`, branch `refactor/root-layout-split` deleted, worktree removed):

- `src/routes/__root.tsx` is a ~12-line thin route file (mirrors `settings.tsx` convention);
  `routeTree.gen.ts` untouched (still imports only `Route`).
- `RootLayout` moved to `src/components/root/RootLayout.tsx` (CCN 26→7, score 9.64); extracted:
  - `menuGroups.ts` — pure `buildMenuGroups({ t, keyMap, isMacOS, actions })` (was the ~190-line
    useMemo body; all side-effectful actions injected). Score 10.00, CCN 6.
  - `useNativeMenu.ts` — SWR + `createMenu` + setAsAppMenu/setDecorations effect; takes a single
    `usesWebChrome` boolean replacing the thrice-duplicated `isNative`/`VITE_PLATFORM` condition
    (De Morgan-equivalent; `useNavigate` is useCallback-stable, so the added memo deps cannot churn).
  - `useUpdater.ts`, `usePgnDragDrop.ts` — moved verbatim.
- `createMenu` + `MenuGroup`/`MenuAction` types moved to `src/adapters/tauri/nativeMenu.ts`
  (dep-gate-safe: components→adapters allowed, adapters→components gated).
- `KeyMap` type exported from `src/state/keybinds.ts` (type-only enabling change).
- 19 new tests (pure menu groups, mocked Tauri menu API, RootLayout smoke — first-ever coverage).
- Gates: vitest 159 files / 1566 + 2 expected fail green; tsc clean; oxfmt clean; oxlint 235→233
  (the 2 old __root.tsx exhaustive-deps warnings gone, none new); i18n extract no drift; e2e 30/30
  green (same as master — first cold-worktree webkit run was flaky, see findings.md).
- repowise re-ingested after merge: the item left Fix-first and `repowise next`; `__root.tsx`
  1.00→3.03 (CCN 26→1, NLOC 416→8). Remaining findings on it are history markers (churn/entropy),
  which cannot be rewritten by editing. Code health 7.12→7.19.

## Next steps

1. Optional, out of scope of that action: refresh `.dependency-cruiser-known-violations.json` for
   the pre-existing lint:deps baseline drift (see findings.md — 4 Unlisted + 1 Stale bindings edges
   from the earlier settings/ratings splits; fails identically on master and this branch).
2. Fix-first queue now: BoardsPage, analyze_game (chess.rs), PracticePanel.

## Relevant files

- src/routes/__root.tsx, src/components/root/{RootLayout.tsx,menuGroups.ts,useNativeMenu.ts,useUpdater.ts,usePgnDragDrop.ts}
- src/components/root/tests/{menuGroups.test.ts,RootLayout.test.tsx}
- src/adapters/tauri/{nativeMenu.ts,nativeMenu.test.ts}
- src/state/keybinds.ts
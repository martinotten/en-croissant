# Current task

## Goal

Split `RootLayout` (Repowise Fix-first #1: CCN 26, no tests) out of `src/routes/__root.tsx`.

## Current state

Done and verified on branch `refactor/root-layout-split` (worktree `.worktrees/root-layout`,
from master `bac98ac8`):

- `src/routes/__root.tsx` is now a ~12-line thin route file (mirrors `settings.tsx` convention);
  `routeTree.gen.ts` untouched (still imports only `Route`).
- `RootLayout` moved to `src/components/root/RootLayout.tsx` (CCN ~8); extracted:
  - `menuGroups.ts` — pure `buildMenuGroups({ t, keyMap, isMacOS, actions })` (was the ~190-line
    useMemo body; all side-effectful actions injected).
  - `useNativeMenu.ts` — SWR + `createMenu` + setAsAppMenu/setDecorations effect; takes a single
    `usesWebChrome` boolean that replaces the thrice-duplicated `isNative`/`VITE_PLATFORM` condition
    (De Morgan-equivalent; the mac-toggle re-apply difference is idempotent Tauri calls).
  - `useUpdater.ts`, `usePgnDragDrop.ts` — moved verbatim.
- `createMenu` + `MenuGroup`/`MenuAction` types moved to `src/adapters/tauri/nativeMenu.ts`
  (dep-gate-safe: components→adapters allowed, adapters→components gated).
- `KeyMap` type exported from `src/state/keybinds.ts` (type-only enabling change).
- 19 new tests: `menuGroups.test.ts` (8 pure), `nativeMenu.test.ts` (5, mocked menu API),
  `RootLayout.test.tsx` (6 smoke — first-ever coverage of the root layout).
- Gates: vitest 159 files / 1566 + 2 expected fail green; tsc clean; oxfmt clean; oxlint 235→233
  (the 2 old __root.tsx exhaustive-deps warnings gone, none new); i18n extract no drift; e2e 30/30
  green (same as master — first cold-worktree webkit run was flaky, see findings.md).
  lint:deps fails identically before and after (pre-existing baseline drift, see findings.md).

## Next steps

1. Merge `refactor/root-layout-split` into master; re-ingest `repowise health` and confirm the
   RootLayout item leaves Fix-first.
2. Report/fix the pre-existing lint:deps baseline drift (see findings.md) — not part of this action.

## Relevant files

- src/routes/__root.tsx, src/components/root/{RootLayout.tsx,menuGroups.ts,useNativeMenu.ts,useUpdater.ts,usePgnDragDrop.ts}
- src/components/root/tests/{menuGroups.test.ts,RootLayout.test.tsx}
- src/adapters/tauri/{nativeMenu.ts,nativeMenu.test.ts}
- src/state/keybinds.ts
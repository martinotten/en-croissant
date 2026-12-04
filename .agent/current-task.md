# Current task

## Goal

Split `RootLayout` (Repowise Fix-first #1: CCN 26, no tests) out of `src/routes/__root.tsx`.

## Current state

RootLayout split merged to master (`6838d402`), verified off Fix-first
(`__root.tsx` 1.00→3.03, CCN 26→1; code health 7.12→7.19).

Review follow-ups (branch `refactor/root-layout-review`, from master `ff67d636`) — done:

- **Web-chrome test gap closed**: `shouldUseWebChrome(isNative, platform)` extracted to
  `src/components/root/webChrome.ts` (RootLayout calls it); `tests/webChrome.test.ts` covers the
  truth table plus complement equivalence with the old inline condition; `tests/useNativeMenu.test.ts`
  covers both effect paths (native: built menu + decorations(true); web: empty menu + decorations(false)).
- **TopBar type drift fixed**: local MenuGroup/MenuAction copies (narrower — missing id?/item?)
  replaced by `import type { MenuGroup } from "@/adapters/tauri/nativeMenu"`. Type-only; zero runtime change.
- **Async actions typed**: `RootMenuActions` members that are actually async (openNewFile,
  toggleFullscreen, checkForUpdates, openSettings, openLogs) now `() => void | Promise<void>`.
- **Double-render comment corrected**: verified NOT StrictMode (none in harness/index/App, and
  Mantine's MantineProvider source has no StrictMode reference) — it is Mantine's internals.
  Comment and findings.md updated.
- Review corrections accepted: `__root.tsx` is 9 lines (not 12); indentation mix (.ts 4 / .tsx 2)
  matches `.editorconfig` via oxfmt — not drift.
- Gates: vitest 161 files / 1571 + 2 expected fail green; tsc clean; oxfmt clean; oxlint 233
  (no new warnings; TopBar.test.tsx warnings pre-existing in an untouched file); lint:deps identical
  to master baseline; e2e 30/30 warm (first cold-worktree run flaked webkit again — same documented
  pattern).

## Next steps

1. Optional, out of scope of the split: refresh `.dependency-cruiser-known-violations.json` for
   the pre-existing lint:deps baseline drift (see findings.md — 4 Unlisted + 1 Stale bindings edges
   from the earlier settings/ratings splits; fails identically on master).
2. Fix-first queue now: BoardsPage, analyze_game (chess.rs), PracticePanel.
3. Merge is local; master is ~172 commits ahead of origin/master (push is the user's call).

## Relevant files

- src/routes/__root.tsx, src/components/root/{RootLayout.tsx,menuGroups.ts,webChrome.ts,useNativeMenu.ts,useUpdater.ts,usePgnDragDrop.ts}
- src/components/root/tests/{menuGroups.test.ts,RootLayout.test.tsx,webChrome.test.ts,useNativeMenu.test.ts}
- src/adapters/tauri/{nativeMenu.ts,nativeMenu.test.ts}
- src/components/TopBar.tsx, src/state/keybinds.ts
# Plan: phase 4 — the tab and session boundaries

Implements phase 4 of `.agent/plans/ddd-aggregates-target.md`. Ground:
`reports/invariant-audit.md` entries S-1, S-2, S-9, S-10, S-14, S-30…S-33,
S-37, U-50…U-53 at HEAD `1c992ce9` (+ phases 2/3 landing).

The tab aggregate's root is the **tab id**; the session is its **repository +
reconstitution** (the target plan's naming). Two commits: selection validity
first (the per-tab access contract), then the publish/seed ordering (the
repository's one version contract). Phase 1/2's pattern: the invariant moves
into the boundary — writers stop knowing the ordering, and dangling state stops
being silently tolerated.

## Closes

| Entry | How it closes |
|---|---|
| S-1 | A dangling `activeTabAtom` is **repaired at boot** (re-pair to the first tab; the corrupted-sessionStorage path that mints fresh tab ids gets its partner back) + `cycleTabs` guards the dangling index instead of `tabs[-2]` (GUARDED) |
| S-2 | The `currentTabAtom` setter's dangling case is a **no-op for both paths** (the pinned accepted behaviour), and the updater path never receives `undefined` (the `{...prev, name}` → `{name}` collapse is gone) |
| S-14 | `startGame`'s tab-scoped writes target the **captured tab id**, not the write-time active tab: switching tabs during the `await` lands players/game-id/state on the originating tab, matching the rename (the transaction is no longer suspended across the await) |
| S-30 | `treeSessionStorage.getItem`'s `JSON.parse` is guarded — a truncated/manually-edited entry reads as `null` (repair) instead of throwing during hydration (GUARDED) |
| S-31/S-32 | **One version contract**: a shared `TREE_SESSION_VERSION` + a `newTreeSessionValue(state)` factory used by all four seed writers (the constant is what zustand's persist hydration compares); `load`'s version-ignoring read is stated at the one site |
| U-50/S-33 | **`publish` takes the tree**: `TabPublicationPort.publish(tab, tree)` seeds before it places — the ordering becomes structural, not statement-order luck (the dev-guard's first option); `ImportModal`'s side-effect-inside-updater pattern goes; `duplicateTab` copies through the pending-first read instead of raw storage |
| S-9/S-10, S-37, U-51/U-52 | **Stay** (pinned / intended / convention) — audit notes state them; U-53's stale-snapshot half closes via the publish port, its puzzles half stays deferred (S-34) |

## A. Selection validity (S-1, S-2, S-14)

Commit: `fix(tabs): selection validity gates per-tab access`

1. **Boot repair (S-1):** wherever the session atoms hydrate, a dangling
   `activeTab` (id not in `tabs`) re-pairs to the first tab's id (or `null`
   when there are no tabs). The concrete path: corrupted `"tabs"` in
   sessionStorage → the zod reset mints `[firstTab]` with a fresh id while
   `"activeTab"` keeps last session's id (pinned reset at
   `persistedAtoms.session.test.ts:51-63` — the re-pairing is what's missing).
2. **`cycleTabs` guard (S-1):** `BoardsPage.tsx:93-100` — a dangling active
   (`index === -1`) must cycle to the first/last tab, not `tabs[-2]`.
3. **`currentTabAtom` setter (S-2):** dangling → no-op for the value path
   (kept, pinned `tabs.test.ts:46-51`) and for the updater path — the updater
   is not called with `undefined`; its parameter type says `(currentTab: Tab)`.
4. **`useStartGame` (S-14):** capture the active tab id once (it already does
   for the rename); route `setPlayers`/`setGameId`/`setGameState` at the
   **captured** id — export the family-level setters (the families already
   exist in `atoms/game.ts`; the `tabValue` wrappers stay for callers that
   want write-time resolution). Pin: switch tabs mid-`await` → every write
   lands on the originating tab (the no-switch pin `useStartGame.test.tsx:74-176`
   stays green).

## B. The session repository (U-50, S-30…S-33)

Commit: `refactor(session): publish takes the tree; one version contract`

1. **`TabPublicationPort.publish(tab, tree)`** (`application/tabs/ports.ts` +
   `adapters/jotaiTabs.ts`): the adapter seeds `treeSessionStore` **before**
   `placeTab`. Writers pass the tree they already hold: `openFile.ts` (seed
   at :70 folds into the publish call), `utils/tabs.ts` `createTab` (same),
   `ImportModal.tsx` (the side-effect-inside-updater at :147-159 becomes a
   port call; the inline seeds at :92/:189 use the factory), `duplicateTab`
   (`BoardsPage.tsx:124-146` — load the source through the pending-first
   `tabSessionStore.load` and publish it; the stale-snapshot window and the
   U-53 "forgets the copy" break both close).
2. **Version contract (S-31/S-32):** `TREE_SESSION_VERSION = 0` +
   `newTreeSessionValue(state)` in `treeSessionStorage.ts`; all seed writers
   and the store's persist config use them (zustand's hydration compares the
   numeric version — the constant is what keeps the four writers and the
   reader honest). `tabSessionStore.load`'s version-ignoring read gets a
   one-line statement.
3. **Guarded parse (S-30):** `getItem`'s `JSON.parse` in a try/catch →
   `null` on garbage (the duplicateTab empty-string guard at
   `BoardsPage.tsx:128-130` stays); pin the truncated-entry boot.
4. **Pins:** publish-with-tree seeds before place (ordering observable via
   the adapter or a store-level test); the existing outcome pins
   (`launch.test.ts:95-118`, `files.test.ts:126-129`) stay green;
   `tabSessionStore.test.ts:59-65,67-108` unchanged.

Audit close notes (commit B): S-1, S-2, S-14, S-30, S-31, S-32, U-50, S-33,
U-53 (half) + stay-notes on S-9, S-10, S-37, U-51, U-52 — phase-1 style,
header re-tally stays phase 6.

## Gates and commits

Gates per commit: `pnpm test` (full), `pnpm lint`, `pnpm lint:deps`,
`pnpm exec oxfmt --check` on touched files, `git diff --check`.

Deferred (stated, not lost): S-34's puzzle-index alignment + the puzzles copy
in duplicateTab, U-51's id-collision check, S-7/U-52's placeholder pile-up.

## Review verdicts

Opus 5.5, 2026-12-10 — **approve-with-fixes**. Both commits do what the
plan says; no defect on the main paths.

**What holds:**
- S-1: `repairedActiveTabId` (dangling and null-with-tabs) plus the
  BoardsPage effect can't loop; `cycledTabValue` is pinned.
- S-2: the setter no-ops on both paths.
- S-14: all tab-scoped writes go to the captured id, and the mid-await
  pin catches the old phase retargeting.
- U-50/S-33: `publish(tab, tree)` seeds before `placeTab`, and the pin
  reads storage inside the placement. `ImportModal`'s read of
  `currentTabAtom` at write time is the same tick and the same store as
  the updater. `duplicateTab` loads pending-first, and the fallback
  without a tree is unchanged.
- S-31/32: `seedTreeSession` is the only raw writer, and persist carries
  `TREE_SESSION_VERSION`.
- S-30: the parse is guarded and pinned through mount.
- Audit: 14 notes (9 closed, 5 stays), one per entry, clean after the
  shared-file commit.

**Fixes (all applied — `b15e4da0`):**
- (1) `useStartGame` with a null captured tab now returns early. The old
  setter threw before the backend command; skipping the writes would
  have started an unowned `"null-game"`. Pinned: null-active Start never
  calls `commands.startGame`.
- (2) The S-1 boot pin called the helper by hand — the repair is now the
  `useRepairedActiveTab` hook, pinned by a harness mount (corrupted tabs
  + stale active → repaired after one `act`); the by-hand pin is gone,
  the helper pins stay.
- (3) U-50 note corrected: `ImportModal` seeds through
  `tabSessionStore.seed`, not publish. Counts confirmed 9 closed + 5
  stays.
- (4) The residual (older than phase 4): `seedTreeSession` now drops a
  pending write for its id first — seed and pending read can't disagree.

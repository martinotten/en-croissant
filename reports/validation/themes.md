# Validation — Cross-cutting themes

**Scope:** A–I and “What enforcement looks like when it exists” at `0edb953d` · **Date:** 2026-12-08. Checked explicit file/line citations and the cited entries' support for each broad claim.

## A. Duplication drift — PARTIAL

The table gives real examples of repeated or divergent logic, but some rows describe shared derivation or repeated uses rather than independent implementations. The superlative “most frequent” is not demonstrated by the table.

| Row | Source and correction |
|---|---|
| One child per move (T-3/C-3) | `src/state/store/tree.ts:594,861–870` uses SAN and normal-move geometry, respectively. `src/domain/pgn/parser.ts:135,152–159` accepts repeat sibling alternatives. Supported; the store writers do have actual local checks. |
| Whose move (T-5/C-1) | `src/utils/clock.ts:100` and `src/components/common/EvalChart.tsx:115` derive from FEN turn; `src/state/store/tree.ts:199,842`, `src/utils/chess.ts:63,159,441,448` and other readers use ply parity. Supported; six is illustrative, not exhaustive. |
| Root ply (T-23) | `src/domain/pgn/parser.ts:86` uses the fullmove formula unless a recursion override is supplied; `src/domain/tree/tree.ts:19` keeps only `0/1`. Supported. |
| Sidecar (U-7) | `src/components/files/file.ts:20` uses first unanchored `.pgn`; `src/utils/files.ts:89` replaces only a trailing `.pgn`. Supported. |
| Legacy DB (R-22) | `src-tauri/src/db/legacy.rs:25–33` maps `UnexpectedEof` to false; `src-tauri/src/puzzle.rs:15–19` propagates it. Supported. |
| Query defaults (U-43) | `src/application/databases/databaseQueries.ts:39–40,65–68` and `src/adapters/tauri/databases.ts:83–84,110–113` agree on the cited sort/direction/tournament-name defaults. Supported. |
| Eval keys (S-15/C-12) | `src/components/boards/EvalListener.tsx:156–163,230`, `src/state/atoms/engineAnalysis.ts:46–47,93–94`, and `src/components/common/DetachedEval.tsx:105` repeat **two key formats** at multiple sites. Clarify “five-plus inline spellings” as sites, not distinct formats. |
| Game suffix (U-51) | `src/application/game/startGame.ts:204` and `src/components/tabs/BoardsPage.tsx:83` independently append `-game`. Supported. |
| DB metadata (R-17) | `src-tauri/src/db/info.rs:60,64,94,98`, `src-tauri/src/db/import.rs:86–87` and the legacy conversion (`src-tauri/src/db/legacy.rs:124–128`) use bare literals. Supported. |
| NAG tables (T-14/P-10/P-11) | `src/domain/tree/annotation.ts:3,38` and `src/presentation/annotation.ts:15,44–53` confirm two exhaustive tables and one nonexhaustive map. Display info derives its NAGs from the shared canonical table; the import map is still type-checked for valid annotation values. |
| Annotation dedup (P-12) | `src/state/store/tree.ts:798` dedups; `src/domain/pgn/parser.ts:137–141` appends and sorts. Supported. |

## B. Tolerant readers hide violations from strict readers — PARTIAL

`src/domain/tree/tree.ts:38–45` clamps an overlarge index but misses negative, fractional or sparse indices (T-1/T-10). `src/state/store/tree.ts:246–251,644–646` can throw for stale `position`; `:669–677` verifies deletion identity. `src/utils/chess.ts:304` can throw on a caller-supplied export path (P-17), but its empty-path/leaf handling (`:265–267,303–326`) means not every stale path throws and this is not necessarily the store's `position`. `src/utils/clock.ts:102,107` is on the tolerant side (C-6); T-13's root fallback and `src-tauri/src/db/schema.rs:105–111` swallowing DB errors (R-18) support masking by analogy.

## C. Termination and liveness by convention — PARTIAL

T-2's loop can hang on a miss, but its normal UI caller checks the mainline counts; see `src/state/store/tree.ts:184–206` and `src/components/panels/analysis/ReportPanel.tsx:125–151`. C-34's promise cycle is possible given identical ancestor/descendant *full* FENs (`src/utils/repertoire.ts:73–96,133–159`); normal legal replay's fullmove progression rules out the suggested exact-FEN ancestor shuffle, though unchecked persisted trees can violate that. R-27/R-28 support waiting on a silent UCI engine (`src-tauri/src/engine/process.rs:92–121,154–163` and `src-tauri/src/chess/analysis.rs:107–112,146–175`); `Infinite` can hang at the command boundary but is not exposed by the normal report selector (`src/components/panels/analysis/ReportModal.tsx:18,136–155`). S-22 supports a locked conversion UI after reload (`src/state/atoms/databases.ts:33–42`, `src/components/databases/DatabasesPage.tsx:83–99`); U-30's uncancelled read is a **stale update race**, not a termination failure (`src/hooks/useProgress.ts:7–24`), though mismatched IDs can make progress appear stuck.

## D. Units, parity, ordering — PARTIAL

C-4/T-6 and C-5/R-9 support the ms/seconds and mover/parent contracts (`src/domain/tree/tree.ts:71`, `src/utils/clock.ts:100–107`, `src-tauri/src/game/controller.rs:162–189`). T-5/T-23, C-26, R-20 and U-41 support plain numeric rules: root parity/fullmove, sorted dates (`src/components/home/PersonalCardPanels/ratings/ratingData.ts:47–58` and `src/utils/ratingRange.ts:13,22–24`), `(page − 1)` (`src-tauri/src/db/filters.rs:253–257`), and the width-3000 sentinel (`src/application/databases/databaseQueries.ts:14–17`). U-20 and C-9 cover NaN (`src/utils/misc.ts:38–44`, `src/utils/clock.ts:11–13,136–140`); C-21 is chiefly a nonnegative-ms precondition (`src/utils/format.ts:57–66`), and U-58's `initial` is in seconds on both consumer branches, with the ms→s boundary in `src/application/game/startGame.ts:133–138`.

## E. Ownership and aliasing blindness — PARTIAL

T-17 and C-13 are genuine mutation of caller-supplied references (`src/state/store/tree.ts:731–733`, `src/utils/chessops.ts:63–79`); S-5 applies to the `firstTab` object in the default **tabs array**, while `activeTabAtom` takes only its string ID (`src/state/atoms/tabs.ts:7–26`, `src/components/tabs/NewTabHome.tsx:183–203`). U-36's reused object is real but local, and production calls decode one pair at a time (`src/adapters/network-imports/tcn.ts:6–36`, `chessComGame.ts:46–62`). U-50/S-33 describe real ordering dependence (`src/utils/tabs.ts:75–80`, `src/components/common/TreeStateContext.tsx:16`); R-13 describes deliberate shared lifetime via a cloned `Arc` (`src-tauri/src/db/search.rs:102,118–121`), not an implicit in-place mutation or a missing clone.

## F. Assertions instead of checks — PARTIAL

T-19, P-27, U-16, U-33 and U-38 point at real unchecked value usage (`src/components/puzzles/PuzzleSolutionControls.tsx:55`, `src/adapters/network-imports/tcn.ts:21–27`, `src/components/puzzles/usePuzzlesSession.ts:204`, `src/utils/lichess/api.tsx:155–159`), with U-38 principally a rehydration issue. R-52's opening panic and R-53's TSV initialization `expect`s are real (`src-tauri/src/opening.rs:57–61,139–143`); R-53's cited line 111 is outside initialization, and there is no evidence for ranking R-52 “most reachable.” R-55's handler `unwrap`s (`src-tauri/src/oauth.rs:112,115`) fit; the ignored serve result (`:125–127`) is a separate case of swallowed errors.

All three named redundant assertions/checks resolve: `src-tauri/src/chess/analysis.rs:163` follows the two equality checks, `src-tauri/src/db/pool.rs:171` follows `Some` initialization, and `src-tauri/src/vision.rs:39` follows a successful assignment under the lock. The alleged dead `getNodeAtPath` guards and clock `?.` (T-10/C-6) are not generally dead; see B.

## G. Rehydration trust — PARTIAL

The unvalidated shapes are real: trees (`src/adapters/session/treeSessionStorage.ts:39–45`, S-31/P-9), puzzles (`src/components/puzzles/usePuzzlesSession.ts:160–163`, U-38), recent files (`src/adapters/session/recentFiles.ts:6`, U-54), keymaps (`src/state/keybinds.ts:64–77`, S-24), accounts (`src/state/atoms/accounts.ts:4`, S-27), and database view (`src/state/store/database.ts:196–199`, S-20). Keymaps do merge missing defaults.

`tabSessionStore.load` ignores `version` (`src/adapters/session/tabSessionStore.ts:6–8`), but Zustand persist hydration reads and compares numeric versions (`node_modules/zustand/middleware.js:398–413`); S-32 does not support “never read.” Engine schemas generate IDs for missing local IDs, but successful transforms are written back by `createAsyncZodStorage` (`src/utils/engines.ts:36,54`, `src/state/atoms/engines.ts:75–81`, `src/state/utils.ts:56–61`), so fresh IDs on *every* load require writeback failure or an unchanged original being supplied again. S-23's validated examples are real (`src/state/atoms/tabs.ts:19`, `engines.ts:79`, `directories.ts:8`, `databasePanel.ts:24,33`).

## H. Stringly-typed protocols — SUPPORTED

S-15/C-12, U-30 and U-51 share key/id formats across callers (A; `src/hooks/useProgress.ts:8,17`, `src/components/panels/analysis/ReportPanel.tsx:35,58`); S-34/S-26 show template keys for persisted puzzles and decks (`src/components/puzzles/usePuzzlesSession.ts:161`, `src/state/atoms/practice.ts:31`). U-3 still matches text in `src/utils/db.ts:115–118` with no live `SearchStopped` producer in `src-tauri/src/error.rs`; R-59 serializes `Display` there (`:187–194`). R-21's odd wire name is real (`src-tauri/src/db/models.rs:120–121`), although the generated TS union does encode it; R-17 is the literal DB metadata pattern in A.

## I. Tolerated partial failure — SUPPORTED

U-2's `allSettled` drops puzzle DB failures *after* `unwrap` logs/toasts (`src/utils/puzzles.ts:22–34`, `src/utils/unwrap.tsx:7–17`). U-32/U-45 filter rejected explorer/catalog tasks without surfacing them (`src/utils/lichess/api.tsx:84–101`, `src/application/databases/databaseCatalog.ts:12–23`), while U-47 discards write promises (`src/adapters/tauri/accountDownloads.ts:13–23`), leaving failures unobserved by the caller. P-2/P-7/P-21 match skipped unparsed move tokens, metadata lost at discarded variation roots, and SAN-gated glyph export (`src/domain/pgn/parser.ts:120–150`, `src/utils/chess.ts:70–83`). U-56's nonmatching links deliberately no-op, and U-55's dismissed notification drops the failure update, though the error is still logged (`src/application/feedback/importDeepLink.ts:39–48,65–74`, `src/adapters/feedback/mantineFeedback.tsx:199–225`).

## What enforcement looks like when it exists — PARTIAL

- **Type-level totality:** Confirmed at `src/presentation/annotation.ts:15`, `src/adapters/session/tabSchema.ts:47–53`, `src/adapters/tauri/pgnLexer.ts:6–20` (P-25), `src/utils/score.ts:18–23` (C-19), and `src/domain/chess/position.ts:6–17` (C-39). These guarantees apply to typed values and declared variants.
- **Storage:** `src/state/utils.ts:16–33` confirms sync reset/writeback. The async helper resets and writes back schema failures, but its catch for parse/read exceptions only warns and returns the default (`:48–68`, S-23).
- **Drop guards:** `src-tauri/src/db/pool.rs:184–206` confirms invalidation at creation and drop. The eight mutation sites listed under R-13 use the guard; compaction directly removes caches (`src-tauri/src/db/maintenance.rs:55–56`).
- **Publication and pure transforms:** R-26's temp build/persist/read-only source holds (`src-tauri/src/db/legacy.rs:36,185–209`). `src/application/tabs/placeTab.ts:4–6` (S-7) and `src/application/recent-files/recordRecentFile.ts:3–12` (S-35) are pure updates, not atomic I/O. The recent-file updater removes duplicates of the incoming path and caps output; it neither sorts timestamps nor repairs pre-existing duplicates for unrelated paths.
- **Exact-FEN search:** The dedicated position-search path normalizes twice and rejects non-exact input in Rust (`src/application/databases/databaseQueries.ts:72–79`, `src/adapters/tauri/databases.ts:164`, `src-tauri/src/db/search.rs:92–94`, U-42). The general game-query normalizer at `databaseQueries.ts:20–23` also accepts `scoutfish`; it is not that dedicated search path.
- **Loud boundaries:** `src/state/atoms/tabScoped.ts:11,17` and `src/utils/chessops.ts:25` throw as stated (S-8/C-11). `src/adapters/tauri/commandResult.ts:5–8` throws typed command failures; `src/utils/unwrap.tsx:12–17` separately throws a plain `Error`, and `src/components/boards/useStartGame.ts:93–98` shows user feedback only for the typed case (U-1/U-6).

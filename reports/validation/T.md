# Validation — §1 Tree state

- **Scope:** T-1–T-23, tree contrast list, and dead-code notes at `0edb953d` · **Date:** 2026-12-08
- **Entries:** 23, ordered with no gaps or duplicate IDs · **Verdicts:** 7 CONFIRMED / 14 REVISED / 2 REFUTED / 0 DOUBTFUL
- **Method:** Checked cited source ranges, relevant call paths, and test assertions; spot-checked chessops SAN and Immer behavior against the installed versions.

## Notable findings

- **T-1/T-10:** `getNodeAtPath` clamps an overlarge index but can return `undefined` on a terminal negative, fractional or sparse index. Its `TreeNode` return type overpromises; some apparent dead guards matter.
- **T-2:** The scan initially follows the current variation's zero-child suffix before wrapping to the mainline. The live caller's count guard works for ordinary integer parity, but a malformed `halfMoves` can count as Black without ever matching the scan.
- **T-17:** Promotion really mutates the caller's `movePath`; `setStart` can save that same array. The app disables Immer auto-freezing, so the shared path can change in place.
- **T-20:** The real Rust report producer can return an empty `best`; a later nonempty step can throw reading that earlier step's `.score`.
- **T-22:** chessops SAN generation is not a legality check. From the initial board, illegal `e2e5` yields `"e5"` and bypasses the store's `san === "--"` check.
- **T-23:** Starting from FEN fullmove 3 through the store exports the first White move as `1.` instead of `3.`; the PGN importer retains the correct offset.

## Entries

### T-1 — REVISED

`src/state/store/tree.ts:246–251,300–301,590,644–646` verifies the raw accesses and assignments; a stale PGN `Start` (`src/domain/pgn/parser.ts:69,174`) or a reset followed by `goToStart` can reach those readers via normal navigation or move entry. Deletion _partially_ maintains paths (`tree.ts:679–719`), and the clamping reader is limited as in T-10; `src/utils/clock.ts:102,107` is a tolerant reader (C-6), not a crash site on an overlarge index. `.agent/findings.md:81–92` resolves (actual heading “Tree store (2026-12-03)”); it documents wrong-child deletion and reindexing, not all strict-reader crashes.

### T-2 — REVISED

`src/state/store/tree.ts:184–206` first tries the zero-child suffix beneath the current position, then wraps and cycles on the mainline (including root); a match on the initial suffix can also terminate it. The sole production caller's `w > 0` / `b > 0` guards (`src/components/panels/analysis/ReportPanel.tsx:125–151`) preclude an ordinary variation-only miss, but `src/utils/chess.ts:439–445` counts _every_ non-odd value as Black whereas the scan requires `% 2 === 0`; malformed rehydrated parity can defeat that guard. The two tests at `src/utils/tests/store.test.ts:641–664` assert exact destinations, including wraparound and skipping a wrong-colour match, with no miss case; `src/utils/treeReducer.ts:51–59` counts the mainline.

### T-3 — REVISED

`src/state/store/tree.ts:594–616,861–870,901` has actual pre-insertion checks (SAN vs normal-move geometry), but `src/domain/pgn/parser.ts:135,152–159` accepts duplicate sibling alternatives such as `1. e4 (1. e4)`, producing duplicate **branches**, not two occurrences in one linear variation. `src/utils/repertoire.ts:134` and `src/components/panels/practice/MovesView/movesHelpers.ts:35` select the first sibling with that SAN (C-3); line 111 binds database metadata by SAN. Drop SAN includes role and destination; the clear drop-specific omission is the geometry check's `isNormal` filter, with no variant path shown for that example.

### T-4 — CONFIRMED

Tree writers derive the child FEN and advance ply; `src/state/store/tree.ts:362,571–609,785,856,875–898` and `src/domain/pgn/parser.ts:142–159` show production readers and writers, while `src/domain/tree/tree.ts:12–23` seeds the root. A rehydrated, parseable but inconsistent child FEN can drive the wrong board/position even though the path resolves; `src/utils/treeReducer.ts:66` also uses both fields, in a test-only helper.

### T-5 — CONFIRMED

`src/state/store/tree.ts:199,609,842,879,895`, `src/utils/chess.ts:63–64,159–160,441–448`, `src/components/files/opening.ts:36–39`, `src/utils/repertoire.ts:108,191,239`, and the cited practice consumers use the stated parity or its side-to-move complement. The root fallback (`src/domain/tree/tree.ts:7,19`, C-39) and the separate FEN-turn readers (`src/utils/clock.ts:100`, `src/components/common/EvalChart.tsx:115`) leave parity agreement unchecked (C-1).

### T-6 — CONFIRMED

`src/components/boards/Board.tsx:583–586` supplies live ms, `src/domain/tree/tree.ts:71` divides by 1000, and `src/components/boards/Clock.tsx:31` reads the node value; PGN import/export use seconds (`src/domain/pgn/parser.ts:107–108`, `src/utils/chess.ts:102–107`, P-24/C-4). `src/utils/tests/store.test.ts:869–873` directly asserts `180000 → 180` despite its “centiseconds” title; `src/components/boards/useStartGame.test.tsx:86–96` is a live-time fixture, not the conversion test.

### T-7 — CONFIRMED

Readers follow index 0 (`src/utils/treeReducer.ts:40–49`, `src/state/store/tree.ts:208–218,232–240,767–772`, `src/application/tree/nextPosition.ts:22`, `src/utils/chess.ts:142–150,284–285,304,437–438`, `src/utils/repertoire.ts:159`, `src/utils/clock.ts:20–21`). Store insertion and promotion construct that ordering (`tree.ts:612–616,731`); a differently ordered tree changes what is treated as mainline without detection (C-2/P-20). Contrary to C-2's test note, `src/utils/tests/store.test.ts:854–859` directly pins store insertion order.

### T-8 — REVISED

`src/state/store/tree.ts:123–130,300,446–452,484–494,696–719` confirms the stale-start exposure and deletion bookkeeping; `setHeaders` uses the incoming `start`, which survives if the caller spreads the old headers (e.g. `src/components/panels/info/FenSearch.tsx:30–34`). A reset creates a childless root, so a stale ordinary path initially resolves to **root**; after moves are rebuilt it can point at an earlier or different node, and can immediately crash strict readers (T-1). `src/components/panels/practice/papers.tsx:27,54,109` and `src/utils/repertoire.ts:166–167,180,224` show the UI/coverage paths (C-32; C-6 is downstream through `position`).

### T-9 — REVISED

`src/state/store/tree.ts:360,382,389,396,456,477,512,522,535–544,783–786` confirms false positives from no-op mutations, including a rejected deletion; `src/components/tabs/BoardsPage.tsx:63–68` can prompt on that flag. The meaningful contract is _unsaved_ edits, not whether content ever changed (`tree.ts:116–120` clears it on save); session persistence is driven by store `set`, not by a `dirty` check.

### T-10 — REFUTED

`src/domain/tree/tree.ts:38–45` checks only `index >= children.length`, not negative/fractional indices or holes: a terminal `[-1]` returns `undefined`, and `[-1,0]` can throw on the next iteration. Unvalidated paths are admitted by navigation/import (T-1); guards at `src/state/store/tree.ts:330,458,514,539,671` and `src/utils/clock.ts:102,107` are live on some malformed inputs, while unguarded readers at `tree.ts:246–251,361–362` remain exposed. The type promises a node; it does not enforce that promise at runtime.

### T-11 — REVISED

`src/domain/tree/tree.ts:13,26` trims only the root FEN; `src/state/store/tree.ts:123–128` can also diverge by changing only the root, and `:489–491` rebuilds on mismatching truthy header FEN (e.g. a later metadata edit spreading the old headers). Normal export emits the FEN from `root.fen` (`src/utils/chess.ts:206–241,270–275`), so the claimed header-versus-board export mismatch does not ordinarily occur.

### T-12 — CONFIRMED

`src/application/tree/nextPosition.ts:20–27` selects an index by depth, guards the selected child, and never compares prefixes. `src/components/panels/practice/PracticePanel.tsx:142–144` initially aligns the paths, but `src/state/store/tree.ts:104–105,300–307` leaves them independent; branch navigation followed by Next can take the same index on a different branch, or stall on a missing child.

### T-13 — CONFIRMED

`src/utils/treeReducer.ts:19–38` compares exact FENs in DFS order and returns `[]` for both a root hit and a miss. `src/components/panels/practice/PracticePanel.tsx:142–143,364` and `src/components/panels/practice/PracticeModals.tsx:105,157` consume that path without distinguishing the cases, so a stale deck FEN can resolve to root.

### T-14 — REVISED

`src/domain/tree/annotation.ts:3–66` shows the listed aliases and missing `$0`; `NAG_INFO` is type-checked for **valid values**, but not exhaustive or cross-checked, and `src/presentation/annotation.ts:15,44–53` derives export NAGs from `ANNOTATION_NAGS` rather than maintaining a third independent mapping. `src/domain/pgn/parser.ts:137–141` and `src/utils/chess.ts:74–83` confirm `$23 → ⨀ → $22`; the actual minimum test (`src/domain/tree/tests/annotation.test.ts:43–50`) iterates values present in the map and cannot detect a missing symbol (P-10/P-11).

### T-15 — REVISED

`src/state/store/tree.ts:459–469,798,816–818` sorts on addition and dedups in analysis; `setAnnotation` does not globally dedup, and toggle removal retains existing order. `src/domain/pgn/parser.ts:137–141` sorts but retains duplicate NAGs, and `src/utils/chess.ts:74–83` emits them (P-9/P-12/P-13 checks agree); unsorted or duplicate input alone does not break the group filter, which checks every element by group.

### T-16 — REVISED

`src/state/store/tree.ts:736–754` preserves uniqueness by construction from clean input; with duplicates it removes only the first matching endpoints, independent of brush. Duplicates are reachable through PGN comments (`src/domain/pgn/parser.ts:98–105`) and representable by `src/domain/tree/types.ts:60–82`; the reproducible failure is a residual shape after toggling, irrespective of how overlapping shapes are drawn.

### T-17 — CONFIRMED

`src/state/store/tree.ts:393–403,446–452,722–734` assigns and mutates the external array; `src/components/common/CompleteMoveCell.tsx:93,100,107` supplies it directly for both operations. App startup explicitly disables Immer auto-freezing (`src/index.tsx:60`), so a previously shared start path can mutate along with the component's array.

### T-18 — REVISED

`src/domain/tree/tree.ts:12–23,47–72` constructs the pairing (CONSTRUCTION); `src/domain/tree/types.ts:94–95` allows mismatches, and `src/application/tree/nextPosition.ts:23–24` guards them locally. Malformed persisted children may stall Next; export tests only SAN (`src/utils/chess.ts:70–83`), so missing SAN suppresses movetext while missing `move` alone need not damage export (`src/state/store/tree.ts:594,862–863` checks the two fields independently).

### T-19 — REVISED

The two `parseUci(...)!` call sites are real (`src/components/panels/analysis/TablebaseInfo.tsx:73`, `src/components/puzzles/PuzzleSolutionControls.tsx:55`); malformed external puzzle/tablebase data can pass `undefined` to `makeMove`, which hands it to chessops (`src/state/store/tree.ts:325–345,573`). `src/components/panels/practice/PracticePanel.tsx:364` asserts a **FEN**, not UCI; if it were missing, `findFen` would normally return the root fallback (T-13).

### T-20 — REVISED

`src/state/store/tree.ts:767–786,811–812,834–840` trusts positional pairing and blindly reads earlier `best[0]`; the Rust producer pushes a default record when no complete batch arrives (`src-tauri/src/chess/analysis.rs:144–175`), and `src/components/panels/analysis/ReportModal.tsx:98–102` forwards it. A later nonempty step can throw after an empty one; mere truncation leaves a suffix unannotated, and extra steps are ignored, so wrong-node annotation requires actual misalignment (e.g. mainline edits while analysis is pending).

### T-21 — REVISED

`src/state/store/tree.ts:567–568,594–626` uses identity to select in-place push versus path replacement, not to choose the insertion parent. Copying an otherwise identical path preserves ordinary child selection and existing-child navigation; the actual divergence is when inserting a **new** `mainline: true` child before existing siblings, where the copied-path branch selects the last sibling instead of freshly prepended index 0.

### T-22 — REFUTED

Installed chessops `src/san.ts:7–16,55–61,80` uses `"--"` for a missing origin piece and can append a suffix after play; it does not signal illegality generally. From the initial position, `e2e5` is illegal yet `makeSan` returns `"e5"`; `src/state/store/tree.ts:573–575` silently filters the exact sentinel only, so the identical broad “guarded legality” assertion in the PGN contrast is also incorrect. The “ignores illegal moves” test (`src/utils/tests/store.test.ts:848–852`) only tries an empty-origin move (`d5d4`).

### T-23 — REVISED

`src/domain/pgn/parser.ts:85–86` derives the root offset unless recursion supplies an override; `src/domain/tree/tree.ts:19` retains only parity, and `src/state/store/tree.ts:127,490` uses that root (including through FEN entry in `FenSearch.tsx:24–34`). For an otherwise valid starting FEN with fullmove `3`, `e4` exports as `1. e4`, with the FEN still at fullmove `3`; correct is **`3. e4`**, not `2. e4` (`src/utils/chess.ts:63–74,270–275`). The opening/castling/stat references are parity-only (T-5) and do not break from dropping an even offset.

## Contrast and dead-code notes

- **Delete guard:** `src/state/store/tree.ts:669–677` checks child identity before splice; `src/state/tests/deleteMove.test.ts` asserts refusals for root and stale paths. This checks the selected child, rather than normalizing all path inputs.
- **Table completeness:** `src/presentation/annotation.ts:15` and `src/domain/tree/annotation.ts:38` require complete `Record` literals; no type proves consistency with the import map.
- **Basic glyphs:** `src/domain/tree/annotation.ts:84–88` guards membership by runtime `.includes`; the explicit type-predicate union and literal list are spelled separately, so TS does not prove they agree.
- **Shapes/Next:** `src/state/store/tree.ts:538–542` gates dirty on actually clearing shapes; `src/application/tree/nextPosition.ts:23–24` refuses a missing or incomplete child, but trusts that the path resolves to a node.
- **`getTreeStructureHash`:** `src/utils/treeReducer.ts:61–72` has test-only references (`src/utils/tests/treeReducer.test.ts:102–126`).
- **`TreeNode.depth`:** only production non-default assignment found is PGN import (`src/domain/pgn/parser.ts:93`); constructors initialize it to `null` (`src/domain/tree/tree.ts:18,66`). PGN export reads it (`src/utils/chess.ts:97–99`); tree-store score and analysis edits don't update it.

**Headline impact:** The 23 catalog IDs remain countable as written, but T-10 and T-22 cannot count as valid distinct invariants as stated. Neither can simply be moved to GUARDED; if both IDs were removed without replacement, the catalog would lose two. The PGN contrast's broad legality claim cannot count as guarded; its exact sentinel filter is a narrower guard.

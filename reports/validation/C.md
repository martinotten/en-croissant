# Validation — §2 Chess & score domain (C-1–C-39)

**2026-12-08 · `master` @ `0edb953d` · 39 entries · 10 confirmed / 28 revised / 1 refuted / 0 doubtful.** IDs are consecutive, with no gaps or duplicates.

Method: Read the cited source and assertions at HEAD, checked caller reachability and cross-references, and used focused chessops/parser probes for disputed behavior.

## Notable findings

- **C-34:** The coverage await cycle is real if a search traverses a repeated-FEN leaf. Ordinary repetitions change the fullmove field; an imported knight shuffle at chessops' `150 9999` counter caps does produce an exact repeat. A sufficiently matching reference DB is still required.
- **C-13:** Forced en passant filters by destination alone. With white `Pe5/Nf5` and black `Pd5`, it lets both `exd6 e.p.` and `Nd6` through; with only a pinned en passant pawn, it can leave no destinations.
- **C-16:** The no-overlap invariant is false: from the initial position both chessops parsers accept `e2e4`, producing the same move. The existing test labeled as fallback does not exercise fallback in that position.
- **C-1/C-2:** A malformed leading PGN variation can put the variation at child index 0 and give its first move parity inconsistent with its valid FEN. Both defects were reproduced through `innerParsePgn`.
- **Contrast:** Clock guards do not rule out NaN progress (`Infinity / Infinity` is reachable through a sufficiently long numeric PGN time control). Coverage abort checks cannot interrupt a pending DB query; the cited test checks only pre-abort.

## Entries

### C-1 — REVISED

T-5 is the same parity rule, with mover and side-to-move interpreted oppositely: the cited repertoire/practice readers use parity, while `clock.ts:100` and `EvalChart.tsx:115` use the parsed turn. A bad root FEN falls back to 0, but `FenSearch.tsx:24–35` blocks syntactically invalid FENs before `setHeaders`; a syntactically valid but illegal black-to-move setup still reaches that fallback and ordinary play then stops at `tree.ts:571–572`. On a real move node, a malformed leading variation `(1. d4) 1. e4` yields `d4` with `halfMoves: 0` and Black to move (`parser.ts:120,135,157`), causing wrong-side repertoire handling and potentially wrong labels/attribution, rather than all readers failing together.

### C-2 — REVISED

T-7 and both additional readers match (`repertoire.ts:159`, `clock.ts:20–21`); valid PGN order and store promotion/prepend maintain index 0, but a malformed leading variation is appended first by `parser.ts:135`. Writer ordering is directly pinned by `src/utils/tests/store.test.ts:589–611,854–860` and `src/domain/pgn/tests/parser.test.ts:242–247`; the cited reader fixtures use just one root child, so they exercise delegation/clock reference without distinguishing sibling order.

### C-3 — REVISED

This is the SAN slice of T-3; the first-match coverage and navigation readers are exactly as cited. `parser.ts:143–152` appends every _accepted_ move without deduplication (it skips unresolvable tokens); repeated sibling moves such as `1. e4 (1. e4 e5)` really do create two `e4` nodes and hide the second subtree from the DB row's `childIndex`.

### C-4 — CONFIRMED

The cited PGN producer and tree writer store seconds; live times, the default control, and parsed TC base/increment use ms, with the clock reader converting the base/live values to seconds. The cited clock tests pin node creation, denominator and live conversion, and `src/components/boards/gameMoves.test.ts:22` pins backend `60_000` → stored `60`; the increment unit is verified in source, not isolated by those tests. T-6 and P-24 are the same storage/import/export unit contract.

### C-5 — REVISED

`clock.ts:100–114` uses current/parent annotations for the mover/opponent at a non-root position, with initial-time fallback and live overrides afterwards; the deep-parent and first-move tests exercise this. A reversal can misattribute or hide one or both values, depending on which are present; the live writers store a pre-move sample (R-9, `controller.rs:162–188`), which need not equal the true post-charge/post-increment time.

### C-6 — REVISED

T-1 applies, and the deletion helper reindexes a previously valid path; `goToStart` and `goToMove` accept paths without a bounds check. T-10 must be narrowed: `getNodeAtPath` clamps an index at or beyond the child count, but a negative/fractional index can return `undefined` if last or throw if another step follows (`src/domain/tree/tree.ts:38–45`); therefore the optional chaining is redundant for valid paths and upper-bound staleness only.

### C-7 — CONFIRMED

`clock.ts:115–125` limits fallback to depth 0/1, only with a parsed shared TC and only for `undefined`. The cited tests pin depth 2 suppression, depth 1 fallback, and retention of an explicit zero; `clock.test.ts:256–268` also exercises depth 0.

### C-8 — REVISED

`clock.ts:20–23` and `clock.test.ts:181–192` confirm the C-2-dependent reference and a progress ratio greater than 1; an absent/falsy first-child annotation gives 0 rather than using another branch. `Clock.tsx:61–71` passes the ratio through as a percentage; Mantine sets the CSS width and `aria-valuenow` directly, so any visual clipping is not numeric clamping.

### C-9 — CONFIRMED

`clock.ts:11–13,126–140` and `clock.test.ts:7–13` directly exercise live `NaN` surviving into `value` while progress is 0; `Clock.tsx:59,76–92` would display `NaN:NaN`. The cited paths demonstrate handling of supplied NaN, rather than a normal live backend producer of NaN.

### C-10 — CONFIRMED

`parseTimeControl("-")[0]` is `undefined` despite the unchecked array-index type; `clock.ts:14–18,89–97` falls back for progress, and `clock.test.ts:15–22` drives exactly that case. `tsconfig.json:8` enables strictness without `noUncheckedIndexedAccess`.

### C-11 — REVISED

`swapMove` loudly rejects malformed syntax at `chessops.ts:25`; the cited engine atom callers supply a serialized position or `INITIAL_FEN`, and `FenInput.tsx:41–58,120–124` verifies syntax before mounting the caller. A throw is the direct-call behavior; no normal React path that feeds garbage to these calls was found.

### C-12 — REVISED

Both lookup shapes and priority match S-15; the local-event and promise writers use `${searchingFen}:${searchingMoves.join(",")}` (`EvalListener.tsx:158,230`), with threat mode setting `searchingFen = swapMove(finalFen || INITIAL_FEN)` and using no moves (`:58–73`). The event-handler literal at `:162` is a deletion, and key drift drops affected lines, not necessarily every line because the other key remains a fallback; `src/state/tests/engineAnalysis.test.ts:120–169` pins reader behavior using seeded maps.

### C-13 — REVISED

Caller freshness, preference gating, mutation and the analogous ownership issue in T-17 all check out. `chessops.ts:64–76` retains every move **to** the en passant square, including a non-pawn move, and can clear all destinations when the EP pawn is pinned and there are no other moves to that square; both cases are possible through `Board.tsx:111–117` with a parsed setup.

### C-14 — REVISED

`chessops.ts:138–163` returns the lowest same-color rook on the requested side of the king's rank, ignoring actual castling rights; even a legal position can have an extra rook on that side. The editor can therefore toggle the wrong rook or discard the intended right (`FenInput.tsx:66–97`); the cited FRC/side tests exercise their claims, but the missing-king branch is pinned by `chessops.test.ts:76–81`, not `chessopsUtils.test.ts:213–215`, which has a White king and no rook.

### C-15 — REVISED

The invariant is fixed square orientation and White's increasing-rank pawn direction, not that White pieces remain on ranks 1–2; `chessops.ts:114–121` and dependency `squareSet.ts:120–125` verify the five-rank, no-wrap test. The material exclusions are runtime guards for king alone or king plus **at most one** pawn; the cited tests exercise both colors and the king-plus-one versus larger-material distinction, with king plus eight serving as an above-boundary fixture.

### C-16 — REFUTED

`parseSanOrUci` does try SAN first, but the installed `chessops/src/san.ts:82–95,121–145` accepts pawn coordinates: both parsers return `e2→e4` for `e2e4` from the starting position. `chessopsUtils.test.ts:193–195` therefore does not pin fallback as named; `chessops.test.ts:46–57` uses a blocked position and does exercise the UCI-only branch, which accepts coordinates without checking legality.

### C-17 — REVISED

The White-relative convention and mover selection are supported by the cited callers and the black-score test; R-38 covers Rust cp/mate/WDL, DTZ actually comes from the TS ChessDB conversion (`src/utils/chessdb/api.ts:69–89,120–125`), and R-37 concerns a separate internal mover-relative heuristic. Wrong color reverses score deltas and can erase a blunder or CPL; it does not mechanically turn `??` into `!!`, which needs separate PV/order and sacrifice gates.

### C-18 — CONFIRMED

`score.ts:98–117`, `tree.ts:826–852` and Rust `chess/analysis.rs:149–163` verify the move/PV contract and sequential MultiPV writer; a misaligned payload would compare the wrong position (T-20, C-2). `score.test.ts:139–145` uses one PV and a sacrifice, directly exercising the minimum-length guard, while `getTrendAnnotation` separately assumes earlier steps' `best[0]` exists.

### C-19 — REVISED

The clamps/floor work for numeric non-NaN input, the union match is exhaustive, and the zero-mate and constant assertions directly pin those values. `score.test.ts:40–45` exercises equal/worse scores, not an improving move; `chess.ts:427,449–452` uses the constant only if the root score is absent and a scored descendant is found, affecting the first scored move, with a possible accuracy-clamp saturation.

### C-20 — REVISED

For a nonzero vector and integer target the exact safe condition is `0 <= targetSum - sum(floor(inputs)) <= inputs.length`; summing to target is sufficient but not necessary, and the all-zero shortcut is separate. Both cited misuse examples fail at the helper as described; the sole app call receives normalized or all-zero distributions (`MoveRow.tsx:28`, `movesHelpers.ts:34–47,65–75`), so no ordinary call passes those examples, and the tests pin valid shapes only.

### C-21 — REVISED

The cited formatting and the `"-2.-5s"` example are correct; the tests pin the normal non-negative domain. `PuzzleStats.tsx:91` only forwards the value; `usePuzzlesSession.ts:137–149` computes it from wall time without clamping, so a backward system clock adjustment can make it negative.

### C-22 — REVISED

`getGamePhases` returns zero-based board indices; `EvalChart.tsx:98–103,147–159` treats those as indices into chart data, where index 0 is the first non-root move (not ply 0). A dropped invalid board shifts a later phase label if valid data follows; generated legal lines preserve alignment, and a bad last node alone cannot shift a later label, while unvalidated restored trees can contain a bad intermediate node (`treeSessionStorage.ts:39–44`).

### C-23 — REVISED

`phase.ts:83–93` guarantees that any non-null endgame index is at or after the middlegame; the structural gate is real but redundant because `<= 6` implies the `<= 10` middlegame condition checked first. `phase.test.ts:183–191` exercises equality/ordering but would not catch removal of the explicit middlegame gate by itself.

### C-24 — REVISED

`phase.ts:44–68` generates anchor ranks 1–7 and `mixedness` is the actual in-app caller; `phase.test.ts:76–80` deliberately exercises rank 0 directly. The h-file appears in right halves and rank 8 in upper halves of the 2×2 regions, not both in upper halves.

### C-25 — CONFIRMED

`phase.ts:11–17,84,90` matches the masks and thresholds; the cited tests exercise rank occupancy boundaries and exact 10/6/150 cutoffs. The 10-piece and mixedness fixtures do not accidentally trigger the competing middlegame predicates, and the 6-piece fixture pins endgame entry.

### C-26 — CONFIRMED

`collectRatingDates` sorts its only production input path into the range helpers (`ratingData.ts:47–58`, `RatingsPanel.tsx:44–54`). `ratingRange.test.ts:16–20` really pins first/last behavior with unsorted dates; hand-supplied unsorted input also invalidates the interval assumption in `:22–24`.

### C-27 — REVISED

The branch at `ratingRange.ts:9` enforces preset precedence, and `RatingsPanel.tsx:104–107` deliberately clears the preset when setting custom bounds; the latter is the UI convention. `ratingRange.test.ts:11–14` pins only custom-with-null, not conflicting preset-plus-custom precedence.

### C-28 — REVISED

An empty series or an empty window on sorted dates returns `null`, and the panel guards slider rendering; the infinity sentinels apply only to empty data on the all-time/fallback branch, not an active custom or dated preset. The cited tests pin empty/no-hit and end-of-day behavior; inverted bounds collapse to `null` on sorted dates, but `getRatingRangeIndices([10, 1], {start: 9, end: 2})` returns `{start: 0, end: 1}`.

### C-29 — CONFIRMED

`fideMatch.ts:14–17` trims input, follows ID-only for all-digit queries, and rejects nameless players on the name branch; the cited tests exercise numeric matches/misses, names containing digits, and nameless lookups.

### C-30 — REVISED

Normalization order, the accent distinction and the cited test for name-order mismatch hold. `PersonalCard.tsx:55–67` looks up database player names as supplied, and `lichess/api.tsx:282–304` takes the first name-search hit without enforcing either name's shape; same-order naming is a convention, not a maintained property of sessions/data sources.

### C-31 — REVISED

All normally completed exits populate the three maps under full keys, and missing keys really prune gap search at positive thresholds. `useRepertoireData.ts:64–88` retains old maps pending recomputation, and coverage visits only the user mainline and significant matching opponent replies, so even an in-subtree query can miss; `useRepertoireGaps.ts:25` receives positions above/outside the search subtree, with `RepertoireBody.tsx:58` explicitly showing a before-start prompt.

### C-32 — REVISED

T-8 is the same path validity requirement; deletion can maintain a valid prior path, while `setStart` only assigns it (`tree.ts:446–452,696–708`), and FEN resets can leave it stale. An out-of-range nonnegative index falls back to an ancestor and is still used as a coverage key; the raw PGN JSON at `parser.ts:69` can also supply negative/fractional indices, which can return `undefined` or throw instead of clamping.

### C-33 — REVISED

The caches are first-internal-writer for the coverage promise and latest computed writer for missing count, but coverage is explicitly **not** invariant by FEN across all nodes: internal nodes with the same FEN independently compute coverage, and only a leaf can borrow the cached value. `repertoire.test.ts:223–266` explicitly verifies `0.25` vs `0.075` for the two internal nodes, first-wins leaf coverage, and D2's later missing count of 20; C-1 aligns parity with FEN turn on well-formed trees but does not align subtrees.

### C-34 — REVISED

The circular await at `repertoire.ts:77–92,133–147,159` is real, but the example cannot reproduce it under normal FEN counters: fullmove increases after each Black move, and captures cannot restore the board. An import starting at the normal board with counters `150 9999` and `Nf3 Nf6 Ng1 Ng8` does give an exact root/leaf repeat (`chessops/src/chess.ts:352–361,432–437`, verified through `innerParsePgn`); the production run hangs if DB thresholds and selected replies cause it to traverse that leaf. T-2 is analogous termination dependence, with a different mechanism.

### C-35 — CONFIRMED

`db.ts:95,108–121` passes the result through, `src-tauri/src/db/search.rs:112–129,144–154` groups by UDF result and preserves `"*"`, and the [aix SQL test](https://github.com/franciscoBSalgueiro/aix/blob/39513424983d69f1ada4895d38ff4396f88475c7/test/sql/next_move_at_fen.test) exercises the terminal-position sentinel. The TS tests directly pin adding 3 ended + 2 continued, no-summary handling, and inclusive continuation frequency at threshold; the reducer would double-count if the sentinel ever meant all games.

### C-36 — REVISED

`repertoire.ts:101–118` and the cited tests pin full coverage/zero missing below threshold and evaluation at equality; positivity of `minGames` is supplied by the normal settings UI (`RepertoireMinGamesSetting.tsx:45–59`), not checked here. Replacing `<` with `<=` suppresses missing counts at **equality** (both branches give coverage 1 in the cited fixture), rather than making rarer positions into gaps.

### C-37 — REVISED

Both exclude the search root and use C-1 parity, but `findNextGap` returns the first qualifying path in child-first DFS and can report an opponent parent after traversing a non-gap child (`repertoire.ts:193–206`); only `findBiggestGap` requires no eligible traversed child for an opponent gap and ranks by missing count, shortest path, then first DFS encounter (`:241–269`). The cited tests cover root exclusion, biggest-gap tie-breaking and bounds; `repertoire.test.ts:681–703` specifically pins that traversed does not mean “has a gap.”

### C-38 — REVISED

`repertoire.ts:276–290` and `treeReducer.ts:19–28` verify the node counting and immutable-input dependency; proxy-memoize uses both input identity and tracked reads, so merely changing the outer object is not a substitute for immutable tree updates. `repertoire.test.ts:767–784` pins counts and same-object reuse, not invalidation across actual store updates, and `store.test.ts:643` mutates a fixture before installing it and changes annotations, which are irrelevant to these counts.

### C-39 — CONFIRMED

`position.ts:6–17` has an exclusive success/error tuple and runs syntax then setup validation; `position.test.ts:8–50` exercises success, malformed syntax, illegal setup, empty board and invalid turn. The cited consumers handle or assume position presence as described, and the default-tree fallback is the C-1/T-5 soft edge, also triggered by a syntactically valid but illegal setup.

## Contrast — guarded claims

| Claim                            | Verification                                                                                                                                                                                                                                                                |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `positionFromFen` tuple          | Confirmed; both validation stages and both tuple branches are exercised (C-39).                                                                                                                                                                                             |
| Zero/missing clock references    | Confirmed for zeros and missing values; refuted as a blanket NaN-progress guarantee. A shared TC string of 310 nines parses to `Infinity` and at root the initial-time fallback produces `Infinity / Infinity`; the cited tests pin ordinary zero and a NaN numerator only. |
| Rating index nullability         | Confirmed for empty input and empty/inverted windows **on sorted dates**, the production input (C-28).                                                                                                                                                                      |
| Castling square without a king   | Confirmed; `singleSquare` also rejects multiple same-color kings. `chessops.test.ts:76–81` is the genuine absent-king fixture; the cited utils tests cover rook filtering/absence instead.                                                                                  |
| Score clamps and `.exhaustive()` | Confirmed for non-NaN scores and for the declared discriminated union; `Math.min`/`Math.max` propagate NaN (C-19).                                                                                                                                                          |
| Phase ordering gate              | Confirmed; the phase tests exercise ordering but do not distinguish removal of the redundant gate (C-23).                                                                                                                                                                   |
| `swapMove` malformed input       | Confirmed; the throw is not unique, e.g. `parser.ts:85` also unwraps malformed FEN loudly.                                                                                                                                                                                  |
| Coverage aborts                  | Partial guard only: `repertoire.ts:41,50,68,74` check on entry/before and after DB work, so in-flight queries are not interrupted, and a cached-promise cycle does not settle. `repertoire.test.ts:279–296` proves pre-abort only, not prompt mid-flight cancellation.      |

**Headline impact:** The 39-ID inventory is intact, but C-16 should be removed if counting valid invariants (−1 catalogued, −1 unenforced, all else equal); its narrower SAN-first behavior is explicitly enforced. Do not count the blanket finite-progress or prompt-abort claims as guarded guarantees; their narrower guards remain real. The audit gives no ID-level reconciliation of the 21 guarded claims with mixed entries and unnumbered contrast bullets, so a revised global split cannot be inferred from this section alone.

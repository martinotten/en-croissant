# Invariant audit — conditions the code assumes but does not enforce

Audit of master (`0edb953d`, 2026-12-08). Question: **find all invariants that are not
explicitly enforced** — conditions that must hold for correctness, for a function's contract,
or for a data structure's meaning, but which no code verifies at runtime (no guard/throw/
assert/normalization) and the type system does not make unrepresentable.

**Result: 249 catalogued invariants** (pre-validation; reconciled in the next paragraph to
**248 valid / 226 unenforced / 22 guarded**) — T-1…T-23 (tree state), C-1…C-39 (chess/score),
P-1…P-29 (PGN/annotations/imports), R-1…R-60 (Rust backend), S-1…S-37 (state/tabs/session),
U-1…U-61 (utils/application/hooks). 21 are GUARDED (runtime- or type-enforced; listed per
section for contrast); the remaining 228 as catalogued are not explicitly enforced — kept by
construction, by convention, or pinned by tests only. TEST-PINNED counts as unenforced at
runtime but is noted because CI catches regressions.

**Validation pass (2026-12-08).** Six GPT-6.2-Sol reviewers re-checked every entry against the
source (per-entry verdicts: `reports/validation/{T,C,P,R,S,U}.md`, themes: `themes.md`):
**66 confirmed as written, 176 revised (sharpened), 7 refuted as stated, 0 doubtful** — the
structure holds; what failed were overstatements, not invented invariants. Refuted: T-10
(`getNodeAtPath` _is_ partial — negative/fractional/sparse indices yield `undefined`, so the
`!node` guards are not dead), T-22 (`"--"` signals a missing origin piece, not an illegal move —
illegal `e2e5` renders `"e5"` and passes the store's only legality-ish check), C-16 (SAN/UCI
no-overlap is false; chessops parses `e2e4` both ways — removed as a false invariant), R-13 (the
cache guard does not bracket every writer), S-33 (seeding is needed only for preloaded tabs),
U-23 (no SWR lifetime limit), U-59 (a leading tab renders as a code block). Reclassifications:
S-35 → unenforced (the recorder's guarantee is write-local), U-42/U-56 → guarded. Reconciled
split: **248 catalogued (244 distinct — C-1/C-2/C-3/P-16 restate T-5/T-7/T-3/T-23) — 226
unenforced (91%) — 22 guarded**; the 43 contrast bullets include overlaps and non-guards and are
not added to the 249. Headline findings survive with refinements: T-23's blast radius is
parity-safe (only the exported move number breaks), S-22 is a recoverable lockout, C-34 needs a
repeated-FEN leaf, R-52 has no current frontend caller.

**Phase 1 — the node-creation boundary (2026-12-09).** `createChildNode`
(`.agent/plans/ddd-aggregates-phase1-create-child-node.md`) closes T-3, T-4, T-18,
T-22 (narrowed) and T-23, and the write sides of T-5/T-7, at the boundary; T-6's
conversion note records the single site. Inline `*closed*` notes on each entry.
Remains: the variation attach at `parser.ts:136` (T-3/T-7 — merging a duplicate
variation is a separate decision) and the read sides of T-5/T-7 (phase 4/5). The
re-tally happens in phase 6.

**Phases 2–5 — the remaining boundaries (2026-12-09/10).** Phase 2 brands the
clock unit lattice (`src/domain/time/timeControl.ts` — C-4/T-6/P-24, plus the
NaN and lying-`[0]` guards, C-9/C-10). Phase 3 brackets every db write with
the invalidation guard (R-11…R-15) and makes `computeTreeCoverage` one
guarded transaction (C-31…C-34). Phase 4 gates per-tab access on selection
validity (S-1/S-2/S-14) and makes the session repository publish-takes-tree
with one version contract (S-30…S-33, U-50). Phase 5 versions engine replies
by generation (R-46/R-47), correlates analysis lines by search id
(R-30/R-36), unifies the FEN-turn readers (C-1 hazard 1 narrowed; T-5 stays
partial) and awaits
the download writes (U-47).

**Re-tally (phase 6, 2026-12-10).** Counting rule: an entry moves to guarded
when its invariant is enforced at a boundary or at type level; documentary
closures get their own sub-count; a partial closure stays unenforced until
every side and every writer closes; a restatement (C-1/C-2/C-3/P-16 of
T-5/T-7/T-3/T-23) follows its original. Of the 248 catalogued: **46 guarded**
(22 + 24 enforced closes: T-4, T-6, T-18, T-22, T-23 + P-16, C-4, C-9, C-10,
C-32, C-34, P-24, R-13, R-30, R-46, R-47, S-1, S-2, S-14, S-30, S-32, S-33,
U-47, U-50 — the last two with `createTab`'s statement-order exception noted
at U-50). **8 stated:** R-11, R-12, R-14, R-15, C-31, C-33, R-36, S-31.
**194 unenforced** (226 − 32). That includes the partials T-3 and T-7 (the
`parser.ts:136` attach), T-5 and C-1 (write side closed; the parity readers
are untouched and nothing checks parity against the FEN), U-53 (puzzles
half), the follow-on restatements C-2 and C-3, and the 5 documented stays
S-9, S-10, S-37, U-51, U-52. Deferred ledger: the `parser.ts:136` variation
attach; the parity-vs-FEN check (the T-5/C-1 dev-guard); the unparseable-FEN
root parity (C-1 hazard 2 / C-39, needs a total `positionFromFen`); trees
loaded from storage or `setState` bypass `createChildNode` (T-3/T-4/T-18
hold for trees built in-session); P-24's unbranded `elapsedTime`; S-31's
missing `migrate`; U-53's puzzles copy; S-34's puzzle-index alignment;
U-51's id-collision check; S-7/U-52's placeholder pile-up; `makeMove`'s
in-producer sound lift. The remaining CONVENTION/TEST-PINNED entries stay
with the audit's own categories.

## How to read this report

Each entry:

- **Invariant** — the assumed condition.
- _assumed at_ — where code breaks (or silently misbehaves) if it does not hold.
- _maintained at_ — the writer that keeps it, or "nowhere".
- _category_:
  - `GUARDED` — a runtime check makes violation impossible/loud (contrast list only).
  - `CONSTRUCTION` — only the writer keeps it; readers and other mutators assume it; nothing checks.
  - `CONVENTION` — nothing keeps or checks it; it holds only because of how the app is used; could silently break.
  - `TEST-PINNED` — no runtime check, but a test pins it (CI catches a regression).
- _breaks_ — the concrete failure mode on violation.

Method: full read of the tree core in-session; five parallel sweeps over
chess/score, PGN/annotations, the Rust backend, state/tabs/session, and the remaining
utils/application. Every cited line was verified by reading the file.

---

## 1. Tree state (`src/state/store/tree.ts`, `src/domain/tree/**`, `src/utils/treeReducer.ts`, `src/application/tree/nextPosition.ts`)

### T-1 `position` is always a valid root→node path

- _assumed at_ `src/state/store/tree.ts:644-645` (`isThreeFoldRepetition`: `node = node.children[i]`
  with no bounds check), `tree.ts:246-248` (`stepBranch`: `parent.children[branchIndex]`),
  `tree.ts:300-301` (`goToStart`/`goToMove` assign `position` verbatim from callers),
  `src/utils/clock.ts:102,107` (parent = `position.slice(0, -1)`; the `?.` there is dead code —
  see T-10) (C-6).
- _maintained at_ — nowhere. `getNodeAtPath` (`src/domain/tree/tree.ts:38-45`) does not enforce
  it; it _tolerates_ staleness by clamping to the closest reachable ancestor (documented on line 37).
- _category_ CONVENTION (with a deliberately tolerant reader that hides violations).
- _breaks_ — crash (`node.fen`/`node.children` of `undefined`) in the strict readers above;
  silently-wrong node elsewhere. This is the bug cluster recorded in `.agent/findings.md`
  ("Tree store 2026-12-03"): `resolveDeleteTarget` (`tree.ts:669-677`) is the one place that
  re-establishes strictness via identity lookup instead of trusting the path.

### T-2 `goToAnnotation` terminates: the requested (annotation, colour) exists on the all-zeros spine

- _assumed at_ `src/state/store/tree.ts:184-206` (`findAnnotationPosition`): the `while (true)`
  loop descends **only** via child index 0 (line 194 `p.push(0)`), resetting to the root at
  leaves (line 192). Nodes off the mainline spine are never visited; there is no iteration cap.
- _maintained at_ — nowhere in the store. The only caller, `ReportPanel.tsx:125-151`, guards with
  `w > 0` / `b > 0`, and `getGameStats` (`src/utils/chess.ts:436-448`) counts the same
  mainline spine with the same parity rule — so today the pair is guaranteed to exist there.
- _category_ CONVENTION (caller-guarded, callee-unaware).
- _breaks_ — infinite loop (frozen tab) for any caller or future change that passes an
  annotation living only on a variation node (e.g. one set by `setAnnotation` on a child index > 0).
- _note_ — `src/utils/tests/store.test.ts:641-664` pins only the terminating cases (TEST-PINNED
  for the happy path; the miss is never tested). A natural dev-guard: bound the scan by
  main-line length (`countMainPly`, `src/utils/treeReducer.ts:51-59`) and return the current
  position on miss.
- _validation 2026-12-08_ — the miss is more reachable than "caller-guarded" suggests: the scan
  first tries the current variation's zero-child suffix, then wraps; and `getGameStats`
  (`chess.ts:439-445`) counts _every non-odd_ `halfMoves` as Black while the scan requires
  `% 2 === 0` — malformed (e.g. `NaN`) rehydrated parity can satisfy the count guard and still
  never match, hanging the loop.

### T-3 At most one child per move — and the dedup key differs per writer

- _assumed at_ `src/state/store/tree.ts:594` (`makeMove` dedups siblings by **SAN**:
  `findIndex((n) => n.san === san)`), vs `tree.ts:861-869` (`addBestMoveVariation` dedups by
  **move geometry**: from/to/promotion). Two different keys for the same invariant.
- _maintained at_ — neither `push`/`unshift` site checks uniqueness (`tree.ts:613-616`, `tree.ts:901`).
  The PGN parser doesn't maintain it either — it pushes every SAN token unconditionally
  (`src/domain/pgn/parser.ts:152`), so a malformed PGN can create duplicates. Readers that assume
  uniqueness: `src/utils/repertoire.ts:134` (first-match-wins bind), `movesHelpers.ts:35,111` (C-3).
- _category_ CONVENTION.
- _breaks_ — duplicate-SAN siblings make `makeMove` navigate into the first match (wrong
  variation); duplicate-move siblings produce a PGN where the same move appears twice in one
  variation. The two keys also disagree in edge cases (same geometry, different SAN rendering).
  SAN-based dedup only breaks in variants where distinct moves share a SAN (e.g. drops) — the
  existing move would be navigated to instead of a new child being appended.
- _closed 2026-12-09 (aggregate phase 1)_ — `createChildNode` is the one dedup
  site; the key is **SAN**, not geometry (with legality gated first, SAN is unique
  among legal standard-chess siblings; geometry is not — castling arrives as both
  `e1g1` and `e1h1`, both rendering `O-O`). The store writers and the parser
  mainline converge. **Remains:** the variation attach at `parser.ts:136` —
  merging a duplicate variation (its continuation and `startingComments`) is a
  separate decision. Counted partial in the phase-6 re-tally (the
  `parser.ts:136` writer remains).

### T-4 A node's `fen` and `halfMoves` are derived from its parent

- _assumed at_ every reader of `node.fen` (`positionFromFen(node.fen)` in `makeMove`
  `tree.ts:571`, `makeMoves` `tree.ts:362`, `applyAnalysisStep` `tree.ts:785`,
  `addBestMoveVariation` `tree.ts:856`) and every reader of `halfMoves` (T-5, `getTreeStructureHash`
  `src/utils/treeReducer.ts:66`, PGN export).
- _maintained at_ — the writers only: `tree.ts:571-588` (parse parent fen → play → `makeFen`,
  `halfMoves: moveNode.halfMoves + 1`), `tree.ts:875-898`, `defaultTree`
  (`src/domain/tree/tree.ts:12-23`). Nothing ever re-verifies.
- _category_ CONSTRUCTION.
- _breaks_ — silent board/move inconsistency (a node whose fen does not correspond to the move
  that leads to it); the whole PGN/board pipeline then renders wrong positions with no error.
- _closed 2026-12-09 (aggregate phase 1)_ — the fen/halfMoves derivation lives in
  `createChildNode`; no writer computes it anymore. The variation-root `halfMoves`
  override stays by design (it is the variation mechanism).

### T-5 `halfMoves` parity: odd ⟺ the move leading to this node was played by White

- _assumed at_ `src/state/store/tree.ts:199` (`findAnnotationPosition`: `node.halfMoves % 2 === colorN`
  with `colorN = white ? 1 : 0`), `tree.ts:842` (`getTrendAnnotation`), `src/utils/chess.ts:441-448`
  (`getGameStats` colour attribution), `chess.ts:63-64` (`isBlack`/`moveNumber`), `chess.ts:159-160`
  (castling destination), `src/components/files/opening.ts:36-39` (position-node parity, inverse use),
  `src/utils/repertoire.ts:108,191,239` (opponent-turn detection), `RepertoireInfo.tsx:67`,
  `movesHelpers.ts:7` (C-1).
- _maintained at_ — `createNode` callers increment by 1 (`tree.ts:609`, `tree.ts:879`, `tree.ts:895`)
  and `defaultTree` seeds the root from the FEN turn (`src/domain/tree/tree.ts:19`:
  `halfMoves: position?.turn === "black" ? 1 : 0`). Parity is never checked at read time.
- _category_ CONSTRUCTION + CONVENTION (readers re-derive the same convention three times).
- _breaks_ — annotations/accuracy attributed to the wrong colour; `goToAnnotation` navigates to
  the mirror-colour node. Two hazards (C-1): the same question is answered from the **FEN's turn**
  in `src/utils/clock.ts:100` and `EvalChart.tsx:115` and nothing checks the two agree; and
  `defaultTree` with an unparseable FEN degrades the root's parity to 0 regardless of turn
  (`src/domain/tree/tree.ts:7,19` — C-39).
- _write side closed 2026-12-09 (aggregate phase 1)_ — every `halfMoves + 1`
  increment is inside `createChildNode`; readers still re-derive the convention
  (phase 4/5).
- _FEN-turn readers unified 2026-12-09 (aggregate phase 5; T-5 stays
  partial)_ — the two readers that
  answered the same question from the **FEN's turn** (`clock.ts`,
  `EvalChart.tsx`) now share one domain derivation (`sideToMoveFromFen`),
  pinned to give the same answer on a shared fixture
  (`evalChartMoveLabel.test.ts`); the `halfMoves`-parity readers
  (repertoire, stats, notation) keep their convention — the write side owns
  it. T-5's parity readers are untouched and nothing checks parity against
  the FEN's turn — the dev-guard assert is deferred (the phase-6 re-tally
  counts T-5 partial).

### T-6 `TreeNode.clock` is in seconds; `makeMove`'s `clock` argument is in milliseconds

- _assumed at_ `src/components/boards/Board.tsx:583-586` (passes `whiteTime`/`blackTime` —
  milliseconds; see `useStartGame.test.tsx:86-96`: `BigInt(180000)` = 3 min), read back at
  `src/components/boards/Clock.tsx:31` (`currentClock: currentNode.clock`).
- _maintained at_ — one conversion, in `createNode`: `clock: clock / 1000`
  (`src/domain/tree/tree.ts:71`).
- _category_ CONVENTION (no unit in the type; the contract lives in one division).
- _breaks_ — clock display off by 1000×, silently.
- _note_ — PGN import/export both use seconds directly (`src/domain/pgn/parser.ts:107-108`,
  `src/utils/chess.ts:102-107`); indirectly TEST-PINNED (`src/utils/tests/store.test.ts:870`:
  `clock: 180000` → 180 s). See P-24. `TimeControlField.seconds`/`.increment` are **also
  milliseconds despite the name** — the full unit lattice is C-4.
- _note 2026-12-09 (aggregate phase 1)_ — the conversion now sits in `createChildNode`,
  the single node-creation boundary.
- _closed 2026-12-09 (aggregate phase 2)_ — `TreeNode.clock` is typed `Seconds` and the
  `clock` arguments of `createNode`/`createChildNode`/`makeMove`/`appendMove` are
  `Milliseconds` (`src/domain/time/timeControl.ts`); the only division left is `toSeconds`
  at the node boundary. An unpaired conversion is now a type error, not a silent 1000×.

### T-7 Child index 0 is the mainline

- _assumed at_ `treeIteratorMainLine` (`src/utils/treeReducer.ts:40-49`), `goToLastNode`
  (`tree.ts:208-218`), `goToBranchEndNode` (`tree.ts:232-240`), `nextPosition` default
  (`src/application/tree/nextPosition.ts:22`), `addAnalysis` (`tree.ts:767-772` walks
  `children[0]`), `getGameStats` (`src/utils/chess.ts:437-438`), PGN export,
  `src/utils/repertoire.ts:159` (a user-turn node copies the main line),
  `src/utils/clock.ts:20-21` (progress denominator) (C-2).
- _maintained at_ — the writers that respect it: `makeMove` `unshift`s when `mainline`
  (`tree.ts:612-613`), `promoteVariation` moves the chosen child to index 0 (`tree.ts:731`).
  No reader or writer ever checks the convention holds.
- _category_ CONVENTION.
- _breaks_ — analysis, navigation, PGN export and accuracy stats all silently target the wrong
  variation; the tree stays structurally valid, so nothing catches it. Export-side readers:
  `src/utils/chess.ts:284-285` (`children.slice(1)` = variations), `:304`, `:142-150`
  (`getLastMainlinePosition`), `:437-438` (P-20).
- _write side closed 2026-12-09 (aggregate phase 1)_ — the store writers' only
  insertion site owns `unshift` vs `push`. **Remains:** `parser.ts:136`, which
  also carries the pre-existing quirk that a variation before the first move
  attaches at index 0, ahead of the main line (pinned; the duplicate-variation
  merge stays the deferred decision).

### T-8 `headers.start` is a valid path into the _current_ tree — including across tree resets

- _assumed at_ `goToStart` (`tree.ts:300`: `position: state.headers.start || []`),
  `isThreeFoldRepetition`-style strict readers do not consult it, but repertoire UI does
  (`papers.tsx:27,54,109` — `setStart(Array(preset.moves.length).fill(0))`).
- _maintained at_ — partially: `deleteMove` re-indexes it (`shiftStartAfterDeletion`,
  `tree.ts:696-708` — the only enforcement). **Not** maintained across resets: `setFen`
  (`tree.ts:123-130`) replaces `root` and clears `position` but keeps `headers.start`;
  `setHeaders` (`tree.ts:484-494`) resets the tree on FEN change and keeps `start` too.
  `setStart` (`tree.ts:446-452`) validates nothing.
- _category_ CONVENTION.
- _breaks_ — after `setFen`/FEN-change, `goToStart` jumps to a stale path that resolves to the
  nearest ancestor (`getNodeAtPath` clamp) — the user lands on an arbitrary earlier node. The same
  stale-path hazard bites repertoire coverage (`repertoire.ts:166-167,180,224` — C-32) and
  `clock.ts`'s parent lookup (C-6).

### T-9 `dirty` ⟺ the tree content actually changed

- _assumed at_ — every consumer of `dirty` (save prompts, session writes).
- _maintained at_ — nowhere; most actions set `dirty = true` **before** knowing anything changed:
  `deleteMove` `tree.ts:382` (before `resolveDeleteTarget` can refuse), `makeMoves` `tree.ts:360`,
  `promoteVariation` `tree.ts:389`, `promoteToMainline` `tree.ts:394`, `setAnnotation` `tree.ts:455`
  (also when `node` is missing), `setComment` `tree.ts:476`, `setScore` `tree.ts:511`,
  `addAnalysis` `tree.ts:522` (even when every step is skipped, `tree.ts:783,786`).
  `clearShapes` (`tree.ts:535-544`) is the exception — it checks first.
- _category_ CONVENTION.
- _breaks_ — spurious "unsaved changes" state / session rewrites after no-op edits.

### T-10 `getNodeAtPath` is partial but typed total — the `if (!node)` guards are not dead

- _validation 2026-12-08_ — **refuted as originally stated** ("never returns `null`"). The
  implementation (`src/domain/tree/tree.ts:38-45`) clamps only `index >= children.length`; a
  negative, fractional or sparse index returns `undefined`, and `[-1, 0]` can throw on the next
  iteration. The `TreeNode` return type overpromises. The guards at `tree.ts:330,458,513,538,671`
  and `clock.ts:102,107` are **live** on some malformed inputs, while unguarded readers
  (`tree.ts:246-251`, `361-362`) stay exposed.
- _category_ — CONVENTION (totality is a claim, not a guarantee).
- _breaks_ — a malformed path (negative/fractional index from a hand-edited PGN `Start` or a
  rehydrated session) yields `undefined` where the type promises a node — or a throw one step
  later. Dev-guard: handle negative/fractional indices in `getNodeAtPath`, or widen the return
  type to `TreeNode | undefined` and let callers decide.

### T-11 `headers.fen` and `root.fen` are the same normalised string

- _assumed at_ `setHeaders` (`tree.ts:489`: `headers.fen !== state.root.fen` decides whether to
  rebuild the tree), PGN export headers.
- _maintained at_ — nowhere; `defaultTree` normalises **asymmetrically**:
  `root.fen = fen?.trim() ?? INITIAL_FEN` (`src/domain/tree/tree.ts:13`) but
  `headers.fen = fen ?? INITIAL_FEN` — untrimmed (`tree.ts:26`).
- _category_ CONVENTION.
- _breaks_ — a FEN with surrounding whitespace makes `headers.fen !== root.fen` forever: every
  `setHeaders` call resets the tree (losing moves), or the exported header disagrees with the board.

### T-12 `practicePath` is a child-index path aligned with the tree, and `position` follows its prefix

- _assumed at_ `src/application/tree/nextPosition.ts:20-23`: `practicePath[position.length]` is
  taken as the intended child at depth `position.length` even when `position` has diverged from
  the practice path's prefix; `getNodeAtPath(root, position)` then indexes that diverged node.
- _maintained at_ — `setPracticePath` (`tree.ts:104-105`) stores whatever it is given; the caller
  (`PracticePanel.tsx:144`) derives it from repertoire data. No validation anywhere.
- _category_ CONVENTION.
- _breaks_ — practice navigation follows the wrong branch once `position` leaves the prefix.

### T-13 `findFen`'s `[]` means "found the root" _and_ "not found"

- _assumed at_ callers that feed the result straight into navigation:
  `PracticePanel.tsx:142,364` (`goToMove(findFen(...))`), `PracticeModals.tsx:105,157`.
- _maintained at_ — nowhere: `src/utils/treeReducer.ts:30-38` returns `[]` both for a miss and
  for the root itself; the fen-string match also takes the first DFS hit, so transpositions or
  repeated FENs are ambiguous.
- _category_ CONVENTION.
- _breaks_ — a missing position silently navigates to the root instead of reporting "not found".

### T-14 Annotation ↔ NAG tables are consistent — and the reverse mapping is unique

- _assumed at_ PGN export (annotation → `ANNOTATION_NAGS`), PGN import (NAG → `NAG_INFO`,
  fallback `unknownNags`, `src/domain/pgn/parser.ts:140`).
- _maintained at_ — partially by types: `ANNOTATION_NAGS: Record<Annotation, number>`
  (`src/domain/tree/annotation.ts:38`) and the `annotationDisplayInfo` literal
  (`src/presentation/annotation.ts:15`) are complete by type. But `NAG_INFO` is a
  `Map<string, Annotation>` (`annotation.ts:3`) — untied to the union — and its agreement with
  `ANNOTATION_NAGS` is unchecked. The reverse mapping is **non-unique**: `$22`/`$23`→`⨀`,
  `$32`/`$33`→`↑↑`, `$36`/`$37`→`↑`, `$40`/`$41`→`→`, `$44`/`$45`→`=∞`, `$132`/`$133`→`⇆`,
  `$138`/`$139`→`⊕`; `""` has NAG 0 with no `NAG_INFO` entry.
- _category_ CONVENTION (on top of two type-enforced tables).
- _breaks_ — a PGN round-trip through `$23` re-exports as `$22` (lossy but stable); adding an
  annotation to the union without touching all three tables fails `tsc` for two of them but not
  for `NAG_INFO`. The "canonical nag = lowest mapping" rule for paired NAGs is TEST-PINNED
  (`src/domain/tree/tests/annotation.test.ts:43-50`), and every union member except `""` must be
  reachable from `NAG_INFO` for PGN round-trips (P-10, P-11).

### T-15 `node.annotations` is NAG-sorted and duplicate-free

- _assumed at_ readers that emit glyphs in order (PGN export, `src/utils/chess.ts`), and the
  same-group exclusion logic in `setAnnotation` (`tree.ts:462-466`).
- _maintained at_ — the two writers: `setAnnotation` filters the conflicting group and sorts
  (`tree.ts:467-469`); `addAnalysis` dedups with `new Set` and sorts (`tree.ts:798`,
  `sortAnnotations` `tree.ts:816-818`). `setAnnotation`'s toggle branch
  (`tree.ts:459-460`) and any direct mutation bypass both.
- _category_ CONSTRUCTION.
- _breaks_ — unordered/duplicate glyphs in exported PGN; group-exclusion logic mis-fires. The
  parser does not dedupe (`e4 $1 $1` → `["!","!"]`) while `addAnalysis` does — P-12; the sort
  comparator never returns 0 — P-13; rehydrated trees keep whatever order was persisted — P-9.

### T-16 At most one shape per (orig, dest) pair

- _assumed at_ `setShapes` (`tree.ts:736-754`): toggle semantics via
  `findIndex((s) => s.orig === shape.orig && s.dest === shape.dest)` (`tree.ts:742`);
  `BoardShape` (`src/domain/tree/types.ts:60-82`) happily allows duplicates.
- _maintained at_ — that findIndex only.
- _category_ CONVENTION (Chessground semantics assumed).
- _breaks_ — a duplicate shape renders twice / toggles the wrong one.

### T-17 The store does not own the `path` arrays it is given

- _assumed at_ `promoteVariation` (`tree.ts:722-734`): `state.position = path; state.position[i] = 0`
  mutates the **caller's** array in place (caller: `CompleteMoveCell.tsx:100,107` passes its
  `movePath` prop); `promoteToMainline` (`tree.ts:393-403`) loops over it. `setStart`
  (`tree.ts:446-452`) stores the caller's array by reference (`CompleteMoveCell.tsx:93`).
- _maintained at_ — nowhere; no copy, no ownership contract.
- _category_ CONVENTION.
- _breaks_ — a caller that reuses or memoises its path array sees it mutated by the store;
  `headers.start` and a component's array can alias and drift together.

### T-18 `move` and `san` are null together (root) / set together (every other node)

- _assumed at_ `nextPosition.ts:24` checks both (`!child?.move || !child.san`);
  `makeMove`'s existing-child search trusts `san` (`tree.ts:594`); `addBestMoveVariation`
  guards `c.move &&` (`tree.ts:862-863`).
- _maintained at_ — `createNode`/`defaultTree` always set both or neither, but
  `TreeNode` (`src/domain/tree/types.ts:94-95`) types them independently
  (`Move | null`, `string | null`), so the coupling is unrepresentable-by-convention, not by type.
- _category_ CONVENTION.
- _breaks_ — a node with `move` but no `san` (or vice versa) silently skips navigation or
  exports broken PGN.
- _closed 2026-12-09 (aggregate phase 1)_ — `createChildNode` always sets move and san
  together; `createNode` remains the unguarded fixture factory.

### T-19 Engine/tablebase UCI strings always parse; non-null assertions stand in

- _assumed at_ `TablebaseInfo.tsx:73` (`parseUci(m.uci)!`),
  `PuzzleSolutionControls.tsx:55` (`parseUci(move)!`), `PracticePanel.tsx:364`
  (`practiceState.currentFen!`).
- _maintained at_ — the upstream producers (tablebase data, puzzle data, practice state).
- _category_ CONVENTION (`!` asserts, never checks).
- _breaks_ — `undefined` move flows into `makeMove` → runtime TypeError deep in chessops.

### T-20 `addAnalysis`'s payload aligns with the mainline and `best` is non-empty where read

- _assumed at_ `tree.ts:767-772` (walks `children[0]` — pairs analysis step _i_ with mainline
  node _i_); `getTrendAnnotation` reads `analysis[i-1].best[0].score` and
  `analysis[i-2].best[0].score` (`tree.ts:834-840`) even for steps whose `best` is empty —
  those steps are skipped for assignment (`tree.ts:783`) but their indices remain.
  `addMistakeVariation` **does** check `previousBest.length === 0` (`tree.ts:811-812`) —
  inconsistent guarding of the same assumption.
- _maintained at_ — the engine/analysis producer (`src-tauri/src/chess/analysis.rs`, via
  `addAnalysis` callers).
- _category_ CONVENTION.
- _breaks_ — a gap in the analysis array crashes on `.score` of `undefined`; a shorter/longer
  payload silently annotates the wrong nodes.

### T-21 `makeMove`'s `state.position === position` identity check distinguishes navigation from appending

- _assumed at_ `tree.ts:597` and `tree.ts:618`: `position` is either `state.position` itself
  (same reference, `last: false`) or a freshly built array from `treeIteratorMainLine`
  (`last: true`, `tree.ts:568`) — reference equality is the discriminator for
  "push onto current position" vs "replace with extended path".
- _maintained at_ — nowhere explicit; it works because neither branch copies the array.
- _category_ CONSTRUCTION (fragile, load-bearing).
- _breaks_ — any refactor that copies `position` (e.g. a `slice()` for immutability) flips the
  branch and appends moves at the wrong node.

### T-22 `makeSan(pos, move) === "--"` signals a _missing origin piece_ — not an illegal move

- _assumed at_ `tree.ts:573-574` (`if (san === "--") return;`) — read at the call site as a
  legality filter.
- _maintained at_ — chessops' `makeSan` contract, which is narrower than the call site assumes.
- _category_ CONSTRUCTION (library-level; the call-site reading is wrong).
- _validation 2026-12-08_ — **refuted as stated.** chessops' `makeSan`
  (`node_modules/chessops/src/san.ts:7-16,55-61,80`) uses `"--"` for a missing origin piece and
  can append a suffix after play; it does not signal illegality. From the initial position,
  illegal `e2e5` renders as `"e5"` and passes the guard — and the PGN contrast's broad legality
  bullet fails the same way. chessops `play` validates, but the store never calls it on this path.
- _breaks_ — an illegal move creates a node with a plausible SAN; board and move list disagree.
  The "ignores illegal moves" test (`src/utils/tests/store.test.ts:848-852`) only tries an
  empty-origin move (`d5d4`), which is the one case `"--"` does catch.
- _closed 2026-12-09 (aggregate phase 1, narrowed)_ — `createChildNode` gates on
  chessops `isLegal`; the `"--"` guard is gone. Illegal moves (wrong-colour origins,
  unpromoted back-rank pawns, illegal UCI tokens) create nothing in any writer.

### T-23 Root `halfMoves` agrees with the FEN's fullmove number

- _assumed at_ PGN export's move number (`src/utils/chess.ts:63-64`: `isBlack = tree.halfMoves % 2 === 0`,
  `moveNumber = Math.ceil(tree.halfMoves / 2)`), castling destination (`chess.ts:159-160`),
  `getGameStats` colour attribution (`chess.ts:441,448`), opening lookup
  (`src/components/files/opening.ts:36-39` — inverse use), annotation navigation (T-5).
- _maintained at_ — the PGN parser fixes it: `root.halfMoves = (setup.fullmoves - 1) * 2 + (setup.turn === "black" ? 1 : 0)`
  (`src/domain/pgn/parser.ts:86`). `defaultTree` does **not**: `halfMoves: position?.turn === "black" ? 1 : 0`
  (`src/domain/tree/tree.ts:19`) — the fullmove number is dropped. `setFen` (`tree.ts:127`) and
  `setHeaders` (`tree.ts:490`) build trees through `defaultTree` unfixed.
- _category_ CONVENTION.
- _breaks_ — `setFen("rnbq1bnr/… w - - 2 3")` produces a tree whose next move exports as
  `"1. e4"` under `[FEN "… 2 3"]` (correct: `"2. e4"`); at fullmove 3, `"1. e4"` instead of
  `"3. e4"` — wrong move number, no error. The parser path is consistent; the store path is not.
- _validation 2026-12-08_ — blast radius **narrowed**: the dropped offset is
  `(fullmoves - 1) * 2`, an _even_ shift, so the parity-based readers (castling `chess.ts:159-160`,
  stats attribution `chess.ts:441,448`, opening lookup `opening.ts:36-39` — all T-5) are
  unaffected. Only the exported absolute move number (`chess.ts:63-64`) breaks.
- _dev-guard_ — derive `defaultTree`'s root `halfMoves` with the same formula as `parser.ts:86`.
- _closed 2026-12-09 (aggregate phase 1)_ — `defaultTree` derives with the shared
  `rootHalfMovesFromSetup` (the parser's formula is now the only derivation); the
  parser's inline formula and its `parseFen` unwrap are gone; the variation
  recursion passes `prevNode.halfMoves`, fixing the off-by-one parity for a
  variation before the first move.

### Contrast — enforced invariants in the tree core

- `resolveDeleteTarget` (`tree.ts:669-677`): identity-based re-validation of the delete target —
  the strictest spot in the store (added as the fix for the T-1 bug cluster).
- `annotationDisplayInfo: Record<Annotation, …>` (`src/presentation/annotation.ts:15`) and
  `ANNOTATION_NAGS: Record<Annotation, number>` — completeness type-enforced.
- `isBasicAnnotation` is derived from a literal list (`src/domain/tree/annotation.ts:84-88`) —
  total by construction.
- `clearShapes` checks before marking dirty (`tree.ts:535-544`).
- `nextPosition` re-validates the child (`nextPosition.ts:23-24`) before moving.

### Dead code noted in passing

- `getTreeStructureHash` (`src/utils/treeReducer.ts:61-72`) has no production caller (tests only).
- `TreeNode.depth` is only ever written by the PGN parser (`src/domain/pgn/parser.ts:93`) and read
  by PGN export (`src/utils/chess.ts:97-99`) — the tree store never touches it.

---

## 2. Chess & score domain (TS) (`src/domain/chess/**`, `src/utils/{chessops,clock,score,format,phase,ratingRange,fideMatch,repertoire}.ts`)

### 2.1 The tree's hidden grammar (extends T-3/T-5/T-7)

- **C-1 `halfMoves` parity ⇔ side to move** — same invariant as **T-5**; this sweep adds the readers and two hazards:
  - _additional assumed at_ `src/utils/repertoire.ts:108` (`isOpponentTurn = node.halfMoves % 2 !== userParity`), `repertoire.ts:191,239`, `src/components/panels/practice/RepertoireInfo.tsx:67`, `src/components/panels/practice/MovesView/movesHelpers.ts:7`.
  - _hazard 1_ — the same question ("whose move was it?") is answered from **two different fields** in different modules: `halfMoves` parity here vs the FEN's turn in `src/utils/clock.ts:100` and `src/components/common/EvalChart.tsx:115` — nothing checks the two agree.
  - _hazard 2_ — `defaultTree` with an **unparseable** FEN yields `position === null` → `halfMoves: 0` regardless of the FEN's turn (`src/domain/tree/tree.ts:7,19`); reached via `setHeaders` with a bad `headers.fen` (`src/state/store/tree.ts:489-491`). Parity silently degrades at the root (see C-39).
  - _breaks_ — silent wrong results everywhere at once: repertoire coverage scores the user's own moves as opponent nodes, `findNextGap`/`findBiggestGap` return mirrored paths, PGN export prints `1... e5` for a white move, accuracy annotations get attributed to the wrong player.
  - _dev-guard_ — an `assert(node.halfMoves % 2 === (fenTurn === "black" ? 1 : 0))` in `createNode`, or derive turn from the FEN once and drop the parity duplication.
  - _hazard-1 narrowed 2026-12-09 (aggregate phase 5)_ — the two FEN-turn
    readers (`getClockInfo`, `EvalChart.getData`) share one domain
    derivation (`sideToMoveFromFen`), pinned to agree on a shared fixture;
    `getClockInfo` takes the node's FEN, and the live inputs a caller
    passes (Clock's `turn` prop for the display dimming, its live
    `whiteTime`/`blackTime` for the values) stay authoritative for what
    they drive — stated at the call site. The two FEN readers can no longer
    disagree with each other; parity vs the FEN is still unchecked
    (`moveLabel` mixes the two). The parity readers and hazard 2 (the
    unparseable root FEN degrading the root's parity) stay as documented —
    the phase-6 re-tally counts C-1 partial.
- **C-2 Mainline lives at child index 0** — same invariant as **T-7**; additional readers:
  - _assumed at_ `src/utils/repertoire.ts:159` (a user-turn node "copies the main line": `compute(node.children[0], [...path, 0])`), `src/utils/clock.ts:20-21` (progress denominator `root.children[0].clock`).
  - _maintained at_ `src/state/store/tree.ts:612-616` (`mainline` → `unshift`, else `push`), `tree.ts:731` (`promoteVariation` unshifts to 0), `src/domain/pgn/parser.ts:135,152` (mainline moves pushed first, parenthesised variations after).
  - _breaks_ — repertoire coverage would weight the user's book against the _variation_, and the clock's reference clock would come from a random branch. Tests pin the readers' behaviour (`src/utils/tests/repertoire.test.ts:175-194`; `clock.test.ts:181-192`) but nothing pins the writers' ordering directly.
- **C-3 Sibling SANs are unique** — same invariant as **T-3**; additional readers and the missing writer:
  - _assumed at_ `src/utils/repertoire.ts:134` (`node.children.findIndex((c) => c.san === dbMove.move)` — first match wins), `movesHelpers.ts:35,111`.
  - _not maintained by_ `src/domain/pgn/parser.ts:152`, which pushes every SAN token unconditionally — a malformed PGN can create duplicates.
  - _breaks_ — with duplicate sibling SANs, `findIndex` silently binds a DB move to the wrong child → coverage and `childIndex` (used for navigation in `RepertoireInfo.tsx:72`) point at the wrong subtree.

### 2.2 `src/utils/clock.ts` — a unit lattice held together by hand

- **C-4 `TimeControlField.seconds` is actually milliseconds; every conversion must stay paired.**
  - _the lattice_: `TreeNode.clock` is **seconds**; `TimeControlField.seconds`/`.increment` are **milliseconds despite the name**; `whiteTime`/`blackTime` params are **ms**; `ClockInfo.value` output is **seconds**.
  - _assumed at_ `src/utils/clock.ts:15,18` (`clock / (tc.seconds / 1000)`), `clock.ts:117` (`timeControl[0].seconds / 1000`), `clock.ts:126-131` (`whiteTime / 1000`).
  - _maintained at_ — writers: `src/domain/tree/tree.ts:71` (`clock / 1000`), `src/domain/pgn/parser.ts:107` (chessops `parseComment` yields seconds — verified in `node_modules/chessops/src/pgn.ts:822`), `src/components/boards/Board.tsx:585` (ms), `src/components/boards/gameMoves.ts:21` (backend ms → `Number(clock)`); the `* 1000` conversions at `clock.ts:51-54`; the constant `src/state/atoms/game.ts:31-34` (`seconds: 180_000`).
  - _category_ CONSTRUCTION (with TEST-PINNED anchors: `clock.test.ts:112-121,218-232,142-152`; `gameMoves.test.ts:22`).
  - _breaks_ — silent 1000× errors: one writer passing seconds where ms are expected (or a reader forgetting `/1000`) yields a progress bar at 0.001 or 1000× and a clock display off by three orders of magnitude — no crash, no type error (all `number`).
  - _dev-guard_ — rename to `TimeControlField.milliseconds`, or a branded type (`Ms`/`Seconds`). See also T-6, P-24.
  - _closed 2026-12-09 (aggregate phase 2)_ — both dev-guards landed: the field is
    `.milliseconds` and the lattice is branded (`Milliseconds`/`Seconds` over one brand,
    `src/domain/time/timeControl.ts`). Brands erase to `number`, so Rust bindings and
    display math are untouched; `toSeconds` is the single conversion; `tsc` enumerates
    every site.
  - _note 2026-12-09 (phase-2 review)_ — the rename changes the shape of saved
    data: `game-player{1,2}-settings` convert a persisted `seconds` to
    `milliseconds` on read (the same ms value; pinned in
    `persistedAtoms.local.test.ts`).
- **C-5 `node.clock` means "the mover's remaining time at that move"; the opponent's current time lives on the _parent_ node.**
  - _assumed at_ `src/utils/clock.ts:100-114` — if `pos.turn === "white"`, `blackSeconds = currentClock` and `whiteSeconds = getNodeAtPath(root, position.slice(0, -1))?.clock` (and vice versa).
  - _maintained at_ — the PGN `[%clk]` convention via `parser.ts:107`; live games via `Board.tsx:583-586` (`clock: pos.turn === "white" ? whiteTime : blackTime` — the mover's clock at move time) and `gameMoves.ts:21`.
  - _category_ CONVENTION.
  - _breaks_ — silent swap: both clocks display each other's values. Pinned `clock.test.ts:63-110` ("a deep position reads the opponent clock from its true parent"), `:129-140`. See also **R-9** (the same convention on the Rust side: `GameMove.clock` is the mover's pre-move time).
- **C-6 `position` is a valid path to the current node; parent = `position.slice(0, -1)`.**
  - _assumed at_ `clock.ts:102,107`; _maintained at_ nowhere in `clock.ts` — the zustand store keeps `position` in sync and `tree.ts:679-694` (`shiftPositionAfterDeletion`) re-indexes after deletions; crucially `getNodeAtPath` (`src/domain/tree/tree.ts:38-45`) **degrades silently** to the nearest valid ancestor.
  - _category_ CONVENTION. _breaks_ — silent wrong clock: a stale position reads an ancestor's `clock` annotation as if it were the parent's. The `?.` at `clock.ts:102/107` is dead code — `getNodeAtPath` never returns undefined (T-10). See also T-1.
- **C-7 Initial-time fallback only near the root.** — When the opponent's clock is unknown, fill it from the time control only when `position.length <= 1` (root or first move). _assumed at_ `clock.ts:115-125`; _maintained at_ nowhere (the condition is the rule); _category_ TEST-PINNED (`clock.test.ts:33-38,129-140,246-254` — "a zero first-move annotation is not replaced"). _breaks_ — deepening `<= 1` to `<= 2` would invent an opponent clock mid-game.
- **C-8 `children[0].clock` as progress reference when TC is unknown.** — With no parseable time control, `root.children[0].clock` (first mainline move's annotation) approximates the initial time and is a sane denominator. _assumed at_ `clock.ts:20-21`; _maintained at_ nowhere — depends on **C-2** (mainline-at-0) **and** on the first move carrying a `[%clk]` annotation; _category_ TEST-PINNED (readers, `clock.test.ts:181-192`) / CONSTRUCTION (the ordering it relies on). _breaks_ — silently wrong progress fraction (denominator from a variation, or from a move played after adjournment). That test also pins **progress > 1** (`598.5 / 598.2`) as legal — no clamp exists; the Mantine `Progress` in `src/components/boards/Clock.tsx:61-71` absorbs it. CONVENTION on top.
- **C-9 Falsy clock ≡ "no clock", but `NaN` leaks through as a _value_.** — `clock` of `0`, `NaN`, or `undefined` all mean "no progress reference" (`if (!clock) return 0`, `clock.ts:11-13`), while `whiteTime: NaN` still reaches `calculateProgress` (`clock.ts:136,140` — `whiteSeconds ?? null`; NaN is not nullish) but is caught by `!clock`. _category_ TEST-PINNED (`clock.test.ts:7-13`). _breaks_ — nothing crashes, but `ClockInfo.value: NaN` renders as `"NaN:NaN"` in `Clock.tsx:59,76-92` (`Math.max(0, NaN)` is NaN). A `Number.isFinite` guard would make the contract explicit.
  - _closed 2026-12-09 (aggregate phase 2)_ — `getClockInfo` guards both `ClockInfo.value`
    sites with `Number.isFinite`: a NaN clock now yields `undefined` (the clock renders
    empty, never `"NaN:NaN"`), pinned in `clock.test.ts`.
- **C-10 Per-player TC `[0]` may be `undefined` through a lying type.** — `parseTimeControl(x)[0]` is `TimeControlField` by type but `undefined` for unparseable input (`"-"`); downstream `if (tc)` catches it (`clock.ts:14,90,95`). _category_ GUARDED downstream / TEST-PINNED (`clock.test.ts:15-22`) — `tsconfig` has `strict: true` but not `noUncheckedIndexedAccess`, so the type system cannot express the hole.
  - _closed 2026-12-09 (aggregate phase 2)_ — `parseFirstTimeControl` returns
    `TimeControlField | undefined` — the honest `[0]` — and `getClockInfo` uses it, so the
    type now matches the runtime hole the `if (tc)` guards always handled.

### 2.3 `src/utils/chessops.ts`

- **C-11 `swapMove` receives a parseable FEN.** — `parseFen(fen).unwrap()` (0-arg `@badrap/result`) **throws** on error (`chessops.ts:25`). _assumed at_ callers `src/state/atoms/engineAnalysis.ts:46,93` (FENs from `makeFen`), `src/components/panels/info/FenInput.tsx:122`. _category_ GUARDED (loud throw, not silent) — exception up the React tree; visible, not corrupting.
- **C-12 Engine-result map key convention (`swapMove` as a key builder).** — Engine lines are stored and looked up under exactly two key shapes — `` `${swapMove(fen)}:` `` (final-position cache) or `` `${fen}:${moves.join(",")}` `` — and `swapMove` is deterministic so writer and reader agree. _assumed at_ `engineAnalysis.ts:46-47,93-94`; _maintained at_ `src/components/boards/EvalListener.tsx:156-163`. _category_ CONVENTION. _breaks_ — key-shape drift makes every lookup miss; `bestMovesFamily` returns an empty Map with no error. Pinned indirectly `engineAnalysis.test.ts:120-145`. See also **S-15** (same convention, different entry point).
- **C-13 `forceEnPassant` mutates its argument; the map is caller-fresh.** — The `dests` map passed in is owned by the caller for this render and may be mutated in place (entries deleted, capture restricted to the ep square); when an ep square exists, _only_ ep captures remain legal (the "forced en passant" ruleset). _assumed at_ `chessops.ts:63-79`; _maintained at_ `Board.tsx:111-117` — `chessgroundDests(pos)` builds a fresh Map per call; gated by the `forcedEnPassantAtom` preference (`src/state/atoms/preferences/board.ts:25`, `Board.tsx:706`). _category_ CONSTRUCTION. _breaks_ — data corruption of a shared map: if a future caller cached or reused the dests map, the first `forceEnPassant` would permanently strip every non-ep move from it. The in-place mutation is undocumented in the signature. _validation 2026-12-08_ — the ep filter also admits non-pawn moves **to** the ep square (white `Pe5/Nf5`, black `Pd5` → both `exd6` and `Nd6` survive), and with the ep pawn pinned and no other move to that square it can leave **zero** destinations. See also **T-17** (same ownership-blindness family). _dev-guard_ — return a new Map, or document `@mutates`.
- **C-14 `getCastlingSquare`: one rook per (color, side of king's rank).** — For a given color and castling side, at most one rook of that color stands on the king's rank on that side; `rookSquares.first()` then picks it unambiguously. _assumed at_ `chessops.ts:159-163`; _maintained at_ nowhere — chess rules make this true for _legal castling positions_, but the function is also fed arbitrary setups from the FEN editor (`FenInput.tsx:21-24,69-91`). _category_ CONVENTION. _breaks_ — silent arbitrary choice: with `Ke1, Ra1, Rc1`, `getCastlingSquare(setup, "w", "q")` returns the lowest square (`a1`) rather than "the" castling rook; the FEN editor would toggle rights for the wrong rook. The missing-king case _is_ guarded (`chessops.ts:142-144` → `undefined`, pinned `chessopsUtils.test.ts:213-215`, `chessops.test.ts:76-81`), and the side filter is pinned (`chessopsUtils.test.ts:229-234`), but the two-rook ambiguity is untested. Related: the whole function assumes the castling rook shares the king's **rank** (FRC-compatible, `chessops.ts:147-157`) — CONSTRUCTION, pinned for FRC by `chessops.test.ts:14-44`.
- **C-15 `isOp1` board-orientation convention.** — White always sits on ranks 1–2 and pawns advance toward higher square indices; "facing pawns" = black pawns within 5 ranks ahead of a white pawn on the same file (`chessops.ts:104-122`; `shl64` drops overflow bits — verified in `node_modules/chessops/src/squareSet.ts:120-125`, so no wraparound false positives). _maintained at_ chessops' fixed board representation (nothing in the app flips it); _category_ CONSTRUCTION; _breaks_ — none in-app (orientation is a rendering concern); would break if a variant ever stored black on the bottom. The king+pawn exclusion guards (`:111-112`) are precisely TEST-PINNED (`chessopsUtils.test.ts:144-180`, `chessops.test.ts:59-74` — including the `<=`/`===` boundary at "king + eight pawns", `chessopsUtils.test.ts:162-168`).
- **C-16 `parseSanOrUci` notation precedence — REFUTED (2026-12-08): the no-overlap claim is false; entry leaves the unenforced catalog.** — SAN is tried first, but the installed chessops accepts pawn coordinates in _both_ parsers: from the starting position both return `e2→e4` for `e2e4` (`node_modules/chessops/src/san.ts:82-95,121-145`), so precedence does matter and resolves to SAN silently. `chessopsUtils.test.ts:193-195` therefore does not pin fallback as named; `chessops.test.ts:46-57` (blocked position) does exercise the UCI-only branch, which accepts coordinates without checking legality. The narrower SAN-first-with-fallback behaviour is enforced by chessops itself (GUARDED).

### 2.4 `src/utils/score.ts`

- **C-17 Scores are stored white-relative; `color` flips the perspective.** — Every `ScoreValue.value` (cp/mate/dtz) is from **white's** perspective; `normalizeScore(score, color)` negates for black, and callers must pass the color of the side whose perspective the comparison needs (the mover's). _assumed at_ `score.ts:39-48,61-74,85-86`; _maintained at_ the engine/Rust output convention; callers `src/state/store/tree.ts:842-851` (`color = cur.halfMoves % 2 === 1 ? "white" : "black"` — the mover, per C-1) and `src/utils/chess.ts:448-452`. _category_ CONSTRUCTION. _breaks_ — silent inversion: passing the wrong `color` flips the sign, turning `??` into `!!` and negative CPLoss into 0. Partially pinned for black by `score.test.ts:199-213`. See also **R-37/R-38**.
- **C-18 `getAnnotation` input contract.** — `prev` is the score _before_ the move and `next` _after_ (both white-relative); `prevMoves` is the engine's best-move list for the **previous** position, ordered best-first (`prevMoves[0]` = multipv 1), with `sanMoves[0]` the PV's first SAN; `move` is the SAN of the move actually played; `prevMoves.length > 1` is required for the `!`/`!?` branches. _assumed at_ `score.ts:98-117` (especially `:102` `move === prevMoves[0].sanMoves[0]`); _maintained at_ `tree.ts:826-852` (`getTrendAnnotation`: `prevMoves = analysis[i - 1].best`, `move = cur.san`) and the engine's multipv ordering (Rust side). _category_ CONVENTION. _breaks_ — silent mislabeling: an unsorted `best` array or an off-by-one in the `analysis[i]` ↔ mainline-node alignment (**T-20**, which also leans on **C-2**) would praise the wrong move or gate `!` on the wrong SAN. The `length > 1` guard itself is GUARDED (`score.ts:98`, pinned `score.test.ts:139-145`); the ordering/alignment is not checked anywhere.
- **C-19 Clamps, the zero-mate edge, and `INITIAL_SCORE`.** — `normalizeScore` clamps to ±`CP_CEILING` via `minMax` (`score.ts:47`) — GUARDED; mate `0` → `0` not ±1000 via `Math.sign` (`score.ts:45`), TEST-PINNED (`score.test.ts:147-149`); `getAccuracy` clamps to [0, 100] (`score.ts:63-67`) — GUARDED (improving moves saturate at 100, pinned `score.test.ts:40-45`); `getCPLoss` floors at 0 (`score.ts:73`) — GUARDED; `formatScore`'s `.exhaustive()` (`score.ts:23`) — GUARDED at compile time over the `cp | mate | dtz` union. `INITIAL_SCORE` = `{cp, 15}` labelled "neutral" (`score.ts:8-14`), used as the root-score fallback in the accuracy report (`chess.ts:427`) — TEST-PINNED (`score.test.ts:30-32`). The value is a magic constant with no stated rule; a change would silently shift every unanalysed game's first-move accuracy.

### 2.5 `src/utils/format.ts`

- **C-20 `roundKeepSum`: inputs must sum to `targetSum`.**
  - _assumed at_ `src/utils/format.ts:85` (`remainder = Math.round(targetSum - currentSum)`), `:89-91` (`for (let i = 0; i < remainder; i++) mappedNumbers[i].flooredValue += 1`).
  - _maintained at_ — the only caller `src/components/panels/practice/MovesView/MoveRow.tsx:28`, fed by `buildPositionMoves` (`movesHelpers.ts:45-47`) which normalises `white/draw/black` by `completedGames` — so they sum to 1 (→ 100 after `* 100`) whenever `completedGames > 0`, and the all-zero case short-circuits at `format.ts:75`.
  - _category_ CONSTRUCTION.
  - _breaks_ — **crash or silent miss**: `roundKeepSum([30, 30])` → remainder 80 → `mappedNumbers[2]` is `undefined` → `TypeError`. Sum _above_ target (e.g. `[60, 60]`) → negative remainder → loop skipped → returns `[60, 60]` summing to 120, silently violating the "keeps sum" contract. All current tests use well-formed inputs (`format.test.ts:139-156`), so neither failure mode is caught.
  - _dev-guard_ — clamp `remainder` to `[0, mappedNumbers.length]` or assert `Math.abs(sum - targetSum) < 1`.
- **C-21 `formatTime` receives non-negative ms.** — _assumed at_ `format.ts:57-66`; _maintained at_ callers (`src/components/puzzles/PuzzleStats.tsx`); _category_ CONVENTION; _breaks_ — garbage string, no crash: `formatTime(-1500)` → `"-2.-5s"` (negative modulo). TEST-PINNED for the non-negative domain (`format.test.ts:116-128`).

### 2.6 `src/utils/phase.ts`

- **C-22 `getGamePhases(boards)`: `boards[i]` is the position after ply `i`, in order.**
  - _assumed at_ `src/utils/phase.ts:81-94` (loop index = ply), consumed as `data[phases.middlegamePly]` at `src/components/common/EvalChart.tsx:157-159`.
  - _maintained at_ — `EvalChart.tsx:98-103,147-153` (mainline iteration in order) — **but** `validBoards = nodes.map(...).filter((b) => b !== null)` drops unparseable FENs, shifting indices relative to `data` (which keeps every node).
  - _category_ CONVENTION.
  - _breaks_ — silent mislabel: one unparseable mainline FEN makes the middlegame/endgame reference lines point at the wrong move (off-by-N). In practice mainline FENs come from `makeFen`, so all parse; the `.filter` is the latent hole. A `map` + index-preserving filter (or zipping with `data`) would fix it.
- **C-23 `endgamePly >= middlegamePly`.** — The endgame is only searched once the middlegame started. _assumed at_ `phase.ts:89`; _maintained at_ the loop structure itself; _category_ GUARDED (by construction) + TEST-PINNED (`phase.test.ts:183-191`).
- **C-24 `mixednessRegionScore`'s `y` domain.** — `y` is a region rank in the generator's range (1–7, produced as `y + 1` at `phase.ts:56` from `y ∈ 0..6`); the branch formulas (`8 - y`, `6 - y`, `7 - y`, …) are written for that range. _assumed at_ `phase.ts:20-42`; _maintained at_ `getMixednessRegions` (`phase.ts:44-60`) — the only in-app caller; _category_ CONSTRUCTION. _breaks_ — silently skewed mixedness if another caller passes `y = 0` or `8` (tests do exercise `y = 0`, `phase.test.ts:76-80`, which the generator never produces — the function's domain is wider than its caller's). Also: the 7×7 anchor grid means the h-file/8th rank only ever appear as the top halves of 2×2 regions — a ported Lichess property (`phase.ts:3-4`), untested as a whole.
- **C-25 Bit-magic backranks and thresholds.** — `backrankSparse`'s `new SquareSet(0xff, 0)` / `new SquareSet(0, 0xff000000)` = ranks 1 and 8 (`phase.ts:11-12`) — CONSTRUCTION, boundaries TEST-PINNED (`phase.test.ts:49-69`, exactly-4 and 5-vs-3 cases). Thresholds `≤ 10` majors/minors, `≤ 6` for endgame, `> 150` mixedness (`phase.ts:84,90`) — TEST-PINNED at the exact boundaries (`phase.test.ts:198-215`, including "exactly 150 is not a middlegame").

### 2.7 `src/utils/ratingRange.ts`

- **C-26 `dates` is ascending.**
  - _assumed at_ `src/utils/ratingRange.ts:13` (`{ start: dates[0] ?? Infinity, end: dates.at(-1) ?? -Infinity }`), `:22-23`.
  - _maintained at_ — `src/components/home/PersonalCardPanels/ratings/ratingData.ts:47-58` (`collectRatingDates` ends with `.sort((a, b) => a - b)`) — the only producer.
  - _category_ CONSTRUCTION.
  - _breaks_ — silent wrong window: unsorted input makes the "all time" bounds inverted (`start > end`) and the index window arbitrary. Tellingly, `ratingRange.test.ts:16-20` feeds **unsorted** `[5, 9, 3]` and pins `{start: 5, end: 3}` — the test codifies the coincidence, not the contract.
  - _dev-guard_ — sort a copy inside `getRatingDateBounds`, or assert monotonicity in dev.
- **C-27 `custom` bounds apply only when `period === null`.** — A preset period (including `"all"`) wins over `customTimeRange`. _assumed at_ `ratingRange.ts:9`; _maintained at_ UI wiring — the slider sets `dateRange` to `null` when it sets a custom range (`src/components/home/PersonalCardPanels/RatingsPanel.tsx:104-107`); _category_ CONVENTION + TEST-PINNED (`ratingRange.test.ts:11-14`). _breaks_ — if a future UI kept a preset selected while editing the slider, the custom range would be silently ignored.
- **C-28 Empty-data and empty-window behaviour.** — Empty `dates` → `{Infinity, -Infinity}` bounds → `getRatingRangeIndices` returns `null` (`ratingRange.ts:13,24`); window with no points → `null` via `start < 0 || end < start`. _category_ GUARDED (null return forces callers to check; `RatingsPanel.tsx:100` does) + TEST-PINNED (`ratingRange.test.ts:22-27,64-74`). Also: preset windows end at local midnight-plus-one-day minus 1 ms (`ratingRange.ts:14-18`) — TEST-PINNED (`:29-45`).

### 2.8 `src/utils/fideMatch.ts`

- **C-29 Digits-only query ⇒ ID match, never name.** — A query matching `/^\d+$/` is compared against `String(player.id)` and nothing else; a nameless player never matches a name query. _assumed at_ `fideMatch.ts:15-17`; _maintained at_ the function itself (self-contained); _category_ GUARDED (branches are total) + TEST-PINNED (`fideMatch.test.ts:10-21,35-38,40-42`).
- **C-30 Name equality is normalized but order-sensitive ("Last, First").** — Player names from sessions and from the FIDE source are both in FIDE's "Surname, Given" shape; `normalizeName` (NFKC, whitespace/comma collapse, en-US lower) makes them equal only up to case/spacing/diacritic-compatibility — **not** word order, and not accent stripping (NFKC keeps `é`). _assumed at_ `fideMatch.ts:1-8,17`; _maintained at_ data sources — `getFidePlayer(name)` (FIDE API via lichess adapter) and the session/game player names (`src/components/home/PersonalCard.tsx:55-60`); _category_ CONVENTION. _breaks_ — silent non-match: `"Magnus Carlsen"` vs `"Carlsen, Magnus"` fails (pinned deliberately, `fideMatch.test.ts:23-29`), and `"José"` vs `"Jose"` fails too; the consequence is just a missing flag/federation badge (`PersonalCard.tsx:60-66`), never an error.

### 2.9 `src/utils/repertoire.ts`

- **C-31 The three maps share one key space and one computation context.**
  - _invariant_: `coverageMap`, `gamesMap`, `missingGamesMap` are keyed by `path.join(",")` — **full paths from the tree root** — and were all produced by one `computeTreeCoverage(root, orientation, db, minGames, startPath)` run on the same tree; readers must query with paths that lie in that subtree.
  - _assumed at_ `repertoire.ts:75,96` (`path.join(",")`), readers `:184-185` (`?? 0`), `:231-233`; cross-module consumer `movesHelpers.ts:37,64,112` (same join format).
  - _maintained at_ — `computeTreeCoverage` writes all three maps at every exit (verified: `:79-82`, `:99` + `:102-103`, `:113-118`, `:125-127`, `:148-150`, `:154-156`, `:160-162`); `useCoverage` recomputes on every `root` identity change (`src/components/panels/practice/useRepertoireData.ts:64-88`).
  - _category_ CONSTRUCTION (+ CONVENTION for the query-side alignment).
  - _breaks_ — silent pruning: a missing key reads as `coverage 0, games 0` → `games < minGames` → subtree pruned (`repertoire.ts:187-189,235-237`) → `findNextGap` returns `null` ("no gap") instead of erroring. Concretely: `findNextGap` is called with the **current position** as its search root (`useRepertoireGaps.ts:25`) while coverage was computed from `headers.start` (`RepertoireInfo.tsx:40-48`); navigating _above_ `startPath` yields all-missing keys → `null`. Arguably intended (`isBeforeStart` handling, `RepertoireInfo.tsx:51-52`), but nothing states it.
  - _closed 2026-12-09 (aggregate phase 3)_ — stated where it lives: the
    `computeTreeCoverage` doc comment declares the transaction (one run, one
    key space — `path.join(",")` full paths from the computed tree's root —
    with all three maps written at every exit), and `findNextGap`'s states the
    above-start query → all-missing keys → `null` as **by design**, naming the
    `isBeforeStart` pairing. Pinned in `repertoire.test.ts` ("returns null when
    queried above the computed start path" — today's behaviour, now stated).
- **C-32 `startPath` is a valid path in `root`.** — `getNodeAtPath(root, startPath)` resolves to the _intended_ node, not a fallback ancestor. _assumed at_ `repertoire.ts:166-167,180,224`; _maintained at_ `tree.ts:696-708` (`shiftStartAfterDeletion`) and `setStart`; `getNodeAtPath`'s ancestor fallback (`src/domain/tree/tree.ts:41`) hides violations; _category_ CONVENTION. _breaks_ — silent wrong subtree: a stale `start` (e.g. a path hand-edited in the PGN `Start` header, `parser.ts:69`) computes coverage for the wrong node and writes keys that no longer match the tree. See also **T-8**.
  - _closed 2026-12-09 (aggregate phase 3)_ — guarded: `resolveStartPath` in
    `repertoire.ts` is an exact child-index walk shared by all three readers
    (`computeTreeCoverage`, `findNextGap`, `findBiggestGap`), returning the
    nearest valid ancestor **with its real path** — so the written keys always
    match the tree and the three agree; `getNodeAtPath`'s ancestor fallback no
    longer hides violations inside them. Pinned ("resolves a stale start path
    to the nearest real path and keys the maps with it").
- **C-33 Transposition cache: "same FEN ⇒ same coverage" — and the missing-count asymmetry.** — A position's coverage is a property of its FEN alone: independent of path, of the actual subtree beneath the node, and of `halfMoves` parity (safe only because the FEN encodes the turn, per C-1). `fenCoverageCache` is **first-writer-wins** for coverage; `fenMissingCache` is **last-writer-wins**. _assumed at_ `repertoire.ts:77-90` (leaf reuses cached internal coverage; internal nodes cache their promise only when absent), `:82` (`fenMissingCache.get(node.fen) ?? 0`); _maintained at_ nowhere — it's a modelling choice; _category_ TEST-PINNED (deliberately): `repertoire.test.ts:223-266` — D1 (leaf, fen `F`) gets **a1's** coverage 0.25 even though its parent b1 computes 0.075, and D2 reads **b1's** missing count 20 (`:260-262`). A regression that made the cache path-aware or first-wins-for-missing would fail CI.
  - _closed 2026-12-09 (aggregate phase 3)_ — a **stated, documentary
    closure**: the asymmetry is a modelling choice, so it is stated at the two
    cache sites (coverage first-writer-wins, missing last-writer-wins —
    deliberate) and keeps its existing pin (`repertoire.test.ts:223-266`,
    whose fixture has no ancestor-FEN repeat, so the C-34 in-flight guard
    never fires there and the pin does not move). No behaviour change.
- **C-34 The transposition cache must not create an await cycle (termination).**
  - _invariant_: no leaf is reached (via awaited `compute` calls) whose FEN equals an **ancestor internal node's** FEN on the current computation stack — otherwise `compute(leaf)` awaits `fenCoverageCache.get(fen)` (`repertoire.ts:78`) while that ancestor's `computeNode` is itself awaiting `compute(leaf)` → the promise never settles.
  - _assumed at_ `repertoire.ts:77-84` (await of cached promise) vs `:86-92` + `:133-147` (ancestor awaits descendants); _maintained at_ nowhere — tree shape only. (Internal-to-internal transpositions don't deadlock: the second internal node skips the cache branch and recomputes at `:92`; only **leaf-vs-ancestor** cycles hang. Cross-branch transpositions are fine because the ancestor's promise already resolved.)
  - _category_ CONVENTION (latent).
  - _breaks_ — **hang, not crash**: `computeTreeCoverage` never resolves, `coverageLoading` stays `true` forever, and the abort controller can't interrupt the pending await (`:78` has no abort check). _validation 2026-12-08_ — real, but the original example does not reproduce: ordinary repetitions advance the fullmove field and captures cannot restore the board, so an exact ancestor/leaf FEN repeat needs an import starting at the normal board with counters `150 9999` and a knight shuffle (`Nf3 Nf6 Ng1 Ng8` — verified through `innerParsePgn`); production hangs if DB thresholds make the traversal reach that leaf. Unchecked persisted trees can violate the assumption too. See also **T-2** (same "termination by convention" family).
  - _dev-guard_ — track in-flight FENs on the recursion stack and fall back to `computeNode` (or reject) when the cached promise is an ancestor's.
  - _closed 2026-12-09 (aggregate phase 3)_ — the dev-guard landed as a real
    guard: `inFlightFens` in the `computeTreeCoverage` closure marks each
    cached promise while it is an ancestor on the computation stack; a leaf
    whose fen has a **pending** cached promise recomputes via `computeNode`
    instead of awaiting the cycle — the hang becomes a recompute. Resolved
    cross-branch promises are still awaited (no extra work). Pinned with the
    knight-shuffle fixture behind a timeout race, so a regression fails
    instead of hanging. GUARDED.
- **C-35 DB `"*"` summary row semantics.** — `searchPosition` returns at most one row with `move === "*"`, whose `total` counts games that **ended** at the position; every other row is a continuing move; `total = ended + continued`. _assumed at_ `repertoire.ts:52-64`; _maintained at_ the Rust DB layer (`src/utils/db.ts:108-121` is a pass-through; `Opening = PositionStats`, `db.ts:95`); _category_ CONSTRUCTION + TEST-PINNED (`repertoire.test.ts:55-69` (3 + 2 = 5), `:263-264`, `:361-377` threshold `==` semantics). _breaks_ — silent double-count or undercount of `gamesMap`; if `"*"` ever meant "all games", `total` would double-count continuations.
- **C-36 Sub-threshold ⇒ fully covered; threshold edges.** — `totalGames < minGames` ⇒ coverage 1, missing 0 (rare positions are "known"); a position **at** the threshold proceeds to leaf logic (`<`, not `<=`). _assumed at_ `repertoire.ts:101-106,112` (`Math.min(minGames / totalGames, 1)` — safe because `totalGames >= minGames > 0` here); _category_ TEST-PINNED (`repertoire.test.ts:55-69,298-307,361-377`). _breaks_ — nothing at runtime; a `<=` regression flips rare positions from covered to gaps — CI catches it.
- **C-37 Gap semantics: start node excluded, user/opponent roles from parity.** — `findNextGap`/`findBiggestGap` never report the search root itself (`path.length > startPath.length`), treat a user leaf with no children as a gap, an opponent node with no traversed child as a gap, and break ties by missing-games then shortest-then-first path. _assumed at_ `repertoire.ts:198-206,249-267`; _maintained at_ the functions themselves; parity from C-1; _category_ TEST-PINNED (extensively: `repertoire.test.ts:429-432,540-547,604-629,631-644,646-661,745-764` "does not visit child indices past the last child"). _note_ — `findBiggestGap`'s `traverse` returns `true` for "was traversed", not "has a gap" (`:241-269`) — the naming invites a future misreading, but the tests pin the actual semantics (`:681-703`).
- **C-38 `getStats` memoization rests on zustand/immer identity.** — The zustand state object's identity changes whenever `root` changes, so `memoize((store) => getTreeStats(store.root))` never serves stats for a mutated-but-same-identity tree. _assumed at_ `repertoire.ts:290`; _maintained at_ immer `produce` + zustand `set` throughout `src/state/store/tree.ts` (no in-place root mutation outside produce); _category_ CONVENTION (framework-held) + TEST-PINNED (`repertoire.test.ts:767-784`, including "the same object is returned"). _breaks_ — stale stats (node/leaf/depth counts frozen) if anything ever mutates `root` in place — e.g. a test-style direct assignment like `store.test.ts:643` does to fixtures. Also `getTreeStats`'s `total = tree.length - 1` (`repertoire.ts:279`) assumes `treeIterator` always yields the root — trivially true (`treeReducer.ts:19-28`).

### 2.10 `src/domain/chess`

- **C-39 The result-tuple contract of `positionFromFen`.** — Returns either `[Chess, null]` or `[null, ChessopsError]` — never `[Chess, error]` or `[null, null]`; `parseFen` validates syntax, `Chess.fromSetup` validates setup (kings, pawns-on-backrank, empty board). _assumed at_ every consumer (`src/utils/tests/*` (`[0]!`), `src/components/boards/Clock.tsx:26` (passes possibly-null `pos` into `getClockInfo`, which accepts `Chess | null` at `clock.ts:76`), `src/state/store/tree.ts:571-572` (`if (!pos) return`), `src/domain/tree/tree.ts:7` (`position?.turn`)); _maintained at_ `src/domain/chess/position.ts:6-17` itself; _category_ GUARDED (the union type makes the invalid combination unrepresentable). One soft edge: `defaultTree` with an **unparseable** FEN yields `position === null` → `halfMoves: 0` regardless of the FEN's turn (`src/domain/tree/tree.ts:7,19`) — C-1/T-5 silently degrades at the root (see C-1 hazard 2). TEST-PINNED for the valid-FEN cases (`src/domain/chess/tests/position.test.ts:8-50`).

### Contrast — enforced invariants in chess/score

- `positionFromFen` tuple (C-39): "success with an error" unrepresentable; both validation stages run before a `Chess` escapes.
- Zero/missing clock references (`clock.ts:11-23`): `!clock → 0`, `tc.seconds > 0 ? … : 0` on both TC branches, and the `root.children[0].clock` truthiness check make division-by-zero and NaN-progress impossible; pinned `clock.test.ts:7-13,24-31,270-281`.
- `getRatingRangeIndices` null-ness (`ratingRange.ts:22-24`): empty series, empty window, and inverted bounds all collapse to `null`, forcing callers (`RatingsPanel.tsx:100`) to handle "no points".
- `getCastlingSquare` missing king (`chessops.ts:142-144`): returns `undefined` instead of guessing; side filtering and missing-rook cases pinned `chessopsUtils.test.ts:203-235`.
- Score clamps (`score.ts:47,63-67,73`) and `formatScore`'s `.exhaustive()` (`score.ts:23`).
- `getGamePhases` ordering gate (`phase.ts:83-93`): `endgamePly ≥ middlegamePly` by construction (pinned `phase.test.ts:183-191`).
- `swapMove` on garbage input (`chessops.ts:25`): `parseFen(fen).unwrap()` throws — the one place bad FENs fail loudly rather than silently.
- Coverage aborts (`repertoire.ts:41,50,74`): `signal?.throwIfAborted()` at every await boundary makes stale computation runs reject promptly (pinned `repertoire.test.ts:279-296`) — with the single exception of the cached-promise await in C-34.

## 3. PGN, annotations & imports (`src/domain/pgn/**`, `src/utils/chess.ts`, `src/utils/annotation.ts`, `src/adapters/tauri/pgnLexer.ts`, network imports)

### 3.1 PGN token grammar & parser leniency (`src/domain/pgn/parser.ts`)

- **P-1 Nag token values always carry the `$` prefix.**
  - _assumed at_ `src/domain/pgn/parser.ts:138` (`NAG_INFO.get(token.value)`), `parser.ts:140` (`Number(token.value.slice(1))`).
  - _maintained at_ — the Rust lexer: `src-tauri/src/lexer.rs:60` (`nag.to_string()`; pgn-reader's `Nag` Display writes `$N`). Nothing in TS checks or normalizes it.
  - _category_ CONVENTION (partially TEST-PINNED: `parser.test.ts:343` feeds `"$3"`; but `src/adapters/tauri/pgnLexer.test.ts:10` uses `"1"` _without_ `$` — the adapter mapping doesn't pin it).
  - _breaks_ — a lexer emitting bare numbers makes every known glyph miss `NAG_INFO`; `"1".slice(1)` → `""` → `Number("")` → `0`, so `$1` becomes `unknownNags: [0]` and exports as `$0` — silent annotation loss.
- **P-2 Every San token is SAN or UCI; anything else is silently skipped.**
  - _assumed at_ `parser.ts:143-149` (`if (!position) continue`, `if (!move) continue`); `makeSan` (`parser.ts:150`) re-normalizes UCI to SAN.
  - _category_ TEST-PINNED (`parser.test.ts:154-159,190-195`) — deliberate leniency.
  - _breaks_ — nothing loudly; a token like `"Zz9"` vanishes. A NAG following a skipped move attaches to the _previous_ node (`parser.ts:137-141` acts on the un-advanced root) — sane but unpinned.
- **P-3 Two-tier FEN leniency: malformed FEN throws; kingless-but-syntactic FEN silently yields an empty tree.**
  - _assumed at_ `parser.ts:85` (`parseFen(fen).unwrap()` throws) vs `parser.ts:144` (non-throwing `positionFromFen`, `src/domain/chess/position.ts:6-17`).
  - _category_ GUARDED (tier 1; `parsePGN` rethrows non-`CommandError`, `src/utils/chess.ts:385-389`, pinned `chess.test.ts:555-559`) + TEST-PINNED (tier 2, `parser.test.ts:388-393`).
  - _breaks_ — the two failure modes behave very differently and nothing documents which is intended.
- **P-4 Outcome tokens arrive after all Header tokens (Result precedence is token-order dependent).**
  - _assumed at_ `parser.ts:27-29` (`headersN.set("Result", token.value)` overwrites the header in the same loop).
  - _maintained at_ — `src-tauri/src/lexer.rs:37-48` (pgn-reader emits tags before movetext).
  - _category_ CONVENTION (TEST-PINNED: `parser.test.ts:94-96,119-121`).
  - _breaks_ — an alternative lexer emitting Outcome first would let the `[Result]` header win silently. (The _values_ are guarded: `isValidOutcome` `parser.ts:59`, orientation `parser.ts:53-54,70`.)
- **P-5 The `Start` tag parses to `number[]` via unguarded `JSON.parse`.**
  - _assumed at_ `parser.ts:69` (`JSON.parse(Start ?? "[]")`), consumed at `parser.ts:174` (`tree.position = headers.start ?? []`).
  - _maintained at_ — writers (`src/utils/chess.ts:224` `JSON.stringify`, repertoire UI).
  - _category_ CONVENTION (only `"null"` → `[]` pinned, `parser.test.ts:98-100`).
  - _breaks_ — malformed JSON → `SyntaxError` out of `parsePgnTokens` (loud); _valid but non-array_ JSON (`[Start "5"]`, `"{}"`) puts a number/object into `position` typed `number[]` → first `getNodeAtPath` iteration crashes "not iterable" — deferred crash. Cf. T-8 (start path validity).
- **P-6 Variations open after at least one move has been played.**
  - _assumed at_ `parser.ts:120` (`innerParsePgn(variation, prevNode.fen, root.halfMoves - 1)`).
  - _maintained at_ — nowhere; the grammar allows `(1. d4)` straight after the tags and pgn-reader emits `ParenOpen` there.
  - _category_ CONVENTION.
  - _breaks_ — at the root (`root.halfMoves = 0`), the variation root gets `-1`, so the variation's first move gets `halfMoves: 0` → renders `"0... d4"` and `getGameStats` counts it as Black. Concrete: `[Result "*"] (1. d4) *`.
- **P-7 NAGs/evals/clocks before a variation's first move are discarded; only comments survive as `startingComments`.**
  - _assumed at_ `parser.ts:121-136` (only `newTree.root.children[0]` is grafted; the variation's own root — carrying annotations, score, shapes, clock — is dropped; `:123-134` harvests only Comment tokens).
  - _category_ CONSTRUCTION + TEST-PINNED for the comment half (`parser.test.ts:268-272,318-338`).
  - _breaks_ — `( $1 d4 )` loses the `$1` on import; `(%eval …)` before the first move loses the score — silent loss on round-trip.
- **P-8 Unclosed variations are tolerated (the loop always advances).** — _assumed at_ `parser.ts:113-119` (`i++` every branch). _category_ TEST-PINNED (`parser.test.ts:312-316`).

### 3.2 Annotation ↔ NAG structures (extends T-14/T-15)

- **P-9 Rehydrated annotation strings are not guarded by the type system.**
  - _assumed at_ `src/adapters/session/treeSessionStorage.ts:40-45` (raw `JSON.parse as StoredTreeValue`, no zod — unlike tabs, `src/adapters/session/tabSchema.ts:40-45`); types guard _written_ code, not _rehydrated_ data.
  - _maintained at_ — the writers that produced the JSON (annotations sorted, nags valid).
  - _category_ CONVENTION.
  - _breaks_ — after an `Annotation` union rename, a stale string re-enters the store: parser sort comparator gets `undefined` → NaN → **silent mis-order**; `sortAnnotations`/`setAnnotation`/`getMoveText` → `undefined.nag` → **TypeError** on export or the next annotation toggle. `getGameStats` survives (gated by `isBasicAnnotation`, `src/utils/chess.ts:440`).
- **P-10 Every `NAG_INFO` value's canonical nag is the _lowest_ nag mapping to it (paired NAGs `$22/$23`, `$32/$33`, `$132/$133`, …).**
  - _assumed at_ `src/utils/chess.ts:82` (export always writes the canonical `$22` etc.), `parser.ts:138-139` (both NAGs map back to the same symbol).
  - _maintained at_ `src/domain/tree/annotation.ts:38-65`.
  - _category_ TEST-PINNED (`src/domain/tree/tests/annotation.test.ts:43-50` computes the min over `NAG_INFO`; `:22-26` pins the pairs).
  - _breaks_ — a new paired NAG added to `NAG_INFO` without updating `ANNOTATION_NAGS` makes export rewrite `$33` → `$32` — semantically stable but not byte-stable; the test catches drift. (Extends T-14's non-uniqueness note.)
- **P-11 Every `Annotation` is reachable from some `NAG_INFO` entry (except `""`).**
  - _assumed at_ the import path — an annotation with no NAG entry can never be parsed in, only set in the store.
  - _maintained at_ — nowhere (no exhaustiveness check maps union → `NAG_INFO`).
  - _category_ CONVENTION (`annotation.test.ts:28-31` pins `$0`/`$99` → undefined, i.e. `""` intentionally unreachable).
  - _breaks_ — a new union member + `ANNOTATION_NAGS` entry but no `NAG_INFO` entry yields an annotation the store can set and export but that never survives a PGN round-trip (re-imports as an unknown nag).
- **P-12 `node.annotations` dedup is writer-dependent; readers assume duplicates can't occur.**
  - _assumed at_ `getMoveText` (`src/utils/chess.ts:79-83` emits in array order), `getGameStats` counts (`chess.ts:439-446`).
  - _maintained at_ — `addAnalysis` dedups (`new Set`, `src/state/store/tree.ts:798`); the **parser does not** (`e4 $1 $1` → `["!","!"]`).
  - _category_ CONVENTION.
  - _breaks_ — duplicate glyphs export twice and count twice in accuracy stats.
- **P-13 The annotation sort comparator is total over distinct nags only.** — `sortAnnotations`' comparator never returns 0 (`src/state/store/tree.ts:816-818`); benign while all 26 nags are unique, an inconsistent comparator if two annotations ever share a nag. _category_ CONVENTION.
- **P-14 The two annotation sort orders agree** — the parser sorts by `ANNOTATION_NAGS` (`parser.ts:141`) while the store sorts by `ANNOTATION_INFO.nag` (`tree.ts:468,817`); _maintained at_ the derivation (`src/presentation/annotation.ts:44-53`); _category_ TEST-PINNED (`src/presentation/annotation.test.ts:40-45`). _breaks_ — divergence would make import order and store-toggle order differ silently.
- **P-15 `ANNOTATION_GROUPS` is intentionally partial (symbolic annotations ungrouped).** — _assumed at_ `setAnnotation`'s group-replacement filter (`tree.ts:462-466` — `!group` means "always keep"); _maintained at_ `src/domain/tree/annotation.ts:67-82` (`Partial<Record<…>>`); _category_ TEST-PINNED (`annotation.test.ts:66-70`; `presentation/annotation.test.ts:63-69`).

### 3.3 PGN export (`src/utils/chess.ts`)

- **P-16 Root `halfMoves` agrees with the FEN's fullmove number** — see **T-23** in §1 (the parser fixes it at `parser.ts:86`; `defaultTree`/`setFen` do not). Export readers: `chess.ts:63-64` (`isBlack`, `moveNumber`), `:159-160` (castling destination), `:441,448` (stats), `src/components/files/opening.ts:36-39` (inverse use). _closed 2026-12-09 (aggregate phase 1, via T-23)_ — follows T-23: `rootHalfMovesFromSetup` is the one derivation.
- **P-17 `getPGN`'s `path` indices are valid child indices at every level — but export does not tolerate staleness.**
  - _assumed at_ `src/utils/chess.ts:304,319` (`tree.children[path ? path[0] : 0]`).
  - _maintained at_ — callers (`CompleteMoveCell`'s render-time `movePath` `:114`, store `position`, `BoardControls.tsx:95-97`).
  - _category_ CONVENTION (TEST-PINNED for valid paths only: `chess.test.ts:298-300,330-340,754-766`).
  - _breaks_ — a stale `path[0]` past the last child → `getMoveText(undefined)` → TypeError on `tree.halfMoves` (`chess.ts:63`) — crash, not fallback. Contrast T-1: `getNodeAtPath` tolerates stale paths; `getPGN` doesn't, so navigation survives a delete that export crashes on.
- **P-18 Exported comment text contains no `}` (braces delimit PGN comments).**
  - _assumed at_ `chess.ts:66,92-133` (`{${comment}}`); Rust side `src-tauri/src/db/annotations.rs:128-131`.
  - _maintained at_ — the lexer for _parsed_ comments (pgn-reader ends a comment at the first `}`); `setComment` (`tree.ts:474-483`) stores arbitrary user text unescaped.
  - _category_ CONVENTION.
  - _breaks_ — user comment `"a}b"` → export `{a}b}` → re-import yields `"a"` plus a stray `"b}"` — silent truncation on round-trip. Same for DB-restored comments.
- **P-19 `node.score.value.type` is `"cp"` or `"mate"` on export.**
  - _assumed at_ `chess.ts:95-100` — `cp` goes through `formatScore`; the `else` branch hardcodes mate syntax `[%eval #N]`.
  - _maintained at_ — nowhere; `ScoreValue` also admits `"dtz"` (`src/domain/tree/types.ts:33-36`), which `formatScore` handles (`src/utils/score.ts:22`, pinned `score.test.ts:72-74`) but `getMoveText` never routes there. In practice the engine emits no dtz; dtz only appears in the chessdb explorer API (`src/utils/chessdb/api.ts:78,84`).
  - _category_ CONVENTION.
  - _breaks_ — a dtz score exports as `[%eval #N]` — silently mislabeled as mate N.
- **P-20 Child index 0 is the main line on export** — `chess.ts:284-285` (`children.slice(1)` = variations), `:304`, `:142-150` (`getLastMainlinePosition`), `:437-438` (stats). Same invariant as **T-7**; category CONSTRUCTION (parser pushes the first child as main, `parser.ts:152-159`; store unshifts, `tree.ts:613,731`). A tree built with a variation at index 0 exports it as the main line — silently.
- **P-21 Root-node glyph annotations are exportable — they are not.**
  - _assumed at_ `chess.ts:69` — the glyph/unknownNag block (`:78-87`) is inside `if (tree.san)`, and the root has `san: null`.
  - _maintained at_ — nowhere; the parser puts pre-first-move NAGs on `root.annotations` (`parser.ts:139`) and `addAnalysis` writes trend annotations onto the root (`tree.ts:792`, pinned `storeEdges.test.ts:146`).
  - _category_ CONVENTION (lossy).
  - _breaks_ — a root annotation is imported and stored but **silently dropped on every export** — the PGN loses it forever after one save. Root comment/score/shapes _are_ exported (`chess.ts:91-138` is not gated on `san`), so the loss is specifically glyphs.
- **P-22 `shape.brush` is defined and starts with R/G/Y/B.**
  - _assumed at_ `chess.ts:117,124` (`shape.brush![0].toUpperCase()`).
  - _maintained at_ — parser shapes always set `brush` from chessops colors (`parser.ts:103`; chessops' `parseComment` regex accepts only `[RGYB]…`); but Chessground shapes carry `brush?: string` and `setShapes` copies them verbatim (`tree.ts:736-754`).
  - _category_ CONVENTION (`shapes.test.ts` covers neither case).
  - _breaks_ — a brush-less shape → `undefined[0]` → TypeError on export; a brush like `"white"` → `%cal Wa1…` → chessops' regex silently drops the shape on re-import.
- **P-23 Header tag values are escape-safe and roster-ordered.** — _assumed at_ `chess.ts:231-238` (roster first, `\\`/`"` escaping); mirrors Rust `write_tag` (`annotations.rs:155-158`) and the lexer's unescape (pinned `lexer.rs:131-147`); _category_ TEST-PINNED (`chess.test.ts:242-284`). Residual CONVENTION: newlines inside tag values aren't escaped (pgn-reader is line-based); `other` is assumed never to contain roster keys (true via `parseHeaders` destructuring, `parser.ts:32-49`; a roster key in `other` would be silently overridden, `chess.ts:207-220`).
- **P-24 Clock units on export** — `TreeNode.clock`/`elapsedTime` are seconds (`chess.ts:102-107` `makeClk(tree.clock)`; parser assigns chessops seconds directly, `parser.ts:107-108`); the ms→s conversion lives in `createNode` (`src/domain/tree/tree.ts:71`). Same invariant as **T-6**; TEST-PINNED indirectly (`store.test.ts:870`: `clock: 180000` → 180 s).
  - _closed 2026-12-09 (aggregate phase 2)_ — the parser now wraps the chessops seconds via
    `sec()` and `TreeNode.clock` is typed `Seconds`, so export reads a branded value; the
    ms→s conversion is `toSeconds` at the node boundary. Residual: `elapsedTime` stays an
    unbranded seconds convention.

### 3.4 Lexer adapter & port

- **P-25 `toDomainToken` is compile-time exhaustive over the generated `Token` union.** — _GUARDED_: `src/adapters/tauri/pgnLexer.ts:6-20` (switch, no default, declared `PgnToken` return) + `src/bindings/generated.ts:581` — a new Rust token variant cannot slip through unmapped. **But** the Nag value passes through untouched, so the `$`-prefix contract (P-1) belongs to pgn-reader's Display, not this adapter — and the adapter's own test (`pgnLexer.test.ts:10,28`) uses `"1"`, proving the mapping layer neither knows nor checks the convention.
- **P-26 Lexer failures surface as `CommandError` and are mapped, not swallowed.** — _GUARDED_: `src/adapters/tauri/commandResult.ts:5-8` (`commandData` throws), `src/utils/chess.ts:385-389`; TEST-PINNED (`pgnLexer.test.ts:35-41`; `chess.test.ts:791-798`).

### 3.5 TCN & URL import

- **P-27 TCN move codes are even-length and every character is in `pieceEncoding`.**
  - _assumed at_ `src/adapters/network-imports/tcn.ts:12-13` (`indexOf`), `:24-30` (`parseSquare(...)!` — the non-null assertion lies for unknown chars).
  - _maintained at_ — `chessComGame.ts:46` (`moveList.match(/.{1,2}/g)`) and chess.com's alphabet.
  - _category_ CONVENTION (TEST-PINNED happy path + one failure: `tcn.test.ts:7-33`; `chessComGame.test.ts:82-83` pins `"\u0000"` rejects).
  - _breaks_ — unknown char → `indexOf` −1 → `pieceEncoding[-1]` undefined → `parseSquare("undefined1")` → undefined squares → `makeSan` returns `"--"` → `chess.play` throws → the whole import rejects. Odd-length `moveList` hits the same path on its last 1-char chunk. Note `decodeTCN` returns `decodedMoves[0]` typed `NormalMove` (`tcn.ts:35`) — `undefined` for an empty code, masked by the empty-`moveList` guard (`chessComGame.ts:47`). _validation 2026-12-08_ — the throw path is narrower than stated: a one-char chunk yields `undefined` destination squares (`"undefined0"`), and chessops can render rather than reject (`"m"` → `1. exa1 *`; `"mK"` → plausible-but-illegal `1. e5 *`). Only the NUL-only fixture rejects (inside `makeSan`); malformed TCN can succeed with illegal movetext.
- **P-28 TCN moves are legal, in order, from the standard start position.** — _assumed at_ `chessComGame.ts:55-62` (`Chess.default()`, `chess.play(move)` per move); _maintained at_ the chess.com API contract; _category_ CONVENTION. _breaks_ — a corrupted/variant `moveList` → throw (loud) or a `"--"` SAN written into the PGN that the app's own parser later skips (`parser.ts:146-148`) — silent move loss. _validation 2026-12-08_ — the throw is optional: `"qC"` emits `1. -- *` and `"mK"` emits illegal `1. e5 *`; the parser skips both from the standard start, potentially invalidating later moves — silent move loss without a throw.
- **P-29 The lichess game ID is its first 8 characters; the URL shape is `/game/export/<id>/<color?>`.** — _assumed at_ `src/adapters/network-imports/lichessGame.ts:7` (`gameId.slice(0, 8)`), `src/application/network-imports/getGameFromUrl.ts:52-56` (first path segment not in `["game","export","white","black"]`, `:4`); _maintained at_ lichess URL/ID conventions; _category_ CONVENTION + TEST-PINNED (`lichessGame.test.ts:15-21`; `getGameFromUrl.test.ts:97-109`). _breaks_ — an ID meaningful past char 8 truncates to the wrong game/404; `https://lichess.org/editor/AbCd1234` treats `"editor"` as the ID → 404 → throw. `new URL(url)` (`getGameFromUrl.ts:53`) throws a raw `TypeError` on a scheme-less URL, and `url.includes("chess.com")` precedence (`:47`) wins for any lichess URL containing that substring (pinned, `getGameFromUrl.test.ts:28-31`).

### Contrast — enforced invariants in PGN/annotations/imports

- Invalid moves are rejected loudly at the store boundary: `makeSan` returns `"--"` and `makeMove` bails (`src/state/store/tree.ts:573-574`) — an illegal board move never becomes a node.
- `toDomainToken` compile-time exhaustive over the `Token` union (P-25).
- Result/orientation/rating headers are normalized, never trusted: `isValidOutcome`/`isValidOrientation` (`parser.ts:51-59,70`), `parseRatingTag` (`parser.ts:13-20`) clamp garbage; export degrades out-of-range ratings to `"-"` (`chess.ts:202-204`). Pinned `parser.test.ts:80-113`, `chess.test.ts:121-181`.
- NAG values are capped at 255 by the toolchain (pgn-reader `Nag(u8)`, DB `Annotation::Nag(u8)`, `src-tauri/src/db/annotations.rs:77`) — `$256+` is a loud lex error, so `unknownNags` can never hold an un-exportable value.
- DB annotation anchors are bounds-checked in Rust (`annotations.rs:119-121`, test `:186-196`).
- `getPGN` short-circuits an empty export path (`chess.ts:265-267`); `getNodeAtPath` falls back to the last valid ancestor (`src/domain/tree/tree.ts:41`) — but only the navigation half tolerates staleness (P-17).
- Command errors are mapped, not swallowed (`commandResult.ts:6`; `chess.ts:385-389`, pinned `chess.test.ts:555-559,791-798`).
- FEN input is validated before tree creation in the import UI (`ImportModal.tsx:81-87`).

## 4. Rust backend (`src-tauri/src/**`)

### 4.1 DuckDB schema & game-row encoding

- **R-1 `GAME_COLUMNS` order, `StoredGame::database_values()` order, the `UPDATE games SET …` column list, and the `games` DDL column order (minus `id`) are the same ordering.**
  - _assumed at_ `src-tauri/src/db/schema.rs:15`, `src-tauri/src/db/games.rs:110`, `src-tauri/src/db/collection.rs:216` (`SELECT * EXCLUDE (id)` fed to the appender).
  - _maintained at_ `src-tauri/src/db/parse.rs:96` (`database_values`) — and nowhere mechanically.
  - _category_ CONSTRUCTION.
  - _breaks_ — the appender writes by position: swapping two same-typed columns (`white`/`black`, both VARCHAR) silently stores reversed data; the read path (`parse_normalized_game`, by name) hides the corruption. `db/testutil.rs:54` + `games.rs:169` + `collection.rs:332` would catch a white/black swap; nothing pins the full 16-column order.
  - _guard fit_ — a `debug_assert` comparing `GAME_COLUMNS.len()` against a fixture row, or building the UPDATE from `GAME_COLUMNS`.
- **R-2 `GAME_SELECT_COLUMNS` projects every column any row mapper reads by name.** — _assumed at_ `db/schema.rs:45`, `db/export.rs:44` (`row.get("white_title")`); _maintained at_ `db/schema.rs:36`; _category_ CONSTRUCTION; _breaks_ — a new `row.get("x")` without extending the projection → DuckDB "column not found" at the first query (loud, late).
- **R-3 `movedata` is always encoded at `CompressionLevel::Low` (the only level whose decoder supports variations) and is never NULL in practice.** — _assumed at_ `db/annotations.rs:11` (requires `Decoder::Naive`), `db/schema.rs:56` (reads non-null `Vec<u8>`); _maintained at_ `db/import.rs:47`, `db/parse.rs:141,383`; NULL-ness only because the appender always writes `Value::Blob` (DDL allows NULL; `db/stats.rs:54` filters defensively). _category_ CONVENTION. _breaks_ — another compression level → every read fails "Database move trees require LOW compression" and variations drop silently (`parse.rs:277`); a NULL row makes `parse_normalized_game` fail.
- **R-4 Annotation event anchors equal the token count of the decoded move text** (every token that is `(`, `)`, or doesn't end in `.` advances the counter; event 0 is the root). — _assumed at_ `db/annotations.rs:108`; _maintained at_ `db/parse.rs:197-206,440-445` (the two counters must count the same things); _category_ CONVENTION (partially TEST-PINNED `annotations.rs:170`). _breaks_ — if aixchess ever emitted move numbers differently, every comment/NAG lands after the wrong move; the `anchor > event` check (`annotations.rs:119`) catches only anchors _past_ the end, not misalignment inside the tree.
- **R-5 `0` in `white_rating`/`black_rating` means "unrated"; PGN export writes `-`, import normalizes back to `0`.** — _assumed at_ `db/export.rs:19`, `db/filters.rs:293` (`COALESCE(…_rating, 0)` in AverageElo sort); _maintained at_ `db/parse.rs:470`; _category_ CONVENTION (round-trip TEST-PINNED `db/tests.rs:150,173`). _breaks_ — a genuine rating of 0 is indistinguishable from unrated; a NULL-storing writer would export inconsistently with the sort/filter behaviour.
- **R-6 `utc_timestamp` is the single source of date/time; the wire date format is `YYYY.MM.DD` (dots) everywhere in the games path.** — _assumed at_ `db/schema.rs:36` (`strftime '%Y.%m.%d'`), `db/filters.rs:58,64` (`strptime`); _maintained at_ `db/parse.rs:541-568` (accepts `.` or `-` on import); _category_ CONVENTION (TEST-PINNED `db/tests.rs:124`, `games.rs:192`). _breaks_ — a date filter with dashes matches nothing (`strptime` → NULL → clause false → silently empty). Note `db/stats.rs:84` deliberately uses `%Y-%m-%d` for a display-only field — two formats coexist, pinned only by their consumers.
- **R-7 A NULL `fen` means "initial position" at every read site.** — _assumed at_ `db/filters.rs:228` (`COALESCE(fen, INITIAL_FEN)`), `db/schema.rs:54` (`unwrap_or(Fen::default())`), `db/annotations.rs:16-19` (`None => Chess::new()`), `db/legacy.rs:96-101`; _maintained at_ nowhere — four independent spellings of the same default; _category_ CONVENTION; _breaks_ — if one site changed its default, position search and game decode would disagree about the same row.
- **R-8 The `id` sequence's high-water mark survives compaction, and ids are the stable identity for collections/cancellation.** — _assumed at_ `db/collection.rs:26`, `db/games.rs:118`; _maintained at_ `db/maintenance.rs:74-84` (`COPY FROM DATABASE`); _category_ TEST-PINNED (`db/tests.rs:42`). _breaks_ — a reset sequence would let a re-inserted game reuse a deleted id; a stale selection would silently delete the wrong row.
- **R-9 `GameMove.clock` is the mover's time _before_ the move; `white_time`/`black_time` are the times _after_; take-back restores the clock from the last recorded move.** — _assumed at_ `game/controller.rs:295-315`; _maintained at_ `game/controller.rs:162-189` (capture pre-move, charge after `play_unchecked`, reset `last_tick`); _category_ TEST-PINNED (`controller.rs:657,1058`). _breaks_ — flipping either orientation makes take-back restore a pre-/post-increment time inconsistently with the displayed clock; the asymmetry is correct only because of the play-before-charge ordering at `controller.rs:170-178`.

### 4.2 Connection pool, caches, invalidation

- **R-10 The same database file is always referenced by the same lossy-path-string key; one pool (and one set of caches) per key.** — _assumed at_ `db/pool.rs:72` (`duckdb_pool_key`), `main.rs:83` (`pgn_offsets` re-implements the same `to_string_lossy` keying inline); _maintained at_ nowhere — callers pass whatever `PathBuf` the frontend sends; _category_ CONVENTION. _breaks_ — a relative/symlinked/re-cased path for the same file produces a second pool on the same DuckDB file (Windows handle conflict — the exact problem the `pool.rs:114-116` comment guards against — or two writers); two different non-UTF-8 paths collide into one key.
- **R-11 Holding the dashmap `Entry` across detection+creation serializes pool creation; a `None` value in `duckdb_connection_pool` means "compaction in progress".** — _assumed at_ `db/pool.rs:117-124`; _maintained at_ `db/maintenance.rs:57-59` (`take()` leaves the `None` marker) + `db/pool.rs:125-133`; _category_ TEST-PINNED (`pool.rs:217` concurrent-opens test); the `None`-marker error branch is CONSTRUCTION and near-unreachable (dashmap's `entry()` holds the shard lock, so concurrent same-shard callers block instead of observing the marker). _breaks_ — without entry-holding, two threads open the file (DuckDB Windows handle denial); without the marker, a caller could grab a pool mid-compaction. _closed 2026-12-09 (aggregate phase 3)_ — stated: the `None`-marker contract is now documented at `get_or_create_database_pool` (the `None` value in the map means "compaction in progress", the `None` returned means a legacy file, and a future "cache the None" optimization would collapse the two). Documentation-only closure — the invariant itself stays TEST-PINNED (concurrent-opens test) and CONSTRUCTION (the `None`-marker error branch).
- **R-12 Legacy SQLite databases are _not_ cached in the pool map — `is_sqlite` is re-probed on every access; the map's `None` is therefore unambiguous.** — _assumed at_ `db/pool.rs:126`; _maintained at_ nowhere; _category_ CONVENTION; _breaks_ — a future "cache the None" optimization would make `get_or_create_database_pool` report "being compacted" for legacy files. _closed 2026-12-09 (aggregate phase 3)_ — stated in the same doc comment: the `return Ok(None)` branch never inserts, so today's `None`s are unambiguous. Documentation-only closure — the invariant stays CONVENTION; the stated break is exactly what a future change must now notice.
- **R-13 Every writer of the `games` table holds a `DatabaseCacheInvalidation` guard for the duration of the write; the guard's double removal (on `new` and on `Drop`) covers caches created before _and during_ the write.** — _assumed at_ `db/pool.rs:184-206`; _maintained at_ all write sites (`db/games.rs:81,99,134`, `import.rs:41`, `maintenance.rs:112,150`, `collection.rs:88,204`; compaction removes caches directly `maintenance.rs:55-56`); _category_ CONSTRUCTION. _breaks_ — a new writer that forgets the guard leaves a stale player catalog and position cache until some other write invalidates. The guard does _not_ cancel a reader already holding an `Arc` clone: `search_position_inner` (`db/search.rs:102,118-121`) clones before `spawn_blocking`, so one in-flight search can serve results computed from a cache invalidated mid-flight — bounded staleness, by design but undocumented. _validation 2026-12-08_ — **refuted as "every writer"**: `collection.rs:85-89,201-205` create the guard _after_ `delete_ids`/`copy_ids` commit (a concurrent reader can repopulate a stale cache in the window); new-file conversion/copy build privately; compaction removes caches directly. The guard's own behaviour holds (`pool.rs:279-313`); the coverage claim does not. _closed 2026-12-09 (aggregate phase 3)_ — the two `collection.rs` sites reorder so the guard precedes `delete_ids`/`copy_ids` (the refutation was ordering, not guard behaviour); compaction now holds one `DatabaseCacheInvalidation` across `compact_db` instead of point-removing, so caches created mid-compaction are invalidated at drop. The `search.rs` bounded staleness stays by design — now documented. The window fix is ordering, which a serial test cannot interleave: the existing `player_catalog_invalidation_refreshes_imports_merges_and_deletions` pool test stays the pin.
- **R-14 The player catalog is a snapshot: a TEMP table on a cloned connection, rebuilt only when the cache is absent.** — _assumed at_ `db/pool.rs:154-172` (the `expect("player catalog initialized")` at `:171` is tautological — the `Some` is assigned two lines above); _maintained at_ the invalidation guard; SQL hardcodes `games(white, black, white_rating, black_rating)` (`pool.rs:161-168`); _category_ CONSTRUCTION (warm-path reuse TEST-PINNED `pool.rs:247`). _breaks_ — renaming a `games` column breaks catalog rebuild at runtime; a writer without the guard serves a stale roster. Also: `read_database_info` counts `COUNT(name)` including the `'Unknown'` bucket (`db/info.rs:48-52`) while `get_players` filters `name != 'Unknown'` (`db/players.rs:36`) — `player_count` and the player list disagree by design, with nothing stating it. _closed 2026-12-09 (aggregate phase 3)_ — the tautological `expect("player catalog initialized")` is gone (`ensure_player_catalog` returns the reference straight from `Option::insert`), and the count-vs-list disagreement is stated at `read_database_info`. Documented/stated closure — the snapshot semantics stay as audited (the hardcoded `games` columns remain a runtime risk, the guard remains the stale-roster defence).
- **R-15 The position-cache key (EPD of the position + the literal `where_sql` string) is finer-grained than everything the computed stats depend on, except the FEN's halfmove/fullmove counters.** — _assumed at_ `db/search.rs:48-54`, `search.rs:112-115` (the query embeds the _full_ FEN in `next_move_at_fen`); _maintained at_ nowhere — correctness rests on `next_move_at_fen` ignoring clock fields and EPD capturing the ep square in `EnPassantMode::Legal`; _category_ TEST-PINNED (key composition `search.rs:274`; eviction `search.rs:306`). _breaks_ — two queries differing only in FEN clocks share a cache entry (harmless today); if `next_move_at_fen` ever became clock-sensitive, the cache silently returns wrong stats. Eviction keeps `entries`/`order` in sync only because both are mutated together in `get_or_compute` (`search.rs:37-43`). _closed 2026-12-09 (aggregate phase 3)_ — documented at `get_or_compute`: the key granularity (EPD + the literal `where_sql`; clock-insensitive because `next_move_at_fen` ignores the clocks) and the entries/order-mutated-together invariant. Stated closure — stays TEST-PINNED (key composition and eviction tests pin both).
- **R-16 `state.aixchess_extension_path` is set before the first pool is created; the extension file exists and provides `matches_fen`, `scoutfish_query`, `next_move_at_fen`.** — _assumed at_ `db/pool.rs:94-104`, `db/filters.rs:159,165`, `db/search.rs:113`; _maintained at_ `main.rs:274-278` (tests set it manually, `db/testutil.rs:32-37`); _category_ CONVENTION; _breaks_ — the extension exists at the repo root and in `resource_dir`; a bundle that drops it fails at the first database query, not at startup.

### 4.3 `db_info` name-key convention

- **R-17 `db_info` keys are the lowercase literals `"title"`/`"description"`; the legacy SQLite format uses capitalized `"Title"`/`"Description"`, mapped during conversion.** — _assumed at_ `db/info.rs:60,64,94,98`, `db/import.rs:86-87`; _maintained at_ nowhere — bare string literals at ~8 sites, no enum or const; `db/legacy.rs:124-128` is the only place that knows both spellings; _category_ CONSTRUCTION. _breaks_ — `name` is the PRIMARY KEY and DuckDB string comparison is case-sensitive, so a typo (`"Title"`) silently creates a second row no reader sees — the title falls back to the filename with no error. _guard fit_ — a `const KEY_TITLE: &str` (or enum with `as_str`) used by all readers/writers.
- **R-18 `read_db_info` maps _every_ failure — missing table, missing key, conversion error — to `None`.** — _assumed at_ `db/info.rs:60-66`; _maintained at_ `db/schema.rs:111` (`.ok()`); _category_ CONVENTION; _breaks_ — a corrupted `db_info` table is indistinguishable from an absent one. Also `write_db_info` (`schema.rs:115-122`) is DELETE+INSERT without a transaction: a crash between the two leaves the key absent (self-healing on next write; a concurrent reader in that window sees no title).

### 4.4 Query builders & filter conventions

- **R-19 An invalid `exact` position FEN, an unknown `type_`, or an unknown `outcome`/`wanted_result` string silently drops the filter instead of erroring.** — _assumed at_ `db/filters.rs:152-170`, `filters.rs:235-242`, `filters.rs:40-42`; _maintained at_ nowhere (the frontend is trusted); _category_ TEST-PINNED for the skip behaviour itself (`filters.rs:447,345`), CONVENTION for the validity of incoming values; _breaks_ — `outcome: "1–0"` (en-dash) or `type_: "fuzzy"` produce an unfiltered/empty result set with no diagnostic. Also `PositionQueryJs.fen` is polymorphic: for `type_ == "scoutfish"` it carries a JSON move query, not a FEN (`filters.rs:162-167`, `db/models.rs:275-280`) — a field whose meaning depends on a sibling string field, checked nowhere.
- **R-20 `QueryOptions.page` is 1-based; `page_size` defaults to 25.** — _assumed at_ `db/games.rs:42-48`, `db/players.rs:57`, `db/tournaments.rs:48`; _maintained at_ nowhere; _category_ CONVENTION; _breaks_ — `page: 0` yields `OFFSET -25` (`filters.rs:253-257` computes `(p - 1) * size`) which DuckDB rejects — surfaced only because DuckDB is strict.
- **R-21 `GameSort::PlyCount` serializes as `"ply_count"` while every sibling is camelCase — the TS wire format is deliberately (or accidentally) mixed.** — _assumed at_ `db/models.rs:120-121`; _maintained at_ the generated `src/bindings/generated.ts` (debug-build export, `main.rs:202-208`); _category_ TEST-PINNED only via the generated bindings (no test asserts the rename); _breaks_ — a "cleanup" to `plyCount` silently breaks every frontend caller until regenerated bindings are committed.

### 4.5 Legacy SQLite format & legacy move encoding

- **R-22 Legacy detection is "first 16 bytes == `SQLite format 3\0`", implemented twice with different short-file behaviour.** — _assumed at_ `db/legacy.rs:25-33` (`UnexpectedEof` → `false`) and `puzzle.rs:15-19` (plain `read_exact?` → a <16-byte file is an _error_); _maintained at_ nowhere (duplicated logic); _category_ CONVENTION; _breaks_ — a truncated 10-byte file is "not legacy, try DuckDB" in `db` but "io error" in `puzzle`. The two detectors should be one function.
- **R-23 The released SQLite schema has `Info(Name,Value)`, `Players`, `Events`, `Sites`, and `Games` with the exact columns the conversion JOIN selects.** — _assumed at_ `db/legacy.rs:39-46,130-143` (14-column JOIN with casts); _maintained at_ the released format itself; fixture `legacy.rs:215-232`; _category_ CONSTRUCTION (TEST-PINNED `legacy.rs:244,281,333`); _breaks_ — a missing column fails `row.get` with a rusqlite error wrapped as "Legacy database: …"; `CAST(g.Round AS TEXT)` etc. exist because the legacy types are loose.
- **R-24 Legacy moves are indices into `chess.legal_moves()` at each position, and marker bytes 255/254/253/252 never collide with a move index (max legal moves < 252).** — _assumed at_ `db/legacy_encoding.rs:19-22`; _maintained at_ the released encoder (shakmaty's deterministic ordering) + chess itself (≤ ~218 legal moves); _category_ CONVENTION (TEST-PINNED `legacy_encoding.rs:362,427,553`); _breaks_ — an index ≥ 252 would be silently re-read as a marker; an ordering difference in the encoder mis-decodes every move after the first.
- **R-25 Legacy variation frames branch from `pre_move_positions` (the position before the last move), and the decoder's stack discipline is exact.** — _assumed at_ `db/legacy_encoding.rs:152-179,216-227`; _maintained at_ the released byte ordering (documented `legacy_encoding.rs:6-8`); _category_ CONVENTION (TEST-PINNED `legacy_encoding.rs:553` nested variations); _breaks_ — unbalanced markers error; a _different but balanced_ ordering silently attaches variations to the wrong parent.
- **R-26 Conversion publishes only a complete database: temp-dir build + `persist_noclobber`, and the source is opened read-only.** — _assumed at_ `db/legacy.rs:185-209` (guards `:186-196`, read-only `:36`); _category_ GUARDED-ish (TEST-PINNED `legacy.rs:244` — failed import leaves no destination and an untouched source).

### 4.6 UCI protocol expectations

- **R-27 The engine answers `uci` with a line starting `uciok` and `isready` with a line starting `readyok`; `wait_for` matches by `starts_with` and has no timeout.** — _assumed at_ `engine/process.rs:92-98,107-121`; _maintained at_ the engine binary; _category_ CONVENTION; _breaks_ — an engine that never answers hangs the command forever (no timeout anywhere); a dead pipe is caught (`next_line` → `None` → `Error::EngineDisconnected`, `engine/process.rs:113-115`), but a _silent live_ engine is not. `starts_with("uciok")` would also match a hypothetical `uciok-extended` line — harmless today.
- **R-28 Every `go` is eventually answered with exactly one `bestmove`; the game path and the analysis path fail differently when it doesn't come.** — _assumed at_ `engine/process.rs:154-163` (`wait_for_bestmove`, EOF → `EngineDisconnected`), `chess/analysis.rs:169-171` (break on `BestMove`); _maintained at_ the engine; _category_ CONVENTION; _breaks_ — in `game`, a missing bestmove ends as `Err` → engine task fails → `abandon_game` (`game/engine.rs:210-218`). In `analyze_game`, the reader loop only exits on `BestMove`/EOF and the cancel flag is checked _only between positions_ (`analysis.rs:107-112`): with `GoMode::Infinite` against a real engine (never sends bestmove unprompted), the analysis hangs on the first position and `cancel_analysis` is never observed — concretely, `analyze_game(id, engine, GoMode::Infinite, …)` with Stockfish spins forever reading info lines.
- **R-29 `position fen … moves …` sends moves normalized to be legal from the FEN (castling rewritten to the engine's expected king-target form), and the FEN's detected castling mode is pushed as `UCI_Chess960`, overriding any user-supplied value.** — _assumed at_ `engine/process.rs:131-139`, `engine/uci.rs:30-49`; _maintained at_ `chess/process.rs:62-68`, `game/engine.rs:31-42`; _category_ TEST-PINNED (`chess/process.rs:198,263`; `game/engine.rs:517`); _breaks_ — an illegal move errors loudly (`Error::IllegalUciMove`). But `normalize_polyglot_uci` (`game/book.rs:220-228`) maps only the four standard castling strings; a Chess960 polyglot book whose entries use rook-target keys (e.g. `e1d1`) would be silently dropped by the `filter_map` at `book.rs:377-385`.
- **R-30 `EngineProcess::set_options` tracks "already-sent" options by list equality and never re-sends an option already in `self.options.extra_options`; `UCI_Chess960` is excluded from that list to avoid duplication.** — _assumed at_ `chess/process.rs:79-83`; _maintained at_ same function (`self.options = options.clone()` `:89`); _category_ TEST-PINNED (`chess/process.rs:230,263`); _breaks_ — reordering `extra_options` changes which entries look "new" → a redundant `setoption` (harmless); a renamed option would be re-sent every position. The 50ms `sleep` after `stop` in `get_best_moves` (`chess/commands.rs:126`) is the timing-dependent cousin: it assumes the engine has quiesced so stale info lines can't interleave with the new search's lines under the same registry entry.
  - _closed 2026-12-09 (aggregate phase 5)_ — every analysis request carries a
    client-generated **search id** (the module-wide counter in `EvalListener`):
    `get_best_moves` takes it and echoes it on every `BestMovesPayload`
    (`searchId`); the listener correlates by id, so a stale search's lines can
    no longer decorate a new search's fen — the fen+moves equality is gone.
    The reader loop lives in the first call's frame, so the running process
    carries the current id (`EngineProcess::search_id`, adopted on the cached
    and restart paths) — pinned by
    `a_re_search_of_a_reused_process_echoes_the_new_search_id`. The 50 ms
    post-stop sleep stays: the id makes its staleness window harmless, the
    timing assumption is documented.

### 4.7 Engine-process lifecycle & registries

- **R-31 `engine_processes` (keyed `(tab, engine)`) is removed exactly when the read loop reaches EOF; an early `?` return inside the loop leaks the entry.** — _assumed at_ `chess/commands.rs:225`; _maintained at_ nowhere else — `reader.next_line().await?` (`commands.rs:146`) or `.emit(&app)?` (`commands.rs:192`) returning `Err` skips the removal; _category_ CONVENTION; _breaks_ — a leaked entry keeps a live engine (and its `Arc`) in the registry; a later `get_best_moves` with matching options hits the cache path (`commands.rs:117-122`) and returns `last_best_moves` forever with no reader draining the engine. `kill_engines`/`ExitRequested` eventually clean up; the exit path only `try_lock`s busy processes (`main.rs:322-326`) and relies on `BaseEngine::Drop` → `start_kill` (`engine/process.rs:170-174`).
- **R-32 `kill_engines(tab)` matches registry keys by _prefix_: `key.0.starts_with(&tab)`.** — _assumed at_ `chess/commands.rs:31`; _maintained at_ nowhere; _category_ CONVENTION; _breaks_ — tab ids `"board"` and `"board2"` are not independent — killing `"board"` also kills `"board2"`'s engines. Fine if tab ids are unique-or-hierarchical by construction; nothing states it (cf. S-4 tab-id uniqueness).
- **R-33 The `engine_thinking` claim + capacity-1 `move_notify` channel form a lost-notification-tolerant handshake: every engine-task completion re-checks claimability, so a dropped `try_send` is harmless.** — _assumed at_ `game/engine.rs:61-69`, `game/manager.rs:147-149` (`let _ = tx.try_send(())`); _maintained at_ `game/engine.rs:201-221` (task completion → `maybe_start_engine` again), `:223-227` (notify arm gated on `engine_task.is_none()`); _category_ CONVENTION; _breaks_ — removing the re-check after task completion could stall the engine for one full turn on a full-channel `try_send`. The `biased;` select at `game/engine.rs:189` additionally encodes "shutdown wins over an in-flight engine task" — without it, a replaced game's loop could finish its engine move before noticing shutdown (the `unreachable!()` at `:219` is safe precisely because the arm's future pends while `engine_task` is `None`).
- **R-34 A replaced game is shut down, not awaited: `start_game` removes the old controller, sends `true` on its watch channel, and spawns the replacement immediately.** — _assumed at_ `game/manager.rs:33-38`; _maintained at_ `game/engine.rs:191-199` (shutdown arm aborts the engine task, then `shutdown_engines` `:237-241`); _category_ CONVENTION (TEST-PINNED `game/manager.rs:613`); _breaks_ — two loops for the same `game_id` briefly overlap but share no state; the only cost is delayed engine termination.
- **R-35 `analyze_game`'s cancel flag is removed on cancel and on success — but leaked on every `?` error path.** — _assumed at_ `chess/analysis.rs:88-91` (insert), `:110,209` (removal); _maintained at_ nowhere for errors — `EngineProcess::new` failure (`analysis.rs:96`), FEN/move errors, `set_options`/`go` errors, `MissingReferenceDatabase` (`analysis.rs:204`) all return before the removal; _category_ CONVENTION; _breaks_ — a `DashMap` entry per failed analysis id accumulates for the app's lifetime; harmless unless ids are reused with the expectation of a fresh flag (they aren't — `insert` overwrites). A guard struct (like `DatabaseCacheInvalidation`) would fix it.
- **R-36 Events carry full snapshots, not deltas: `GameMoveEvent.moves` is the whole move list every time; `BestMovesPayload` carries the search's fen/moves so the frontend can correlate.** — _assumed at_ `game/manager.rs:131-137`, `game/engine.rs:327-333`, `chess/types.rs:26-35`; _category_ CONSTRUCTION; _breaks_ — nothing; but the frontend must treat each event as authoritative and must not assume event ordering delivers every intermediate state (a lost `move_notify` changes _when_ the engine thinks, not what the event contains).
  - _closed 2026-12-09 (aggregate phase 5)_ — events stay full snapshots; with
    the search id (R-30), "treat each event as authoritative" is checkable: the
    listener applies a payload only when its id is the current search's, so the
    newest event always wins and intermediate states may be skipped. The reused
    process's reader loop emits `proc.search_id`, updated on every re-search,
    so "current" survives process reuse. The `game_id` filter on the manager
    events was already in place (`startLiveGame`'s listeners drop other games'
    updates).

### 4.8 Eval / analysis / score conventions

- **R-37 `naive_eval` is oriented from the side to move; `build_analysis_fens` negates the post-move eval to compare both sides in the _mover's_ frame; the sacrifice flag is a >100cp drop.** — _assumed at_ `chess/eval.rs:65-75` (side-to-move orientation; `unwrap_or(i32::MIN)` for stalemate), `chess/analysis.rs:54-59` (`cur_eval = -naive_eval(&current_pos)`, flag `prev_eval > cur_eval + 100`); _category_ CONVENTION (TEST-PINNED `analysis.rs:333` hanging-queen test); _breaks_ — the orientation never crosses the TS boundary (`is_sacrifice` is a bool; engine scores are separately white-oriented), so a sign flip inside `eval.rs` would silently invert the sacrifice flag. The `-10000` checkmate sentinel (`eval.rs:15-17`) and `i32::MIN` stalemate value are only compared against each other via `+100` arithmetic, so they must stay on the same scale.
- **R-38 UCI info scores are from the side-to-move's perspective; `parse_uci_attrs` inverts them (cp, mate, wdl) to white's perspective whenever black is to move — so `BestMoves.score` is always white-oriented at the TS boundary.** — _assumed at_ `chess/uci.rs:9-20,66-68`; _maintained at_ same function; the position is rebuilt from `proc.options.fen` + the move prefix (`analysis.rs:150`, `commands.rs:150`), so `turn` is the side the engine actually searched for; _category_ TEST-PINNED (`chess/uci.rs:159,96`); _breaks_ — a caller passing a fen/moves pair that didn't match what was sent to the engine would flip the inversion for the wrong positions — `set_options` keeps them in sync (`chess/process.rs:85-101`), so this holds by construction.
- **R-39 The MultiPV batching protocol: the engine emits `multipv 1..N` lines per depth, `real_multipv = min(MultiPV option, legal move count)`, and a batch completes only when a line with `multipv == real_multipv` arrives after a contiguous run from 1.** — _assumed at_ `chess/commands.rs:157-197`, `chess/analysis.rs:152-165`; _maintained at_ the engine + `chess/process.rs:70-77` (TEST-PINNED `chess/process.rs:283`); _category_ CONVENTION; _breaks_ — an engine that ignores `MultiPV` never completes a batch: `best_moves` grows one entry per info line and the position yields an empty analysis — silent, unbounded. The `assert_eq!(proc.best_moves.len(), proc.real_multipv as usize)` at `analysis.rs:163` _looks_ like a guard but is tautological (the enclosing `if`s already force `len == multipv == real_multipv`); it pins the protocol only as documentation. Duplicate/gap-tolerant behaviour pinned by the fixture at `chess/testutil.rs:57-86`.
- **R-40 `analyze_game` force-overrides `MultiPV` to `2` on every position; `get_best_moves` skips lower/upper-bound scores while `analyze_game` keeps them.** — _assumed at_ `chess/analysis.rs:122-134`, `chess/commands.rs:152-156`; _category_ TEST-PINNED (force-2: `analysis.rs:399`) / CONVENTION (the bound-score asymmetry between the two consumers is undocumented); _breaks_ — a user-supplied `MultiPV` is silently discarded in analyses; bounded scores reach the TS layer from analyses but never from searches.
- **R-41 Novelty annotation marks at most one position per analysis: once `novelty_found` is set, all later positions skip the DB check and keep `novelty == false`.** — _assumed at_ `chess/analysis.rs:192-206`; _maintained at_ nowhere (no comment states the short-circuit; the test at `analysis.rs:470` has only one novel position, so it doesn't pin it); _category_ CONVENTION; _breaks_ — a caller expecting "every position flagged novel" gets only the first (the opening novelty). `annotate_novelties` without `reference_db` errors (`MissingReferenceDatabase`, `analysis.rs:204`) — guarded, but only on the first iteration.
- **R-42 `qsearch`'s capture sort assumes every `is_capture()` move has `capture() == Some(role)`.** — _assumed at_ `chess/eval.rs:44-48` (`a.capture().unwrap()`); _maintained at_ shakmaty 0.30's `Move` definition (`is_capture` = `Normal{capture:Some} | EnPassant`; `capture()` returns `Some(Pawn)` for en passant) — verified in the vendored source; _category_ GUARDED (by dependency, not by this crate); _breaks_ — a shakmaty version where `EnPassant` reported `capture() == None` would panic inside `naive_eval` on the first position with a legal ep capture.

### 4.9 Game controller, clock, book

- **R-43 Repetition keys on the first four FEN fields (board, side, castling, ep-in-`Legal`-mode), excluding halfmove/fullmove clocks.** — _assumed at_ `game/controller.rs:135-138` (`position_key`); _maintained at_ same function; history rebuilt identically in `apply_move` (`:172-173`), `apply_move_no_clock` (`:222-223`), `rebuild_position_from_moves` (`:283-293`); _category_ TEST-PINNED (`controller.rs:558,870,903`); _breaks_ — including the clocks breaks threefold detection across moves; excluding the ep square merges positions that differ only in ep rights. (Cf. the TS side's `getBoardState`, `src/state/store/tree.ts:631-633` — the same first-four-fields convention, re-implemented.)
- **R-44 A one-sided clock is legal: only the side with a clock can time out, and `GoMode::PlayersTime` pads the clockless side with `u32::MAX` ms.** — _assumed at_ `game/controller.rs:50-68,374-399`, `game/engine.rs:293-305`; _category_ TEST-PINNED (`controller.rs:531,713`) / CONVENTION for the `u32` cast; _breaks_ — times above ~49.7 days saturate at `u32::MAX` in the engine's `go wtime …` (harmless); an increment above `u32::MAX` would truncate (absurd in practice).
- **R-45 Turn and color are the strings `"white"`/`"black"` across the command boundary; anything else is `Error::InvalidColor`.** — _assumed at_ `game/manager.rs:210-218,263-267`, `game/commands.rs:57-64`; _maintained at_ nowhere (no enum at the boundary; `GameState.turn` is produced at `controller.rs:102-106`); _category_ CONVENTION (TEST-PINNED for the error: `game/commands.rs:127`); _breaks_ — `"White"` (capitalized) errors rather than matching — the guard makes it loud.
- **R-46 The polyglot book is consulted only below `polyglot_max_ply` (counting initial moves), and book moves are re-validated against the _current_ position after a second lock acquisition.** — _assumed at_ `game/book.rs:362-394`, `game/engine.rs:351-372` (read-then-write with `turn` re-check); _maintained at_ `book.rs:327` (`max_ply.max(1)`), `engine.rs:367`; _category_ TEST-PINNED (`game/engine.rs:457,484`; `book.rs:691`); _breaks_ — without the re-check, a take-back between the read and the write would apply a book move to a position it wasn't chosen for.
  - _closed 2026-12-09 (aggregate phase 5)_ — the re-check compares the
    controller's **generation** counter (bumped by every applied move and
    take-back) instead of the turn: an even-ply take-back restores the turn
    the book move was chosen for and slips past a turn check; the generation
    does not survive it.
- **R-47 `take_back_move`'s pop rule: with a human-vs-engine config, pop two plies iff it's the human's turn, else one; `ply: Some(n)` truncates to exactly `n` and requires `n < moves.len()`.** — _assumed at_ `game/controller.rs:248-278`; _maintained at_ same function; `engine_thinking` is force-cleared (`:274`); _category_ TEST-PINNED (`controller.rs:946-1055` — six tests covering every configuration); _breaks_ — nothing silent; the in-flight engine task's move is discarded by the turn re-check at `game/engine.rs:401-403`.
  - _closed 2026-12-09 (aggregate phase 5)_ — the discard now runs through
    `engine_reply_is_current`, which compares the **generation**: the old
    turn re-check let an in-flight reply through after an even-ply take-back
    (the turn survives, the position version does not). Pinned by
    `engine_reply_is_discarded_after_an_even_ply_take_back` and
    `generation_versions_every_move_and_take_back`.

### 4.10 PGN file handling & the offset cache

- **R-48 `pgn_offsets` (byte offsets every 100 games) is written only by `count_pgn_games`; `delete_game` and `write_game` mutate the file without updating or invalidating the cache.** — _assumed at_ `pgn.rs:34-60` (`offset_by_index` trusts the cached offsets), `pgn.rs:181` (the only `insert`); _maintained at_ nowhere — only the frontend re-calling `count_pgn_games` keeps it true; _category_ CONVENTION; _breaks_ — count a 250-game file (offsets = starts of games 100 and 200), `delete_game(5)`, then `read_games(100, 104)`: the seek lands `len(game5)` bytes into what is now game 100, so the first returned "game" is a fragment. `write_game(n, …)` with a different-length PGN corrupts every offset after `n` the same way.
- **R-49 PGN game boundaries are "a line starting with `[` outside `{}` comments"; games are the content between such boundaries.** — _assumed at_ `pgn.rs:84-103` (`skip_games`), `pgn.rs:122-136` (`read_game`); _maintained at_ the writer paths (`db/export.rs:61-66`, `pgn.rs:268`) which always emit headers first; _category_ CONSTRUCTION; _breaks_ — a movetext line starting with `[` (handled by the `in_comment` flag) or a header indented with spaces would split/merge games; `skip_games` also `continue`s on read errors without clearing `line` (`pgn.rs:76-78`), which can double-count a line's bytes into the next `read_line`.
- **R-50 `read_games(start, end)` requires `end >= start` (capacity) and treats the range as inclusive.** — _assumed at_ `pgn.rs:199` (`Vec::with_capacity((end - start) as usize)`); _maintained at_ nowhere; _category_ CONVENTION; _breaks_ — `end < start` wraps the `i32` subtraction to a huge `usize` → an exabyte allocation (abort), before the empty `start..=end` loop could save it.
- **R-51 `lexer::lex_pgn` returns tokens for the _first_ game only.** — _assumed at_ `lexer.rs:122` (`reader.read_game`); _maintained at_ nowhere; _category_ CONVENTION; _breaks_ — a multi-game input silently yields only the first game's tokens; the frontend must lex per game. (Cf. P-1: the `$`-prefix convention originates in pgn-reader's `Nag` Display used here.)

### 4.11 Standalone commands (opening, puzzle, oauth, fs, sound, vision, progress, main)

- **R-52 `get_opening_from_name` assumes every name-resolvable opening has a `pgn` — false for "Starting Position", "Empty Board", and every FRC entry.** — _assumed at_ `opening.rs:61` (`.expect("opening without pgn")`); _maintained at_ nowhere — the `pgn: None` entries are constructed at `opening.rs:122-134,160-165`; _category_ CONVENTION; _breaks_ — `get_opening_from_fen(startpos)` returns `"Starting Position"` (`opening.rs:76-82`) and `search_opening_name` can return it too (`opening.rs:109-112`) — a frontend that feeds either result back into `get_opening_from_name` panics the command. **The most reachable latent panic in scope.** _validation 2026-12-08_ — reachable through the registered IPC command, but `src/bindings/generated.ts:115-119` shows **no production caller**, and `FenSearch.tsx:54-65` consumes the _search_ result's FEN instead — the "most reachable" ranking is unsupported; a directly wired call still panics.
- **R-53 The opening TSV data is well-formed: every row deserializes, and every SAN token that parses is also legal from the replayed position.** — _assumed at_ `opening.rs:139` (`expect("Failed to deserialize opening")`), `opening.rs:143` (`expect("legal move")`), `opening.rs:111` (`Fen::try_from_setup(...).unwrap()`); _maintained at_ the bundled `data/*.tsv` files; _category_ CONSTRUCTION; _breaks_ — all three panic during `lazy_static` initialization — the first bad row poisons `OPENINGS` and _every_ subsequent access re-panics (a data error becomes a total module failure, not a skipped row). Non-SAN tokens are silently skipped via `if let Ok(san)` (`opening.rs:142`), which is what makes the format forgiving.
- **R-54 The puzzle cache refetches whenever file/min/max/theme changes _or the cache is empty_, and the puzzle DB has `puzzles`, `puzzle_themes`, `themes` with the queried columns.** — _assumed at_ `puzzle.rs:62-67,70-81`; _maintained at_ the released DuckDB puzzle database; global `PUZZLE_CACHE` `puzzle.rs:33`; _category_ CONVENTION; _breaks_ — an empty result set makes every `get_puzzle` call re-query (correct but chatty); `delete_puzzle_database` clears the cache only when `cache.file == file` (`puzzle.rs:183-185`); legacy puzzle DBs error with a "download the latest" message (`puzzle.rs:22-26`) — guarded.
- **R-55 The OAuth callback port stays free between discovery and bind, and the token exchange never fails.** — _assumed at_ `oauth.rs:31-37` (`get_available_addr` binds `:0`, drops the listener, returns the addr), `oauth.rs:125-127` (`axum::Server::bind`); _maintained at_ nowhere — TOCTOU window between drop and re-bind; the serve error is swallowed (`let _ =`); _category_ CONVENTION; _breaks_ — if another process takes the port, `run_server` fails silently and the `/callback` never arrives (auth hangs with no error). Inside the handler, `exchange_code(...).await.unwrap()` (`oauth.rs:112`) and `app.emit(...).unwrap()` (`oauth.rs:115`) panic the axum task on network/emit failure; a CSRF mismatch returns "authorized" without emitting a token (`oauth.rs:97-100`) — silently.
- **R-56 The Bearer token is a valid HTTP header value.** — _assumed at_ `fs.rs:41` (`format!("Bearer {token}").parse().unwrap()`); _maintained at_ the OAuth token source; _category_ CONVENTION; _breaks_ — a token containing a control character panics `download_file` instead of returning an error.
- **R-57 `get_sound_server_port` returns 0 on non-Linux, meaning "no sound server"; the frontend must treat 0 as absent.** — _assumed at_ `sound.rs:143-149`, `main.rs:303-304`; _maintained at_ nowhere; _category_ CONVENTION; _breaks_ — a frontend that fetches `http://127.0.0.1:0/…` on macOS/Windows gets whatever port 0 resolves to rather than a signal. (TS side: `src/utils/sound.ts:34` throws "Failed to get sound server port".)
- **R-58 The vision model is a process-wide singleton loaded under a global mutex; the bundled safetensors has exactly the expected tensor names/shapes (12 encoder blocks, 4 decoder, `pos_embed` = 1+37×37 rows, patch 14×14, head 13 classes).** — _assumed at_ `vision.rs:26,298-333,124-126` (`logits.len() == 64*13` + finiteness check); _maintained at_ `vision.rs:33-39` (lazy load, `Result`-mapped errors); _category_ GUARDED-ish (shape mismatch → `Err`, not panic; the `ok_or` at `vision.rs:39` is tautological); _breaks_ — the whole recognition is serialized by the global lock (one image at a time); `recognize` holds the lock across `preprocess` (`vision.rs:29-32`).
- **R-59 `Error` crosses the Tauri boundary as its `Display` string, and every command error is user-facing text.** — _assumed at_ `error.rs:187-194` (`serialize_str`), `error.rs:196-203`; _category_ CONSTRUCTION; _breaks_ — the TS side can only match on message text (e.g. `"Analysis cancelled"`); adding a variant without an `#[error(...)]` string is a compile error, but rewording a message silently changes the frontend's string matching.
- **R-60 `close_splashscreen` assumes a window labeled `main` exists; the debug-build TS export assumes `../src/bindings/` is writable.** — _assumed at_ `main.rs:97-99` (`.expect("no window labeled 'main' found")` + `.show().unwrap()`), `main.rs:202-208` (`.expect("Failed to export types")`); _maintained at_ the Tauri config and the repo layout; _category_ CONSTRUCTION; _breaks_ — a renamed window or a read-only checkout panics at startup / on first call respectively.

### Contrast — enforced invariants in the Rust backend

- Pool creation is serialized and single: `get_or_create_database_pool` holds the dashmap `Entry` through legacy-detection and creation — TEST-PINNED `db/pool.rs:217` (exactly one creation under an 8-thread barrier).
- Cache invalidation brackets every `games` writer: `DatabaseCacheInvalidation` removes caches on both `new` and `Drop` (`db/pool.rs:190-205`); all eight write sites hold it — TEST-PINNED `db/pool.rs:279`.
- Collection deletion is atomic against a stale selection: `delete_ids` compares `COUNT(DISTINCT id)` with the affected-row count and rolls back on mismatch (`db/collection.rs:95-113`) — TEST-PINNED `collection.rs:258`.
- SQL string interpolation is escaped: `sql_literal` doubles single quotes, used by every clause builder (`db/filters.rs:20-22`) — TEST-PINNED (`filters.rs:309,316` exercises `O'Brien`).
- Engine disconnect is loud on the synchronous paths: `wait_for`/`wait_for_bestmove` map EOF to `Error::EngineDisconnected` (`engine/process.rs:113-115,162`); `game_loop` converts an engine-task failure into an Abandonment (`game/engine.rs:210-218`) — TEST-PINNED `game/engine.rs:690`.
- Invalid positions are rejected before spawning or reconfiguring an engine (`chess/commands.rs:104-111`) — TEST-PINNED `commands.rs:352,371`.
- Legacy conversion publishes atomically (temp-dir + `persist_noclobber` + read-only source, `db/legacy.rs:185-209`) — TEST-PINNED `legacy.rs:244`.
- Move legality is checked everywhere a move enters the system: `apply_move`, `apply_uci_moves`, `normalize_uci_moves_for_fen`, `build_analysis_fens` all return `Result` (`game/controller.rs:157-158`, `engine/uci.rs:15-22`, `chess/analysis.rs:48-49`) — TEST-PINNED across all four modules.

## 5. State, tabs & session (`src/state/**`, `src/utils/tabs.ts`, `src/utils/session.ts`, `src/adapters/session/**`)

### 5.1 Tab identity & selection

- **S-1 `activeTabAtom` always identifies a tab in `tabsAtom` (or is `null`).**
  - _assumed at_ `src/state/atoms/tabs.ts:32` (`tabs.find`), `src/state/atoms/engineAnalysis.ts:140` (`get(activeTabAtom)!`).
  - _maintained at_ — writers pair every id-changing write with an activate: `src/utils/tabs.ts:79-80`, `src/state/adapters/jotaiTabs.ts:26-33`, `src/application/files/openFile.ts:81-82`, `src/components/tabs/BoardsPage.tsx:69-81` (closeTab reassigns active _before_ filtering).
  - _category_ CONVENTION (the tolerated dangling state is TEST-PINNED: `src/state/atoms/tabs.test.ts:29-33`).
  - _breaks_ — `currentTabAtom` → `undefined`; every `tabValue` atom throws "No tab selected"; **reverse tab-cycle crashes**: `cycleTabs(true)` with a dangling active does `tabs[index - 1].value` with `index === -1` → `tabs[-2]` → TypeError (`BoardsPage.tsx:93-100`, verified in-session). Concrete path: sessionStorage `"tabs"` corrupted → zod resets tabs to `[firstTab]` with a _fresh_ random id (`persistedAtoms.session.test.ts:51-63` pins the reset, not the re-pairing) while `"activeTab"` still holds last session's id → dangling on boot; nothing repairs it until the user clicks a tab.
  - _closed 2026-12-09 (aggregate phase 4)_ — `repairedActiveTabId` (`src/state/atoms/tabs.ts`) re-pairs a dangling (or null-with-tabs) active id to the first tab, `null` with no tabs, and the `useRepairedActiveTab` hook applies it at boot (BoardsPage mounts it); `cycleTabs` moved to the pure `cycledTabValue`, which cycles a dangling active to the first/last tab instead of `tabs[-2]`. Pinned: the corrupted-sessionStorage boot runs through the hook — `useRepairedActiveTab.test.tsx` mounts a minimal harness with the corrupted `"tabs"` + stale `"activeTab"` and asserts the re-pairing after one `act` (the reset itself stays pinned in `persistedAtoms.session.test.ts`) — plus the helper pins (`tabs.test.ts`).
- **S-2 The `currentTabAtom` setter replaces the active tab in place, preserving `value`.**
  - _assumed at_ `src/state/atoms/tabs.ts:39-44` (map-replace keyed by `activeTab`).
  - _maintained at_ — every writer spreads `...prev` (`ImportModal.tsx:147-159`, `FileInfo.tsx:41-55`, `BoardAnalysis.tsx:97-112`).
  - _category_ CONSTRUCTION.
  - _breaks_ — a replacement with a different `value` orphans `activeTabAtom` (dangling again); when `activeTab` already dangles, the map matches nothing and **the write is silently lost** (accepted behaviour, pinned at `tabs.test.ts:46-51`). The updater path asserts non-null: `newValue(get(currentTabAtom)!)` (`tabs.ts:38`) → an updater receives `undefined` when dangling, so `{...prev, name}` silently becomes `{name}`.
  - _closed 2026-12-09 (aggregate phase 4)_ — the setter no-ops on a dangling selection for **both** paths: the value path keeps the pinned lost-write behaviour and the updater is never called with `undefined` (the `{...prev, name}` → `{name}` collapse is gone); the updater-dangling no-op is pinned (`tabs.test.ts`).
- **S-3 `tabsAtom` is never empty.**
  - _assumed at_ `BoardsPage.tsx:89-91` (`selectTab` → `tabs[Math.min(index, tabs.length - 1)].value` → `tabs[-1].value` when empty), all `tabValue` atoms.
  - _maintained at_ — `BoardsPage.tsx:45-53` (effect recreates a tab when `tabs.length === 0`); closeTab sets active to `null` for the last tab (`:78`).
  - _category_ CONVENTION.
  - _breaks_ — transient empty window between close and effect; a hotkey landing in it crashes on `tabs[-1].value`.
- **S-4 Tab ids (`tab.value`) are unique.**
  - _assumed at_ `src/state/atoms/tabs.ts:32` (find), `BoardsPage.tsx:237,285` (React keys), `src/application/tabs/placeTab.ts:4`.
  - _maintained at_ — **nowhere**; `genID()` is random 8-hex (`src/application/tabs/id.ts:1-6`); neither `tabSchema` (`src/adapters/session/tabSchema.ts:40-45`) nor any writer checks uniqueness.
  - _category_ CONVENTION.
  - _breaks_ — duplicate ids → find/findIndex pick the first; two tabs share one per-tab atom slot and one React key; rename/duplicate/close acts on both. Birthday collision is rare (~65k tabs) but silent.
- **S-5 The module-level `firstTab` object is the shared default of both `tabsAtom` and `activeTabAtom`, and some writers mutate tabs in place.**
  - _assumed at_ `src/state/atoms/tabs.ts:7-14,16-26`.
  - _maintained at_ — `NewTabHome.tsx:183-189,198-204,231-237` mutate the found tab object (`tab.name = …; return [...prev]`).
  - _category_ CONVENTION (latent).
  - _breaks_ — on a fresh session the default tab _is_ `firstTab`, so a NewTabHome click mutates the module constant; a later `createStore()` (tests) or RESET sees a mutated "default". In-place mutation only re-renders because `[...prev]` changes array identity. Cf. T-17 (the store mutates caller-owned `path` arrays) — the same ownership-blindness theme.
- **S-6 Tab/active-tab storage is read only on mount (no `getOnInit`) — a direct `store.set` before mount clobbers persisted state.**
  - _assumed at_ `src/state/adapters/jotaiTabs.ts:28` (`store.set(tabsAtom, previous => placeTab(previous, tab))` — `previous` is the _current atom value_).
  - _maintained at_ — nothing: `src/utils/files.ts:35-44` (`openFileCommandLine`) writes the default store directly and `src/utils/launch.ts:19-21` runs it _before_ `navigateToBoard()`.
  - _category_ CONVENTION (no-getOnInit behaviour itself TEST-PINNED at `persistedAtoms.session.test.ts:42-49`).
  - _breaks_ — if the CLI/deep-link open fires before BoardsPage subscribes, `previous` is the default `[firstTab]` and the restored session's tabs are lost. Today it survives because the app boots on "/" and BoardsPage mounts during startup; the ordering is not guaranteed anywhere.
- **S-7 A lone "new" placeholder is replaced, not appended.** — _maintained at_ `src/application/tabs/placeTab.ts:4-6`, the single choke point for `src/utils/tabs.ts:79` and `jotaiTabs.ts:28`. _category_ GUARDED-by-construction + TEST-PINNED (`src/utils/tests/tabs.test.ts:332-341`). A writer bypassing it (`duplicateTab` appends directly, `BoardsPage.tsx:133-141` — intentionally) leaves stale placeholders.

### 5.2 `tabScoped.ts` — guarded core, unguarded neighbours

- **S-8 "A current tab exists whenever a per-tab atom is read or written."** — _GUARDED_: the two `"No tab selected"` throws (`src/state/atoms/tabScoped.ts:11,17`) cover ~20 `tabValue` atoms (`game.ts:69,77,80`; `boardView.ts:15-40`; `notationView.ts:6-22`; `practice.ts:62-94`; `puzzles.ts:19,22`; `databasePanel.ts:40-48`); TEST-PINNED for get and set (`tabScopedAtoms.test.ts:197-202`). The throw lands inside a React render — loud, not silently wrong.
- **S-9 Per-tab isolation — a tab's atom value survives switches and never leaks.** — _maintained at_ `tabScoped.ts:12,20` (family key = `tab.value`) + per-family defaults; TEST-PINNED (`tabScopedAtoms.test.ts:172-190`). _stays 2026-12-09 (aggregate phase 4)_ — phase 4 added no cross-tab reader or writer; the family key remains the isolation boundary and the pin unchanged.
- **S-10 `currentTabSelectedAtom` (tabFamily) falls back to the global `defaultPanelTabAtom` until a tab writes its own.** — _maintained at_ `src/state/atoms/boardView.ts:28-31`; TEST-PINNED (`tabScopedAtoms.test.ts:205-220`). Consequence: changing the global default retroactively changes every never-written tab — documented as intended (`boardView.ts:26-27`). _stays 2026-12-09 (aggregate phase 4)_ — the fallback is intended and phase 4 touched no boardView reader.
- **S-11 (Unguarded neighbour) `activeTab` is non-null wherever family atoms are keyed by it.**
  - _assumed at_ `engineAnalysis.ts:140,157` (`get(activeTabAtom)!`); `EvalListener.tsx:128,130,136,213,221,239`; `DetachedEval.tsx:74,78`; `useEngineSettings.ts:21`; `useStartGame.ts:64` (passes `string | null` as `activeTabId`).
  - _maintained at_ — nowhere; safety comes solely from "these components mount only inside the active tab's panel" (`BoardsPage.tsx:201` `keepMounted={false}`, `:284-288`).
  - _category_ CONVENTION.
  - _breaks_ — a future global consumer keys the family with `null` — settings/moves silently attributed to a phantom "null" tab instead of throwing (contrast: `bestMovesFamily`/`firstEngineWithLinesFamily` _do_ guard null tab, `engineAnalysis.ts:28-29,75-76`, TEST-PINNED `engineAnalysis.test.ts:228-232,292-297`). `useStartGame` with null activeTab registers the backend game as `"null-game"` (`src/application/game/startGame.ts:204`) while closeTab aborts `` `${tabId}-game` `` (`BoardsPage.tsx:83`) — a game the backend knows under an id nothing will ever abort.
- **S-12 Readers of `currentTabAtom` handle `undefined`.** — _assumed at_ `Board.tsx:725-726`, `BoardAnalysis.tsx:56-59`, `CompleteMoveCell.tsx:79`, `FileInfo.tsx:17-18`, `DatabasePanel.tsx:153`; _maintained at_ the readers themselves (optional chaining; null-tolerant `getTabFile`/`getTabGameNumber`, `src/utils/tabs.ts:19-33`). _category_ CONVENTION — the `!` assertions above bypass the type. _breaks_ — `DatabasePanel.tsx:186` papers over it with `tab?.value || ""`: an empty-string tab id reaches the backend position search (its cancellation key).

### 5.3 Game setup & per-tab game state

- **S-13 `currentPlayersAtom`'s default `{white: {}, black: {}}` is "an OpponentSettings" only by cast.**
  - _assumed at_ `src/state/atoms/game.ts:71-76` (`{} as OpponentSettings`); read at `GameSidePanel.tsx:30-32` (`players.white.type === "engine"`), `:96-102`, `:134-136`.
  - _maintained at_ — nowhere; `type` is `undefined` until startGame writes real settings (`useStartGame.ts:74-80`).
  - _category_ CONVENTION (default shape TEST-PINNED at `tabScopedAtoms.test.ts:146-150`).
  - _breaks_ — `undefined !== "engine"` reads as human — works by accident; any reader matching exhaustively on `players.white.type` throws on the default.
- **S-14 startGame's tab-scoped writes and its tab rename target the _same_ tab.**
  - _assumed at_ `useStartGame.ts:45` (activeTab captured at render), `:74-80` (`setPlayers`/`setGameId` are `tabValue` atoms → resolve `currentTabAtom` at **write time**), `:88-92` (`setTabs` rename keyed by the **captured** activeTab).
  - _maintained at_ — nowhere.
  - _category_ CONVENTION.
  - _breaks_ — click Start, switch tab during the `await` → backend game registers under the old tab and the rename lands on the old tab, but `currentGameIdAtom`/`currentPlayersAtom` land on the _new_ active tab → tab B shows a game it doesn't own. No-switch case TEST-PINNED (`useStartGame.test.tsx:74-176`).
  - _closed 2026-12-09 (aggregate phase 4)_ — `useStartGame` routes the players/game-id/phase writes through the exported families (`playersFamily`/`gameIdFamily`/`gameStateFamily`) keyed by the **render-captured** tab id, so a mid-await tab switch lands every write on the originating tab, matching the rename. The mid-await pin is re-fit to the new contract; the no-switch pin stays green.

### 5.4 Engine analysis & engines list

- **S-15 Engine-moves map keys follow the stringly-typed `${fen}:${moves.join(",")}` / `${swapMove(fen)}:` convention.**
  - _assumed at_ writers `EvalListener.tsx:158,230` (+ delete variants `:159-163`, `:96`); readers `engineAnalysis.ts:46-47,93-94`, `DetachedEval.tsx:105`.
  - _maintained at_ — nowhere; no shared helper; the trailing-colon `swapMove` form appears in five places.
  - _category_ CONVENTION (both sides TEST-PINNED: `engineAnalysis.test.ts:120-169,299-311`).
  - _breaks_ — a writer changing the key format silently misses lookups → empty eval panel / missing arrows, no error.
- **S-16 `bestMovesFamily` result keys are the index in `engines.filter(loaded)` order, and readers map that index to arrow colours.**
  - _assumed at_ `src/components/boards/evalArrows.ts:59-63`; _maintained at_ — both sides iterate the same filter (`engineAnalysis.ts:34-66`). _category_ CONVENTION; >4 engines guarded by `if (colors)` (`evalArrows.ts:62`). _breaks_ — engine order changes permute arrow colours.
- **S-17 Engine ids are unique within `enginesAtom`.**
  - _assumed at_ family keys (`engineAnalysis.ts:13-22,105-130`), `DetachedEval.tsx:30`, `useEngineSettings.ts:41`.
  - _maintained at_ — load-time duplicate rename (`src/state/atoms/engines.ts:63-73`, TEST-PINNED `persistedAtoms.engines.test.ts:88-98`) + `crypto.randomUUID()` at write (`AddEngine.tsx:52`). A direct `set(enginesAtom, [dupes])` is unchecked.
  - _category_ TEST-PINNED at load / CONSTRUCTION at write.
  - _breaks_ — duplicate ids → two engines share one moves/settings atom. Note `localEngineSchema.id` has `.default(() => crypto.randomUUID())` (`src/utils/engines.ts:36,54`) — an entry persisted without an id gets a **fresh id on every load**, so external references to it dangle across reloads.
- **S-18 `tabEngineSettingsFamily` is keyed by (tab, engineId) only — first creation wins for defaults.**
  - _assumed at_ every reader passing `defaultSettings`/`defaultGo` (`EvalListener.tsx:131-138`, `DetachedEval.tsx:69-76`, `useEngineSettings.ts:16-23`, `engineAnalysis.ts:139-144,156-161`); the equality fn ignores defaults (`engineAnalysis.ts:129`).
  - _category_ TEST-PINNED (`engineAnalysis.test.ts:343-378`).
  - _breaks_ — a reader that creates the atom with different defaults first silently mis-seeds settings for every other reader of that (tab, engine).
- **S-19 `enginesFileStorage.removeItem` writes `"[]"` instead of deleting the file** (`src/state/atoms/engines.ts:53-60`). _category_ CONSTRUCTION (intentional; a missing file also loads as `[]`, `:41-47`); unpinned by tests.

### 5.5 Database view store ↔ atoms

- **S-20 When `store.database` is set, its file exists and is a success database.**
  - _assumed at_ query paths in the database panels; `DatabaseCompactor` re-checks (`SelectedDatabasePanel.tsx:420-424` — the one place a store's neighbour atom is consulted).
  - _maintained at_ — callers: `InfoPanel.tsx:96-101` requires `dbInfo.type === "success"` before `setDatabase`; `DatabasesPage.tsx:48-56` passes a typed `SuccessDatabaseInfo`. **Rehydration revalidates nothing** (`src/state/store/database.ts:196-199`, plain `persist` + sessionStorage).
  - _category_ CONSTRUCTION (rehydrate gap).
  - _breaks_ — reload after the db file is deleted/moved → stale `database` rehydrates; panel queries error with no repair path. Contrast `referenceDbAtom`, which revalidates via `getDbInfo` (`src/state/atoms/databases.ts:14-19`, TEST-PINNED `referenceDbAtom.test.ts:30-57`).
- **S-21 `setDatabase` resets the three panels but keeps the top-level `activeTab`; `clearDatabase` resets both.** — `src/state/store/database.ts:101-110` vs `:111-121`. _category_ TEST-PINNED (`databaseStore.test.ts:37-48,58-67`) — asymmetric on purpose (or at least pinned); listed so nobody "fixes" it.
- **S-22 `databaseConversionState.inProgress === true` implies a conversion is actually running.**
  - _assumed at_ `DatabasesPage.tsx:99` (disableLocalConversion), `AddDatabase.tsx:154` (submit guard).
  - _maintained at_ — `convertDB`'s `finally` (`AddDatabase.tsx:80-91`) and `DatabasesPage.tsx:83-98`, but **nothing resets it at startup**; `App.tsx:239-247` only ever sets it `true` (on `convert_progress` events) — verified in-session: the only other writer is `AccountCard.tsx:103`.
  - _category_ CONVENTION.
  - _breaks_ — reload mid-conversion → stale `inProgress: true` rehydrates (`atomWithStorage`, `src/state/atoms/databases.ts:33`) → new-database creation stays locked out: the flag disables Add Database and the local submit, and no startup writer clears it (`App.tsx:228-255` listens for progress but never resets; Rust's final event is also only `convert_progress`, `db/import.rs:59-69`). _validation 2026-12-08_ — a **recoverable lockout**, not a deadlock: Add Games on an existing database and account import both clear the flag in their `finally` (`SelectedDatabasePanel.tsx:283-337`, `AccountCard.tsx:207-245`), and Clear Saved Data resets session storage.

### 5.6 Persistence & rehydration shapes

- **S-23 An invalid persisted value is warned about, reset to the default, and written back.** — _GUARDED_: `src/state/utils.ts:16-33` (sync), `:48-68` (async); TEST-PINNED (`zodStorage.test.ts:44-160`). Granularity caveat: one bad _tab_ resets _all_ tabs (`z.array(tabSchema)` has no per-entry rescue, unlike `engines.ts`'s `zodArray`).
- **S-24 `keyMapAtom` rehydration keeps every default action, validates entry shape, and prunes stale actions.**
  - _assumed at_ every `useHotkeys(keyMap.X.keys, …)` (RootLayout.tsx:84-87, BoardsPage.tsx:174-176, MoveControls.tsx:31-41, BoardAnalysis.tsx:141-171, Board.tsx:724,804, GameNotation.tsx:86-87, InfoPanel.tsx:156-166).
  - _maintained at_ — partially: `src/state/keybinds.ts:72-76` merges missing keys (TEST-PINNED `keybinds.test.ts:110-122`); `:80-82` rewrites `"meta"` on set (TEST-PINNED `:124-132`). **Not** maintained: `JSON.parse` is unguarded (`:71`), stored entries are not shape-validated, extras are never pruned.
  - _category_ CONVENTION.
  - _breaks_ — (a) garbage JSON → throw on atom mount (no catch, unlike `createZodStorage`); (b) an entry like `{"NEW_TAB":{"name":"x"}}` survives the merge → `keyMap.NEW_TAB.keys` is `undefined` → `useHotkeys(undefined)` binds nothing, and the _next_ keybind edit crashes in `setItem` on `.keys.replace`; (c) actions removed in a later release linger forever (`SettingsPage.tsx:464-477` renders them via `Object.entries`).
- **S-25 No two keybind actions share the same combo.** — _maintained at_ nowhere (`KeybindInput.tsx:112-118` writes whatever was recorded). _category_ CONVENTION. _breaks_ — two actions bound to one combo both fire; silent double action.
- **S-26 One practice deck per (file, game); the localStorage key `deck-${file}-${game}` is injective.**
  - _assumed at_ `Board.tsx:729-734` (`file: tabFile?.path || ""`, `game: getTabGameNumber(currentTab)`), `NewTabHome.tsx:46-52`.
  - _maintained at_ — writers pass the tab's file/game; equality keyed on both (`practice.ts:31,43`) — TEST-PINNED (`persistedAtoms.local.test.ts:579-603`).
  - _category_ CONVENTION (with construction holes).
  - _breaks_ — (a) **every file-less tab collapses onto the shared `"deck--0"` deck** (`Board.tsx:731` `|| ""`); (b) key injectivity holds only because `game` is a non-negative number; (c) `ReviewLog`/`Card` internals pass through `.passthrough()` unvalidated (`practice.ts:12-16,36,40`) — stale internals reach ts-fsrs unchecked.
- **S-27 `sessionsAtom` entries are well-shaped; `player` identifies a person across `player`/`lichess.username`/`chessCom.username`.** — _assumed at_ `DatabasePanel.tsx:115-116`, `AccountCards.tsx:148-157`; _maintained at_ writers (`AccountCards.tsx:115-125,148-157`). _category_ CONVENTION (plain JSON localStorage, no schema — `accounts.ts:4`; behaviour TEST-PINNED `AccountCards.test.tsx:169-230`). _breaks_ — stale entries missing new fields read as `undefined`; rename uses `sessions.includes(s)` identity — correct only while the prop is the full list.
- **S-28 Directory atoms use `""` for "unset" and read localStorage synchronously at module load (`getOnInit`).** — `src/state/directories.ts:12-23` (and `preferences/app.ts:10-19`, `preferences/board.ts:26-31`, `preferences/sound.ts:3-14`). _maintained at_ SettingsPage writes — TEST-PINNED (`persistedAtoms.local.test.ts:347-378`). _category_ CONVENTION. _breaks_ — `""` flows into `resolve("", name)`/`readDir("")` before a dir is picked (handled upstream, mostly).
- **S-29 `gamePlayer1/2SettingsAtom`, `lichess/masterOptionsAtom`, `windowsStateAtom` rehydrate whatever JSON is stored.** — `game.ts:43-51`, `databasePanel.ts:17-37` (these two _are_ zod-validated + `getOnInit`), `BoardsPage.tsx:322-328` (plain). _category_ CONVENTION for the plain ones; GUARDED+zod for the validated pair. _breaks_ — stale `OpponentSettings` missing fields → engine gets `path: ""`; stale mosaic `currentNode` → `?? defaultWideNode` fallback (`BoardsPage.tsx:342-344`).

### 5.7 Session-storage round-trips

- **S-30 A tab's tree session lives under sessionStorage key = tab id, value = `{version, state}`; pending debounced writes win over storage; all pending writes flush before unload.** — _GUARDED_: `src/adapters/session/treeSessionStorage.ts:39-54` (pending-first getItem `:41-42`, 300ms debounce `:46-49`), flush handlers `:24-37`; TEST-PINNED (`tabSessionStore.test.ts:67-108`). Caveat: `getItem`'s `JSON.parse` (`:44`) is unguarded — a truncated/manually-edited entry throws during zustand persist hydration with no local recovery (duplicateTab at least guards copying an empty string, `BoardsPage.tsx:128-130`). _closed 2026-12-09 (aggregate phase 4)_ — `getItem`'s `JSON.parse` is guarded (try/catch → `null`): a truncated or hand-edited entry reads as absent (repair) and the tree store mounts the default tree instead of throwing during hydration (pinned, `tabSessionStore.test.ts`); duplicateTab's copy now goes through the pending-first load, whose guarded parse subsumes the empty-string case.
- **S-31 TreeState shape is stable across releases (persist has no `version`/`migrate`; `load` ignores `version`).** — `src/state/store/tree.ts:137-147`; `src/adapters/session/tabSessionStore.ts:6-8`. _category_ CONVENTION (current-shape round-trip TEST-PINNED byte-for-byte: `tabSessionStore.test.ts:59-65`; stale-shape handling untested). _breaks_ — a release changing nested node fields rehydrates old trees with missing/extra nested fields; zustand's shallow merge fills missing _top-level_ keys only — no crash signal, just wrong/blank board data. Cf. T-20's sibling problem in the Rust/db world (S-20). _stated 2026-12-09 (aggregate phase 4)_ — the version contract is now explicit (`TREE_SESSION_VERSION` + `newTreeSessionValue` in `treeSessionStorage.ts`; the persist config carries the constant) and `load`'s version-ignoring read is stated at its one site (`tabSessionStore.ts`); the nested-shape staleness (no `migrate`) stays a convention.
- **S-32 Four seed writers share the `{version: 0, state}` tree shape without a shared constant.** — `treeSessionStorage.ts:56-58` (`seedTreeSession`), `ImportModal.tsx:92,148,189` (inline — three sites). _category_ CONSTRUCTION. _breaks_ — _validation 2026-12-08_: `version` is not entirely dead — Zustand's persist hydration reads and compares numeric versions (default `0`, mismatch refused without migration), so bumping one writer's version would make that seed rejected by the mounted tree store while `tabSessionStore.load` still reads it. The split readers invite drift. _closed 2026-12-09 (aggregate phase 4)_ — one contract: `TREE_SESSION_VERSION` + `newTreeSessionValue(state)` in `treeSessionStorage.ts`; `seedTreeSession` (the single seed writer now — ImportModal's inline sites and the jotaiTabs adapter both go through `tabSessionStore.seed`/`seedTreeSession`) and the tree store's persist config (`version: TREE_SESSION_VERSION`) all use it, so the writers zustand's hydration compares cannot drift from the readers.
- **S-33 Every play/analysis/puzzles tab has a seeded tree _before_ its `TreeStateProvider` mounts.** — _assumed at_ `src/components/common/TreeStateContext.tsx:16` (`createTreeStore(id)` → persist hydrates from the tab-id key); `BoardsPage.tsx:362,373,384`. _maintained at_ — writer ordering: `createTab` seeds before `setTabs` (`src/utils/tabs.ts:75→79-80`), `openFile` seeds before publish (`openFile.ts:70→81-82`), `ImportModal` seeds synchronously (`:92`) and inside the `setCurrentTab` updater (`:147-159`), duplicateTab copies the tree (`BoardsPage.tsx:128-130`). _category_ CONSTRUCTION. _breaks_ — a tab whose tree entry is missing mounts an empty `defaultTree` — the tab shows its name over a blank board, silently. The side-effect-inside-updater at `ImportModal.tsx:147-159` is the fragile pattern. _validation 2026-12-08_ — **too broad as stated**: the NewTabHome play/analysis/puzzles buttons deliberately switch tab type _without_ a seed (`NewTabHome.tsx:183-237`), `createTab` seeds only when given PGN (`src/utils/tabs.ts:61-76`), and a missing tree falls back to `defaultTree()` (`tree.ts:97-99`) — seed-before-publish matters only for tabs expecting _preloaded_ content (open/import paths). Separately, Duplicate Tab reads raw storage (`BoardsPage.tsx:124-142`), so it can copy a stale snapshot while an update is pending. _closed 2026-12-09 (aggregate phase 4)_ — seed-before-place is structural for every port user: `publish(tab, tree)` seeds `treeSessionStore` before placing (`jotaiTabs.ts`, pinned order-wise in `jotaiTabs.test.ts`); `openFile` folds its seed into the publish call; `ImportModal` seeds through `tabSessionStore.seed` outside the updater; `duplicateTab` loads through the pending-first `tabSessionStore.load` and publishes (the stale-snapshot window closes). `createTab` stays callback-based (13 callers) with the ordering stated at its seed (see U-50). The validation stands: NewTabHome's type switch deliberately seeds nothing and a missing tree falls back to `defaultTree()`.
- **S-34 The puzzle session stays index-aligned — `currentPuzzle` is a valid index into the per-tab `${id}-puzzles` list.**
  - _assumed at_ `usePuzzlesSession.ts:182` (`puzzles[currentPuzzle]`), `:246-250` (`prev[currentPuzzle].completion = …`, **no bounds check**).
  - _maintained at_ — writers: `loadPuzzleAt` (`:207-214`), `generatePuzzle` (`:236-237`; note `setCurrentPuzzle(puzzles.length)` uses the render-time `puzzles`, not the updater's `prev`), `selectPuzzle` (`:263-273`).
  - _category_ CONVENTION.
  - _breaks_ — `clearSession` (`:275-280`) resets the list but **not** `currentPuzzle`; a later `changeCompletion` hits `prev[currentPuzzle]` → `undefined` → TypeError (latent — the UI hides the controls). `duplicateTab` copies the tree but not `${id}-puzzles` (`BoardsPage.tsx:128-130`) → a duplicated puzzle tab starts empty (session work lost). Also: `selectedPuzzleDbAtom` is **global** across puzzle tabs (`puzzles.ts:5`) — two puzzle tabs can't pick different databases.
- **S-35 Recent files ≤ 10, unique by path, newest first — reclassified unenforced (2026-12-08; was GUARDED-by-construction).** — The recorder caps each write and removes duplicates **of the incoming path only** (`src/application/recent-files/recordRecentFile.ts:3-12`); it prepends rather than sorts, accepts unrelated duplicates in its input, and hydration (`src/adapters/session/recentFiles.ts:6-10`) validates nothing — a persisted array can carry duplicates or bad ordering through later writes. TEST-PINNED for the recorder's local rules (`recordRecentFile.test.ts:13-51`, `recentFiles.test.ts:18-46`). NewTabHome's existence-pruning (`NewTabHome.tsx:115-132`) writes the atom directly and can overwrite a later write.
- **S-36 Persisted `Tab` ≡ application `Tab` (compile-time).** — _GUARDED_ (type-level): `src/adapters/session/tabSchema.ts:47-53` (`Equal`/`Assert` pins); schema/drift mismatch fails `tsc`. Runtime validation covers shape only — not id uniqueness (S-4) nor non-emptiness (S-3).

### 5.8 Keybind context rules

- **S-37 A binding fires only in the context its author intended.**
  - _assumed at_ — enforced purely by which component registers the hotkey plus per-handler guards: navigation `MoveControls.tsx:30-41`; annotation keys 1-6 `BoardAnalysis.tsx:145-150` (gated `!isPracticeRating`); `PRACTICE_TAB` `:152-156` (gated `isRepertoire`); panel keys + GENERATE_REPORT `:157-169`; `TOGGLE_EVAL_BAR` `Board.tsx:804`; tab keys `BoardsPage.tsx:173-195`; global keys `RootLayout.tsx:84-87`.
  - _maintained at_ — mount structure + inline guards.
  - _category_ CONVENTION (nothing checks; moving a component silently changes its context).
  - _breaks_ — rendering MoveControls inside a modal would make arrow keys navigate a hidden tree; nothing prevents a second registration of the same combo (cf. S-25).
  - _stays 2026-12-09 (aggregate phase 4)_ — mount structure + inline guards remain the enforcement point; phase 4 moved no hotkey registration (cycleTabs' target changed, its context did not).

### Contrast — enforced invariants in state/tabs/session

- `tabValue`'s "No tab selected" throws (`tabScoped.ts:11,17`) — the loud guard for ~20 per-tab atoms, pinned for get and set.
- `createZodStorage`/`createAsyncZodStorage` reset-and-repair (`utils.ts:21-32,48-68`).
- `enginesSchema` per-entry `.catch` + filter + duplicate-id rename (`engines.ts:10-19,63-73`).
- `placeTab`'s sole-placeholder replacement (`placeTab.ts:4-6`).
- `treeSessionStorage` pending-first reads + `beforeunload`/`pagehide` flush (`treeSessionStorage.ts:33-34,41-42`).
- `referenceDbAtom` validates the stored path via `getDbInfo` before exposing it (`databases.ts:9-22`).
- `recordRecentFile` bounds and dedupes the recent list (`recordRecentFile.ts:10-11`).
- `tabSchema` ≡ `Tab` compile-time equality (`tabSchema.ts:47-53`).

## 6. Utils, application & hooks (`src/utils/**`, `src/application/**`, `src/hooks/**`, bindings consumers)

_Note: `src/utils/misc.ts` has no `isSuffix` — `isPrefix` is the only prefix/suffix helper; "suffix" semantics appear only as `isPrefix(path.slice(0, -1), start)` at call sites._

### 6.1 Error vocabulary: `unwrap` / `reportCommandError` / `CommandError` / `commandData`

- **U-1 `CommandError` instances are produced only by adapters; `unwrap` consumes raw strings and throws a _plain_ `Error`, losing the `CommandError` identity.**
  - _assumed at_ `src/utils/launch.ts:23`, `src/utils/files.ts:62`, `src/utils/chess.ts:386` (`instanceof CommandError` routing).
  - _maintained at_ producers `src/adapters/tauri/commandResult.ts:6`, `adapters/tauri/databases.ts:63`, `adapters/tauri/saveFile.ts:32`; consumer `src/utils/unwrap.tsx:12-18`.
  - _category_ CONSTRUCTION.
  - _breaks_ — a port that throws a plain `Error` for a command failure makes `openFile` (`files.ts:61-66`) rethrow **unreported** — and `FileCard.openGame` (`FileCard.tsx:49-55`) has no catch, so the user gets an unhandled rejection and no toast; `launch.ts` degrades to `String(e)` logging instead of `rawMessage`.
  - _dev-guard_ — a single `unwrapCommand(err: unknown)` narrowing helper at each catch boundary.
- **U-2 Every `unwrap` failure logs + toasts exactly once (side-effecting unwrap); silent failure requires pre-checking `status`.** — _assumed at_ `src/utils/puzzles.ts:25` (unwrap inside `Promise.allSettled`), `FileCard.tsx:42` (unwrap inside an uncatched effect); _maintained at_ `src/utils/unwrap.tsx:7-17`; _category_ CONVENTION; _breaks_ — bulk operations over N broken files fire N toasts (`puzzles.test.ts:100-107` pins the _result_ filtering, not the toast count); `FileCard.loadGames` rejects unhandled when `readGames` fails. `db.ts:searchPosition` shows the intended alternative: status-check first, report selectively.
- **U-3 "A cancelled position search fails with the exact message `Search stopped`, and rejects with `undefined`."** — _assumed at_ `src/utils/db.ts:115-118` (string equality + `Promise.reject()`); _maintained at_ **nowhere** — Rust deleted the `SearchStopped` variant (commit `897d30e5`; `src-tauri/src/error.rs:51-95` now has only `AnalysisCancelled`) and current `search_position` ignores its tab id (`db/search.rs:74-81`, `_tab_id`); _category_ TEST-PINNED (`src/utils/tests/db.test.ts:153-161`, `src/adapters/tauri/databases.test.ts:189-201`) — **pinned against a producer that no longer exists**; _breaks_ — if cancellation is reintroduced with different wording, cancelled searches toast an error and throw again; callers (`useRepertoireData.ts:36-40`, `repertoire.ts:67-70`) catch _everything_, so real errors are silently zeroed either way. The untyped `Promise.reject()` (undefined reason) is itself part of the pinned contract.
- **U-4 `searchPosition` is only ever called with a non-null database path (`path!`).** — _assumed at_ `src/utils/db.ts:113`; _maintained at_ callers (`DatabasePanel.tsx:91` throws "Missing reference database", `useRepertoireData.ts:16-19`, `repertoire.ts:43-49`); _category_ CONVENTION; _breaks_ — a new caller passing `path: null` sends `file: null` to Tauri → serde type error → toast + throw (loud, but confusing provenance).
- **U-5 Game-command ports deliver status failures as values and transport failures as rejections; consumers must handle both.** — _assumed at_ `src/hooks/useDeleteMove.ts:21-30`; _maintained at_ `src/adapters/tauri/gameCommands.ts:4-7` (maps status, never throws on it), `src/bindings/generated.ts:9-14`; _category_ TEST-PINNED (`gameCommands.test.ts:17-41`, `useDeleteMove.test.tsx:73-95`); _breaks_ — any future `GameCommandsPort` consumer checking only `.status` misses invoke rejections (unhandled rejection).
- **U-6 Start-game failure is user-reported only when it is a `CommandError`.** — _assumed at_ `src/components/boards/useStartGame.ts:93-98`; _maintained at_ nowhere (non-`CommandError` → `console.error` only); _category_ CONVENTION; _breaks_ — a transport-level start failure leaves zero user feedback, unlike the launch/open paths that always toast. Also: `onStarting` (`src/application/game/startGame.ts:205`, pinned order in `startGame.test.ts:181-199`) sets `currentGameIdAtom` _before_ the backend confirms — a failed start leaves the atom pointing at a game the backend never created (harmless only because `useLiveGame` requires `gameState === "playing"`).

### 6.2 File paths, directories, sidecars

- **U-7 The `.info` sidecar is derived from the _trailing_ `.pgn` extension — but the reader's duplicate is unanchored.**
  - _assumed at_ `src/components/files/file.ts:20` — `path.replace(".pgn", ".info")`, **unanchored** (first occurrence); `:36` same for `name`.
  - _maintained at_ `src/utils/files.ts:89` — `file.replace(/\.pgn$/, ".info")`, anchored (writer).
  - _category_ CONSTRUCTION (writer) / CONVENTION (reader's weaker duplicate).
  - _breaks_ — a directory containing ".pgn" — the exact scenario `src/utils/tests/files.test.ts:212-227` pins for the writer (`/docs/archive.pgn.backup/new.info`) — makes the Files page read/write `/docs/archive.info.backup/game.pgn`: repertoire files silently get default `{type:"other"}` metadata, changing the type badge (`FileCard.tsx:63`) and the practice-panel routing (`openFile.ts:84`).
  - _dev-guard_ — one exported `sidecarInfoPath(path)` used by both.
- **U-8 Temp-dir membership (case/separator-normalized prefix) ⇒ `gameOrigin.kind === "temp_file"` ⇒ autosave-in-place; user-save promotes via copy-then-write.** — _assumed at_ `src/application/files/openFile.ts:40,61,76`, `saveFile.ts:126-131`; _maintained at_ `src/adapters/tauri/fileReader.ts:18-25` (`isTempPath`); _category_ TEST-PINNED (`tabs.test.ts:202-225`, `files.test.ts:133-166`, `saveFile.test.ts:115-158`, `tabs.test.ts:633-696`); _breaks_ — nothing within a session (tempDir is stable); the invariant breaks only if a "temp" file were moved/deleted externally — autosave then writes a stale path with no check.
- **U-9 Database and puzzle directories hold flat `*.duckdb|*.db3` files; the filter regex is duplicated verbatim.** — _assumed at_ `src/application/databases/databaseCatalog.ts:10` and `src/utils/puzzles.ts:31`; _maintained at_ writers (`AddDatabase.tsx:68`); _category_ CONVENTION; _breaks_ — a `.db`/`.sqlite`/renamed file silently vanishes from both lists; `readDir` also returns directories, so a directory named `x.duckdb` is queried (puzzles: error toast per file; catalog: an `error` card).
- **U-10 localStorage directory overrides are JSON-encoded, non-empty strings; `""` means "unset".** — _assumed at_ `src/utils/directories.ts:4-14`; _maintained at_ `src/state/atoms/directories.ts:12-23`; _category_ GUARDED (reader validates; `directories.test.ts:57-65` pins the fallbacks).
- **U-11 `createFile` filenames carry no extension; pgn+info are written _before_ the game count (partial creation tolerated and pinned).** — _assumed at_ `src/utils/files.ts:80,88-92`; _maintained at_ callers pass bare names; _category_ CONVENTION; _breaks_ — `filename: "game.pgn"` writes `game.pgn.pgn`; a `countGames` failure leaves both files on disk and throws (`files.test.ts:275-283` pins `writeTextFile` ×2).
- **U-12 The engines atom key `"engines/engines.json"` maps to a file inside the engines dir by stripping the `engines/` prefix.** — _assumed at_ `src/state/atoms/engines.ts:34-38,77`; _maintained at_ nowhere else (key hardcoded in one place, stripped by regex); _category_ CONVENTION; _breaks_ — renaming the atom key silently orphans previously stored engines; `replace(/^engines[\\/]/, "")` assumes every key has that prefix.

### 6.3 Tauri bindings: null/undefined/bigint conventions

- **U-13 Command failures are `Result.error` _strings_; transport failures reject with `Error`; non-`Error` rejections are passed through as `error` (`e as any`).** — _assumed at_ every `commandData`/`unwrap` call site; _maintained at_ `src/bindings/generated.ts:9-14`; _category_ CONSTRUCTION; _breaks_ — a non-Error rejection puts a non-string into `CommandError.rawMessage` (typed `string`) → toasts interpolate `[object Object]`.
- **U-14 Raw (non-`Result`) commands: `getProgress` returns `null` for unknown ids; `clearProgress`/`memorySize`/`isBmi2Compatible` can only fail by rejection.** — _assumed at_ `src/hooks/useProgress.ts:8-12`, `useDefaultEngines.ts:9`; _maintained at_ `src/bindings/generated.ts:470-475,80-82,203-205`; _category_ CONVENTION; _breaks_ — `useProgress`'s `.then` has no catch → a `getProgress` rejection is an unhandled rejection with no state change; "these never reject" holds only by backend behavior.
- **U-15 `bigint`-typed binding fields arrive as JSON numbers over the wire.** — _assumed at_ `src/application/databases/types.ts:90,106` (`storageSize`/`storage_size: bigint`), `src/bindings/generated.ts:580` (`TimeControl`), clock times (`:514,530-531`); _maintained at_ Rust `BigIntExportBehavior`; documented + cast at boundaries (`databaseCatalog.test.ts:6-8`, `src/adapters/tauri/startGame.ts:9-12`); _category_ TEST-PINNED (the startGame adapter cast is the enforcement point); _breaks_ — `Number(x)` consumers are safe either way (`useLiveGame.ts:13-18`), but a `BigInt`-literal comparison or `bigint + number` somewhere would throw `TypeError`.
- **U-16 `Puzzle.moves` is space-joined UCI on the wire, `string[]` in the session; `toSessionPuzzle` is the sole normalizer.** — _assumed at_ `src/components/puzzles/puzzleSessionHelpers.ts:38-42`, `usePuzzlesSession.ts:204` (`parseUci(puzzle.moves[0])!`); _maintained at_ the Rust puzzle command; pinned `puzzleHelpers.test.ts:74-85`; _category_ TEST-PINNED; _breaks_ — `moves: ""` → `[""]` → `parseUci("")` → null → `!` → crash in `makeMove`; an empty array crashes the same way. The backend guarantee "non-empty, valid UCI, space-joined" is unchecked.
- **U-17 `getPuzzleDbInfo → null` means "not a puzzle database" and is filtered; its `path` must echo the resolved input path.** — _assumed at_ `src/utils/puzzles.ts:32-34`; echo assumed at `usePuzzlesSession.ts:71-73` (`db.path === current` selects the DB, and `selectedDb` is then passed as a _file path_ to `getPuzzle`/`getPuzzleThemes`); _maintained at_ Rust; _category_ TEST-PINNED (null filtering: `puzzles.test.ts:91-98`; path echo only via mocks); _breaks_ — a backend returning a canonicalized/symlinked path would permanently deselect the puzzle DB after reload.
- **U-18 `GameStatus` is a string-or-object union (`"playing" | {finished:{result}}`); exactly one adapter maps it.** — _assumed at_ `src/application/game/liveGame.ts:109-110`; _maintained at_ `src/adapters/tauri/liveGameEvents.ts:52-56`, pinned `liveGameEvents.test.ts:108-139`; _category_ TEST-PINNED; _breaks_ — any second consumer of the raw binding union must re-implement the mapping; the `=== "playing"` check is the only discriminator.

### 6.4 `misc.ts` helpers

- **U-19 `isPrefix` compares element-wise with `===` (identity), so it is only correct for arrays of primitives — in practice `number[]` tree paths.**
  - _assumed at_ `src/state/store/tree.ts:680,683,702-703` (deleteMove position/start shifting), `src/utils/chess.ts:517` (`hasMorePriority`), `src/components/files/opening.ts:30` (`buildFromTree` skips start-path nodes), `RepertoireInfo.tsx:52` (`isBeforeStart`).
  - _maintained at_ every caller passing `number[]`; _category_ TEST-PINNED (`misc.test.ts:4-21`, including the identity-vs-contents case at `:18-20`; downstream shift behavior pinned `deleteMove.test.ts:21-113`, `hasMorePriority` by `chess.test.ts:74-88`).
  - _breaks_ — object-valued "paths" (e.g. `{index}`) make every comparison false → after `deleteMove`, `state.position`/`headers.start` would not shift and the cursor would land on the wrong node; `buildFromTree` would include start nodes as flashcards.
  - _note_ — empty-prefix-is-true and longer-is-false semantics are also pinned (`misc.test.ts:7,13`); `hasMorePriority` relies on `isPrefix` returning true for equal-length-equal arrays.
- **U-20 `mean`/`harmonicMean` return `NaN` for empty input and callers tolerate it; `harmonicMean` clamps values < 1 to 1.** — _assumed at_ `src/utils/chess.ts:455-458` (`getGameStats`); _maintained at_ nowhere (NaN _is_ the contract); _category_ TEST-PINNED (`misc.test.ts:59-61,70-78`); _breaks_ — a game with zero scored moves reports `NaN` accuracy/CPL that flows into the report UI verbatim.
- **U-21 `takeWhile`/`skipWhile` are lazy prefix/suffix generators; the one production user filters with `move !== undefined` although `TreeNode.move` is `Move | null`.** — _assumed at_ `src/components/common/EvalChart.tsx:100-101`; _maintained at_ `src/utils/misc.ts:13-36`; _category_ TEST-PINNED (`misc.test.ts:23-51`); _breaks_ — nothing today: `move !== undefined` is always true for `Move | null` (`src/domain/tree/types.ts:94`), so the "withMoves" filter is vestigial; if `move` ever became `undefined`-able, the chart would silently truncate.

### 6.5 SWR key contracts (hooks)

- **U-22 `usePlatform`'s key `"os"` is a global constant; the platform is machine-stable, and failure leaves `os === undefined` which downstream hooks treat as "don't fetch".** — _assumed at_ `src/hooks/usePlatform.ts:5-6`; _maintained at_ SWR cache; pinned `usePlatform.test.tsx:23-50`; _category_ TEST-PINNED (behavior) / CONVENTION (key stability); _breaks_ — in a non-Tauri environment `platform()` rejects → `useDefaultEngines(undefined, …)` keys on `null` and never fetches (pinned, `useDefaultEngines.test.tsx:38-43`).
- **U-23 `useDefaultDatabases`' key `"default-dbs"` is fetched at most once per app lifetime; `opened` only gates the first fetch, and the payload is cast, never validated.** — _assumed at_ `src/hooks/useDefaultDatabases.ts:6-10` (constant key; `as SuccessDatabaseInfo[]`); _maintained at_ SWR cache (no revalidation configured); _category_ CONVENTION (gating pinned: `useDefaultDatabases.test.tsx:27-47`); _breaks_ — reopening the Add-database dialog after a server catalog change shows stale data with no refetch; a server shape change silently produces broken cards in `AddDatabase.tsx`. _validation 2026-12-08_ — **the "at most once per lifetime" claim is refuted**: `useDefaultDatabases.ts:6-10` uses ordinary `useSWR` (default focus/reconnect/revalidation semantics, no lifetime fetch limit); `opened` disables the key whenever false. The unchecked response cast holds.
- **U-24 `useDefaultEngines`' key is `os` alone — `bmi2`, a fetcher input, is deliberately absent from the key; the response is double-filtered client-side and cast to `LocalEngine[]`.** — _assumed at_ `src/hooks/useDefaultEngines.ts:8-20`; _maintained at_ hardware stability of `isBmi2Compatible`; server rows must satisfy the `LocalEngine` shape consumed by `EngineCard` (`engine.path.split("/")` at `AddEngine.tsx:223`, `engine.name` at `:97`); _category_ TEST-PINNED (URL, filtering, no-fetch-when-unknown: `useDefaultEngines.test.tsx:31-80`) / CONVENTION (key completeness, DTO cast); _breaks_ — if bmi2 ever became dynamic (a setting), the same-`os` cache would serve engines of the wrong CPU generation; the client filter catches mismatched _payloads_, not a stale _cache_.
- **U-25 The key `"databases"` is shared by six components (`DatabasesPage.tsx:24`, `Accounts.tsx:32`, `InfoPanel.tsx:94`, `GameTable.tsx:27`, `useGameCollection.tsx:71`, `DatabasePanel.tsx:119`) — one `mutate("databases")` refreshes all six.** — Pure CONVENTION: nothing declares the sharing.

### 6.6 Hook lifecycle & mount assumptions

- **U-26 `useDeleteMove` must be mounted under `TreeStateProvider` (`useContext(TreeStateContext)!`).** — _assumed at_ `src/hooks/useDeleteMove.ts:9`; _maintained at_ the board component tree (`MoveControls.tsx:22`, `CompleteMoveCell.tsx:73`, under `BoardsPage.tsx:362+`); _category_ CONVENTION; _breaks_ — outside the provider the assertion yields `null` → `TypeError` on the first `deleteMove()` _call_, not at render.
- **U-27 A selected tab exists whenever tab-scoped atoms are read.** — _assumed at_ `useDeleteMove.ts:10-12` (mixes both: `tab?.type` guard at `:19`, throwing atoms at `:11-12`), `src/state/atoms/game.ts:69-80`; _maintained at_ `tabScoped.ts:11,17` (loud throw) + write-side consistency by closeTab/createTab/duplicateTab (`BoardsPage.tsx:55-87`, `src/utils/tabs.ts:79-80`); _category_ CONVENTION (write side) with a loud read-side throw; _breaks_ — stale `activeTab` in sessionStorage (or the transient `setActiveTab(null)` when closing the last tab, `BoardsPage.tsx:78`, before the recreate effect at `:45-53` fires) → any component reading a `tabValue` atom throws during render. See **S-1/S-8/S-11**.
- **U-28 Live-game deletion round-trips only mainline paths (`ply = length - 1`); variation deletions diverge locally by design.** — _assumed at_ `useDeleteMove.ts:20,22`; _maintained at_ the backend game tree (mainline only); _category_ TEST-PINNED (`useDeleteMove.test.tsx:63-105` — pinned refusal "does not touch the game command for a variation move").
- **U-29 `useGameTimer`: the clear-on-turn-change effect must be declared _before_ the interval effect; the increment is granted exactly once per turn transition via interval re-creation.** — _assumed at_ `src/hooks/useGameTimer.ts:53-97` (increment inside the interval-creation effect `:68-83`), `:23-28` (clear effect), `:77` (`pos?.fullmoves === 1` = "black hasn't moved yet"); _maintained at_ effect declaration order (same-commit execution order); _category_ TEST-PINNED (`useGameTimer.test.tsx:77-150`, incl. `:133-141`, `:143-150`); _breaks_ — reordering the two effects stops the clock on every turn change. **This hook currently has no production consumer** (tests only — the backend clock via `useLiveGame` superseded it), so its invariants are pinned but load-bearing for nothing.
- **U-30 `useProgress`'s `id` must match the emitter's progress id — a stringly-typed convention spread across five files.** — _assumed at_ `src/hooks/useProgress.ts:8,17`; _maintained at_ emitters — `downloadGames.ts:45` (`chesscom_${username}`), `src/adapters/tauri/accountDownloads.ts:44` (`lichess_${username}`), backend `download_file` ids, and consumers `AddEngine.tsx:271` (`engine_${i}`), `AddDatabase.tsx:272` (`db_${i}`), `AddPuzzle.tsx:109` (`puzzle_db_${i}`), `ReportPanel.tsx:58` (`report_${tab}`), all via `ProgressButton.tsx:37`; _category_ CONVENTION; _breaks_ — a mismatched id shows 0% forever. Pinned: foreign ids ignored + re-read on id change (`useProgress.test.tsx:60-68,114-127`). _race_ — the `getProgress` effect (`useProgress.ts:7-13`) has no cancellation: a slow response for an old id can overwrite the new id's state.
- **U-31 `useThrottledEffect`: the `deps` array length must be stable across renders; the callback is deliberately excluded from deps (eslint-disable).** — _assumed at_ `src/hooks/useThrottledEffect.ts:9-14`; _maintained at_ callers (`EvalListener.tsx:208+`); _category_ CONVENTION (+ TEST-PINNED restart/cancel: `useThrottledEffect.test.tsx:13-65`); _breaks_ — variable-length deps → hook-order corruption; a callback closing over values absent from `deps` fires stale values.

### 6.7 Puzzle & game import assumptions

- **U-32 Lichess-explorer games are re-indexed by batch position (`id: i`), discarding the lichess game id; failed fetches are silently dropped.** — _assumed at_ `src/utils/lichess/api.tsx:89-95` (`id: i`, `ply_count: countMainPly(root)`), `:99-101` (allSettled filter); _maintained at_ consumers treat `id` as a display/selection key only — `GamesTable.tsx:58` uses `game.id` as a database `gameId` _only when a local `databasePath` exists_ (explorer games never do); _category_ TEST-PINNED (`lichess/tests/api.test.ts:73-80`); _breaks_ — if explorer games ever gained a database origin or an id-based refetch, index ids would point at the wrong game; "topGames: 4" can legitimately arrive as 2 games with no signal.
- **U-33 Cloud-eval PV moves are always legal UCI in the replayed position (`parseUci(m)!`), and a non-OK cloud response degrades to "no evaluation" (cached as such).** — _assumed at_ `src/utils/lichess/api.tsx:154-159`, `:197-209` (`getCloudEvaluation` — **no `res.ok` check**, unlike its siblings at `:231-233,252-254,276-278`); _maintained at_ the lichess cloud-eval API; _category_ CONVENTION; _breaks_ — an unparseable PV token → null move → throw inside `.map` → `getBestMoves` rejects → `EvalListener.tsx:225-235` (`.then` without catch) → unhandled rejection, no eval shown. A 4xx/5xx with a JSON body → `pvs` undefined → `?? []` (`:174`) → silent empty evaluation, cached under `${fen}-${multipv}` for the session.
- **U-34 MultiPV engine-option values are numeric strings; `""` or garbage silently zeroes the line count.** — _assumed at_ `src/utils/lichess/api.tsx:145`, `src/utils/chessdb/api.ts:52-56` (`Number.parseInt(... ?? "1")` — `??` only catches undefined/null); _maintained at_ `EvalListener.tsx:217-220` maps null settings to `""`; `EngineSettings` allows `null` values (`src/utils/engines.ts:28`); _category_ CONVENTION; _breaks_ — MultiPV present-but-empty → `parseInt("")` → `NaN` → chessdb `slice(0, NaN)` → `[]` (zero lines, no error); lichess queries `multiPv=NaN`. _dev-guard_ — `const n = Number.parseInt(...); Number.isNaN(n) || n < 1 ? 1 : n`.
- **U-35 chessdb `queryall` with `status: "ok"` implies a non-empty `moves` array (`data[0]` exists).** — _assumed at_ `src/utils/chessdb/api.ts:127-132`; _maintained at_ the chessdb.cn API; _category_ CONVENTION; _breaks_ — `ok` + empty `moves` (e.g. terminal positions) + successful `querypv` → `TypeError: Cannot set properties of undefined` → `getBestMoves` rejects. The `status !== "ok"` path is guarded (`:116-118`, pinned `chessdb/tests/api.test.ts:145-153`); the sign-flip-for-black convention (`:122,150-153`) and the strict-`>` eval bands (`:69-90`) are pinned (`api.test.ts:201-240`).
- **U-36 chess.com TCN: `moveList` is an even-length string of `pieceEncoding` characters; each 2-char pair decodes to a legal move.** — _assumed at_ `src/adapters/network-imports/chessComGame.ts:46-62`, `tcn.ts:6-36`; _maintained at_ the chess.com callback API; pinned for 2-char codes `tcn.test.ts:7-33`; _category_ CONVENTION; _breaks_ — odd-length moveList → 1-char chunk → `indexOf(undefined)` = -1 → `parseSquare("undefined1")` → null → `!` → `makeSan` throws. `decodeTCN` also pushes the _same mutated `move` object_ per iteration and returns `decodedMoves[0]` (`tcn.ts:7,32,35`) — correct only because callers pass single 2-char codes. See **P-27/P-28**.
- **U-37 `getGameFromUrl` sniffs the host by substring; the lichess game id is the first path segment outside `{game, export, white, black}`, and the game adapter truncates ids to 8 chars.** — _assumed at_ `src/application/network-imports/getGameFromUrl.ts:4,17,47-58`, `src/adapters/network-imports/lichessGame.ts:7`; _maintained at_ URL shapes produced by the deep-link plugin / import modal; _category_ CONVENTION; _breaks_ — `https://lichess.org/puzzle/abc` treats "puzzle" as a game id → export 404 → thrown Error → import-failure path; `url.includes("chess.com")` also matches query strings containing that text. See **P-29**.
- **U-38 Stored puzzles are rehydrated from sessionStorage without a schema; `toSessionPuzzle` is the only shape normalizer.** — _assumed at_ `usePuzzlesSession.ts:160-163` (`useSessionStorage` key `${id}-puzzles`), `:204`; _maintained at_ `generatePuzzle` always storing normalized puzzles (`:234-236`); _category_ TEST-PINNED (normalizer: `puzzleHelpers.test.ts:74-85`) / CONVENTION (rehydration); _breaks_ — a legacy-shape entry (moves as `string`) would crash `parseUci(moves[0])` on load; `puzzleOrientation` additionally assumes every puzzle FEN is valid (`parseFen(...).unwrap()`, `puzzleSessionHelpers.ts:35`).

### 6.8 Lichess explorer / network URL contracts

- **U-39 Explorer params: out-of-range counts are dropped (not clamped); `player` is sent only alongside `color`; dates are formatted in the user's local timezone.** — _assumed at_ `src/utils/lichess/explorer.ts:78-87` (`appendCount`), `:107-110` (player+color pair), `:58-64` (`formatLichessDate`/`formatMasterDate` via `getFullYear`/`getMonth`); _maintained at_ zod schemas (required `color`, `.min(0)`) + `createZodStorage` for persisted options (`src/state/atoms/databasePanel.ts:24,33`); _category_ TEST-PINNED (`lichessExplorer.test.ts:32-49,74-76,88-118,149-188`); _breaks_ — `topGames: 5` silently becomes the API default; a UTC+13 user's September date can format as `2023-08` near a month boundary — tests run in one timezone so they cannot catch it. Also endpoint selection keys on `options.player` alone (`lichess/api.tsx:216-221`) while the param builder requires `color` — the type prevents the mismatch, and the cast-test at `lichessExplorer.test.ts:113-118` pins the guard.
- **U-40 `getFidePlayer`: a numeric query is an id lookup; otherwise a name search returning `data[0]`.** — _assumed at_ `src/utils/lichess/api.tsx:282-304` (`data[0]` at `:300`); _maintained at_ lichess API shapes; _category_ TEST-PINNED (`api.test.ts:293-317`); _breaks_ — an empty search array resolves to `undefined` despite the object-shaped contract; an all-numeric player name takes the id path.

### 6.9 Database query conventions

- **U-41 The `[x, x+3000]` rating range is the "all ratings" sentinel.** — _assumed at_ `src/application/databases/databaseQueries.ts:14-17`; _maintained at_ UI slider bounds; _category_ TEST-PINNED (`databaseQueries.test.ts:50-62`); _breaks_ — a genuine 1000–4000 filter is indistinguishable from "no filter" — both normalize to `undefined`.
- **U-42 Position search is always exact-FEN; non-exact position queries are nulled or forced at three layers.** — _assumed at_ `databaseQueries.ts:20-23,79`, `src/adapters/tauri/databases.ts:164`, Rust `db/search.rs:92-94`; _maintained at_ normalize → adapter → backend (triple enforcement); _category_ TEST-PINNED (`databaseQueries.test.ts:14-48,78-90,118-138`); _breaks_ — none today; a fourth consumer must know `type_: "scoutfish"` never reaches the backend as scoutfish.
- **U-43 Sort/direction defaults and empty-string→null names are normalized twice (use case + adapter DTO) with identical rules.** — _assumed at_ `databaseQueries.ts:39-40,65-68`; _maintained at_ `src/adapters/tauri/databases.ts:83-84,110-113` (duplicate of the same defaults); _category_ TEST-PINNED (`databaseQueries.test.ts:13-76`, `databases.test.ts:160-186`); _breaks_ — the two copies are consistent today; a divergence would silently change result ordering per call path.
- **U-44 Default-database identity is `title` or `${title}.duckdb` filename, legacy excluded.** — _assumed at_ `databaseCatalog.ts:26-32`; _maintained at_ conversion naming (`AddDatabase.tsx:68`); _category_ TEST-PINNED (`databaseCatalog.test.ts:70-98`); _breaks_ — a default DB renamed in both title and filename shows as "not installed" and can be re-downloaded as a duplicate.
- **U-45 `listDatabases`: command-level errors become visible `error` cards; thrown rejections vanish silently.** — _assumed at_ `databaseCatalog.ts:12-23`; _maintained at_ `src/adapters/tauri/databases.ts:127-137` (getDbInfo error → `type:"error"` entry, never a throw); _category_ TEST-PINNED (`databaseCatalog.test.ts:36-67`); _breaks_ — an entry that makes `resolvePath` throw disappears with no trace (silent data loss by design).

### 6.10 Accounts & downloads

- **U-46 Chess.com archive URLs end in `/YYYY/MM`; `timestamp: null` means "everything"; a malformed URL silently skips archives.** — _assumed at_ `src/application/accounts/downloadGames.ts:21-32` (`split("/").slice(-2)` + `parseInt`), `:60` (`if (timestamp)` drops a legitimate epoch 0); _maintained at_ the chess.com API; _category_ TEST-PINNED (`downloadGames.test.ts:29-57`); _breaks_ — URL format change → `NaN` date → `archiveDate >= approximateDate` false → every archive skipped → an empty download that still emits a final 100% event.
- **U-47 Downloads truncate the target file first; null PGNs become blank lines; file writes are fire-and-forget.** — _assumed at_ `downloadGames.ts:26,43`; _maintained at_ `src/adapters/tauri/accountDownloads.ts:13-23` (`void writeTextFile`); _category_ TEST-PINNED (`downloadGames.test.ts:52-53` pins `"one\n"` for `[{pgn:"one"},{pgn:null}]`); _breaks_ — re-download replaces the file (by design); a write failure is invisible to the use case (void promises, no catch).
  - _closed 2026-12-09 (aggregate phase 5)_ — the file port's `clear`/`append`
    return `Promise<void>`, `tauriAccountFiles` returns the `writeTextFile`
    promise instead of void-dropping it, and `downloadChessComGames` awaits
    the clear, then each append, in order — a write failure reaches the use
    case instead of vanishing into a dropped promise. Pinned: the awaited
    ordering and the rejected-write surfacing (`downloadGames.test.ts`).
- **U-48 Lichess export progress uses a `games × 900 bytes` estimate; `games ≤ 0` means unknown size.** — _assumed at_ `downloadGames.ts:66`; _maintained at_ nothing (estimate); _category_ TEST-PINNED (`downloadGames.test.ts:86-95`); _breaks_ — only progress-bar accuracy.
- **U-49 Account lookups never throw on status-level failures — they log + toast + return `null`; but the two providers validate asymmetrically.** — _assumed at_ `src/utils/lichess/api.tsx:120-125`, `src/utils/chess.com/api.tsx:6-8`; _maintained at_ `src/application/accounts/lookupAccount.ts:14-38`; Chess.com zod-validated (`src/adapters/network-accounts/chessComAccount.ts:39-47`), **LichessAccount is a raw JSON cast** (`src/adapters/network-accounts/lichessAccount.ts:20`), and so are archives (`chessComDownload.ts:32`); _category_ TEST-PINNED (`lookupAccount.test.ts:19-92`, incl. "token never logged") / CONVENTION (the casts); _breaks_ — a lichess shape change surfaces deep in the UI (perfs access) instead of at the boundary; a missing `archives` key crashes `downloadChessComGames` at `archives.filter` (`downloadGames.ts:28`). `getStats` (`chess.com/api.tsx:18-45`) additionally assumes `.last` exists whenever a perf key exists — true by zod/type, unchecked in the function (pinned only for missing _perfs_: `chess.com/tests/api.test.ts:35-66`).

### 6.11 Tabs, session storage, tree invariants — incremental findings (extends §5)

- **U-50 The tree session is seeded into sessionStorage _before_ the tab is published, because `TreeStateProvider` hydrates the store from storage at creation.** — _assumed at_ `BoardsPage.tsx:362+` → `TreeStateContext.tsx:16` → `tree.ts:137-147`; _maintained at_ statement order — `openFile.ts:70` (seed) before `:81-82` (publish/activate); `src/utils/tabs.ts:75` (seed) before `:79-80`; _category_ CONSTRUCTION; _breaks_ — publishing before seeding hydrates an **empty tree** for the new tab (the seed lands after store creation and is never re-read) — the opened game silently appears blank while its PGN sits in sessionStorage unused. Pinned outcome-wise (`launch.test.ts:95-118`, `files.test.ts:126-129`), **order-wise by nothing**. See **S-33**. _dev-guard_ — make `publish` take the tree, or assert ordering in one place. _closed 2026-12-09 (aggregate phase 4)_ — the dev-guard's first option landed: `TabPublicationPort.publish(tab, tree)` — the adapter seeds `treeSessionStore` **before** `placeTab`, so the ordering is structural (pinned order-wise via the adapter, `jotaiTabs.test.ts`); `openFile` and `duplicateTab` rewire onto it; `ImportModal` (which updates an existing tab) seeds through `tabSessionStore.seed` before its tab update. Deviation: `createTab` (`src/utils/tabs.ts`) keeps its callback-based signature (13 callers) and the seed-then-place statement order — noted at the seed site; no cheaper structural option was found.
- **U-51 Session tree shape & tab-id namespaces.** — `sessionStorage[tabId] = {version: 0, state: TreeState}`; `version` is ignored by the app's direct loader but **is** compared by Zustand's persist hydration (**S-30/S-31/S-32**, corrected 2026-12-08). Additionally: **tab ids are 8 hex chars, unique by `Math.random` luck, and key three namespaces at once** — sessionStorage trees, atom families, and backend game ids (`${tabId}-game`, `src/application/game/startGame.ts:204`; the suffix convention duplicated at `BoardsPage.tsx:83`); _maintained at_ nowhere (collision-unchecked; suffix duplicated in two files); _category_ CONVENTION (format pinned: `tabs.test.ts:132-135`); _breaks_ — an id collision shares a session tree and a backend game between two tabs; changing the `-game` suffix on one side orphans the live game on tab close (abort hits an unknown id → status error, silently ignored). See **S-4**. _stays 2026-12-09 (aggregate phase 4)_ — the id-collision check stays deferred; phase 4 keys the publish seed by the same tab id but adds no uniqueness guard.
- **U-52 `placeTab` replaces a sole "new" placeholder with the first real tab; otherwise appends. Nothing enforces "at most one placeholder".** — _assumed at_ `src/application/tabs/placeTab.ts:3-8`; _maintained at_ all publishers (`jotaiTabs.ts:27-28`, `src/utils/tabs.ts:79`); _category_ TEST-PINNED (`tabs.test.ts:332-352,436-445`); _breaks_ — multiple `new` tabs can accumulate (each NewTabHome open appends) — then the placeholder-replacement rule never fires again. See **S-7**. _stays 2026-12-09 (aggregate phase 4)_ — the placeholder pile-up stays deferred; `publish` keeps `placeTab` the single choke point for port users (duplicateTab intentionally appends).
- **U-53 `duplicateTab` must copy the source tab's sessionStorage tree to the new id.** — _assumed at_ `BoardsPage.tsx:124-146` (copy at `:128-130`); _maintained at_ the duplicate flow; _category_ CONSTRUCTION; _breaks_ — forgetting the copy yields a duplicate tab with an empty board while `tabsAtom` still claims a persisted game. Note it copies the tree but **not** `${id}-puzzles` (**S-34**). _closed 2026-12-09 (aggregate phase 4, stale-snapshot half)_ — `duplicateTab` loads the source through the pending-first `tabSessionStore.load` and publishes it (`publish(tab, tree)` seeds before place), so a debounced tree write can no longer be missed. The puzzles half stays deferred: the copy still skips `${id}-puzzles` (**S-34**).
- **U-54 Recent files: `path` is the identity key (name may change), newest-first, capped at 10; the persisted array has no schema.** — _assumed at_ `recordRecentFile.ts:10-11`; reader `src/adapters/session/recentFiles.ts:6` (unvalidated `atomWithStorage`); _maintained at_ `recordRecentFile` (total, pure, pinned); _category_ TEST-PINNED (`recordRecentFile.test.ts:13-51`; legacy storage shape pinned `recentFiles.test.ts:18-47`); _breaks_ — a corrupted/hand-edited `recent-files` entry (missing `type`) flows unchecked into the Files page badge/routing. See **S-35**.

### 6.12 Feedback & deep-link lifecycle

- **U-55 Deep-link import uses one fixed notification id with a show→update lifecycle; `update` is a silent no-op when the id is no longer active.** — _assumed at_ `src/application/feedback/importDeepLink.ts:37,51-52,64,72-73`; _maintained at_ `src/adapters/feedback/mantineFeedback.tsx:182,199-216` (`activeIds` set; `update` guards on it); _category_ TEST-PINNED (happy path: `importDeepLink.test.ts:38-141`) / CONVENTION (the closed-notification edge); _breaks_ — if the user manually closes the "importing" notification (which otherwise never auto-closes, `timeout: false`) before the import finishes, the failure `update` is dropped — **no error is shown at all**. _dev-guard_ — `fail(id, …)` instead of `update(id, …)` at `importDeepLink.ts:72` — `fail` falls back to `show` when inactive (`mantineFeedback.tsx:221-225`).
- **U-56 Only `encroissant://import?url=…` links have side effects; any other URL is ignored, an invalid URL fails loudly.** — _assumed at_ `importDeepLink.ts:39-49` (protocol/host guards), `:65-74` (catch → fail); _maintained at_ the guards + `new URL` throwing; _category_ GUARDED (promoted 2026-12-08: protocol/host selection is enforced and tested — `importDeepLink.test.ts:92-114`); _breaks_ — an `https://` deep link silently does nothing. The `!pgn` branch (`:55`) **is** production-reachable after all: `chessComGame.ts:45-47` returns `{ kind: "ok", pgn: "" }` for an empty move list, and `getGameFromUrl.ts:32,48-50` rejects only `null`.
- **U-57 Every `FeedbackText` key has a translator case; missing i18n resources fall back to English defaults.** — _assumed at_ `mantineFeedback.tsx:10-174`; _maintained at_ TypeScript exhaustiveness (a new union member without a case → TS2366); _category_ GUARDED (type level) / CONVENTION (resource files, via `defaultValue` fallbacks).

### 6.13 Parsing conventions: time control, markdown, game names, saves

- **U-58 Time-control strings follow the grammar `"S+I" | "S" | "1/<days>" | "-"; everything else is silently misclassified.** — *assumed at* `src/utils/timeControl.ts:2-8`(prefix checks;`split("+").map(Number)`), `:10,13`(increment×40 heuristic); *maintained at* PGN`TimeControl`tags / DB`time_control`column — Rust`COALESCE(time_control, '')` (`src-tauri/src/db/stats.rs:88`), so `""`is reachable; *category* TEST-PINNED (grammar + every bucket boundary:`timeControl.test.ts:4-44`) / CONVENTION (garbage input); *breaks* — `""`(game with no time control) → initial 0 → total 0 → "ultra_bullet"/"bullet";`"abc"`→`NaN`→ falls through to "classical"/"rapid". Consumers:`ratingData.ts:36`, `OverviewPanel.tsx:119`. Note `initial`is *seconds* on both sites, matching`startGame`'s ms→s header formatting (`startGame.ts:133-138`, pinned `startGame.test.ts:89`).
- **U-59 `isPlainText(text)` ⇒ the markdown pipeline renders it identically to raw text (the regex is a conservative over-approximation).** — _assumed at_ `src/utils/markdown.ts:7-13` (`MARKDOWN_SYNTAX`); _maintained at_ the regex's conservatism (any syntax character forces the parser); _category_ TEST-PINNED (`markdown.test.tsx:56-64` — corpus + render-equality check); _breaks_ — a GFM syntax the class doesn't know (**note `|` is absent**) renders as literal markup inside a "plain" comment — silently different from the formatted path. The sanitize schema re-adds `<u>` for tiptap's `++text++` (`markdown.ts:17-21`), pinned (`markdown.test.tsx:66-96`); comments are untrusted (PGN/databases), so the sanitize step must stay. _validation 2026-12-08_ — **the universal equivalence is refuted**: `isPlainText("\tcode")` is true, yet Markdown renders a leading tab as an indented code block (`<pre><code>`), while `Comment.tsx:13-17` renders a trimmed span; the corpus test misses the case. The regex→parser over-approximation direction holds; the render-equality claim does not.
- **U-60 `getGameName` treats `?`/empty players as missing; the filename sanitizer treats `"Unknown"` and `????.??`/`????.????.` dates as unusable.** — _assumed at_ `src/domain/tree/gameName.ts:3-9`, `src/application/files/saveFile.ts:41-51`; _maintained at_ `parseHeaders` defaults (`parser.ts:60-61`: `Black ?? "?"`); _category_ TEST-PINNED (`launch.test.ts:150`; `saveFile.test.ts:57-72`; `tabs.test.ts:527-603`); _breaks_ — a player literally named "Unknown" loses their name in tab titles and suggested filenames.
- **U-61 `saveToFile` always emits a trailing blank line after the PGN, and database saves route by `gameOrigin.kind === "database"` using `(database, gameId)` as the write target.** — _assumed at_ `src/utils/tabs.ts:100-106` (trailing `\n\n`), `saveFile.ts:81-91,140-141`; _maintained at_ the writer paths; `writeGame(path, gameNumber)` assumes `gameNumber` remains a valid 0-based index into the file; _category_ TEST-PINNED (`tabs.test.ts:447-476,500-510`; `saveFile.test.ts:75-94`); _breaks_ — an externally truncated file makes the stored `gameNumber` point past the end → backend write error → typed `command-error` outcome, tree stays dirty (pinned).

### Contrast — enforced invariants in utils/application/hooks

- `getStoredDirectory` validates directory overrides — `JSON.parse` + `typeof === "string"` + non-empty, else fall back to app-data defaults (`directories.ts:4-14`); every `get*Dir` also `ensureDirectory`s the result (`:16-21`); `getDocumentDir` falls back to `homeDir` when `documentDir()` rejects (`:38-42`). Pinned `directories.test.ts:35-95`.
- `tabValue` throws "No tab selected" on a dangling `activeTabAtom` (S-8); persisted atoms are zod-validated on read with default+warn fallback (S-23); `tabSchema ≡ Tab` type-asserted (S-36).
- `engineSchema` validates persisted engines and generates missing ids (`src/utils/engines.ts:7-66`); `enginesAtom`'s transform re-ids duplicates on load (`engines.ts:63-73`, S-17).
- `createFile` refuses to overwrite (`exists` → `Result.err("File already exists")`, `files.ts:81-83`, pinned `files.test.ts:264-273`); `recordRecentFile`/`placeTab` are total functions with pinned dedupe/cap/placeholder semantics.
- Explorer counts are range-gated twice — schema `.min(0)` plus `appendCount`'s bounds (`explorer.ts:78-87`, pinned `lichessExplorer.test.ts:171-188`); remote statuses are checked before use: chessdb `status !== "ok"` → `[]` (`chessdb/api.ts:116-118,146-148`), lichess explorer/tablebase `!res.ok` → throw (`lichess/api.tsx:231-233,252-254,276-278`). **Exception: `getCloudEvaluation` alone skips the check** (U-33).
- `startLiveGame` makes stale/foreign events impossible to apply — `active` flag + `gameId` filters on all three listeners and the snapshot callback, idempotent dispose (`src/application/game/liveGame.ts:88,93,96,103,113-122`), all pinned by `liveGame.test.ts:105-342`.

---

## Cross-cutting themes

### A. The same assumption, enforced zero or two times (duplication drift)

The most frequent shape: an invariant shared by several writers/readers with no single owner —
when one copy drifts, the others keep working and the inconsistency goes silent.

| Invariant                      | The copies                                                                                                          |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| One child per move             | SAN key (`tree.ts:594`) vs geometry key (`tree.ts:861-869`) vs parser enforcing neither (`parser.ts:152`) — T-3/C-3 |
| "Whose move was it?"           | `halfMoves` parity (six sites) vs FEN turn (`clock.ts:100`, `EvalChart.tsx:115`) — T-5/C-1                          |
| Root halfMoves vs FEN fullmove | parser formula (`parser.ts:86`) vs `defaultTree`'s 0/1 (`domain/tree/tree.ts:19`) — T-23                            |
| `.info` sidecar path           | unanchored `replace` (`file.ts:20`) vs anchored regex (`files.ts:89`) — U-7                                         |
| Legacy-DB detection            | `legacy.rs:25-33` vs `puzzle.rs:15-19` — R-22                                                                       |
| Query-default normalization    | `databaseQueries.ts:39-40,65-68` vs `adapters/tauri/databases.ts:83-84,110-113` — U-43                              |
| Engine-moves key format        | five-plus inline spellings, no helper — S-15/C-12                                                                   |
| `${tabId}-game` suffix         | `startGame.ts:204` vs `BoardsPage.tsx:83` — U-51                                                                    |
| `db_info` keys                 | bare literals at ~8 sites — R-17                                                                                    |
| Annotation ↔ NAG consistency   | three tables, two type-checked, one not — T-14/P-10/P-11                                                            |
| Annotation dedup               | `addAnalysis` dedups, parser doesn't — P-12                                                                         |

### B. Tolerant readers hide violations from strict readers

`getNodeAtPath` clamps stale paths to the nearest ancestor (`domain/tree/tree.ts:41`) — a
policy, not a check — while other readers of the _same_ `position` data index raw and crash:
`isThreeFoldRepetition` (`tree.ts:644-645`), `stepBranch` (`tree.ts:246-248`), `getPGN`
(`chess.ts:304`, P-17), `clock.ts`'s parent lookup (C-6). `resolveDeleteTarget` (`tree.ts:669-677`)
is the only place that re-establishes strictness via identity. Whether a violation is loud or
silent therefore depends on which reader you ask (T-1, T-10, T-13, R-18).

### C. Termination and liveness by convention

Loops and awaits that assume a match/state exists; the failure mode is a **hang, not a crash**,
which is why they survive: `findAnnotationPosition`'s `while (true)` (T-2 — more reachable than
first thought: malformed parity can defeat the caller's count guard), the repertoire
transposition-cache await cycle (C-34 — needs a repeated-FEN leaf; an imported knight shuffle at
the counter cap produces one), UCI `wait_for` with no timeout, where an unresponsive engine can
strand analysis _and_ its cancellation (R-27/R-28), the conversion `inProgress` lockout after a
mid-conversion reload (S-22 — recoverable via Add Games/account import), and `useProgress`'s
uncancellable effect (U-30 — a stale-update race rather than a hang, though mismatched ids can
make progress appear stuck).

### D. Units, parity, ordering: semantic contracts on bare `number`/`string`

The type system carries none of it; one division or comparison encodes the contract: the
ms-vs-s lattice with `TimeControlField.seconds` actually holding milliseconds (C-4/T-6), clock
semantics "the mover's pre-move time; the opponent's lives on the parent" (C-5/R-9), `halfMoves`
parity and fullmove agreement (T-5/T-23), ascending `dates` (C-26), `NaN`-as-contract
(U-20/C-21/C-9), 1-based `page` (R-20), the `[x, x+3000]` rating sentinel (U-41), seconds-vs-ms
in `initial` (U-58).

### E. Ownership and aliasing blindness

Values cross module boundaries by reference or by statement order with no copy, no contract, no
check: the store mutates caller-owned `path` arrays (T-17), `forceEnPassant` mutates its `dests`
argument (C-13), the `firstTab` module constant is mutated through NewTabHome (S-5), `decodeTCN`
pushes the same mutated move object (U-36), the tree seed must land _before_ the tab is published
because the store hydrates at creation (U-50/S-33), and the cache-invalidation guard deliberately
does not cancel in-flight `Arc` clones (R-13).

### F. Assertions instead of checks

Checks exist but are misplaced: `!` at call sites instead of validation (T-19, P-27, U-16, U-33,
U-38); `expect`/`unwrap` encoding assumed data (R-52 — reachable through registered IPC but with
no current frontend caller, R-53's `lazy_static` poisoning, R-55's swallowed serve error);
**tautological asserts** that document rather than guard (`analysis.rs:163` R-39, `pool.rs:171`
R-14, `vision.rs:39` R-58); **guards that are not dead after all** — `if (!node)` and `clock.ts`'s
`?.` fire on the negative/fractional/sparse indices `getNodeAtPath` does not clamp (T-10/C-6,
corrected 2026-12-08).

### G. Rehydration trust

Persisted JSON is cast, not validated — for exactly the shapes most likely to drift: tree
sessions (S-31/P-9), puzzles (U-38), recent files (U-54), keymaps (S-24), accounts (S-27), the
database view store (S-20). Version handling is split (corrected 2026-12-08): Zustand's persist
hydration **does** read and compare numeric versions, while the app's `tabSessionStore.load`
ignores them — the two readers can disagree (S-32/U-51); keymaps do merge missing defaults; and
engine ids survive reloads because `createAsyncZodStorage` writes regenerated ids back (S-17).
The validated exceptions (tabs, engines, directories, explorer options — S-23) show the pattern
works where it is applied — with one caveat: the async storage repairs _schema_ failures only;
malformed JSON falls into its catch and leaves storage unchanged.

### H. Stringly-typed protocols between modules

Producers and consumers are tied by string literals, not types or shared constants: eval-key
formats (S-15/C-12), progress ids across five files (U-30), `${tabId}-game` / `${id}-puzzles` /
`deck-${file}-${game}` (U-51/S-34/S-26), error-_text_ matching — `"Search stopped"` pinned
against a deleted Rust variant (U-3), `Error`'s `Display` as the wire format (R-59), the
`ply_count` serialization outlier (R-21), `db_info` keys (R-17).

### I. Tolerated partial failure

Failures are absorbed at the edges — and the absorption sometimes loses information with no
trace: N toasts for N broken files (U-2), silently-dropped explorer games (U-32), vanished
rejections (U-45), fire-and-forget writes (U-47), skipped PGN tokens (P-2), discarded
variation-root annotations (P-7), root glyphs dropped on every export (P-21), deep links that
silently do nothing and an error notification that can be closed into oblivion (U-56/U-55).

### What enforcement looks like when it exists

The repo's working patterns, worth reusing where the themes above bite:

- **Type-level totality**: `Record<Annotation, …>` literals (`presentation/annotation.ts:15`),
  `tabSchema ≡ Tab` (`tabSchema.ts:47-53`), `toDomainToken` exhaustiveness (P-25),
  `formatScore`'s `.exhaustive()` (C-19), `positionFromFen`'s tuple (C-39).
- **Storage with reset-and-repair**: `createZodStorage` warns, defaults, writes back (S-23).
- **Guard structs with Drop semantics**: `DatabaseCacheInvalidation` brackets _most_ writers —
  not all: collection mutations build the guard after committing and compaction bypasses it
  (R-13, corrected 2026-12-08).
- **Atomic publication / total functions**: legacy `persist_noclobber` is the genuine one (R-26);
  `placeTab` and `recordRecentFile` are pure guarded updates, not atomic I/O, and their
  guarantees are write-local (S-7/S-35/U-52).
- **Multi-layer normalization**: exact-FEN position queries enforced at use case, adapter and
  backend (U-42).
- **Loud throws at the right boundary**: `tabValue` (S-8), `swapMove`'s `parseFen().unwrap()`
  (C-11), `CommandError` routing (U-1/U-6).

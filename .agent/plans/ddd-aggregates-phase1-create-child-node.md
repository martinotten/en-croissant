# Plan: phase 1 — the node-creation boundary (`createChildNode`)

Implements phase 1 of `.agent/plans/ddd-aggregates-target.md` (the flagship): one
transaction body for every node the tree aggregate grows. Ground:
`reports/invariant-audit.md` entries T-3, T-4, T-5, T-7, T-18, T-22, T-23 (+ T-6's
single conversion site) at HEAD `15f586b7`.

Reviewed by Opus 5.5 (`claude-agent`) 2026-12-09: **approve-with-fixes**, all fixes
applied below (dedup key geometry → SAN, the parser's fourth insertion site, the
`addBestMoveVariation` duplicate guard, the PV `break`, the `store.test.ts:420`
pin, the parser FEN-degradation changes, the variation-arg edge, the `makeMoves`
drift). Review verdicts recorded at the end.

Status: **implemented 2026-12-09** — commit 1 `0ebb596b` (boundary + derivation),
commit 2 `4e748c1c` (writer retargets + pins + audit close notes), review-fix
round `e0d1c3af` (the Opus implementation-review fixes).

## Closes

| Entry | How it closes |
|---|---|
| T-3 one child per move | one dedup key (SAN) inside `createChildNode`; the store writers and the parser mainline converge. **Remains:** the variation attach at `parser.ts:136` (see below) |
| T-4 fen/halfMoves derived from parent | the derivation lives in `createChildNode`; writers stop computing it. The variation-root `halfMoves` override stays by design (it is the variation mechanism) |
| T-5 parity (write side) | every `halfMoves + 1` increment collapses into the one site (readers untouched) |
| T-7 child 0 is the mainline (write side) | the store writers' only insertion site owns `unshift` vs `push`. **Remains:** `parser.ts:136` |
| T-18 move/san pairing | the boundary always sets both or neither; `createNode` stays the raw fixture factory |
| T-22 legality (narrowed) | `chessops` `Position.isLegal(move)` rejects before any side effect; the `"--"` guard goes |
| T-23 root halfMoves vs FEN | `defaultTree` derives with the parser's formula — one derivation site |
| T-6 (partial) | the ms→s clock conversion stays in the one boundary |

Rehydrated trees (`setState`/persist) carry whatever they hold — out of scope, as
in the target plan. Not closed here: T-5/T-7 read sides (phase 4/5), T-10 totality,
T-21 identity check, T-9 dirty, the T-18 type-level union, the `makeMove`
in-producer sound (a later phase).

## Design

New export in `src/domain/tree/tree.ts` (domain, not the store: the PGN parser must
retarget onto it too, and `domain` must not import `state` — `scripts/lint-deps.mjs`;
the target plan's "in the tree store" is superseded):

```ts
export type ChildNodeResult = { node: TreeNode; created: boolean; position: Chess };

export function createChildNode(
    parent: TreeNode,
    move: Move,
    options?: { mainline?: boolean; clock?: number },
): ChildNodeResult | null;
```

Checks first (pure — the only tree mutation is the final insert), one commit last.
Order:

1. `positionFromFen(parent.fen)` — unparseable parent → `null` (no mutation).
2. `pos.isLegal(move)` — rejects illegal moves, including the `"--"` case (empty or
   wrong-colour origin square ⇒ empty `dests`), promotion mismatches (a pawn
   reaching the back rank without a promotion), drops via pockets, and castling via
   `normalizeMove` (chessops 0.15.1 `isLegal`, `chess.ts:377-391`). Rejection →
   `null`, parent untouched.
3. `san = makeSan(pos, move)` on the pre-move position.
4. `pos.play(move)` → `fen = makeFen(pos.toSetup())`; `position = pos`.
5. Dedup: a sibling with the same **SAN** → `{ node: existing, created: false,
   position }`, no mutation (T-3). SAN is the key, not geometry: with legality gated
   in step 2, SAN is unique among legal sibling moves in standard chess, while
   geometry is not — castling arrives as both king-to-target (`e1g1`, from UCI,
   tablebase data, board drags) and king-to-rook (`e1h1`, from `parseSan`), and both
   render as `O-O`. One key for all writers; this replaces
   `addBestMoveVariation`'s geometry key, which today misses castling duplicates.
6. Build via the existing `createNode({ fen, move, san, halfMoves:
   parent.halfMoves + 1, clock })` (T-4/T-5/T-6/T-18 — `clock / 1000` stays here,
   the single conversion site).
7. Commit: `mainline ? parent.children.unshift(node) : parent.children.push(node)`
   (T-7). Return `{ node, created: true, position }`.

`createNode` stays exported (test fixtures build raw nodes with it); it performs no
derivation — `createChildNode` owns the derivations, so there is exactly one
derivation chain, not two divergent factories.

Immer note: writers call this on `Draft<TreeNode>` inside one `produce` —
structurally a `TreeNode`; rejection returns `null`, so the whole writer call is
one transaction (factory rule: no invalid result is ever produced).

### T-23: one root-halfMoves derivation

New helper in `src/domain/tree/tree.ts`:

```ts
export function rootHalfMovesFromSetup(setup: Pick<Setup, "fullmoves" | "turn">): number {
    return (setup.fullmoves - 1) * 2 + (setup.turn === "black" ? 1 : 0);
}
```

- `defaultTree`: `halfMoves = position ? rootHalfMovesFromSetup(position.toSetup()) : 0`.
  Unparseable FEN keeps the `0` fallback (the C-39 soft edge) — pinned by a test,
  not fixed here (fixing it needs a total `positionFromFen`, T-10 territory).
- `innerParsePgn` (`parser.ts:86-87`): the inline formula and its `parseFen` unwrap
  go away; the `halfMoves` parameter survives only as the variation override:
  `if (halfMoves !== undefined) root.halfMoves = halfMoves;` (`parser.test.ts:363-367`
  pins a deliberate top-level override). Top-level trees get the formula from
  `defaultTree`.
- The variation recursion (`parser.ts:121`) passes **`prevNode.halfMoves`** instead
  of `root.halfMoves - 1`: equal everywhere except a variation before the first
  move (`prevNode === root`, so `- 1` is off by one and the variation children get
  the wrong parity) — which this fixes.
- `setFen` / `setHeaders` / `reset` inherit the fix through `defaultTree`.

## Writer retargets

1. **`makeMove`** (`tree.ts:557-638`): replace the inline parse/makeSan/"--"/play/
   dedup/createNode/insert with one `createChildNode(moveNode, move, { mainline,
   clock })` call. `null` → `return` (no side effects — same shape as today's
   `"--"` guard). The header logic (checkmate/stalemate/insufficient-material via
   `result.position`, threefold/50-move via `result.node.fen`) still runs before
   the position update and for **both** `created` and duplicate results — a
   duplicate carries the would-be position, exactly as today (the move is played
   before the dedup branch decides). Sound stays after the `null` check (fires for
   duplicates, as today) — lifted out of the producer in a later phase.
   Position-update logic and the T-21 `state.position === position` identity check
   are untouched; the duplicate branch navigates as today.
2. **`addBestMoveVariation`** (`tree.ts:863-911`): its `existingChild` geometry
   dedup, makeSan/play/makeFen/createNode and both `children.push` sites become
   `createChildNode` calls. First node: `if (!result?.created) return;` — a
   duplicate keeps today's early return (the PV must not be appended onto the
   existing child; `storeEdges.test.ts:181-199` pins this). PV loop:
   `if (!result) break;` and `if (!nextMove) break;` — a rejected or
   unparseable token invalidates the rest of the PV (the position would not
   advance, so the next token would be tested against the wrong side to move).
   The loop chains `result.node` / `result.position`.
3. **`innerParsePgn` San branch** (`parser.ts:143-162`): keep the `parseSan`/
   `parseUci` resolution, then `createChildNode(root, move)`; `null` → `continue`
   (a UCI token that parses but is illegal no longer creates a node); advance
   `prevNode`/`root` via `result.node` (already pushed). The inline
   makeSan/play/makeFen/createNode go away. Dedup never fires on this path
   (`root.children` is always empty there — every San token appends to a fresh
   node); the duplicate case lives at the variation attach. `startingComments`
   handling is untouched.
4. **Variation attach (`parser.ts:136`) — remains for now.**
   `prevNode.children.push(first)` is the fourth insertion site, and where a
   malformed PGN creates duplicate siblings (T-3); merging a duplicate variation
   (its continuation subtree and `startingComments`) is a separate design decision
   — deferred, and T-3/T-7 close only for the store writers + the parser mainline.
5. **`makeMoves`** (`tree.ts:355-376`): gate `pos.isLegal(m)` before `pos.play(m)`
   — otherwise a boundary-rejected move lets the local position drift ahead of the
   tree and later tokens parse against the wrong position. `appendMove` routes
   through `makeMove` and needs no changes.

## Behaviour changes (explicit)

- Illegal moves no longer create nodes, for any writer: `"--"` (as today),
  wrong-colour origin, pawn-to-back-rank without promotion, illegal UCI tokens
  (T-22's narrowed fix).
- Drops are rejected: chessops' `Chess` has no pockets, so `isLegal` refuses
  drop moves; nothing in the app sends drops (implementation-review finding).
- `addBestMoveVariation` dedup key geometry → SAN: an engine `e1g1` best move no
  longer duplicates an existing castling child.
- `addBestMoveVariation`'s PV loop breaks on a rejected or unparseable token
  (today it continues; either invalidates the rest of the line).
- Parser: a garbage FEN gives `halfMoves: 0` instead of throwing
  (`parseFen().unwrap()`); a FEN that parses but describes an invalid position gets
  `0` instead of the formula value (C-39 territory); UCI tokens that parse but are
  illegal are skipped; a variation before the first move gets correct child parity.
- `makeMoves` stops at the first rejected move instead of drifting.
- `defaultTree`/`setFen`/`setHeaders` trees from a fullmove ≥ 2 FEN get the correct
  root `halfMoves` — exported move numbers become right (T-23); parity readers are
  unaffected (the dropped offset is even, per the audit's blast-radius note).
- `makeMove`'s dedup key is unchanged (already SAN).

## Tests

New `src/domain/tree/tests/createChildNode.test.ts`:

- illegal move (`e2e5` from the initial position) → `null`, parent untouched (T-22)
- unparseable parent fen → `null`
- derives `fen` (post-move) and `halfMoves` (parent + 1) — T-4/T-5
- created node always carries both `move` and `san` — T-18
- duplicate SAN → `{ node: existing, created: false }`, parent untouched — T-3
- castling as `e1g1` onto an existing `e1h1` child → `{ created: false }` (T-3 —
  the case a geometry key would miss)
- `mainline: true` unshifts to index 0; default pushes — T-7
- `clock: 180000` → `node.clock === 180` — T-6
- `rootHalfMovesFromSetup`: fullmove 3 white → 4, black → 5; initial FEN → 0

`defaultTree` pins (new file or the closest existing suite):

- `defaultTree("… w - - 2 3").root.halfMoves === 4`; black-to-move variant → 5 (T-23)
- unparseable fen → `0` (C-39 soft edge, pinned)

Store / parser pins (extend existing suites):

- `makeMove` with illegal `e2e5` creates nothing — extends the `"ignores illegal
  moves"` pin in `src/utils/tests/store.test.ts:848`
- `setFen` fullmove-2 FEN → `root.halfMoves === 2`… and one end-to-end: a move on
  such a tree exports with the right move number (`chess.ts:63-64` readers) — T-23
- `makeMoves` with an illegal UCI token stops without drifting the local position
- castling through `addAnalysis`: an `e1g1` best move onto an existing `e1h1`
  child reuses it (no duplicate `O-O`)
- **Commit 1 updates `store.test.ts:420-431`** ("should handle setFen": `"… w - -
  2 3"` now expects root halfMoves 4)
- Must-not-regress pins: `storeEdges.test.ts:78` (duplicate navigates),
  `store.test.ts:995` + `storeEdges.test.ts:181` (analysis reuse),
  `store.test.ts:840` (unreadable fen), `store.test.ts:864` (mainline unshift),
  `store.test.ts:870` (clock seconds), `parser.test.ts:363-367` (override)

Implementation-review addendum (2026-12-09) — pins added or re-fitted:

- `makeMoves` re-fitted: payload `["e2e5", "d7d4", "d2d3"]` → no children (the
  original payload passed with or without the gate)
- the parser skips a UCI token that parses but is illegal (`h1h5` → only `e4`)
- a variation before the first move gets child `halfMoves` 1 (the old formula
  gave 0; the pin documents the index-0 attach quirk)
- `addAnalysis` stops the PV at the first illegal token (`e7e4` after `d4`;
  with `continue`, `d7d5` would append)
- the castling `addAnalysis` pin drops its no-op reassignment and asserts the
  reused child takes the `??` from the 500 → −500 trend
- the T-23 export pin asserts the `[SetUp "1"]` tag its comment names

## Gates and commits

Gates per commit: `pnpm test` (full vitest run), `pnpm lint` (tsc + oxlint),
`pnpm lint:deps`, `pnpm exec oxfmt --check` on touched files, `git diff --check`.

1. `feat(tree): add the createChildNode boundary and one root-halfMoves derivation`
   — `createChildNode` + `rootHalfMovesFromSetup` + `defaultTree` fix + parser
   formula removal + the `prevNode.halfMoves` variation-arg fix + the new unit
   tests + the `store.test.ts:420` update. Writers untouched; every other existing
   test green.
2. `refactor(tree): retarget the writers onto createChildNode`
   — `makeMove`, `addBestMoveVariation`, parser San branch, the `makeMoves` gate +
   the new store/parser pins + inline `*closed*` notes on the audit entries
   (validation-note style, with T-3/T-7 narrowed; the re-tally stays phase 6).

## Review verdicts (Opus 5.5, 2026-12-09 — approve-with-fixes, all applied)

1. **Placement:** domain is right (the parser must use it; domain may not import
   state). The target plan's "in the tree store" is superseded — noted there.
2. **Result shape:** keep `| null` — every caller treats rejection as a silent
   no-op, matching the store's convention; "nie ein ungültiges Ergebnis" holds
   because no node is created.
3. **Dedup key:** geometry was wrong (castling: `e1g1` vs `e1h1`, both `O-O`) →
   SAN, with legality gated first.
4. **Header re-key:** re-parsing gives the same answers, but returning the
   post-move `position` from the boundary is cleaner — adopted.
5. **Commit split:** right granularity; commit 1 must update `store.test.ts:420`
   and carry the parser's throw→0 change.
6. **Scope:** no creep beyond the listed behaviour changes.

## Implementation review (Opus 5.5, 2026-12-09 — approve-with-fixes, all applied)

Reviewed `5b2f3584..4e748c1c` + the final plan + the audit notes. All eight
plan-review fixes landed; plan↔code fidelity holds line for line; the
duplicate path and header order are unchanged; the audit notes are honest
(including the remains). Fixes applied: the `makeMoves` pin re-fit (it passed
without its fix), the three missing pins (parser illegal-UCI skip, variation
parity, PV break), the PV loop breaking on unparseable tokens too, drops-
rejected recorded as a behaviour change, and the style nits (`import type`,
the `const position = pos` alias, the export pin's SetUp assertion, the
castling pin's no-op line + `??` assertion). The T-7 audit note gains the
index-0 quirk.

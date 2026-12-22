# Phase 0 PGN fixture contract

The phase 0 PGN fixture exporter writes deterministic TypeScript snapshots to
`tests/gpui/fixtures/pgn/cases.json`:

```bash
pnpm dlx tsx@4.21.0 scripts/gpui/export-pgn-fixtures.ts
# or, if tsx is not on PATH:
node_modules/.bin/tsx scripts/gpui/export-pgn-fixtures.ts
```

The exporter has no timestamps, randomness or environment-dependent output.
It runs the TypeScript domain parser/exporter (`src/domain/pgn/parser.ts`,
`src/domain/pgn/export.ts`, tree/annotation helpers) against a minimal
tokenizer that mirrors the Rust `lex_pgn` token contract for the curated
fixture corpus. Rust parity is compared against the fixture's `pgn` input and
expected snapshots, not against the TS tokenizer.

## Parser corpus

The fixtures above are hand-picked. `scripts/gpui/export-pgn-corpus.ts` covers
the cases nobody thought of: it writes many games together with the tree
React's parser builds, and
[`crates/ec-domain/tests/corpus.rs`](../../crates/ec-domain/tests/corpus.rs)
compares every move, position, NAG, comment and variation with the native
parser. It also saves, reopens and edits each game, and fails if a move
changes place. Games come from the real opening lines in `crates/ec-db/data`,
all Chess960 setups and a few special positions, continued with random legal
moves, nested variations and annotations.

- `tests/gpui/fixtures/pgn/corpus.jsonl` holds 250 games and always runs with
  `cargo test`. Regenerate it with `pnpm dlx tsx@4.21.0
  scripts/gpui/export-pgn-corpus.ts`.
- CI additionally compares 20,000 generated games.
- To compare your own files:

```bash
pnpm dlx tsx@4.21.0 scripts/gpui/export-pgn-corpus.ts --pgn games.pgn --out /tmp/mine.jsonl
EC_PGN_CORPUS=/tmp/mine.jsonl cargo test --release --manifest-path crates/ec-domain/Cargo.toml --test corpus
```

Deliberate differences from React:

- Games with illegal or null moves are refused; React skips those moves.
- `;` comments are kept; the shipping lexer drops them.
- React loses an alternative to a variation's first move, such as `1... e6` in
  `(1... c5 (1... e6))`. The native parser keeps it, and the exporter rewrites
  it as two variations so that React builds the full tree.
- Comments of a variation without moves stay on the preceding move.

## Fixture schema

Top-level file (`schemaVersion: 1`):

- `fixtures[]`: one entry per case.
  - `id`: stable slug (unique).
  - `description`, `categories`: human metadata and coverage tags.
  - `input.pgn`: PGN text.
  - `input.initialFen`: optional explicit initial FEN (overrides header FEN, as
    in `importPgn`).
  - `expected`: snapshot after parsing the input.
  - `edits` (optional): `{ description, operations[], expected }` where
    `expected` is the snapshot after replaying `operations` in order on a fresh
    parse of the same input.

Each snapshot has:

```json
{
  "position": [0, 1],
  "headers": {
    "fen": "...",
    "result": "1-0",
    "white": "Alice",
    "black": "Bob",
    "round": "1",
    "date": "2024.01.02",
    "time": null,
    "site": "Test",
    "event": "Baseline",
    "white_elo": 1800,
    "black_elo": 1501,
    "start": [],
    "orientation": "white",
    "time_control": "600+5",
    "variant": "Standard",
    "other": { "CustomTag": "kept" }
  },
  "tree": { "...": "canonical node recursively" },
  "exportedPgn": "...full getPGN output with glyphs/comments/variations/extraMarkups..."
}
```

Canonical node fields (children are ordered and exact):

- `san`, `uci` (from the stored move; `null` for the root), `fen`,
  `halfMoves`
- `annotations` (ordered array of glyph strings), `unknownNags` (array; `[]`
  when absent)
- `comment`, `startingComments` (array; `[]` when absent)
- `score` (`{ value: { type, value }, wdl: null }` or `null`), `depth`
- `clock` (seconds or `null`), `elapsedTime` (seconds or `null`)
- `shapes`: ordered `{ orig, dest, brush }` with `dest: null` for circles and
  `brush: null` when absent
- `children`: ordered array of canonical nodes

Header snapshot fields are always present; absent optional values are `null`;
`other` keys are sorted lexicographically. Internal/runtime fields not part of
the PGN contract (`id`, `dirty`, `report.inProgress`) are deliberately omitted.
Comments and starting comments preserve their text exactly.

## Edits protocol

The exporter implements the tree mutations corresponding to
`src/state/store/tree.ts` actions. The same protocol must be implemented by the
Rust comparison runner:

| Operation                                     | Semantics                                                                                                                                                                                                                                                                                                                             |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `goToMove { path }`                           | Set `position = path` (no validation/clamping).                                                                                                                                                                                                                                                                                       |
| `makeMove { path, san, mainline?, clockMs? }` | Resolve parent at `path`; parse `san` with SAN first then UCI; reject unparseable/illegal moves; create or reuse a legal child via `createChildNode` (duplicate SAN reuses sibling; `mainline: true` inserts at child index 0, otherwise appends; `clockMs` converts to seconds on the node); set `position = [...path, childIndex]`. |
| `deleteMove { path }`                         | Remove the child at `path` if it is really a child; shift `position` and `headers.start` using the store's deletion rules.                                                                                                                                                                                                            |
| `promoteVariation { path }`                   | Find the last non-zero index in `path`, move that child to index 0 of its parent, and set `position = path` with that index set to 0.                                                                                                                                                                                                 |
| `setAnnotation { path, annotation }`          | Toggle off if already present; otherwise remove any annotation in the same basic/advantage group if the new annotation has a group, append the new annotation, and sort by NAG number ascending.                                                                                                                                      |
| `setComment { path, comment }`                | Set the node comment verbatim.                                                                                                                                                                                                                                                                                                        |
| `replaceShapes { path, shapes }`              | Replace the node's shape array with the given canonical `{ orig, dest?, brush? }` entries.                                                                                                                                                                                                                                            |
| `clearShapes { path }`                        | If the node has shapes, clear them; otherwise no-op.                                                                                                                                                                                                                                                                                  |
| `setResult { result }`                        | Set `headers.result` to the supplied `"1-0" \| "0-1" \| "1/2-1/2" \| "*"` value.                                                                                                                                                                                                                                                      |
| `setFen { fen }`                              | Replace `root` with `defaultTree(fen).root` and set `position = []`; headers remain unchanged (matching the store action).                                                                                                                                                                                                            |

Sound, selection timers, dirty-flag persistence and automatic terminal-result /
threefold / 50-move header updates are outside the phase 0 edit protocol; the
fixtures avoid terminal moves so those side effects are not ambiguous.

## Comparison rules for the Rust runner

The following is the full parity target. The current
[`parity.rs`](../../apps/ec-gpui/tests/parity.rs) checks ordered moves and FENs,
starting comments, comment contents, NAGs, raw shape codes, retained tags and
results through reserialization, and all six edit sequences including their
final selection, annotation and variation order. The FEN edit creates a fresh
setup tree; preservation of unrelated headers across a setup change, full
header normalization and typed annotation fields are still pending.
For the invalid FEN and illegal move
cases the preview rejects the input; the TypeScript parser recovers a partial
tree. The preview has no write path for those games.

1. Build the initial tree from `input.pgn` using the shared `ec-domain` PGN
   parser, passing `input.initialFen` as the explicit FEN override when
   present.
2. Compare `expected.position`, `expected.headers` (all fields, including sorted
   `other`), and `expected.tree` recursively with exact ordered child arrays
   and exact scalar values. Report the first JSON path mismatch with fixture
   id and categories.
3. If `edits` is present, start from a fresh parse of the same input, replay
   `operations` in order with the semantics above, and compare the final
   snapshot the same way.
4. Export the tree with the options recorded in `exportOptions` (`glyphs`,
   `comments`, `variations`, `extraMarkups` all true; headers included). Compare
   the result semantically: parse both the candidate export and
   `expected.exportedPgn` with the same parser and compare canonical headers,
   position and ordered tree. Whitespace-only differences are allowed as
   documented below; the `exportedPgn` golden string is kept as a diagnostic
   baseline.
5. Do not drop a failed fixture or normalize away semantic fields to make a
   comparison pass.

### Documented formatting differences allowed in exported PGN

Byte-for-byte equality of `exportedPgn` is **not** required. The following
differences are allowed if parsing the two PGNs yields identical canonical
metadata, positions and ordered trees:

- Line endings (`LF`/`CRLF`), trailing newline/whitespace, blank-line count
  between headers and movetext, and line wrapping/indentation.
- Header tag ordering (the roster order Event/Site/Date/Round/White/Black/
  Result is conventional, not normative); header values must decode to the
  same strings, including escape decoding and rating normalization, and the
  same set of tags must be present (including generated `SetUp`/`FEN` when the
  root differs from the initial position).
- Spacing around parentheses, comments, move numbers and NAG/markup tokens;
  move-number text may be omitted or repeated when unambiguous, provided
  parsing recovers the same ordered tree and move numbering (`halfMoves`).
- Markup order within a comment is allowed to differ only if the parsed
  metadata fields (`score`, `depth`, `clock`, `elapsedTime`, shapes) are
  identical; shape color letters may be emitted in any case accepted by
  `parseComment`.
- Numeric formatting that parses to the same value (for example equivalent
  clock fractional digits or evaluation leading zeros) is allowed.

Not allowed as "formatting": changed SAN/UCI/FEN, changed node order or
missing/extra variations, changed annotations/unknown NAGs, changed comment or
starting-comment text, changed clocks/evaluations/shapes/depths, changed
headers/result/FEN metadata, or different final position.

## Covered plan cases

| Fixture id                 | Plan coverage                                                                                                                                                                           |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mainline-basic`           | Main line, headers/metadata escaping, ratings, custom tags, edits (variation, annotation, comment, arrow, selection)                                                                    |
| `nested-variations`        | Nested variations, variation starting comments, main line resuming after variations, unknown NAGs/annotations                                                                           |
| `comments-nags-arrows`     | Root/move comments, glyph NAGs, unknown NAG, eval/depth, clock/elapsed time, circles and colored arrows, position, edits (annotation groups, comment, clear shapes, result, navigation) |
| `castling-and-custom-fen`  | Custom starting FEN, kingside/queenside castling for both sides in main line and variation, metadata                                                                                    |
| `promotions`               | Custom FEN, queen/rook/knight/bishop promotions for both sides, nested variation                                                                                                        |
| `custom-fen-black-to-move` | Custom starting FEN with black to move and non-zero fullmove; half-move/position/move-number parity                                                                                     |
| `malformed-metadata`       | Invalid result/orientation, non-numeric and out-of-range ratings, null Start normalization                                                                                              |
| `malformed-invalid-fen`    | Unparseable FEN preserved in metadata, moves skipped, empty tree                                                                                                                        |
| `malformed-illegal-moves`  | Illegal SAN tokens skipped while legal moves continue                                                                                                                                   |
| `malformed-empty-game`     | Header-only PGN, no movetext/result, empty tree/defaults                                                                                                                                |
| `edits-castling`           | Creating castling moves through edit operations from custom FEN                                                                                                                         |
| `edits-promotions`         | Creating promotion moves through edit operations from custom FEN                                                                                                                        |
| `edits-delete-promote-fen` | `promoteVariation`, `deleteMove`, annotation/comment edits, move continuation                                                                                                           |
| `edits-set-fen`            | `setFen` root replacement, move afterward, root comment                                                                                                                                 |

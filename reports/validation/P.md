# Validation — §3 PGN, annotations & imports

- **Scope:** `reports/invariant-audit.md:457–577`, including all eight contrast bullets; master `0edb953d`; 2026-12-08.
- **Numbered entries:** 29, P-1 through P-29 in order, no gaps or duplicates. **7 confirmed / 22 revised / 0 refuted / 0 doubtful.** Contrast verdicts are separate.
- **Method:** Checked the cited source and assertions, traced production callers and the locked lexer/chess dependencies, and spot-checked parser/TCN edge cases with the installed TypeScript code.

## Notable findings

- **The store does not enforce move legality.** `makeMove` only rejects exact `"--"`; from the initial position chessops renders illegal `e2e5` as `"e5"` and `play` does not validate it. Conversely, `$256` is silently discarded by the Rust lexer, not reported as a lex error.
- **Malformed TCN can succeed.** A one-character `"m"` or `"m\u0000"` returns `1. exa1 *`; `"mK"` returns illegal `1. e5 *`. The cited NUL-only rejection does not establish a general failure path.
- **Variation annotations are partly preserved.** Pre-move NAGs are discarded, but eval/clock comment directives survive verbatim in `startingComments` and can round-trip with comments enabled.
- **Imported `Start` can fail at two different levels.** A number/object fails path iteration; an array such as `[1]` on a one-child root can let board navigation resolve the root but make variation export throw.
- **The headline needs a counting rule.** This section has 29 numbered IDs and eight contrast bullets, two of which repeat P-25/P-26. P-2/P-8 describe explicit parser behavior, P-3 is mixed, and the contrast's broad move-legality guard fails; those observations do not support a mechanical update to 228/21. Keep the 249 ID count if present numbering is retained; count cross-references such as P-16/T-23 only once if reporting distinct invariants.

## Entries

### P-1 — CONFIRMED

`parser.ts:138–141` requires the prefix; a bare `"1"` becomes unknown NAG `0` and `src/utils/chess.ts:85–86` emits `$0` on a move. The production writer uses `Nag::Display` (`src-tauri/src/lexer.rs:59–61`; pgn-reader `nag.rs:108–111`); `src/domain/pgn/tests/parser.test.ts:342–346` pins parsing `$3`, while `src/adapters/tauri/pgnLexer.test.ts:10,28` pins bare-value pass-through, not the port convention.

### P-2 — REVISED

`src/domain/pgn/parser.ts:143–151` explicitly filters tokens that fail both parsers, so the tested skip is runtime behavior rather than an unenforced all-tokens invariant; UCI is parsed syntactically and played without a legality check. `parser.test.ts:148–159,190–195` pins skipping synthetic `Zz9` and accepting/normalizing UCI; the Rust reader filters lexical junk upstream, but a syntactically valid, position-illegal token such as initial `e5` still reaches this skip and a following NAG stays on the current node.

### P-3 — REVISED

`parser.ts:85–86,90–109,143–144` and `src/domain/chess/position.ts:6–17` give a syntax error or a tree **without moves** for a kingless setup; root comments/NAGs can still exist. `parser.test.ts:388–393` directly pins skipped moves on kingless FEN; `src/utils/tests/chess.test.ts:555–559` mocks a lexer `TypeError` and only pins generic rethrow at `chess.ts:385–389`, not malformed FEN itself.

### P-4 — REVISED

`parser.ts:22–29` is last-write-wins; the live ordering is maintained by construction (`src-tauri/src/lexer.rs:37–48,102–108`; pgn-reader `reader.rs:698–710` reads tags before movetext). `parser.test.ts:94–96,119–121` asserts Outcome with a comment or by itself; neither test supplies a competing Result header, so precedence is unpinned.

### P-5 — REVISED

`parser.ts:69,174` throws on bad JSON and accepts any non-nullish JSON value as the path; `src/components/tabs/ImportModal.tsx:145–149` persists it and the store's `currentNode` iterates it through `src/domain/tree/tree.ts:38–44`, where `5`/`{}` fail. `parser.test.ts:77,98–100` pins a normal array and the `null` fallback, neither as validation; `chess.ts:224` and the repertoire writers serialize/set ordinary arrays. T-8 is related: it covers whether a well-shaped path still resolves, beyond the missing shape check here.

### P-6 — REVISED

The live lexer tolerates a **malformed** leading variation (pgn-reader `reader.rs:514–522`; `lexer.rs:64–69`); this is lexer leniency, rather than a valid RAV with no preceding move. `parser.ts:120,135,157` makes its first move a root child with `halfMoves: 0` from the default start; if first on export/main line, `chess.ts:63–72,437–448` prints `0...` and attributes any annotation/score statistics to Black.

### P-7 — REVISED

`parser.ts:120–136` drops the variation root and its typed NAG, eval, clock and shape fields, but keeps **raw** Comment tokens preceding the first SAN token, including markup; `chess.ts:65–67` re-emits those directives when comments are enabled even if extra markups are disabled. `parser.test.ts:268–272,318–338` pins the raw-text handoff and exclusion of NAGs from `startingComments`, not their absence from all typed fields.

### P-8 — CONFIRMED

`parser.ts:113–119` increments unconditionally during the scan and stops at EOF; `parser.test.ts:312–316` supplies an unmatched opener and checks that the variation is grafted. This is a pinned recovery behavior, not a requirement that input variations be closed.

### P-9 — REVISED

`src/adapters/session/treeSessionStorage.ts:40–45` casts raw JSON, unlike tab storage (`tabSchema.ts:40–45`; `src/state/atoms/tabs.ts:19`); the PGN parser never sorts rehydrated strings because its input is freshly built from `NAG_INFO`. An absent key can throw on export of a glyph-enabled move (`chess.ts:79–82`), on adding a different annotation (`tree.ts:462–468`), or on an analysis sort that compares it (`tree.ts:798,816–818`); `getGameStats` ignores it (`chess.ts:439–446`).

### P-10 — REVISED

`src/domain/tree/annotation.ts:3–65` and `chess.ts:82` canonicalize existing `$33` to `$32` today, as the minimum test and pair checks in `src/domain/tree/tests/annotation.test.ts:22–26,43–50` demonstrate. Adding a higher alias alone leaves that rule intact; adding a lower alias without updating `ANNOTATION_NAGS` leaves export using the old canonical NAG and fails the minimum test. The link to T-14's non-unique import mapping holds.

### P-11 — REVISED

The current map covers each nonempty annotation; `Record<Annotation, …>` requires extending both `ANNOTATION_NAGS` and `annotationDisplayInfo` for a new union member, but does not require adding its canonical NAG to `NAG_INFO`. Without that mapping, export/re-import can turn the symbol into an unknown NAG (`chess.ts:79–86`, `parser.ts:137–141`); `annotation.test.ts:28–31` checks only `$0` and `$99`, not union coverage or the absence of `""` across all values.

### P-12 — REVISED

`parser.ts:137–141` keeps duplicate `$1`s and `chess.ts:79–83` emits them separately; `addAnalysis` deduplicates at `tree.ts:798`. `chess.ts:439–452` counts duplicated **basic glyphs** in the annotation tallies, but CPL and accuracy are computed from scores once per node.

### P-13 — REVISED

`tree.ts:468,816–818` returns `-1` for equal NAGs; 26 distinct annotation keys currently have different numbers, but equality can occur today when `setAnnotation` sorts duplicate symbols carried from PGN (e.g. `["!","!"]` while adding ungrouped `N`). `addAnalysis` deduplicates before its own sort, so that path only has equal ranks if different symbols acquire the same NAG.

### P-14 — REVISED

Distinct rank order agrees **by construction** via `src/presentation/annotation.ts:44–53`; its test (`src/presentation/annotation.test.ts:38–46`) pins complete keys and equal metadata, not sorting behavior. The parser comparator returns zero for equal ranks (`parser.ts:141`); the store comparator never does (`tree.ts:468,817`), so the comparators are not fully equivalent (P-13).

### P-15 — CONFIRMED

`src/domain/tree/annotation.ts:67–82` intentionally lists only basic and advantage groups; `tree.ts:459–466` keeps unrelated ungrouped entries when adding an annotation (toggling the identical symbol is separate). The domain and presentation tests explicitly assert missing groups for representative symbols (`src/domain/tree/tests/annotation.test.ts:66–70`, `src/presentation/annotation.test.ts:63–69`).

### P-16 — REVISED

Same invariant as T-23: `parser.ts:86` derives the half-move offset unless overridden; `src/domain/tree/tree.ts:19` and `tree.ts:123–130` preserve turn parity only, so a later valid FEN created by the store exports the wrong absolute move number (`chess.ts:63–76`). The cited castling, stats and opening-card sites (`chess.ts:159–160,441,448`; `src/components/files/opening.ts:36–39`) use parity and are unaffected by dropping an **even** fullmove offset alone; FEN fullmove 3 should label White's next move `3.`, not `2.` as T-23's example says.

### P-17 — REVISED

`chess.ts:303–326` throws on an invalid index at a non-leaf, but silently stops at a leaf even with unused indices; T-1's navigation fallback covers indices at or beyond `children.length`, not arbitrary malformed indices. Imported `[Start "[1]"]` on a root with one child can reach `src/components/boards/BoardControls.tsx:95–97` (which catches the exception at `:111–114`); normal deletion repairs the store path/start (`tree.ts:679–719`), while `CompleteMoveCell.tsx:114` passes a rendered path to the live store (`tree.ts:404–414`). Tests at `chess.test.ts:330–340,754–766` pin valid selection; `:298–300` tests the empty-path guard.

### P-18 — CONFIRMED

The source-mode editor (`src/components/panels/annotation/AnnotationEditor.tsx:121–124`) sends arbitrary text through `tree.ts:474–483`; `chess.ts:65–66,130–133` and `src-tauri/src/db/annotations.rs:128–131` write raw braced comments. On reading `{a}b}`, pgn-reader `reader.rs:370–385` ends the comment at the first closing brace and the trailing junk is outside it; ordinary Rust DB ingestion already receives delimited comments, so the DB restore issue applies if stored text itself contains `}`.

### P-19 — REVISED

`chess.ts:95–100` exports any `dtz` node score as mate; the union permits it and `src/utils/tests/score.test.ts:72–74` pins formatting outside export. The normal ChessDB DTZ path (`src/utils/chessdb/api.ts:69–86`; `src/components/boards/EvalListener.tsx:202,225–234`) writes engine-variation data, not node scores; the ordinary node-score path consumes backend cp/mate data (`EvalListener.tsx:141–170`; `src/bindings/generated.ts:566–575`). Mislabeling is conditional on a DTZ score entering a node via a typed writer or unvalidated session; no live ChessDB-to-node path was established.

### P-20 — REVISED

`chess.ts:142–150,284–304,437–438` consistently treats index zero as mainline, and store promotion/insertion maintains that ordering (`tree.ts:612–615,729–731`). Parser pushes main moves at `parser.ts:152–159`, but a leading RAV also pushes immediately (`:135`), so `(1. d4) 1. e4 *` makes `d4` index zero and exports it as main; reconcile the category with T-7's convention for intended mainline order.

### P-21 — CONFIRMED

`chess.ts:69–87` suppresses both known and unknown glyphs when `san` is null, while root comments and extra markup have their own options (`:91–138`). Pre-move NAGs reach the root at `parser.ts:137–141`, and `src/state/tests/storeEdges.test.ts:135–147` directly verifies the other live route (analysis writes a root annotation); a PGN save (`src/utils/tabs.ts:99–106`) omits it from the resulting file.

### P-22 — REVISED

`chess.ts:117,124` throws on missing/empty brush; unsupported initials are ignored **as shapes** but the markup remains plain comment text (`chessops` `pgn.ts:815–840`). `setShapes` adapts and toggles only the first supplied shape (`tree.ts:736–754`; `src/adapters/chessground/shapes.ts:4–11,24`); normal Chessground user draws have a supported brush, while rehydrated or explicitly supplied shapes need not. The actual `src/adapters/chessground/shapes.test.ts:45–59` does exercise absent brush through the adapter, though not the export error.

### P-23 — REVISED

Seven Tag Roster order and backslash/quote escaping are explicitly established in the TS writer (`chess.ts:231–238`) and the Rust writer (`src-tauri/src/db/annotations.rs:138–158`); the cited tests (`src/utils/tests/chess.test.ts:242–284`, `src-tauri/src/lexer.rs:131–147`) directly assert the applicable output/decoding. Keep the residual newline convention (pgn-reader `reader.rs:281–312` ends the value at LF); `other` may carry roster keys through the type, but `chess.ts:207–220` explicitly overwrites them, so roster correctness does not assume their absence.

### P-24 — CONFIRMED

The ms→s conversion (`src/domain/tree/tree.ts:71`), direct PGN import assignment (`parser.ts:107–108`), and seconds formatting (`chess.ts:43–51,102–107`) agree with T-6. `src/utils/tests/store.test.ts:869–873` asserts `180000 → 180` despite the test title saying “centiseconds”; `parser.test.ts:233–238` and `chess.test.ts:342–361` also directly pin imported and exported clock/elapsed values.

### P-25 — CONFIRMED

`src/adapters/tauri/pgnLexer.ts:6–20` exhausts the generated `Token` union (`src/bindings/generated.ts:581`); with `tsconfig.json:8` strict checking, an unhandled generated variant leaves an invalid fall-through return. `pgnLexer.test.ts:10,28` asserts the bare Nag value is passed through, consistent with P-1.

### P-26 — REVISED

Returned error **results** become `CommandError` (`commandResult.ts:5–8`) and `parsePGN` maps those via `unwrap` to feedback plus plain `Error` (`chess.ts:385–389`; `src/utils/unwrap.tsx:7–17`). Invoke `Error` rejections bypass that conversion (`src/bindings/generated.ts:195–201`); `pgnLexer.test.ts:35–41` asserts status rejection/message, and `chess.test.ts:555–559,791–798` directly distinguishes rethrow from conversion.

### P-27 — REVISED

`src/adapters/network-imports/chessComGame.ts:45–60` chunks without validating length/alphabet; `tcn.ts:12–30` can pass `"undefined0"` to `parseSquare`, yielding `undefined`, and `:35` is only safe from empty code here because the regex cannot return one. The NUL-only fixture rejects **inside** chessops `makeSan`, but `"m"` and `"m\u0000"` both succeed as `1. exa1 *`; line terminators can also be skipped by the regex. `tcn.test.ts:7–33` pins valid pairs and `chessComGame.test.ts:82–83` pins only one malformed case; U-36 describes the same assumption but repeats the overbroad throw claim.

### P-28 — REVISED

`chessComGame.ts:49–62` preserves the API headers but always starts replay at `Chess.default()` and never checks legality; chessops `play` can mutate or advance the turn even when the move is illegal. Actual adapter examples: `"qC"` emits `1. -- *` and `"mK"` emits plausible but illegal `1. e5 *`; `parser.ts:143–148` skips both from the standard start, potentially invalidating later moves. U-36 is the same replay assumption.

### P-29 — REVISED

`src/application/network-imports/getGameFromUrl.ts:4,47–58` does not require `/game/export/`; plain `/<id>` and the editor example both pass its first-nonexcluded-segment logic, while scheme-less input only raises `URL`'s `TypeError` if it reaches the lichess branch. `src/adapters/network-imports/lichessGame.ts:7–11` truncates IDs and throws on non-OK; `lichessGame.test.ts:15–21` pins truncation, and `getGameFromUrl.test.ts:28–31,97–109` pins precedence, extraction and missing-ID rejection. U-37 describes the same routing convention; the import modal catches lookup rejection (`src/components/tabs/ImportModal.tsx:180–185`).

## Contrast — enforced invariants

- **Line 570 — REFUTED as stated.** `src/state/store/tree.ts:573–575` silently returns only for exact `"--"`; chessops `makeSan` is a formatter (`node_modules/chessops/src/san.ts:7–80`), and standard-start `e2e5` yields `"e5"` despite being illegal. No store legality guard prevents that input from becoming a node.
- **Line 571 — CONFIRMED.** Compile-time exhaustiveness over the generated union; same guard as P-25.
- **Line 572 — REVISED.** `parser.ts:13–20,51–70` defaults invalid result/orientation and replaces invalid or out-of-range ratings with `0` rather than clamping them; `chess.ts:202–204` emits `"-"` for unusable numeric ratings. `parser.test.ts:80–113` and `chess.test.ts:121–181` assert those cases; the result/orientation checks are on import.
- **Line 573 — REVISED.** The Rust `u8` cap holds for lexer output and DB payloads (`pgn-reader` `nag.rs:5`; `src-tauri/src/db/annotations.rs:73–78`), but `reader.rs:531–544` silently consumes `$256` without emitting a NAG; `parser.ts:140`/rehydration do not enforce the same cap on TS `unknownNags`.
- **Line 574 — CONFIRMED.** `src-tauri/src/db/annotations.rs:119–121` rejects anchors beyond the last event; `:186–196` tests the exact error on a one-move game.
- **Line 575 — REVISED.** `chess.ts:265–267` explicitly returns empty output for `[]`, but `getNodeAtPath` only clamps upper-bound staleness (`src/domain/tree/tree.ts:38–44`); negative/fractional indices evade it, and export can also silently truncate at a leaf. See P-17.
- **Line 576 — CONFIRMED.** Error results are mapped into a thrown error and other errors are rethrown, not swallowed (`commandResult.ts:6`, `chess.ts:385–389`; the two cited tests distinguish both paths). Same result guard as P-26.
- **Line 577 — REVISED.** `src/components/tabs/ImportModal.tsx:80–90` rejects malformed FEN **syntax** before `defaultTree`; it does not reject syntactically valid but illegal setups such as a kingless FEN. This is a FEN-mode UI guard, not a guard across PGN import.

P-10/P-11 extend T-14's table agreement; T-14's title says “unique” but its own evidence establishes aliasing. P-9 and P-12–P-15 extend T-15's ordering/dedup and group-replacement assumptions; grouping itself is separate from deduplication.

# Mutation testing

## Running locally

Use the same native prerequisites as the regular Tauri build. The Rust command
prepares the Aix DuckDB extension, stages the Rust crate and its runtime assets
in a temporary directory, and runs [cargo-mutants](https://mutants.rs/) there.
The build uses the committed Cargo lockfile and skips the frontend bundle by
disabling the Tauri custom-protocol feature. The Rust crate and working files
stay in place while cargo-mutants edits the temporary copy.

```sh
pnpm install --frozen-lockfile
cargo install cargo-mutants --version 27.0.0 --locked

pnpm test:mutation:tabs
pnpm test:mutation:ui
pnpm test:mutation:rust --list
pnpm test:mutation:rust --file src/db/annotations.rs -- db::annotations::tests
pnpm test:mutation:rust --file src/db/filters.rs -- db::
pnpm test:mutation:rust --file src/lexer.rs -- lexer::tests
pnpm test:mutation:rust
```

The last command mutates the entire Rust crate. File filters select mutations.
Arguments after `--` select which Rust tests run against each mutant; they are
forwarded as positional arguments to `cargo test`, which accepts a single
TESTNAME, so use one filter — a broad one like `db::` when the file's helpers
are killed by tests in sibling modules. For the full crate, omit the test
filter. Database tests that initialize the OAuth callback listener require
local socket access.

The Rust report is written to `mutants.out/` and can be redirected with
`--output`. Read `missed.txt` for survivors and `outcomes.json` for the result
and log of each mutation. The Rust runner retains Cargo build artifacts in
`src-tauri/target/mutants` by default. Set `CARGO_TARGET_DIR` to use a different
cache.

[Stryker](https://stryker-mutator.io/docs/stryker-js/vitest-runner/) writes the
tab report to `reports/mutation/mutation.html` and `mutation.json`. Its sandbox
omits the root `tsconfig.json` because Stryker 10.1.1 relies on a TypeScript
compiler API unavailable in TypeScript 7. Vite resolves the test imports, and
the regular `pnpm lint:ci` command checks the real TypeScript configuration.
Stryker workers need local socket access for logging.
On tab or session PRs, run the tab campaign and review the survivor diff
against the [file-opening baseline](./mutation-baselines/tabs.json). Classify
equivalent mutants and reject new non-equivalent survivors. Stryker runs locally
and tab scores are advisory.

The file-opening checkpoint killed 335 of 343 scored mutants (97.67%).
The eight survivors were equivalent, and five invalid Zod discriminator
mutations failed at import time. There were no uncovered mutants or timeouts.

## Tab utilities before the application-layer migration

Stryker 10.1.1 initially killed 224 of 258 scored mutants (86.82%), with 33
survivors and one uncovered mutant. Filename handling, tab restoration,
temporary paths, and PGN save assertions increased the result to 247 of 254
scored mutants (97.24%). The unreachable filename fallback was removed. Both
runs also produced five import-time errors outside of tests when mutations
invalidated the Zod discriminator or removed a variant's discriminator field.
Stryker reports those errors separately from the score. The final run had no
uncovered mutants or timeouts.

| ID  | Mutation                                                            | Why it survives                                                                                                                                       |
| --- | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0   | Replace runs of invalid filename characters one character at a time | The next replacement collapses adjacent whitespace, yielding the same filename.                                                                       |
| 13  | Treat any base-name length as valid                                 | For an empty base name, either arm yields an empty string. The `Unknown` check still applies.                                                         |
| 14  | Accept base-name length zero                                        | The selected filename is empty either way, so date selection and fallback are identical.                                                              |
| 70  | Always take the file-origin branch in `getTabFile`                  | For a valid `none` or `database` origin the `file` property is absent, so both paths return `undefined`. The persisted schema strips extra fields.    |
| 135 | Skip the empty-tab-list special case                                | Appending to an empty array yields the same one-element array.                                                                                        |
| 233 | Use `isTempFile \|\| fileOrigin` for the save-as copy               | An existing permanent PGN takes the in-place write path. Inside the save-as branch, a file origin is present exactly when the original was temporary. |
| 237 | Use `isTempFile \|\| fileOrigin` for the promoted file's game count | The same save-as invariant makes the conjunction and disjunction equivalent.                                                                          |

## Rust PGN code

The scoped campaigns used cargo-mutants 27.0.0. The crate-wide inventory
listed 1,328 candidates. The results below cover the PGN annotation module
and lexer.

| Scope               | Generated | Caught | Survived | Unviable |  Score |
| ------------------- | --------: | -----: | -------: | -------: | -----: |
| `db/annotations.rs` |        27 |     26 |        1 |        0 | 96.30% |
| `db/filters.rs`     |        59 |     59 |        0 |        0 |   100% |
| `lexer.rs`          |        34 |      1 |        0 |       33 |   100% |

For `db/annotations.rs:114:25`, changing the first `||` to `&&` leaves the
predicate equivalent. `(` and `)` cannot both match, and each already
satisfies `!token.ends_with('.')`. The mutant remains visible in the report.
cargo-mutants exits with status 2 for this run because it finds that survivor.

The lexer scored only one executable mutant. The other 33 replacements fail
to compile because they require constructors or `Default` implementations
unavailable on `ControlFlow`, `Result`, or `Token`. Neither Rust campaign had
a timeout.

The `db/filters.rs` row is a subset verification after the db module split
(test filter `db::`): all 59 mutants of the unified clause-builder module
were caught. A narrow `db::filters::tests` filter had left 23 survivors, all
in the shared read helpers (`order_dir`, `page_offset`, `where_clauses_sql`,
`fetch_count`, `build_game_order_clause`) that the games and collection tests
kill — a filter artifact, not a coverage gap.

## Logic-layer campaign and the justified-gap budget (2026-12-06)

The TS logic layer (`src/{utils,domain,application,state,adapters,presentation}`) is
mutated by `stryker.config.logic.json`. The full campaign that opened this work produced
**6299 mutants: 5401 killed (85.7%), 766 survived, 59 timed out, 57 uncovered, 16
import-time errors**. Its `high:80` threshold has no `break`, so the score is a quality
signal, not a gate. Rust (`cargo-mutants`) was already at 100%.

### What was killed

Each file was re-measured with a scoped run
(`stryker run stryker.config.logic.json --mutate "<file>"`, 30 s–3 min) after targeted
assertions were added. A confirming full re-run took the logic campaign from **5401 killed
(85.74%) to 5451 killed (86.54%)** — 50 survivors died (766 → 717). A second scoped batch
(`explorer` / `chessdb-api` / `chessops`) killed **34 more**; a full re-run confirmed
**5485 killed (87.08%)**. A branch-targeted `tree.ts` batch then killed **7 more**
(subset-verified, 132 → 125 survivors), a `repertoire.ts` batch **60 more** (71 → 11), a
`chess.ts` batch **43 more** (61 → 20) — `chess.ts` and `score.ts` were dissolved into the
concept modules on 2026-12-08, see [Chess-module split](#chess-module-split-2026-12-08) —
a `clock`/`format`/`database`/`phase`/`score` batch
**75 more** (those five files 100 → 34 survivors) and a `parser`/`chessops`/`engineAnalysis`/
`chessdb-api`/`tauri-databases` batch **100 more** (those five files 130 → 42, and
`adapters/tauri/databases.ts` to 100%) and a `store/tree.ts` batch **52 more** (125 → 65
survivors, 81.75% → 90.52%).

The long tail is the nine logic files no batch had touched. Measured together they held
**519 mutants with 423 killed (81.5%)**; two targeted rounds took them to **494 killed plus
12 timeouts — 506 scored (98.25%)**, leaving 13 unresolved (6 equivalent, 3 uncovered,
4 import-time errors). Five files reached **100%**.

A confirming full re-run of all 100 logic files then scored **6299 mutants: 5909 killed plus
59 timeouts (95.02% of the 6281 reachable ones), 301 survived, 18 uncovered and 12
import-time errors** — up from 5401 killed (85.74%) and 766 survivors at the start of the
campaign. **508 survivors died.**

| File                                                                                                                                                                                                                                                                                                                                                            | Mutants | Survivors → | Score       | What the new assertions pinned down                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------: | ----------: | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `utils/chess.ts` (dissolved 2026-12-08 into `domain/pgn/export.ts`, `domain/chess/{san,lan,material,position,figurine}.ts`, `domain/tree/{path,line,gameStats,tree}.ts`, `components/boards/{boardMoves,parseKeyboardMove}.ts`, `adapters/tauri/openingLookup.ts`, `utils/pgnImport.ts`; after-numbers in [Chess-module split](#chess-module-split-2026-12-08)) |     573 |     77 → 20 | 85% → 96.5% | `getMaterialDiff` at a full material advantage (diff 39) and the lost-piece counts; `makeLan` castling-with-check, mate SAN and the moveless fallback; hyphen-free castling; `hasMorePriority` length boundaries; the `getMoveText` markup gates (glyphs, extra markups, shapes, comments, starting-comment join, mate depth, shape separators); `getPGN`'s root defaults, blank line, root-comment and variation rendering; the anchored castling normaliser; `getMainLine`'s replay-then-normalise order; the `MAX_RATING` boundary.                                                                                                                                  |
| `utils/clock.ts`                                                                                                                                                                                                                                                                                                                                                |     122 |     23 → 16 | 75% → 87%   | the NaN live-clock annotation (no progress); the unparseable per-player control falling back to the shared control, including the zero-shared-control variant that pins the `seconds > 0` guard; the empty-tree first-child fallback; the root-only initial-time fallback; and the four-ply parent lookup (`slice(0, -1)` vs `slice(0, +1)`).                                                                                                                                                                                                                                                                                                                           |
| `utils/format.ts`                                                                                                                                                                                                                                                                                                                                               |     135 |      21 → 8 | 84% → 94%   | the negative-size and beyond-the-largest-unit `formatBytes` guards; the digit-separated theme word (`a1b`); the double-space word that `filter(Boolean)` must drop; the tera-scale `formatNodes` overflow; `roundKeepSum`'s decimal-part sort and its all-zero short-circuit.                                                                                                                                                                                                                                                                                                                                                                                           |
| `state/store/database.ts`                                                                                                                                                                                                                                                                                                                                       |      70 |      21 → 0 | 70% → 100%  | the full default query of every panel (ranges, sides, sort/direction, page size, `skipCount`) — no setter test had asserted the defaults.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `utils/phase.ts`                                                                                                                                                                                                                                                                                                                                                |     221 |      16 → 2 | 93% → 99%   | the four-per-backrank and five-vs-three `backrankSparse` boundaries; the region guards that keep `(4,4,1)`, `(3,2)`, `(0,5)` and `(1,4)` unclassified; the ten-piece and six-piece and mixedness-150/165 `getGamePhases` boundaries.                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `state/atoms/engineAnalysis.ts`                                                                                                                                                                                                                                                                                                                                 |     171 |      39 → 9 | 77% → 95%   | `allEnabledAtom`/`enableAllAtom` seed each settings atom from that engine's own `defaultSettings` (local-with-settings, local-without, cloud) **and** from that engine's own `go` mode; `engineMovesFamily` keyed by tab _and_ engine; the fallback key joining **every** game move; an engine whose stored lines are an empty array; a line exactly ten win-chance points below the best; `firstEngineWithLinesFamily`'s atom identity and its null-engine guard.                                                                                                                                                                                                      |
| `domain/pgn/parser.ts`                                                                                                                                                                                                                                                                                                                                          |     213 |      39 → 7 | 80% → 96%   | a rating at `MAX_RATING`; the `0-1`/`1/2-1/2` result literals and the empty `Result`/`Orientation` tags; the `Outcome`-token header branch when another token follows it; `halfMoves` from a later fullmove; fen trimming (header _and_ explicit); the uci fallback for a token `parseSan` rejects; a `null` `Start` tag; the main line resuming after a closed variation; nested-variation counting with a continuation inside the variation; an unclosed variation; and starting comments restricted to what precedes the first move.                                                                                                                                 |
| `adapters/tauri/databases.ts`                                                                                                                                                                                                                                                                                                                                   |      85 |      27 → 0 | 68% → 100%  | every successful query result passed through unchanged (the `convert` callback and the `"ok"` literals); the adapter's own defaults when the port is called directly (game `sort`/`direction`/`skipCount`, tournament `?.` chains); a `true` player `skipCount`; the empty fen of a position search without one; `listFiles`/`resolvePath` delegation.                                                                                                                                                                                                                                                                                                                  |
| `utils/chessops.ts`                                                                                                                                                                                                                                                                                                                                             |     174 |     30 → 12 | 81% → 92%   | `forceEnPassant` keeping every entry without an ep square; `isOp1`'s four size-guard mutants per side (a king-and-many-pawns side that still qualifies, and a lone king-and-pawn side whose pawn _is_ opposed); `getCastlingSquare` not offering the other side's rook.                                                                                                                                                                                                                                                                                                                                                                                                 |
| `utils/score.ts` (dissolved 2026-12-08 into `domain/score/format.ts`, `domain/score/evaluation.ts` and `domain/tree/gameStats.ts`; after-numbers in [Chess-module split](#chess-module-split-2026-12-08))                                                                                                                                                       |     131 |      19 → 8 | 84% → 94%   | `INITIAL_SCORE`'s literal shape; `formatScore`'s level-cp (no sign); the zero-mate normalisation; the best-move gate's swing condition (`&&` operand and `-`→`+`); the `prevprev \|\|` fallback under a non-null previous score and the black-colour zero fallback; the `-200` sacrifice boundary.                                                                                                                                                                                                                                                                                                                                                                      |
| `utils/repertoire.ts`                                                                                                                                                                                                                                                                                                                                           |     285 |     77 → 11 | 72% → 96.1% | replies exactly at `minGames`; sub-threshold replies filtered before weighting; the biggest of several missing replies; a position whose total equals `minGames`; a same-fen transposition fixture (two subtrees sharing a fen, plus leaves re-entering through the cache at deep paths) pinning the cache branches, the per-fen missing counts and the deep path keys; the gap-search parity flip for black, start-node exclusion, parent-gap blocking, tie-break comparators, the missing-games fallback and the child-index loop bound.                                                                                                                              |
| `utils/lichess/explorer.ts`                                                                                                                                                                                                                                                                                                                                     |     101 |      30 → 1 | 70% → 99%   | the query-param builders take a typed object and bypass the zod schemas, so parse through `lichessGamesOptionsSchema`/`masterOptionsSchema` (what `createZodStorage` persists) to pin every variant/speed/rating enum member and the `.min(0)` count bounds.                                                                                                                                                                                                                                                                                                                                                                                                            |
| `utils/chessdb/api.ts`                                                                                                                                                                                                                                                                                                                                          |     124 |     28 → 14 | 74% → 89%   | eval-conversion threshold boundaries — a score equal to 250_00 / 200_00 / 150_00 falls to the lower band (each threshold is `>`); the mate distance's `+1` rounding term; the game moves replayed before the query; the `MultiPV` lookup ignoring a differently-named option; every query URL parameter; and the uci/san of a non-best line.                                                                                                                                                                                                                                                                                                                            |
| `utils/chessops.ts`                                                                                                                                                                                                                                                                                                                                             |     174 |    30 → 12ᵃ | 81% → 92%   | `isOp1`'s black-side guard and no-opposition path, `getCastlingSquare` without a king, `swapMove`'s explicit colour. ᵃThe count rises only because 6 NoCoverage mutants became covered (now 1); 2 were killed outright.                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `state/store/tree.ts`                                                                                                                                                                                                                                                                                                                                           |     707 |    132 → 65 | 81% → 90.5% | the navigation guards (`goToBranchStart` stopping on the last branching move, `nextBranch` entering a move whose parent has a single child but not one whose move does not branch, `previousBranching` stopping at the first non-chain node), `appendMove` appending to the end of the main line, `makeMoves` dirtiness and its last-move-only sound, `promoteToMainline`, the capture/check sound flags, `setHeaders` keeping the tree for an unchanged fen, `clearShapes`/`setResult` dirtiness, `setShapes` told apart by origin, the PGN flags of `copyPgn`/`copyVariationPgn`, the threefold count, a black-delivered checkmate, and the analysis variation chain. |

### The long tail: the nine files no batch had touched

One scoped run mutates all nine together (8 min 51 s). The middle column is the scored
result of the final run; timeouts count as caught, so a file can be at 100% with timeouts.

| File                             | Mutants |               Killed | Unresolved |      Score | What the new assertions pinned down                                                                                                                                                                                                                                                                                                       |
| -------------------------------- | ------: | -------------------: | ---------: | ---------: | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `application/game/startGame.ts`  |     131 |                  131 |          0 |       100% | the coin landing _on_ 0.5 (not strictly greater, so the first opponent goes to black) and an explicit black colour; the default player names, the empty engine path and the option-less engine config; the initial fen dropped when it is the standard start; the shared `-` time control still writing an explicit `undefined`.          |
| `adapters/chessground/shapes.ts` |      46 |                   46 |          0 |       100% | the identity mapping of every drawable kind, and the list mapping that keeps each shape's own `color`, `role` and `scale` instead of a shared default.                                                                                                                                                                                    |
| `utils/timeControl.ts`           |      55 |                   55 |          0 |       100% | the bucket boundaries themselves — 30 s, 480 s and 1500 s land in the _upper_ bucket, and the chess.com 60/500 s pair — so every `>`/`<` comparison is pinned from both sides.                                                                                                                                                            |
| `state/utils.ts`                 |      42 |                   42 |          0 |       100% | `createZodStorage`/`createAsyncZodStorage` never write a value the schema leaves alone, never write an absent one, and always `warn` with the offending raw value before resetting.                                                                                                                                                       |
| `state/atoms/practice.ts`        |      28 |       24 + 4 timeout |          0 |       100% | the deck atom family is keyed by **both** the file and the game (relaxing either conjunct merges two decks), and a deck whose `positions` or `logs` fail the schema is reset — read through a _mounted_ atom, because `atomWithStorage` only touches the storage on mount.                                                                |
| `utils/treeReducer.ts`           |      56 |       47 + 8 timeout |          1 |      98.2% | `getTreeStructureHash` renders a node whose `san` is `null` as an empty segment (the `?? ""` fallback). The helper has no production caller, so the 2026-12-08 chess split moved it into `src/utils/tests/treeReducer.test.ts`; the file now mutates 38 mutants (33 killed, 4 timeout, 1 survivor — the never-undefined `current?.node`). |
| `application/game/liveGame.ts`   |      73 |                   69 |          4 |      97.2% | move and game-over events belonging to _another_ game are ignored, the throttled move timer and the premove timer are both cleared on dispose, and a second dispose unlistens nothing twice.                                                                                                                                              |
| `utils/files.ts`                 |      40 |                   38 |          2 |        95% | the `CommandError` arm reports through the tauri logger while a plain failure rethrows, in both `openFile` and `createFile`; `openFile` also accepts a bare path with no options.                                                                                                                                                         |
| `state/atoms/engines.ts`         |      48 |                   42 |          6 |      91.3% | the unix _and_ windows parent-directory creation, an existing parent left alone, and a path with no separator or an empty (root) parent skipped before `exists` is even called; a non-array engines file is written back empty.                                                                                                           |
| **Total**                        | **519** | **494 + 12 timeout** |     **13** | **98.25%** |                                                                                                                                                                                                                                                                                                                                           |

### What is justified to survive

The remaining 331 unresolved mutants (301 equivalent-or-defensive, 18 uncovered, 12
import-time errors) are mostly mutants with no observable effect, not weak tests. The
recurring categories:

| Category                    | Example                                                                                                                            | Why it survives                                                                                                                                         |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Equivalent arithmetic       | `pieces.p * 1` → `/ 1`; `cp *= -1` → `/= -1`                                                                                       | Scaling by 1 (or -1) is identical.                                                                                                                      |
| Guarded boundary            | `hasMorePriority`'s `i < len` → `i <= len`                                                                                         | The `===` in the same condition exits the loop first.                                                                                                   |
| Re-derived cache write      | repertoire/tree `fenMissingCache.set(...)` → `;`                                                                                   | The value is recomputed, or the `?? 0` fallback already yields it.                                                                                      |
| Mock-ignored argument       | `searchPosition(..., "coverage-calc")`, `type_: "exact"` → `""`                                                                    | The test mock reads only `position.fen`.                                                                                                                |
| Separator literal           | `path.join(",")` → `join("")`                                                                                                      | Single-segment paths ("0", "1") are identical either way.                                                                                               |
| Comparator on distinct keys | `sortAnnotations` `>` → `>=`                                                                                                       | Nags are unique, so the order is unchanged.                                                                                                             |
| Unobservable parse field    | clock `parseTimeControl`'s increment/moves blocks                                                                                  | `getClockInfo` only derives progress from `seconds`; the parsed increment/moves are never read.                                                         |
| Clamping resolver           | clock `getNodeAtPath(...)?.clock` → `.clock`                                                                                       | `getNodeAtPath` falls back to the last valid ancestor and never returns undefined, so the `?.` never short-circuits.                                    |
| Default-parameter coercion  | `domain/score/evaluation.ts` (ex `utils/score.ts`) `prevprev \|\| {…}` → `true`/`false`/`&&`                                       | The clamp is a local `Math.min(Math.max(…))` copy of `@tiptap`'s `minMax(value = 0, …)`, which coerces the undefined to 0, landing on the same value.   |
| Unreachable threshold       | `domain/score/evaluation.ts` `winChanceDiff > 20` → `>= 20`                                                                        | the logistic win-chance never lands exactly on 20/10/5 for the integer centipawns the pipeline produces.                                                |
| Sign-irrelevant comparator  | chessdb `score > 0 ? 1 : -1` → `>= 0`                                                                                              | the branch is only reached when `abs(score)` exceeds a threshold, so the score is never 0.                                                              |
| Unused result               | chessdb `queryBest`'s `res.score *= -1`                                                                                            | the caller reads only `depth`, `pv` and `pvSAN`; the negated score is dropped.                                                                          |
| Redundant loop bound        | chessops `i < 4 && shifted.nonEmpty()`                                                                                             | the ranks the guard skips are empty or hold no black pawn, so the intersection is unchanged.                                                            |
| Occupied-square exclusion   | chessops `file < squareFile(king)` → `<=`                                                                                          | the king's own file is added to the candidate set, but it holds the king and is never intersected with a rook.                                          |
| Re-normalised recursion     | parser `subvariations > 0` guard                                                                                                   | the recursive `innerParsePgn` re-parses the collected parens, and only the first child of a variation survives, so stopping early yields the same tree. |
| Normalised-away token       | parser's seed `["Stryker was here"]` in `variation`                                                                                | an unknown token type matches no branch, and the comment filter drops it before it can be mapped.                                                       |
| No-op guard                 | parser `comment.shapes.length > 0`, `clock !== undefined`                                                                          | pushing zero shapes, or assigning the `undefined` the node already holds, changes nothing.                                                              |
| Colour-irrelevant fallback  | engineAnalysis `pos?.turn \|\| "white"`                                                                                            | `normalizeScore` only branches on `"black"`; `undefined` and `""` behave like `"white"`.                                                                |
| Settings-less engine        | engineAnalysis `engine.type === "local" ? engine.settings \|\| [] : undefined`                                                     | a cloud engine carries no settings, so both arms land on `[]`.                                                                                          |
| Collapse-equivalent regex   | format `[_-]+` → `[_-]`, `([A-Z]+)` → `([A-Z])`                                                                                    | the split/filter/join pipeline collapses separator runs and acronym splits identically.                                                                 |
| Boundary identity           | format `decimals < 0` → `<= 0`, `value <= 0` → `value < 0`                                                                         | both arms yield the same output at the boundary.                                                                                                        |
| Module-init mutant          | phase `getMixednessRegions` loops                                                                                                  | the region table is computed at import time, outside any test.                                                                                          |
| Uncovered code              | —                                                                                                                                  | No test loads the branch; covering it kills the mutant, not an assertion.                                                                               |
| Conjunct dropped            | tree `s.orig === shape.orig && s.dest === shape.dest` with the first conjunct → `true`                                             | The surviving conjunct still decides, so the index is unchanged.                                                                                        |
| Colour-irrelevant literal   | tree `cur.halfMoves % 2 === 1 ? "white" : "black"` with `"white"` → `""`                                                           | Only `"black"` changes `normalizeScore`; `""` behaves like `"white"`.                                                                                   |
| Unreachable storage method  | engines `enginesFileStorage.removeItem`                                                                                            | `atomWithStorage` reads and writes but never removes, so the method is dead code no test can reach.                                                     |
| Anchor-equivalent regex     | engines `key.replace(/^engines[\\/]/, "")`                                                                                         | The only key is the literal `"engines/engines.json"`, which already starts with the prefix.                                                             |
| Status literal untested     | files `unwrap({ status: "error", … })` → `status: ""`                                                                              | `unwrap` only compares against `"ok"`, so any other status throws the same error.                                                                       |
| Call-site-guarded return    | liveGame `if (!pendingMove \|\| !active) return` in `flush`                                                                        | `flush` only ever runs from a timer that `cancelBatch` clears on dispose, and only after a move was queued.                                             |
| Never-undefined variable    | treeReducer `while (current?.node)` → `current.node`                                                                               | `current` is assigned an object on every path, so the optional chain never short-circuits.                                                              |
| Import-time error (12)      | engines `zodArray`'s `catchValue`, liveGame's `status === "playing"`                                                               | The mutation breaks the module or a type at load, before any test runs.                                                                                 |
| Timeout (59)                | tree.ts analysis/variation loops (L190–269); treeReducer's three `for` loops; parser's variation scan; format's `formatNodes` loop | The mutant makes a loop non-terminating under the existing fixtures.                                                                                    |

`scripts/dump-survivors.mjs` reproduces the classification: it prints every unresolved mutant
of `reports/mutation/mutation.json` together with the exact source substring Stryker mutated
(the report ships the instrumented source, whose line numbers do not always match the file).

The largest remaining block is `state/store/tree.ts` (65 survivors and 37 timeouts of 707
mutants): a 900-line zustand/immer store tested across `store.test.ts`, `storeEdges.test.ts`
and `deleteMove.test.ts`. What is left there is non-terminating loops, conjunct-dropping
equivalences (`a && b` with `a` replaced by `true` keeps `b`), the clamping `getNodeAtPath`
guards and the sign-irrelevant colour literals; further gains need per-action branch fixtures.
The next blocks are an order of magnitude smaller — `utils/clock.ts`
(16), `chessdb/api.ts` (14), `chessops.ts` (12), `repertoire.ts` (11) — and
`application/accounts/downloadGames.ts` (8) plus `utils/fideMatch.ts` (8) are the only files
outside `utils` above 5. (The former `utils/chess.ts` block of 20 and `utils/score.ts` block of
8 no longer exist as files: the 2026-12-08 split scattered them into `domain/tree/path.ts` (7+3
timeout), `domain/pgn/export.ts` (5), `domain/chess/material.ts` (4),
`components/boards/{boardMoves,parseKeyboardMove}.ts` (3), `utils/pgnImport.ts` (1),
`domain/tree/gameStats.ts` (1 timeout) and `domain/score/evaluation.ts` (8) — see
[Chess-module split](#chess-module-split-2026-12-08).)

### Coverage gaps

`node scripts/coverage.mjs` splits the TS half into **logic** (gate 95%; now 99.08% stmts /
97.90% branches) and **ui** (floor 65.8% stmts). The UI floor is raised to the measured
value on every campaign (`pnpm coverage:update`), so it carries no headroom. What stays
uncovered in the UI is integration-shaped rather than unit-shaped:

- **Routes and the Tauri surface** — `src/routes/*` and the `@/bindings` command wrappers
  are exercised by the Playwright e2e suite, not by jsdom unit tests.
- **Chessground / datatable panels** — `BoardsPage` (339), `Puzzles` (317), `ImportModal`
  (225), `OverviewPanel` (218) and the remaining `panels` cluster render Mantine datatables
  and the board. They are covered where a pure helper exists
  (`computePuzzleSessionTotals`, `scoutfishQuery`, `file.ts`) and left to e2e where the
  value is layout.
- **Defensive nullish fallbacks** — `?? []`, `?? 0` and `!engines` guards no fixture
  reaches; the logic layer's remaining single NoCoverage mutant is the same story.

Lifted from near-zero this way: `engines` 99%, `files` 11% → 22%, `puzzles` 5% → 15%,
and within `panels`: `NoDatabaseWarning`, `EngineSelection`, `DatabasePanel` 0% → 90%,
`AnalysisPanel` 0% → 90% and `BestMoves` 0% → 94%. Earlier campaigns lifted
`SelectedDatabasePanel` 0% → 95% and added `GameFilters` and `Modals`, taking the ui floor
from 47.64% to 53.01%.

The most recent campaign took `components/databases` from 47% to **98.04% statements**
(2759/2814, 291 tests in ten `tests/` files) and the ui floor from 53.01% to **62.18%**.
It also disproved the "integration-shaped" excuse for the UI half: the same pattern that
worked for the logic layer works here — mock the heavy leaf components (chessground,
datatable previews, sub-panels), render the real parent, and assert through the props and
callbacks the parent hands down, plus the real state it drives. Only the layout remains
genuinely e2e-shaped.

Per-file, after that campaign: `SubFenEditor`, `TournamentTable`, `GameCard`, `PlayerCard`,
`GamePreview`, `FideInfo`, `DatabaseView` 100%; `PlayerTable` 99.4, `GameTable` 97.9,
`TournamentCard` 99.3, `ConditionCard` 98.8, `AddDatabase` 98.6, `ScoutfishQueryModal` 99.3,
`DatabasesPage` 98.3; `useGameCollection` 93.9 is the one file left below 98, because its
remaining branches are error paths of the swr fetcher that no fixture reaches.

The campaign after it took `components/files` from 77.55% to **99.13% statements**
(1144/1154, 125 tests in eleven `tests/` files) and the ui floor from 62.18% to **65.8%**.
`DirectoryTree` — the largest single UI file at 350 statements and the one the "chessground
and drag-and-drop are e2e-shaped" claim rested on — went 56.57% → **99.71%**, and `FileCard`
0% → 100%. Three stubs made it work:

- **`react-draggable`** is replaced by a `cloneElement` stub that translates the DOM event
  into the `{clientX, clientY}` / `{touches}` shapes the tree reads, so the real drag
  threshold, the drop hit test and the click-suppression ref are all exercised. The drag
  context itself is a real object with getters, which is what lets `isOver` be asserted.
- **`mantine-contextmenu`**'s `showContextMenu` records the items it is handed when the row
  is right-clicked, so the menu is asserted per row instead of by render order.
- **`jotai`** atoms are mocked per family key (`deckAtomFamily`) or reset through
  `getDefaultStore()` (`expandedDirectoriesAtom`), which is what makes the repertoire badge
  and the expand/collapse state testable.

The rest of the cluster follows the databases pattern: `FilesPage` 98.5 (the swr error and
loading branches plus the canonical-selection hook), `Modals` 98.01, `useDirectoryDrag`
97.67, and `FileIcon`, `FilesSelectedPanel`, `FilesToolbar`, `opening` at 100%.

## Chess-module split (2026-12-08)

`utils/chess.ts`, `utils/misc.ts`, `utils/score.ts`, `domain/tree/{types,annotation,gameName,index}.ts`
and `utils/annotation.ts` were dissolved into concept modules (`domain/{tree/{node,shape,path,line,tree,gameStats},game/headers,annotation/annotation,chess/{san,lan,material,position,figurine},pgn/{nag,export},score/{types,format,evaluation}}.ts`,
`application/pgn/importPgn.ts`, `utils/pgnImport.ts`, `adapters/tauri/openingLookup.ts`,
`components/boards/{boardMoves,parseKeyboardMove}.ts`, `components/common/evalChartRange.ts`).
Verification ran `pnpm test:coverage` and a scoped Stryker campaign over exactly those 28 source
files with normal test discovery (6 min 53 s, exit 0):

```sh
npx stryker run stryker.config.logic.json --mutate "src/domain/tree/{node,shape,path,line,tree,gameStats}.ts,src/domain/game/headers.ts,src/domain/annotation/annotation.ts,src/domain/chess/{san,lan,material,position,figurine}.ts,src/domain/pgn/{nag,export,parser}.ts,src/domain/score/{types,format,evaluation}.ts,src/application/pgn/importPgn.ts,src/application/files/openFile.ts,src/adapters/tauri/openingLookup.ts,src/utils/{pgnImport,chessops,treeReducer}.ts,src/components/boards/{boardMoves,parseKeyboardMove}.ts,src/components/common/evalChartRange.ts"
```

(The `components/*` files are outside the logic config's default globs; passing them via
`--mutate` is accepted. `reports/mutation/mutation.json` was copied to
`.agent/plans/chess-ts-split-after-mutation.json`; the phase-0 baseline is
`chess-ts-split-baseline-mutation.json`, run at `0edb953d` over the 8 pre-split files.)

**Totals.** Baseline: 1177 mutants — 1112 killed (94.48%), 50 survived, 14 timeout, 1 uncovered.
After: 1429 mutants — 1357 killed (94.96%; Stryker's total score 95.80% counts timeouts as
covered), 57 survived, 12 timeout, 3 uncovered, 0 errors. Reconciliation matches mutants by
(function name, mutator, replacement, source snippet) — not path/line/id — because the split
moved code between files. On the 1018 keys common to both runs (1123 vs 1120 mutants; the
difference is three duplicated `stack`-loop keys whose second copy lived in
`getTreeStructureHash`, which moved into its test file): killed 1061 → 1059, timeout 11 → 10,
survived 50 → 50, uncovered 1 → 1.

**Regressions: none.** No common mutant went killed/timeout → survived/uncovered. One apparent
`getGameName` regression+gain pair was a pairing artifact of duplicate keys — its status
multiset is identical (`{2 killed, 1 survived}` before and after). One gain: `treeReducer`'s
`i < 0` EqualityOperator mutant went timeout → killed. The 309 after-only mutants are files the
baseline never mutated (`parser.ts` 213, `openFile.ts` 42, `position.ts` 12, parts of
`export`/`evaluation`/`format`/`annotation`/`lan`/`evalChartRange`/`pgnImport`/`importPgn`) plus
new code (the local `clamp`, the `formatScore` `switch`, the derived `isBasicAnnotation`, the
`makeLan({ move, san })` signature); all are killed except `format.ts`'s two uncovered mutants
(the unreachable `default:` throw — defensive, `ScoreValue` is a closed union) and `parser.ts`'s
7 survivors + 2 timeouts, which are the documented justified categories above. The 57
baseline-only mutants are relocations and rewrites whose counterparts are all killed: the
ts-pattern `match().exhaustive()` mutants (18, now the `switch`), `getTreeStructureHash` (17,
moved into `treeReducer.test.ts` and still tested), the derived `isBasicAnnotation` (8),
`takeWhile`/`skipWhile` (5, now 100% killed in `evalChartRange.ts`), and the
`getMoveText`/`makeLan`/`parsePGN` block mutants (8, now killed in `export.ts`, `lan.ts`,
`pgnImport.ts`). All 57 after-run survivors are pre-existing documented survivors in their new
homes: `tree/path.ts` 9, `score/evaluation.ts` 8, `chessops.ts` 12, `pgn/export.ts` 5,
`chess/material.ts` 4, `tree/tree.ts` 4, `game/headers.ts` 3, `boards/parseKeyboardMove.ts` 2,
`boards/boardMoves.ts` 1, `utils/pgnImport.ts` 1 (the `unwrap` status literal),
`treeReducer.ts` 1 (never-undefined `current?.node`).

**Coverage after the split** (from `coverage/coverage-summary.json`): 100% statements / branches
/ functions / lines for all 28 files except two. `score/format.ts` 93.33% stmts / 90.9%
branches — the one uncovered line is the `switch`'s defensive `default:` throw, new code with no
pre-split counterpart at 100% (`score.ts` was fully covered; ts-pattern's `exhaustive()` had no
uncovered default). `utils/chessops.ts` 98.41% stmts / 97.05% branches / 98.3% lines vs the
baseline's 98.76 / 97.82 / 98.7 — the _same_ single uncovered defensive line (`newSquare ===
undefined` `continue` in the castling rook-square loop) and the same single NoCoverage mutant;
the percentages drop only because `parseSanOrUci` moved out to `chess/san.ts` (100% killed),
shrinking the denominator. No line lost coverage to the split itself. Project total: 70.39%
statements (baseline 70.4%) — flat.

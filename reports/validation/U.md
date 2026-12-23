# Validation — §6 Utils, application & hooks

Scope: `reports/invariant-audit.md:833–961` at `0edb953d`; 61 entries and six contrast bullets. U-1…U-61 appear in sequence with no gaps or duplicates. Date: 2026-12-08.

Verdicts: **21 confirmed / 38 revised / 2 refuted / 0 doubtful**.

Method: Read the cited source and test ranges, checked the assertions and production callers, traced §5/§3 links, and ran small read-only probes for disputed library behavior.

## Notable findings

- **U-61:** A stale PGN game number past EOF can append at EOF and mark the tree clean. The cited dirty-state test injects an unrelated write failure.
- **U-7:** The sidecar mismatch can reject the Files directory load when the miscomputed parent does not exist; the default-metadata outcome is only one possible case.
- **U-47:** Chess.com file clearing and appending are issued in order but completion is unordered; a late truncate can lose a completed append.
- **U-51:** Zustand checks numeric tree-session versions during hydration. The direct loader bypasses that check, so a version bump can make the two readers disagree.
- **U-59:** A leading tab bypasses the plain-text detector, but Markdown treats it as an indented code block. The test corpus misses this case.
- **U-42 / U-56 / contrast:** Dedicated position search and deep-link protocol/host selection are guarded. The live-game snapshot callback checks disposal and status, but does not check game identity or freshness.

## Entries

### U-1 — CONFIRMED

The three `new CommandError` sites are in Tauri adapters; `src/utils/unwrap.tsx:12–18` reports and throws a plain `Error`. `files.ts:61–66` rethrows other errors and `FileCard.tsx:49–55,70` leaves the click promise uncaught; CLI launch still issues its own generic failure notification (`launch.ts:23–32`).

### U-2 — CONFIRMED

`unwrap.tsx:7–17` invokes one log and one notification per error **result**; direct promise rejections never reach `unwrap`. `puzzles.ts:25–34` settles failures after reporting, the cited test checks only the retained list, and `FileCard.tsx:40–47` ignores the rejected loader promise.

### U-3 — CONFIRMED

`src/utils/tests/db.test.ts:153–161` asserts an undefined rejection and no feedback, and `src/adapters/tauri/databases.test.ts:189–201` asserts the exact string on `CommandError`. This is a mock-only contract today: `897d30e5` removed the Rust variant and `db/search.rs:74–81` ignores `_tab_id`; repertoire suppresses ordinary failures but explicitly rethrows abort signals (`repertoire.ts:67–69`).

### U-4 — CONFIRMED

`db.ts:113` erases nullability with `!`; `DatabasePanel.tsx:91` and `useRepertoireData.ts:16–19` guard the path and `repertoire.ts:23,43–49` uses a string parameter. There is no current unchecked null caller; a new one would pass `null` to a required Rust `PathBuf` and fail at the IPC boundary.

### U-5 — REVISED

The adapter preserves returned status failures and propagates rejected promises (`gameCommands.ts:4–7`), but the generated binding distinguishes actual `Error` values from all other reasons by JS type, not transport versus command provenance. `gameCommands.test.ts:17–41` asserts both adapter channels, and `useDeleteMove.test.tsx:73–95` checks that neither failure mutates the tree.

### U-6 — REVISED

`useStartGame.ts:74–98` sets the ID before confirmation, toasts `CommandError` only, and leaves a rejected start's ID behind; `startGame.test.ts:181–199` pins ordering, and `useLiveGame.ts:25–26` gates subscription on `"playing"`. The CLI launcher always reports, but ordinary `utils/files.ts:61–66` also rethrows non-`CommandError` without feedback (U-1).

### U-7 — REVISED

`components/files/file.ts:20–36` replaces the first `.pgn`; `utils/files.ts:89` replaces only the suffix, which `files.test.ts:212–227` directly exercises. If the wrong directory exists, the fallback can write/read `"other"` metadata and alter badge/practice routing; if it does not, the awaited sidecar write rejects the recursive listing (`file.ts:22–30,50–74`).

### U-8 — REVISED

The cited tests exercise normalized matching (against the duplicate `isInTempDir` implementation), production open-origin classification, in-place autosave and completed copy before promotion. `fileReader.ts:18–35` is a lexical, case-folded test; on a case-sensitive filesystem or through aliases it can misclassify even without a file move, and missing files may be recreated by `write_game` (`pgn.rs:251–254`).

### U-9 — CONFIRMED

`databaseCatalog.ts:10` and `puzzles.ts:31` have identical extension-only filters and accept matching directory names for lookup. Unsupported names disappear, while probe errors become catalog error entries or puzzle toasts (`adapters/tauri/databases.ts:127–137`, `puzzles.ts:22–34`).

### U-10 — CONFIRMED

`utils/directories.ts:4–14` catches malformed JSON and rejects non-strings and `""`; `directories.test.ts:57–65` checks all three fallbacks. GUARDED for the utility reader; the ordinary storage atoms themselves do not run this validator.

### U-11 — REVISED

`utils/files.ts:80–92` unconditionally adds `.pgn` and awaits both writes before counting; `files.test.ts:275–283` asserts both writes and the count error. A doubled extension is reachable today: `components/files/Modals.tsx:42–62` trims the user's name but never strips `.pgn`.

### U-12 — CONFIRMED

`src/state/atoms/engines.ts:34–38,40–51,77` derives the on-disk filename from the key and treats an unreadable/missing source as absent. Renaming the effective filename without migration loses access to existing settings; an equivalent key spelling that resolves to the same filename does not.

### U-13 — CONFIRMED

Rust serializes command `Error` as a string (`src-tauri/src/error.rs:187–193`); generated wrappers distinguish JS `Error` by `instanceof` and cast other rejection reasons as-is (`generated.ts:9–14`). This preserves the construction convention but does not validate the runtime type accepted by `commandData`.

### U-14 — CONFIRMED

The four generated methods are raw invokes; Rust returns `Option` for `get_progress` (`progress.rs:49–58`). `useProgress.ts:7–13,30–33` leaves both the initial lookup and clear rejections uncaught; `useDefaultEngines` instead exposes its fetcher error via SWR.

### U-15 — REVISED

The binding annotations and numeric IPC convention are real (`generated.ts:514,519,530–531,580`, `main.rs:205`), but `startGame.ts:9–12` is an erased cast on the outgoing config, not enforcement. `databaseCatalog.test.ts:6–8` creates numeric fixtures and the start adapter test checks forwarding; neither crosses IPC, and the live clock fixture actually uses `BigInt`, so wire encoding is a convention, not test-pinned.

### U-16 — REVISED

`toSessionPuzzle` is the only splitter, and `puzzleHelpers.test.ts:74–85` pins split and completion, not nonempty/legal UCI; Rust passes the database column through (`puzzle.rs:71–87`). For `""`, `parseUci` returns **undefined**, leading to an invalid tree-move payload; for an empty array, `parseUci(undefined)` itself throws.

### U-17 — REVISED

`puzzle.rs:149–171` echoes the supplied path and returns `None` for a missing file or a legacy DB it deletes; a non-puzzle DuckDB can instead fail the `puzzles` query. `puzzles.test.ts:91–98` pins null filtering only; `usePuzzlesSession.ts:68–74` compares the persisted path to the catalog value, so a changed spelling can clear an existing selection on refresh, but a user can select the new path again.

### U-18 — CONFIRMED

`liveGameEvents.ts:43–57` owns the raw snapshot status conversion; `application/game/liveGame.ts:109–110` consumes the mapped union. The cited adapter test asserts the mapped finished result, and the game tests exercise both playing and finished application snapshots.

### U-19 — REVISED

`misc.test.ts:4–21` pins strict identity, including distinct equal-looking objects, and the cited downstream tests pin numeric path behavior. The helper also works with shared object references; only replacing numeric paths with separately allocated value objects would cause the asserted identity mismatch, and current callers are typed `number[]`.

### U-20 — REVISED

`misc.test.ts:59–78` pins both empty-input `NaN`s and clamping, and `chess.ts:455–458` produces those stats for an unscored side. `ReportPanel.tsx:74–87` requires both accuracies to be positive, so zero scored moves hide the accuracy/CPL cards rather than render `NaN` verbatim.

### U-21 — CONFIRMED

`misc.ts:13–36` implements lazy prefix/suffix operations, and `misc.test.ts:23–51` asserts stopping and resumption semantics. `EvalChart.tsx:100–101` is the only production consumer; the predicate includes `null` and would truncate at the first `undefined` if malformed data supplied one.

### U-22 — REVISED

`usePlatform.ts:5–6` uses `"os"`; the cited tests pin an **initial** lookup failure and non-fetch on absent platform. A failed revalidation with cached platform data can retain that data; an open engine dialog with no platform uses an undefined key (disabled by SWR), while a closed one uses `null`.

### U-23 — REFUTED

`useDefaultDatabases.ts:6–10` uses ordinary `useSWR`, with default focus/reconnect/revalidation semantics and no lifetime fetch limit; `opened` disables the key whenever false. `useDefaultDatabases.test.ts:27–47` exercises separate closed/open renders, not reopening or cache lifetime; the unchecked response cast is real.

### U-24 — CONFIRMED

`useDefaultEngines.ts:8–20` keys on OS only, includes BMI2 in the request, filters both fields and casts the result; `AddEngine.tsx:97,223` assumes names and a splittable path. The cited tests pin gating, request URLs and filtering; stale-BMI2 reuse requires a change to the currently stable capability.

### U-25 — REVISED

All six cited call sites use the same literal, but `GameTable`, `useGameCollection` and `DatabasePanel` conditionally disable it. Mutation can revalidate mounted subscribers with enabled keys in the same SWR cache; it does not make all six fetch unconditionally.

### U-26 — REVISED

`useDeleteMove.ts:9–17,33` needs the provider for actual deletion; with a valid current tab and absent tree context, a normal call dereferences `null` (an explicit empty path returns early). If moved outside the selected-tab subtree altogether, the tab-scoped atoms can already throw during render (U-27).

### U-27 — REVISED

The get/set throws in `tabScoped.ts:11,17` make the read/write contract GUARDED (S-8); the separate writer assumption is S-1, and S-11 concerns unguarded family keys. `BoardsPage.tsx:197–202,284–288` mounts only the active panel, so a dangling or temporarily null selection does not establish a reachable render failure for `useDeleteMove` in the current layout.

### U-28 — REVISED

`useDeleteMove.ts:17–33` returns before **both** backend and local mutation for a live variation; it does not diverge locally. The tests at `:63–71,97–105` assert the ply translation and both non-calls; variation refusal is GUARDED, the ply mapping is pinned.

### U-29 — REVISED

The redundant turn-clear effect must run before interval setup (`useGameTimer.ts:23–28,53–97`), but an increment can also be granted on entering play or when fullmove/increment dependencies change. Tests assert start-time increments/countdown at fixed turns, not exactly one increment per turn transition; no production caller exists.

### U-30 — REVISED

`useProgress.ts:8,17` and the cited button flows use exact IDs, with executable tests for foreign events and ID changes; the `engine_`, `db_`, `puzzle_db_`, and `report_` producer/consumer pairs agree. No `ProgressButton` consumes the two account IDs; a mismatch means no matching update, not necessarily 0%, since a prior item is retained and an old lookup can still overwrite it.

### U-31 — REVISED

`useThrottledEffect.ts:9–14` excludes callback identity and spreads the dependencies; `EvalListener.tsx:208+` supplies a fixed-length list. Variable length causes a React dev warning and potentially incorrect effect scheduling, not corrupted hook order; the tests pin restart/cancellation on stable arrays.

### U-32 — CONFIRMED

`lichess/api.tsx:84–101` assigns the original batch index and drops rejects; `lichess/tests/api.test.ts:57–80` asserts both. `GamesTable.tsx:43–61` only promotes the ID to a persistent database target when given a local `databasePath`; explorer rows have no such origin.

### U-33 — REVISED

`lichess/api.tsx:154–174,197–209` trusts valid PV tokens and caches parsed JSON even on HTTP failure; a syntax-invalid token yields **undefined** and can reject through the uncaught `.then` in `EvalListener.tsx:225–235`. Only an error JSON object without `pvs` produces the empty-eval case; non-JSON, JSON `null`, and malformed `pvs` can reject.

### U-34 — CONFIRMED

Both remote-engine paths parse the option with `?? "1"`; `EvalListener.tsx:217–220` converts null to `""`, and the engine schema admits nullable/string settings. The normal slider writes numbers, but persisted settings can supply `""`; chessdb returns zero sliced lines and Lichess sends `NaN`.

### U-35 — CONFIRMED

`chessdb/api.ts:116–132` dereferences `data[0]` only if `querypv` also succeeds, so an OK/empty `queryall` plus OK `querypv` rejects. The cited chessdb tests pin the non-OK `queryall` behavior, black score sign and eval band boundaries; they do not establish that the live service emits the problematic combination.

### U-36 — REVISED

The even-length/alphabet and legal-sequence conventions hold as assumptions, and the TCN tests exercise valid pairs. For a one-character chunk, the destination becomes **undefined** (the invalid square string is `"undefined0"`); an `e2` source can yield `exa1` in chessops rather than throw, so import may produce wrong SAN or reject depending on the chunk and position. P-27/P-28 overlap and should use the same qualified failure mode.

### U-37 — CONFIRMED

`getGameFromUrl.ts:4,17,47–59` uses substring precedence and the first unexcluded path segment; `lichessGame.ts:7` truncates it. The import entry points accept pasted URLs, so the puzzle-path and query-substring cases are reachable; P-29 describes the same Lichess contract.

### U-38 — REVISED

`usePuzzlesSession.ts:160–163,202–210,234–238` rehydrates without a schema and normalizes new responses only, as pinned by `puzzleHelpers.test.ts:74–85`. Rehydrating a legacy string does not itself call `setPuzzle`; selecting/reusing that entry supplies a one-character token and fails downstream, and `puzzleSessionHelpers.ts:35` also assumes parseable FEN.

### U-39 — REVISED

`explorer.ts:49–64,78–87,107–124` enforces bounds and paired params and uses local calendar fields; the cited tests exercise those behaviors and date formatting. Upper bounds are only at serialization, and the timezone example needs the opposite direction: a UTC September midnight can become August in a UTC-negative zone; UTC+13 can advance a late August instant to September.

### U-40 — REVISED

`lichess/api.tsx:282–304` uses JavaScript `Number` coercion (so whitespace, hex and decimals also select the ID path) and returns `data[0]` unchecked. The cited tests pin ID, name and HTTP error paths; an empty search array resolves to `undefined` with an inferred `any` return, which current UI consumers tolerate as no match.

### U-41 — CONFIRMED

`databaseQueries.ts:14–17` treats any ascending span of exactly 3000 as unfiltered; the player-query test asserts sentinel clearing and the UI uses `[0, 3000]`. `1000–4000` is representable by the application query API, although outside the normal slider's bounds.

### U-42 — REVISED

Dedicated `searchPosition` is **GUARDED**: `databaseQueries.ts:79` and `adapters/tauri/databases.ts:164` force `"exact"`, and `db/search.rs:92–94` returns empty vectors for other modes. `normalizeGameQuery` is a separate path and deliberately preserves `"scoutfish"` (`:20–23`, pinned by the cited game-query test); the other cited tests pin forcing for the dedicated endpoint.

### U-43 — REVISED

Game defaults agree for present `options`; the use case creates defaults if omitted, but the adapter alone emits `options: null` (`databaseQueries.ts:35–41`, `databases.ts:78–86`). Tournament defaults and empty-name normalization are duplicated; the cited adapter range asserts defaults with `"Event"`, while its later use-case integration checks a null name (`databases.test.ts:244–292`) and direct-call tests pin defaults (`:295–338`).

### U-44 — CONFIRMED

`databaseCatalog.ts:26–32` accepts a successful entry by title or `${title}.duckdb` filename, and `AddDatabase.tsx:68` supplies that filename for new installs. Tests cover each identity and exclude legacy/look-alike entries; renaming both identifiers defeats detection.

### U-45 — REVISED

`databaseCatalog.ts:12–23` drops rejected operations, while `databases.ts:127–137` converts a returned command error into an error entry. The cited catalog test asserts drop-on-rejection, not adapter error mapping (covered separately in adapter tests); disappearance from the list does not erase the file.

### U-46 — REVISED

The Chess.com filter uses the last two segments and a local month cutoff; `timestamp: null` becomes the epoch month, and unparsable dates skip only affected archives (`downloadGames.ts:21–32`). The epoch-zero truthiness check at `:60` is for **Lichess**, where omitting `since=0` is effectively all history; the cited Chess.com test pins a normal dated cutoff and progress, not the null/malformed cases.

### U-47 — REVISED

`downloadGames.ts:26,43` issues clear before append, but `accountDownloads.ts:17–22` awaits neither: truncate can finish after append, and write failures can be unhandled while progress reaches 100%. The cited test pins issuing clear and `"one\n"` for a null element, not any disk sequencing; null produces an empty joined field, not always its own blank line.

### U-48 — REVISED

`downloadGames.ts:66` passes `games * 900` for positive counts and `null` otherwise; inaccurate estimates affect progress. `downloadGames.test.ts:86–95` asserts `10 → 9000`, not the nonpositive branch.

### U-49 — CONFIRMED

`lookupAccount.ts:14–38` reports provider status values and returns null; transport/JSON decoding can still reject. Tests assert error feedback/null and no token in logged payload, while the adapters confirm Chess.com schema validation versus Lichess/archive casts, and `getStats` tests exercise missing/present perf keys rather than malformed `.last`.

### U-50 — REVISED

`openFile.ts:70→81–82` seeds before publish and the PGN-bearing `createTab` path does likewise (`tabs.ts:63–80`); the cited tests assert final storage/publication, not sequence. `TreeStateProvider` retains the first hydrated store, but S-33's universal seeding claim is too broad: `createTab` skips seeding with no PGN, and NewTabHome's play/analysis actions switch tab type without seeding (`NewTabHome.tsx:182–204`).

### U-51 — REVISED

`newTabId()` and the format test confirm eight hex chars with no collision check; S-4 and the `-game` correlation link are sound. `tabSessionStore.load` ignores `version`, but Zustand `persist` compares numeric versions with its default `0` and refuses a mismatch without migration (`node_modules/zustand/middleware.js:399–413`); correct S-32 and the cross-cutting claim accordingly, while S-30/S-31 describe the same storage and direct-load behavior.

### U-52 — REVISED

`placeTab.ts:3–8` and the cited tests pin replacement of a sole `new` by a real tab and retention otherwise; S-7 is the same rule, while at-most-one placeholder remains unenforced. The BoardsPage plus button (`:258–270`) creates extra `new` tabs, direct duplicate bypasses `placeTab`, and the rule can fire again if closures leave a sole placeholder.

### U-53 — REVISED

`BoardsPage.tsx:124–146` copies an existing raw session entry and skips `${id}-puzzles`, as S-34 says. It reads `sessionStorage` directly rather than `treeSessionStorage`'s pending-first reader, so even the real copy can be missing or stale during the debounce window.

### U-54 — REVISED

`recordRecentFile.ts:10–11` removes matches for the current path, prepends it and caps the result; tests pin these operations and storage shape, not global deduplication or sorting by timestamp. Unvalidated malformed entries reach **NewTabHome**'s icon and reopen metadata/practice routing (`NewTabHome.tsx:81,150–169`), rather than a Files page badge directly; qualify the S-35 guarantee similarly.

### U-55 — CONFIRMED

`importDeepLink.ts:3,51–73` uses a fixed ID and show/update protocol; the cited tests assert both success and failure updates. `mantineFeedback.tsx:199–225` retires closed IDs, drops inactive updates and makes `fail` fall back to `show`, so manually dismissing the progress notice can hide a later error.

### U-56 — REVISED

`importDeepLink.ts:39–49,65–74` guards protocol/host and reports malformed URLs or missing parameters; accordingly this is **GUARDED**, with tests for ignore/error behavior. `!pgn` is production-reachable on an empty string: `chessComGame.ts:45–47` returns `{ kind: "ok", pgn: "" }` for no move chunks and `getGameFromUrl.ts:32,48–50` rejects only `null`; the cited unit test uses `null`.

### U-57 — CONFIRMED

`mantineFeedback.tsx:7,10–174` returns `string` from a discriminated switch and strict TypeScript checks completeness; cases supply English defaults. This guards coverage of type keys; translation-resource completeness itself is not enforced by the switch.

### U-58 — REVISED

`timeControl.ts:2–22` accepts any `1/` prefix (the test examples use **seconds per move**, not a validated day count), then numeric coercion and bucket fallthrough give the asserted `""`/`"abc"` results. The cited tests pin representative formats and exact thresholds for both branches, not grammar validation; stats SQL makes `""` reachable and the start-game test pins the ms-to-seconds header.

### U-59 — REFUTED

`isPlainText("\tcode")` is true while the Markdown renderer produces `<pre><code>…</code></pre>`; `Comment.tsx:13–17` instead renders a trimmed span. The test pins corpus equality and `<u>` sanitization but misses leading-tab indentation; an isolated `|` is ordinary text, and table syntax needs a line break that the regex already catches.

### U-60 — REVISED

`getGameName` treats empty/`?` as presence checks, still interpolating both players when either is usable; a literal player `"Unknown"` survives in both title and filename. `saveFile.ts:41–51` discards only the whole base name `"Unknown"` and date strings `????.??.??` / `????.??`; the cited tests pin single known players, sanitization and fallback cases.

### U-61 — REVISED

`tabs.ts:100–106` appends `\n\n` and `saveFile.ts:81–91,140–149` routes database saves by their origin and keeps dirty state on reported errors; tests pin routing/failure, but only pass an already-serialized string to the use case, never asserting the serializer suffix. Rust `pgn.rs:34–59,63–106,245–278` stops at EOF without rejecting an out-of-range index, so a stale index can append successfully and mark the tree clean, or write at a stale cached byte offset.

## Contrast — guarded claims

1. **Directories (953): confirmed with scope.** Overrides are parsed/fallback-checked and every returned path goes through `ensureDirectory`, which checks existence, not type. Only databases, engines and puzzles default under app data; the document helper falls back from document to home on rejected directory lookup/path resolution, and does not await `ensureDirectory` inside the `try`.
2. **Tab storage (954): confirmed with scope.** `tabScoped.ts:11,17` guards selection; `state/utils.ts:16–33,48–68` validates reads for atoms using Zod storage, not every persisted atom. `tabSchema.ts:47–53` asserts type equality.
3. **Engines (955): confirmed with scope.** `utils/engines.ts:36,54,66` defaults missing IDs and validates shape; `state/atoms/engines.ts:63–73` repairs detected duplicates on load, but generated replacements are not themselves rechecked or added to the seen set.
4. **Create and placement (956): revised.** `files.ts:81–83` returns `Result.err(Error("File already exists"))`, with the tested preflight guard against an existing PGN; it is not an atomic overwrite guarantee. `placeTab` enforces its replacement condition and `recordRecentFile` applies its cap/path-local dedupe to well-shaped input (U-52/U-54).
5. **Explorer/remote status (957): revised.** The schema checks lower bounds, then serialization checks both bounds; the cited schema tests pin negatives and the parameter tests pin upper omissions. Chessdb's failed `queryall` returns `[]`, failed `querypv` returns `null`, and both inspect JSON `status`, not HTTP status; the cited Lichess explorer/tablebase checks do inspect HTTP status, unlike cloud eval.
6. **Live events (958): revised.** The three listeners guard activity and matching ID, and dispose is idempotent and cancels timers, as tests exercise. Snapshot consumption only checks activity/`ok`, the adapter discards `gameId`, and a late successful snapshot can be applied after newer live events; the listed tests do not pin snapshot identity or ordering.

## Headline accounting

The 61 numbered rows stand as an inventory of report entries. For a one-ID/one-category tally, move U-42 and U-56 to GUARDED (249 catalogued / at most 226 unenforced / at least 23 guarded, assuming neither was already counted there); U-10 and U-57 already say GUARDED, and U-27 and the guarded part of U-28 should not be counted again when the same guard is already represented. U-23's lifetime claim and U-59's universal equivalence are refuted, leaving narrower claims that can retain their IDs; a unique-invariant tally also needs to reconcile the overlapping §5/§3 rows and the unnumbered contrast list rather than adding them mechanically.

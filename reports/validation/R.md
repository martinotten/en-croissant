# Rust backend invariant validation

Scope: `reports/invariant-audit.md` §4, R-1–R-60 (60 entries; contiguous, no duplicates), plus eight contrast bullets. HEAD `0edb953d`; 2026-12-08.

Verdicts: 13 confirmed, 46 revised, 1 refuted, 0 doubtful.

Method: Static review of cited source ranges, test bodies, command registration and relevant callers, plus dependency source for delegated behavior; no test execution.

## Notable findings

- **R-52/R-53:** The PGN-less opening panic is reachable through the registered command, but no current frontend call site uses that binding. TSV initialization panics require bad compiled-in data; the cited FEN unwrap is a separate search-time path.
- **R-31/R-32:** Two search-restart lookups and one bulk-kill lookup unwrap a registry lookup after a separate presence check or key snapshot. EOF/removal between the operations can reach these panics through existing engine commands.
- **R-28:** A live engine that never emits `bestmove` can strand analysis and its cancellation request. The command accepts infinite mode; the report UI only offers finite modes, which can still hang on an unresponsive engine.
- **R-13:** Both existing-database collection mutations invalidate **after** committing. The test exercises the guard in isolation and does not prove that commands bracket their writes.
- **R-39/R-47:** Repeated `multipv 1` lines stall batching without growing the batch; a take-back that preserves turn can let an old engine reply through the turn guard.
- **Headline:** The numbered ranges already total 249. The report actually has 43 contrast bullets (section counts 5/8/8/8/8/6), including overlaps and some non-guards; §4 also places guarded claims inside numbered entries (e.g. R-26, R-42, R-45, R-58). The `228 / 21` split does not follow from the inventory; deduplicate and reclassify before publishing a replacement total.

## Entries

Rust paths below are relative to `src-tauri/src/` unless prefixed with `src/`.

### R-1 — CONFIRMED

The 16-field sequences align in `db/schema.rs:15–39`, `db/parse.rs:96–118`, `db/games.rs:106–116`, and `db/init-database.sql:3–23`; `db/collection.rs:216–229` appends the positional Arrow batch. A same-type swap can survive named reads; the fixtures/query and copy assertions (`db/testutil.rs:54`, `db/games.rs:169`, `db/collection.rs:332–364`) pin examples, not full alignment across all four lists.

### R-2 — CONFIRMED

The shared projection at `db/schema.rs:36` supplies the by-name mapper (`:45–84`) and export reads, including `white_title` (`db/export.rs:27–54`). An omitted name raises a DuckDB row lookup error when queried.

### R-3 — REVISED

LOW/non-NULL storage is by construction for app-generated rows (`db/import.rs:47`, `db/parse.rs:96–118,141,277,361,383`); the DDL permits NULL and collection copy preserves raw values. The normalized reader explicitly rejects a NULL blob and any decoder other than `Naive` (`db/schema.rs:56`, `db/annotations.rs:9–15`); the quoted LOW error is only the latter branch, and not every SQL read decodes the blob (`db/stats.rs:54` filters NULL).

### R-4 — REVISED

The anchor convention holds, but the cited parser sites (`db/parse.rs:197–206,440–445`) record NAGs/use the counter; increments are `:304,315,334`. The fixture `db/annotations.rs:170–186` pins restore behavior with hand-authored tokens/anchors; `db/tests.rs:333–340` additionally exercises encode→decode→restore, and `annotations.rs:119` only rejects out-of-range anchors.

### R-5 — CONFIRMED

`db/parse.rs:470–475` normalizes unusable ratings to 0; `db/export.rs:19–24,40–49` emits `-` for a stored zero and omits the tag for NULL, which AverageElo sorts as zero (`db/filters.rs:293`). Both tests in `db/tests.rs:150,173` assert stored values and round-trip/export behavior.

### R-6 — REVISED

`db/schema.rs:36`, `db/filters.rs:58,64`, and `db/parse.rs:541–568` establish dotted output/filter input and permissive import, while `db/stats.rs:84` explicitly formats with hyphens. DuckDB's `strptime` raises on mismatched separators (`try_strptime` would return NULL); the cited tests (`db/tests.rs:124`, `db/games.rs:192`) pin successful dotted use, not the failure case.

### R-7 — CONFIRMED

The defaults agree at `db/filters.rs:228`, `db/schema.rs:53–56`, `db/annotations.rs:16–19` and `db/legacy.rs:93–101`; legacy empty strings also take the default. The other SQL paths pass a nullable FEN to aixchess, whose upstream `matches_fen.cpp` and `aixrs/src/subfen.rs:156–173` also default absent starts to the standard position.

### R-8 — REVISED

`db/tests.rs:42–93` really checks identity and high-water behavior after `COPY FROM DATABASE` (`db/maintenance.rs:74–84`), including insertion after deletion of the highest ID. Collection identity is used at `db/collection.rs:25–33,95–108` and update identity at `db/games.rs:115–119`; the cited sites show no cancellation dependency.

### R-9 — REVISED

The chronology and live-move/take-back tests hold (`game/controller.rs:162–205,295–315,657–674,1058–1070`). `clock` is the mover’s stored balance **before the elapsed-time charge**, not necessarily the last displayed clock; preloaded `apply_move_no_clock` moves record `clock: None` and do not charge time (`:214–240`).

### R-10 — REVISED

`db/pool.rs:72–74,114–130,148–179` confirms lossy-string keying for pools/catalogs/search caches, so filesystem aliases can bypass per-key serialization and non-UTF-8 paths can collide. `main.rs:83` only declares the PGN map; the actual PGN string conversion is in `pgn.rs:160,197,222,265`.

### R-11 — REVISED

DashMap locking enforces serialization **per key**, with one creation asserted by `db/pool.rs:217–243`. During normal compaction the held entry serializes access and the `None` marker is removed before unlock (`db/maintenance.rs:43–64`), so the occupied-`None` error is not what stops concurrent callers in that path and is not exercised by the test.

### R-12 — REVISED

`db/pool.rs:117–132` deliberately exits the vacant branch without inserting for legacy files; repeated probing is by construction. Inserting a legacy `None` would collide with the explicit occupied-`None` compaction branch.

### R-13 — REFUTED

`db/collection.rs:85–89,201–205` create the guard **after** `delete_ids`/`copy_ids` commit; new-file conversion/copy build privately instead, and compaction removes caches directly (`db/maintenance.rs:55–56`). The other cited mutators bracket their writes, and `db/search.rs:102,118–121` can retain an old `Arc`; `db/pool.rs:279–313` verifies player-catalog guard behavior, not command coverage or the position cache.

### R-14 — CONFIRMED

`db/pool.rs:154–172` builds a TEMP snapshot and makes the `expect` unreachable under the present control flow; `:247–276` drops the source table to prove warm reuse. `db/info.rs:48–52` counts non-NULL `'Unknown'` whereas `db/players.rs:36` omits it.

### R-15 — REVISED

`db/search.rs:48–54,112–124` keys by legal-EP EPD plus literal SQL inside a per-file cache; aixchess upstream `39513424`, `aixrs/src/subfen.rs:16–39,208–274`, matches without clocks, but the shipped extension is replaceable and not pinned by that source revision. The cited tests (`db/search.rs:274,306`) pin literal SQL distinction and FIFO eviction, not EPD clock/EP equivalence or extension compatibility.

### R-16 — REVISED

Startup sets the resource path (`main.rs:262–278`; test setup `db/testutil.rs:32–37`), and `db/pool.rs:51–64,94–104` explicitly rejects missing/uninitialized files and propagates `LOAD` errors during pool creation. The unverified compatibility assumption is that a loadable extension supplies the expected functions (`db/filters.rs:159,165`, `db/search.rs:113`).

### R-17 — REVISED

The lowercase current keys and capitalized legacy keys match `db/info.rs:60–66,94–98`, `db/import.rs:86–87` and the mapping in `db/legacy.rs:124–128`. Agreement between independent key spellings is CONVENTION; the primary key prevents exact duplicates, not differently cased keys.

### R-18 — CONFIRMED

`db/schema.rs:105–122` discards every `query_row` error with `.ok()` and replaces values with separate DELETE/INSERT statements. The title/description readers at `db/info.rs:55–66` fall back on any such missing result; readers can also observe the gap during an edit.

### R-19 — REVISED

`db/filters.rs:152–170,235–242` drops unknown types, syntactically invalid exact FENs and unknown `wanted_result`; tests at `:345,447` pin those branches. `outcome` always produces an escaped equality predicate (`:39–42`), so an unmatched value normally yields no rows, not an omitted filter; Scoutfish payload dispatch is explicit but the payload is not validated there (`db/models.rs:275–280`).

### R-20 — CONFIRMED

`db/filters.rs:253–257` defaults to 25 and computes a signed offset from a 1-based page; explicit 0 with default size yields a DuckDB-rejected negative offset. Games bypass pagination when both settings are absent (`db/games.rs:42–48`), while players and tournaments call the helper directly (`db/players.rs:57`, `db/tournaments.rs:48`).

### R-21 — REVISED

`db/models.rs:104–122` explicitly enforces the Serde spelling and `main.rs:202–208` generates it into `src/bindings/generated.ts:536`; generated code is not a test. Coordinating wire changes with the independent application union (`src/application/databases/types.ts:5`) and table callers is a convention, and regenerating bindings alone does not update those callers.

### R-22 — CONFIRMED

The same 16-byte magic check gives `false` on `UnexpectedEof` in `db/legacy.rs:25–33` and propagates it in `puzzle.rs:15–19`. Real callers use these before opening the game or puzzle database, respectively.

### R-23 — REVISED

The fixture and three conversion tests (`db/legacy.rs:215–232,244,281,333`) exercise the expected tables, joins and casts. A missing SQL column normally fails at `.prepare(...).map_err(sqlite_error)` (`:130–143`), before `row.get`; a value conversion error can arise while reading a row.

### R-24 — REVISED

`db/legacy_encoding.rs:8–22,151–225` confirms reserved markers and position-local legal-move indices. The cited tests (`:362,427,553`) pin sample order/annotations, not the theoretical move-count bound; changed ordering can produce wrong legal moves immediately or subsequently fail with an invalid index, rather than always silently misdecode the remaining stream.

### R-25 — REVISED

Pre-move branching and balance checks are in `db/legacy_encoding.rs:152–179,216–232`, and the nested fixture at `:553–601` exercises the branching; a different balanced encoding can resolve at the wrong node. The claimed format documentation at `:6–8` is just an import and the first marker constant.

### R-26 — REVISED

GUARDED: `db/legacy.rs:185–209` constructs privately, completes and closes before `persist_noclobber`, and `:35–36` opens the source read-only. `:244–277` checks successful source preservation, existing-target preservation, and absence of a destination after failed conversion; duplicate of the contrast bullet.

### R-27 — CONFIRMED

`engine/process.rs:92–121` waits for prefix matches without a deadline and returns `EngineDisconnected` on EOF. `chess/process.rs:26–29` and `game/engine.rs:24–30` reach this during command-driven engine startup, before a game-loop clock can help.

### R-28 — REVISED

Game `wait_for_bestmove` errors on EOF (not merely a missing reply); game-loop timeout/shutdown can also end a pending task (`engine/process.rs:154–163`, `game/engine.rs:201–241,387–392`). Analysis ends the read loop on bestmove, EOF **or read error** (`chess/analysis.rs:146–175`); cancellation is only seen between positions, so direct IPC infinite mode or an unresponsive finite search can hang, though `src/components/panels/analysis/ReportModal.tsx:142–155` only offers finite modes.

### R-29 — REVISED

`engine/process.rs:131–139` and `engine/uci.rs:30–49` enforce legality and serialize castling as king-target in Standard and rook-target in Chess960; `chess/process.rs:198,263` and `game/engine.rs:517` test the option handling, not castling move rewrites. The claimed book rejection does not follow: shakmaty `UciMove::to_move` accepts legal rook-target castling, so `game/book.rs:220–228,377–385` can accept `e1d1` when it is a legal castle.

### R-30 — REVISED

`chess/process.rs:79–89` uses membership in the previous list (full option equality), so reordering alone does not resend entries; removing then re-adding can resend, and `UCI_Chess960` is skipped during forwarding but retained in cloned options. Tests at `:230,263` pin forwarding/skipping; the separate 50 ms timing assumption at `chess/commands.rs:123–131` holds as described.

### R-31 — REVISED

`chess/commands.rs:142–225` has EOF cleanup but skips it on read/emit errors, and `kill_engines` can remove the entry independently (`:24–38`). A later matching call returns cached data only while `running` is true (`:117–122`); a read error can also leave a dead engine registered, and the exit path merely tries to kill processes (`main.rs:320–326`). A concurrent EOF/removal between restart lookups can panic at `chess/commands.rs:115,128`.

### R-32 — REVISED

`chess/commands.rs:24–38` uses prefix matching; the S-4 link is related but uniqueness does not imply prefix-freedom. `src/application/tabs/id.ts:1–5` generates equal-length ordinary tab IDs, so the example does not occur for two such IDs, though the registered command accepts arbitrary strings. EOF/removal after the key snapshot can reach the `get_mut` unwrap at `chess/commands.rs:33`.

### R-33 — REVISED

The capacity-one notification and claim/recheck protocol are maintained by construction (`game/manager.rs:81–85,147–149`, `game/engine.rs:61–81,181–227`). Rechecking occurs after **successful** task completion; the receive arm itself is not gated and can consume notifications while busy, but its body only claims with no task, making that recheck useful.

### R-34 — REVISED

The test at `game/manager.rs:613–647` proves replacement state and delivery of the shutdown signal, not joined termination; startup can await engine initialization before spawning the replacement (`:33–97`). Controllers are separate but emit on the same logical `game_id`; `game/engine.rs:191–241` prioritizes ready shutdown and aborts the task, with no global guarantee against old events already underway.

### R-35 — REVISED

`chess/analysis.rs:88–110,208–210` inserts before fallible setup and cleans up only on success or observed cancellation **after successful `kill`**. `cancel_analysis` merely sets the flag (`:70–75`); errors can retain the id's slot until a later invocation replaces/removes it, or app exit.

### R-36 — CONFIRMED

Human, engine and take-back moves clone the complete move list (`game/manager.rs:131–137,172–178`, `game/engine.rs:327–333`), and `BestMovesPayload` embeds FEN/moves (`chess/types.rs:26–35`, `chess/commands.rs:184–216`). Those fields permit correlation but do not guarantee that any queued UCI line belongs to the current search (R-30).

### R-37 — REVISED

The mover-frame comparison and >100cp threshold hold; `chess/analysis.rs:333–343` pins the hanging-queen example. `naive_eval` uses `i32::MIN` for **any** no-legal-move position (`chess/eval.rs:65–75`), while `build_analysis_fens` skips the post-move evaluation for terminal positions (`chess/analysis.rs:48–59`); the two sentinels are not normally compared against each other.

### R-38 — REVISED

`chess/uci.rs:9–20,29–30,66–68` negates cp/mate and swaps WDL; tests at `:84,96,108,159` cover these transformations. Upper/lower-bound flags are copied unchanged, which reverses their mathematical interpretation for Black scores that reach analysis; position/score correlation also relies on the absence of stale UCI output after reconfiguration.

### R-39 — REVISED

`chess/process.rs:70–77,283–320` computes and tests the cap; both consumers require the next index and accept a completed batch only at uniform, nondecreasing depth (`chess/commands.rs:157–197`, `chess/analysis.rs:152–165`). Repeated index 1 after the first is ignored, so the batch stalls without growing; `chess/testutil.rs:57–86` supplies disorder to the integration fixtures, which do not explicitly assert general duplicate/gap recovery.

### R-40 — REVISED

`chess/analysis.rs:122–141,397–400` forces and tests MultiPV=2, with no per-position resend guaranteed (`chess/process.rs:79–89`). `chess/commands.rs:152–156` filters bounds and analysis has no equivalent filter, so a bound line can reach its result **if** it survives the matching/batching gates.

### R-41 — REVISED

The explicit `!novelty_found` gate in `chess/analysis.rs:192–206` enforces at most one novelty during the normal forward annotation pass. `:470–490` exercises only a final novelty and cannot distinguish that gate from checking all positions; missing reference DB is a guarded error once the pass runs with annotations enabled.

### R-42 — REVISED

GUARDED by shakmaty's current implementation: `Move::is_capture()` and `Move::capture()` cover the same `Normal`/en-passant variants (`shakmaty 0.30.0`, `src/m.rs:65–81`). A dependency regression would panic only if the bad capture reached the sort comparator (`chess/eval.rs:41–48`), not necessarily on the first position with a legal en-passant move.

### R-43 — CONFIRMED

`game/controller.rs:135–138,172–173,222–223,283–293` uses the same legal-EP four-field key for live and replay tracking. Tests at `:558,870,903` assert the key shape, repetition and take-back (not a dedicated legal-EP case); `src/state/store/tree.ts:631–633` is the corresponding four-text-field split without backend normalization.

### R-44 — REVISED

One-sided clocks and the timeout check hold (`game/controller.rs:50–68,374–399`); `:531,713` test partial setup and ordinary timeout, not the clockless UCI padding. `game/engine.rs:293–305` pads only when the mover has a clock, otherwise using configured/default search; **both** overlarge balances and increments truncate modulo `2^32` under `as u32`.

### R-45 — REVISED

GUARDED on input: `game/manager.rs:210–218,263–267` explicitly rejects other colors for an existing game, and `game/commands.rs:127–130` exercises the logs error. Output `GameState.turn` itself only emits the two literals (`game/controller.rs:102–106`).

### R-46 — REVISED

The cutoff, including preloaded plies, is enforced (`game/book.rs:327,362–385`; test `:691–707`); `game/engine.rs:351–372` checks status/turn and goes through `apply_move` legality after acquiring the write lock. Tests at `:457,484` cover the book path and finished status, not a concurrent position swap; a same-turn position change can retain a legal but stale book choice.

### R-47 — REVISED

`game/controller.rs:248–278,946–1055` enforces explicit ply bounds and pins representative pop/truncate cases (seven tests including reopening); default human-turn undo pops **up to** two available plies. `game/engine.rs:394–405` discards a result on status/turn mismatch only; an even-ply rewind can preserve turn, allowing a stale legal engine move or abandonment if it is illegal.

### R-48 — CONFIRMED

`pgn.rs:34–60,160–181,222–233,265–278` uses offsets every 100 games and refreshes only on count; `src/components/panels/info/InfoPanel.tsx:203–220` clears its UI list after deletion without recounting. In the 250-game example `offset_index == 1` uses the old first offset; shorter preceding content makes it seek past the shifted game start (the last cached bucket can instead be bypassed by `< len`).

### R-49 — REVISED

`pgn.rs:84–103,122–136` starts a new game on a column-zero header outside braces **after a non-header line**; adjacent headers alone do not split, and whitespace-indented headers are not recognized. `pgn.rs:268` writes caller bytes verbatim (unlike DB export at `db/export.rs:61–66`), and the unchanged buffer on `read_line` error is a parsing hazard, not proof of double-counted bytes (`pgn.rs:75–79`).

### R-50 — REVISED

The command takes signed IPC indices and loops inclusively (`pgn.rs:185–207`); normal callers pass a singleton or requested list window (`src/components/panels/info/InfoPanel.tsx:184`, `src/components/panels/info/GameSelector.tsx:38–40`). An ordinary reversed range casts a negative difference to a huge `usize` and panics with capacity overflow rather than making an exabyte allocation; extreme `i32` operands can overflow at subtraction first (panic when checks are enabled).

### R-51 — CONFIRMED

`lexer.rs:114–124` calls `read_game` once, so multi-game input only tokenizes the first game. P-1 is a valid related lexer cross-reference: `lexer.rs:59–61` uses `Nag::to_string()`, and pgn-reader’s `src/nag.rs:108–111` adds `$`; prefix and game count are independent.

### R-52 — REVISED

`opening.rs:57–62,122–134,160–165` and `main.rs:141–144,252` confirm a directly reachable IPC panic for exact PGN-less names (with standard start FEN also yielding the name via `opening.rs:76–82`). `src/bindings/generated.ts:115–119` exposes the command but has no production caller, and `src/components/panels/info/FenSearch.tsx:54–65` consumes the search result’s FEN, so current UI reachability and the “most reachable” ranking are unsupported.

### R-53 — REVISED

Registered opening commands dereference `OPENINGS`; malformed **compiled-in** TSV rows, illegal parsed SAN and malformed FRC FEN can panic and poison lazy initialization (`opening.rs:32–40,117–169`; `lazy_static` uses `Once`). The lookup test at `:175–181` forces full initialization; `Fen::try_from_setup(...).unwrap()` (`:111`) instead runs when rendering search results, and caller inputs cannot inject a TSV row or `Setup`.

### R-54 — REVISED

Cache freshness on parameter changes or exhaustion is explicitly checked at `puzzle.rs:62–67`, and empty results return `NoPuzzles` while triggering a fresh query next time (`:105–130`). The schema assumption is separate: `puzzles` is always needed, `puzzle_themes`/`themes` only for this query's themed branch (`:70–82`); matching deletion and SQLite rejection are guarded (`:22–26,183–185`).

### R-55 — REVISED

`oauth.rs:31–37,66–82,120–129` leaves a bind race reachable through `authenticate` (including repeat attempts on a bound address); Hyper `Server::bind` panics on bind failure in the spawned server, whereas only the later `serve` result is discarded. `oauth.rs:97–115` confirms token-exchange/emit unwraps and the no-token CSRF branch, which logs a diagnostic but still returns “authorized.”

### R-56 — REVISED

`fs.rs:23–42` accepts an arbitrary optional IPC string (`main.rs:172`), despite normal callers supplying account/download tokens; `.parse().unwrap()` does panic on disallowed header bytes, before sending the request. The source of a normal OAuth token is not an enforcement mechanism at this command boundary.

### R-57 — REVISED

`main.rs:303–304` and `sound.rs:143–149` return `Ok(0)` off Linux; `src/utils/sound.ts:25–34` throws only on a command error, not on zero. Actual playback checks the platform first and uses resource URLs off Linux (`:68–89`), so it does not fetch port 0 on those platforms.

### R-58 — REVISED

GUARDED: `vision.rs:26–43` holds the singleton mutex through preprocessing, lazy load and inference; tensor lookups/operations (`:298–333`) enforce the required shapes for tensors used and propagate errors, and `:124–126` checks output length and finiteness. Extra tensors are not rejected; the `ok_or` after loading is redundant.

### R-59 — REVISED

The string wire type is enforced by the `Serialize` and Specta implementations (`error.rs:187–203`); textual compatibility with any consumer matching exact messages is a convention. The example `"Analysis cancelled"` is a Rust display string (`error.rs:93`), but the current report caller only handles an `ok` result (`src/components/panels/analysis/ReportModal.tsx:97–104`), not that message.

### R-60 — REVISED

`main.rs:94–100` panics **on invocation** if the `main` window is missing or fails to show; `src/App.tsx:147` invokes it and `src-tauri/tauri.conf.json` uses Tauri's default `main` label. The debug Specta export failure (`main.rs:202–208`) instead panics **during startup** before the invoke handler is installed.

## Contrast checks

- **Single pool:** Valid per lossy path key, not per physical file. `db/pool.rs:117–133,217–243` covers exclusion and eight-thread single creation; overlaps R-11.
- **Cache brackets:** Only the guard's own behavior is enforced (`db/pool.rs:190–205`); the test at `:279–313` exercises a player catalog and synthetic writes. Full write-site coverage is false (R-13).
- **Stale collection delete:** `db/collection.rs:92–115,258–282` rolls back missing-ID selections and tests the rollback; the check does not detect changed contents under the same ID.
- **SQL literals:** `db/filters.rs:20–22,309–313` checks quote escaping and `:316–341` tests the integration case with `O'Brien`; the helper applies to interpolated text values, not numeric or fixed-identifier expressions.
- **Engine disconnect:** EOF is an error in the synchronous request helpers (`engine/process.rs:113–115,162`), and task failure abandons the game (`game/engine.rs:210–218`). The exiting-engine fixture at `:690` pins abandonment, not the exact error variant (the `go` write may also fail).
- **Invalid positions:** `chess/commands.rs:104–111,352–366,371–400` validates before spawn/reconfiguration in `get_best_moves`; it returns `Ok(None)` and stops an existing process rather than returning the parse error. `analyze_game` starts the engine before validating its position.
- **Legacy publish:** Guard and failure test confirmed (`db/legacy.rs:35–36,185–209,244–277`); duplicate of R-26.
- **Move legality:** All four named application paths use fallible move conversion. `game/controller.rs:611` and `engine/uci.rs:92` test illegal moves, while normalization tests exercise valid moves/bad FEN (`engine/uci.rs:105–124`) and the analysis rejection test uses malformed UCI (`chess/analysis.rs:360–365`). `engine/process.rs:154–163` parses a result before the caller validates legality when applying it.

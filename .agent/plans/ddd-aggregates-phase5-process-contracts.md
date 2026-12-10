# Plan: phase 5 — the process contracts

Implements phase 5 of `.agent/plans/ddd-aggregates-target.md`. Ground:
`reports/invariant-audit.md` entries R-30, R-36, R-46, R-47, C-1/T-5 (the
read sides), U-47 at HEAD `04a50494` (+ phases 2–4 landed). The
transaction-first reading supplies the verdicts: replies are eventual by
design but the version is too weak; the analysis identity is the request;
unordered completion loses writes; two readers answer one question.

U-50/S-33's ordering ("publish takes the tree") closes in phase 4's
publish port — not repeated here.

## Closes

| Entry | How it closes |
|---|---|
| R-46/R-47 | A **generation counter** (moves + take-backs) on `GameController`; `EngineRequest` carries it; the reply paths check it — an in-flight reply dies on an even-ply take-back, which preserves `turn` and so slips past today's check (the turn equality becomes redundant and goes) |
| R-30 | A **search id per analysis request**: client-generated, passed into `get_best_moves`, echoed on `BestMovesPayload`; `EvalListener` correlates by id — a stale search's lines can no longer decorate a new search's fen (the 50 ms sleep stays, documented) |
| R-36 | Events stay full snapshots; with the id, "treat each event as authoritative" becomes checkable — stated, and the `game_id` filter (manager events → `startLiveGame`) noted as already in place |
| C-1/T-5 (read sides) | **One FEN→turn derivation** shared by `getClockInfo` and `EvalChart.getData` — the two readers cannot disagree; where a caller passes a live `pos`, that stays authoritative, stated at the one site |
| U-47 | The download port writes are **awaited and serialized** (clear before the first append, each append awaited) — a write failure reaches the use case instead of vanishing into a dropped promise |

## Commits

1. `feat(game): version engine replies by generation, not turn` (Rust)
   - `GameController.generation: u64` (a new field near `controller.rs:22-38`);
     incremented in `apply_move` (~:206) and `take_back_move` (~:271-274).
   - `EngineRequest` carries the generation at snapshot time
     (`engine.rs:249-255`); the reply re-checks compare it
     (`engine.rs:399-405`, book path `:364-369`) — replacing the
     `position.turn() != request.turn` check (subsumed: turn survives
     even-ply take-backs, generation does not).
   - The claim guard (`engine_turn_is_claimable`/`maybe_start_engine`,
     `engine.rs:61-82`) is untouched — it decides whether to *start* a
     search, not whether a reply applies.
   - Pins: an in-flight engine reply is discarded after an even-ply
     take-back (the case `turn` misses); the 11 take_back tests, the 8
     request/claim tests and the manager event suite stay green.
   - Note: `game/{controller,engine,manager}.rs` carry the quality-gates
     session's uncommitted **fmt-only** hunks; the commit includes them
     and the body says so.
2. `feat(analysis): correlate engine lines by search id` (Rust + TS)
   - `get_best_moves` takes a `search_id` (the client counter at
     `utils/engines.ts:81-89`); `BestMovesPayload` echoes it
     (`chess/types.rs:26-35`); `EvalListener.tsx:142-151` correlates by id
     and the fen+moves equality goes.
   - Pin: a stale search's payload is ignored once a new request is in
     flight (listener-level test).
3. `fix(accounts): await the download writes` (TS)
   - The files port's `clear`/`append` (`application/tabs`-style ports —
     actually `application/accounts/downloadGames.ts`'s port) return
     `Promise<void>`; `tauriAccountFiles` (`adapters/tauri/accountDownloads.ts:13-23`)
     returns the `writeTextFile` promise instead of `void`-dropping it;
     `downloadChessComGames` awaits the clear, then each append, in order;
     the `presentation/gameImports.ts:65-72` wiring follows.
   - Pins: `accountDownloads.test.ts:49-62` and `downloadGames.test.ts:52-53,82`
     move to the async shape; a new pin — a rejected write surfaces to the
     use case.
4. `refactor(clock): derive side to move once` (TS)
   - One FEN→turn derivation in the domain (chess module), used by
     `EvalChart.getData` (`positionFromFen` + `pos?.turn === "black"`,
     ~:112-117) and — where it derives from a FEN — `getClockInfo`
     (`utils/clock.ts`'s `match(pos?.turn)`, ~:78-86); a caller-passed live
     `pos` stays authoritative, stated at the one site.
   - Pin: both readers agree on a shared fixture (the C-1 hazard: nothing
     checked they agreed).

Audit close notes ride with the commits that close the entries (phase-1
style; header re-tally stays phase 6): R-30, R-36, R-46, R-47 with commit
1/2; C-1/T-5 read sides with commit 4; U-47 with commit 3.

## Gates

- Rust commits: `cd src-tauri && cargo fmt && cargo fmt --check && cargo test
  && cargo clippy --all-targets` (baseline 59 pre-existing warnings, zero
  new); `git diff --check`.
- TS commits: `pnpm test` (full), `pnpm lint`, `pnpm lint:deps`,
  `pnpm exec oxfmt --check` on touched files, `git diff --check`.
- Commit 2 spans both layers: both gate sets.

## Deferred / stated

- The 50 ms post-stop sleep (`chess/commands.rs:126`) stays — the id makes
  its staleness window harmless, the timing assumption is documented.
- Phase 4's deferrals (S-34 puzzles, U-51 collision check) stay deferred.
- `gameMoves.ts`'s backend-clock path and the `-game` suffix convention
  (U-51) are untouched here.

## Review verdicts

Opus 5.5, 2026-12-10 — **rework (commit 2); commits 1, 3, 4 approve**.

- **Generation (R-46/R-47):** bumped on every applied move and take-back.
  `apply_move_no_clock` runs only in the constructor; status changes are
  caught by the `Playing` check; game replacement gives a new controller.
  `engine_reply_is_current` reads cleanly; removing `EngineRequest.turn` is
  safe; the even-ply pin fails on a turn check. The book-path re-check was
  unpinned — the rework pinned it.
- **Downloads (U-47):** awaited and serialized, rejections surface, and the
  ordering pin fails on the old fire-and-forget code.
- **Turn derivation (C-1/T-5 read sides):** `sideToMoveFromFen` is shared,
  Clock's `fen` argument is exactly equivalent (it already derived from
  `currentNode.fen`), and the `moveLabel` pin exercises both readers.
- **Blocker (R-30):** the search id was echoed from the first
  `get_best_moves` frame. A re-search reuses the process and its reader
  loop, so every later payload carried the stale id and the listener
  dropped all lines after the first position change. Mocked listener tests
  and a first-call-only echo pin couldn't see it. Fix: store `search_id`
  on `EngineProcess`, set it on the first-call, restart and cached paths,
  emit `proc.search_id`, and add a Rust re-search pin.
- **Also:** module-level id counter (per-listener refs collide across
  remounts); keeping the engine/tab checks is required. The R-30/R-36
  notes were held until the fix.
- **Deviations:** 2b, 2c, 2d, 2e and 4 accepted.

### Review fix round (2026-12-10 — `8dd4c057`)

All applied: `EngineProcess.search_id` adopted on all three paths and
emitted from there; the re-search pin
(`a_re_search_of_a_reused_process_echoes_the_new_search_id`) and the
book-path generation pin (`book_move_is_discarded_after_an_even_ply_take_back`)
both verified failing without the fix; module-level `nextSearchId`;
listener tests read the id from the mock. Rust 308 tests; clippy 58 (one
below baseline — the pin's helpers absorbed a pre-existing warning).

Phase-6 correction (Opus 5.5, 2026-12-10): the turn-derivation code holds,
but its audit label overclaimed. It unified the FEN-turn readers, while
T-5/C-1's question is parity vs FEN, so both stay partial.

# Current task

## Goal

Add unit + mock-app integration tests to `src-tauri/src/game.rs`, then check mutation coverage
of game.rs via `scripts/mutate-rust.mjs` (cargo-mutants).

## Current state

- `src-tauri/src/game.rs`: **89 new tests** in inline `#[cfg(test)] mod tests`. Full crate suite:
  **255 passed / 0 failed**. Clippy clean for game.rs. No fmt gate (repo not rustfmt-managed).
  TASK COMPLETE — committed on `master` together with this notebook update.
- Review round 4 (2 findings) FIXED in follow-up commit:
  1. `reset_clock_refreshes_last_tick` brackets the reset with `Instant`s captured before/after
     (no elapsed-time window → scheduler-pause proof); takeback-empty-history test asserts the
     stored `clock.white_time`/`black_time` == 600_000 directly (rebuild stores initial values
     exactly).
  2. `request_engine_move_applies_book_move` pre-sets `engine_thinking = true`; manually verified
     the test fails (`assertion failed: !ctrl.engine_thinking`) when the book path's clear at
     line ~1408 is deleted, passes when restored.
- Reviewer round 3 (3 findings) ALL FIXED:
  1. `game_manager_app_state()` fixture constructs `AppState` explicitly (every field set;
     `AuthState` built via oauth2 `BasicClient::new(...)` on the pristine EndpointNotSet shape —
     no turbofish, setters transition the markers — plus a parsed `"127.0.0.1:0"` addr; nothing
     binds a socket, so command tests run in restricted loopback environments).
  2. `apply_opening_book_reads_bin_from_zip` now embeds the real e2e4 record (`startpos_e4_record()`)
     and asserts `entry_count() == 1` + `try_polyglot_book_move == Some("e2e4")`; `write_zip`
     refactored to `&[(&str, &[u8])]`.
  3. `request_engine_move_skips_book_move_when_game_finished` kills the 1410:51 `||`→`&&` mutant
     (reviewer insight: a FINISHED controller makes `status != Playing` true and turn-check false;
     `&&` falls through to `apply_move` → `Err(GameNotInProgress)`). Verified manually: flip the
     operator, only that test fails (GameNotInProgress), revert, 89/89 green.
- Production diff (minimal, intentional):
  - `GameManager::{start_game,make_move,take_back_move,resign}` + `spawn_engine_task`/`game_loop`/
    `request_engine_move` generic over `R: Runtime` (mock handles; `#[tauri::command]` wrappers
    unchanged, infer Wry).
  - `Deserialize` on `GameMove`, `GameMoveEvent`, `ClockUpdateEvent`, `GameOverEvent`
    (tauri-specta `listen` needs `DeserializeOwned`; additive, zero runtime change).
- Key findings: FENs render `EnPassantMode::Legal` (ep square only when capture legal); shakmaty
  SAN includes `+`/`#`; `PolyglotBook::load` tolerates garbage bytes; clock tests deterministic via
  `last_tick = now - Ns` + `saturating_sub` clamping — EXCEPT non-clamping cases, where tests must
  compare against recorded values, never literals (reviewer round 2); polyglot book fixture =
  16-byte BE records (key u64 from `polyglot_hash_from_fen`, move u16 `(from<<6)|to`, weight u16,
  4 pad bytes); `#[tauri::command]` fns are directly callable in tests; `AppState` is defined at
  crate root so its private `game_manager` field is reachable from `game.rs` (crate-root privacy);
  `tauri::Manager` trait import needed for `app.state()`.
- FINAL mutation run (full, 89-test suite): **153 mutants in 58m: 112 caught, 6 missed,
  0 timeouts, 35 unviable**. Viable-mutant score: 112/118 = **94.9%**.
  (Unviable = non-compiling `Default::default()` substitutions; the GameState-returning command
  mutants are unviable because GameState has no Default.)
- Remaining 6 missed, all engine-fixture gaps:
  - 633/650 `UCI_Chess960` option skip + 1447/1467/1500/1504 in request_engine_move: all require
    `engine_arc` to be Some (need a fake UCI engine binary fixture; with both slots None every
    branch errors identically, so no test can distinguish).

## Next steps

1. None — task complete and committed. Optional follow-up if desired: a fake-UCI engine binary
   fixture (small script answering uciok/readyok/bestmove) to close the six engine-path mutants.

## Relevant files

- src-tauri/src/game.rs (only production file changed)
- scripts/mutate-rust.mjs (stages the crate and runs cargo-mutants; --iterate skips caught)
- src-tauri/src/error.rs (Error variants asserted)
- mutants.out/ (gitignored mutation output at repo root)
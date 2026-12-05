# Current task

## Goal

Analyze `src-tauri/src/game.rs` with repowise and fix the issues it found.
(Supersedes the completed game.rs test-suite task, commits `99569d8a`/`b7576e1d`.)

## Current state

- DONE — repowise health for game.rs: **2.77 → 8.37**; open findings 12+3 advisory → **4**,
  all accepted/unfixable-in-code:
  - `coverage_gradient` (low): residual; crate Rust line coverage now 75.35% (measured today).
  - `change_entropy` (critical) + `co_change_scatter` (medium): git-history metrics; only clean
    commits over time move them.
  - `hot_path_sync_io` read_zip_inner (low, -0.00): deliberate — one-shot startup reads of a
    small zip; making the whole book chain async would ripple into ~10 tests for zero score.
- Production refactors (behavior-preserving, verified by the suite):
  - `check_timeout`: early returns (nesting 4→2).
  - `start_game`: `spawn_configured_engine()` helper (dedups the white/black blocks).
  - `apply_opening_book`: `select_book_action()` + `load_polyglot_bytes()`.
  - `game_loop`: `abandon_game()`, `tick_clock()`, `shutdown_engines()`, `await_engine_task()`;
    removed the dead `is_finished` recheck after the timeout break.
  - `request_engine_move`: `try_apply_book_move()`, `collect_engine_request()` + `EngineRequest`
    struct, `apply_move_and_emit()`.
  - `maybe_start_engine`: `engine_turn_is_claimable()` predicate.
- New tests (4, `#[cfg(unix)]`): `fake_engine_script()` = /bin/sh UCI engine fixture that logs
  commands and always answers `bestmove e2e4`; helpers `engine_at()`, `engine_log()`,
  `engine_log_containing()`. Tests: `spawn_configured_engine_filters_and_sets_chess960`,
  `request_engine_move_applies_engine_bestmove`, `request_engine_move_uses_clock_time_for_go_mode`,
  `request_engine_move_skips_engine_when_game_finished`. GOTCHA: poll the log BEFORE dropping the
  engine — `set_option` is fire-and-forget into the pipe and BaseEngine's Drop kills the child.
- Manual mutation spot-checks (each flip killed by exactly the predicted test): Chess960 filter
  `==`→`!=`, engine-side selection `==`→`!=`, current_time selection, tail turn guard.
- Coverage ingested via `node scripts/coverage.mjs --rust --repowise` (24 files; no `--update-floor`,
  UI thresholds untouched).
- Suite: 93 game tests / 259 crate tests, 0 failures; new tests 0/40 flaky over 10 rounds;
  clippy clean for game.rs (3 pre-existing warnings elsewhere).

## Next steps

1. None — task complete and committed. Optional follow-up: full cargo-mutants rerun
   (`node scripts/mutate-rust.mjs --file src/game.rs`, ~58 min) to regenerate the mutation score
   after the refactor moved line numbers; the four engine-path mutants that were previously missed
   should now be caught, the tail `status != Playing` guard remains single-threaded-equivalent.

## Relevant files

- src-tauri/src/game.rs (only production file changed)
- scripts/coverage.mjs (`--rust --repowise` refreshes repowise coverage data)
- coverage/rust/lcov.info (gitignored; source of the ingested numbers)
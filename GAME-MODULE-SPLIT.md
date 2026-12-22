# Splitting `game.rs` into `src-tauri/src/game/`

Status: **complete** — all six phases done (commits below); mutation rerun finished at
**130/130 viable mutants caught (100%)**.
Diagram: [`.archify/architecture-game-modules-20261205-140437/game-modules.html`](.archify/architecture-game-modules-20261205-140437/game-modules.html)
(reposwise health before the split: 2.77/10; mutation score of `game.rs`: 127/130 viable = 97.7%).

## Why

`src-tauri/src/game.rs` holds ~3900 lines: wire types, the rules engine
(`GameController`/`ClockState`), session management (`GameManager`), opening-book
loading (EPD/PGN/Polyglot/zip), engine-task orchestration (`game_loop`,
`request_engine_move`), the seven `#[tauri::command]` wrappers, and 93 inline
tests. The repowise health findings for function shape are resolved, but the
file is still the crate's hotspot: every change lands in one place
(`change_entropy`, `co_change_scatter` findings) and reviewers must scroll
through unrelated concerns.

The split is **behavior-preserving**: no public API change, no logic change,
each phase gated by the full suite.

## Target layout

```
src-tauri/src/game/
├── mod.rs        (~40)  mod declarations + pub-use re-exports → main.rs untouched
├── types.rs      (~180) GameId, PlayerConfig, TimeControl, GameConfig, OpeningBookConfig,
│                        GameStatus, GameResult, GameEndReason, DrawReason, GameMove,
│                        GameState, GameMoveEvent, ClockUpdateEvent, GameOverEvent
├── controller.rs (~450) ClockState, GameController + impl (rules, clock, move application)
├── book.rs       (~380) EPD/PGN/Polyglot/zip readers, choose_weighted_index,
│                        normalize_polyglot_uci, apply_opening_book, try_polyglot_book_move
├── engine.rs     (~460) spawn_configured_engine, spawn_engine_task, engine_turn_is_claimable,
│                        maybe_start_engine, abandon_game, tick_clock, shutdown_engines,
│                        await_engine_task, game_loop, EngineRequest, collect_engine_request,
│                        apply_move_and_emit, try_apply_book_move, request_engine_move
├── manager.rs    (~280) GameManager + impl + Default
├── commands.rs   (~90)  the 7 #[tauri::command] wrappers
└── testutil.rs   (~260) #[cfg(test)] shared fixtures: hvh_config, controller(), tc(),
                         tick_in_past, human/engine/engine_at, FEN constants, write_zip,
                         startpos_e4_book, fake_engine_script, engine_log helpers,
                         mock_app, game_manager_app_state
```

Naming: `book.rs` — the crate-root `opening.rs` is the ECO _name lookup_, a
different concern. `engine.rs` pairs with the crate `engine/` module
(UCI process plumbing) the way `game::engine` pairs with it (task orchestration).

## Dependency graph (acyclic)

```
types ◄── controller ◄── book ◄── engine ◄── manager ◄── commands
```

`controller` never touches `book` (its `polyglot_book` field is
`polyglot_book_rs::PolyglotBook`, an external type). `mod.rs` re-exports keep
`main.rs` byte-identical: its 10 imports (`GameManager`, 7 commands, 3 events)
resolve through the facade, `tauri_specta` registration is unchanged, and
`src/bindings/generated.ts` stays identical (type names, not module paths).

## Visibility contract — the only real change

Cross-module access becomes `pub(crate)`; everything else stays private.
Precedent: `engine/process.rs` already exposes pub fields.

- **`GameController`** struct + `ClockState`: fields `clock, moves, position,
  status, engine_thinking, polyglot_book, polyglot_max_ply, config, initial_fen,
  white_engine, black_engine, shutdown_tx, move_notify_tx`; methods `apply_move,
  get_current_times, check_timeout, end_game, reset_clock, take_back_move,
  is_engine_turn, get_state`.
- **`book`**: `apply_opening_book`, `OpeningBookResult`, `try_polyglot_book_move`.
- **`engine`**: `spawn_configured_engine`, `game_loop` (manager's `start_game`
  calls them); `request_engine_move` & co stay private.
- **Public API: unchanged** — everything that was `pub` stays `pub` via
  `mod.rs` re-exports.

## Test migration (93 tests move with their code)

Rough split: controller ~35, book ~25, engine ~20, manager ~10, commands ~5.
Shared fixtures live once in `testutil.rs`; module test modules do
`use super::*; use crate::game::testutil::*;`. New: two `game_loop` integration
tests in `engine.rs` (engine script that exits at `position` → abandonment
winner assertion; live-engine shutdown → `quit` in the engine log) to kill the
three mutants that survived the refactor (`abandon_game` call sites,
`shutdown_engines` call site, abandonment winner side).

## Phases

One commit each; gate = `cargo test` (full crate) + clippy for touched files +
`git diff --check`.

- [x] **0** — `git mv game.rs game/mod.rs` — `127dd9d8`
- [x] **1** — `types.rs` + `mod.rs` re-exports — `49d30440`
- [x] **2** — `testutil.rs` + `controller.rs` + `pub(crate)` visibility — `4c38f704`
- [x] **3** — `book.rs` — `9959ebae`
- [x] **4** — `engine.rs` (+ `game_loop_abandons_when_engine_task_fails` and
      `game_loop_stops_engines_on_shutdown`, killing the three surviving mutants' call
      sites and the abandonment winner side; both awaits bounded by `tokio::time::timeout(10s)`
      after review so a hung `game_loop` fails instead of freezing the suite) — `018c67e6`
  - review fix
- [x] **5** — `manager.rs` + `commands.rs`; `mod.rs` is now a 15-line facade — `70f87aa4`
- [x] **6** — housekeeping: repowise update/health (all 8 files 10.0/10), mutation rerun
      130/130 viable (Results below), review fix `eabab231` (bounded `game_loop` awaits)

## Results

- Suite: **95 game tests / 261 crate tests**, 0 failures after every phase; clippy clean;
  `git diff --check` clean.
- `main.rs`, `src/bindings/generated.ts`, `Cargo.toml`: **byte-identical** across all
  phases (`git diff 49d30440..HEAD` over those paths is empty) — the facade contract held.
- Final line counts: types 140, commands 138, mod 15, testutil 276, book 709, manager 649,
  engine 799, controller 1116 (≈450 production + ≈670 tests).
- Visibility shipped exactly as contracted: 13 `GameController` fields + 8 methods,
  `ClockState` fields, `book::{apply_opening_book, OpeningBookResult, try_polyglot_book_move}`,
  `engine::{game_loop, spawn_configured_engine}`; `GameId`/`game_id`/`position_history` and all
  other internals stayed private.
- Mutation (six production modules; testutil.rs is test-only and not mutated, so the total
  stays 169 like the monolith baseline): **169 mutants = 130 caught / 0 missed / 0 timeouts /
  39 unviable → 130/130 viable = 100%** (baseline before the split's phase-4 tests:
  127/130 = 97.7%). History: the first run took 4 h because 11 hang-prone mutants (engine
  never starts or never completes) blocked on the unbounded `loop_handle.await` until
  cargo-mutants' 900 s cap — it ended 119 caught / 0 missed / 11 timeouts / 39 unviable.
  The bounded-await fix `eabab231` plus a `--iterate` rerun re-tested exactly those 11 in
  6 minutes: **11 caught**. Timeouts are recorded separately from caught per review.

## Risks

| Risk                                           | Mitigation                                                        |
| ---------------------------------------------- | ----------------------------------------------------------------- |
| `pub(crate)` blast radius wider than planned   | the list above is exhaustive; leftovers surface as compile errors |
| phase-2 fixture churn                          | `testutil.rs` lands first inside the phase                        |
| spectA bindings drift                          | diff `generated.ts` after phases 1 and 6                          |
| mutation baseline shifts (new function shapes) | expected; phase 6 regenerates the score                           |

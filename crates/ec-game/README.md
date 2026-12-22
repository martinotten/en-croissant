# ec-game

UI-framework-free live game service for En Croissant. This is the Phase 3
"Play" port of `src-tauri/src/game/` and the game-specific parts of
`src-tauri/src/engine/` (UCI process, `GoMode`, `EngineLog`, UCI/FEN helpers)
and `src-tauri/src/chess`'s FEN parsing helpers. It has no dependency on
`tauri`, `specta`, `gpui`, or any UI crate, and keeps its own `Cargo.lock` so
it can be built and tested independently of the shipping app.

## API

### `GameManager`

`GameManager` is authoritative for legality, clocks, premoves, take-back,
resignation, draw agreement, timeout/flag, engine moves and opening books.
All games are independent; each one owns a background Tokio task for clock
ticks and engine requests.

```rust
let manager = GameManager::new(); // or GameManager::with_clock(Arc::new(ManualClock::new()))
let (rx, sink) = ec_game::channel_sink(64); // bounded tokio::sync::mpsc channel
let state: GameState = manager.start_game("game-1".into(), config, sink).await?;

manager.make_move("game-1", "e2e4").await?;
manager.set_premove("game-1", "e7e5").await?; // queued for the side not to move
manager.cancel_premove("game-1").await?;
manager.take_back_move("game-1", None).await?; // or Some(ply)
manager.resign("game-1", "white").await?;
manager.declare_draw("game-1").await?;
manager.abort_game("game-1").await?; // stops loop, quits/kills/reaps engines

let state = manager.get_game_state("game-1").await?;
let logs: Vec<EngineLog> = manager.get_engine_logs("game-1", "white").await?;
let ended: bool = manager.tick_clock("game-1").await?; // explicit clock tick
```

Key behaviours:

- **Timed games**: each side can have its own `TimeControl`; applying a move
  charges the mover's clock, saturating at zero, and adds that side's
  increment. The game loop checks timeouts and emits clock updates every
  100 ms.
- **Clock injection**: `GameClock` (`SystemClock` by default, `ManualClock` in
  tests/deterministic embedding) is injected through
  `GameManager::with_clock`. Unit tests advance the clock explicitly and never
  sleep. `GameManager::tick_clock` exposes one clock check for deterministic
  tests and embedders.
- **Premoves**: `set_premove` queues a UCI move for the side that is _not_ to
  move. After the opponent's next move (human or engine), the premove is
  attempted automatically; each applied move gets its own `Move` event and
  generation. An illegal premove is silently discarded and the position is
  not mutated. Cancelled premoves, game-ending moves, take-backs and resign/
  draw/timeout clear the queue.
- **Engine play**: `PlayerConfig::Engine` spawns a configured UCI process,
  applies options (filtering `UCI_Chess960` in favour of the FEN-derived
  castling mode), sends `position`/`go` (including clock `wtime/btime/winc/
  binc` when timed), and validates replies against the controller generation
  so stale replies after a take-back are discarded. A failing engine ends the
  game by `Abandonment` for the side to move.
- **Opening books**: `.epd`, `.pgn`, `.bin` (Polyglot) and single-file `.zip`
  archives of those formats are supported, ported from `game/book.rs`.
  Polyglot moves are weighted and filtered for legality; `.bin` books are
  skipped for human-vs-human games. EPD/PGN books select a random line and
  become the game's initial FEN/moves.
- **Shutdown/cleanup**: on `abort_game`, game replacement, checkmate, timeout,
  resignation, draw or engine failure, the game loop cancels any in-flight
  engine task, then asks each engine to `quit`, waits briefly, and kills the
  whole Unix process group (or Windows process) followed by `wait()` to reap
  it. `abort_game` waits for that cleanup before returning and removes the
  game from the manager.

### Event model

`GameManager` no longer takes a Tauri `AppHandle`. Instead `start_game` takes
an `Arc<dyn GameEventSink>`:

```rust
pub trait GameEventSink: Send + Sync + 'static {
    fn emit(&self, event: GameEvent);
}

pub struct GameEvent {
    pub game_id: GameId,
    pub generation: u64,
    pub kind: GameEventKind,
}

pub enum GameEventKind {
    Move(GameMoveEvent),          // moves, fen, white_time, black_time
    Clock(ClockUpdateEvent),      // white_time, black_time
    GameOver(GameOverEvent),      // result, moves
}
```

- Events are tagged with **game id + generation**. The generation increments
  on every applied move/take-back, including premove applications; shells
  should ignore events whose generation is older than their current snapshot,
  and ignore events for other game ids.
- `channel_sink(capacity)` creates a bounded `tokio::sync::mpsc` channel whose
  sender implements `GameEventSink`. Overflow is logged and dropped rather
  than blocking a game lock; `NoopEventSink` is available for tests/headless
  use.
- Payload structs keep the Tauri wire serde shapes (`camelCase`, tagged
  enums), except that `game_id` now lives on the envelope rather than on each
  payload. `GameError` serialises as a string like the Tauri error type.

### Clock injection

```rust
pub trait GameClock: Send + Sync + Any {
    fn now(&self) -> Instant;
    fn as_any(&self) -> &dyn Any;
}
```

`SystemClock` uses `std::time::Instant::now()`. `ManualClock` is a shared,
cloneable clock advanced explicitly with `advance(Duration)` or `set(Instant)`.
`GameController` stores an `Arc<dyn GameClock>` and uses it for every clock
read, including take-back restoration and timeout checks.

### Module layout

| File                | Contents                                                      |
| ------------------- | ------------------------------------------------------------- |
| `src/types.rs`      | Data/config/state/result/event payload types and serde shapes |
| `src/error.rs`      | `GameError` with the game/chess/book/engine variants          |
| `src/clock.rs`      | `GameClock`, `SystemClock`, `ManualClock`                     |
| `src/events.rs`     | Typed event envelope/sink, bounded channel sink               |
| `src/controller.rs` | Legality, clocks, history, repetition, premoves, take-back    |
| `src/book.rs`       | EPD/PGN/Polyglot/ZIP opening books                            |
| `src/engine.rs`     | UCI process, configured spawn, engine task, game loop         |
| `src/manager.rs`    | `GameManager` public API and lifecycle cleanup                |
| `src/uci.rs`        | FEN parsing and UCI move normalization helpers                |
| `src/testutil.rs`   | Shared test fixtures (scripts, books, manual clocks)          |

## What was not reused from `ec-services`

`ec-services::Analysis` was evaluated first. Its public surface is a fixed
`uci`/`UCI_Chess960`/`isready`/`position fen <fen>`/`go infinite` streaming
session that parses `info` updates for the analysis panel. Game engines need
arbitrary `setoption` values at startup, `go` modes (depth, movetime, nodes,
infinite or clock `wtime/btime/winc/binc`), repeated `position ... moves ...`
commands on the same process, `bestmove` extraction and retrieveable engine
logs. None of those are exposed by `ec-services`, and its `Analysis` process
owns a one-shot search. Rather than changing `ec-services` (out of scope for
this change), `ec-game` carries a game-specific `UciEngine` with the same
process-group/kill-on-drop/short-`quit`-timeout/kill-and-reap safeguards used
by `ec-services`. A natural follow-up is to extract a generic reusable
`UciProcess` (spawn/send/wait/quit/reap) into `ec-services` and have both
`Analysis` and `ec-game` sit on it; that requires an `ec-services` API change.

## Tests

Run from the repository root:

```sh
RUSTC_WRAPPER=/tmp/opencode/link.py CARGO_TARGET_DIR=/tmp/opencode/target-game \
  /root/.cargo/bin/cargo test -j2 --locked --manifest-path crates/ec-game/Cargo.toml
```

The suite ports the controller, manager, engine, book, `testutil` and relevant
`engine/uci` tests from `src-tauri`, and adds coverage for:

- timed game through timeout with an injected `ManualClock` (no sleeps),
- clock updates with generation tags,
- premove applied after an opponent move, illegal premove discarded, cancel,
- take-back and resignation/draw game-over events and generations,
- abort during engine thinking with a scripted engine, asserting both the
  engine and its helper child process exit (no orphans),
- scripted engine reply play through the manager.

## What remains for shell wiring

### Tauri (`src-tauri/`)

1. Add `ec-game = { path = "../crates/ec-game" }` to `src-tauri/Cargo.toml`
   (and keep the existing `engine::EngineOption`/`GoMode` types or re-export
   them from `ec-game`; the serde shapes are identical).
2. Replace `game::GameManager` in `AppState` with `ec_game::GameManager`
   (or a thin newtype). Delete the `src-tauri/src/game/` module after moving
   the generic `engine_log`/`engine_log_containing` test helpers still used
   by `src-tauri/src/chess/{process,commands,analysis}.rs` into
   `src-tauri/src/chess/testutil.rs`. The game-specific `src-tauri/src/engine`
   process could remain for analysis or be retired if chess moves fully to
   `ec-services`/the shared `UciProcess`.
3. Add a tiny `TauriEventSink` in `src-tauri` implementing
   `ec_game::GameEventSink`: on each `GameEvent`, map `GameEventKind::Move` to
   the existing `GameMoveEvent` (adding `gameId: event.game_id`), `Clock` to
   `ClockUpdateEvent`, and `GameOver` to `GameOverEvent`, then call
   `.emit(&app)`. Pass `Arc::new(sink)` to `start_game`.
4. Turn `src-tauri/src/game/commands.rs` into thin wrappers over the
   `GameManager` methods (dropping the `AppHandle` arguments from
   `make_game_move`, `take_back_game_move`, `resign_game`; `start_game`
   constructs the sink from its `AppHandle`). Add a `declare_draw` command if
   the UI exposes draw agreement, and `set_premove`/`cancel_premove` commands
   if premove resolution moves backend-side (the shipping React app currently
   lets Chessground play premoves, so it can initially keep doing that or
   switch to the service).
5. Because `ec-game` types have no `specta::Type`, either keep thin
   specta-annotated DTOs in `src-tauri/src/game/types.rs` with
   `From`/`Into` conversions and preserve the generated bindings names/fields,
   or derive Specta manually in the wrapper. Keep the bindings freshness test
   green; `GameError` serializes as a string like before.
6. Update `src/adapters/tauri` only if command names/arguments change; the
   existing event payload shapes are preserved by the sink mapping.

### GPUI (`apps/ec-gpui/`)

1. Add `ec-game = { path = "../../crates/ec-game" }`.
2. Run a `GameManager` on the owned Tokio runtime (one per app/workspace or
   per play tab as preferred), create a bounded `channel_sink`, and forward
   `GameEvent`s into the GPUI entity via the existing channel/event loop.
   Filter by game id and keep the last seen generation per tab; ignore stale
   events.
3. Build the Play view actions: start game (players, color, time controls,
   opening book path/max ply, initial FEN/moves), make move, set/cancel
   premove, take-back, resign, draw agreement, abort/close tab, engine logs
   refresh, and clock display from `Move`/`Clock` events plus the
   `get_game_state` snapshot.
4. On tab close/application shutdown call `abort_game` and await it (it stops
   the loop, aborts in-flight engine requests and reaps engine process trees
   before returning). Surface `GameOver` reasons for sounds/result text.
5. Use `ManualClock` in GPUI interaction tests for deterministic timeout and
   premove scenarios; use scripted engines as in `crates/ec-services/tests`
   for close-during-thinking and process cleanup tests.

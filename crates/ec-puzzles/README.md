# ec-puzzles

UI-framework-free and Tauri-free puzzle and practice services for En Croissant.

This crate owns the phase 3 "Puzzles and practice" service layer:

- puzzle database metadata, theme listing, rating/theme filtering, random batch
  fetching, next-puzzle caching and database deletion;
- resumable puzzle sessions with recorded outcomes (solve, save, reopen, continue);
- the FSRS scheduling algorithm used by the practice/repertoire trainer,
  ported from `ts-fsrs@3.5.1` and verified against committed Node-generated
  fixtures.

## Dependencies and scope

The puzzle database module sits behind the default `database` feature; the
FSRS port builds without it (`default-features = false`). The puzzle database
dependency is the same DuckDB build used by `src-tauri`:

```toml
duckdb = { git = "https://github.com/duckdb/duckdb-rs", rev = "4acbea84794582c4cd962ee971a3d7a5dcb72e39", features = [
  "bundled",
  "r2d2",
  "chrono",
  "appender-arrow",
] }
```

Plus `serde`/`serde_json` for session persistence and fixtures and `thiserror`.
There are no Tauri, Specta, GPUI or UI dependencies, and `rusqlite` is not
used. `crates/ec-puzzles/Cargo.lock` is seeded from `src-tauri/Cargo.lock` so
Cargo uses the same pinned dependency versions and reuses the already-compiled
`libduckdb-sys` artifacts; Cargo prunes entries unused by this crate.

Puzzle databases are opened with
`Config::default().access_mode(AccessMode::ReadOnly)` via
`Connection::open_with_flags`, matching `src-tauri/src/puzzle.rs`. The SQL and
schema are the shipping Lichess-style DuckDB puzzle schema:

```sql
CREATE TABLE puzzles (
  id INTEGER PRIMARY KEY,
  fen VARCHAR NOT NULL,
  moves VARCHAR NOT NULL,
  rating INTEGER NOT NULL,
  rating_deviation INTEGER NOT NULL,
  popularity INTEGER NOT NULL,
  nb_plays INTEGER NOT NULL
);
CREATE TABLE themes (id INTEGER PRIMARY KEY, name VARCHAR NOT NULL UNIQUE);
CREATE TABLE puzzle_themes (puzzle_id INTEGER NOT NULL, theme_id INTEGER NOT NULL);
```

The `themes` table is optional for unfiltered puzzle queries, matching the
shipping UI's handling of databases that lack it. The AIX extension
(`aixchess.duckdb_extension`) is **not** loaded anywhere in this crate; puzzle
metadata, theme and random-puzzle queries do not require it. Rust callers must
not expect AIX-specific functions from connections opened here.

Legacy SQLite puzzle databases are rejected by `PuzzleDatabase::open` with
`PuzzleError::LegacyDatabase`. `database_info` returns `Ok(None)` for a legacy
SQLite file **without deleting it**, preserving the old Tauri behaviour of not
listing old-format files while keeping this crate non-destructive; deletion is
only performed by the explicit `delete_database` call.

## API

### Puzzle database and service

```rust
use ec_puzzles::{database_info, PuzzleDatabase, PuzzleFilter, PuzzleService};

let info = database_info("puzzles.duckdb")?; // Option<PuzzleDatabaseInfo>; None if missing/legacy
let db = PuzzleDatabase::open("puzzles.duckdb")?; // read-only
let themes = db.themes()?; // sorted names
let puzzle_themes = db.themes_for_puzzle(42)?;
let puzzles = db.fetch_puzzles(&PuzzleFilter::new(1000, 1500).with_theme("fork"), 20)?;

let service = PuzzleService::new();
let puzzle = service.next_puzzle("puzzles.duckdb", &PuzzleFilter::new(1000, 1500))?;
service.delete_database("puzzles.duckdb")?; // missing files are Ok; clears cache
```

- `Puzzle { id, fen, moves, rating, rating_deviation, popularity, nb_plays }`
- `PuzzleDatabaseInfo { title, description, puzzle_count, storage_size, path }`
- `PuzzleFilter { min_rating, max_rating, theme }` (`PuzzleFilter::new`,
  `.with_theme`)
- `PuzzleDatabase::{open, info, themes, themes_for_puzzle, fetch_puzzles}`
- `PuzzleService::{new, next_puzzle, fetch_batch, clear_cache, delete_database}`
  - `next_puzzle` mirrors the shipping `PUZZLE_CACHE`: it caches up to
    `PUZZLE_BATCH_SIZE` (20) randomly ordered puzzles per database + filter and
    emits `PuzzleError::NoPuzzles` when the query has no matching rows.
  - `fetch_batch` performs a fresh random query without touching that cache.
- `PuzzleError::{Io, DuckDb, Json, LegacyDatabase, NoPuzzles, NoCurrentPuzzle,
  UnknownPuzzle, Session}`

### Resumable puzzle session

```rust
use ec_puzzles::{PuzzleFilter, PuzzleOutcome, PuzzleService, PuzzleSession};

let service = PuzzleService::new();
let mut session = PuzzleSession::open_or_new(
    "puzzle-session.json",
    "puzzles.duckdb",
    PuzzleFilter::new(1000, 1500).with_theme("fork"),
)?;

let puzzle = session.advance(&service)?; // fetches a 20-puzzle queue on demand
session.record_result(PuzzleOutcome::Correct, Some(1234))?;
session.advance(&service)?; // move to the next queued puzzle
session.save("puzzle-session.json")?;

// After restart:
let mut resumed = PuzzleSession::load("puzzle-session.json")?;
// `resumed.current()`, `resumed.outcome_for(id)` and the queue are preserved;
// `resumed.advance(&service)` continues from the saved position and fetches
// another batch when the queue is exhausted.
```

`PuzzleSession` stores `database_path`, `filter`, the fetched `puzzles` queue,
`current` index and `records` (`PuzzleRecord { puzzle_id, outcome,
time_spent_ms }`). Saving writes pretty JSON; loading validates the current
index. This is the service-layer equivalent of the shipping frontend's
persisted puzzle session and completion state.

### FSRS scheduling

`ec_puzzles::fsrs` ports `ts-fsrs@3.5.1` directly:

- `State { New, Learning, Review, Relearning }`, `Rating`, `Grade`
- `Card` with `due`/`last_review` as Unix milliseconds (`i64`), plus
  `stability`, `difficulty`, `elapsed_days`, `scheduled_days`, `reps`,
  `lapses`, `state`
- `FsrsParameters` with the ts-fsrs defaults (17 weights, request retention
  0.9, maximum interval 36500, fuzz off) and `FsrsParameters::app_defaults()`
  for the shipping UI's `generatorParameters({ enable_fuzz: true })`
- `Fsrs`:
  - `new(params)`, `app_defaults()`, `params()`
  - `repeat(&card, now_ms) -> RecordLog` (Again/Hard/Good/Easy cards + logs)
  - `repeat_grade(&card, now_ms, grade) -> RecordLogItem`
  - `rollback(&card, &log) -> Result<Card, FsrsError>`
  - `forget(&card, now_ms, reset_count) -> ForgetResult`
  - `get_retrievability(&card, now_ms) -> Option<f64>`
- helpers `create_empty_card`, `date_scheduler`, `date_diff_days`,
  `get_fuzz_range`

`ts-fsrs` enables interval fuzzing via `seedrandom` seeded with
`String(now.getTime()) + String(card.reps)` (after the review increments
`reps`). The crate includes a small port of `seedrandom@3.0.5`'s ARC4 generator
in `src/seedrandom.rs` so fuzzed intervals and dates match exactly. Floating
point math follows the JavaScript operation order; date fields are compared
exactly.

The algorithm's `repeat` matches the shipping app's usage. `ts-fsrs`'s
`reschedule` method is not ported because the app does not call it and its
fuzzing depends on mutable scheduler seed state/autoseeding; add it only when a
caller needs bulk rescheduling.

#### Parity fixtures

- `fixtures/gen.mjs` imports the repo's `ts-fsrs` (falling back to
  `NODE_PATH`/`/tmp/opencode/js/node_modules`), creates empty cards at fixed
  timestamps, applies deterministic sequences of Again/Hard/Good/Easy, and
  writes `fixtures/fsrs.json` with all four scheduling options, chosen results
  and review logs per step. Regenerate with:

  ```bash
  node crates/ec-puzzles/fixtures/gen.mjs
  ```

- `fixtures/fsrs.json` is committed.
- `tests/fsrs_parity.rs` replays the fixture with the Rust scheduler and checks
  dates, state, reps, lapses and scheduled/elapsed days exactly; stability,
  difficulty and log floats use a relative/absolute tolerance of `1e-9`.

## Tests and checks

DuckDB is memory-heavy to compile; never run more than one build job:

```bash
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
/root/.cargo/bin/cargo test -j1 --locked --manifest-path crates/ec-puzzles/Cargo.toml

NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
/root/.cargo/bin/cargo clippy -j1 --all-targets --locked \
  --manifest-path crates/ec-puzzles/Cargo.toml -- -D warnings
```

`tests/puzzles.rs` builds temporary DuckDB databases in the shipping schema and
covers metadata, legacy SQLite rejection without deletion, invalid files, theme
listing, rating/theme/limit filters, batch caching, deletion, session
solve/save/reopen/continue and theme-filtered sessions.
`tests/fsrs_parity.rs` covers the ts-fsrs fixture, rollback/forget,
retrievability and default parameters.

## Follow-up wiring

### `src-tauri`

Replace the command bodies in `src-tauri/src/puzzle.rs` with thin wrappers over
this crate; existing `.duckdb` puzzle files open directly:

- `get_puzzle(file, min_rating, max_rating, theme)` -> `PuzzleService::next_puzzle`
  (map `PuzzleError::NoPuzzles` to the existing `Error::NoPuzzles`, and other
  variants to `Error::Duckdb`/`Error::Io`).
- `get_puzzle_db_info(file)` -> `database_info`, keeping the existing Tauri
  wrapper's side effects if required by the release app (ec-puzzles itself
  never deletes legacy files).
- `delete_puzzle_database(file)` -> `PuzzleService::delete_database`.
- `get_puzzle_themes(file)` -> `PuzzleDatabase::themes`.
- `get_themes_for_puzzle(file, puzzle_id)` -> `PuzzleDatabase::themes_for_puzzle`.
- Add commands for `PuzzleSession` load/save/record/advance or persist the
  session JSON in the existing profile, and replace `src/components/files/opening.ts`
  FSRS calls with calls into a Rust command/worker using `Fsrs::app_defaults()`.
- Keep `Puzzle`, `PuzzleDatabaseInfo` and binding exports unchanged; the Rust
  structs here have the same fields (`serde(rename_all = "camelCase")` on the
  info DTO matches the existing TS shape).
- Legacy SQLite puzzle files keep using the existing conversion flow outside
  this crate.

No files outside `crates/ec-puzzles/` were modified in this step.

### `apps/ec-gpui`

- Register/construct one `PuzzleService` in the app state and call
  `next_puzzle` on a blocking worker for puzzle requests, delivering results to
  the GPUI panel through the same bounded-channel pattern used for analysis.
- Use `PuzzleDatabase::themes` / `themes_for_puzzle` for the theme picker and
  after solve feedback; use `PuzzleSession` JSON persistence for resume (solve
  current, advance, save on change, reload at startup).
- Port `Practice`/repertoire scheduling to `Fsrs::app_defaults()`: keep cards
  in the persisted practice data (fields match the ts-fsrs card shape with
  millisecond timestamps), call `repeat` with the current Unix time in ms, store
  the chosen grade's card and review log, and call `rollback` for undo if
  and when practice undo is exposed. Run the FSRS parity fixture in CI before
  switching persisted decks.

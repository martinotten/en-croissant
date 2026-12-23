# ec-db

UI-framework-free DuckDB chess database service for Kingfisher. This crate is
the Phase 3 **Databases** port of `src-tauri/src/db/` plus the database-facing
parts of `src-tauri/src/pgn.rs`, `src-tauri/src/opening.rs` and
`src-tauri/src/progress.rs`. It has no dependency on `tauri`, `specta` or
`gpui`, keeps its own `Cargo.lock` copied from `src-tauri/Cargo.lock` (so the
same pinned DuckDB revision/artifacts are used), and preserves the existing
DuckDB schema, SQL and serde wire shapes so existing user databases and Tauri
wrappers stay compatible.

## API

`DbService` is cheap to clone (`Arc<DbInner>`), owns the per-database DuckDB
connection pools, player catalogs and position caches, and runs every blocking
DuckDB/IO operation on Tokio's blocking pool. The async methods mirror the
shipping Tauri database commands:

```rust
use std::sync::Arc;
use ec_db::{CancelToken, DbConfig, DbService, NoopProgressSink, DbProgressSink};

// Tauri resolves the resource path: resource_dir/aixchess.duckdb_extension
// (with the Linux linuxdeploy fallback in src-tauri/src/main.rs). Pass None
// for non-position database work when no extension is available.
let service = DbService::new(DbConfig {
    aixchess_extension_path: Some(extension_path),
});
// or: DbService::default() / DbService::with_extension_path(path)
```

| Tauri command                                     | `DbService` method                                                               |
| ------------------------------------------------- | -------------------------------------------------------------------------------- |
| `convert_pgn`                                     | `convert_pgn(files, db_path, timestamp, title, description, progress, cancel)`   |
| `convert_legacy_database`                         | `convert_legacy_database(file, dest_file, progress, cancel)`                     |
| `compact_database`                                | `compact_database(file)`                                                         |
| `edit_db_info`                                    | `edit_db_info(file, title, description)`                                         |
| `get_db_info`                                     | `get_db_info(file)`                                                              |
| `delete_database`                                 | `delete_database(file)`                                                          |
| `delete_db_game`                                  | `delete_db_game(file, game_id)`                                                  |
| `write_db_game`                                   | `write_db_game(file, game_id, pgn)`                                              |
| `delete_duplicated_games`                         | `delete_duplicated_games(file)`                                                  |
| `delete_empty_games`                              | `delete_empty_games(file)`                                                       |
| `merge_players`                                   | `merge_players(file, player1_name, player2_name)`                                |
| `get_games`                                       | `get_games(file, query)`                                                         |
| `get_players`                                     | `get_players(file, query)`                                                       |
| `get_tournaments`                                 | `get_tournaments(file, query)`                                                   |
| `search_position`                                 | `search_position(file, query, cancel)` (the unused `tab_id` argument is omitted) |
| `is_position_in_db`                               | `is_position_in_db(file, query)`                                                 |
| `get_players_game_info`                           | `get_players_game_info(file, player, progress)`                                  |
| `export_to_pgn`                                   | `export_to_pgn(file, dest_file)`                                                 |
| `collection_ids`                                  | `collection_ids(file, query)`                                                    |
| `export_collection`                               | `export_collection(file, ids, destination)`                                      |
| `copy_collection`                                 | `copy_collection(file, ids, destination, create)`                                |
| `delete_collection`                               | `delete_collection(file, ids)`                                                   |
| cache clearing (writes already invalidate caches) | `clear_caches(file)` / `clear_all_caches()`                                      |

There was no `clear_games` Tauri command in `src-tauri/src/main.rs`; game-table
cleanup is covered by `delete_empty_games`, `delete_duplicated_games`,
`delete_collection` and `delete_database`, while cache clearing is exposed by
`clear_caches`/`clear_all_caches` and invalidated automatically around every
write (`DatabaseCacheInvalidation`, `with_pool_compaction`).

Request/response types live in `models.rs` with the exact shipping serde
shapes (snake_case fields where the Tauri DTOs use them, camelCase
`QueryOptions` `skipCount`/`pageSize`, chess-notation `Outcome` renames,
`PositionStats.move`, etc.). `DbError` serializes as its display string like
the shipping Tauri `Error`, so wrappers can return `Result<T, DbError>`
without changing React error handling.

Additional ported helpers:

- `PgnService`: `count_pgn_games`, `read_games`, `delete_game`,
  `write_game` (async, marked with `spawn_blocking`, owns the PGN offset cache
  instead of `AppState.pgn_offsets`).
- `opening`: `get_opening_from_fen`, `get_opening_from_name`,
  `get_opening_from_fens`, `search_opening_name`, `get_opening_from_setup`;
  the TSV data is embedded from `crates/ec-db/data/`.
- `progress`: `ProgressStore`, `ProgressItem`, `ProgressEvent`,
  `update_progress`, `get_progress`, `clear_progress`.

## Progress and cancellation

`DbProgressSink` mirrors `ec_game::GameEventSink` and replaces Tauri's
`AppHandle` event emission:

```rust
pub trait DbProgressSink: Send + Sync + 'static {
    fn emit(&self, event: DbProgressEvent);
}

pub enum DbProgressEvent {
    Database(DatabaseProgress),                          // get_players_game_info
    Progress(ProgressEvent),                             // progress store updates
    Convert { games: u32, elapsed: u32, name: Option<String> }, // convert_pgn / legacy
}
```

`NoopProgressSink` is available for headless use; `channel_sink(capacity)`
returns a bounded `tokio::sync::mpsc` receiver plus an `Arc<dyn
DbProgressSink>` whose overflow is logged and dropped, never blocking a worker.
Long jobs emit the same payloads as before: PGN import and legacy conversion
emit `Convert` tuples at 10k-game boundaries plus a final
`(total, elapsed, None)`, and `get_players_game_info` emits `Database` progress
for the player id.

Cancellation uses `CancelToken` (`Arc<AtomicBool>`, cloneable and signalable
from any thread):

- `convert_pgn` checks the token before opening, between files, at each
  `read_batch` and before appending each game in `PgnProcessor`. On
  cancellation it flushes the complete games imported so far, runs
  `CHECKPOINT`, emits the final `Convert` event with the partial total and
  returns `Err(DbError::Cancelled)`. The database stays consistent and can be
  reopened immediately.
- `convert_legacy_database` checks per row; cancellation discards the private
  temporary file and never publishes or overwrites the destination.
- `search_position` checks before opening/locking/computing and returns
  `Err(DbError::Cancelled)` without caching partial results. Searches in one
  database run one at a time, so a cancelled search that is still waiting never
  starts; positions that are already cached are answered without waiting.

A shell can keep one token per database job (for example in a map keyed by a
GPUI request/tab id), call `token.cancel()` from a cancel button/tab close, and
keep the UI unblocked by awaiting the async `DbService` method on its runtime.

## AIX extension handling

The AIX extension provides `matches_fen`, `next_move_at_fen` and
`scoutfish_query` used by position filtering/search. Extension loading is no
longer a global process setting: the caller passes the path in `DbConfig`
(Tauri resolves `resource_dir/aixchess.duckdb_extension`, with the Linux
`../../libexec/kingfisher-chess/aixchess.duckdb_extension` fallback; packaging
fetches/builds it via `scripts/prepare-aix-extension.mjs`). Every acquired
connection runs `LOAD '<path>';` with unsigned extensions enabled, exactly as
before. A missing path is allowed: `None` skips the customizer so non-position
commands work headlessly; position queries then fail with DuckDB's missing
function error. `set_aixchess_extension_path` is available for shells that
configure the path after constructing the service (call it before opening
databases).

Tests that need `matches_fen`/`next_move_at_fen` call
`testutil::loadable_aixchess_extension`, which probes the repo-root
`aixchess.duckdb_extension` in an in-memory DuckDB connection. If the file is
missing or built for another target (this host is Linux arm64 musl while the
checked-in file is osx_arm64), the test prints a clear `SKIP ...` line and
returns without deleting the test.

## Files

| File                                                                                  | Contents                                                     |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `src/service.rs`                                                                      | `DbConfig`, `DbService` public API + blocking pool dispatch  |
| `src/models.rs`                                                                       | Plain serde request/response DTOs, progress payloads         |
| `src/error.rs`                                                                        | `DbError` enum and string serialization                      |
| `src/cancel.rs`                                                                       | `CancelToken`                                                |
| `src/events.rs`                                                                       | `DbProgressSink`, `DbProgressEvent`, channel/noop sinks      |
| `src/pool.rs`                                                                         | `DbInner` pools, extension loading, caches, compaction guard |
| `src/schema.rs`, `src/init-database.sql`                                              | Existing `games`/`db_info` schema and row mapper             |
| `src/filters.rs`                                                                      | SQL clause builders (game/position queries)                  |
| `src/games.rs`, `src/players.rs`, `src/tournaments.rs`, `src/stats.rs`, `src/info.rs` | Catalog reads and game edits                                 |
| `src/import.rs`, `src/export.rs`, `src/maintenance.rs`, `src/collection.rs`           | File-level import/export, cleanup, collections               |
| `src/search.rs`                                                                       | Position stats cache, search and membership checks           |
| `src/annotations.rs`, `src/parse.rs`                                                  | Annotation encoding and PGN processing                       |
| `src/legacy.rs`, `src/legacy_encoding.rs`                                             | Legacy SQLite detection/conversion and move decoder          |
| `src/opening.rs`, `src/pgn.rs`, `src/progress.rs`                                     | Ported supporting helpers                                    |
| `src/tests.rs`, `src/service_tests.rs`, `src/testutil.rs`                             | Cross-module round-trips, service end-to-end tests, fixtures |

## Tests

Run from the repository root using the shared build settings:

```sh
NUM_JOBS=1 RUSTC_WRAPPER=/tmp/opencode/link.py \
CARGO_TARGET_DIR=/tmp/opencode/tauri-target CARGO_PROFILE_DEV_DEBUG=0 \
/root/.cargo/bin/cargo test -j1 --locked --manifest-path crates/ec-db/Cargo.toml
```

All existing `src-tauri/src/db` module tests (annotations, collection, filters,
games, import, legacy, legacy_encoding, maintenance, models, parse, players,
pool, search, tournaments, cross-module `tests.rs`) plus `progress.rs`,
`opening.rs` and `pgn.rs` coverage are ported. New `DbService` tests cover:
importing a PGN into a disposable database; querying/sorting/paging games,
players and tournaments; editing/deleting/compacting/clearing/deleting a
database; exporting/copying/deleting collections; duplicate/empty cleanup and
player merging; cancelling an import mid-way and reopening the DB to verify
consistency and writability; and converting a legacy SQLite copy without
modifying either the original or the copy. The suite has 119 tests; the 4
extension-backed search/reference-database tests auto-skip with a clear `SKIP`
message (and report `ok`) when the host extension cannot load. On this Linux
arm64 musl host the checked-in `aixchess.duckdb_extension` is osx_arm64, so all
4 take that path; on a matching host they run normally.

## Follow-up: wire the shells

### Tauri (`src-tauri/`)

1. Add `ec-db = { path = "../crates/ec-db" }` to `src-tauri/Cargo.toml` and add
   it as a workspace/path dependency without touching the pinned DuckDB spec
   (it reuses the same lockfile entries).
2. Replace the fields in `AppState` (`src-tauri/src/main.rs`):
   `duckdb_connection_pool`, `player_catalogs`, `position_caches` and
   `aixchess_extension_path` with `db: ec_db::DbService`. Construct it in
   `.setup` with `DbConfig { aixchess_extension_path: Some(aixchess_extension_path) }`
   (keep the Linux linuxdeploy fallback and `set_aixchess_extension_path` if
   the service is created earlier). Keep `progress_state` / `pgn_offsets`
   unless moving `progress`/`pgn` wrappers to `ec_db::progress` /
   `ec_db::PgnService` too.
3. Add a tiny `TauriProgressSink` implementing `ec_db::DbProgressSink` in
   `src-tauri/src/db/mod.rs`: map `DbProgressEvent::Database` to
   `app.emit("database-progress", payload)`, `Progress` to
   `app.emit("progress-event", payload)`, and `Convert { games, elapsed, name }`
   to `app.emit("convert_progress", (games, elapsed, name))` via
   `tauri::Emitter`. Construct it with `Arc::new(TauriProgressSink { app:
   app.clone() })` inside `convert_pgn`, `convert_legacy_database` and
   `get_players_game_info`.
4. Turn `src-tauri/src/db/{import,legacy,maintenance,info,games,players,
   tournaments,search,stats,export,collection}.rs` into thin `#[tauri::command]`
   wrappers calling `state.db.<method>(...).await` and converting `PathBuf`
   args as-is. Keep the existing command names/arguments (`search_position`
   ignores `_tab_id`; `get_players_game_info`/`convert_pgn`/`convert_legacy_database`
   build the sink). Create a fresh `CancelToken` per call (or add a
   `DashMap<String, CancelToken>` command pair later if the React UI exposes
   cancel). Keep Specta DTOs/types re-exported or `From`-converted in
   `src-tauri/src/db/models.rs` (either re-export the serde-identical DTOs and
   add manual `specta::Type` impls, or keep the existing Specta DTO files and
   convert to/from `ec_db` types) so `src/bindings/generated.ts` and the
   bindings freshness test stay unchanged. `DbError` serializes as a string
   like `error::Error`.
5. Replace the `db::set_aixchess_extension_path` startup call and update
   `src-tauri/src/chess/analysis.rs`'s novelty test (and any other tests) to
   use `ec_db::testutil`-equivalent helpers or a temporary `DbService`; keep
   `pgn.rs`/`opening.rs`/`progress.rs` commands working until they are moved
   to the same crate. Run `cargo test` in `src-tauri` and regenerate bindings if
   any command signature changed.
6. Optionally move `src-tauri/src/progress.rs` and `pgn.rs` command state to
   `ec_db::ProgressStore` and `ec_db::PgnService`; `progress`/`pgn` remain
   separate Tauri command groups today, so this is a follow-up rather than a
   database-command wrapper requirement.

### GPUI (`apps/ec-gpui/`)

1. Add `ec-db = { path = "../../crates/ec-db" }`. On startup resolve the
   packaged AIX extension path (same resource layout as Tauri
   `aixchess.duckdb_extension`, including the Linux `libexec` fallback) and
   create one `DbService` owned by the workspace/app entity; clone it into
   blocking tasks on the owned Tokio runtime.
2. Build the database pages from parity checklist rows 5 and 6:
   - **Databases list** (`/databases`): file list/info (`get_db_info`),
     import dialog (`convert_pgn` with `.bz2`/`.zst` inputs and title/
     description; legacy files show `needs_conversion` and call
     `convert_legacy_database` on a copy/destination), delete database, and
     legacy conversion errors.
   - **Database view** (`/databases/$databaseId`): games/players/tournaments
     tabs backed by `get_games`/`get_players`/`get_tournaments` with query
     filters, sort, paging and `skip_count`; game preview (`NormalizedGame`
     moves/headers); selected-game collections (`collection_ids`,
     `export_collection`, `copy_collection`, `delete_collection`,
     `export_to_pgn`); game actions (`write_db_game`, `delete_db_game`);
     database metadata (`edit_db_info`), maintenance (`compact_database`,
     `delete_duplicated_games`, `delete_empty_games`, `merge_players`).
   - **Position search/panel**: `search_position` (with a per-search
     `CancelToken` signalled on new search/tab close, and a request generation
     to ignore stale results), `is_position_in_db`, and
     `get_players_game_info` for player cards (progress events to a status
     bar via `ec_db::channel_sink`).
   - **Long jobs**: run `convert_pgn`/`convert_legacy_database`/`search_position`
     with a `CancelToken`; show `Convert`/`Database` progress from a bounded
     channel; on cancel await the returned `DbError::Cancelled` before letting
     the user reopen the database (the import flushes/checkpoints complete
     games before returning, so reopening is safe).
3. Use `DbService::clear_caches`/`clear_all_caches` on explicit database
   refresh/close if needed (normal writes already invalidate the caches). Map
   `DbError` into the GPUI error toast/prompt; preserve the loaded extension
   path from `ec-db`'s config and do not bundle one in UI code.
4. Add GPUI interaction tests with a temporary database and scripted progress
   sink: import a small PGN, browse/sort/page, open/edit/export a game and a
   collection, cancel a large import at a `Convert` event and reopen, and convert
   a legacy SQLite fixture copy. Gate extension-dependent position-search tests
   the same way as `ec-db` (skip with a clear message when the target cannot
   load the extension).

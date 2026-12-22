# Supporting Models

The models below make the main state and data relationships in the backlog
explicit. They reflect the native app ([`apps/ec-gpui/src`](../../apps/ec-gpui/src))
and the shared crates ([`crates/`](../../crates/)); the field-level source of
truth is cited under each diagram.

## Domain Data Model

Core entities: editable move trees and tabs/documents, profile stores, DuckDB
game databases, puzzle databases, live Play games and practice decks. The
diagram is a simplified crow's-foot view; cardinalities for double-use entities
(such as a database referenced by several tabs) are indicative.

```mermaid
erDiagram
    WORKSPACE ||--o{ DOCUMENT : owns
    DOCUMENT ||--|| TREE : edits
    DOCUMENT ||--o| PLAY_TAB : runs
    DOCUMENT ||--o| PRACTICE_SESSION : attaches
    DOCUMENT ||--o| DUCKDB_DATABASE : database_origin
    DOCUMENT ||--o| GAME_ROW : database_game_origin
    TREE ||--o{ NODE : contains
    NODE ||--o{ NODE : children
    PLAY_TAB ||--|| GAME_STATE : reads
    GAME_STATE ||--o{ GAME_MOVE : records
    PROFILE ||--|| PREFERENCES : stores
    PROFILE ||--|| SAVED_TABS : stores
    PROFILE ||--|| WINDOW_STATE : stores
    PROFILE ||--o{ ENGINE_PROFILE : stores
    PROFILE ||--o{ ACCOUNT_SESSION : stores
    PROFILE ||--o{ PRACTICE_DECK : stores
    PROFILE ||--|| PRACTICE_SETTINGS : stores
    PROFILE ||--o{ DUCKDB_DATABASE : manages
    PROFILE ||--o{ PUZZLE_DATABASE : manages
    SAVED_TABS ||--o{ SAVED_TAB : contains
    SAVED_TAB ||--o| TREE : persists
    SAVED_TAB ||--o| PLAY_TAB : snapshots
    DUCKDB_DATABASE ||--o{ GAME_ROW : contains
    DUCKDB_DATABASE ||--o{ PLAYER_CATALOG : derives
    DUCKDB_DATABASE ||--o{ EVENT_ROW : derives
    PUZZLE_DATABASE ||--o{ PUZZLE_ROW : contains
    PRACTICE_DECK ||--o{ PRACTICE_CARD : holds
    ACCOUNT_SESSION ||--o| KEYCHAIN_CREDENTIAL : token
```

| Entity                                           | Defined in                                                                   | Key fields / meaning                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Node`                                           | [`crates/ec-domain/src/lib.rs`](../../crates/ec-domain/src/lib.rs)           | `san`, `children` (index 0 mainline, later variations), `starting_comments`, `comments`, `nags`, `fen`, `score` (from `[%eval ...]` or report), `wdl` (in-memory only). Root has empty `san`.                                                                                                                                                                                               |
| `Tree`                                           | [`crates/ec-domain/src/lib.rs`](../../crates/ec-domain/src/lib.rs)           | `nodes`, `parents`, `current`, `tags` tag pairs, `result` (default `*`); editable annotated PGN tree with undo snapshots in the UI document.                                                                                                                                                                                                                                                |
| `Document`                                       | [`apps/ec-gpui/src/document.rs`](../../apps/ec-gpui/src/document.rs)         | `tree`, `source` PGN collection, `index`, `path`, `file_state` fingerprint, `database: Option<DatabaseOrigin>` (`path`, `game_id`, `managed`, `title`), `new_tab`, `flipped`, `engine`, `lines`, per-tab analysis/database/view flags, `revision`/`saved`/`saving`, `auto_save_paused`, `play: Option<Entity<PlayTab>>`, `practice: Option<PracticeSession>`, undo/redo snapshots (max 64). |
| `Workspace`                                      | [`apps/ec-gpui/src/main.rs`](../../apps/ec-gpui/src/main.rs)                 | Owns `documents: Vec<Entity<Document>>`, active tab, pages/sidebar, preferences, analysis, play, puzzles, databases, accounts, catalog, updates, sound and launch inbox.                                                                                                                                                                                                                    |
| `PlayTab` / `PlayPhase`                          | [`apps/ec-gpui/src/pages/play.rs`](../../apps/ec-gpui/src/pages/play.rs)     | UI phase `Setup`, `Playing`, `Finished`; setup, live game state, clocks, moves, engine choices, result; `PlaySnapshot` persists settings/clocks/moves/result for restore.                                                                                                                                                                                                                   |
| `GameState` / `GameStatus`                       | [`crates/ec-game/src/types.rs`](../../crates/ec-game/src/types.rs)           | `game_id`, `status` (`Playing` or `Finished { result }`), `initial_fen`, `moves`, `current_fen`, `ply`, `turn`, clocks, player names; result variants `WhiteWins`/`BlackWins` with `Checkmate`, `Timeout`, `Resignation`, `Abandonment`, or `Draw` with `Stalemate`, `InsufficientMaterial`, `ThreefoldRepetition`, `FiftyMoveRule`, `Agreement`.                                           |
| `GameMove`                                       | [`crates/ec-game/src/types.rs`](../../crates/ec-game/src/types.rs)           | `uci`, `san`, `fen_after`, `clock`, `white_time`, `black_time`.                                                                                                                                                                                                                                                                                                                             |
| `NormalizedGame`                                 | [`crates/ec-db/src/models.rs`](../../crates/ec-db/src/models.rs)             | `id`, `fen`, `event`, `site`, `date`, `time`, `round`, `white`, `white_elo`, `black`, `black_elo`, `result: Outcome`, `ply_count`, `moves`, `time_control`, `other` tag map. Backed by the DuckDB `games` table (init-database.sql) with `movedata`/`annotations` blobs.                                                                                                                    |
| `Player`                                         | [`crates/ec-db/src/models.rs`](../../crates/ec-db/src/models.rs)             | `name`, `elo` (derived player catalog; excludes `Unknown`).                                                                                                                                                                                                                                                                                                                                 |
| `Event`                                          | [`crates/ec-db/src/models.rs`](../../crates/ec-db/src/models.rs)             | `name`, `games_count` (tournament/event list derived from `games`).                                                                                                                                                                                                                                                                                                                         |
| `DatabaseInfo`                                   | [`crates/ec-db/src/models.rs`](../../crates/ec-db/src/models.rs)             | `needs_conversion`, `title`, `description`, `player_count`, `event_count`, `game_count`, `storage_size`, `filename`.                                                                                                                                                                                                                                                                        |
| `Puzzle` / `PuzzleDatabaseInfo`                  | [`crates/ec-puzzles/src/puzzle.rs`](../../crates/ec-puzzles/src/puzzle.rs)   | `id`, `fen`, `moves`, `rating`, `rating_deviation`, `popularity`, `nb_plays`; database metadata `title`, `description`, `puzzle_count`, `storage_size`, `path`; read-only DuckDB tables `puzzles`, `themes`, `puzzle_themes`.                                                                                                                                                               |
| `PracticeData` / `Position`                      | [`crates/ec-practice/src/deck.rs`](../../crates/ec-practice/src/deck.rs)     | Deck `positions` (each `fen`, `answer`, FSRS `card`) and `logs`; stored as compact JSON under `deck-<file>-<game>` in `practice/decks.json`.                                                                                                                                                                                                                                                |
| `Session` / `LichessSession` / `ChessComSession` | [`crates/ec-accounts/src/models.rs`](../../crates/ec-accounts/src/models.rs) | `accounts.json` stores token-free sessions (`LichessSession.access_token` is skipped by serde, `ChessComSession` has `username` + stats, plus player alias/`updated_at`); the token lives only in the OS keychain.                                                                                                                                                                          |

### Profile Stores

The profile directory is per channel: preview `ec-gpui-preview`, stable
`kingfisher-chess`, override `EC_GPUI_PROFILE` (`apps/ec-gpui/src/preferences.rs`,
`brand.rs`). All JSON stores use atomic writes via `profile_files.rs`.

| Store                                           | Written by                                              | Content                                                                                                                                                                                                                                                                                               |
| ----------------------------------------------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `preferences.json`                              | `preferences.rs`, `play_preferences.rs`, `profile.rs`   | Appearance/theme, locale, board/piece/notation settings, shortcuts, recent files, sound, engine paths, report/play defaults, network toggle, auto-save, spell-check/telemetry flags, `first_run_done` marker.                                                                                         |
| `tabs.json`                                     | `session.rs`, `session_store.rs`                        | Schema v2 session: `tabs` (`SavedTab`: id, name, kind, origin, PGN tree, dirty, position, `practice_path`, `origin_path`, `game`, `flipped`, save `fingerprint`, optional `play` snapshot), active tab, side panel, `windowsState`/`compactWindowsState` layouts (layout model in `layout_state.rs`). |
| `window.json`                                   | `window_state.rs`                                       | Window size, position, maximized state (clamped to a visible display on startup).                                                                                                                                                                                                                     |
| `engines.json`                                  | `pages/engines.rs`                                      | Saved local and remote engine profiles (name/version/ELO/options/catalog metadata, `kind: local                                                                                                                                                                                                       | chessdb | lichess`). |
| `databases.json`                                | `pages/databases.rs`                                    | Known databases and selected reference database.                                                                                                                                                                                                                                                      |
| `puzzles.json`, `puzzle-session.json`           | `pages/puzzles.rs`                                      | Puzzle settings and resumable `PuzzleSession` queue/results.                                                                                                                                                                                                                                          |
| `accounts.json`                                 | `pages/accounts.rs`                                     | Token-free Lichess/Chess.com account sessions and aliases.                                                                                                                                                                                                                                            |
| `directories.json`                              | `files.rs`, settings                                    | `document-dir` and custom directory paths.                                                                                                                                                                                                                                                            |
| `practice/decks.json`, `practice/settings.json` | `pages/practice.rs`, `practice_store.rs`, `ec-practice` | Practice decks (`deck-<file>-<game>`, parsed by `ec_practice::parse_deck_storage_key`) and settings (`coverage_min_games`, `auto_difficulty`).                                                                                                                                                        |
| `database-panel.json`                           | `pages/databases.rs`                                    | Lichess/Masters explorer options and reference profile.                                                                                                                                                                                                                                               |
| `instance.json`                                 | `instance.rs`                                           | Loopback single-instance endpoint + random token file (runtime, not migrated).                                                                                                                                                                                                                        |
| `profile_migration.json`                        | `profile_migration.rs`                                  | Marker of preview→stable copy (source path, timestamp, version); omitted when not migrated.                                                                                                                                                                                                           |

Links: Epics [1](04_product-backlog.md#epic-1-analyse-and-annotate-games),
[2](04_product-backlog.md#epic-2-engine-analysis),
[3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
[4](04_product-backlog.md#epic-4-game-databases),
[5](04_product-backlog.md#epic-5-play-against-engines),
[6](04_product-backlog.md#epic-6-puzzles-and-repertoire-training),
[7](04_product-backlog.md#epic-7-online-accounts-and-imports),
[8](04_product-backlog.md#epic-8-engine-and-resource-management),
[9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri).

## Tab Lifecycle and Document Save State

```mermaid
stateDiagram-v2
    [*] --> NewTab : launch, first start or close last tab
    state "New Tab chooser (new_tab = true)" as NewTab
    state "Analysis or repertoire tab" as Analysis
    state "Play setup" as PlaySetup
    state "Live game (PlayPhase::Playing)" as Playing
    state "Play finished" as Finished
    state "Puzzle training view" as Puzzles
    NewTab --> Analysis : Analysis Board, open file or URL, recent file
    NewTab --> Analysis : Import Game creates an analysis tab
    NewTab --> Analysis : New Repertoire creates PGN + .info and opens Practice
    NewTab --> PlaySetup : Play Chess opens a Play tab
    NewTab --> Puzzles : Puzzles card
    PlaySetup --> Playing : start_game with GameConfig
    Playing --> Finished : game over with result and reason
    Finished --> Playing : Play again
    Finished --> Analysis : Analyze opens an analysis tab
    Analysis --> [*] : close tab, last tab opens a new New Tab chooser
    PlaySetup --> [*] : close tab
    Playing --> [*] : close tab or quit aborts game and reaps engine
    Finished --> [*] : close tab
    Puzzles --> [*] : navigate away or close tab
```

An untouched New Tab chooser is converted in place when a file or URL is
opened (`Document::is_untouched_new_tab`); closing the last tab replaces it with
a fresh New Tab chooser. Each edited tab also has a save state:

```mermaid
stateDiagram-v2
    [*] --> Clean
    Clean --> Dirty : edit, revision differs from saved
    Dirty --> Dirty : edit or navigation
    Dirty --> Clean : save succeeds, saved equals revision
    Dirty --> Clean : Ctrl/Cmd+S, or auto-save debounce when enabled and eligible
    Dirty --> AutoSavePaused : auto-save fails, external change, read-only, encoding or other
    AutoSavePaused --> Clean : Save As succeeds or explicit Overwrite succeeds
    AutoSavePaused --> AutoSavePaused : retries paused until user resolves
    Clean --> [*] : close, game switch or quit flush
```

Auto-save eligibility and the error handling are detailed in the next model;
untitled tabs and Play/puzzle tabs are never auto-saved, while file-backed and
managed database tabs are.

Links: Epics [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
[5](04_product-backlog.md#epic-5-play-against-engines),
[6](04_product-backlog.md#epic-6-puzzles-and-repertoire-training).

## Save Decision Flow

```mermaid
flowchart TD
  Edit["Edit in an analysis tab (tab becomes dirty)"] --> AutoQ{"Auto-save enabled and tab eligible? File-backed or managed database origin only"}
  AutoQ -- "yes" --> Debounce["After ~1 s debounce: serialize PGN, re-parse and compare before writing"]
  AutoQ -- "no" --> StayDirty["Stays dirty, untitled tabs and Play/puzzle tabs need an explicit save"]
  StayDirty --> SaveKey["Ctrl/Cmd+S, Save and Close, or close/quit flush"]
  Debounce --> Target{"Origin kind"}
  SaveKey --> Target
  Target -- "PGN file" --> InPlace["save_in_place: verify fingerprint (mtime, length, content hash), regular non-symlink file, read-only and encoding, replace only game N byte range, temp file + fsync + rename, keep permissions"]
  Target -- "managed database game" --> DbSave["write_db_game (Save to database)"]
  Target -- "untitled tab or no file" --> Prompt["Prompt for a new path (Save As)"]
  InPlace --> Result{"Write succeeded?"}
  DbSave --> Result
  Result -- "yes" --> Clean["Dirty flag cleared, origin/fingerprint updated, notice cleared"]
  Result -- "no" --> Failed["Nothing written, tab stays dirty"]
  Failed --> Pause["Auto-save pauses for the tab, non-modal notice offers Save As... and Overwrite only for external change"]
  Pause -- "Save As..." --> SaveAs
  Pause -- "explicit Overwrite (external change only)" --> Overwrite["overwrite_in_place: still checks read-only and replaces atomically"]
  Overwrite --> Clean
  SaveAsKey["Ctrl/Cmd+Shift+S or toolbar Save As"] --> SaveAs["Prompt for path, write active game as UTF-8 via temp + fsync + no-clobber link"]
  Prompt --> SaveAs
  SaveAs --> Result
  SaveAs --> NoClobber["Never overwrites an existing file or symlink"]
  NoClobber --> Clean
```

Rules are implemented in [`apps/ec-gpui/src/save.rs`](../../apps/ec-gpui/src/save.rs),
[`autosave.rs`](../../apps/ec-gpui/src/autosave.rs) and
[`crates/ec-db/src/pgn_format.rs`](../../crates/ec-db/src/pgn_format.rs), and
decided in [ADR-005](../architecture/09_architecture_decisions.md).

Links: Epic [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
Epic [4](04_product-backlog.md#epic-4-game-databases).

## First Launch and Migration Flow

```mermaid
flowchart TD
  Start["App start (preview or stable build)"] --> Stable{"Build channel EC_GPUI_CHANNEL=stable?"}
  Stable -- "no (preview default)" --> LoadPrefs["Load preferences.json and window.json from channel profile (ec-gpui-preview or kingfisher-chess, EC_GPUI_PROFILE overrides)"]
  Stable -- "yes" --> Override{"EC_GPUI_PROFILE active or stable profile already populated?"}
  Override -- "yes" --> LoadPrefs
  Override -- "no, ec-gpui-preview exists" --> Copy["Stage known preview stores, fsync, verify JSON/size/hash, atomic rename into kingfisher-chess, write profile_migration.json, preview untouched"]
  Copy -- "success" --> LoadPrefs
  Copy -- "failure: log error, stable profile untouched" --> FirstQ
  LoadPrefs --> FirstQ{"First run? No preferences.json, no first_run_done marker, and not EC_GPUI_PERF or seeded profile"}
  FirstQ -- "no" --> Restore["Restore tabs.json (corrupt moved to tabs.json.corrupt-timestamp, old layouts repaired), restore window clamped to visible display"]
  FirstQ -- "yes" --> Welcome["Welcome screen: language and theme + Start fresh only (no Tauri detection/import)"]
  Welcome -- "Start fresh" --> Marker["Write preferences.json and first_run_done marker"]
  Marker --> Restore
  Restore --> Workspace["Workspace ready: restored tabs or New Tab chooser"]
```

Implementation: startup in [`apps/ec-gpui/src/main.rs`](../../apps/ec-gpui/src/main.rs),
preview copy in [`profile_migration.rs`](../../apps/ec-gpui/src/profile_migration.rs),
first-run rule and welcome in [`welcome.rs`](../../apps/ec-gpui/src/welcome.rs),
and profile store loading/writing in [`preferences.rs`](../../apps/ec-gpui/src/preferences.rs),
[`play_preferences.rs`](../../apps/ec-gpui/src/play_preferences.rs),
[`practice_store.rs`](../../apps/ec-gpui/src/practice_store.rs),
[`session_store.rs`](../../apps/ec-gpui/src/session_store.rs) and
[`profile_files.rs`](../../apps/ec-gpui/src/profile_files.rs). Tauri import
was removed by decision 2026-12-21 ([ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant));
the Databases page help note lists old Tauri app-data `db/` and `puzzles/`
paths for manual read-only opening.

Links: Epic [9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri),
Epic [10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation).

## Live Game State Machine

```mermaid
stateDiagram-v2
    [*] --> Setup : new Play tab, PlayPhase Setup
    state "Setup" as Setup
    state "Playing - GameStatus::Playing" as Playing
    state "Finished - GameStatus::Finished with result" as Finished
    state "Restored review snapshot" as Restored
    Setup --> Playing : start_game with GameConfig, clocks, players and optional book
    Playing --> Playing : move or takeback, premove queue, clock tick
    Playing --> Finished : checkmate, timeout, resignation, abandonment, stalemate, insufficient material, threefold repetition, fifty-move rule, agreement
    Finished --> Playing : Play again with same settings
    Finished --> AnalysisTab : Analyze opens the game in a new analysis tab
    Playing --> Closed : close tab or quit aborts game, reaps engine and stops clocks
    Setup --> Closed : close tab
    Finished --> Closed : close tab
    [*] --> Restored : tabs.json holds a PlaySnapshot
    Restored --> Finished : review only, no live engine or clocks resume
    Restored --> Closed : close tab
    Closed --> [*]
```

Events are tagged with `game_id` and `generation`; stale or foreign events are
ignored (`GameEventKind::Move`, `Clock`, `GameOver` in
[`crates/ec-game/src/events.rs`](../../crates/ec-game/src/events.rs),
[`crates/ec-game/src/types.rs`](../../crates/ec-game/src/types.rs),
[`crates/ec-game/src/manager.rs`](../../crates/ec-game/src/manager.rs)). The
UI build also maintains per-tab `PlayService` (one Tokio runtime and shared
`GameManager`) and aborts/reaps on close.

Links: Epic [5](04_product-backlog.md#epic-5-play-against-engines),
Epic [2](04_product-backlog.md#epic-2-engine-analysis),
Epic [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving).

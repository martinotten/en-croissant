# Building Block View

The static decomposition below covers the native GPUI application and the
shared Rust crates from [`crates/`](../../crates). The shipping React/Tauri
application (`src/`, `src-tauri/`) is shown only as the behaviour reference and
fallback until removal; it reuses the shared service crates that are also used
by the native app. Detailed behaviour is documented in
[`docs/gpui/parity-checklist.md`](../gpui/parity-checklist.md) and
[`apps/ec-gpui/README.md`](../../apps/ec-gpui/README.md).

## Whitebox Overall System

### Overview Diagram

```mermaid
flowchart TB
  subgraph legacy["Legacy Tauri app (shipping until parity gates pass)"]
    react["src/ React + TypeScript UI"]
    tauri["src-tauri/ Tauri 2 host"]
    react --> tauri
  end

  subgraph native["Native GPUI app"]
    gpui["apps/ec-gpui (binary ec-gpui)"]
  end

  subgraph shared["Shared UI-framework-free crates (path dependencies, no root workspace)"]
    accounts["ec-accounts"]
    db["ec-db"]
    domain["ec-domain"]
    game["ec-game"]
    i18n["ec-i18n"]
    practice["ec-practice"]
    puzzles["ec-puzzles"]
    services["ec-services"]
    sound["ec-sound"]
  end

  gpui --> accounts
  gpui --> db
  gpui --> domain
  gpui --> game
  gpui --> i18n
  gpui --> practice
  gpui --> puzzles
  gpui --> services
  gpui --> sound

  tauri --> db
  tauri --> game
  tauri --> puzzles
  tauri --> services

  practice --> domain
  practice --> puzzles
  services --> domain
```

The edges are the direct Cargo dependencies declared in
[`apps/ec-gpui/Cargo.toml`](../../apps/ec-gpui/Cargo.toml),
[`src-tauri/Cargo.toml`](../../src-tauri/Cargo.toml) and each
[`crates/*/Cargo.toml`](../../crates). There is no root Cargo workspace:
shared crates are referenced by path and carry no `tauri` or `gpui` dependency
([ADR-003](09_architecture_decisions.md)).

### Motivation

The native app is split so that chess semantics, persistence, engine control,
database access, accounts and training logic can be tested without a UI
framework and shared with whichever shell is shipping. `apps/ec-gpui` owns
only GPUI state, rendering, actions and desktop integration. `ec-domain` is the
dependency-free core; `ec-db`, `ec-game` and `ec-services` are already consumed
by both the Tauri host and the GPUI app; `ec-accounts`, `ec-practice`,
`ec-i18n` and `ec-sound` are used by the native app. `ec-migration` was
removed in the 2026-12-21 Tauri-import removal ([ADR-014](09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant));
the native app now owns its persisted layout model (`layout_state.rs`),
play-preference value types (`play_preferences.rs`), practice settings/deck
storage (`practice_store.rs`), tabs/session store (`session_store.rs`) and
shared profile-file helpers (`profile_files.rs`). This keeps the UI removable
without touching the core.

### Contained Building Blocks

| Building block | Location                                         | Responsibility                                                                                                                                  | Interfaces / key types                                                                                                                                                                                             |
| -------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ec-gpui`      | [`apps/ec-gpui`](../../apps/ec-gpui)             | Native desktop client: GPUI workspace, pages, board, persistence, desktop integration, background jobs                                          | `Workspace`, `Document`, `save_in_place`, `LaunchInbox`, `InstanceServer`; profile persistence modules `layout_state`, `play_preferences`, `practice_store`, `profile_files`, `session_store`, `profile_migration` |
| `ec-domain`    | [`crates/ec-domain`](../../crates/ec-domain)     | Pure chess tree, PGN parse/export, annotations, navigation helpers, analysis/report formulas, eval arrows, material                             | `Tree`, `Node`, `TreeError`, `PgnOptions`, `build_eval_arrows`, report functions                                                                                                                                   |
| `ec-services`  | [`crates/ec-services`](../../crates/ec-services) | UCI analysis stream, game-analysis/report engine loop, optional vision recognizer                                                               | `Analysis`, `AnalysisEvent`, `analyze_game`, `Report`, `recognize` (feature `vision`)                                                                                                                              |
| `ec-db`        | [`crates/ec-db`](../../crates/ec-db)             | DuckDB database service, PGN import/export, searches, players, tournaments, collections, legacy conversion                                      | `DbService`, `DbConfig`, `DbProgressSink`, `CancelToken`, `PgnService`                                                                                                                                             |
| `ec-game`      | [`crates/ec-game`](../../crates/ec-game)         | Live game manager, clocks, opening books, engine play                                                                                           | `GameManager`, `GameConfig`, `GameState`, `GameEvent`, `GameEventSink`                                                                                                                                             |
| `ec-accounts`  | [`crates/ec-accounts`](../../crates/ec-accounts) | Lichess/Chess.com accounts, OAuth, keyring credentials, HTTP abstraction, explorer/tablebase/ChessDB/cloud lookups, network downloads, catalogs | `AccountsService`, `HttpClient`, `CredentialStore`, `NetworkClient`, `CatalogClient`, `ExplorerClient`                                                                                                             |
| `ec-puzzles`   | [`crates/ec-puzzles`](../../crates/ec-puzzles)   | Puzzle database access and FSRS scheduling                                                                                                      | `PuzzleService`, `PuzzleSession`, `Fsrs`, `Card`, `Grade`                                                                                                                                                          |
| `ec-practice`  | [`crates/ec-practice`](../../crates/ec-practice) | Repertoire deck building, due-card selection, drill state machine, coverage/gaps, deck storage keys                                             | `PracticeData`, `PracticeSession`, `build_deck`, `sync_deck`, `PracticeState`, `parse_deck_storage_key`                                                                                                            |
| `ec-i18n`      | [`crates/ec-i18n`](../../crates/ec-i18n)         | Embedded translations from the React catalogs (17 locales) with English fallback and locale mapping                                             | `translate_key`, `translate_english`, `LANGUAGES`, `map_locale`, `canonical_tag`                                                                                                                                   |
| `ec-sound`     | [`crates/ec-sound`](../../crates/ec-sound)       | Move-sound selection, throttling, MP3 decode cache and rodio playback                                                                           | `SoundPlayer`, `SoundSink`, `PlayRequest`, `resolve_sound_dir`                                                                                                                                                     |

### ec-gpui (native application)

- **Purpose/Responsibility.** Single-window GPUI application. One `Workspace`
  entity ([`main.rs`](../../apps/ec-gpui/src/main.rs)) owns preferences,
  pages, tabs (`Vec<Entity<Document>>`), analysis, play, puzzles, databases,
  accounts, catalog, updates, sound and launch inbox. Pages render the Board,
  Play, Puzzles, Accounts, Engines, Databases, Files, Home and Settings views.
- **Interfaces.** `Workspace` (private crate API); `Document` provides
  per-tab tree state, dirty tracking, undo/redo snapshots and origin metadata
  ([`document.rs`](../../apps/ec-gpui/src/document.rs)); `save` exposes
  `save_as`, `save_in_place`, `overwrite_in_place` and `FileFingerprint`
  ([`save.rs`](../../apps/ec-gpui/src/save.rs)); profile persistence uses
  `layout_state.rs` (`LayoutState`/`LayoutNode`/`PaneId`),
  `play_preferences.rs` (`GameInputColor`, `PlayEngine`, `PlayGoMode`,
  `PlayOpponentSettings`, `PlayTimeControl`, `PlayTimeUnit`),
  `practice_store.rs` (`PracticeSettingsStore`, `practice/` JSON),
  `session_store.rs` (`SavedTabs`/`SavedTab`, `tabs.json`),
  `profile_files.rs` (atomic write/read helpers) and `profile_migration.rs`
  (preview→stable copy). `LaunchInbox`/`RawLaunch` and
  `parse_launch_args`/`parse_urls` parse CLI and URL input
  ([`launch.rs`](../../apps/ec-gpui/src/launch.rs)); `InstanceServer` and
  `forward` implement single-instance forwarding
  ([`instance.rs`](../../apps/ec-gpui/src/instance.rs)).
- **Location.** [`apps/ec-gpui/src`](../../apps/ec-gpui/src); binary target
  `ec-gpui`; [README](../../apps/ec-gpui/README.md).
- **Notable tests.** Unit tests beside each module, acceptance modules under
  [`apps/ec-gpui/src/acceptance/`](../../apps/ec-gpui/src/acceptance),
  [`tests/parity.rs`](../../apps/ec-gpui/tests/parity.rs) (fixtures from the
  Tauri export) and [`tests/local_engine.rs`](../../apps/ec-gpui/tests/local_engine.rs).

### ec-domain

- **Purpose/Responsibility.** Pure chess domain layer: editable variation tree
  with nested PGN parsing and export (`Tree`, `Node`, `set_comment`,
  `toggle_shape`, annotations, undo-independent edits), LAN/UCI helpers,
  accuracy/report formulas and evaluation-arrow lists. No UI, storage or
  engine dependency; uses `shakmaty` and `pgn-reader`.
- **Interfaces.** `Tree` (`parse`, `from_fen`, `play`, `to_pgn`,
  `legal_moves`, `set_comment`, `set_tag`), `TreeError`, `PgnOptions`,
  `ScoreValue`, `AnalysisStep`, `build_eval_arrows`, `material_display`,
  report series helpers.
- **Location.** [`crates/ec-domain/src`](../../crates/ec-domain/src).
- **Notable tests.** Unit tests in `lib.rs`, `analysis.rs`, `report.rs`,
  `eval_arrows.rs` and ported parity tests.

### ec-services

- **Purpose/Responsibility.** Non-blocking UCI analysis session and
  game-analysis/report worker. `Analysis` owns an engine process on a
  dedicated worker thread with a coalescing mailbox: intermediate MultiPV
  snapshots are collapsed to the newest update plus raw UCI lines, while
  terminal `bestmove` and errors are preserved after the last update. Dropping
  an `Analysis` cancels the search and reaps the engine off the caller's
  thread. `game_analysis::analyze_game` evaluates a game on an owned runtime;
  `report::Report` serves report generation; `vision::recognize` (feature
  `vision`) runs the ChessQ model through `candle` for board-image import.
- **Interfaces.** `Analysis` (`launch`, `launch_multi`, `launch_configured`,
  `launch_with_go`, `start`, `next_event`, `try_recv`, `cancel`, `shutdown`),
  `AnalysisEvent { Evaluation, BestMove, Error }`, `AnalysisError`,
  `analyze_game`, `AnalysisProgress`, `CancelToken`, `Report`, `recognize`.
- **Location.** [`crates/ec-services/src`](../../crates/ec-services/src).
- **Notable tests.** `tests/scripted.rs` (scripted Unix engines covering
  startup, cancellation and shutdown), `tests/game_analysis.rs` and unit tests.

### ec-db

- **Purpose/Responsibility.** DuckDB database service used by both shells
  with the unchanged DuckDB schema and SQL. Owns per-file connection pools,
  caches, schema initialisation, PGN import/conversion, position and game
  searches, player/tournament/collection queries, whole-database export,
  maintenance, legacy SQLite conversion (reads the source without modifying
  it) and the Scoutfish query builder. The AIX DuckDB extension path is
  supplied by the shell via `DbConfig` and required for position search.
- **Interfaces.** `DbService` (async methods mirroring Tauri commands),
  `DbConfig`, `DbError`, `DbProgressEvent`/`DbProgressSink`/`channel_sink`,
  `CancelToken`, `PgnService`, `ProgressStore` helpers, opening lookup
  functions, models.
- **Location.** [`crates/ec-db/src`](../../crates/ec-db/src).
- **Notable tests.** [`service_tests.rs`](../../crates/ec-db/src/service_tests.rs)
  end-to-end tests over the public API, [`tests.rs`](../../crates/ec-db/src/tests.rs)
  cross-module round trips, and module unit tests (including pool read-only
  and legacy conversion cases).

### ec-game

- **Purpose/Responsibility.** Authoritative live game service: spawns engines,
  validates moves and premoves, maintains clocks via an injectable `GameClock`,
  applies opening books (including polyglot), emits typed events and cleans
  up engines when a game ends or is aborted.
- **Interfaces.** `GameManager` (`start_game`, `make_move`, `take_back_move`,
  `resign`, `declare_draw`, `set_premove`, `cancel_premove`, `abort_game`,
  `tick_clock`, `get_game_state`, `get_engine_logs`), `GameConfig`,
  `PlayerConfig`, `GameState`, `GameEvent`/`GameEventKind`/`GameEventSink`,
  `GameClock`/`SystemClock`, `GameError`, `OpeningBookConfig`.
- **Location.** [`crates/ec-game/src`](../../crates/ec-game/src).
- **Notable tests.** Module unit tests and async manager tests, including
  cleanup of engines and clocks.

### ec-accounts

- **Purpose/Responsibility.** UI-free accounts and network layer: Lichess and
  Chess.com account lookup, Lichess OAuth (authorization code + PKCE with a
  loopback callback server), token storage through a `CredentialStore`,
  HTTP abstraction with reqwest implementation, retry/backoff, rate limiting,
  network kill switch, progress/cancellation, game download and import from
  URLs (Lichess/Chess.com, including TCN decoding), opening explorer,
  tablebase, ChessDB, cloud evaluation, FIDE player lookup, download catalogs
  and brand constants.
- **Interfaces.** `AccountsService` (lookup, OAuth, token sign-in, downloads),
  `HttpClient`/`ReqwestHttpClient`/`NetworkClient`/`NetworkPolicy`,
  `CredentialStore`/`KeyringCredentialStore`, `AccessToken`, `CancelToken`,
  `ProgressSink`/`ProgressEvent`, `CatalogClient`, `ExplorerClient`,
  `get_tablebase_info`, `get_cloud_evaluation`, `get_chessdb_best_moves`,
  `get_game_from_url`, `download_file`.
- **Location.** [`crates/ec-accounts/src`](../../crates/ec-accounts/src).
- **Notable tests.** Integration tests under
  [`crates/ec-accounts/tests/`](../../crates/ec-accounts/tests) for accounts,
  catalog, explorer, network and service flows, plus mock-HTTP unit tests.

### ec-puzzles

- **Purpose/Responsibility.** Puzzle database access over DuckDB (shipping
  schema, resumable sessions) and a direct port of the FSRS scheduler used by
  practice. The default `database` feature enables DuckDB, serde and error
  support; without it only FSRS scheduling is compiled (used by
  `ec-practice`).
- **Interfaces.** `PuzzleService`, `PuzzleDatabase`, `PuzzleSession`,
  `PuzzleFilter`, `PuzzleOutcome`, `PuzzleRecord`, `Fsrs`, `Card`, `Grade`,
  `Rating`, `ReviewLog`, `date_scheduler`.
- **Location.** [`crates/ec-puzzles/src`](../../crates/ec-puzzles/src).
- **Notable tests.** [`tests/fsrs_parity.rs`](../../crates/ec-puzzles/tests/fsrs_parity.rs)
  and [`tests/puzzles.rs`](../../crates/ec-puzzles/tests/puzzles.rs) plus unit tests.

### ec-practice

- **Purpose/Responsibility.** Practice and repertoire training logic ported
  from the React app: builds practice decks from repertoire trees, selects due
  cards, grades with `ec_puzzles::fsrs`, runs the drill state machine, computes
  coverage and gaps, board hint shapes, move lists and persisted deck/session
  storage formats.
- **Interfaces.** `PracticeData`, `PracticeSession`, `PracticeState`,
  `PracticePhase`, `build_deck`, `build_from_tree`, `sync_deck`,
  `update_card_performance`, `compute_tree_coverage`, `node_shapes`,
  `parse_tree_session_practice`, `deck_storage_key`, `parse_deck_storage_key`.
- **Location.** [`crates/ec-practice/src`](../../crates/ec-practice/src).
- **Notable tests.** [`tests/deck.rs`](../../crates/ec-practice/tests/deck.rs),
  [`tests/parity.rs`](../../crates/ec-practice/tests/parity.rs),
  [`tests/repertoire.rs`](../../crates/ec-practice/tests/repertoire.rs),
  [`tests/session.rs`](../../crates/ec-practice/tests/session.rs).

### ec-i18n

- **Purpose/Responsibility.** Embeds the 16 React translation catalogs as
  static data and provides key lookup, English-source lookup for migrated
  strings, locale normalization/mapping and English fallback. GPUI-only
  strings are added by the app's `i18n.rs` fallback tables.
- **Interfaces.** `translate_key`, `translate_english`, `lookup_key`,
  `english_for_key`, `english_keys`, `LANGUAGES`, `map_locale`,
  `canonical_tag`, `is_supported_locale`.
- **Location.** [`crates/ec-i18n/src/lib.rs`](../../crates/ec-i18n/src/lib.rs).
- **Notable tests.** Unit tests verify 16 embedded catalogs, placeholder
  coverage for German and French, locale mapping and English fallback.

### ec-sound

- **Purpose/Responsibility.** Move-sound selection and playback ported from
  the React utilities: resolves the bundled `sound/<collection>/` directory,
  picks `Capture`/`Move`/`Check` by collection rules, throttles to one sound
  per 75 ms, caches decoded audio and plays through rodio on a dedicated
  thread (silent no-op when no audio device exists).
- **Interfaces.** `SoundPlayer` (`play`, `set_collection`, `set_volume`),
  `SoundSink`/`RodioSink`, `SoundClock`/`ManualClock`, `resolve_sound_dir`,
  `collections`, `SoundKind`.
- **Location.** [`crates/ec-sound/src`](../../crates/ec-sound/src).
- **Notable tests.** [`tests/sound.rs`](../../crates/ec-sound/tests/sound.rs)
  and unit tests for selection, throttle and bundled-directory resolution.

### Important Interfaces

- **`ec_accounts::HttpClient`** ([`http.rs`](../../crates/ec-accounts/src/http.rs)):
  `send(HttpRequest, &CancelToken)` and `stream(..)` return `HttpResponse` /
  `HttpStream`. `ReqwestHttpClient` is the production implementation;
  unit tests inject mock clients through the same trait. `run_in_tokio`
  moves requests onto the shared `ec-accounts-http` runtime when the caller's
  executor has no Tokio reactor.
- **`ec_services::Analysis` / `AnalysisEvent`**
  ([`analysis.rs`](../../crates/ec-services/src/analysis.rs)):
  `Analysis::launch*` returns immediately with a cancellation guard;
  `next_event()` yields coalesced `Evaluation { lines, raw }` followed by a
  terminal `BestMove` or `Error`. `shutdown()` cancels and joins the worker.
- **`ec_game::GameManager` / `GameEventSink`**
  ([`manager.rs`](../../crates/ec-game/src/manager.rs),
  [`events.rs`](../../crates/ec-game/src/events.rs)): `start_game` attaches a
  sink; `GameEvent` carries the game id, generation and `GameEventKind`
  (`Move`, `Clock`, `GameOver`, ...). Commands are async methods; `abort_game`
  signals shutdown and waits for engines to be reaped.
- **`ec_db::DbService` / `DbProgressSink`**
  ([`service.rs`](../../crates/ec-db/src/service.rs),
  [`events.rs`](../../crates/ec-db/src/events.rs)): every operation runs
  blocking DuckDB work on Tokio's blocking pool; long jobs emit
  `DbProgressEvent::{Convert, Database, Progress}` through a typed sink
  (`channel_sink` for shells) and check `CancelToken` at safe boundaries.
- **`ec_accounts::ProgressSink`**
  ([`ports.rs`](../../crates/ec-accounts/src/ports.rs)): typed progress events
  for downloads/imports; `channel_sink` wraps a bounded `mpsc::Sender`.
- **`ec_accounts::CredentialStore`**
  ([`credentials.rs`](../../crates/ec-accounts/src/credentials.rs)):
  `set_token`/`get_token`/`delete_token` keyed by provider and username.
  `KeyringCredentialStore` uses the OS keychain service
  `org.encroissant.accounts`; `InMemoryCredentialStore` is for tests.

## Level 2

### White Box ec-gpui (module layers)

The modules of `apps/ec-gpui/src` are grouped into functional layers. The
diagram shows the main dependency direction; GPUI state stays on the
foreground thread, while persistence and service calls use the background
executor or owned Tokio runtimes.

```mermaid
flowchart TB
  subgraph shell["App shell and workspace"]
    main["main (Workspace, actions, startup)"]
    shell2["shell, tabs, layout, split"]
    menus2["menus, shortcuts, key_actions, ui, text_input, brand, perf"]
  end

  subgraph pages["Pages"]
    p_board["pages/board, analysis_panel, eval_arrows, tablebase, fen_editor"]
    p_work["pages/home, new_tab, files, settings, info"]
    p_eng["pages/engines, puzzles, practice, databases"]
    p_play["pages/play, accounts, accounts_import"]
  end

  subgraph boardgrp["Board and notation"]
    b_board["board, pieces, board_images, shapes, theme, diagram, image_export, setup"]
    b_doc["document, notation, comment, navigation, collection, fonts"]
  end

  subgraph persist["Persistence and profiles"]
    pr1["preferences, play_preferences, profile, profile_files, session, session_store, practice_store, save, autosave"]
    pr2["files, layout, layout_state, window_state, profile_migration, welcome, data"]
  end

  subgraph platform["Platform integration"]
    plat["launch, instance, resources, sound, i18n, system"]
  end

  subgraph online["Online features"]
    net["catalog, updates, fide, info, player_card, review, report"]
  end

  subgraph diag["Diagnostics"]
    logs2["logs, perf"]
  end

  main --> shell2
  shell2 --> p_board
  shell2 --> p_work
  p_work --> pr1
  p_work --> b_doc
  p_board --> pr2
  p_eng --> net
  p_play --> plat
  p_work --> b_board
  main --> logs2
```

| Module(s)                                                                                                                        | Layer                    | Responsibility                                                                                                                                                                                                                             |
| -------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `main.rs`                                                                                                                        | Shell                    | `Workspace` state, actions, keybindings, startup wiring, quit handling, tests                                                                                                                                                              |
| `shell.rs`, `tabs.rs`, `layout.rs`, `split.rs`                                                                                   | Shell                    | Sidebar, tab bar, status line, root layout, tab rename/menu/confirmation dialogs, split panes and persisted Mosaic layout                                                                                                                  |
| `menus.rs`, `shortcuts.rs`, `key_actions.rs`                                                                                     | Shell                    | Native menus and in-app fallback, editable shortcut overrides with conflict detection, keymap action handlers                                                                                                                              |
| `ui.rs`, `text_input.rs`, `theme.rs`, `fonts.rs`, `brand.rs`                                                                     | Shell / theme            | Mantine dark-theme tokens, shared controls and toasts, single-line inputs, bundled math font fallback, product identity                                                                                                                    |
| `pages/board.rs`, `pages/analysis_panel.rs`, `pages/eval_arrows.rs`, `pages/tablebase.rs`, `pages/fen_editor.rs`                 | Pages                    | Board page composition, multi-engine Analysis panel and cloud engines, evaluation arrows overlay, tablebase card, FEN editor helpers                                                                                                       |
| `pages/home.rs`, `pages/new_tab.rs`, `pages/files.rs`, `pages/settings.rs`, `pages/info.rs`                                      | Pages                    | Home actions, per-tab New Tab chooser, document directory browser, Settings sections/search, editable game info and FIDE lookup                                                                                                            |
| `pages/engines.rs`, `pages/puzzles.rs`, `pages/practice.rs`, `pages/databases.rs`                                                | Pages                    | Engine library and UCI handshake/options, puzzle databases and solving flow, spaced-repetition training UI, DuckDB database browser/import/panel/records                                                                                   |
| `pages/play.rs`, `pages/accounts.rs`, `pages/accounts_import.rs`                                                                 | Pages                    | Live play tabs with `PlayService` Tokio runtime and `GameManager`, account cards/OAuth/downloads, import textarea helpers                                                                                                                  |
| `pages/mod.rs`                                                                                                                   | Pages                    | Module list and page registration rule                                                                                                                                                                                                     |
| `board.rs`, `pieces.rs`, `board_images.rs`, `shapes.rs`, `setup.rs`, `diagram.rs`, `image_export.rs`                             | Board and notation       | Embedded asset source (icons, pieces, board images), board geometry, drawing shapes, position setup/board-image import, SVG export and read-only SVG metadata import                                                                       |
| `document.rs`, `notation.rs`, `comment.rs`, `navigation.rs`, `collection.rs`                                                     | Document model           | Per-tab `Document` (tree, origin, revision/dirty, undo/redo, auto-save state), notation tree/table layout, rich comment editor, move-tree navigation helpers, PGN file collection indexing                                                 |
| `preferences.rs`, `play_preferences.rs`, `profile.rs`, `profile_files.rs`, `session.rs`, `session_store.rs`, `practice_store.rs` | Persistence              | Versioned `preferences.json` load/save and profile directory resolution, play-preference serde types, atomic profile-file helpers, live `tabs.json` snapshot/restore with ordered background writes, `practice/` settings and deck storage |
| `save.rs`, `autosave.rs`, `files.rs`                                                                                             | Persistence              | Round-trip-verified PGN export, no-clobber Save As, atomic in-place save with fingerprint checks, auto-save debounce/flush/conflict pause, document-directory file browser helpers                                                         |
| `layout_state.rs`, `layout.rs`, `window_state.rs`, `profile_migration.rs`, `welcome.rs`, `data.rs`                               | Persistence / onboarding | Persisted Mosaic layout model and UI, window geometry persistence/display clamping, one-time preview→stable profile copy (stable builds), first-run welcome (language/theme + Start fresh only), log/clear-data/About helpers              |
| `launch.rs`, `instance.rs`, `resources.rs`, `sound.rs`, `i18n.rs`, `system.rs`                                                   | Platform integration     | CLI/`file://`/deep-link parsing and launch inbox, single-instance loopback forwarding, packaged resource resolution, app-wide sound player, GPUI translation tables, host memory/hash-size info                                            |
| `catalog.rs`, `updates.rs`, `fide.rs`, `info.rs`, `player_card.rs`, `review.rs`, `report.rs`                                     | Online and reports       | Download-catalog state/UI, GitHub release check (opens release page only), FIDE lookup, game info panel, player profile card, report generation dialog/jobs, report chart/summary                                                          |
| `logs.rs`, `perf.rs`                                                                                                             | Diagnostics              | Analysis → Logs view and filtering, opt-in frame-time/startup/memory recorder (`EC_GPUI_PERF`)                                                                                                                                             |

### White Box ec-db

```mermaid
flowchart LR
  svc["service::DbService"] --> pool["pool::DbInner (pools, caches, AIX extension)"]
  svc --> import["import (convert_pgn)"]
  svc --> games["games (queries, writes, delete)"]
  svc --> search["search (position game query)"]
  svc --> export["export (whole DB PGN)"]
  svc --> collection["collection (select/export/copy/delete)"]
  svc --> players["players / tournaments / stats"]
  svc --> info["info / maintenance"]
  svc --> legacy["legacy + legacy_encoding (SQLite read)"]
  svc --> pgn["pgn::PgnService + pgn_format"]
  svc --> opening["opening"]
  svc --> models["models / filters / schema / scoutfish"]
  svc --> events["events + progress + cancel"]
```

| Module                                                           | Responsibility                                                                              |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `service.rs`                                                     | Public async `DbService` API; blocking work dispatched to Tokio's blocking pool             |
| `pool.rs`                                                        | Per-file DuckDB connection pools, read-only mode, AIX extension loading, cache invalidation |
| `schema.rs`                                                      | `games` table schema, appenders, row mapping, `db_info` key-value helpers                   |
| `import.rs`                                                      | PGN file import with progress events and cooperative cancellation                           |
| `games.rs`                                                       | Paginated game queries, single-game edits, deletion, player merge                           |
| `search.rs`                                                      | Position search with cache and cancellation                                                 |
| `filters.rs`                                                     | SQL WHERE/order/pagination builders shared by game and position queries                     |
| `scoutfish.rs`                                                   | Scoutfish advanced-search JSON query builder and duplicate-rule checks                      |
| `export.rs`                                                      | Whole-database PGN export                                                                   |
| `collection.rs`                                                  | Selected-game collection export, copy and exact deletion                                    |
| `annotations.rs`                                                 | New-format compressed move/annotation rendering                                             |
| `players.rs`, `tournaments.rs`, `stats.rs`                       | Player catalogs, tournament lists, per-player stats                                         |
| `info.rs`, `maintenance.rs`                                      | Database metadata, delete/compact/cleanup operations                                        |
| `legacy.rs`, `legacy_encoding.rs`                                | Read-only SQLite legacy format reader and compressed move decoding                          |
| `pgn.rs`, `pgn_format.rs`                                        | PGN file indexing/range reads and format-preserving in-place replacement                    |
| `opening.rs`, `parse.rs`                                         | Opening-name lookup ports and parsing helpers                                               |
| `models.rs`, `error.rs`, `cancel.rs`, `events.rs`, `progress.rs` | DTOs, errors, cancellation token, typed progress sink and progress store                    |

### White Box ec-accounts

```mermaid
flowchart LR
  service["service::AccountsService"] --> oauth["oauth (PKCE + loopback server)"]
  service --> creds["credentials + secret"]
  service --> http["http (HttpClient, reqwest, retry, rate limit, NetworkPolicy)"]
  service --> accounts["accounts (lookup, downloads)"]
  service --> network["network (game URL import, TCN)"]
  service --> download["download (streaming, archives)"]
  service --> lichess["lichess (explorer, tablebase, FIDE, cloud)"]
  service --> chessdb["chessdb"]
  service --> catalog["catalog (engines/databases/puzzles)"]
  service --> ports["ports (progress, log, files)"]
  service --> explorer["explorer + opening"]
  service --> headers["headers + brand + models + feedback + cancel"]
```

| Module                                                                                    | Responsibility                                                                                                                       |
| ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `service.rs`                                                                              | `AccountsService` facade wiring HTTP, credential store, OAuth and imports                                                            |
| `oauth.rs`                                                                                | Lichess OAuth2 authorization-code flow with PKCE and a loopback callback server                                                      |
| `credentials.rs`, `secret.rs`                                                             | `CredentialStore` trait, OS keyring and in-memory stores, redacted `AccessToken`                                                     |
| `http.rs`                                                                                 | `HttpClient` trait, `ReqwestHttpClient`, `NetworkClient` with retry/backoff, rate limiting, cancellation and `run_in_tokio` fallback |
| `accounts.rs`                                                                             | Lichess/Chess.com lookup and incremental game-download use cases and adapters                                                        |
| `network.rs`                                                                              | Game URL parsing/import adapters and TCN move decoding                                                                               |
| `download.rs`                                                                             | Streaming downloads with progress/cancellation and archive extraction                                                                |
| `lichess.rs`                                                                              | Lichess opening explorer, masters explorer, tablebase, FIDE and cloud-evaluation HTTP helpers                                        |
| `chessdb.rs`                                                                              | ChessDB position and best-move queries                                                                                               |
| `explorer.rs`, `opening.rs`                                                               | Explorer client/cache policy and FEN path opening lookup                                                                             |
| `catalog.rs`                                                                              | Puzzle/database/engine catalog fetch and safe install helpers                                                                        |
| `ports.rs`, `feedback.rs`, `headers.rs`, `cancel.rs`, `models.rs`, `error.rs`, `brand.rs` | Progress/log/file ports, feedback messages, User-Agent/header helpers, cancellation, DTOs, errors, shared identity constants         |

## Level 3

### White Box Document and Tab Model

A `Workspace` keeps one `Entity<Document>` per tab and treats the document as
the unit of editing, saving and session persistence. Tabs are independent:
each has its own `Tree`, origin and dirty state, so switching tabs never
mixes edits.

```mermaid
flowchart TB
  ws["Workspace (main.rs)"] --> docs["documents: Vec<Entity<Document>> + active game index"]
  ws --> panel["panel_tab, page, editor (Comment)"]
  ws --> play["Document.play: Option<Entity<PlayTab>>"]
  docs --> doc["Document (document.rs)"]
  doc --> tree["Tree (ec-domain)"]
  doc --> origin["origin: path + file_state fingerprint, database origin, title"]
  doc --> rev["revision / saved / saving / saved_tab_id"]
  doc --> undo["undo / redo VecDeque<Snapshot> (max 64)"]
  doc --> viewstate["flipped, eval_open, notation toggles, analysis settings, practice"]
  ws --> session["session.rs: snapshot -> tabs.json (debounced, background, sequence-ordered)"]
  ws --> autosave["autosave.rs: dirty eligible tabs -> save::save_in_place or db.write_db_game"]
```

- **Edits and undo.** Every tree mutation goes through `Document::edit` or
  `replace_tree_undoable`, which bumps `revision` and pushes the previous tree
  onto the undo stack (capped at 64 snapshots); `undo`/`redo` swap snapshots.
  `dirty()` is `saved != revision`; a successful save stores the current
  `revision` in `saved`.
- **Origins.** A file-backed document stores the canonical path and a
  `FileFingerprint` captured at open or the last in-place save. A
  database-backed document stores path, game id, managed flag and title.
  Untitled tabs have no origin and always prompt Save As. Play tabs hold a
  `PlayTab` entity and persist as a reviewable snapshot, not a live game.
- **Session persistence.** The workspace observes every non-play document and
  calls `mark_session_dirty`, which debounces a `tabs.json` snapshot on the
  background executor. Snapshots carry a monotonically increasing sequence;
  `write_saved_tabs_ordered` drops an older write if a newer one already
  reached the profile. Startup restores tabs with
  `restore_session_from_dir`, backing up a corrupt file instead of deleting it.

### White Box Analysis Pipeline

```mermaid
sequenceDiagram
    participant W as Workspace (GPUI thread)
    participant AP as pages/analysis_panel
    participant A as ec_services::Analysis worker
    participant E as Engine process (UCI)
    participant C as ec-accounts cloud/ChessDB

    W->>W: analyse(): cancel previous, generation += 1
    W->>AP: analysis_start_enabled()
    AP->>AP: enabled local/remote engines only (after debounce)
    AP->>A: Analysis::launch_with_go(engine, fen, lines, options, go)
    A->>A: spawn worker thread + current-thread Tokio runtime
    A->>E: spawn, uci / isready / position / go
    loop every 50 ms drain
        AP->>A: next_event()
        A-->>AP: Evaluation { lines, raw } (coalesced newest snapshot)
        AP->>AP: check (game, generation), update run lines/logs
    end
    AP->>C: get_cloud_evaluation / get_chessdb_best_moves (HTTP via run_in_tokio)
    C-->>AP: typed lines (generation-guarded)
    W->>W: navigation/edit -> analyse() -> cancel old run, generation += 1
    A->>E: cancel watch -> quit / kill / reap
    W->>AP: finish_analysis / close -> cancel + join retiring handles
```

- Enabling is per tab and per engine and starts disabled; nothing runs an
  engine until the user enables it. A short delay (100 ms) before launch lets
  rapid navigation coalesce.
- Each update is applied only if `(game, generation)` still matches the
  request captured at launch; stale updates are dropped. Navigating or editing
  cancels the previous analysis, moves its join handle to `retiring`, and
  increments the workspace generation.
- `Analysis` coalesces intermediate UCI evaluations in its mailbox and keeps
  terminal `bestmove`/errors ordered after the last evaluation. Cloud/ChessDB
  lookups use the shared `HttpClient`, check `network_enabled`, debounce,
  cache results and cancel on position change.
- On shutdown, `finish_analysis` cancels and drops reports/searches and joins
  retiring workers; `Analysis::shutdown` cancels and joins the worker thread,
  which quits/kills and reaps the engine.

### White Box Save Path

`save.rs` separates export (`save_as`) from in-place replacement
(`save_in_place`, `overwrite_in_place`). `autosave.rs` schedules and flushes
the same primitives off the UI thread.

```mermaid
sequenceDiagram
    participant U as User / timer
    participant WS as Workspace
    participant AS as autosave.rs (GPUI + background executor)
    participant S as save.rs
    participant FS as Filesystem
    participant DB as ec-db DuckDB

    alt Ctrl/Cmd+S, auto-save debounce, or close/switch/quit flush
        U->>WS: save trigger
        WS->>AS: eligible dirty analysis tab (file or managed DB)
        AS->>AS: snapshot revision, path, fingerprint, tree
        AS->>AS: background_spawn(execute_auto_save)
        alt file-backed
            AS->>S: save_in_place(path, expected fp, game_index, tree)
            S->>S: prepare_pgn: to_pgn + parse + semantic round-trip
            S->>FS: read current file, compare fingerprint
            alt changed / missing
                S-->>AS: SaveError::ChangedOnDisk (or ReadOnly / Encoding)
                AS->>WS: pause auto-save, non-modal notice (Save As / Overwrite)
            else unchanged
                S->>S: replace only game N bytes (pgn_format), encoding preserved
                S->>FS: temp file in same dir, write, fsync, permissions, rename
                S->>FS: fsync parent dir, capture new fingerprint
                S-->>WS: SavedFile -> saved = revision
            end
        else database-backed
            AS->>DB: DbService::write_db_game(path, game_id, pgn)
            DB-->>AS: Ok / DbError
        end
    else Ctrl/Cmd+Shift+S (Save As) or untitled tab
        U->>WS: Save As, choose new path
        WS->>S: save_as(path, tree)
        S->>FS: temp file + fsync + persist_noclobber (never replaces)
    end
    WS->>WS: mark session dirty, update recent files/status
```

- `save_as` never overwrites: it uses `persist_noclobber` and writes only the
  active game.
- `save_in_place` refuses symlinks, non-regular files, read-only files and
  files whose length/mtime/hash fingerprint differs from the expected one.
  Legacy non-UTF-8 files are refused with `SaveError::Encoding` when a
  character cannot be represented; the UI then offers Save As (UTF-8).
- Auto-save pauses a failing tab and shows one non-modal notice; explicit
  Overwrite uses `overwrite_in_place`, which still applies the read-only and
  atomic-replacement checks. On quit, `on_app_quit` cancels pending auto-save
  tasks, writes final preferences/window state and flushes `tabs.json`.

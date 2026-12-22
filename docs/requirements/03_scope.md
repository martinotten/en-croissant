# Scope

## Business Scope

The business scope is a cross-platform desktop chess toolkit for studying,
analysing, storing and training chess **offline on the user's own computer**,
with optional online integrations. It covers the transition of existing
En Croissant (React/Tauri) desktop users to the native GPUI application and its
independent stable channel **Kingfisher**, including safe handling of their PGN
files, databases and profiles. En Croissant (Tauri) import was removed by
maintainer decision 2026-12-21 (ADR-014): the preview→stable profile copy stays,
while Tauri users add databases manually.

Within the business scope are: opening and annotating PGN games, UCI engine
analysis and game reports, DuckDB game and puzzle databases, playing against
engines, repertoire and puzzle training with FSRS spaced repetition, optional
Lichess and Chess.com accounts and imports, engine/resource downloads on
explicit user action, preview→stable profile copy and manual database help
notes, desktop integration (menus, shortcuts, file association, deep links,
window state, localisation, accessibility) and the long-term maintainability of
a shared Rust core.

## Product Scope

The product is the native Rust/GPUI desktop executable
[`apps/ec-gpui/`](../../apps/ec-gpui/) plus the UI-framework-free shared crates
in [`crates/`](../../crates/). The shipping React/Tauri app (`src/`,
`src-tauri/`) stays the behaviour reference and release default until the
native app passes the gates in
[`docs/gpui/packaging.md#default-switch`](../gpui/packaging.md#default-switch);
it is then removed, with no return to Tauri.

| Capability in product scope                                                                                                | Backlog                                                                          |
| -------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| Analysis board, move tree, annotations, comments, setup, snapshots, PGN parity                                             | [Epic 1](04_product-backlog.md#epic-1-analyse-and-annotate-games)                |
| Local UCI engines, cloud/remote engines, reports, tablebase, explorer                                                      | [Epic 2](04_product-backlog.md#epic-2-engine-analysis)                           |
| Files browser, new-tab home, safe in-place save/auto-save/Save As, sessions and tabs                                       | [Epic 3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving)            |
| DuckDB databases: import, browse, search, edit, export, legacy conversion                                                  | [Epic 4](04_product-backlog.md#epic-4-game-databases)                            |
| Live games against engines/humans with clocks, premoves, takeback, books                                                   | [Epic 5](04_product-backlog.md#epic-5-play-against-engines)                      |
| Puzzle databases and repertoire practice with FSRS                                                                         | [Epic 6](04_product-backlog.md#epic-6-puzzles-and-repertoire-training)           |
| Lichess/Chess.com accounts, token/OAuth sign-in, imports, FIDE profile                                                     | [Epic 7](04_product-backlog.md#epic-7-online-accounts-and-imports)               |
| Engine library, download catalogs, packaged AIX/sound resources, optional verified vision-model download                   | [Epic 8](04_product-backlog.md#epic-8-engine-and-resource-management)            |
| First-run welcome (language/theme + Start fresh), preview→stable profile copy; Tauri import removed by decision 2026-12-21 | [Epic 9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri)         |
| Shell, menus, shortcuts, window/launch/single instance, settings, 17 locales, accessibility                                | [Epic 10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation) |

## Context Diagram

```mermaid
flowchart LR
  User["User: club player, coach, opening preparer, returning En Croissant user"]
  App["Native GPUI app (preview / Kingfisher stable) + shared crates"]

  User -->|"keyboard, mouse, drag, CLI, deep links"| App
  App -->|"board, notation, reports, dialogs, sounds"| User
  App <-->|"read/write PGN and .info sidecars (safe save rules)"| Pgn["PGN files"]
  App <-->|"read/write managed DuckDB, read-only external"| Db["DuckDB databases + AIX extension"]
  App <-->|"spawn/reap UCI processes"| Engines["Local UCI engines"]
  App <-->|"launch built-in / remote engine profiles"| Cloud["Lichess Cloud and chessdb.cn"]
  App <-->|"HTTPS API, OAuth, explorer, tablebase"| Lichess["Lichess"]
  App <-->|"HTTPS API"| ChessCom["Chess.com"]
  App -->|"FIDE player lookup via Lichess API, profile page opened in browser"| Fide["FIDE ratings"]
  App -->|"HTTPS catalog and downloads (user action)"| Catalogs["encroissant.org catalogs"]
  App -->|"HTTPS release list (check only)"| GitHub["GitHub releases"]
  App <-->|"store and read tokens"| Keychain["OS keychain"]
  App <-->|"dialogs, clipboard, windows, file association, deep links"| OS["Operating system / desktop portal"]
```

## Interfaces

| Interface | Meaning / Explanation                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **IF-1**  | **User interface** — native GPUI pages (Home, Board, Play, Puzzles, Accounts, Files, Databases, Engines, Settings, Setup), tabs, per-tab side panels (Analysis, Annotate, Info, Practice, Database, Moves), native menus with in-app fallback, configurable shortcuts, keyboard/mouse/drag input.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| **IF-2**  | **PGN files** — open, edit and save annotated PGN (UTF-8 and Windows-1252/Latin-1, multi-game byte ranges, CRLF/LF/CR, BOM), `.info` sidecar metadata for repertoire/file type, `.pgn.zst`/`.pgn.bz2` import; drag/drop, CLI and `file://` delivery.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| **IF-3**  | **DuckDB databases** — game databases via [`crates/ec-db`](../../crates/ec-db/) (`games` table, players, events, collections, position search through the AIX extension) and read-only puzzle databases via [`crates/ec-puzzles`](../../crates/ec-puzzles/). Databases under `<profile>/databases` are writable; files outside are read-only.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| **IF-4**  | **UCI engines** — local UCI executables started only on explicit user action through [`crates/ec-services`](../../crates/ec-services/) (`Analysis`) and [`crates/ec-game`](../../crates/ec-game/) (`GameManager`); UCI handshake, options, MultiPV, engine logs, process reaping on close/quit.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| **IF-5**  | **Lichess** — HTTPS API, OAuth PKCE (`io.github.martinotten.kingfisher-chess`), public/token accounts, game downloads, opening explorer (`explorer.lichess.org`), tablebase (`tablebase.lichess.org`) and cloud evaluation; requests carry the `Kingfisher/<version>` User-Agent and respect the network switch.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| **IF-6**  | **Chess.com** — HTTPS account lookup and incremental game archive downloads into a per-account DuckDB database in the native profile.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| **IF-7**  | **chessdb.cn** — remote ChessDB engine client in [`crates/ec-accounts`](../../crates/ec-accounts/src/chessdb.rs), gated by the network switch and never auto-started.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| **IF-8**  | **FIDE** — player search and rating data through the Lichess FIDE API (`lichess.org/api/fide/player`, [`lichess.rs`](../../crates/ec-accounts/src/lichess.rs)) for player cards and the FIDE dialog; a player's `ratings.fide.com/profile/<id>` page is only opened in the browser ([`fide.rs`](../../apps/ec-gpui/src/fide.rs)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| **IF-9**  | **Catalogs** — engine, database and puzzle-set lists and downloads from the upstream hosts (`www.encroissant.org/engines`, `/databases`, `/puzzle_databases`; kept unchanged for now, [ADR-008](../architecture/09_architecture_decisions.md)); installs use temp files and no-clobber renames and require user action.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| **IF-10** | **GitHub releases** — `api.github.com` release list of the channel repository (`martinotten/en-croissant` with `gpui-v*` for preview; `martinotten/kingfisher-chess` with `kingfisher-chess-v*` only for stable). Help → Check for updates only opens the release page; it never downloads or installs.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| **IF-11** | **OS keychain** — account tokens stored through `KeyringCredentialStore` under service `org.encroissant.accounts` (kept for now); no plaintext fallback; `accounts.json` stores token-free sessions.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| **IF-12** | **OS desktop integration** — native file dialogs/desktop portal, clipboard, sound output (`ec-sound`), window state persisted in `window.json` and clamped to a visible display, `.pgn` file association, `file://`/CLI launch and single-instance forwarding over a loopback socket with a random token file, deep links (`kingfisher-chess://import?url=…` stable, `encroissant-preview://` + legacy `encroissant://` preview), welcome/menus, document folder (`Documents/Kingfisher` stable, `Documents/EnCroissant` preview).                                                                                                                                                                                                                                                                                                                                              |
| **IF-13** | **Preview profile migration** — stable first launch copies the known preview stores from `ec-gpui-preview` into `kingfisher-chess` via a staged, fsynced, verified, atomic rename with `profile_migration.json`; preview stays untouched as rollback backup. En Croissant (Tauri) profile import/export was removed by decision 2026-12-21 ([ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant)); the Tauri profile is never read or written, and the Databases page help note lists the old Tauri app-data `org.encroissant.app` `db/` and `puzzles/` paths for manual read-only opening via Add database → Open database.                                                                                                                                                                            |
| **IF-14** | **Bundled resources** — packaged sound and AIX DuckDB extension resolve through [`apps/ec-gpui/src/resources.rs`](../../apps/ec-gpui/src/resources.rs) (environment override → executable-relative → macOS `Contents/Resources` → Linux `/usr/lib/ec-gpui` + `$APPDIR` → legacy AIX paths → repo dev paths); the ChessQ vision model is **not packaged** and resolves through [`vision_model.rs`](../../apps/ec-gpui/src/vision_model.rs) (`EC_VISION_MODEL` → `<profile>/models/chessq-lite-v4.safetensors` → repo dev copy only in debug builds), downloaded only after explicit click with network access and verified by size/SHA-256, with embedded notice/licence files written beside it. UI assets (25 licensed piece sets with default Cburnett, board textures, icons, fonts, sounds) carry NOTICE records ([ADR-013](../architecture/09_architecture_decisions.md)). |

## Out of Scope

The following are explicitly **not** part of this product or the first stable
release:

- **Web and mobile clients** — no browser app, responsive web chrome or mobile
  app ([`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md)).
- **Cloud sync** — no account service, cloud storage or sync between devices;
  only external Lichess/Chess.com integrations exist.
- **Redesign** — the native app reproduces the Tauri behaviour and layout
  rather than redesigning workflows; React stays the behaviour reference.
- **Database format changes** — DuckDB layouts, legacy SQLite conversion on a
  copy, the AIX extension and PGN formats remain compatible with the shipping
  app.
- **In-app updater for the first stable release** — Help → Check for updates
  only opens the GitHub release page; download/install/rollback and any updater
  feed/keys are deferred until after the first stable release
  ([ADR-010](../architecture/09_architecture_decisions.md)).
- **3D board mode** — removed from both apps because the Lichess Staunton 3D
  set is non-free; stale 3D preferences normalise to licensed 2D defaults
  ([ADR-007](../architecture/09_architecture_decisions.md)).
- **Automatic En Croissant (Tauri) import / profile export** — removed by
  decision 2026-12-21; users add databases manually and there is no planned
  return to Tauri ([ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant)).
- **Telemetry** — GPUI has no analytics client; `telemetry_enabled` is only
  persisted and sends nothing.
- **Deferred quality/platform items for the first stable release** — 60 Hz
  frame-pacing judgement, code signing/notarisation (ad-hoc/unsigned
  installers) and the keychain service rename are deferred to later versions
  ([ADR-009](../architecture/09_architecture_decisions.md),
  [ADR-010](../architecture/09_architecture_decisions.md),
  [ADR-008](../architecture/09_architecture_decisions.md)); see the release
  readiness backlog in
  [`04_product-backlog.md#release-readiness-non-functional-backlog`](04_product-backlog.md#release-readiness-non-functional-backlog).

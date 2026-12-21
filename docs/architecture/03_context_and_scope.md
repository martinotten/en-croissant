# Context and Scope

The system is a cross-platform desktop chess toolkit made of two clients: the
shipping En Croissant Tauri app and the native GPUI app (preview, and stable
as **Tempozug**). This section treats them as one black box with a single set
of users and external partners.

## Business Context

```mermaid
flowchart LR
  user["Chess player"] --> app["En Croissant / Tempozug desktop app"]
  app --> engines["UCI chess engines (external processes)"]
  app --> files["Local file system (PGN files, DuckDB databases, profile stores)"]
  app --> lichess["Lichess (API, opening explorer, tablebase, FIDE lookup)"]
  app --> chesscom["Chess.com API"]
  app --> chessdb["chessdb.cn"]
  app --> fide["FIDE rating profile links"]
  app --> catalogs["encroissant.org catalogs (engines, databases, puzzles)"]
  app --> github["GitHub Releases (update check)"]
  app --> raw["raw.githubusercontent.com (optional vision model download)"]
  app --> keychain["OS keychain"]
  app --> shell["OS shell: file associations, deep links, menus"]
  tauri["Existing En Croissant Tauri profile"] --> app
```

| Partner | Inputs to the system | Outputs from the system |
|---|---|---|
| Chess player | Moves, annotations, PGN files, database queries, opening/engine/puzzle choices, preferences, shortcuts, search terms | Rendered board and notation, variations, evaluations, reports, imported games, saved files, exported images |
| UCI chess engines | UCI handshake, search info lines (principal variations, scores, depth, nodes), best moves in play | UCI options, position and `go` commands, stop/quit, engine moves |
| Local file system | PGN files (UTF-8, Windows-1252/Latin-1), DuckDB database files, existing profile JSON stores, user documents | PGN saves (atomic, in-place or no-clobber Save As), DuckDB databases and imports, profile stores, logs, exports |
| Lichess | Account profile, own game archives, opening explorer statistics, Syzygy tablebase results, cloud evaluations, FIDE player lookup, OAuth tokens | Authorization request, OAuth token exchange, authenticated and anonymous API requests, account link state |
| Chess.com | Player profile, ratings, monthly game archives | Anonymous API requests with identifiable User-Agent |
| chessdb.cn | Cloud position evaluations | Position queries |
| FIDE | Player search and rating data (via Lichess API) | Player queries; clicking a profile opens its `ratings.fide.com` page in the browser |
| encroissant.org catalogs | Engine, database and puzzle catalog listings and downloads | Catalog requests; downloads only on explicit user action |
| GitHub Releases | Public release lists for the configured release repository | Update-check requests; opening the release page in the browser |
| raw.githubusercontent.com | Optional ChessQ board-recognition model at a pinned upstream commit (can later move to a Tempozug release asset) | Download request only after explicit user click and enabled network access; size/SHA-256 verified into the profile `models/` folder |
| OS keychain | Stored OAuth access tokens for linked accounts | Token reads/writes/deletes under service `org.encroissant.accounts` |
| OS shell | File-open events (`.pgn`), URL-scheme launches, CLI arguments, menu/action events | Deep-link registration, `.pgn` file association, native menus, single-instance forwarding |
| Existing En Croissant Tauri profile | Preferences, tabs, engines, decks and directories read during explicit import (read-only; directory stat on first launch) | None; the Tauri profile is never written |
| Licensors of bundled assets | Piece sets, icons, fonts, sounds; optional ChessQ model (outside the running system) | Attribution in the About dialog, repository notices and the model-download dialog; notices written beside downloaded model files |

## Technical Context

```mermaid
flowchart LR
  app["Native GPUI app (ec-gpui) + shared crates"]
  app -- "HTTPS REST (reqwest)" --> web["Lichess, Chess.com, chessdb.cn, encroissant.org, GitHub API, raw.githubusercontent.com"]
  app -- "Optional model download (explicit click)" --> raw["raw.githubusercontent.com"]
  app -- "OAuth 2.0 + PKCE, loopback HTTP callback" --> lichess["Lichess OAuth"]
  app -- "UCI over stdin/stdout pipes" --> engines["Engine child processes"]
  app -- "DuckDB files + aixchess extension" --> db["Database files"]
  app -- "Atomic file writes" --> pgn["PGN files and JSON profile stores"]
  app -- "Keyring API" --> keychain["OS keychain"]
  app -- "Loopback TCP socket + token file" --> self["Running instance"]
  app -- "CLI args, file:// and URL schemes" --> shell["OS shell / browser"]
  app -- "Read-only profile import" --> tauri["Tauri app-data folder"]
```

| Channel / protocol | Implementation | Used for |
|---|---|---|
| HTTPS REST over `reqwest` | [`crates/ec-accounts/src/http.rs`](../../crates/ec-accounts/src/http.rs) with `User-Agent: Tempozug/<version> (https://github.com/martinotten/tempozug)` ([`headers.rs`](../../crates/ec-accounts/src/headers.rs)); HTTP always runs through `run_in_tokio` so it works on any executor (ADR-004) | Lichess API/explorer/tablebase/cloud-eval/FIDE lookup, Chess.com API, chessdb.cn, encroissant.org catalogs, GitHub releases API, optional ChessQ model download from `raw.githubusercontent.com` |
| OAuth 2.0 authorization code + PKCE | [`crates/ec-accounts/src/oauth.rs`](../../crates/ec-accounts/src/oauth.rs): SHA-256 PKCE challenge, CSRF state, loopback callback `http://127.0.0.1:<port>/callback`, scope `preference:read`, client id `app.tempozug.desktop` | Linking a Lichess account |
| OS keychain | `keyring` crate, service name `org.encroissant.accounts` ([`crates/ec-accounts/src/brand.rs`](../../crates/ec-accounts/src/brand.rs)) | Storing Lichess/Chess.com access tokens |
| UCI over stdin/stdout | Child-process pipes; `vampirc-uci` fork; engine processes owned per engine/play session | Engine analysis, game reports, engine play, engine options |
| DuckDB files + `aixchess` extension | [`crates/ec-db/`](../../crates/ec-db); extension loaded into the connection pool (`pool.rs`); databases outside `<profile>/databases` are read-only | Game databases, imports, search, players, tournaments, collections |
| PGN files | Read with `pgn-reader`/`shakmaty`; serialized PGN is re-parsed and compared before writing; atomic temp + fsync + rename save | Open/import/export of games and collections |
| JSON profile stores | [`apps/ec-gpui/src/preferences.rs`](../../apps/ec-gpui/src/preferences.rs), [`save.rs`](../../apps/ec-gpui/src/save.rs), [`session.rs`](../../apps/ec-gpui/src/session.rs); atomic writes, session writes ordered off the main thread (ADR-011) | Preferences, session, window state, engines, databases, puzzles, accounts, directories, migration marker |
| Loopback socket + token file | [`apps/ec-gpui/src/instance.rs`](../../apps/ec-gpui/src/instance.rs): `instance.json` in the profile dir (port + random token, mode 0600) | Single-instance forwarding of arguments and cwd; untrusted requests rejected |
| OS URL schemes and file association | [`apps/ec-gpui/src/launch.rs`](../../apps/ec-gpui/src/launch.rs): preview `encroissant-preview://` (plus legacy `encroissant://`), stable `tempozug://`; `.pgn` association (`application/x-chess-pgn`); plain paths and `file://` URLs | Opening files and `import?url=<http(s) game URL>` deep links from the OS or browser |
| Local profile directory | Per-channel directory under the OS config directory (see [Section 7](07_deployment_view.md)); `EC_GPUI_PROFILE` overrides it | All persistent local state |

### Mapping Input/Output to Channels

| Business input/output | Channel |
|---|---|
| Open/edit/save a PGN game | CLI/`file://`/`.pgn` association or file picker → PGN file; Ctrl/Cmd+S, auto-save or Save As → atomic PGN write |
| Import games into a collection / query databases | File system → `ec-db` → DuckDB file; AIX extension from the packaged resource path |
| Engine analysis, report, play | UCI commands/events over child-process stdin/stdout |
| Link account / download own games | HTTPS OAuth + loopback callback → token in OS keychain; HTTPS REST downloads → PGN/import |
| Opening explorer, tablebase, cloud evaluation, chessdb.cn | HTTPS REST |
| FIDE player lookup | HTTPS REST via Lichess API; profile links open `ratings.fide.com` in the browser |
| Browse/download engines, databases, puzzles | HTTPS REST catalog listing and download, only after explicit user action |
| Check for updates | HTTPS REST to GitHub Releases API; opens the release page, never downloads |
| Optional board-recognition model | HTTPS GET from `raw.githubusercontent.com` only after explicit click with network access enabled; temp file, fsync, size/SHA-256 verification, atomic rename into `<profile>/models/` |
| Restore session, preferences, engines, databases | JSON stores and DuckDB files in the profile directory |
| Single-instance launch of a file or link | Local loopback TCP socket + token file |
| Migration from En Croissant (Tauri) | Local file system read of Tauri app-data folder after explicit import; welcome screen only stats the directory |
| Deep link from browser (`import?url=…`) | OS URL scheme → validated `http(s)` game URL → HTTPS fetch via `ec-accounts` |

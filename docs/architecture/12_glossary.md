# Glossary

Terms are used consistently across requirements, architecture and code. The
glossary is alphabetical; domain terms first, then project-specific terms
mixed alphabetically for lookup.

| Term | Definition |
|---|---|
| AIX extension | The platform-specific DuckDB extension `aixchess.duckdb_extension` that adds chess functions used for database position/Scoutfish search. `ec-db` loads it into the DuckDB pool when present; release builds bundle one per target. When unavailable, position search reports that the extension is missing. |
| Auto-save | Native preference (on by default) that saves a dirty analysis tab with a PGN file or managed database origin in place after a 1 s debounce, and flushes before tab close, game switch and quit. It uses the same atomic, fingerprint-checked path as Ctrl/Cmd+S; failures pause auto-save for that tab and show a non-modal notice. |
| baseline-animate | Performance scenario in `apps/ec-gpui/src/perf.rs`: a minimal animated window without workspace, board or engine. It isolates GPUI's display pacing (for example missed frames at forced 60 Hz) from app work. |
| cargo-packager | Packaging tool (pinned 0.11.8) that reads `apps/ec-gpui/Packager.toml` and builds the native installers: macOS `.app`/`.dmg`, Linux `.deb`/`.AppImage`, Windows NSIS `.exe`. |
| Document (tab) | A `Document` entity owned by the `Workspace` and shown as a tab. It holds a game tree, title, origin (file/database/untitled/Play/etc.), dirty flag, optional save fingerprint and view state. |
| ECO | Encyclopaedia of Chess Openings; standard opening classification codes/names used when identifying openings. |
| Elo | Numeric chess rating (for example Lichess, Chess.com or FIDE) shown on player cards and used for puzzle/player information. |
| Exporter snapshot | Historical versioned JSON file (`format = "encroissant-migration"`, `version = 1`) exported by the Tauri/React app for its old data-export flow. Native import/export of this snapshot was removed by decision 2026-12-21 ([ADR-014](09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant)); `ec-migration` no longer exists. |
| FEN | Forsyth-Edwards Notation: a single string describing a chess position (piece placement, side to move, castling, en passant, clocks). Used for setup, search, tablebase and engine requests. |
| FSRS | Free Spaced Repetition Scheduler, the spaced-repetition algorithm used for puzzle and repertoire practice scheduling. Practice fixtures are checked against the committed `ts-fsrs` output. |
| Generation | Monotonically increasing counter attached to asynchronous work and UI state (analysis, tablebase, cloud, database lists, engine jobs, Play events, session snapshots). A result is applied only if its generation still matches the current state; otherwise it is dropped as stale. |
| GPUI | The Rust UI framework used by the native app (`apps/ec-gpui`, `gpui` and `gpui_platform` pinned to `=0.3.0`). It renders without a web view; the GPUI foreground thread owns UI state. |
| multi-PV | UCI capability to report multiple principal variations (lines) for a position; the Analysis panel can request and display several engine lines. |
| NAG | Numeric Annotation Glyph, a PGN `$n` annotation such as `!`, `?`, `!!`, `??`. Stored as numeric `nags` on tree nodes and mapped to glyphs/annotations in the UI and reports. |
| No-clobber Save As | Explicit Save As (Ctrl/Cmd+Shift+S) that writes a temporary file and atomically publishes it only if the destination does not already exist (`persist_noclobber`); it never overwrites an existing file or symlink. |
| Opening explorer | Lookup of moves and statistics for a position from an opening database or online explorer (for example Lichess explorer or Masters database), subject to the network switch. |
| Parity checklist | [`docs/gpui/parity-checklist.md`](../gpui/parity-checklist.md): the master audit of Tauri workflows, native implementation evidence, remaining functional gaps, installed-build gates and CI limits. |
| Perf gate | Performance acceptance rule for the drag-under-analysis scenario: a run passes if raw p95 frame time ≤ 16.7 ms, or if it has 0 missed frames and paced p95 ≤ display refresh interval + 0.5 ms; a display configuration passes when all of its at least 10 runs pass. |
| PGN | Portable Game Notation: the text format for chess games (tag pairs, SAN moves, comments, NAGs, variations). The shared `ec-domain` tree parses and exports PGN; native saving keeps unrelated bytes intact. |
| Premove | A planned move entered during the opponent's turn in live engine play, executed automatically if it is still legal when the turn arrives. |
| Preview channel | Default build channel (`EC_GPUI_CHANNEL=preview`): identity `En Croissant Preview` / `org.encroissant.preview`, scheme `encroissant-preview://` (plus legacy `encroissant://`), profile `ec-gpui-preview`, tag prefix `gpui-v*`, repo `martinotten/en-croissant`. |
| Profile | Per-channel directory holding persistent stores (`preferences.json`, `tabs.json`, `window.json`, `engines.json`, `databases.json`, `puzzles.json`, `accounts.json`, `directories.json`, `practice/`, …). Located in the OS config directory and overridable with `EC_GPUI_PROFILE`; preview uses `ec-gpui-preview`, stable uses `tempozug`. |
| Profile migration | One-time first-launch copy of the known preview stores into a missing/empty stable `tempozug` profile: staged, fsynced, verified (JSON parse + size/hash), atomically renamed and recorded in `profile_migration.json`; preview stays untouched. En Croissant (Tauri) import is not part of it and was removed by ADR-014. |
| Repertoire | A user's opening repertoire: a PGN (plus `.info` sidecar) opened in Practice, backed by `ec-practice` decks and spaced-repetition settings. |
| SAN | Standard Algebraic Notation, for example `Nf3`, `exd5`, `O-O`. The domain converts SAN to legal moves and can display notation as symbols, letters or extended LAN. |
| Stable channel | Build channel `EC_GPUI_CHANNEL=stable` (product **Tempozug**): bundle id `app.tempozug.desktop`, scheme `tempozug://`, profile `tempozug`, package `tempozug`, tag prefix `tempozug-v*`, repo `martinotten/tempozug`. Packaging is manual-only until the gates are green. |
| Tablebase | Endgame tablebase lookup returning exact game-theoretic results/distance-to-zero for a position (for example via Lichess tablebase API). Requests are debounced and respect the network switch. |
| Tauri | The Rust desktop framework (Tauri 2.12) wrapping the React/TypeScript web UI in `src/` and `src-tauri/`. It is the current shipping release app, the behaviour reference and fallback until the native app passes the gates; its profile is never read or modified by the native app (ADR-014). |
| Tempozug | The stable channel's product name (decided 2026-12-20), a German chess term for a waiting/tempo move. Used for the stable identity, profile, package, documents folder and release tags. |
| UCI | Universal Chess Interface: the text protocol used to launch engines, set options (including MultiPV, Hash, threads), start/stop search and stream evaluations. Implemented in `ec-services` and `ec-game`. |
| Workspace | The single root GPUI entity in `apps/ec-gpui/src/main.rs` that owns preferences, tabs/documents, pages, analysis, play, puzzles, databases, accounts, catalog, updates, sound and launch inbox on the foreground thread. |

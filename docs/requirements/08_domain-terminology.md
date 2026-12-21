# Domain Terminology

Chess and product vocabulary used in the backlog, quality requirements and
architecture. Technical/build terms are defined in the
[architecture glossary](../architecture/12_glossary.md).

| Term | Definition |
|------|------------|
| **Annotation** | A move or position judgement attached to the game tree: a NAG glyph (for example brilliant, mistake, blunder) and/or a text comment. Annotation keys 1–6 toggle the React glyph semantics (NAGs 3/1/5/6/2/4); reports add evaluation comments and NAGs. |
| **Arrow** | A coloured arrow drawn on the board (right-drag; default green, Shift red, Alt blue, Ctrl/Cmd yellow), stored in a PGN comment as `[%cal]`. Repeating the gesture removes it. |
| **Centipawn evaluation** | An engine score in hundredths of a pawn, shown in evaluation bars, move lists, arrows and the game report. Engine output is stored in PGN comments as `[%eval ...]`; WDL triples are kept in memory for reports and are not written to React-compatible PGN. |
| **Collection** | A named subset of games inside a game database that can be selected, exported to PGN, copied or deleted independently of the whole database. |
| **ECO** | Encyclopaedia of Chess Openings classification code used for opening metadata and lookup (by FEN or name, with autocomplete in Info/Setup). |
| **Elo** | Numerical chess rating. Shown for players in game info, account cards, player profiles and engine catalog entries, and persisted in PGN headers. |
| **Engine** | A saved chess engine the user can select for analysis, play or reports: a local UCI executable or a remote option (Lichess Cloud, ChessDB). Engines are never started or downloaded without explicit user action. |
| **Exporter snapshot** | The versioned, allowlisted JSON file written by En Croissant (Tauri) under Settings → Privacy → Data export. It contains preferences, keybinds, recent files, custom directories and an optional snapshot of open tabs/unsaved trees, excludes access tokens, and is one of the inputs the native import wizard accepts read-only. |
| **FEN** | Forsyth–Edwards Notation string describing a complete chess position. Used for clipboard position setup, starting positions, FEN autocomplete, board-image exports and database position filters. |
| **FIDE ID** | Identifier of a player in FIDE rating lists, used to look up the player's FIDE profile and rating (via the Lichess FIDE API) in a player profile card; the official `ratings.fide.com` profile page can be opened in the browser. |
| **FSRS** | Free Spaced Repetition Scheduler: the scheduling algorithm used for puzzles and repertoire practice with the four grades Again/Hard/Good/Easy. Fixed-time schedules are pinned to `ts-fsrs` fixtures. |
| **Game database** | A DuckDB file holding chess games, players and tournaments with search indexes, created by importing PGN. Position/Scoutfish search uses the packaged AIX extension; databases outside the profile directory are read-only. |
| **Increment** | Seconds added to a player's clock after each move in a time control (for example `15+10`: 15 minutes base, 10 seconds increment). |
| **LAN** | Long Algebraic Notation: move text naming origin and destination squares (for example `e2e4`, `a7a8q`). Accepted by the board's coordinate-move input on analysis and Play tabs. |
| **Mainline** | The primary move sequence of a game or repertoire from the start position to the end, ignoring alternative branches. |
| **Mate score** | An engine evaluation announcing a forced checkmate in a given number of moves (for example `#3`), as opposed to a centipawn evaluation. |
| **Multi-PV** | Multiple principal variations reported by a UCI engine at once (1–5 lines per analysis tab). Shown as the best-moves table, evaluation arrows and chart lines. |
| **NAG** | Numeric Annotation Glyph: standard `$n` marker in PGN for move quality or annotation. The annotation buttons map to NAG values and are stored in the game tree/PGN. |
| **Opening explorer** | The Database panel in the analysis view that looks up move statistics and continuations from the Lichess or Masters opening explorer. Requires network access and user action. |
| **PGN** | Portable Game Notation, the text format for chess games with tag pairs, moves, comments, NAGs and variations. It is the app's primary editable file format; comments stay raw and in-place saves preserve encoding, BOM and line endings. |
| **Practice deck** | A set of repertoire positions/moves scheduled for spaced-repetition training in the Practice panel (Train/Build), persisted in `<profile>/practice/decks.json` and scheduled with FSRS. |
| **Premove** | A move queued during the opponent's or engine's turn on a Play tab and applied when the turn returns, if still legal; stored per side by the live game manager. |
| **Preview / stable channel** | The two build channels selected at compile time by `EC_GPUI_CHANNEL` (default `preview`). Preview is "En Croissant Preview" with profile `ec-gpui-preview` and `gpui-v*` tags; stable is Tempozug with profile `tempozug` and `tempozug-v*` tags. Both come from the same code. |
| **Profile** | The per-channel user data directory holding stores such as `preferences.json`, `tabs.json`, `engines.json`, `databases.json`, `puzzles.json`, `accounts.json` and practice decks (preview `ec-gpui-preview`, stable `tempozug`, override `EC_GPUI_PROFILE`). Writes are atomic. |
| **Profile migration** | The one-time first-launch copy of a preview profile into a missing/empty stable profile: staged in a private directory, fsynced, verified by JSON parse and size/hash, atomically renamed, recorded in `profile_migration.json`; the preview profile is never modified and remains the rollback backup. |
| **Puzzle** | A chess problem from a puzzle database (DuckDB) with position, solution moves, rating and themes, solved on the Puzzles page with hints/solution and FSRS grading; sessions resume after restart. |
| **Repertoire** | An opening-training file stored as PGN with a `.info` sidecar in the document directory. Its move tree is built and practised in the Practice panel with FSRS scheduling. |
| **SAN** | Standard Algebraic Notation for moves (for example `Nf3`, `exd5`, `O-O`), used in standard PGN move text and notation display. |
| **Shape** | A coloured square highlight drawn on the board (right-click), stored in a PGN comment as `[%csl]`. Together with arrows it forms the board marks. |
| **Tab** | One workspace document in the tab bar (analysis board, live Play game, puzzles, new-tab chooser, etc.), owning its tree, origin, dirty flag and view state. The live session is saved to `tabs.json`; restored Play tabs reopen as reviewable analysis snapshots. |
| **Tablebase** | Endgame database lookup (Lichess tablebase API) returning theoretical win/draw/loss and distance information for positions with few pieces. Used on the analysis board when network access is enabled. |
| **Tempozug** | Name of the stable channel (German chess term for a waiting or tempo move), decided 2026-12-20. Its identity is `app.tempozug.desktop`, `tempozug://`, profile `tempozug`, package `tempozug`, repository `martinotten/tempozug` and tag prefix `tempozug-v*`. |
| **Time control** | Clock settings for a game: base time in minutes plus increment in seconds (`1+0` … `15+10` presets or custom values), managed by the live game manager. |
| **UCI** | Universal Chess Interface: the text protocol used to talk to local chess engines (position, go, info, options). Analysis uses multi-PV, cancellation and typed events through the shared service. |
| **Variation** | An alternative branch in the game tree starting from a position. Shown in the move list, navigable with branch shortcuts, and editable (promote, delete subtree, comment on the first move). |

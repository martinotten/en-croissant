# En Croissant · native preview / Tempozug stable

This is a single-window analysis app. Preview builds keep the `En Croissant
Preview` identity and `ec-gpui-preview` profile; the stable channel
(`EC_GPUI_CHANNEL=stable`, default `preview`) is **Tempozug** with its own
identity (`app.tempozug.desktop`, `tempozug://`, profile `tempozug`, package
`tempozug`, release repo `martinotten/tempozug`, tag prefix `tempozug-v*`);
see [packaging docs](../../docs/gpui/packaging.md#when-the-final-stable-name-is-chosen).
Tauri remains the release app until the default-switch gates in
[`docs/gpui/packaging.md`](../../docs/gpui/packaging.md#default-switch) are
green. UTF-8 and legacy Windows-1252/Latin-1 PGNs are supported. Auto-save is on by
default for analysis tabs with a PGN file or database origin: changes are saved
in place after a short debounce and flushed on tab close, game switch and quit;
failures pause auto-save for that tab with a non-modal notice offering Save As…
/ Overwrite. Ctrl/Cmd+S saves the active game **in place** immediately when
the tab has a PGN origin file; untitled tabs prompt Save As. Ctrl/Cmd+Shift+S
is an explicit **Save As** that creates a new file and never overwrites an
existing file or symlink. Recent files, engine paths, board colors, language,
sound collection/volume, PV lines, report settings (engine, go mode/value,
reversed, novelty, variations) and shortcuts are saved in a
separate preview profile (`ec-gpui-preview` in the OS config directory, or
`EC_GPUI_PROFILE`). The live tab session is stored in `<profile>/tabs.json`
and restored on startup. On a first launch with no `preferences.json`, a welcome screen offers language
and theme selection plus **Import from En Croissant (Tauri)** or **Start fresh**;
it only checks whether the default Tauri app-data directory exists (stat only,
no file reads) and pre-fills the import wizard. Settings → **Import from En
Croissant (Tauri)** and Help → **Import from En Croissant…** stay available and
can read an exporter JSON snapshot or a Tauri app-data folder (read-only) and
write selected data into the GPUI profile: preferences (including locale, sound and
shortcuts), recent files, engines, puzzle/database settings, migrated tabs and
practice decks. Imported tabs use the same `tabs.json` store and are restored
on startup. Saved engines are never started automatically. The Tauri profile is
never modified; there is no update feed.

The window follows the Tauri structure: a narrow left sidebar switches between
Home (top), Board, Play, Puzzles, Accounts, Files, Databases, Engines and
Settings (bottom); tabs have per-tab close buttons and a
`+` New Tab button; the board shows player names and Elo, with Analysis,
Annotate, Info, Database and (for repertoire files) Practice panels above an
inline move list and
start/previous/next/end navigation. The per-tab New Tab chooser (`type: new`) uses five cards (Play Chess, Analysis
Board, New Repertoire, Import Game, Puzzles) plus recent files and converts the
tab in place; Home uses the same cards (missing files are pruned and `.pgn` is hidden);
New Repertoire creates a PGN + `.info` sidecar in the document directory and
opens Practice. Files browses the document directory, and Settings uses
section navigation with title/description rows, a search box that filters rows,
and Mantine dark-theme controls; Settings → Data has Open logs, About, Network
access, Board recognition model (installed size or not installed, with
Download/Remove) and Clear saved data (confirmed before removing profile
stores). Window size,
position and maximized state are persisted in `window.json` and clamped to a
visible display on startup.

The default board is the Tauri gray board with the freely licensed Cburnett
piece set; all 25 licensed 2D piece sets (including optional Staunty, CC
BY-NC-SA 4.0) remain available in Settings → Appearance, along with Sage,
Walnut and Blue board palettes, move notation (symbols or letters), last-move
highlight and piece-destination toggles. Tabler outline icons (MIT; see
`assets/icons/LICENSE`), the 25 piece sets with their `assets/pieces/NOTICE-*`
records, and `assets/vision/` notice/licence texts are embedded in the combined
`AssetSource`. See ADR-013 in `docs/architecture/09_architecture_decisions.md`.

## Source layout

- `src/main.rs`: workspace state, actions, keybindings, startup and tests.
- `src/resources.rs`: shared packaged-resource resolver for `sound/` and the
  AIX DuckDB extension (env override → exe-relative packaged layout → macOS
  `Resources` → Linux `/usr/lib/ec-gpui` + `$APPDIR` → legacy AIX paths → repo
  paths for dev builds; unit-tested per OS layout).
- `src/vision_model.rs`, `vision_model_state.rs`, `vision_model_ui.rs`: optional
  ChessQ board-recognition model download (pinned URL/size/SHA-256), temp file
  + fsync + verification + atomic rename, embedded `assets/vision/` notices,
  resolution order `EC_VISION_MODEL` → `<profile>/models/…` → debug-only repo
  path, explicit-consent modal with progress/cancel, and Settings → Data row.
- `src/sound.rs`: one workspace-wide `ec_sound::SoundPlayer`; SAN cue helper
  and settings application; tests inject a recording sink/manual clock.
- `src/launch.rs`: CLI / `file://` / `encroissant-preview://` deep-link parsing
  and the workspace launch inbox (mirrors Tauri's `encroissant://import?url=`
  game import; rejects unsupported hosts/schemes).
- `src/instance.rs`: single-instance forwarding over a loopback socket with a
  random token file in the profile directory (mode 0600/0700 on Unix,
  validated size/arg/cwd limits, base64 argv/cwd, no shell execution).
- `src/migration.rs`: GPUI `ProfileWriter` mapping `ec-migration` plans onto
  real profile stores and the Settings import wizard UI (path field, native
  file/folder pickers, preview counts/expandable lists, Apply, Retry skipped).
- `src/session.rs`: live session persistence (`<profile>/tabs.json`, debounced
  on changes and on quit, atomic writes) and startup restore, including
  corrupt-file backup and missing-origin handling.
- `src/save.rs`: round-trip-verified PGN serialization, no-clobber Save As and
  atomic in-place save with canonical-path, permission, multi-game byte-range
  and external-change conflict safety helpers.
- `src/theme.rs`: Mantine dark-theme design tokens, board palettes and piece sets.
  All colors live here.
- `src/ui.rs`: shared controls (buttons, icon buttons with tooltips, cards,
  setting rows, switches, segmented controls).
- `src/catalog.rs`: shared download-catalog state and UI helpers for the
  Puzzles, Databases and Engines Add dialogs (`ec_accounts::CatalogClient`
  fetch/install, progress phases, cancel, byte/count formatting, Retry error
  alerts). Tests inject a mock `HttpClient`; debug builds honor
  `EC_GPUI_CATALOG_MOCK=<dir>` with `puzzle_databases.json`, `databases.json`
  and `engines.json` for offline visual captures.
- `src/shell.rs`: sidebar, tab bar, status line and root layout.
- `src/files.rs`: document-directory resolution (`directories.json` key
  `document-dir`), recursive PGN scanning, `.info` metadata sidecars, sorting,
  type filtering/search and no-clobber create/rename/duplicate/delete helpers.
- `src/pages/`: one module per page (`board.rs`, `new_tab.rs`, `play.rs`, `puzzles.rs`,
  `accounts.rs`, `engines.rs`, `databases.rs`, `files.rs`, `home.rs`,
  `practice.rs`, `settings.rs`).
  Setup remains in `setup.rs`; the Generate report dialog, background report
  job and Analysis → Report panel live in `review.rs`/`report.rs`.
- `src/pages/files.rs`: Files page UI, row selection/keyboard navigation,
  create/edit/duplicate/delete dialogs with confirmation and the selected
  file's game list/move preview.
- `src/pages/practice.rs`: practice side-panel tab (Train/Build) with
  `ec-practice` decks, FSRS grading, board move interception, timers, reset
  and positions/logs modals, settings and `practice/decks.json` persistence.
- `src/board.rs`: combined asset source (pieces and icons) and board helpers.
- `pages/play.rs`: Play tab (`PlayTab`) and shared `PlayService` Tokio runtime
  + `ec-game::GameManager`; setup form, clocks, live board and analysis handoff.
- `pages/puzzles.rs`: DuckDB puzzle databases through `ec-puzzles`, solving
  flow, persisted puzzle settings/session, puzzle board and the Add Database
  catalog/file dialogs.
- `pages/databases.rs`: DuckDB chess databases through `ec-db`, the Databases
  list/view pages, collection export, the analysis-board Database panel and the
  Add Database Web catalog/Import/Open dialog.
- `pages/engines.rs`: engine library and profile persistence (`engines.json`),
  Add Engine Download catalog and local binary tabs, UCI handshake, option
  widgets (spin/check/combo/string/button), MultiPV, JSON view,
  duplicate/reset/delete confirmation and analysis/Play engine choosers.
- `pages/accounts.rs`: Lichess/Chess.com accounts through `ec-accounts`,
  OAuth/token/keyring sign-in, ratings/activity panels, incremental downloads
  into per-account DuckDB databases, sign-out and Home "Import Game" URLs.

### Adding a page

1. Create `src/pages/<name>.rs` with `impl Workspace { pub(crate) fn <name>_page(&self, cx: &mut Context<Self>) -> ... }`
   composed from `crate::ui` controls and `crate::theme` tokens.
2. Add `pub mod <name>;` to `src/pages/mod.rs`.
3. Add a `Page::<Name>` variant in `src/main.rs` (and any status hint in
   `shell.rs` if needed).
4. Add one sidebar entry in `src/shell.rs` (`sidebar_item`). Copy the Tabler
   outline SVG to `assets/icons/` and add it to `ICONS` in `src/board.rs`.
5. Add one `Page::<Name>` match arm in the `Render for Workspace` content match
   in `src/shell.rs`.

Existing page modules do not need to change.

## Run

With stable Rust and the [GPUI platform dependencies](https://gpui.rs/docs/installation/),
run from the repository root:

```sh
cargo run --locked --release --manifest-path apps/ec-gpui/Cargo.toml -- path/to/game.pgn
```

Or unpack the matching unsigned CI archive and launch `preview/ec-gpui`
(`ec-gpui.exe` on Windows). The file argument is optional; plain paths,
`file://` URLs (Linux `%U` desktop launches), `--` and
`encroissant-preview://import?url=…` deep links are parsed. A second launch
forwards its arguments to the running instance and exits. On Linux, GPUI uses
Wayland if `WAYLAND_DISPLAY` is set; unset it to test X11. The file picker
requires a desktop portal with a file chooser backend.

Resources resolve through `resources.rs` for packaged `sound/` and the AIX
extension: `EC_SOUND_DIR` and `EC_AIX_EXTENSION` override; packaged locations
are beside the executable (Windows/dev), `Contents/Resources` (macOS `.app`),
`/usr/lib/ec-gpui` (Linux deb/AppImage, plus `$APPDIR`), legacy AIX paths
`/usr/lib/en-croissant` and `/usr/libexec/en-croissant`, then repo paths for
development builds. The optional ChessQ model resolves separately
(`vision_model.rs`): `EC_VISION_MODEL` → `<profile>/models/chessq-lite-v4.safetensors`
→ repository dev copy in debug builds only (never in release).

- Open (Ctrl/Cmd+O) and collection rows open games in tabs; PGN files can also
  be dragged onto the window. Ctrl/Cmd+T (and Ctrl/Cmd+N) opens a New Tab chooser
  (also the `+` button, File → New Tab, last-tab close and first start). Opening a
  file or URL replaces an active untouched New Tab in place.
  Ctrl+Tab and Ctrl+Shift+Tab cycle tabs, Alt/Ctrl+1..9 select tabs, and
  Cmd/Ctrl+Shift+B / T toggle the sidebar and tab bar. Tabs can be renamed
  inline with F2 or double-click, duplicated, closed with middle-click, or
  reordered by dragging or with ‹ and ›. The tab's × (or Ctrl/Cmd+W) asks to
  Cancel / Close Without Saving / Save and Close when dirty; with auto-save on,
  a dirty file-backed or database-origin tab is saved first and closes without
  prompting (a failed auto-save keeps it open with the notice). A dot marks
  unsaved edits.
- **Save rule:** Ctrl/Cmd+S or auto-save (when enabled) overwrite the opened
  file in place, safely; Save As is no-clobber; nothing else overwrites existing
  files.
- Ctrl/Cmd+S (**Save**) writes back into the file the tab was opened from
  (Tauri semantics). Auto-save (Settings → Board → **Auto Save**, on by default)
  mirrors React's `BoardAnalysis`: a dirty analysis tab with a PGN file or
  managed database origin is saved after a ~1 s debounce, coalescing rapid
  edits, and flushed before tab close, game switch and quit. Untitled tabs and
  Play/puzzle tabs are never auto-saved; repertoire/practice `.pgn` tabs follow
  the file rule. If auto-save fails because the file changed on disk, is
  read-only or cannot represent the text encoding, nothing is written: that
  tab's auto-save pauses, it stays dirty, and a single non-modal notice offers
  **Save As…** (plus **Overwrite** only for an external change, on explicit
  click). No conflict dialog opens unprompted. File and database save I/O runs
  on the background executor so large files do not block the UI; a newer edit
  during a save stays dirty and is saved by the next pass, and close/quit
  flushes show a **Saving…** status while the background write completes. The
  write is atomic (temporary file in the same directory,
  fsync, rename over), preserves the file's permissions, is verified by a
  semantic round-trip before writing, and resolves the canonical path once at
  open so symlink target swaps cannot redirect a save. In a multi-game PGN only
  game N's byte range is replaced; every other byte is kept byte-for-byte
  (including comments, awkward whitespace, mixed and CRLF line endings, and a
  leading UTF-8 BOM). The replaced game uses the file's dominant line ending
  (LF/CRLF/CR) and keeps the surrounding trailing newline/blank-line separator.
  Legacy non-UTF-8 files are read as Windows-1252/Latin-1; the new game is
  re-encoded in that encoding when every character is representable, and a
  save that would need an unrepresentable character is refused with
  **Unsupported text encoding** offering Save As (which writes UTF-8) so mixed
  or corrupted files are never written. Repertoire
  `.pgn` files and other PGN tabs save in place the same way. If the file's
  mtime, length or content hash changed since open/last save, nothing is written
  and **The file changed on disk** offers Overwrite / Save As… / Cancel.
  Read-only files are refused with a message that offers Save As. Tabs without
  a PGN file (untitled tabs and imported board SVGs) prompt for a new file.
  Database-origin tabs route Ctrl/Cmd+S and auto-save through `write_db_game`,
  the same **Save to database** path as the toolbar button. Ctrl/Cmd+Shift+S is an explicit
  **Save As…** action (also a toolbar button) that always prompts and creates a
  new file without clobbering existing files or symlinks; its export contains
  only the active game. Save-and-Close (from the dirty-close dialog) uses the
  same in-place save when the tab has a file. On success the dirty flag clears,
  the tab title reflects the new origin and errors appear in the status area.
  Opening a PGN tab uses the game players/event as its title, and switching
  games in the Info panel or with PageUp/PageDown updates the active tab in
  place (dirty tabs ask before discarding).
- **Session restore**: the live workspace is written atomically to
  `<profile>/tabs.json` (the version-1 format the migration importer also
  reads/writes, extended compatibly with per-tab `flipped` and top-level
  `panel`). It is debounced (~300 ms) after tab/document changes and flushed on
  quit. Each analysis/repertoire tab stores its tree (including unsaved edits),
  dirty flag, title, origin PGN path + game index, board orientation and current
  position; the active tab and the side-panel tab are restored too. If a
  restored tab's origin file is missing, the tree is kept and the tab is marked
  unsaved. Tabs also persist their file save fingerprint (length, mtime and
  content hash) so an externally modified origin file still triggers the
  **The file changed on disk** conflict dialog after a restart instead of
  silently overwriting it; older `tabs.json` files without a fingerprint treat
  dirty tabs as an unknown baseline (conflict on first save) and clean tabs take
  a fresh baseline and reload the tree from the file if it differs. Play tabs
  are stored as analysis snapshots of the current moves and
  reopen as analysis tabs; live game clocks, engines and connections do not
  resume (a Play setup tab with no moves is not saved). A corrupt or
  unsupported `tabs.json` is moved to `tabs.json.corrupt-<timestamp>` (never
  deleted), the problem is reported in the status area, and the app starts with
  a blank analysis tab.
- The New Tab chooser shows Play Chess (play setup), Analysis Board, New
  Repertoire, Import Game and Puzzles cards plus Recent Files; cards convert the
  tab in place. The Home sidebar page shows the same cards and recent files.
  FEN copies the current position. SVG exports the current board colors and orientation.
  Open can recover the position and orientation from the embedded FEN in these
  SVGs. PNG, JPEG, WebP and BMP board images are recognized with the optional
  ChessQ model and open in Setup for review. The model is not shipped in GPUI
  installers: on first use a modal explains the 63 MB size, PolyForm
  Noncommercial 1.0.0 licence, notice and source, and only Download requests it
  from the pinned URL (respecting Settings → Data → Network access). After a
  verified download (size + SHA-256) recognition continues automatically; the
  model resolves as `EC_VISION_MODEL` → `<profile>/models/chessq-lite-v4.safetensors`
  → repository copy in debug builds only. Settings → Data shows status and
  Download/Remove; notices live in `assets/vision/` and beside the installed
  model.
- Setup (Ctrl/Cmd+Shift+E) starts from the active position. Pick a piece or
  Erase, click squares and set turn and castling rights. Apply position opens
  a separate tab. Painting pieces resets en passant and move counters.
- Split (Ctrl/Cmd+Shift+L) shows the previous tab alongside the active one.
  With only one tab, it creates an independent copy. Use the small arrows under
  the comparison board to navigate it or click that board to swap sides.
  Join hides the second board. Settings offers board colors, English/German/French and shortcut editing.
- Click a move or use Left/Right (or Up/Down for branch start/end, C/X for
  sibling branches, Shift+Left/Right for branching points, Shift+Up/Down for
  game start/end) to navigate. Click two squares or drag to play. Choose a
  piece when promoting. Use Flip or F. Keys 1-6 toggle annotations, A/B/D/I
  (and P for repertoire files) switch side-panel tabs, Z toggles the eval bar,
  Ctrl+B blurs the notation, Ctrl+L clears shapes, Ctrl+K copies the PGN, F12
  opens the Generate report dialog in Analysis → Report, PageUp/PageDown switch
  games in a multi-game PGN, and
  Ctrl/Cmd+A toggles analysis engines. All bindings are configurable in
  Settings → Keybinds and are suppressed while a text field or comment editor
  is focused. Type a coordinate move such as `e2e4` or `a7a8q` and press Enter
  (printable shortcuts defer while a coordinate is being typed). Esc cancels
  input. Tab switches between the board and the single-line comment field.
- Drag the divider to adjust the board. Toggle glyphs, promote the nearest
  variation or delete a subtree. Ctrl/Cmd+Z undoes an edit; add Shift to redo.
  Each tab retains up to 64 edit snapshots. Comments show raw PGN markup.
  A promoted variation's introductory notes become comments on its first move.
- Right-click a square to highlight it, or drag with the right button to draw
  an arrow. Repeat to remove. The default color is green; hold Shift for red,
  Alt for blue or Ctrl/Cmd for yellow. These marks use PGN `[%csl]` and `[%cal]`.
- **Engine…** executes a program with your account's privileges. Select only
  a trusted local UCI executable. Settings lets you reuse an engine and select
  1–5 PV lines per tab. Only the active tab runs analysis.
- Report (F12 / Ctrl/Cmd+Shift+R or **Generate report** in Analysis → Report)
  opens the React-style report dialog: engine select from the saved Engines
  library (default: saved report engine, else the first engine; an empty state
  links to Engines), Depth/Time/Nodes go mode and value (React defaults: Time
  500), and reversed / annotate novelties / show variations checkboxes (all on
  by default). Novelty annotation uses the reference database from Databases
  and is disabled with an explanation when none is selected. Settings persist
  in `preferences.json`. Generating runs `ec_services::game_analysis::analyze_game`
  off the UI thread with the engine's saved UCI options, shows progress
  (`n of m positions`) with Cancel, and allows one report per tab (closing the
  tab cancels it). Success applies `Tree::apply_analysis` as one undoable edit
  and marks the tab dirty for Ctrl/Cmd+S; errors show a translated message and
  leave the tree unchanged. The report summary shows White/Black accuracy and
  ACPL, basic annotation counts (click to jump to that annotation), and the
  eval graph read from the new `[%eval ...]` comments; click a plot column to
  navigate.
- Play Chess opens a play tab from the Home card or the Play sidebar entry. Setup
  configures human/engine players, sides, time-control presets (`1+0` … `15+10`)
  or custom minutes/increment, a starting FEN, optional `.pgn`/`.epd`/`.bin`/
  `.zip` opening book, engine library selection and engine go mode (time,
  depth or nodes). In a live game the clocks, move list and board are driven by
  `ec-game::GameManager`; clicks/drags send moves to the manager (never local
  legality), coordinate moves can be typed (`e2e4`, `a7a8q` + Enter), premoves
  queue for the human side while an engine thinks, and takeback, resign,
  draw offer/accept/decline, abort and engine logs are available. Game over
  shows the result and reason in a dialog; **Analyze** opens the game in a new
  analysis tab. Events are tagged by game id/generation and stale or foreign
  events are ignored. Closing a play tab or quitting waits for `abort_game`, so
  engine processes are reaped. Moves from both sides play the configured
  sound collection (captures and checks included), and the result/reason is
  shown at game over. See Settings → Sound below.
- Engines (sidebar **Engines**, `cpu` icon, also linked from Settings → Engine)
  lists saved local engines as cards with search, ELO and version. **+** opens
  Add Engine with **Download** and **Local** tabs. Download fetches
  `GET https://www.encroissant.org/engines?os=<os>&bmi2=<bool>` (Tauri OS names
  and x86 BMI2 detection) when the dialog opens, shows cards (name, version,
  ELO, download size) with Install / Downloading n% / Extracting / Installed
  and Cancel, and retry on fetch errors. Archives (`.zip`, `.tar`, `.tar.gz`)
  are unpacked and plain files renamed from a temporary file in the profile's
  `engines/` directory without overwriting existing files; the saved binary at
  `engines/<catalog path>` is made executable (0755 on Unix), its `uci`
  handshake runs automatically and the resulting `EngineProfile` (catalog
  name/version/ELO/image plus detected options/required settings) is persisted
  and selected. The Local tab keeps the trusted executable picker, runs its
  `uci` handshake once to autodetect name/author/options, then Add. Saved
  profiles live in `engines.json` in the GPUI profile (migrating the old
  `preferences.json` path list on first load) and are never started
  automatically on restart; **Detect options** explicitly re-runs the
  handshake. Editing name/version/ELO/options persists immediately: spin and
  string options have fields (with −/+ steppers and Syzygy/file pickers),
  combo options are selectable chips, checks use switches (`UCI_Chess960` is
  fixed) and button options invoke one-shot `setoption` commands. MultiPV is
  a 1–5 segmented control. Reset restores required defaults, Duplicate makes a
  copy, Edit JSON shows/copies the profile JSON and Remove asks for
  confirmation. The analysis panel, Play setup and Generate report engine pickers use
  this same saved-engine list; picking an engine from the toolbar/Play chooser
  adds it to the library after the same handshake. Settings → Engine keeps
  PV-line defaults and links to the Engines page.
- **Files** (sidebar **Files**, `files` icon): browses the document directory
  resolved from `<profile>/directories.json` (`document-dir`, written by
  migration) or the default `Documents/EnCroissant` (fallback
  `~/EnCroissant`). The scan is recursive and sort directories before files
  alphabetically; PGNs carry optional `.info` sidecars in the Tauri format
  (`{"type":"game|repertoire|tournament|puzzle|other","tags":[]}`) and game
  counts. Search, type filter chips, arrow-key selection, Enter to open in a
  new analysis tab, Delete to request confirmation and type-to-search are
  supported. Create file/folder, edit (rename + type), duplicate to the first
  free `<name> copy[ N]` name and delete are all no-clobber: existing PGN or
  `.info` files and symlinks are never overwritten, rename collisions are
  refused, and delete asks for confirmation and permanently removes the PGN
  with its `.info` sidecar (or a folder tree). **Open folder** launches the
  system file manager and **Change folder…** persists a new `document-dir`
  in `directories.json`. The selected file panel shows metadata type, game
  list and a move preview; repertoire files with a saved deck show a due
  badge.
- **Practice (repertoire training)**: the analysis board shows a **Practice**
  tab for repertoire files (`.info` type `repertoire` or a saved deck). It
  uses `crates/ec-practice` to build/sync a deck from the tab's repertoire
  tree (orientation/start from PGN tags), shows progress/ practiced/due/unseen
  counts and session stats, and trains on the board: the board asks for the
  repertoire move, correct moves play through the app-wide sound player and
  enter the quality-rating phase (Again/Hard/Good/Easy with FSRS intervals or
  keys 1–4, auto-difficulty in `practice/settings.json`), incorrect moves
  reschedule `Again`, are not added to the tree, show the answer and advance
  with Next/Space. Full-repertoire mode walks every card; Reset confirms and
  rebuilds the deck; Show all positions and Show logs modals jump to
  positions. Decks persist as compact `ec-practice` JSON in
  `<profile>/practice/decks.json` under `deck-<file>-<game>` (format-compatible
  with migration imports) and settings (`coverage_min_games`,
  `auto_difficulty`) in `<profile>/practice/settings.json`. Imported tab
  origins keep their file path/game number so migrated decks load onto the
  reopened tab. The Build tab shows tree stats, side/start information,
  current-position moves, reference-database status and the practice settings
  controls (full reference-database coverage/gap computation is not yet
  ported).

- Accounts (sidebar **Accounts**, `user` icon) manages Lichess and Chess.com
  accounts. Add Account groups accounts by optional player alias, takes a
  Chess.com username, a public Lichess username, a personal Lichess access
  token, or Lichess "Login with browser" OAuth (`start_lichess_auth` /
  `complete_lichess_auth`, opening the system browser via `open` /
  `xdg-open` / `cmd /c start`). Tokens are stored only in
  `KeyringCredentialStore`; if the OS credential store is unavailable the
  page shows an error and never falls back to plaintext. `accounts.json` in
  the GPUI profile stores token-free sessions (`LichessSession::access_token`
  is skipped by serde). Account cards show Lichess perfs or Chess.com stats
  with progress deltas, an authenticated badge, downloaded/total games,
  progress bar, last update and refresh/download/sign-out actions. Download
  games is incremental (the latest game date is read from the account
  database and passed as `timestamp_ms`), shows live progress and can be
  cancelled; the downloaded PGN is imported with `DbService::convert_pgn`
  into `<username>_lichess.duckdb` / `<username>_chesscom.duckdb` in the
  GPUI profile's `databases/` directory (title `<username> Lichess` or
  `<username> Chess.com`) followed by `delete_empty_games`. The right panel
  summarizes the selected player's downloaded games with Overview (results,
  activity chart) and Ratings (time-control filter, latest/highest/change,
  rating history) tabs. Sign out deletes the credential from the store and
  removes the account. Home → **Import Game** opens a dialog with "Open PGN
  file…" and "Game URL" import via `get_game_from_url` (Lichess/Chess.com),
  which parses the returned PGN into a new tab.
- Puzzles loads existing Lichess-style DuckDB puzzle files read-only through
  `ec-puzzles`. **Add database…** opens the React-style catalog dialog
  (`GET https://www.encroissant.org/puzzle_databases`), with cards showing
  title, description, size and puzzle count, Install / Downloading n% /
  Extracting / Installed, Cancel during download, retry/offline errors
  ("Couldn't load the list of downloads"). Installs download to a temporary
  file in `<profile>/puzzles/` and rename to `<title>.duckdb` without
  overwriting existing files (existing targets show Installed), then refresh
  the database list and select the new database. **Add from file…** remains
  the secondary file-picker action (or place `.duckdb`/`.db3` files in the
  profile's `puzzles/` directory); select one, filter by rating
  range and theme, and solve with the opponent's first move auto-played.
  Correct/incorrect feedback, progressive hints (square, arrow, off), view
  solution, replay, new puzzle, history, stats, analyze and clear session are
  available. Delete database asks for confirmation. Settings (database list,
  selection, rating range, theme, progressive, hide rating, jump to next,
  track time) are saved to `puzzles.json` in the preview profile, and the
  resumable queue/results to `puzzle-session.json` using `ec_puzzles::PuzzleSession`;
  both reload on restart. FSRS is only used by the Tauri practice/repertoire
  trainer, not by the puzzle screen, so puzzle solving does not force an FSRS
  schedule.

- **Menu / shell extras**: the native app menu is not rendered by gpui 0.3 on
  Linux or Windows (only macOS `set_menus` is implemented upstream); the same
  actions are reachable from the sidebar, toolbar, hotkeys and Settings → Data.
  About shows the GPUI/OS version, `Based on {name} by {author}` attribution
  and website; Open logs writes and opens `<profile>/logs/ec-gpui.log`. There
  is no in-app update download/install feed: Help → Check for updates opens
  the newest `gpui-v*` preview or `tempozug-v*` stable release page.
- **Sound**: Settings → **Sound** selects one of `ec_sound::collections()`
  (Futuristic, Lisp, NES, Piano, Robot, SFX, Standard, WoodLand) and a volume
  slider (0–100%, marks at 20/50/80, mouse and arrow/Home/End keys) with
  preview playback. Both persist in `preferences.json` (`sound_collection`,
  `sound_volume`). Move sounds play on analysis-board moves and forward
  navigation (matching React `makeMove`/`goToNextNode`), Play moves for both
  sides, and puzzle solve/reply/replay; one workspace player owns the throttle
  and decode cache.
- **Import from En Croissant (Tauri)**: Settings → Import lets you enter a
  path or pick an exporter JSON snapshot or old Tauri app-data folder. It
  previews resolved counts (imported/skipped/unsupported), summary values and
  expandable item lists with reasons. **Apply import** writes atomically to the
  GPUI profile: `preferences.json` (locale/theme/board/sound/shortcuts/recent/
  engine paths), `engines.json`, `puzzles.json`, `databases.json`, `tabs.json`
  (tabs with trees reopen as analysis tabs; missing-tree tabs are skipped and
  reported), `practice/settings.json` and `practice/decks.json` (canonical
  `deck-<file>-<game>` keys → exact `ec-practice` storage JSON strings), plus
  `directories.json` for custom directory paths. The wizard shows the final
  report and offers **Retry skipped** (re-reads the same source and reapplies)
  when items were skipped; the Tauri profile is only read.

## Verify

```sh
cargo test --manifest-path crates/ec-domain/Cargo.toml
cargo test --manifest-path crates/ec-services/Cargo.toml
cargo test --locked --manifest-path apps/ec-gpui/Cargo.toml
EC_UCI_ENGINE=/path/to/stockfish cargo test --locked --manifest-path apps/ec-gpui/Cargo.toml --test local_engine -- --ignored --nocapture
```

The GPUI tests cover Play with `ManualClock` and scripted engines (timed move,
takeback, timeout/game over dialog, premove while an engine thinks, and closing
a tab during engine thinking reaps engine and helper processes), Puzzles
with a temporary DuckDB database built in the test (rating/theme filter,
correct/incorrect solving, hint, solution, delete confirmation, and session
resume from a fresh workspace after restart), Engines (scripted UCI handshake,
option editing, JSON view, persistence reload without starting the engine and
delete confirmation), Accounts (mocked `HttpClient` + `InMemoryCredentialStore`:
Chess.com account add, incremental download into a temporary profile DuckDB
database, cancel, Lichess token sign-in/redaction/sign-out token removal,
Home import-from-URL and deep-link URL import), Files (no-clobber create and
duplicate, rename collision refusal with sidecar updates, delete confirmation,
filter/search/sort, keyboard Enter opens a tab and `directories.json`
document-directory persistence), Practice (deck build from a repertoire,
correct/incorrect grading with FSRS scheduling, persistence and reset, plus
imported `practice/decks.json`/settings loading), resource candidate order per
OS layout, launch CLI/file URL/deep-link parsing, single-instance forwarding
in-process, sound cues (analysis forward/moves, Play both sides, puzzles,
settings collection/volume preview), Reports (dialog defaults and engine
selection, no-engines empty state, background generation writing `[%eval]`
comments and `??` NAGs with dirty tab and summary, cancel leaving the tree
unchanged, translated engine failure without partial tree changes, persisted
report settings and engine defaults), and migration fixtures applied into a
temporary GPUI profile and reloaded into a workspace (preferences, sound,
recent files, engines, tabs, puzzles/databases settings and practice decks).

The Databases sidebar entry opens the native databases workspace. **Add
database…** opens a dialog with **Web** (default), **Import PGN** and **Open
database** tabs. The Web tab fetches `GET https://www.encroissant.org/databases`
when opened and shows catalog cards (title, description, size, games and
players) with Install / Downloading n% / Extracting / Installed, Cancel during
download, and retry/offline errors; installs stream to a temporary file in
`<profile>/databases/`, rename to `<title>.duckdb` without overwriting existing
files, then refresh and select the new database. New DuckDB
databases are always created in the GPUI preview profile's `databases/`
directory (never in the Tauri profile): import `.pgn`/`.pgn.zst`/`.pgn.bz2`
files as a titled database with progress and Cancel, or open an existing
`.duckdb`/`.db3` file explicitly. Opened paths and the reference database are
remembered in the profile's `databases.json`. Files outside the GPUI profile's
`databases/` directory are treated as read-only at the GPUI layer: edit info,
game edits/saves, maintenance, copy destinations and delete are disabled and
refused; export to a new PGN file stays available. Legacy SQLite databases are
detected and converted from a temporary copy into a new database in
`databases/`; the source is never modified. (ec-db opens its DuckDB pools
read-write; opening existing shared files with DuckDB's read-only access mode
needs a `DbConfig` option in `crates/ec-db`.)

The database view has virtualized Games, Players and Events tables with
sort/filter/paging (players, Elo range, dates, result, event, sides), row
selection with collections (export/copy/delete), a game preview with mini board
and moves, player stats via `get_players_game_info`, and tournament game lists
and leaderboards. Double-click or Enter opens a game in an analysis tab. Games
opened from GPUI-profile databases can be edited and saved back through
`write_db_game` with the board toolbar's **Save to database** button; external
databases stay read-only. Export to PGN always refuses to overwrite an existing
file. Legacy conversion uses `convert_legacy_database` on a copy, and long
jobs stream progress from ec-db's bounded channel sink into the UI with a
`CancelToken`; after cancellation the partial database is refreshed, reopened
and usable.

The analysis board's **Database** panel tab follows React's
`src/components/panels/database/`: a source selector (Local / Lichess All /
Lichess Masters, tab-scoped like React) and a reference-database picker when
Local is selected, with Stats / Games / Options sub-tabs and a `N matches`
header. Local opens the selected reference database at the current position
(`search_position` / `get_games`, 20 games per page, sort `averageElo`
descending) and shows next-move stats, white/draw/black stacked result bars,
the total row and matching games. It resolves `aixchess.duckdb_extension` next
to the executable / resource directory (with the macOS `Contents/Resources`
and Linux linuxdeploy `libexec` fallbacks, plus `EC_AIX_EXTENSION` for
development) and probes that DuckDB can load it at startup. The extension path
is passed to `ec-db`'s `DbConfig`; when it is missing or built for another
platform, normal database browsing works and the panel shows a clear message
instead of crashing. Unknown/ARM64 hosts that cannot load the extension still
get clear local error states and can use Lichess/Masters.

Lichess All and Lichess Masters use `ec_accounts::ExplorerClient` (off the UI
thread, 50 ms FEN debounce, cancellation and generation checks so stale
responses are dropped, in-memory TTL/LRU cache). Requests follow React's
options: speeds/ratings/player/color/since/until for Lichess (`/lichess`, or
`/player` when a player is set) and since/until for Masters (`/masters`).
Lichess options persist in `<profile>/database-panel.json` with React's
defaults; they are sent only when a Lichess account token is available in the
credential store (`Authorization: Bearer …`), otherwise React's "Lichess
Explorer now requires authentication" warning is shown and no request is
made. Games fetch each exported PGN with `AccountsService::get_lichess_game`
and normalize it like React's `convertToNormalized`; failed exports are
dropped. Rate-limit (with Retry-After hint), 401, network and invalid-response
errors show React-style red alerts, empty results show "No games found", and a
missing reference database shows React's NoDatabaseWarning with a link to
Databases. Settings → Data → **Network access** disables all explorer requests
(and shows the network-disabled error) while cache hits remain subject to the
same guard at the panel level. Opening an explorer game adds an analysis tab
titled `White - Black`; clicking Stats rows plays the move on the board, and
switching Stats/Games does not refetch. Games have 20-per-page client paging
for explorer sources. Debug builds honor `EC_GPUI_EXPLORER_MOCK=<dir>` (a
file-backed test HTTP client plus mock token, like the catalog mock) for
offline visual captures. Tests use a mock `HttpClient` and never touch the
network (`pages::databases::tests::database_panel_*`).

The fixture test checks ordered SAN and FEN, raw annotations and shapes,
and six edit scenarios including selection and variation changes. Invalid starting positions and
illegal SAN are rejected. Typed markup, rich comments,
full metadata normalization and parity for malformed input remain open.

## Measuring performance

**Full protocol in one command (macOS):** `apps/ec-gpui/scripts/perf-suite-mac.py`
runs every metric of `docs/gpui/measurement-protocol.md` hands-off (10 rounds,
both board orientations, GPUI baseline-animate, warm and cold launches, Tauri
baseline, optional display modes), checks the machine first, and writes
`perf-results/suite-<date>-<commit>/summary.md`. Setup and options:
measurement protocol → "Automated suite on the Mac". The single-scenario
commands below remain available.

The release gate measures p95 drag frame time under engine analysis (target
≤16.7 ms at 60 Hz), and the remaining protocol metrics are cold/warm launch,
large-PGN open, database scrolling, auto-save responsiveness and peak memory.
The GPUI preview has an
opt-in recorder that is compiled into release builds but does nothing unless
`EC_GPUI_PERF` is set: startup timing, per-frame intervals/CPU time,
drag/analysis/scroll tagging, peak RSS and environment metadata are collected
only when the variable is present. Reports use `schema_version: 2` with a
`scenario` field and per-scenario summaries; the v1 `startup`, `memory`,
`summary` and `frames` fields are retained.

### On macOS (Apple Silicon, Metal)

Every scenario is a hands-off run that writes a JSON report and quits by
itself. The script builds the release binary (`cargo build --release --locked
--manifest-path apps/ec-gpui/Cargo.toml`), creates an isolated temporary
profile per run, and writes to `perf-results/gpui-<date>-<host-hash>.json`
(ignored by git). Pass `--results-dir /tmp/...` to keep exploratory or CI runs
out of the real `perf-results/` folder.

```sh
# 1. Drag under analysis (default scenario; manual drag, or hands-off)
apps/ec-gpui/scripts/perf-mac.sh /opt/homebrew/bin/stockfish
EC_GPUI_PERF_AUTODRAG=1 apps/ec-gpui/scripts/perf-mac.sh /opt/homebrew/bin/stockfish

# 1b. GPUI baseline (minimal animated window, no workspace/board/engine)
apps/ec-gpui/scripts/perf-mac.sh --scenario baseline-animate

# 2. Large PGN open: generates perf-results/large-pgn-10000.pgn if missing
apps/ec-gpui/scripts/perf-mac.sh --scenario large-pgn

# 3. Database games-table scroll: imports that PGN into a disposable DuckDB
apps/ec-gpui/scripts/perf-mac.sh --scenario db-scroll
# ... or scroll an existing database instead of importing
apps/ec-gpui/scripts/perf-mac.sh --scenario db-scroll --db /path/to/library.duckdb

# 4. Memory: launch, large PGN, then 30 s of analysis including engine RSS
apps/ec-gpui/scripts/perf-mac.sh --scenario memory

# 5. Auto-save: large PGN, synthetic move every 2 s for 20 s, frame times while saving
apps/ec-gpui/scripts/perf-mac.sh --scenario autosave

# 6. Cold/warm launch: N fresh processes/profiles, median/p95 first_frame/first_board
apps/ec-gpui/scripts/perf-mac.sh --scenario launch --runs 10
# (with --runs > 1 and no --scenario, launch is used automatically)
```

The positional Stockfish path is required for `drag-analysis` and `memory`
and optional for the other scenarios (it defaults to `which stockfish` or
`$EC_UCI_ENGINE`). The script options are `--scenario
drag-analysis|baseline-animate|large-pgn|db-scroll|memory|autosave|launch`, `--runs N`, `--db <path>`,
`--results-dir <dir>` and `--help`. `EC_GPUI_PERF_BIN=<path>` skips the release
build and uses an existing binary (useful for testing the script under Xvfb).

- **Drag-analysis**: seeds Stockfish (Threads=1, Hash=64, MultiPV=1) and the
  bundled `apps/ec-gpui/scripts/perf-sample.pgn`. Without `AUTODRAG=1` the
  script prints manual steps (press A, start Stockfish, drag ~30 s, scroll
  notation, quit with Cmd+Q). With `EC_GPUI_PERF_AUTODRAG=1` the recorder
  enables the first engine itself, drives a scripted drag with synthetic
  `PlatformInput` mouse events only while analysis is streaming, and quits
  after `EC_GPUI_PERF_SECONDS` (default 30) seconds of drag-under-analysis.
  The script prints raw and jitter-tolerant p95, missed-frame estimates and
  the gate verdict with the criterion that decided it.
- **Large PGN**: opens the deterministic 10,000-game PGN passed on the
  command line, records `t_board` (first frame with the board probe and game 1
  notation loaded), `t_indexed` (game count ready from the collection index),
  the game count, file size, SHA-256 and peak RSS, then quits. The generator
  is `apps/ec-gpui/scripts/gen-large-pgn.py` (derived from the repository
  `perf-sample.pgn` fixture; no randomness, so the SHA-256 is reproducible:
  `1326a48e88d048fc8249000c5cdd536b6ee440c7e33a65205b2aa32b0c05d635` for the
  default 10,000 games). The script generates
  `perf-results/large-pgn-10000.pgn` when it is missing.
- **Database scroll**: imports that PGN into a disposable DuckDB database in
  the temporary profile (or opens `--db <path>` read-only), opens the Database
  → Games table with page size 50, waits for the list layout, then dispatches
  a fixed sequence of 20 synthetic wheel events (10 page-down steps and 10
  page-up steps, one every two frames). Frames during the sequence are tagged
  `scrolling`; the report gives the scroll frame p50/p95/p99/max, missed-frame
  estimate and peak RSS, then quits. Import time is recorded separately and
  is not part of the scroll metric.
- **Memory**: records checkpoints after launch, after opening the large PGN,
  and during `EC_GPUI_PERF_SECONDS` (default 30) of engine analysis. Engine
  child RSS is sampled every 200 ms with `ps -o rss= -p <pid>` on macOS (or
  `/proc/<pid>/status` on Linux); the report includes app peak RSS
  (`getrusage`), engine peak RSS, total peak RSS including the engine, engine
  PIDs and sample count. The script seeds the large PGN via
  `EC_GPUI_PERF_PGN` so the launch checkpoint is measured before the file is
  opened.
- **Auto-save**: copies the deterministic large PGN into the isolated profile,
  opens it on the Board page, switches the side panel to Annotate (avoiding the
  unrelated 10,000-row Info games list during the measurement), and makes 10
  synthetic move edits (each adding a new variation) every 2 seconds for 20
  seconds. Frames recorded while the background auto-save is in flight are
  tagged `saving`; the report gives their p50/p95/p99/max interval and CPU time,
  the edit count, duration and peak RSS. The target is no saving-attributable
  frame above 50 ms; `EC_GPUI_PERF_SECONDS` overrides the 20 s duration.
- **Cold/warm launch**: each run is a fresh process and fresh temporary
  profile. With `/Applications/En Croissant.app` installed the script
  alternates launch order between GPUI and Tauri per run and reports the
  median/p95 of GPUI `first_frame_ms` and `first_board_ms` plus the Tauri
  window-start time; the combined summary is written to
  `<report-prefix>-runs.json`. Reboot (or `sudo purge` and a fresh boot) before
  the first run for a cold series; repeated runs are warm.

If `/Applications/En Croissant.app` exists and is not already running, a
single non-repeat run also reports the best-effort Tauri cold start (`open -a`
+ window poll; may need Accessibility permission) and sampled peak RSS (`ps -o
rss`), clearly labelled as informational.

### Direct invocation

```sh
EC_GPUI_PROFILE="$(mktemp -d)" \
EC_GPUI_PERF="$PWD/perf-results/gpui.json" \
EC_GPUI_PERF_SCENARIO=drag-analysis \
EC_GPUI_PERF_AUTODRAG=1 \
cargo run --locked --release --manifest-path apps/ec-gpui/Cargo.toml -- apps/ec-gpui/scripts/perf-sample.pgn
```

Scenario environment variables: `EC_GPUI_PERF_SCENARIO` is
`drag-analysis` (default), `baseline-animate`, `large-pgn`, `db-scroll`,
`memory`, `autosave` or `launch`; `EC_GPUI_PERF_PGN` supplies the PGN for `db-scroll`/`memory`
(large-pgn/autosave read the command-line path or this variable);
`EC_GPUI_PERF_DB` supplies an existing DuckDB file for `db-scroll`;
`EC_GPUI_PERF_SECONDS` sets the drag-under-analysis or memory-analysis duration
(default 30) and the autosave duration (default 20); `EC_GPUI_PERF_GPU`
overrides the recorded GPU name; `EC_GPUI_GIT_COMMIT` embeds a commit at build
time (otherwise the recorder runs `git rev-parse HEAD` in the manifest
directory at quit, else `"unknown"`).

### What is measured and JSON schema

- `schema_version` is `2`; `scenario` is the selected scenario name.
- `startup`: `first_frame_ms` is `main` entry → first frame callback (just
  before the first draw); `first_board_ms` is `main` entry → first frame
  callback where the board page is active; `first_board_frame` is the callback
  index.
- `frames[]`: one entry per frame after the first callback. `t_ms` (ms since
  `main` entry), `interval_ms` (time since previous frame callback), `cpu_ms`
  (UI-thread CPU time consumed since the previous callback, via
  `clock_gettime(CLOCK_THREAD_CPUTIME_ID)` — an approximation of
  layout/prepaint/paint/present plus event dispatch), `dragging` (GPUI has an
  active drag), `analysing` (at least one engine run has a live `Analysis`),
  `scrolling` (scripted database scroll sequence), plus optional work
  attribution fields: `engine_updates`/`engine_update_ms` (engine event-loop
  polls applied on the main thread), `session_writes`/`session_write_ms`
  (main-thread session snapshot/sync write), `autosave_events`/`autosave_ms`
  (main-thread auto-save callbacks), `notifies` (tracked workspace
  notifications), and `main_work_ms` (their wall-time sum). Top-level
  `diagnostics` totals the same fields and adds
  `session_background_writes`/`session_background_ms` for the debounced
  `tabs.json` write that runs off the main thread. Older reports without these
  fields still load (defaults are zero).
- `summary`: `count`, `mean_ms`, `p50_ms`, `p95_ms`, `p99_ms`, `max_ms`,
  `pct_over_16_7`, CPU-time equivalents (`cpu_mean_ms`, `cpu_p50_ms`,
  `cpu_p95_ms`, `cpu_p99_ms`, `cpu_max_ms`), plus pacing fields:
  `refresh_interval_ms` (from the display), `expected_frames` =
  `sum(interval_ms) / refresh_interval_ms`, `missed_frames` =
  `max(0, round(expected_frames - count))`, `missed_pct`, and
  `p95_paced_ms`. Categories are `dragging_and_analysing`, `dragging` (no
  analysis), `analysing` (no drag), `idle` (neither), `scrolling` and `all`.
  Percentiles use linear interpolation; the >16.7 ms percentage is strictly
  greater than 16.7. Empty categories report `count: 0` and zeroes (pacing
  fields are `null` when the display refresh interval is unknown).
- **Jitter-tolerant pacing rule**: an interval is *late* when it is longer
  than one refresh period but shorter than two periods minus 1.5 ms; it is
  merged with the immediately following *fast* interval (shorter than one
  refresh period) when their sum is within ±1.5 ms of an integer multiple `k`
  of the refresh period. The pair contributes one paced interval of `sum / k`
  (for 60 Hz jitter pairs like 22 + 11.3 ms this is 16.67 ms). Genuine
  multi-refresh drops (for example 33 ms at 60 Hz) are not merged and remain
  in the paced sequence and `missed_frames`. The release gate is **PASS** if
  raw `p95_ms ≤ 16.7 ms`, or if `missed_frames == 0` and `p95_paced_ms ≤
  refresh_interval_ms + 0.5 ms`; otherwise **FAIL**. The summary prints both
  raw and paced p95 and which criterion decided.
- `scenario_summary` contains the per-scenario block: `drag_analysis`
  (`dragging_and_analysing_p95_ms`, count, `gate_pass`, `gate_criterion`);
  `launch`; `large_pgn` (`pgn_path`, `pgn_sha256`, `pgn_bytes`, `games`,
  `t_board_ms`, `t_indexed_ms`, peak RSS); `db_scroll` (database path,
  `imported`, `import_ms`, `games`, `page_size`, `wheel_events`, scroll
  `CategoryStats`, peak RSS); or `memory` (`after_launch`,
  `after_large_pgn`, `analysis` with app/engine/total peak RSS, engine PIDs,
  samples and duration).
- `display`: `scale_factor`, `refresh_hz`/`refresh_interval_ms` (from
  `Window::refresh_interval`), viewport size.
- `memory`: overall `peak_rss_bytes`/`peak_rss_mb` from
  `getrusage(RUSAGE_SELF)` (`ru_maxrss` is bytes on macOS, kilobytes on Linux).
- Top level: `schema_version`, `scenario`, `app_version`, `git_commit`, `os`,
  `os_version`, `arch`, `gpu`, `started_at`, `duration_ms`,
  `synthetic_autodrag`.

```json
{
  "schema_version": 2,
  "scenario": "drag-analysis",
  "app_version": "0.1.0",
  "git_commit": "…",
  "os": "macos",
  "os_version": "15.2",
  "arch": "aarch64",
  "gpu": "Apple M3 Pro",
  "started_at": "2026-12-20T12:00:00.000Z",
  "duration_ms": 45123.4,
  "display": {
    "scale_factor": 2.0,
    "refresh_hz": 120.0,
    "refresh_interval_ms": 8.333,
    "viewport_width": 1200.0,
    "viewport_height": 800.0
  },
  "startup": {
    "first_frame_ms": 412.3,
    "first_board_ms": 455.1,
    "first_board_frame": 3
  },
  "memory": { "peak_rss_bytes": 251658240, "peak_rss_mb": 240.0 },
  "synthetic_autodrag": false,
  "summary": {
    "dragging_and_analysing": {
      "count": 1800, "mean_ms": 9.4, "p50_ms": 8.4, "p95_ms": 15.2,
      "p99_ms": 17.1, "max_ms": 22.0, "pct_over_16_7": 4.2,
      "cpu_mean_ms": 2.1, "cpu_p50_ms": 1.9, "cpu_p95_ms": 4.0,
      "cpu_p99_ms": 5.5, "cpu_max_ms": 9.0,
      "refresh_interval_ms": 8.333, "expected_frames": 1800.0,
      "missed_frames": 0, "missed_pct": 0.0, "p95_paced_ms": 8.4
    },
    "dragging": { "…": "…" },
    "analysing": { "…": "…" },
    "idle": { "…": "…" },
    "scrolling": { "…": "…" },
    "all": { "…": "…" }
  },
  "scenario_summary": {
    "drag_analysis": {
      "dragging_and_analysing_p95_ms": 15.2,
      "dragging_and_analysing_count": 1800,
      "gate_pass": true,
      "gate_criterion": "raw p95 <= 16.7 ms"
    }
  },
  "frames": [
    { "t_ms": 412.3, "interval_ms": 16.7, "cpu_ms": 1.2, "dragging": false, "analysing": false, "scrolling": false }
  ]
}
```

### Caveats

- The recorder uses GPUI 0.3's public `Window::on_next_frame` chain (the
  built-in `profiler` feature is off and only exposes histograms). Re-arming a
  next-frame callback keeps the window waking at the display refresh rate while
  recording, so idle numbers include that wake-up cost; this mode is for
  measurement, not production.
- Callback intervals include phase jitter: a slow callback can be followed by a
  short catch-up callback without missing a presentation. Use `p95_paced_ms`
  and `missed_frames` together with raw `p95_ms`; the gate accepts either
  criterion as documented above.
- `cpu_ms` is UI-thread CPU between frame callbacks, not a GPU present-time
  breakdown; GPU/vsync stalls appear in `interval_ms`.
- On Linux/X11 under Xvfb/software Vulkan the numbers are not representative;
  they only prove every scenario writes its JSON and quits by itself (display
  refresh is unknown, so pacing fields are `null` there).
- Only a clean quit (Cmd+Q, close window, automatic scenario quit) writes the
  report; a killed process writes nothing.
- `large-pgn` and `db-scroll` use a disposable temp profile and a copy/fixture
  database; `memory` samples the engine child PID via `ps`/`proc`. The
  generator is deterministic; record its SHA-256 from the report in the
  environment block.

## Decision record

Keep Tauri as the default. The CI archives are for manual testing. A successful
build alone does not establish installed-app parity. Test macOS arm64 and x64,
Windows x64, Linux x64 X11 and Wayland on representative GPUs, including older
drivers. On each, record the driver and display scale, open an annotated
collection by CLI and dialog, play a promotion and variation in both orientations,
switch positions rapidly during analysis, test IME and clipboard, and verify
the engine PID exits on stop and window close (also during startup). Record
screen-reader behavior, resizing and large-file memory use. Follow
`docs/gpui/measurement-protocol.md` for paired Tauri and native measurements.
Keep existing files and libraries read-only until the migration plan's gates pass.

Provisional control choices: use GPUI 0.3's `uniform_list`, layout and input
interfaces. The comment prototype adapts GPUI's Apache-2.0 `examples/input.rs`
(see `LICENSE-APACHE`); the board embeds the existing Cburnett theme.
Production adoption depends on IME, accessibility and installed-build testing.

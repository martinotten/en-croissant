# Cross-cutting Concepts

These concepts cut across the building blocks in
[Section 5](05_building_block_view.md) and the runtime view in
[Section 6](06_runtime_view.md). Each section names the invariant, where it is
implemented and where it is tested.

## Domain Model

The chess domain lives in the UI-free crate
[`crates/ec-domain`](../../crates/ec-domain/src/lib.rs): no UI, storage or
engine dependencies.

- **Move tree.** A [`Tree`](../../crates/ec-domain/src/lib.rs) is an arena of
  [`Node`](../../crates/ec-domain/src/lib.rs)s. Child index 0 is the mainline;
  later children are variations. Each node stores `san`, `children`,
  `starting_comments`, `comments`, `nags`, the resulting `fen`, an optional
  `score` (parsed from `[%eval ...]`) and an in-memory `wdl` triple that is
  **not** written to PGN. Root setup FENs and `[SetUp]`/`[FEN]` headers are
  handled by the same tree.
- **PGN semantics.** Parsing and serialisation use `pgn-reader` and
  `shakmaty` ([`Tree::parse` / `Tree::to_pgn`](../../crates/ec-domain/src/lib.rs)).
  [`PgnOptions`](../../crates/ec-domain/src/lib.rs) controls comments, glyphs,
  variations and extra markups. Comments are kept raw; strings that cannot be
  represented in PGN (for example a closing brace) are rejected with
  [`TreeError`](../../crates/ec-domain/src/lib.rs) (`InvalidFen`, `IllegalMove`,
  `Pgn`, `InvalidComment`, `InvalidTag`, `InvalidTagValue`). WDL stays in
  memory so PGN exports stay byte-compatible with the Tauri app.
- **Annotations and derived views.** Numeric annotation glyphs are stored as
  `nags`; annotation groups, accuracy, game phases and eval-chart series live in
  [`analysis.rs`](../../crates/ec-domain/src/analysis.rs) and
  [`report.rs`](../../crates/ec-domain/src/report.rs). Arrows/squares and
  material differences are modelled in
  [`eval_arrows.rs`](../../crates/ec-domain/src/eval_arrows.rs) and
  [`material.rs`](../../crates/ec-domain/src/material.rs); SAN/extended-LAN and
  UCI conversion in [`lan.rs`](../../crates/ec-domain/src/lan.rs).
- **Surrounding domain crates.** [`ec-services`](../../crates/ec-services/src/lib.rs)
  wraps UCI analysis (coalescing mailbox, game analysis, reports, optional
  vision model), [`ec-db`](../../crates/ec-db/src/lib.rs) owns DuckDB databases
  and PGN file services, [`ec-game`](../../crates/ec-game/src/lib.rs) the live
  game manager/clocks/opening books, [`ec-accounts`](../../crates/ec-accounts/src/lib.rs)
  accounts/OAuth/explorer/tablebase/catalog, [`ec-puzzles`](../../crates/ec-puzzles/src/lib.rs)
  puzzle databases with FSRS, [`ec-practice`](../../crates/ec-practice/src/lib.rs)
  repertoire decks, [`ec-migration`](../../crates/ec-migration/src/lib.rs)
  imports, [`ec-i18n`](../../crates/ec-i18n/src/lib.rs) translations and
  [`ec-sound`](../../crates/ec-sound/src/lib.rs) playback.

Parity of the tree/annotation model with the TypeScript domain is pinned by the
fixture corpus in
[`tests/gpui/fixtures/pgn/cases.json`](../../tests/gpui/fixtures/pgn/cases.json)
and [`apps/ec-gpui/tests/parity.rs`](../../apps/ec-gpui/tests/parity.rs); see
[`docs/gpui/pgn-fixtures.md`](../gpui/pgn-fixtures.md). A separate token-stream
lexer API and broad malformed-input fuzzing remain open
([parity checklist](../gpui/parity-checklist.md#a-remaining-functional-gaps-ranked-by-user-impact)).

## Concurrency and Threading

- **Foreground ownership.** A single `Workspace` entity on the GPUI foreground
  thread owns UI state: preferences, documents/tabs, analysis, play, puzzles,
  databases, accounts, catalog, updates, sound, launch inbox and migration
  state ([`apps/ec-gpui/src/main.rs`](../../apps/ec-gpui/src/main.rs)). UI
  state is only mutated on that thread; background tasks report back through
  the entity/context.
- **GPUI background executor.** Blocking work runs via `cx.background_spawn`
  (for example auto-save in
  [`autosave.rs`](../../apps/ec-gpui/src/autosave.rs), session writes in
  [`session.rs`](../../apps/ec-gpui/src/session.rs), PGN parsing in
  [`tabs.rs`](../../apps/ec-gpui/src/tabs.rs)). This executor is a plain thread
  pool/GCD, **not** a Tokio runtime.
- **Service-owned Tokio runtimes.** Services that need Tokio create their own
  runtime: engines ([`pages/engines.rs`](../../apps/ec-gpui/src/pages/engines.rs)),
  play ([`pages/play.rs`](../../apps/ec-gpui/src/pages/play.rs)), catalog
  ([`catalog.rs`](../../apps/ec-gpui/src/catalog.rs)), updates
  ([`updates.rs`](../../apps/ec-gpui/src/updates.rs)), reports
  ([`review.rs`](../../apps/ec-gpui/src/review.rs)), databases
  ([`pages/databases.rs`](../../apps/ec-gpui/src/pages/databases.rs)) and
  accounts ([`pages/accounts.rs`](../../apps/ec-gpui/src/pages/accounts.rs)).
  All HTTP in `ec-accounts` goes through
  [`run_in_tokio`](../../crates/ec-accounts/src/http.rs), which uses the
  current runtime when present and otherwise a shared multi-thread fallback
  (`ec-accounts-http`). This was introduced in commit `0d6a163b` after a
  reqwest DNS lookup on GPUI's executor panicked with "there is no reactor
  running" and aborted the app (see [ADR-004](09_architecture_decisions.md)).
- **Freshness by generation.** Work that can outlive its UI state is tagged
  with a monotonically increasing generation and dropped when stale: engine
  analysis and cloud lookups in
  [`pages/analysis_panel.rs`](../../apps/ec-gpui/src/pages/analysis_panel.rs),
  live-game events (`last_generation` in
  [`pages/play.rs`](../../apps/ec-gpui/src/pages/play.rs)), tablebase lookups
  in [`pages/tablebase.rs`](../../apps/ec-gpui/src/pages/tablebase.rs), engine
  add/catalog jobs in [`pages/engines.rs`](../../apps/ec-gpui/src/pages/engines.rs),
  database listing in [`pages/databases.rs`](../../apps/ec-gpui/src/pages/databases.rs)
  and session snapshots in [`session.rs`](../../apps/ec-gpui/src/session.rs).
  Concurrent effects with an ordering requirement (session writes) additionally
  carry a sequence number (see *Persistence and data safety*).
- **Panic consequence.** The release profile does not set `panic = "abort"`,
  but GPUI's background executor runs tasks through platform callbacks (GCD on
  macOS) that a Rust panic cannot unwind through, so a panic in a background
  task aborts the whole process (the tablebase crash fixed in `0d6a163b`
  ended in `SIGABRT` this way). Background code therefore propagates `Result`
  values and surfaces them as UI notices instead of panicking. The Rust quality
  ratchet that forbids `unwrap`/`expect`/`panic!`/indexing outside tests
  currently covers `src-tauri` only, not `apps/ec-gpui` or the shared crates
  ([`quality/README.md`](../../quality/README.md), TD in
  [Section 11](11_technical_risks.md)).

## Persistence and Data Safety

**Profile stores.** Each channel has its own profile directory (see *Profile,
identity and channels*). Persistent stores include `preferences.json`,
`tabs.json` (session), `window.json`, `engines.json`, `databases.json`,
`database-panel.json`, `puzzles.json`, `accounts.json`, `directories.json`,
`instance.json`, `practice/decks.json`, `practice/settings.json` and the
migration marker (`profile_migration.json`) / first-run marker
(`first_run_done`). Timestamps/state are versioned JSON written atomically.

- **Atomic writes.** JSON stores are validated, serialised, written to a
  temporary file in the destination directory, flushed with `sync_all`,
  renamed into place and followed by a directory fsync
  ([`preferences.rs`](../../apps/ec-gpui/src/preferences.rs),
  [`migration.rs`](../../apps/ec-gpui/src/migration.rs),
  [`files.rs`](../../apps/ec-gpui/src/files.rs)).
- **Saving rule.** Only explicit Ctrl/Cmd+S and auto-save overwrite the opened
  file, and only in place and atomically. Auto-save is on by default
  (`DEFAULT_AUTO_SAVE`), debounced at 1000 ms
  ([`autosave.rs`](../../apps/ec-gpui/src/autosave.rs)) and flushed before tab
  close, game switch and quit. Save As never overwrites: it writes a temporary
  file and uses no-clobber (`persist_noclobber`) so an existing file or symlink
  is refused ([`save.rs`](../../apps/ec-gpui/src/save.rs)). Nothing else
  overwrites existing files or libraries.
- **Verified serialisation and fingerprints.** Before any write the tree is
  serialised and re-parsed with semantic comparison (`prepare_pgn` /
  `verify_roundtrip` in [`save.rs`](../../apps/ec-gpui/src/save.rs)). In-place
  save carries a `FileFingerprint` (length, modification time, 128-bit content
  hash) to detect external changes; conflicts, read-only files and legacy
  single-byte encodings that cannot represent the edited game are refused with
  a dialog offering Save As / explicit Overwrite. In-place replacement
  preserves every byte outside the edited game range (line endings, BOM and
  encoding included).
- **Auto-save failure feedback.** A failed auto-save never opens a dialog
  unprompted: it pauses auto-save for that tab and shows one non-modal notice
  with explicit Save As… / Overwrite actions
  ([`autosave.rs`](../../apps/ec-gpui/src/autosave.rs)).
- **Session ordering and crash safety.** Session snapshots are debounced
  (300 ms), built on the UI thread and written on the background executor
  ([`session.rs`](../../apps/ec-gpui/src/session.rs)). Each snapshot gets a
  sequence number (`SESSION_WRITE_SEQ`); a write only lands if no newer snapshot
  for the same profile has landed, so a slow older write cannot replace a newer
  state. A corrupt `tabs.json` is never deleted: it is moved aside to
  `tabs.json.corrupt-<timestamp>` and reported in the status area. Tabs whose
  origin file is missing restore as dirty/unsaved; Play tabs restore as
  reviewable snapshots (clocks and engines never resume).
- **Databases.** DuckDB databases inside `<profile>/databases` are writable.
  Databases found outside the profile belong to the user or the Tauri app and
  are opened read-only at the DuckDB pool level (`set_read_only`,
  [`crates/ec-db/src/pool.rs`](../../crates/ec-db/src/pool.rs), called from
  [`pages/databases.rs`](../../apps/ec-gpui/src/pages/databases.rs)); read-only
  maintenance operations refuse to compact/delete them.
- **Backups.** Stable's one-time preview-profile migration leaves the preview
  directory untouched as the rollback source; corrupt session files are
  quarantined; migration snapshots and exports never overwrite existing files.
  Tauri's profile is read-only and is never modified by import.

## Profile, Identity and Channels

The native app is compiled for one of two channels via the build-time flag
`EC_GPUI_CHANNEL=preview|stable` (default `preview`, selected in
[`build.rs`](../../apps/ec-gpui/build.rs)). The complete identity inventory is
[`apps/ec-gpui/src/brand.rs`](../../apps/ec-gpui/src/brand.rs); shared network
identity is in
[`crates/ec-accounts/src/brand.rs`](../../crates/ec-accounts/src/brand.rs).

| Item | Preview (default) | Stable: Tempozug (`EC_GPUI_CHANNEL=stable`) |
|---|---|---|
| Display / short name | `En Croissant Preview` / `En Croissant` | `Tempozug` |
| Bundle id | `org.encroissant.preview` | `app.tempozug.desktop` |
| Deep link | `encroissant-preview://` (+ legacy `encroissant://`) | `tempozug://` |
| Profile directory | `ec-gpui-preview` | `tempozug` |
| Package / installer | `en-croissant-preview` | `tempozug` |
| Documents folder | `EnCroissant` | `Tempozug` |
| Release repo / tags | `martinotten/en-croissant` / `gpui-v*` | `martinotten/tempozug` / `tempozug-v*` |

Shared network values are identical for both channels: User-Agent token
`Tempozug`, repo URL `https://github.com/martinotten/tempozug`, Lichess OAuth
client id `app.tempozug.desktop`; the keyring service stays
`org.encroissant.accounts` and catalog hosts stay upstream
(`www.encroissant.org`, `db.encroissant.org`).

- **Profile resolution.** The profile directory is the channel-specific folder
  in the OS configuration directory (macOS `~/Library/Application Support/…`,
  Windows `%APPDATA%`/`%LOCALAPPDATA%`, other Unix
  `$XDG_CONFIG_HOME`/`~/.config`); `EC_GPUI_PROFILE` overrides it
  ([`preferences.rs`](../../apps/ec-gpui/src/preferences.rs)). The XDG/config
  root selection is shared with the profile helpers.
- **First run and stable migration.** With no profile marker/preferences the
  welcome screen offers language/theme and import vs. start fresh
  ([`welcome.rs`](../../apps/ec-gpui/src/welcome.rs)). On the first stable launch
  with a missing/empty `tempozug` profile and an existing `ec-gpui-preview`
  profile, [`profile_migration.rs`](../../apps/ec-gpui/src/profile_migration.rs)
  copies the known stores into a staging directory, verifies them (JSON parse
  plus size/hash), atomically renames them into place and writes
  `profile_migration.json`. The preview profile is never modified, and any
  failure leaves the stable profile untouched and falls back to the welcome
  screen. The Tauri profile is never consulted here.
- **Packaging mirrors.** [`apps/ec-gpui/Packager.toml`](../../apps/ec-gpui/Packager.toml)
  holds the preview identity; `scripts/gpui/configure-packager.mjs` rewrites the
  CI checkout for stable. Unit tests guard the identity (`no_product_literals_outside_brand_inventory`,
  `stable_identity_is_distinct_from_tauri_identity`). See
  [`docs/gpui/packaging.md`](../gpui/packaging.md#default-switch).

## Migration

Two distinct migrations exist; neither writes to a source the user did not
select.

- **Tauri → native (`ec-migration`).** The shipping React app exports a
  versioned snapshot (`format = "encroissant-migration"`, `version = 1`). The
  UI-free [`ec-migration`](../../crates/ec-migration/src/lib.rs) crate validates
  it against explicit allowlists ([`keys.rs`](../../crates/ec-migration/src/keys.rs)),
  rejects credential keys/values (`sessions` and credential-looking keys are
  excluded and reported), and produces a typed `ImportPlan` plus an
  `ImportReport` of skipped and unsupported items
  ([`report.rs`](../../crates/ec-migration/src/report.rs)). It covers
  preferences, keybinds, recent files, directories, engines (including remote
  ChessDB/Lichess Cloud profiles), explorer/database-panel options, tabs/trees
  (versioned trees; missing trees reported), layouts (`windowsState` /
  `compactWindowsState`) and practice decks. A manual Tauri app-data folder
  import ([`folder.rs`](../../crates/ec-migration/src/folder.rs)) can read
  allowlisted JSON files but cannot read WebView `localStorage`/`sessionStorage`.
- **GPUI `ProfileWriter`.** Applying a plan is delegated to a trait; the GPUI
  implementation in [`apps/ec-gpui/src/migration.rs`](../../apps/ec-gpui/src/migration.rs)
  writes each target store atomically into the GPUI profile, shows preview
  counts/expandable lists, and reloads the workspace on apply. The same file
  contains the GPUI profile **exporter** (`build_migration_export`, Settings →
  Privacy → Data export) which writes a snapshot without overwriting an
  existing file (`persist_noclobber`).
- **Read-only Tauri profile.** First-run detection of the default Tauri
  app-data directory is stat-only (no reads); the welcome screen uses it only
  to pre-fill and open the import wizard
  ([`welcome.rs`](../../apps/ec-gpui/src/welcome.rs)). The Tauri profile is
  never modified; only an explicitly chosen snapshot or folder is read.
- **Preview → stable.** Handled by
  [`profile_migration.rs`](../../apps/ec-gpui/src/profile_migration.rs) as
  described above.
- **Known gaps.** Manual folder import cannot read WebView storage; a real
  Tauri-profile migration rehearsal on every target is still pending
  ([parity checklist](../gpui/parity-checklist.md#b-gates-that-need-installed-builds--the-user)).

## Error Handling and User Feedback

- **Typed errors per crate.** Shared crates define `thiserror` error enums:
  `DbError` ([`crates/ec-db/src/error.rs`](../../crates/ec-db/src/error.rs)),
  `AccountsError` / `HttpError`
  ([`crates/ec-accounts/src/error.rs`](../../crates/ec-accounts/src/error.rs)),
  `GameError` ([`crates/ec-game/src/error.rs`](../../crates/ec-game/src/error.rs)),
  `MigrationError` ([`crates/ec-migration/src/error.rs`](../../crates/ec-migration/src/error.rs)),
  plus practice/puzzles errors; `ec-domain` implements `Display`/`Error` for
  `TreeError`. Cross-boundary errors serialise as their display string so the
  Tauri error shape stays compatible. Public crate APIs return `Result`.
- **User-facing mapping.** The UI maps raw errors to actionable text (for
  example `db_error_text` in
  [`pages/databases.rs`](../../apps/ec-gpui/src/pages/databases.rs),
  `keychain_error` in [`pages/accounts.rs`](../../apps/ec-gpui/src/pages/accounts.rs))
  and never silently discards a failure.
- **Feedback channels.** The `Workspace` has a status-line `message`, a toast
  queue (`toast`, `toast_success`, `toast_error`, `toast_warning`,
  `toast_info` in [`shell.rs`](../../apps/ec-gpui/src/shell.rs)) rendered by
  [`ui.rs`](../../apps/ec-gpui/src/ui.rs), inline panel/dialog errors, and the
  non-modal auto-save notice. Auto-save failures do not open dialogs
  unprompted. Corrupt-session quarantine is reported in the status area.
- **Logs.** Engine/GUI events are recorded in the bounded in-memory Analysis →
  Logs transcript (4000 lines, filter/search/CSV export in
  [`logs.rs`](../../apps/ec-gpui/src/logs.rs)); the profile log
  `<profile>/logs/ec-gpui.log` is appended with Unix timestamps via
  [`data.rs`](../../apps/ec-gpui/src/data.rs).
- **Background panic avoidance.** Background tasks and callbacks are written to
  avoid panics (generation checks, defensive parsing of user-edited
  preferences/shortcuts); a panic would abort the process (see *Concurrency and
  threading*).

## Security and Privacy

- **Credentials.** Account tokens live only in the OS credential store through
  the `keyring` crate with service `org.encroissant.accounts`
  ([`crates/ec-accounts/src/credentials.rs`](../../crates/ec-accounts/src/credentials.rs)).
  If no keychain/Secret Service is available, public features still work and
  sign-in explains what is missing; tokens are never written to plain files.
- **No secrets in snapshots.** The migration allowlist excludes `sessions`, and
  snapshot validation detects and rejects credential-looking keys/values
  ([`crates/ec-migration/src/keys.rs`](../../crates/ec-migration/src/keys.rs),
  [`snapshot.rs`](../../crates/ec-migration/src/snapshot.rs)).
- **Single instance.** A second launch forwards its arguments over a loopback
  TCP socket to the running instance and exits
  ([`instance.rs`](../../apps/ec-gpui/src/instance.rs)). The endpoint (port plus a
  random 32-byte hex token) is stored in `<profile>/instance.json` with mode
  `0600` inside a `0700` private directory on Unix. Requests with a wrong token
  (constant-time comparison), malformed JSON, oversized payloads or invalid
  argument counts/paths/cwd lengths are rejected. Forwarded arguments go
  through the same parser as normal CLI arguments; nothing is executed.
- **Launch and deep-link validation.** [`launch.rs`](../../apps/ec-gpui/src/launch.rs)
  accepts only the build channel's deep-link scheme (`encroissant-preview://`
  plus legacy `encroissant://` for preview; `tempozug://` for stable) and only
  the `import?url=` host with an `http`/`https` target and bounded length.
  `file://` URLs are decoded only for local paths; remote hosts, malformed
  percent-encoding and NUL bytes are rejected. Invalid URLs become visible
  status errors, not launches.
- **No unsolicited activity.** Engines are never started automatically (each
  tab/engine starts disabled; selecting a persisted engine does not start it:
  [`pages/engines.rs`](../../apps/ec-gpui/src/pages/engines.rs),
  [`pages/analysis_panel.rs`](../../apps/ec-gpui/src/pages/analysis_panel.rs)).
  Nothing downloads without explicit user action; catalog downloads, update
  checks and imports run only from user commands. Settings → Privacy → Network
  access (`preferences.network_enabled`) is a kill switch checked before
  Lichess/Chess.com explorer, tablebase, cloud-engine, ChessDB, catalog and
  update requests. The update check only opens the GitHub release page and
  never downloads or installs. There is no telemetry client in the native app
  (the persisted `telemetry_enabled` toggle is not wired).
- **Identifiable client.** Requests use
  `User-Agent: Tempozug/<version> (https://github.com/martinotten/tempozug)`
  ([`crates/ec-accounts/src/headers.rs`](../../crates/ec-accounts/src/headers.rs)).
  Debug builds may honour `EC_GPUI_CATALOG_MOCK` for offline captures; release
  builds cannot.
- **External hosts.** Only the documented services are contacted: lichess.org
  API/OAuth, explorer.lichess.org, tablebase.lichess.org, api.chess.com,
  chessdb.cn, the upstream catalog hosts (`www.encroissant.org`,
  `db.encroissant.org`), api.github.com for releases and
  `raw.githubusercontent.com` for the optional ChessQ model download (pinned
  upstream commit; may move to a Tempozug release asset); FIDE data comes
  through the Lichess API, and `ratings.fide.com` profile pages are only opened
  in the browser
  ([`crates/ec-accounts/src/brand.rs`](../../crates/ec-accounts/src/brand.rs)).

## Internationalisation

- **Shared catalogs.** [`ec-i18n`](../../crates/ec-i18n/src/lib.rs) embeds the
  16 React catalogs from `src/translation/*.json` verbatim: `en-US`, `en-GB`,
  `de-DE`, `fr-FR`, `es-ES`, `it-IT`, `pt-PT`, `pl-PL`, `ru-RU`, `uk-UA`,
  `be-BY`, `nb-NO`, `tr-TR`, `ko-KR`, `zh-CN`, `zh-TW`. Lookup accepts React
  keys (`Settings.Appearance.Theme`) and English source strings; missing keys
  or locales fall back to English (`en-US`). `LANGUAGES` fixes the Settings
  order with English first; `canonical_tag` normalises stored tags.
- **GPUI-only strings.** [`apps/ec-gpui/src/i18n.rs`](../../apps/ec-gpui/src/i18n.rs)
  keeps the GPUI-only English strings and an explicit `fallback_pairs()` table
  for German and French (`de`, `fr`); other locales fall back to English for
  GPUI-only keys. `text()` is for compile-time literals and `text_owned()` for
  dynamic labels. The active locale is a thread-local on the GPUI foreground
  thread, set by `activate()`; unknown tags fall back without panicking.
- **Presentation constraints.** The locale is persisted in `preferences.json`
  and mapped during migration. The bundled font set has no CJK coverage, so
  Settings shows CJK language names in Latin text
  ([`profile.rs`](../../apps/ec-gpui/src/profile.rs)). Unit tests check the
  language list, English-first ordering and translations through the shared
  catalogs (`i18n::tests::*`, `ec_i18n::tests::*`).

## Accessibility and Keyboard

- **Focus management.** `Workspace` owns focus handles for the board/cycle
  target, dialogs (`dialog_focus` with `tab_stop`), split panes and tab bar
  ([`main.rs`](../../apps/ec-gpui/src/main.rs)). Dialogs remember their opener
  and restore focus on close; tests cover focus order, tab stops, Escape
  handling and opener restoration across dialogs, the tab bar and Settings
  (for example `about_dialog_focus_order_and_opener_restore`,
  `files_dialog_focus_order_and_escape_restore_opener`,
  `settings_keyboard_tab_order_reaches_sections_and_first_control`).
- **Roles and labels.** Shared controls in [`ui.rs`](../../apps/ec-gpui/src/ui.rs)
  attach GPUI `Role::Button`, `Role::Switch`, `Role::CheckBox`, `Role::Splitter`
  etc., `aria_label` / `aria_toggled`, Enter/Space activation
  (`activate_with_key`) and visible focus rings; pages reuse these helpers.
  Mosaic splitters are keyboard-operable (arrows, Home/End, Enter/Space).
- **Configurable shortcuts.** [`shortcuts.rs`](../../apps/ec-gpui/src/shortcuts.rs)
  maps stable action ids to GPUI keystrokes and persists overrides in
  `preferences.json` (`shortcuts`). Defaults cover the Tauri keymap actions;
  overrides are parsed defensively, conflicting bindings are rejected with a
  message and the default kept, and changes are applied live via `refresh`.
  Single-key shortcuts are suppressed while text fields, the comment editor or
  typed coordinate input are focused. Plain arrow-key navigation, tab
  switching and focus cycling work without a mouse.
- **Verification status.** Automated interaction tests cover the focus/role
  wiring; real screen readers, IME and keyboard-only play on installed builds
  are still open gates ([parity checklist](../gpui/parity-checklist.md#b-gates-that-need-installed-builds--the-user)).

## UI Theming and Assets

- **Design tokens.** [`theme.rs`](../../apps/ec-gpui/src/theme.rs) carries the
  Mantine dark palette (`DARK_0..DARK_9`), the blue primary and accent palettes,
  light/dark/auto mode, live accent, font-size scaling, board palettes and focus
  ring colors. All app colors are defined there; counters and default board
  presets match the Tauri app.
- **Icons.** Tabler outline SVG icons are embedded in
  [`assets/icons/`](../../apps/ec-gpui/assets/icons) (MIT; see `LICENSE` and
  `NOTICE-FontAwesome`) and rendered through `ui::icon`.
- **Piece sets and boards.** [`pieces.rs`](../../apps/ec-gpui/src/pieces.rs)
  embeds all 25 licensed 2D piece sets, each with a `NOTICE-*` file in
  `assets/pieces/` recording author, licence and source; sets with non-free or
  unclear terms are listed in `EXCLUDED_PIECE_SETS` and rejected by preference
  validation. The project is non-commercial: the maintainer accepted keeping
  all 25 sets (including optional CC BY-NC-SA Staunty) and changed the default
  to the freely licensed Cburnett set (`f4c57716`,
  [ADR-013](09_architecture_decisions.md#adr-013-non-commercial-asset-licensing-keep-all-piece-sets-default-cburnett-vision-model-as-optional-download)).
  The PolyForm Noncommercial ChessQ vision model is no longer bundled; it is an
  optional verified user download whose notice and licence files are embedded
  under `assets/vision/` and written beside the installed model (R-11 resolved).
  [`board_images.rs`](../../apps/ec-gpui/src/board_images.rs) embeds 27 2D board
  textures with the lila/pirouetti licence notice
  (`assets/board/NOTICE-board-images`). 3D board/piece mode was removed from
  both apps for licensing and stale 3D preferences normalise to 2D defaults
  ([ADR-007](09_architecture_decisions.md)).
- **Fonts.** [`fonts.rs`](../../apps/ec-gpui/src/fonts.rs) bundles Noto Sans
  Math (SIL OFL 1.1, `assets/fonts/OFL.txt`) and registers it with the text
  system so notation/report glyphs (for example U+2A71/U+2A72) render on every
  platform; it also picks an installed UI font with distinct bold/italic faces
  and attaches the symbol fallback chain to glyph-bearing elements.
- **Packaged resources.** Pieces, icons, translations and the vision
  notice/licence texts are compiled into the binary via GPUI's asset source;
  installed lookups for packaged `sound/` and `aixchess.duckdb_extension` go
  through [`resources.rs`](../../apps/ec-gpui/src/resources.rs) (env override →
  exe-relative → macOS Resources → `/usr/lib/ec-gpui`/`$APPDIR` → repo paths in
  development). The optional vision model resolves separately
  ([`vision_model.rs`](../../apps/ec-gpui/src/vision_model.rs)): `EC_VISION_MODEL`
  → `<profile>/models/chessq-lite-v4.safetensors` → repository dev copy only in
  debug builds; release builds never use repo paths.

## Testing Strategy

- **Unit and interaction tests.** `ec-gpui` has roughly 450+ unit tests
  (about 453 preview / 460 stable per the current tree) using GPUI's
  `TestAppContext`/visual test context, debug selectors and temp profiles. The
  shared crates have their own unit/integration tests under `crates/*/tests`.
- **Acceptance scenarios.** [`apps/ec-gpui/src/acceptance/`](../../apps/ec-gpui/src/acceptance/mod.rs)
  holds end-to-end interaction tests with disposable profiles, scripted
  engines/test doubles and no network: analysis edit/save/reopen/undo,
  auto-save conflict, welcome/Tauri import, database import/edit/export/cancel,
  timed Play with takeback/resign/timeout and engine cleanup, puzzles/resume
  and FSRS parity. They are mapped in
  [`docs/gpui/acceptance.md`](../gpui/acceptance.md) and run with the accepted
  cargo command in that file.
- **Parity fixtures.** TypeScript PGN snapshots are exported by
  `scripts/gpui/export-pgn-fixtures.ts` into
  [`tests/gpui/fixtures/pgn/cases.json`](../../tests/gpui/fixtures/pgn/cases.json)
  and checked by [`tests/parity.rs`](../../apps/ec-gpui/tests/parity.rs).
  `gpui-preview.yml` regenerates them and fails on diff. Fixture semantics and
  remaining comparison limits are in
  [`docs/gpui/pgn-fixtures.md`](../gpui/pgn-fixtures.md).
- **Local-engine tests.** [`tests/local_engine.rs`](../../apps/ec-gpui/tests/local_engine.rs)
  is `#[ignore]`d and requires `EC_UCI_ENGINE` pointing to a trusted local UCI
  engine (analysis, MultiPV, streaming). CI does not run ignored tests, so this
  is a developer/local gate.
- **Performance scenarios.** Opt-in `EC_GPUI_PERF` runs cover drag-under-analysis
  (manual or autodrag), `baseline-animate`, `large-pgn`, `db-scroll`, `memory`,
  `autosave` and `launch` ([`perf.rs`](../../apps/ec-gpui/src/perf.rs),
  [`perf_report.py`](../../apps/ec-gpui/scripts/perf_report.py)); the Python
  report tooling has its own tests (`test_perf_report.py`).
- **CI and quality ratchets.** `.github/workflows/gpui-preview.yml` runs
  formatting, clippy and tests for all shared crates and the app, checks that
  shared crates depend on neither `tauri` nor `gpui`, verifies fixture
  freshness and compiles the perf scripts. `gpui-release.yml` also tests before
  packaging the four targets. `.github/workflows/test.yml` enforces the
  TypeScript/`src-tauri` ratchets documented in
  [`quality/README.md`](../../quality/README.md): new code limits (complexity
  ≤ 10, functions ≤ 50 lines, files ≤ 400 lines, no `unwrap`/`expect`/`panic!`
  outside tests), diff coverage ≥ 90 %, mutation score ≥ 95 %, and gates that
  may only get stricter. Mutation tooling is described in
  [`MUTATION-TESTING.md`](../../MUTATION-TESTING.md).
- **Known coverage gaps.** `quality/baseline/rust.linux.json` is missing, and
  the quality/coverage/mutation ratchets do not yet cover `apps/ec-gpui` or the
  shared crates; GPUI runtime/perf coverage, installed-app platform checks and
  the x10 performance suite remain open gates
  ([parity checklist](../gpui/parity-checklist.md#c-what-ci-lacks)).

## Observability and Performance Measurement

- **Runtime logs.** A lightweight log file at `<profile>/logs/ec-gpui.log`
  appends timestamped messages (`append_log`,
  [`data.rs`](../../apps/ec-gpui/src/data.rs)). The Analysis → Logs sub-tab
  records GUI commands and engine events for the active tab in a bounded
  in-memory buffer with filter, search, refresh, CSV export and empty states
  ([`logs.rs`](../../apps/ec-gpui/src/logs.rs)). There is no analytics or crash
  reporting client; telemetry remains off the wire in GPUI.
- **Opt-in frame recorder.** [`perf.rs`](../../apps/ec-gpui/src/perf.rs) is
  inactive unless `EC_GPUI_PERF=<output.json>` is set. When enabled it records
  launch checkpoints (main entry → first frame → first board), frame intervals,
  per-frame main-thread work, background session-write totals, display refresh
  rate and scale factor, peak RSS, version/commit/OS/GPU, and writes a schema-v2
  JSON report on quit. `EC_GPUI_PERF_SCENARIO` selects `drag-analysis`
  (default), `baseline-animate`, `large-pgn`, `db-scroll`, `memory`, `autosave`
  or `launch`; `EC_GPUI_PERF_AUTODRAG=1` drives a scripted drag without a human.
- **Gate definition.** A drag run passes if raw p95 frame time ≤ 16.7 ms, or
  if it has 0 missed frames and paced p95 ≤ refresh interval + 0.5 ms
  (`gate_verdict` in [`perf.rs`](../../apps/ec-gpui/src/perf.rs) and
  `drag_gate` in [`perf_report.py`](../../apps/ec-gpui/scripts/perf_report.py)).
  A display configuration passes when all of its at least 10 runs pass
  (`REQUIRED_DRAG_RUNS`; 60 Hz at scale 1.00 and 2.00, default and flipped
  orientation).
- **Protocol and harness.** The full fixed-hardware protocol (inputs, engine
  settings, environment record, result tables) is in
  [`docs/gpui/measurement-protocol.md`](../gpui/measurement-protocol.md);
  automation lives in
  [`perf-suite-mac.py`](../../apps/ec-gpui/scripts/perf-suite-mac.py),
  [`perf-mac.sh`](../../apps/ec-gpui/scripts/perf-mac.sh) and
  [`gen-large-pgn.py`](../../apps/ec-gpui/scripts/gen-large-pgn.py).
- **Status.** Recorded measurements on an M4 Max at scale 2.0: warm launch
  222 ms vs Tauri 618 ms, RSS 153 MB vs 321 MB. On forced 60 Hz the empty
  `baseline-animate` scenario missed as many frames as the drag scenario
  (5/1796 vs 5 and 4) with about 0 ms of app work, so GPUI 0.3 macOS pacing,
  not app work, causes the misses. Judging the 60 Hz gate is deferred to a later
  version ([ADR-009](09_architecture_decisions.md)); the full ×10 suite at
  scales 1.0 and 2.0 on fixed hardware remains an open gate.

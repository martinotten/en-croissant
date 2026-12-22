# Quality Requirements

Quality requirements describe how well the functional backlog
([`04_product-backlog.md`](04_product-backlog.md)) must be fulfilled. Each
requirement below is written as a short Q42-style scenario (context/source,
stimulus, response, measurable acceptance criterion) and linked to the epics
and interfaces affected. Detailed scenario templates and the architecture-side
response measures are in
[`../architecture/10_quality_requirements.md`](../architecture/10_quality_requirements.md)
and the top quality goals are prioritised in
[`../architecture/01_introduction_and_goals.md`](../architecture/01_introduction_and_goals.md#quality-goals).

Priority order: **1) data integrity (Reliability), 2) responsiveness
(Performance), 3) functional parity, 4) security and privacy, 5)
maintainability/separability.** Known open gates are tracked as R.1–R.9 in
[`04_product-backlog.md#release-readiness-non-functional-backlog`](04_product-backlog.md#release-readiness-non-functional-backlog).

## Functional Suitability

### QR-1: Workflow parity before the default switch

**Scenario.** Before Kingfisher becomes the default, the product owner reviews
every workflow row in the [parity checklist](../gpui/parity-checklist.md#routes-and-user-workflows)
(Routes 1–17, BoardsPage behaviors, 37 keymap actions, Tauri command/event
groups).
**Measure.** Each row is implemented with named automated evidence in GPUI or
has an explicitly approved exception/waiver; the [default-switch gates](../gpui/packaging.md#default-switch)
and release readiness (R.1–R.8) are green; no known data-loss issue remains.
**Links.** Epics [1](04_product-backlog.md#epic-1-analyse-and-annotate-games)–[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
scope [IF-1](03_scope.md#interfaces); architecture
[ADR-001](../architecture/09_architecture_decisions.md).

### QR-2: Annotated PGN round-trip fidelity

**Scenario.** A user opens an annotated PGN containing nested variations,
comments (raw rich markup), NAGs including unknown/symbolic glyphs, eval and
shape metadata, custom FEN setup, castling, promotions, long comments or
malformed/empty input, edits it and saves/reopens it.
**Measure.** `ec-domain` parse/edit/export round-trips the 14 committed
TypeScript fixtures and the additional malformed/edge cases in
`apps/ec-gpui/tests/parity.rs`; export options match React; WDL stays
memory-only so React-compatible PGN output remains byte-identical for trees
without WDL; saving re-parses and semantically compares before writing.
Documented residual gap: token-stream lexer API, typed `GameHeaders` and
malformed-input fuzzing beyond the corpus.
**Links.** Epic [1](04_product-backlog.md#epic-1-analyse-and-annotate-games)
(Feature 1.2), Epic [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving);
[`pgn-fixtures.md`](../gpui/pgn-fixtures.md).

### QR-3: Analysis, report and training schedule parity

**Scenario.** A game report is generated with the saved engine settings and
time/depth/nodes mode, and a repertoire practice review is scheduled with fixed
time.
**Measure.** Report defaults and annotations (accuracy/ACPL, NAGs, `[%eval ...]`
comments, summary, eval chart including stored WDL when available) match React
behaviour (`review::flow_tests::*`, `report::tests::*`); practice schedules
match the committed `ts-fsrs` fixture exactly
(`crates/ec-practice/tests/parity.rs`, `crates/ec-practice/tests/fsrs_parity.rs`,
`acceptance::puzzles::practice_review_schedule_matches_ts_fsrs_fixture`);
puzzles do not force FSRS scheduling.
**Links.** Epic [2](04_product-backlog.md#epic-2-engine-analysis), Epic
[6](04_product-backlog.md#epic-6-puzzles-and-repertoire-training).

## Performance Efficiency

### QR-4: Responsive board under engine analysis

**Scenario.** On release builds and fixed hardware, Stockfish is analysing
(`Threads=1`, `Hash=64`, `MultiPV=1`, `go infinite`) while a scripted drag loop
runs on the board at display scales 1.0 and 2.0 (1.5 where offered), both
orientations.
**Measure.** The per-run gate is **PASS** if raw frame `p95_ms ≤ 16.7 ms`, or
`missed_frames == 0` and `p95_paced_ms ≤ refresh_interval_ms + 0.5 ms`; the
configuration passes when all ≥ 10 runs pass (protocol in
[`measurement-protocol.md`](../gpui/measurement-protocol.md), recorder
`apps/ec-gpui/src/perf.rs`). The **60 Hz frame-pacing judgement is deferred to
a later version** (2026-12-21, [ADR-009](../architecture/09_architecture_decisions.md)):
it is recorded but does not block the first stable release because forced 60 Hz
on ProMotion misses frames even in the empty `baseline-animate` scenario with
about 0 ms app work. The full Mac suite at both scales is open (R.1).
**Links.** Epic [1](04_product-backlog.md#epic-1-analyse-and-annotate-games), Epic
[2](04_product-backlog.md#epic-2-engine-analysis); top quality goal 2 in
[architecture section 1](../architecture/01_introduction_and_goals.md#quality-goals).

### QR-5: Launch time and memory not worse than Tauri

**Scenario.** The same commit's release binaries (Tauri baseline and GPUI) are
launched on the same fixed hardware with isolated profiles; cold and warm
launch, first frame/first board and peak RSS are sampled.
**Measure.** Median/p95 cold launch (10 runs, 20 if variance > 15 %) and warm
launch (20 runs) plus peak memory are no worse than Tauri. Already measured on
an M4 Max at scale 2.0: **warm launch 222 ms vs Tauri 618 ms**, **RSS 153 MB vs
321 MB**. Large-PGN, database-scroll and memory scenarios are implemented but
the full fixed-hardware comparison matrix is open (R.1).
**Links.** Scope [IF-14](03_scope.md#interfaces); Epic
[3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving), Epic
[4](04_product-backlog.md#epic-4-game-databases); [ADR-009](../architecture/09_architecture_decisions.md).

### QR-6: Background work does not stall the UI

**Scenario.** While the board runs, the user opens a deterministic 10,000-game
PGN, scrolls the database games table, triggers auto-save on a large PGN every
2 seconds, switches tabs or cancels a long database import.
**Measure.** Session snapshots are written off the UI thread in sequence order
(newest snapshot wins, [ADR-011](../architecture/09_architecture_decisions.md));
auto-save I/O runs on the background executor (target: no saving-attributable
frame above 50 ms in the autosave scenario); large PGN open reports
`t_board`/`t_indexed`; database scroll reports p50/p95/p99/max frame times and
peak RSS; blocking parsing/database/vision work runs via
`cx.background_spawn` or owned Tokio runtimes, never on the GPUI foreground
thread; stale results are dropped by generation.
**Links.** Epics [2](04_product-backlog.md#epic-2-engine-analysis),
[3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
[4](04_product-backlog.md#epic-4-game-databases); [ADR-004](../architecture/09_architecture_decisions.md),
[ADR-011](../architecture/09_architecture_decisions.md);
[`measurement-protocol.md`](../gpui/measurement-protocol.md).

## Compatibility

### QR-7: Platform portability across four release targets

**Scenario.** A release build is installed or extracted on each supported
desktop target.
**Measure.** The four release targets build, package and (when installed-build
gates R.2 pass) run the core workflows: **macOS arm64 (aarch64)**, **macOS
x64**, **Windows x64 (NSIS)** and **Linux x64 (`.deb`/AppImage, X11 and
Wayland)**; per-target AIX DuckDB extension, sounds, icons and assets resolve through
`resources.rs`, and the optional ChessQ model resolves through `vision_model.rs`
(profile download or debug-only repo copy); fractional scaling/GPU/driver handling
is checked on representative hardware; Linux X11 and Wayland both work
(`gpui-release.yml` matrix, `docs/gpui/packaging.md`). Current automated
coverage is Linux CI plus local Xvfb; the installed runtime matrix is open
(R.2).
**Links.** Scope [IF-12](03_scope.md#interfaces), [IF-14](03_scope.md#interfaces);
Epic [10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
[`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md).

### QR-8: Coexistence with Tauri and preview; upgrade and rollback

**Scenario.** A user has the shipping En Croissant (Tauri) app and/or the GPUI
preview installed and installs stable **Kingfisher**; later they roll back to
preview or an earlier Kingfisher build while the Tauri app remains unaffected.
**Measure.** Stable uses distinct bundle id `io.github.martinotten.kingfisher-chess`, scheme
`kingfisher-chess://` only, profile `kingfisher-chess`, package `kingfisher-chess`, repo
`martinotten/kingfisher-chess` and tags `kingfisher-chess-v*`; preview keeps
`org.encroissant.preview`/`ec-gpui-preview`/`encroissant-preview://`; Tauri
keeps `org.encroissant.app`/`encroissant://`/`v*` and its updater feed/keys.
The first stable launch copies the preview profile via a staged, fsynced,
JSON/size/hash-verified atomic copy with `profile_migration.json`, leaving
preview untouched as backup; the Tauri profile is never read or written and
there is no Tauri import (users add databases manually, guided by the
Databases help note and read-only Open database); installed coexistence and
rollback rehearsals are open (R.2).
**Links.** Epic [9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri),
Epic [10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
scope [IF-13](03_scope.md#interfaces); [ADR-006](../architecture/09_architecture_decisions.md),
[ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant).

### QR-9: Polite, compatible external service clients

**Scenario.** The app calls Lichess, Chess.com, chessdb.cn, FIDE, the
encroissant.org catalogs or GitHub releases.
**Measure.** Every request uses the identifiable User-Agent
`Kingfisher/<version> (https://github.com/martinotten/kingfisher-chess)` and
`run_in_tokio` HTTP transport; Lichess OAuth uses PKCE client
`io.github.martinotten.kingfisher-chess`; explorer requests debounce (50 ms), cache and drop
stale responses; rate-limit (with `Retry-After`), 401 and network errors show
React-style feedback; Lichess explorer requires an available token; upstream
catalog hosts remain unchanged ([ADR-008](../architecture/09_architecture_decisions.md));
network-disabled mode makes no requests (cache hits are also gated at panel
level); update checks read only the channel's release list and never download
or install.
**Links.** Scope [IF-5](03_scope.md#interfaces)–[IF-10](03_scope.md#interfaces);
Epics [2](04_product-backlog.md#epic-2-engine-analysis),
[7](04_product-backlog.md#epic-7-online-accounts-and-imports),
[8](04_product-backlog.md#epic-8-engine-and-resource-management),
[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation).

## Usability and Accessibility

### QR-10: Accessible, keyboard-operable desktop UI

**Scenario.** A keyboard-only or assistive-technology user operates the app:
tabs, dialogs, settings, file browser, analysis board, comments, live play and
native menus/dialogs.
**Measure.** Focus rings/order and dialog opener restoration are verified
(`shell::tests::tab_bar_focus_order_*`,
`data::tests::about_dialog_focus_order_and_opener_restore`,
`pages::files::tests::files_dialog_focus_order_and_escape_restore_opener`,
`pages::settings::tests::settings_keyboard_tab_order_reaches_sections_and_first_control`);
controls carry accessible roles/labels/tooltips; Tab moves between board and
comment field; keyboard-only play, IME/Unicode input, clipboard edge cases,
screen readers (VoiceOver, Narrator, Orca) and native dialogs/portal must be
exercised on installed builds (open gate R.2; automated coverage is not
sufficient yet).
**Links.** Epic [1](04_product-backlog.md#epic-1-analyse-and-annotate-games),
Epic [5](04_product-backlog.md#epic-5-play-against-engines), Epic
[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation)
(Feature 10.5); scope [IF-1](03_scope.md#interfaces), [IF-12](03_scope.md#interfaces).

### QR-11: Localisation in 17 locales with safe fallback

**Scenario.** A user selects any supported interface language or an existing
preview profile has a stored locale; a key is missing from a catalog or a
GPUI-only string is not translated.
**Measure.** All **17** locales embedded verbatim from `src/translation/*.json`
(en, en-GB, de, fr, es-ES, it-IT, pt-PT, pl-PL, cs-CZ, ru-RU, uk-UA, be-BY, nb-NO,
tr-TR, ko-KR, zh-CN, zh-TW) are listed and usable; locale tags such as `de-AT`
or `fr_FR` canonicalise; missing keys and unknown locales fall back to English
without empty strings; GPUI-only strings use `fallback_pairs()` for en/de/fr
otherwise English; the choice persists in `preferences.locale` and is
validated/mapped when preferences load
(`ec_i18n::tests::embeds_all_sixteen_react_locales`, `i18n::tests::*`).
**Links.** Epic [9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri),
Epic [10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation)
(Feature 10.4); scope [IF-1](03_scope.md#interfaces).

### QR-12: Native desktop integration and configurable input

**Scenario.** A user launches the app by double-clicking a `.pgn`, via CLI or
`file://`, via a channel deep link while another instance is running, changes
shortcuts, or restarts with a saved window position on a changed display.
**Measure.** Window state persists in `window.json` and clamps to a visible
display; a second launch forwards arguments over the loopback socket with a
random token file (mode 0600/0700 on Unix, validated size/argument/cwd limits,
no shell) and exits; CLI/`file://` and `kingfisher-chess://import?url=…` /
`encroissant-preview://import` links parse strictly and reject unsupported
hosts/schemes; all 37 Tauri keymap actions are mapped, editable with conflict
validation and applied live, with text inputs suppressing global shortcuts;
native menus on macOS plus in-app fallback cover the same actions; `.pgn`
association and deep-link registration on installed builds are open (R.2).
**Links.** Epic [10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation)
(Features 10.1–10.2, 10.4); scope [IF-12](03_scope.md#interfaces); Epic
[3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving).

## Reliability

### QR-13: Data integrity for files, databases and profiles

**Scenario.** The user edits a PGN game, a multi-game PGN, a legacy Latin-1
PGN, a read-only file, a database-origin game or an untitled tab; auto-save is
on or off; another program changes the file on disk; the tab is closed or the
app quits while edits are pending.
**Measure.** Only Ctrl/Cmd+S and auto-save overwrite the opened file and only
atomically (same-directory temp file, fsync, rename; permissions preserved;
canonical path fixed at open; symlink target swap refused); Save As is
no-clobber (never overwrites existing files or symlinks); in a multi-game PGN
only game N's byte range changes and all other bytes (comments, whitespace,
mixed/CRLF line endings, BOM) stay byte-identical; serialized PGN is
re-parsed/compared before writing; external-change fingerprint (length, mtime,
content hash) conflict, read-only and unencodable legacy files write nothing
and surface explicit actions; failed auto-save pauses with a non-modal notice
(Overwrite only on explicit click for external change); untitled/Play/puzzle
tabs are never auto-saved; corrupt `tabs.json` is quarantined as
`tabs.json.corrupt-<timestamp>` (never deleted) and reported; database files
outside `<profile>/databases` are read-only; the Tauri profile is never read
or modified.
**Links.** Epics [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
[4](04_product-backlog.md#epic-4-game-databases),
[9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri); scope
[IF-2](03_scope.md#interfaces)–[IF-3](03_scope.md#interfaces),
[IF-13](03_scope.md#interfaces); [ADR-005](../architecture/09_architecture_decisions.md);
top quality goal 1 in [architecture section 1](../architecture/01_introduction_and_goals.md#quality-goals).

### QR-14: Session persistence and crash resilience

**Scenario.** The app is terminated or restarted with many open tabs, unsaved
trees, a corrupt `tabs.json`, a missing origin file, a live Play tab or a
Mosaic layout.
**Measure.** Session writes are debounced (~300 ms), atomic and off the UI
thread, sequence-ordered so the newest snapshot wins; trees (including unsaved
edits), dirty flags, origins, fingerprints, orientation, current position,
active tab, side-panel tab and wide/compact layouts restore; a missing origin
keeps the tree marked unsaved; corrupt files are moved aside and reported; old
or damaged layouts repair without quarantine; a missing fingerprint makes dirty
tabs conflict on first save; restored live Play tabs are reviewable finished
snapshots without engines/clocks (known limitation); final state is flushed on
quit; profile writes are chained so they land in order.
**Links.** Epics [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
[5](04_product-backlog.md#epic-5-play-against-engines),
[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
[ADR-011](../architecture/09_architecture_decisions.md).

### QR-15: Preview→stable profile migration safety and rollback

**Scenario.** An existing preview user upgrades to stable Kingfisher; the
preview profile is missing, partial, has legacy JSON or an interrupted copy
happens. En Croissant (Tauri) import/export was removed by decision 2026-12-21
(ADR-014).
**Measure.** Preview→stable copies known stores via a private staging
directory, fsync, JSON/size/hash verification and atomic rename with a
`profile_migration.json` marker, leaving `ec-gpui-preview` untouched; any
failure leaves the target profile untouched and falls back to the clean welcome
screen; existing preview profile JSON (`preferences.json`, `databases.json`,
`puzzles.json`, `practice/*`, `tabs.json`/layout) still loads
(`existing_preview_*` tests); the Tauri profile is never read or written and
there is no Tauri import/exporter snapshot; rollback runbook is documented in
[`packaging.md#default-switch`](../gpui/packaging.md#default-switch); the real
Tauri-profile rehearsal gate was removed with the import.
**Links.** Epic [9](04_product-backlog.md#epic-9-migration-from-en-croissant-tauri);
scope [IF-13](03_scope.md#interfaces); [ADR-006](../architecture/09_architecture_decisions.md),
[ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant);
[`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md#data-migration-and-rollback).

### QR-16: Engine and job lifecycle without leaks or stale results

**Scenario.** A user starts analysis, switches positions rapidly, closes a tab
mid-search, aborts a live game while an engine thinks, quits during a report or
database job, or an analysis engine fails at startup.
**Measure.** Engines (local/remote profiles) never auto-start; analysis results
are tagged by tab/request generation and stale or foreign events are ignored;
cancellation during startup/search/shutdown ends cleanly; mailbox coalesces
intermediate evaluations but preserves move order, terminal results and errors;
closing a Play tab or quitting aborts the game, stops clocks and reaps engine
processes (including helper processes; Windows orphan-engine cleanup is part of
open gate R.2); report/database jobs run off the UI thread with progress and
Cancel; cancellation leaves a usable state (report leaves tree unchanged,
partial database refreshed/reopened); handshake failures report without
leaking processes.
**Links.** Epics [2](04_product-backlog.md#epic-2-engine-analysis),
[4](04_product-backlog.md#epic-4-game-databases),
[5](04_product-backlog.md#epic-5-play-against-engines),
[8](04_product-backlog.md#epic-8-engine-and-resource-management); scope
[IF-4](03_scope.md#interfaces); [ADR-004](../architecture/09_architecture_decisions.md).

## Security and Privacy

### QR-17: Offline-first operation, network kill switch and user autonomy

**Scenario.** The user disables network access in Settings, or works without a
network connection; the app starts up, opens files/databases, analyses with a
local engine, plays, trains and checks for updates.
**Measure.** All core workflows (board, PGN files, local analysis, databases,
puzzles/practice, local play, settings) work offline; the Settings network
toggle gates all external requests (catalog, explorer, tablebase, cloud/remote
engines including cache hits at panel level, accounts/downloads, FIDE, update
check); nothing downloads, connects or starts an engine without explicit user
action; there is no analytics/telemetry client in GPUI (`telemetry_enabled`
is persisted but sends nothing); request bodies/URLs for credentials
are never logged; no debug mock backend is active in release builds;
application start never opens a Tauri profile.
**Links.** Epics [2](04_product-backlog.md#epic-2-engine-analysis),
[7](04_product-backlog.md#epic-7-online-accounts-and-imports),
[8](04_product-backlog.md#epic-8-engine-and-resource-management),
[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
scope [IF-5](03_scope.md#interfaces)–[IF-13](03_scope.md#interfaces);
[ADR-012](../architecture/09_architecture_decisions.md).

### QR-18: Credential and token protection

**Scenario.** A user signs in to Lichess/Chess.com or stores a personal token;
the OS credential store is unavailable; the user signs out.
**Measure.** Tokens are stored only through `KeyringCredentialStore` under
service `org.encroissant.accounts` (kept for now, [ADR-008](../architecture/09_architecture_decisions.md));
if the OS keychain is unavailable the UI explains the fix and never falls back
to plaintext; `accounts.json` contains token-free sessions
(`access_token` skipped by serde); sign-out deletes the credential from the
store and removes the account; profile stores stay token-free and no migration
snapshot/export exists to carry credentials; public accounts work without a
keychain; the Lichess OAuth client id is `io.github.martinotten.kingfisher-chess`.
**Links.** Epic [7](04_product-backlog.md#epic-7-online-accounts-and-imports);
scope [IF-5](03_scope.md#interfaces), [IF-11](03_scope.md#interfaces).

### QR-19: Untrusted launch and single-instance input

**Scenario.** The app is started with crafted CLI arguments, `file://` URLs,
deep links on an untrusted host/scheme, malformed percent-encoding, or connects
to the single-instance listener with a forged token or oversized payload.
**Measure.** CLI/`file://`/deep-link parsing rejects unsupported schemes/hosts,
bad encodings, control characters and invalid paths without executing anything;
deep links accept only the `import` host and a game URL; single-instance
forwarding uses a random token file in the profile directory (mode 0600/0700
on Unix), validated size/argument/cwd limits, base64 argv/cwd and no shell
execution; a failed listener bind degrades gracefully; IME/Unicode editing and
clipboard handling preserve text safely.
**Links.** Epic [3](04_product-backlog.md#epic-3-files-sessions-and-safe-saving),
Epic [7](04_product-backlog.md#epic-7-online-accounts-and-imports), Epic
[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation)
(Feature 10.2); scope [IF-12](03_scope.md#interfaces).

## Maintainability

### QR-20: Separable, UI-framework-free core

**Scenario.** A contributor changes or adds chess, database, engine, account,
puzzle, practice, i18n or sound logic.
**Measure.** Logic lives in the shared crates (`ec-domain`, `ec-services`,
`ec-db`, `ec-game`, `ec-accounts`, `ec-puzzles`, `ec-practice`, `ec-i18n`,
`ec-sound`) as path dependencies with **no** `tauri`/`gpui`
dependencies (CI checks the dependency trees); both shells call the services
directly; GPUI foreground state is owned by one `Workspace` entity while
service Tokio runtimes and generation tagging isolate background work
([ADR-003](../architecture/09_architecture_decisions.md),
[ADR-004](../architecture/09_architecture_decisions.md));
[`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md) records what moves where; the
UI can be removed/replaced without rewriting the core.
**Links.** Epic [1](04_product-backlog.md#epic-1-analyse-and-annotate-games)–[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
top quality goal 5 in
[architecture section 1](../architecture/01_introduction_and_goals.md#quality-goals).

### QR-21: Automated tests, quality ratchets and coverage

**Scenario.** A contributor opens a pull request touching TypeScript,
`src-tauri` Rust, shared crates or `apps/ec-gpui`.
**Measure.** CI runs TypeScript tests/lint, `src-tauri` Rust quality/coverage/
mutation ratchets, shared-crate and GPUI fmt/clippy/tests, and the PGN fixture
parity runner; quality limits for new code: complexity ≤ 10, ≤ 50
lines/function, files ≤ 400 lines, no `unwrap` outside tests in `src-tauri`,
diff coverage ≥ 90 %, mutation ≥ 95 % (`quality/README.md`,
`quality/README.md`); GPUI tests (≈452 preview / ≈459 stable unit tests plus
acceptance and parity fixtures) cover analysis, databases, Play, puzzles/
practice, preview-profile compatibility, saving and settings; acceptance scenarios in
[`acceptance.md`](../gpui/acceptance.md) are kept green. Open gaps: the Rust
Linux baseline file is missing and quality/coverage/mutation ratchets do not
yet cover `apps/ec-gpui`/shared crates (R.5).
**Links.** Epics [1](04_product-backlog.md#epic-1-analyse-and-annotate-games)–[10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
[`quality/README.md`](../../quality/README.md);
[`quality/README.md`](../../quality/README.md); `.github/workflows/gpui-quality.yml`,
`.github/workflows/gpui-preview.yml`.

## Licensing and Attribution Compliance (Q42)

### QR-22: Licence-compatible assets and upstream attribution

**Scenario.** The app is packaged or released with bundled piece sets, board
textures, icons, fonts, sounds or derived source code, or downloads the
optional vision model after user consent.
**Measure.** Every bundled asset has a recorded licence and carries a
NOTICE/licence reference. The maintainer accepted the non-commercial-asset
resolution on 2026-12-21 ([ADR-013](../architecture/09_architecture_decisions.md)):
all 25 licensed 2D piece sets remain (including Staunty, CC BY-NC-SA 4.0, and
other notices in `assets/pieces/`), the default is the freely licensed Cburnett
set (`f4c57716`), and the PolyForm Noncommercial ChessQ model is no longer
shipped in GPUI installers—it is an explicit, network-gated, checksum-verified
optional download with notices embedded in `apps/ec-gpui/assets/vision/` and
written beside the installed model. References: Tabler icons MIT
(`assets/icons/LICENSE`), board textures licence notice; the non-free Lichess
Staunton 3D set is removed from both apps and stale preferences normalise to
licensed 2D defaults ([ADR-007](../architecture/09_architecture_decisions.md));
the project stays GPL-3.0 with upstream credit "Based on En Croissant by
Francisco Salgueiro" in About/attribution; the trademark question for
the Kingfisher name is handled by the maintainer outside this repository.
**Links.** Scope [IF-14](03_scope.md#interfaces); Epic [10](04_product-backlog.md#epic-10-desktop-integration-and-personalisation);
[`README.md`](../../README.md); [`docs/requirements/09_assets.md`](09_assets.md).

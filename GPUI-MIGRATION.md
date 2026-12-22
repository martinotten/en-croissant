# En Croissant: GPUI migration plan

> **Historical.** The React/Tauri app was removed on 2026-12-22
> ([ADR-016](docs/architecture/09_architecture_decisions.md#adr-016-remove-the-reacttauri-app-before-the-release-gates-pass)).
> Paths under `src/` and `src-tauri/` refer to the upstream repository.

**Proposal:** Build a second desktop executable alongside the shipping Tauri app.
Keep React as the release default and behavior reference until the native app
passes the gates below. Target the current desktop platforms and workflows.
Defer redesign, web/mobile clients, and database format changes.

**First decision:** Can a packaged GPUI build open a real annotated PGN, navigate
variations, accept a move, and stream analysis responsively on every release
target? Answer this before committing to the full rewrite. Use disposable
profiles, read-only inputs, and in-memory edits for this milestone.

## What moves where

| Current implementation                                                                                           | Proposed owner                                                                                                                                                                          |
| ---------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/domain`, `src/application`, `src/state/store/tree.ts`, chessops                                             | `crates/ec-domain`: pure Rust move tree, PGN semantics, annotations, navigation, undo and training rules. Use the existing shakmaty and pgn-reader dependencies where behavior matches. |
| `src-tauri/src/main.rs` (`AppState`, `build_specta`), `chess`, `engine`, `game`, `db`, `pgn`, `puzzle`, `vision` | `crates/ec-services`: reusable Rust services, typed requests, errors and events. Extract one use case at a time. Leave Tauri commands, Specta exports and plugin calls in `src-tauri`.  |
| React routes, Mantine, Jotai/Zustand, Mosaic, Chessground, Tiptap and charts                                     | `apps/ec-gpui`: GPUI views, actions, focus, layout, board, editor and plots. Reuse compatible assets and translation catalogs.                                                          |
| Tauri plugins, browser APIs and platform startup                                                                 | Shell-specific adapters for paths, dialogs, clipboard, audio, URLs, credentials, window state, updates and application lifecycle.                                                       |

Use Cargo path dependencies initially so existing Tauri build commands and
lockfile paths stay valid. Both executables call the same Rust services directly.
Each owns its event loop. Keep both UI frameworks out of the shared crates;
check their dependency trees in CI. Keep the existing bindings freshness test
passing as commands become wrappers.

### Runtime and state

- One GPUI workspace entity owns navigation, tab order, selection and split
  layout. Each tab owns a document entity and its subscriptions. Board and
  notation render the same position; dragging, hover and focus stay view-local.
  Bind menus, shortcuts and buttons to the same actions.
- Keep live game legality and clocks authoritative in `GameManager`. Route
  analysis edits through the domain tree. Test their interaction separately.
- Run existing async services on an owned Tokio runtime. Keep blocking database,
  parsing and inference work off the UI thread. Deliver typed events to GPUI
  through bounded channels. Coalesce intermediate evaluations per analysis
  request; preserve move order, terminal events and errors.
- Tag results with tab and request generation. Ignore stale results after
  navigation. On confirmed close, cancel jobs, unsubscribe, abort the game and
  reap engines. Test cancellation during startup and application shutdown.

## Delivery sequence

### 0. Establish the baseline

1. Make a parity checklist from `src/routes`, `src/components/tabs/BoardsPage.tsx`,
   `build_specta`, `src/state/keybinds.ts` and `e2e/*.spec.ts`. For each workflow
   record the existing test, native equivalent, platform coverage and status.
2. Export deterministic TypeScript fixtures for PGN → tree → edits → PGN,
   including nested variations, comments, NAGs, arrows, custom starting FEN,
   promotions, castling and malformed input. Compare ordered trees, positions
   and preserved metadata, allowing documented formatting differences.
3. Measure release builds on fixed hardware and inputs: cold launch, time to
   first board, drag frame times during analysis, large PGN open, database
   scrolling and peak memory. Record engine settings and display scale.

### 1. Prove the board and service boundary

Deliver as independently reviewable changes:

1. Add `apps/ec-gpui` with pinned compatible `gpui` and `gpui_platform` versions,
   a window, asset loading, file picker and CI builds. Follow the
   [standalone setup](https://gpui.rs/docs/). Test macOS arm64/x64, Windows x64,
   and Linux x64 under X11 and Wayland. Verify GPU and driver requirements on
   representative machines, including older hardware.
2. Implement the fixture-backed PGN reader and navigation subset. Separate
   file indexing in `src-tauri/src/pgn.rs` from editable tree construction.
   Render a move list and board with shared selection, flip, click, drag,
   keyboard navigation, legal destinations, promotion and variation creation.
   Test hit detection at fractional scale and in both orientations.
3. Extract one UCI analysis path from `chess`/`engine`, replacing Tauri event
   emission with a typed sink. Exercise it through both shells with a scripted
   engine and smoke-test a local engine. Switch positions rapidly and close
   the tab mid-search.
4. Package a preview. Prototype the other high-risk controls: editable Unicode
   comments with IME and clipboard, a virtualized game table, and resizable
   panels. Decide which controls to build or adopt after checking GPUI version
   compatibility, accessibility and license terms.

**Gate:** Fixtures pass for the supported subset; no stale evaluations or orphan
processes; installed builds work across the matrix. Proposed performance target:
p95 drag frame time ≤16.7 ms at 60 Hz under analysis, with startup and memory
compared to baseline. Record regressions and missing platform capabilities,
then decide whether to proceed, address blockers or retain Tauri. Estimate
remaining work from this milestone.

### 2. Make analysis usable end to end

Build shared controls, themes, localization, focus traversal, screen-reader
labels and configurable shortcuts alongside their first consumers. Add home,
multiple tabs, reorder/splits, settings, files and recent files. Complete tree
editing, annotations, rich comments, board setup, image import/export, engine
management, multi-PV, evaluation plots and reports. Implement Save As
(no-clobber) and the safe in-place save rule: Ctrl/Cmd+S or auto-save (when
enabled) overwrite the opened file in place, safely; Save As is no-clobber;
nothing else overwrites existing files.

**Gate:** Open, edit, save and reopen the same game in both apps without losing
variations or annotations. Verify undo/redo, failed writes, dirty-close
confirmation, selection repair and independent concurrent tabs. Exercise IME,
keyboard-only play and screen readers on installed builds.

### 3. Complete the remaining workflows

After phase 2, these areas can proceed independently:

| Area                 | Acceptance scenario                                                                                                                                                                                  |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Databases            | Import a PGN into a disposable DuckDB database, search a position, browse players and tournaments, edit a game, export a collection, cancel a long job and reopen. Test legacy conversion on copies. |
| Play                 | Start a timed game with an engine, exercise premoves, takeback, resignation and timeout, then close during engine thinking. Verify clocks, sounds and cleanup.                                       |
| Puzzles and practice | Load a puzzle database, filter themes, solve and resume. Compare review schedules with fixed-time `ts-fsrs` fixtures.                                                                                |
| Accounts and imports | Sign in, handle OAuth callback, import Lichess and Chess.com games, retry a failed request and sign out. Verify privacy preferences.                                                                 |

## Data migration and rollback

Start the exporter in phase 1. Require migration rehearsals before enabling
writes to existing libraries.

- Ship a versioned, allowlisted export in the Tauri app while it can read
  `localStorage` and `sessionStorage`. Include preferences, keybindings,
  recent files and custom paths from `src/utils/directories.ts`. Offer an
  explicit snapshot of open tabs and unsaved trees **before closing**. Read
  pending writes through `treeSessionStorage.getItem`. Already-discarded
  sessions cannot be recovered.
- Exclude access tokens (`src/utils/session.ts`); require reauthentication
  and use the OS credential store. Treat snapshots as private user data.
- Validate imports into a separate native profile. Test `tree-session-v0.json`
  and `legacy-shape-a0.json`, missing directories, invalid values, repeat
  imports and interrupted writes. Show skipped data and allow retry. Support
  manual folder selection for users who missed the exporter release.
- Preserve existing PGNs, engine configuration, puzzle files and databases.
  Use copies for previews. Before enabling shared writes, enforce exclusive
  access, create verified backups and test reopening with the old app. Keep
  the old profile intact. On rollback, export new edits, close GPUI and reopen
  Tauri; restore backups only after reconciling changes.

## Release gate

Keep Vitest, Playwright and Rust checks running for the shipping client. Add
shared fixture tests, service integration tests and [GPUI interaction
tests](https://gpui.rs/docs/concepts/testing/). Use installed-app tests for
GPU rendering, file dialogs, accessibility, deep links and process cleanup.

Mirror `.github/workflows/release.yml` and `src-tauri/tauri.conf.json`: package
the target-specific AIX extension, vision models, sounds, icons and UI assets.
Verify signing, notarization where applicable, CLI file opening, single-instance
forwarding and `encroissant://` registration. Isolate preview identifiers,
URL handlers and update feeds. Rehearse a signed upgrade from Tauri and a
downgrade; provide a signed manual installer if updater formats differ.

Release an opt-in beta first. Switch the default only after every checklist
item passes or has an explicitly approved exception, migration and rollback
pass on all targets, and no known data-loss issues remain. There is no Tauri
fallback window (decided 2026-12-21): remove the web frontend, bindings and
Tauri packaging together with the default switch, after a final audit of
asset preparation, translation tooling and test coverage.

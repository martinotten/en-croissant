# ec-migration

UI-free importer for the Tauri shipping app's versioned migration export and
for a user-selected Tauri app-data folder (manual migration fallback). It
validates data, drops credentials, and produces a typed `ImportPlan` plus an
`ImportReport` for the GPUI migration wizard. There are no Tauri, Specta or
GPUI dependencies; the crate depends on `ec-domain` and `ec-practice` by path.

The exporter contract lives in
`src/application/migration/exportMigration.ts`:
`format = "encroissant-migration"`, `version = 1`.

## Snapshot support matrix

Snapshot `localStorage` values are strings (JSON-encoded by Jotai for most
keys, raw for Mantine's color scheme). Every key is validated and reported on
its own: an invalid value skips only that key. Unknown versions/formats reject
the snapshot as a whole with a clear error. Unknown keys and credential-looking
keys are dropped and reported (key paths only, never values).

### `localStorage` keys (allowlist from the exporter)

| Exported key | GPUI target / disposition |
| --- | --- |
| `show-dests` | **Mapped** → `GpuiPreferencesPatch.show_dests` |
| `move-highlight` | **Mapped** → `GpuiPreferencesPatch.move_highlight` |
| `piece-set` | **Mapped** → `GpuiPreferencesPatch.piece_set` for the 25 licensed 2D sets; removed 3D piece set names map to the default `staunty` and are reported unsupported (removed for licensing); other valid unlicensed Tauri 2D sets are reported unsupported; unknown names are invalid |
| `board-image` | **Mapped** → `GpuiPreferencesPatch.board_image` and `.theme`: `gray.svg`→`gray`; `blue*`→`blue`; `wood*/maple*/leather/brown/olive`→`walnut`; `green*`→`sage`; removed 3D board names map to the default 2D `gray.svg` / `gray` and are reported unsupported (removed for licensing); unknown names are invalid |
| `move-notation` | **Mapped** → `GpuiPreferencesPatch.notation` for `letters` / `symbols`; `lan` reported unsupported |
| `coverage-min-games` | **Mapped** → `ImportPlan.practice.coverage_min_games` (existing `ec-practice` constant key) |
| `practice-auto-difficulty` | **Mapped** → `ImportPlan.practice.auto_difficulty` via `ec_practice::PracticeAutoDifficulty` |
| `puzzle-db` | **Mapped** → `ImportPlan.puzzles.selected` (`string \| null`) |
| `hide-puzzle-rating` | **Mapped** → `ImportPlan.puzzles.hide_rating` |
| `progressive-puzzles` | **Mapped** → `ImportPlan.puzzles.progressive` |
| `puzzle-jump-immediately` | **Mapped** → `ImportPlan.puzzles.jump_immediately` |
| `track-puzzle-time` | **Mapped** → `ImportPlan.puzzles.track_time` |
| `puzzle-ratings` | **Mapped** → `ImportPlan.puzzles.min_rating` / `max_rating` (ascending u16 pair) |
| `puzzle-theme` | **Mapped** → `ImportPlan.puzzles.theme` (`string \| null`) |
| `reference-database` | **Mapped** → `ImportPlan.databases.reference` (target: GPUI `databases.json`) |
| `keybinds` | **Mapped** per action → `GpuiPreferencesPatch.shortcuts` (see below; invalid entries skipped, conflicts reported) |
| `recent-files` | **Mapped** → `ImportPlan.recent_files` → `preferences.recent`; missing files detected and reported |
| `document-dir` | **Mapped** → `ImportPlan.custom_directories` (`DirectoryKey::Document`); missing directories detected and reported |
| `databases-dir` | **Mapped** → `ImportPlan.custom_directories` (`DirectoryKey::Databases`); missing directories detected and reported |
| `engines-dir` | **Mapped** → `ImportPlan.custom_directories` (`DirectoryKey::Engines`); missing directories detected and reported |
| `puzzles-dir` | **Mapped** → `ImportPlan.custom_directories` (`DirectoryKey::Puzzles`); missing directories detected and reported |
| `i18nextLng` | **Mapped** → `GpuiPreferencesPatch.locale`: `en-*`→`en`, `de-*`→`de`, `fr-*`→`fr` (case/underscore variants accepted); other valid languages reported unsupported with the value and leave the default locale |
| `deck-<file>-<game>` (`deck-` prefix) | **Mapped** → `ImportPlan.practice.decks` keyed by `(file, game)` after `ec_practice::PracticeData::from_storage_json` validation; key format parsed with `ec_practice::deck_storage_key` semantics (file may contain `-`, empty file is `deck--0`). Malformed decks/keys and credential-bearing values are skipped individually and reported. |
| `native-bar` | **Obsolete** (Tauri window chrome; GPUI draws its own) |
| `mantine-color-scheme` | **Not yet supported** (GPUI has fixed dark chrome) |
| `mantine-primary-color` | **Not yet supported** (GPUI fixed blue accent) |
| `show-sidebar` | **Not yet supported** (GPUI sidebar visibility fixed) |
| `show-tabbar` | **Not yet supported** (GPUI tab bar visibility fixed) |
| `telemetry-enabled` | **Not yet supported** (GPUI has no telemetry setting) |
| `auto-save` | **Mapped** → `GpuiPreferencesPatch.auto_save` (React default `true`; explicit `false` is preserved) |
| `default-panel-tab` | **Not yet supported** (GPUI panel selection fixed per tab) |
| `move-method` | **Not yet supported** (board input preference not persisted) |
| `piece-animation` | **Not yet supported** |
| `move-input` | **Not yet supported** |
| `snap-dests` | **Not yet supported** |
| `show-arrows` | **Not yet supported** |
| `show-consecutive-arrows` | **Not yet supported** |
| `show-variation-arrows` | **Not yet supported** |
| `erase-drawables-on-click` | **Not yet supported** |
| `auto-promote` | **Not yet supported** |
| `board-scroll` | **Not yet supported** |
| `material-display` | **Not yet supported** |
| `forced-ep` | **Not yet supported** |
| `show-coordinates-v2` | **Not yet supported** |
| `is-3d` | **Mapped** (legacy) → `GpuiPreferencesPatch.is_3d`; ignored because GPUI renders 2D only |
| `preview-board-on-hover` | **Not yet supported** |
| `flip-board-after-move` | **Not yet supported** |
| `table-view` | **Not yet supported** |
| `font-size` | **Not yet supported** |
| `spell-check` | **Not yet supported** |
| `sound-collection` | **Mapped** → `GpuiPreferencesPatch.sound_collection`; validated against `ec_sound::collections()` ids; unknown ids skipped |
| `sound-volume` | **Mapped** → `GpuiPreferencesPatch.sound_volume` as finite `f32` in `0..=1`; out-of-range skipped |
| `game-input-color` | **Not yet supported** |
| `game-player1-settings` | **Not yet supported** |
| `game-player2-settings` | **Not yet supported** |
| `game-same-time-control` | **Not yet supported** |
| `game-opening-book-path` | **Not yet supported** |
| `game-opening-book-enabled` | **Not yet supported** |
| `game-opening-book-max-ply` | **Not yet supported** |
| `lichess-all-options` | **Mapped** → `ImportPlan.database_panel.lichess` → GPUI `database-panel.json` `lichess` (validated against React `lichessGamesOptionsSchema`; ISO dates, ratings/speeds/color/counts; invalid values skipped) |
| `lichess-master-options` | **Mapped** → `ImportPlan.database_panel.masters` → GPUI `database-panel.json` `masters` (validated against React `masterOptionsSchema`; dates/counts; invalid values skipped) |
| `detached-engine` | **Not yet supported** |
| `report-settings` | **Mapped** → `GpuiPreferencesPatch.report` (`ReportSettings`): React `{novelty, reversed, variations, goMode: {t, c}, engine}` → typed camelCase model (`goMode`, `goValue`, `engine`). Missing/garbage fields fall back to dialog defaults (all toggles `true`, `time` 500); `goValue` is clamped to `1..=u32::MAX`; invalid/overlong engine ids fall back to `""`; non-object JSON is skipped |
| `windowsState` | **Mapped** → `ImportPlan.layout.windows_state` → GPUI `tabs.json` wide Mosaic layout. Validates fixed pane ids (`left`/`topRight`/`bottomRight`), unique leaves and `splitPercentage` `0..=100` (missing defaults to 50; `null` uses the default layout). Applies only when the snapshot includes migrated open tabs; otherwise skipped with `NoSessionTabs`. |
| `compactWindowsState` | **Mapped** → `ImportPlan.layout.compact_windows_state` → GPUI `tabs.json` compact Mosaic layout, with the same validation/session rule as `windowsState`. |

### Session snapshot shapes (`includeSessionSnapshot: true`)

| Snapshot field | Target / behavior |
| --- | --- |
| `sessionStorage.tabs` | JSON array of Tauri tabs validated per item (`name`, non-empty `value`, `type` in `new/play/analysis/puzzles`, tagged `gameOrigin`; file metadata validated). Valid tabs become `ImportPlan.tabs.tabs`; malformed items are skipped and reported individually. |
| `sessionStorage.activeTab` | JSON string/null; mapped to `ImportPlan.tabs.active` only if it names an imported tab, otherwise skipped (`ActiveTabNotFound`). |
| `trees[tabId]` | Tree session `{ version?: 0, state }`. Version absent or `0` accepted; other versions skipped (`UnsupportedTreeVersion`). `state` is converted to `ec_domain::Tree` (moves, nested variations, comments, annotations → NAGs, eval/clock/elapsed markup, basic arrows/circles) and attached to that tab. `state.practicePath` is parsed with `ec_practice::parse_tree_session_practice`. Unknown tab ids are skipped. Legacy `a0` shapes and unsupported score types (for example `dtz`) are dropped and reported individually without rejecting the tree. |
| `missingTrees` | Each id reported as skipped `MissingTree` (already-discarded sessions cannot be recovered). |
| `sessionStorage` unknown/other keys | Skipped `UnknownKey`; credential-looking keys rejected `CredentialRejected`. |
| Unknown top-level fields | Skipped `UnknownKey` (or `CredentialRejected`); only the v1 allowlist is read. |

### Keybinding mapping (`src/state/keybinds.ts` → `apps/ec-gpui/src/shortcuts.rs`)

Tauri chords use `mod+t` / `shift+arrowup` syntax; GPUI uses canonical
`cmd-t` / `shift-up` ordering (`fn`, `ctrl`, `alt`, `cmd`, `shift`). Invalid
chords are skipped individually; two Tauri actions resolving to the same GPUI
chord keep the first in sorted action order and report the conflict.

| Tauri action | GPUI action |
| --- | --- |
| `NEW_TAB` | `new` |
| `CLOSE_TAB` | `close` |
| `OPEN_FILE` | `open` |
| `SAVE_FILE` | `save` |
| `SWAP_ORIENTATION` | `flip` |
| `NEXT_MOVE` | `forward` |
| `PREVIOUS_MOVE` | `back` |
| `GO_TO_START` | `go-start` |
| `GO_TO_END` | `go-end` |
| `DELETE_MOVE` | `delete-move` |
| `CYCLE_TABS` | `next-tab` |
| `REVERSE_CYCLE_TABS` | `previous-tab` |
| `GENERATE_REPORT` | `report` |
| `COPY_PGN`, `CLEAR_SHAPES`, `GO_TO_BRANCH_START/END`, `NEXT/PREVIOUS_BRANCH`, `NEXT/PREVIOUS_BRANCHING`, `TOGGLE_EVAL_BAR`, `PRACTICE_TAB`, `ANALYSIS_TAB`, `DATABASE_TAB`, `ANNOTATE_TAB`, `INFO_TAB`, `ANNOTATION_*` (6), `TOGGLE_ALL_ENGINES`, `TOGGLE_BLUR`, `PREVIOUS_GAME`, `NEXT_GAME`, `TOGGLE_SIDEBAR`, `TOGGLE_TAB_BAR` | **Not yet supported** (reported per action; GPUI has no matching action) |

Unknown Tauri action names are skipped (`UnknownAction`).

### Credentials and secrets

The exporter excludes `sessions`; the importer also enforces this
defensively. Any key whose normalized name is `sessions`/`session`, or
contains `token`, `secret`, `password`, `credential`, `authorization`,
`apiKey` or `privateKey`, is rejected at the top level, in `localStorage`,
`sessionStorage`, tree sessions and engine records. The value is never copied
into the plan and never printed in reports; reports contain only the key path
and `CredentialRejected`. Keybind/engine/recent/tab items are checked
individually so one leaked field does not discard valid siblings.

### Manual Tauri app-data folder selection

`plan_tauri_app_data_dir(dir)` reads what Tauri writes directly to disk:

- `engines/engines.json` → local engines map to `ImportPlan.engines`
  (`name`, `path`, `enabled`, `exists`); missing paths are flagged/reported;
  remote `chessdb`/`lichess` engines are validated and reported unsupported;
  invalid/credential entries are skipped individually.
- `puzzles/*.duckdb`, `puzzles/*.db3` → `ImportPlan.puzzles.databases`.
- `db/*.duckdb`, `db/*.db3` → `ImportPlan.databases.opened`.

Browser `localStorage` (preferences, keybindings, recent files, custom
directories) and `sessionStorage`/tree sessions live inside the WebView
database and **cannot be read from disk**; these are reported as skipped with
`UnavailableOffline` so the wizard can direct the user to the exporter or
manual configuration. Missing engine/database/puzzle paths are reported, not
fatal.

### Practice decks

`deck-*` keys are exported via `MIGRATION_LOCAL_STORAGE_PREFIXES`. The key is
`deck-<file>-<game>` (parsed by splitting at the last `-` and verified against
`ec_practice::deck_storage_key`), and the value is the ts-fsrs `PracticeData`
JSON `{ positions, logs }`. Valid decks are stored in
`ImportPlan.practice.decks: BTreeMap<(String, i64), PracticeData>` and merged
by canonical key into `ReferenceProfile.practice.decks` so repeat imports are
idempotent. `PracticeData::from_storage_json` validates dates/states/cards/logs;
one malformed deck or key is skipped and reported without affecting other
decks or the rest of the snapshot.

### Known non-exported data

- Engines are not embedded in the snapshot; use the folder reader or GPUI's
  engine settings.
- Custom directories are planned with missing-directory detection; GPUI's
  current `Preferences` has no directory fields, so the app's `ProfileWriter`
  decides how to persist them.

## API

```rust
use ec_migration::{
    plan_import_json, plan_tauri_app_data_dir, FileProfileWriter, ImportPlan,
    ImportReport, ProfileWriter, ReferenceProfile,
};

// Snapshot export file:
let plan: ImportPlan = plan_import_json(&std::fs::read_to_string(path)?)?;

// Or a Tauri app-data folder chosen manually:
let folder_plan: ImportPlan = plan_tauri_app_data_dir(&chosen_dir)?;

// Inspect report for the wizard (imported / skipped / unsupported):
let report: &ImportReport = &plan.report;
let report_json = report.to_json_pretty()?;

// Apply to the native profile. The GPUI app implements ProfileWriter for its
// own profile files; FileProfileWriter is the atomic reference implementation.
let mut writer = FileProfileWriter::new(profile_dir);
writer.apply(&plan)?;
let profile: ReferenceProfile = writer.load()?;
```

Key types:

- `MigrationError::{InvalidJson, InvalidFormat, UnsupportedVersion,
  MalformedSnapshot, Profile, Io, SimulatedFailure}`.
- `ImportPlan { exported_at, preferences: GpuiPreferencesPatch, recent_files,
  custom_directories, engines, tabs: TabPlan, puzzles: PuzzleSettingsPatch,
  databases: DatabasesPatch, practice: PracticeImport, report }`.
- `GpuiPreferences` mirrors `apps/ec-gpui/src/preferences.rs` (defaults,
  supported sets and validation); `GpuiPreferencesPatch::apply_to` updates only
  present fields and resolves shortcut conflicts. `map_imported_locale`
  normalizes exported language tags to GPUI's `en`/`de`/`fr`.
- `ReportSettings { novelty, reversed, variations, go_mode, go_value, engine }`
  (camelCase serde, re-exported with `ReportGoMode::{Depth, Time, Nodes}`) is
  the typed target of `report-settings`, carried in `GpuiPreferences.report`
  and `GpuiPreferencesPatch.report: Option<ReportSettings>`.
  `ReportSettings::from_react_json` / `from_react_value` parse the React atom
  leniently; `ReportSettings::validate` mirrors GPUI's report checks.
- `PracticeImport { coverage_min_games, auto_difficulty, decks }` carries
  exported practice preferences and decks keyed by `(file, game)`;
  `parse_deck_storage_key` parses/inverts `deck-<file>-<game>` keys.
- `ImportReport { imported, skipped, unsupported }` with `SkipReason` values
  (`InvalidValue`, `UnknownKey`, `CredentialRejected`,
  `UnsupportedTreeVersion`, `InvalidTree`, `MissingTree`, `MissingPath`,
  `MissingDirectory`, `UnavailableOffline`, `Conflict`, `UnknownAction`,
  `UnknownTab`, `ActiveTabNotFound`, `Duplicate`, `EmptyValue`) and
  `UnsupportedKind::{NotYetSupported, Obsolete}`.
- `MigrationExportV1`, `StoredTree`, `BoardShape` and the target models in
  `preferences.rs` are public serde types for the exporter/session shapes.
- `ProfileWriter` is the single `apply(&mut self, plan: &ImportPlan)` target
  trait. `FileProfileWriter` writes one `migration-profile.json` document
  inside a profile directory (intended for temp-dir tests/reference hosts)
  using a same-directory temporary file, `sync_all`, rename and directory
  fsync. Repeat imports merge idempotently: recent files/engines are
  deduplicated by path (bounded by GPUI limits), tabs by id, preferences are
  patched in place and shortcut conflicts deterministic. Because the profile is
  a single file, an interruption (`ApplyFault::{BeforeWrite,
  AfterTempWriteBeforeRename, AfterRename}`) leaves either the old or the new
  consistent profile.

## Fixtures and tests

- `fixtures/tree-session-v0.json` and `fixtures/legacy-shape-a0.json` are
  copied from the repository fixtures.
- `fixtures/gen.mts` calls the real exporter
  (`src/application/migration/exportMigration.ts`) on representative in-memory
  storage (including Web Storage-like `length`/`key(i)` enumeration so
  prefixed deck keys are exported), and writes the `snapshot-v1-*.json`
  fixtures (full with language + decks, session, minimal, invalid values
  including malformed decks, token leak, unsupported language, unknown
  version, wrong format). Regenerate from the repository root with:

  ```sh
  /tmp/opencode/tsx/node_modules/.bin/tsx crates/ec-migration/fixtures/gen.mts
  ```

- Integration tests (`tests/migration.rs`) cover the full allowlist matrix,
  invalid values skipped individually, unknown version/format rejection,
  credential stripping (report and plan never contain the token), tree-session
  and legacy `a0` shape fixtures, language mapping (including unsupported
  languages), practice deck parsing/round-trip and malformed deck skipping,
  puzzle/database mapping, keybind
  conversion/conflicts, missing directories/recent files, repeat imports,
  simulated interrupted writes (old/new consistent), and manual Tauri
  app-data folder import.

## GPUI wizard (implemented in `apps/ec-gpui/src/migration.rs`)

The GPUI wizard implements the steps below. `sound-collection`/`sound-volume`
are now mapped and validated against `ec_sound::collections()`; the app
`GpuiProfileWriter` writes `preferences.json` (including locale, sound,
shortcuts and recent files), `engines.json`, `puzzles.json`, `databases.json`,
`tabs.json` (imported tabs with trees restore as tabs), `practice/settings.json`
and `practice/decks.json` (canonical deck keys → `PracticeData::to_storage_json`
strings), plus `directories.json` for custom paths, using temp-file + sync +
rename atomic writes. Settings → **Import from En Croissant (Tauri)** previews
counts and expandable lists and supports Retry skipped. Tests apply the real
fixtures into a temporary GPUI profile and reload workspace state.

Original follow-up requirements:

1. Offer "Import export file" (`plan_import_json`) and "Choose Tauri app-data
   folder" (`plan_tauri_app_data_dir`). Treat `UnsupportedVersion` as a prompt
   to update the native app or export from a matching Tauri version.
2. Show a summary from `plan.report.summary()` with expandable **Imported**,
   **Skipped** and **Unsupported** lists (`report.to_json_pretty()`), including
   the clear "localStorage cannot be read from disk" message for folder
   imports and the unrecoverable `missingTrees` notice.
3. Allow retry/re-plan after the user creates missing directories, fixes
   paths, or chooses a different folder; re-running planning is deterministic
   and never mutates the profile.
4. Preview the resolved preferences (`plan.resolve_preferences(&current)`),
   imported tabs/trees (PGN preview), recent files, engines, puzzle/database
   settings and custom directories. Credentials are never shown because they
   are never accepted.
5. Keep the Tauri profile intact; apply only to a separate GPUI profile via
   `ProfileWriter`. Show apply errors and allow retry (repeat apply is
   idempotent). The GPUI app's implementation should map `GpuiPreferencesPatch`
   into its `Preferences`, persist tabs/trees/puzzle/database/practice files
   atomically (temp + rename or equivalent), and surface skipped data for
   manual entry.
6. Rollback follows `GPUI-MIGRATION.md`: export new edits from GPUI before
   closing, reconcile, then reopen Tauri; restore backups only after
   reconciliation.

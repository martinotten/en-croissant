# Constraints

## Organizational Constraints

- **Licence and upstream attribution.** The project is a fork of
  [En Croissant](https://github.com/franciscoBSalgueiro/en-croissant) by
  Francisco Salgueiro and stays under **GPL-3.0** (root
  [`LICENSE`](../../LICENSE)). The About dialog must show the upstream
  attribution "Based on En Croissant by Francisco Salgueiro" and the GPL-3.0
  label; both live in the identity inventory
  [`apps/ec-gpui/src/brand.rs`](../../apps/ec-gpui/src/brand.rs). Bundled
  assets keep their own licence notices (see technical constraints).
- **Migration and release path.** React/Tauri stays the release default until
  functional parity, installed-build, preview-profile migration/rollback and
  performance gates are green. Only then does the native app become the default (stable channel
  **Kingfisher**). As soon as parity is reached the default switches to GPUI and
  the React frontend, bindings and Tauri packaging are removed; there is no
  Tauri fallback window and no planned return to Tauri (maintainer decision,
  2026-12-21) ([`GPUI-MIGRATION.md`](../../GPUI-MIGRATION.md),
  [packaging](../gpui/packaging.md#default-switch),
  [ADR-001](../architecture/09_architecture_decisions.md),
  [ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant)).
- **Quality gates.** Every change passes automated gates in CI before review.
  Gates may only get stricter: baselines, thresholds and lint configuration may
  not be relaxed, and an agent review never approves or merges a change
  ([`quality/README.md`](../../quality/README.md)). New code limits are:
  complexity ≤ 10, nesting ≤ 3, ≤ 50 lines and ≤ 3 parameters per function,
  files ≤ 400 lines, ≤ 10 imports per module, no duplicated blocks of 10+ lines,
  ≥ 90 % changed-line coverage and ≥ 95 % mutation score on changed code. For
  Rust, `unwrap`/`expect`/`panic!`/indexing outside tests are rejected (ratchet
  applies to TypeScript and `src-tauri`; GPUI and shared-crate ratchets are a
  remaining gate, see
  [parity checklist](../gpui/parity-checklist.md#default-switch-readiness)).
- **Release control.** Tauri releases are built by `.github/workflows/release.yml`
  on `v*` tags and own that tag namespace, updater keys and update feed.
  Preview GPUI releases build from `gpui-v*` tags and attach installers to a
  **draft** GitHub release; publishing the draft is manual. Stable Kingfisher
  releases are **manual only** (`workflow_dispatch` with `channel: stable`) and
  must use the `kingfisher-chess-v*` tag prefix; there is intentionally no automatic
  `kingfisher-chess-v*` trigger yet. The workflow guard rejects stable packaging while
  `STABLE_IDENTITY_PENDING` is true or placeholders are reintroduced
  ([`.github/workflows/gpui-release.yml`](../../.github/workflows/gpui-release.yml),
  [packaging](../gpui/packaging.md#default-switch)).
- **Local work and parallel streams.** Commits stay local; pushing to a remote,
  merging and releasing require maintainer approval. Parallel work is done in
  separate git worktrees and branches (`gpui/stream-a`, `gpui/stream-b`,
  `gpui/stream-c`, `gpui/perf`, see [Teams](10_teams.md)). Stream work is
  merged into `master` locally and the stream branches are fast-forwarded to
  `master` afterwards.
- **User-only gates and decisions.** Checking the Lichess
  sign-in with client id `io.github.martinotten.kingfisher-chess`, renaming the GitHub repository
  `martinotten/en-croissant` → `martinotten/kingfisher-chess`, signing secrets, installed-build checks on real
  hardware and performance runs require the maintainer
  ([packaging](../gpui/packaging.md#when-the-final-stable-name-is-chosen),
  [parity checklist](../gpui/parity-checklist.md#default-switch-readiness)).
- **Privacy and engine policy.** The native app has no telemetry client;
  nothing downloads, connects or starts an engine without explicit user
  action; network access can be disabled in Settings
  ([ADR-012](../architecture/09_architecture_decisions.md)).

## Technical Constraints

- **Language and runtime.** The native application lives in
  [`apps/ec-gpui`](../../apps/ec-gpui/Cargo.toml) (binary `ec-gpui`, Rust
  edition 2024); reusable logic lives in Rust crates under
  [`crates/`](../../crates).
- **Pinned UI framework.** `gpui` and `gpui_platform` are pinned to
  **`=0.3.0`** in [`apps/ec-gpui/Cargo.toml`](../../apps/ec-gpui/Cargo.toml);
  GPUI is not vendored ([ADR-002](../architecture/09_architecture_decisions.md)).
- **UI-framework-free shared crates, no root workspace.** `crates/` holds
  `ec-domain`, `ec-services`, `ec-db`, `ec-game`, `ec-accounts`, `ec-puzzles`,
  `ec-practice`, `ec-i18n` and `ec-sound` as Cargo path
  dependencies; there is no root `Cargo.toml` workspace. CI inspects every
  shared crate's dependency tree and fails on any `tauri` or `gpui` dependency
  ([`.github/workflows/gpui-preview.yml`](../../.github/workflows/gpui-preview.yml),
  [ADR-003](../architecture/09_architecture_decisions.md)).
- **Desktop targets.** Release packages are built for macOS arm64
  (`macos-latest`), macOS x64 (`macos-15-intel`), Linux x64 (Ubuntu 24.04,
  `.deb` and `.AppImage`) and Windows x64 (NSIS). Each target bundles its
  matching AIX DuckDB extension, move sounds and icons; the optional ChessQ
  vision model is downloaded separately after explicit user consent. The
  version in `apps/ec-gpui/Packager.toml` must match
  `apps/ec-gpui/Cargo.toml` (enforced by the release workflow).
- **DuckDB databases.** Game and puzzle databases are DuckDB files; position
  and Scoutfish search use the packaged AIX extension. Databases outside the
  profile's `databases/` directory are opened read-only; legacy databases are
  converted on a copy.
- **UCI engines and explicit engine start.** Local chess engines are UCI
  executables driven through `ec-services` (using `vampirc-uci` with a mailbox
  that coalesces evaluations but keeps terminal results). Saved engines are
  never started automatically; only the active tab runs analysis and the user
  selects engines for analysis, play or reports.
- **Compatibility with existing profile formats and PGN.** En Croissant
  (Tauri) import/export was removed by decision 2026-12-21
  ([ADR-014](../architecture/09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant));
  the Tauri profile is never read or written and users add old databases
  manually via the Databases help note/Open database. Existing preview profile
  JSON stays loadable: `preferences.json` (including play preference types),
  `tabs.json` v1/v2 and layout, `databases.json`, `puzzles.json`, and
  `practice/` stores, while the keychain service `org.encroissant.accounts`
  and upstream catalog hosts are kept for now
  ([ADR-006](../architecture/09_architecture_decisions.md),
  [ADR-008](../architecture/09_architecture_decisions.md)). PGN round-trip
  parity is checked against fixtures exported from the TypeScript
  implementation ([`tests/gpui/fixtures/pgn/cases.json`](../../tests/gpui/fixtures/pgn/cases.json));
  UTF-8 and Windows-1252/Latin-1 files, CRLF and BOM are preserved on in-place
  save, saves are verified by re-parsing before writing, and PGN comments stay
  raw.
- **Safe saving rule.** Ctrl/Cmd+S and auto-save (on by default) overwrite the
  opened file or database game in place, atomically and only after an
  external-change fingerprint check; Save As never overwrites an existing file
  or symlink; nothing else overwrites existing files or libraries
  ([ADR-005](../architecture/09_architecture_decisions.md),
  [`apps/ec-gpui/src/save.rs`](../../apps/ec-gpui/src/save.rs)).
- **Separate identity per channel.** A build-time flag
  `EC_GPUI_CHANNEL=preview|stable` (default `preview`) selects the product
  identity. Preview is `org.encroissant.preview` / `ec-gpui-preview` /
  `encroissant-preview://` / `gpui-v*`; stable is **Kingfisher**
  (`io.github.martinotten.kingfisher-chess` / profile `kingfisher-chess` / `kingfisher-chess://` / package
  `kingfisher-chess` / repo `martinotten/kingfisher-chess` / `kingfisher-chess-v*`). Neither reuses
  Tauri's `org.encroissant.app`, `En Croissant` or `encroissant://`. Network
  identity (User-Agent `Kingfisher/<version> (repo)`, OAuth id) lives in
  [`crates/ec-accounts/src/brand.rs`](../../crates/ec-accounts/src/brand.rs)
  ([ADR-006](../architecture/09_architecture_decisions.md)).
- **Asset licences.** Only assets with recorded licence notices are bundled:
  the app is GPL-3.0, GPUI's input prototype is Apache-2.0
  ([`apps/ec-gpui/LICENSE-APACHE`](../../apps/ec-gpui/LICENSE-APACHE)), Tabler
  icons are MIT, 2D board images are AGPL-3.0-or-later, piece sets carry
  per-set notices (for example Staunty CC BY-NC-SA 4.0; all 25 sets are kept,
  default Cburnett), Noto Sans Math is OFL, and the optional ChessQ vision model
  is PolyForm Noncommercial (embedded notices in `apps/ec-gpui/assets/vision/`).
  The ChessQ model is not packaged in GPUI installers: it is an explicit,
  checksum-verified download written with its notices to `<profile>/models/`
  ([ADR-013](../architecture/09_architecture_decisions.md)). The non-free 3D
  board mode was removed from both apps and stale 3D preferences map to
  licensed 2D defaults ([ADR-007](../architecture/09_architecture_decisions.md)).
- **No telemetry.** The native app sends no analytics; the persisted
  `telemetry_enabled` preference is displayed but has no client.
  The React app's PostHog integration is not carried over.
- **No unsolicited network or update activity.** Catalog downloads, account
  requests and engine downloads happen only on explicit user action. Help →
  Check for updates only runs on request, reads the public GitHub releases for
  the build's channel and opens the release page; there is no in-app updater
  yet ([ADR-010](../architecture/09_architecture_decisions.md),
  [ADR-012](../architecture/09_architecture_decisions.md)).
- **Packaged resource lookup.** Packaged resources resolve in one place
  ([`apps/ec-gpui/src/resources.rs`](../../apps/ec-gpui/src/resources.rs)):
  environment override (`EC_SOUND_DIR`, `EC_AIX_EXTENSION`) →
  executable-relative paths → macOS `Contents/Resources` → Linux
  `/usr/lib/ec-gpui` and `$APPDIR` → legacy AIX paths → repository paths for
  development builds. The optional ChessQ model is not packaged; its own
  resolver (`vision_model.rs`) checks `EC_VISION_MODEL` → `<profile>/models/` →
  repository dev copy only in debug builds, and downloads only after explicit
  user consent.
- **Performance gate.** A run passes if raw p95 frame time is ≤ 16.7 ms, or if
  there are 0 missed frames and paced p95 is ≤ refresh + 0.5 ms; a
  configuration passes when all ≥ 10 runs pass. Measurement uses release builds
  on fixed hardware per
  [`docs/gpui/measurement-protocol.md`](../gpui/measurement-protocol.md)
  ([ADR-009](../architecture/09_architecture_decisions.md)). The 60 Hz
  frame-pacing criterion is deferred to a later version (2026-12-21).

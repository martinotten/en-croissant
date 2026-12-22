# Architecture Decisions

The table indexes the important decisions; each entry below records status,
context, decision and consequences. Evidence links point to the implementation,
tests or workflow that enforce the decision.

| ID                                                                                                                        | Decision                                                                                                       | Status                          |
| ------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| [ADR-001](#adr-001-native-gpui-executable-next-to-the-tauri-app)                                                          | Build a native GPUI executable next to the Tauri app; React stays default until gates pass, then is removed    | Superseded in part by ADR-016 |
| [ADR-002](#adr-002-pin-gpui-and-gpui_platform-to-030)                                                                     | Pin `gpui` and `gpui_platform` to `=0.3.0`                                                                     | Accepted                        |
| [ADR-003](#adr-003-ui-framework-free-shared-crates-as-path-dependencies)                                                  | UI-framework-free shared crates as path dependencies (no root workspace)                                       | Accepted                        |
| [ADR-004](#adr-004-service-owned-tokio-runtimes-and-http-via-run_in_tokio)                                                | Service-owned Tokio runtimes; HTTP always via `run_in_tokio`; UI state only on the GPUI foreground thread      | Accepted                        |
| [ADR-005](#adr-005-safe-saving-rule)                                                                                      | Safe saving rule: atomic in-place Ctrl/Cmd+S and auto-save, no-clobber Save As, auto-save on by default        | Accepted                        |
| [ADR-006](#adr-006-separate-identity-per-channel-stable-name-tempozug)                                                    | Separate identity per channel; stable name Tempozug; preview→stable profile migration; Tauri profile read-only | Name superseded by ADR-017      |
| [ADR-007](#adr-007-remove-3d-board-mode)                                                                                  | Remove 3D board mode (non-free piece set)                                                                      | Accepted                        |
| [ADR-008](#adr-008-keep-upstream-catalog-hosts-and-keychain-service-name-for-now)                                         | Keep upstream catalog hosts and the keychain service name for now                                              | Accepted; keychain part superseded by ADR-017       |
| [ADR-009](#adr-009-performance-gate-definition-defer-judging-60-hz-frame-pacing)                                          | Define the performance gate; defer judging GPUI 60 Hz frame pacing                                             | Accepted (2026-12-21)           |
| [ADR-010](#adr-010-first-stable-releases-ad-hocunsigned-check-opens-release-page)                                         | First stable releases ad-hoc/unsigned; update check opens the release page (no in-app updater yet)             | Accepted (2026-12-21)           |
| [ADR-011](#adr-011-session-persistence-off-the-main-thread-with-sequence-ordered-writes)                                  | Session persistence off the main thread with sequence-ordered writes                                           | Accepted                        |
| [ADR-012](#adr-012-never-start-engines-or-download-without-explicit-user-action)                                          | Never start engines or download without explicit user action; network kill switch                              | Accepted                        |
| [ADR-013](#adr-013-non-commercial-asset-licensing-keep-all-piece-sets-default-cburnett-vision-model-as-optional-download) | Non-commercial asset licensing: keep all piece sets, default Cburnett, vision model as optional download       | Accepted (2026-12-21)           |
| [ADR-014](#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant)                                          | Remove Tauri import; no automatic migration from En Croissant; keep preview→stable copy                        | Accepted (2026-12-21)           |
| [ADR-015](#adr-015-never-lose-pgn-content-silently)                                                                       | Never lose PGN content silently: refuse null moves, ask before a save deletes unsupported text                 | Accepted (2026-12-22)           |
| [ADR-016](#adr-016-remove-the-reacttauri-app-before-the-release-gates-pass) | Remove the React/Tauri app before the release gates pass; upstream is the behaviour reference | Accepted (2026-12-22) |
| [ADR-017](#adr-017-rename-the-stable-channel-to-kingfisher) | Rename the stable channel from Tempozug to Kingfisher; technical name `kingfisher-chess` | Accepted (2026-12-22) |

## ADR-001: Native GPUI executable next to the Tauri app

**Status:** Accepted, superseded in part by [ADR-016](#adr-016-remove-the-reacttauri-app-before-the-release-gates-pass):
the React/Tauri app is removed before the gates pass.

**Context.** The repository is a fork of En Croissant, shipping a React 19 +
TypeScript UI in a Tauri 2 host (`src/`, `src-tauri/`). The migration target is
a native Rust desktop app with GPUI; both clients have to coexist while parity
and release gates are still open.

**Decision.** Build the native app in `apps/ec-gpui/` next to the Tauri app
(`apps/ec-gpui/README.md`, `GPUI-MIGRATION.md`). Keep React/Tauri as the
default release path; switch the default only when the gates in
[`docs/gpui/parity-checklist.md`](../gpui/parity-checklist.md) and
[`docs/gpui/packaging.md#default-switch`](../gpui/packaging.md#default-switch)
are green, then remove the React app together with the switch. There is no
Tauri fallback window and no planned return to Tauri (decided 2026-12-21).

**Consequences.** Duplicate maintenance until removal (see
[Risks](11_technical_risks.md)); the React app stays the behaviour reference
and source for the PGN fixture exporter. Native work can proceed
incrementally without breaking shipping releases. The default switch still
requires installed-build checks and performance gates; the Tauri import was
removed separately (ADR-014).

## ADR-002: Pin gpui and gpui_platform to `=0.3.0`

**Status:** Accepted.

**Context.** GPUI is pre-1.0 and its API changes between releases; the native
app was built and verified against a specific GPUI version with documented
macOS frame-pacing behaviour.

**Decision.** Pin exact versions in
[`apps/ec-gpui/Cargo.toml`](../../apps/ec-gpui/Cargo.toml): `gpui = "=0.3.0"`,
`gpui_platform = { version = "=0.3.0", … }`, and the dev-dependency
`gpui = { version = "=0.3.0", features = ["test-support"] }`.

**Consequences.** Upgrades are deliberate changes that must re-run tests and
performance measurements. The pinned version is the source of the 60 Hz
frame-pacing behaviour deferred in [ADR-009](#adr-009-performance-gate-definition-defer-judging-60-hz-frame-pacing).

## ADR-003: UI-framework-free shared crates as path dependencies

**Status:** Accepted.

**Context.** Chess, database, engine, puzzle, practice, account, i18n and sound
logic must be testable without a UI and usable while the UI framework changes.

**Decision.** Put domain/service logic in crates under `crates/`
(`ec-domain`, `ec-services`, `ec-db`, `ec-game`, `ec-accounts`, `ec-puzzles`,
`ec-practice`, `ec-i18n`, `ec-sound`) and consume them from
`apps/ec-gpui` via `path = "../../crates/…"` dependencies. There is no root
Cargo workspace; each crate and the app have their own manifest. CI tests each
crate and checks its dependency tree contains no `tauri`/`gpui`
([`.github/workflows/gpui-preview.yml`](../../.github/workflows/gpui-preview.yml)).

**Consequences.** Crates stay shell-agnostic and reusable by tests or future
hosts. Commands and CI must target manifests individually instead of a
workspace build, and shared changes require running the crate test suites as
well as the GPUI suite. Shell independence is enforced in CI rather than by
convention.

## ADR-004: Service-owned Tokio runtimes and HTTP via `run_in_tokio`

**Status:** Accepted.

**Context.** GPUI's background executor is not Tokio. Services (engines, game
manager, catalog, updates, reports, databases, accounts) use async I/O and
Tokio-dependent libraries. Calling reqwest from GPUI's executor panicked with
"there is no reactor running" and aborted the app (commit `0d6a163b`).

**Decision.** Keep all UI state and mutations on the GPUI foreground thread.
Background work uses `cx.background_spawn`; services that need Tokio own a
named runtime (for example `ec-report`, `ec-catalog`). Every HTTP call in
`ec-accounts` goes through `run_in_tokio`
([`crates/ec-accounts/src/http.rs`](../../crates/ec-accounts/src/http.rs)),
which runs on the current Tokio runtime if present and otherwise on a shared
fallback runtime `ec-accounts-http`.

**Consequences.** HTTP works from any executor; the regression is covered by
tests driving the clients from a non-Tokio executor. Per-service runtimes add
threads and must be sized/reported deliberately. Freshness must be handled by
generations/stale-result checks (see
[Section 8](08_concepts.md#concurrency-and-threading)).

## ADR-005: Safe saving rule

**Status:** Accepted.

**Context.** Users open and edit PGN files, often multi-game collections, that
may also be touched by other programs. Silent overwrites, partial writes or
lost edits are the highest-impact failure.

**Decision.** Ctrl/Cmd+S and auto-save overwrite only the opened file, in place,
atomically (temp file, fsync, rename) and only after the serialised PGN has been
re-parsed and semantically compared (`save_in_place`, `prepare_pgn` in
[`save.rs`](../../apps/ec-gpui/src/save.rs)). Auto-save is on by default,
debounced, flushed on close/game switch/quit, and uses the same path
([`autosave.rs`](../../apps/ec-gpui/src/autosave.rs)). Save As never overwrites
(`save_as` / `persist_noclobber`); nothing else overwrites existing files or
libraries. In-place saves carry a fingerprint and refuse on external change,
read-only files or unrepresentable legacy encodings.

**Consequences.** Editors get conflict dialogs with explicit Save As/Overwrite
choices (auto-save pauses with a non-modal notice instead of prompting). PGN
bytes outside the edited game range are preserved. Fingerprints are persisted in
session state. Tests cover external change, read-only, encoding, multi-game
byte ranges and no-clobber Save As.

## ADR-006: Separate identity per channel; stable name Tempozug

**Status:** Accepted (decided 2026-12-20). Name and identity values superseded by
[ADR-017](#adr-017-rename-the-stable-channel-to-kingfisher); the separation of
channels stays.

**Context.** The native app must install and run alongside the Tauri app and
the preview channel without sharing profiles, schemes or installers. The stable
channel needed a product name and package identity.

**Decision.** Build-time `EC_GPUI_CHANNEL=preview|stable` (default preview)
selects identity in [`brand.rs`](../../apps/ec-gpui/src/brand.rs). Stable is
**Tempozug**: bundle id `app.tempozug.desktop`, scheme `tempozug://`, profile
`tempozug`, package `tempozug`, documents folder `Tempozug`, release repo
`martinotten/tempozug`, tag prefix `tempozug-v*`. Preview keeps
`org.encroissant.preview` / `encroissant-preview://` / `ec-gpui-preview`. On
first stable launch, an existing preview profile is copied into `tempozug`
with staged verification and a marker; the preview profile stays untouched as
rollback. The Tauri profile is never read or modified (Tauri import was removed
by [ADR-014](#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant)).

**Consequences.** All three identities are distinct and guarded by tests and
packaging scripts. Pending external steps: register `tempozug.app`, rename the
GitHub repo, register the Lichess OAuth client, run the TMview check. Shared
network values (User-Agent, OAuth client id) live in `ec-accounts::brand`;
keychain and catalog hosts stay upstream per [ADR-008](#adr-008-keep-upstream-catalog-hosts-and-keychain-service-name-for-now).

## ADR-007: Remove 3D board mode

**Status:** Accepted.

**Context.** The removed 3D board/piece assets added in `20b38611` had no
NOTICE or licence file; their names matched Lichess lila's non-free Staunton
set (listed under "Exceptions (non-free)" with no licence). They are not
clearly redistributable in a GPL-3.0 application.

**Decision.** Remove 3D boards and pieces from both apps
(commit `302ff486`), drop the 2D/3D toggle and normalise stale 3D preferences
to the licensed 2D defaults (`gray.svg`, `staunty`); loading preferences
normalizes removed 3D values to 2D defaults.

**Consequences.** Users lose 3D mode in both apps; saved preferences remain
valid. The 25 licensed 2D piece sets, 27 board images and bundled fonts keep
their NOTICE/licence records.

## ADR-008: Keep upstream catalog hosts and keychain service name for now

**Status:** Accepted for the catalog hosts. The keychain part is superseded by
[ADR-017](#adr-017-rename-the-stable-channel-to-kingfisher) (2026-12-22): the
service was renamed without a credential migration.

**Context.** Existing saved logins and catalog downloads must keep working
across the fork and the Kingfisher rename. Changing credential service or download
hosts would strand saved tokens or break downloads.

**Decision.** Keep `KEYRING_SERVICE_NAME = "org.encroissant.accounts"` and the
upstream catalog hosts/URLs (`www.encroissant.org`, `db.encroissant.org`) in
[`crates/ec-accounts/src/brand.rs`](../../crates/ec-accounts/src/brand.rs),
while updating non-persisted metadata (User-Agent token/repo, OAuth client id)
to Kingfisher values.

**Consequences.** Existing tokens remain readable and hosted catalogs keep
working. A keychain rename later requires a one-time credential migration
(read old service once, write/verify new entry, delete old only after success).
Changing hosts later requires server/endpoint changes and OAuth registration.
See [`docs/gpui/packaging.md`](../gpui/packaging.md#rebrand).

## ADR-009: Performance gate definition; defer judging 60 Hz frame pacing

**Status:** Accepted (deferred 2026-12-21).

**Context.** The release gate needs a measurable drag frame-time criterion
during engine analysis. Measurements on a forced 60 Hz ProMotion display showed
the empty `baseline-animate` scenario missing as many frames as the drag
scenario (5/1796 vs 5 and 4) with about 0 ms of app work, i.e. GPUI 0.3 macOS
pacing rather than app work.

**Decision.** Define a run gate: PASS if raw p95 ≤ 16.7 ms, or 0 missed frames
and paced p95 ≤ refresh interval + 0.5 ms; a display configuration passes when
all of its at least 10 runs pass
([`gate_verdict`](../../apps/ec-gpui/src/perf.rs),
[`drag_gate`](../../apps/ec-gpui/scripts/perf_report.py),
`REQUIRED_DRAG_RUNS = 10`). Keep recording frame data, but defer judging the
60 Hz gate (baseline-relative allowance, GPUI pacing patch or a native 60 Hz
monitor) to a later version.

**Consequences.** The first stable release is not blocked by the 60 Hz pacing
question; the full ×10 suite at scales 1.0/2.0 and the Tauri comparison remain
open gates. Recorded measurements so far: warm launch 222 ms vs Tauri 618 ms,
RSS 153 MB vs 321 MB (M4 Max, scale 2.0).

## ADR-010: First stable releases ad-hoc/unsigned; check opens release page

**Status:** Accepted (decided 2026-12-21).

**Context.** Signing/notarisation secrets and an in-app updater are not ready
for the first stable releases, and reusing Tauri updater keys/feeds would
conflict with the separate identity.

**Decision.** Ship first stable releases without signing secrets: macOS
`.app`/`.dmg` ad-hoc signed and not notarised, Windows NSIS unsigned, Linux
packages unsigned; `gpui-release.yml` falls back automatically when secrets are
absent. Help → Check for updates reads the channel's release list and opens the
GitHub release page only; no download/install/rollback in the app
([`updates.rs`](../../apps/ec-gpui/src/updates.rs)).

**Consequences.** Users face Gatekeeper "Open Anyway" and SmartScreen warnings
until signing returns in a later version; release notes must state the unsigned
status. The in-app updater and rollback are deferred and never reuse Tauri's
updater keys/feed. Manual installers remain the upgrade path and stable
packaging stays manual-only.

## ADR-011: Session persistence off the main thread with sequence-ordered writes

**Status:** Accepted.

**Context.** Serialising and fsyncing `tabs.json` on the UI thread could stall
frames; moving writes off-thread allows a slow earlier write to finish after a
newer snapshot (for example a quit flush).

**Decision.** Build session snapshots on the UI thread, debounce (300 ms), and
serialise/fsync/rename on the GPUI background executor
([`session.rs`](../../apps/ec-gpui/src/session.rs)). Assign every snapshot a
monotonically increasing sequence number (`SESSION_WRITE_SEQ`); track the last
written sequence per profile directory and skip any stale write.

**Consequences.** The newest snapshot always wins regardless of completion
order. Writes can overlap, so the mutual exclusion and per-directory sequence
map are part of the contract. Corrupt session files are quarantined instead of
deleted; failures are reported in the status line. Covered by ordering and
concurrent-write tests.

## ADR-012: Never start engines or download without explicit user action

**Status:** Accepted.

**Context.** Unexpected engine processes, network requests or downloads cost
CPU, expose the user to external services and make behaviour unpredictable.
The app must remain a polite, identifiable client.

**Decision.** Engines never auto-start; each tab/engine setting starts disabled
and selecting a loaded engine does not start it
([`pages/engines.rs`](../../apps/ec-gpui/src/pages/engines.rs),
[`pages/analysis_panel.rs`](../../apps/ec-gpui/src/pages/analysis_panel.rs)).
Nothing downloads without explicit user action
([`catalog.rs`](../../apps/ec-gpui/src/catalog.rs)). Settings → Privacy →
Network access (`preferences.network_enabled`) is the kill switch checked
before explorer, tablebase, cloud, ChessDB, catalog and update requests; when
it is off those features refuse or cancel requests. The app identifies itself
with `User-Agent: Kingfisher/<version> (https://github.com/martinotten/kingfisher-chess)`
and has no telemetry client.

**Consequences.** Some workflows need an explicit start/download click (mirroring
React where applicable). Tests assert engines do not auto-start, cloud and
network-backed requests respect the network switch, and catalog mocks exist
only in debug builds.

## ADR-013: Non-commercial asset licensing: keep all piece sets, default Cburnett, vision model as optional download

**Status:** Accepted (decided 2026-12-21).

**Context.** Some upstream assets carry non-commercial licences: the Staunty
piece set is CC BY-NC-SA 4.0 and the ChessQ board-recognition model weights are
PolyForm Noncommercial 1.0.0. The project is non-commercial, but the GPUI
installers should not ship the 63 MB model as an unconditional bundled asset.
The maintainer decision resolves [R-11](../architecture/11_technical_risks.md)
and [RISK-12](../requirements/12_risks-assumptions.md).

**Decision.**

- Keep all 25 licensed 2D piece sets, including the non-commercial Staunty set,
  with their `assets/pieces/NOTICE-*` records; change the default piece set to
  Cburnett (`f4c57716`), which is freely licensed. Other sets remain selectable
  in Settings.
- Remove the ChessQ model from GPUI packaging, release staging and installer
  contents; the Tauri app is untouched.
- Embed the ChessQ/DINOv2 notice and licence files in
  [`apps/ec-gpui/assets/vision`](../../apps/ec-gpui/assets/vision) and write
  them beside an installed model. On first recognition without a model, show a
  modal explaining the feature, 63 MB size, PolyForm Noncommercial 1.0.0,
  notice and upstream source; only an explicit Download click (and enabled
  network access) starts the request (ADR-012). Settings → Data also shows
  status with Download/Remove.
- Resolve the model as `EC_VISION_MODEL` override → `<profile>/models/chessq-lite-v4.safetensors`
  → repository development copy only in debug builds. Release builds never
  use repository paths. Downloads use the shared `ec-accounts` HTTP stack with
  User-Agent, cancellation and progress, write to a temp file in `models/`,
  fsync, verify the pinned size and SHA-256
  (`fd269bcfdefe6208b75490d7ac72524c0970f8212470a88012ce755b5f092d10`), and
  atomically rename without overwriting an existing model; mismatches delete
  the temp file. The pinned URL is
  `https://raw.githubusercontent.com/franciscoBSalgueiro/en-croissant/dcfd4fcc5e52e434007656e1c4e56f6a3fcda2ac/src-tauri/resources/vision/chessq-lite-v4.safetensors`
  and can later move to a Kingfisher release asset with the same checksum.
- Update requirements and architecture docs so IF-14, Feature 8.3, QR-22 and
  RISK-12 reflect this accepted resolution; the app remains GPL-3.0 with the
  recorded upstream attribution.

**Consequences.** GPUI installers contain no ChessQ model; users who want board
image recognition opt into a verified local download in their profile, which
is never shared with other apps. Non-commercial piece sets remain optional
assets with notices, while the default Cburnett set avoids making a
non-commercial asset the default. Tests cover verified success, checksum
mismatch cleanup, cancellation, network-disabled refusal, dialog/no-request
behaviour, resolution order and Settings row states.

## ADR-014: Remove Tauri import; no automatic migration from En Croissant

**Status:** Accepted (decided 2026-12-21).

**Context.** There is no planned return to Tauri, and the automatic Tauri
import (exporter snapshot/folder wizard, welcome detection, Settings/Help
import actions, GPUI profile export and the `ec-migration` crate, about 16,000 lines
removed in total)
added complexity and a second migration contract for data users can add
themselves. The preview→stable profile copy is a separate, smaller mechanism
that does not use `ec-migration`.

**Decision.** Remove En Croissant (Tauri) import from the native app:
`crates/ec-migration`, `apps/ec-gpui/src/migration.rs` (import wizard,
`GpuiProfileWriter`, snapshot/folder import, preview/retry reporting and GPUI
profile export), Settings → Import, Help → Import from En Croissant…,
welcome-screen Tauri detection/Import button, `brand::TAURI_BUNDLE_ID`,
related i18n strings and tests/fixtures are deleted. The welcome screen keeps
language/theme selection and **Start fresh** only. Keep the preview→stable
profile copy (`profile_migration.rs`) and existing preview profile JSON
compatibility; move the still-needed types out of `ec-migration` into
`layout_state.rs` (layout model), `play_preferences.rs` (play preference value
types), `practice_store.rs` (practice settings/deck storage),
`session_store.rs` + `profile_files.rs` (tabs/session and safe profile files),
and `ec_practice::parse_deck_storage_key` for deck keys. On the Databases page
(empty state and Add database → Open database), show a help note with the old
Tauri app-data location for identifier `org.encroissant.app` and its `db/` and
`puzzles/` subfolders (macOS `~/Library/Application Support/org.encroissant.app`,
Windows `%APPDATA%\org.encroissant.app`, Linux
`~/.local/share/org.encroissant.app`); **Open database** opens external files
read-only and remembers them, with no copy-into-library feature.

**Consequences.** Practice deck progress and open tabs of exporter users are
not carried over; users add databases manually (external databases open
read-only; Tauri's own profile is never read or written). The shipping Tauri
app is unaffected and no fallback return to Tauri is planned. Preview profiles
written before the change still load (`existing_preview_*` tests), existing
Tauri databases remain ordinary read-only files, and the app no longer ships
an exporter snapshot or imports any Tauri state. Related architecture,
requirements, parity checklist and packaging documentation mark the removed
epic/features/risks accordingly; the real-Tauri-profile migration rehearsal
gate is dropped.

**Amendment (2026-12-22).** The help note on the Databases page is removed in all
languages. The app gives no migration support or hints for the Tauri app; users
load their games as PGN databases.

## ADR-015: Never lose PGN content silently

**Status:** Accepted (2026-12-22).

**Context.** In-place saves (ADR-005) rewrite a game from its parsed tree. The
save check compared that tree only with its own export, so anything lost while
parsing went unnoticed. A variation repeating the main-line move even became
the main line.

**Decision.**

- The parser never merges moves. Only playing a move on the board reuses an
  existing one.
- Games with null moves (`--`, `Z0`) are refused with a clear message, because
  the tree cannot represent them. Skipping them, as React does, would delete
  the rest of the line on the next save. Supporting them is a possible later
  feature.
- `;` comments are kept and written as `{}` comments.
- `ec_domain::unsupported_content` lists what parsing drops (`%` lines, NAGs
  above 255, unknown tokens). Saving such a game asks first; auto-save pauses
  with its usual notice. Accepting still refuses externally changed files.
- The parser is compared with React's on a large corpus
  ([pgn-fixtures.md](../gpui/pgn-fixtures.md#parser-corpus)).

**Consequences.** Annotated files that use null moves can't be opened in the
native app yet. Users see one extra question per game with unsupported content.

## ADR-016: Remove the React/Tauri app before the release gates pass

**Status:** Accepted (2026-12-22). Supersedes the removal condition of
[ADR-001](#adr-001-native-gpui-executable-next-to-the-tauri-app).

**Context.** The fork carried two apps. The old one took effort (failing TypeScript
gates, slow CI) without being developed further, and its code stays available
in the [upstream repository](https://github.com/franciscoBSalgueiro/en-croissant).

**Decision.**
- Delete the React/Tauri app with its tests, tooling and release workflow. The
  repository contains only the Rust app and the shared crates.
- Use upstream as the behaviour reference.
- Files the native app needs moved next to their users: translations to
  `crates/ec-i18n/translations`, board images, piece sets and app icons to
  `apps/ec-gpui/assets`, the vision model to `apps/ec-gpui/resources/vision`.
- The quality gates apply to the whole repository. Raise test coverage and
  mutation scores before the first stable release; exceptions need a reason.

**Consequences.** This fork can't build a release of the old app any more. The
gates for the first stable release stay as they are. The PGN, practice and
spaced-repetition fixtures generated from the TypeScript code stay as
regression tests but can only be regenerated from an older commit; the live
comparison of 20,000 generated games with React's parser is gone
([pgn-fixtures.md](../gpui/pgn-fixtures.md)).

## ADR-017: Rename the stable channel to Kingfisher

**Status:** Accepted (2026-12-22). Supersedes the name and identity values of
[ADR-006](#adr-006-separate-identity-per-channel-stable-name-tempozug).

**Context.** The maintainer prefers the name Kingfisher. No stable release was
published under the name Tempozug, so the identity can still change without an
update path. Other software already uses the bare name `kingfisher`, for example
[MongoDB's secret scanner](https://mongodb.github.io/kingfisher/).

**Decision.**

- Visible name, documents folder and User-Agent token: `Kingfisher`.
- Technical name: `kingfisher-chess` for the profile, package, `kingfisher-chess://`
  scheme, release repository and `kingfisher-chess-v*` tags. Bundle id and Lichess
  client id: `io.github.martinotten.kingfisher-chess`, which needs no domain.
- Stable packages use the Kingfisher app icons and name the fork's maintainer as
  publisher. Upstream stays the author, and the About attribution, licence and
  upstream links are unchanged.
- The keyring service of both channels is `io.github.martinotten.kingfisher-chess.accounts`,
  because the OS shows this name in its keychain prompt. Entries under the former
  name `org.encroissant.accounts` are neither read, copied nor deleted.
- The preview channel is called `Kingfisher Preview`: bundle id
  `io.github.martinotten.kingfisher-chess.preview`, scheme
  `kingfisher-chess-preview://`, profile and package `kingfisher-chess-preview`,
  documents folder `Documents/Kingfisher Preview`. Both channels share icons and
  publisher. The `gpui-v*` tags stay.
- The app names En Croissant only as the project it was forked from (About
  dialog and the source of the optional vision model). Links to its website,
  documentation and Discord server are removed.
- The catalog hosts don't change
  ([ADR-008](#adr-008-keep-upstream-catalog-hosts-and-keychain-service-name-for-now)).

**Consequences.** Builds that used the `tempozug` or `ec-gpui-preview`
profile start with a new profile. Those folders, `Documents/Tempozug` and
`Documents/EnCroissant` are left untouched, and nothing is copied from them. The GitHub repository was renamed to
`martinotten/kingfisher-chess` on 2026-12-22, and both channels use it for update
checks. Renaming again after a stable release
would need a profile migration. Users sign in to Lichess once more; until then a
linked account works as a public account.

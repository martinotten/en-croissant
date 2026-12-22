# Deployment View

The system is a desktop application: there is no server component. Release
artifacts are built on GitHub Actions and installed locally; each installation
keeps its state in the user's profile directory and talks to external services
only when the user asks.

## Infrastructure Level 1

```mermaid
flowchart LR
  dev["Developer machine / git worktrees"] --> ci["GitHub Actions: gpui-quality.yml, gpui-preview.yml, gpui-release.yml"]
  ci --> releases["GitHub Releases (draft preview gpui-v* / manual stable kingfisher-chess-v*)"]
  releases --> desktop["User desktop: installed ec-gpui app"]
  desktop --> profile["Profile directory (ec-gpui-preview / kingfisher-chess)"]
  desktop --> documents["Documents folder (EnCroissant / Kingfisher)"]
  desktop --> engines["External UCI engines"]
  desktop --> keychain["OS keychain (org.encroissant.accounts)"]
```

**Motivation.** The app ships as native installers built by `cargo-packager`
0.11.8 on GitHub-hosted macOS, Linux and Windows runners. Publishing is a
separate manual or tag-driven step; users install the artifacts and run the app
standalone, with optional outbound HTTPS to Lichess, Chess.com, chessdb.cn,
encroissant.org and GitHub. The former Tauri app is released upstream only.

**Quality and performance features.** Builds are reproducible per target with
`--locked` and pinned Git revisions. Each release target receives a matching
AIX DuckDB extension. CI runs shared-crate tests, GPUI tests, parity fixture
comparison and shell-independence checks before packaging. Installed builds
are currently ad-hoc signed (macOS) or unsigned (Windows/Linux); signing
material is only used when repository secrets are configured.

**Mapping of building blocks to infrastructure.** The `ec-gpui` binary (with
the shared `ec-*` crates statically linked) is the only deployed executable.
Bundled resources (sound and the AIX extension) are placed by the installer;
UI assets, pieces, translations and the ChessQ/DINOv2 notice/licence texts are
embedded in the binary via GPUI's `AssetSource`. The optional ChessQ
board-recognition model is not packaged: after explicit user consent it is
downloaded to `<profile>/models/` and verified (size + SHA-256). User state is
written to the profile directory; user PGN and DuckDB files live wherever the
user opens or saves them.

### Release Channels and Matrix

`.github/workflows/gpui-release.yml` runs on manual `workflow_dispatch`
(`channel` input `preview` or `stable`, default `preview`) and on pushes of
`gpui-v*` tags (always preview). Stable is manual-only; there is intentionally
no automatic `kingfisher-chess-v*` tag trigger yet because the performance and
installed-build gates are not green. Only `gpui-v*` preview tag runs create
a **draft** GitHub release; publishing the draft is manual. Stable release
builds still expect the `kingfisher-chess-v*` tag prefix for update checks.

| Runner           | Rust target                | AIX extension target | Formats / artifacts                    |
| ---------------- | -------------------------- | -------------------- | -------------------------------------- |
| `macos-latest`   | `aarch64-apple-darwin`     | `osx_arm64`          | `.app`, `.dmg` (and `.app.zip` upload) |
| `macos-15-intel` | `x86_64-apple-darwin`      | `osx_amd64`          | `.app`, `.dmg` (and `.app.zip` upload) |
| `ubuntu-24.04`   | `x86_64-unknown-linux-gnu` | `linux_amd64`        | `.deb`, `.AppImage`                    |
| `windows-latest` | `x86_64-pc-windows-msvc`   | `windows_amd64`      | NSIS `*-setup.exe`                     |

Before packaging, the workflow checks that `Packager.toml`'s version matches
`apps/ec-gpui/Cargo.toml`, tests every shared crate and rejects `tauri`/`gpui`
in their dependency trees, tests the GPUI app, downloads the target AIX
extension with `scripts/prepare-aix-extension.mjs`, builds the release binary
with the selected `EC_GPUI_CHANNEL`, and rewrites the checkout copy of
`Packager.toml` for the channel with
`scripts/gpui/configure-packager.mjs --channel "$EC_GPUI_CHANNEL"`. The
committed `Packager.toml` remains the preview configuration. Details and the
default-switch runbook are in
[`docs/gpui/packaging.md`](../gpui/packaging.md).

## Infrastructure Level 2

### Installed Application Layout

cargo-packager maps the resources listed in
[`apps/ec-gpui/Packager.toml`](../../apps/ec-gpui/Packager.toml)
(`sound/`, `aixchess.duckdb_extension`) plus icons and file associations as
follows. The ChessQ vision model is deliberately not packaged (ADR-013).
Preview product name is `En Croissant Preview` / package
`en-croissant-preview`; stable is `Kingfisher` / package `kingfisher-chess` (after
`configure-packager.mjs --channel stable`).

| Platform / format          | Executable                                                                                             | Resources                                                            | Other installed items                                                                                          |
| -------------------------- | ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| macOS `.app` (plus `.dmg`) | `<Product>.app/Contents/MacOS/ec-gpui`                                                                 | `<Product>.app/Contents/Resources/{sound,aixchess.duckdb_extension}` | Entitlements from `src-tauri/Entitlements.plist`; `.pgn` association and URL scheme in the bundle              |
| Linux `.deb`               | `/usr/bin/ec-gpui`                                                                                     | `/usr/lib/ec-gpui/{sound,aixchess.duckdb_extension}`                 | `/usr/share/applications/ec-gpui.desktop` (`Exec=ec-gpui %U`, `.pgn` MIME and scheme handler), hicolor icons   |
| Linux `.AppImage`          | `<mount>/usr/bin/ec-gpui`                                                                              | `<mount>/usr/lib/ec-gpui/...`                                        | Compatibility copy of the AIX extension at `<mount>/usr/libexec/en-croissant/aixchess.duckdb_extension`        |
| Windows NSIS               | `<install dir>\ec-gpui.exe` in `$INSTDIR` (default `%LOCALAPPDATA%\En Croissant Preview\` for preview) | Next to the executable                                               | Current-user install mode; `*-setup.exe` installer (documented preview name `ec-gpui_<version>_x64-setup.exe`) |

### Resource Lookup Order

[`apps/ec-gpui/src/resources.rs`](../../apps/ec-gpui/src/resources.rs) resolves
the packaged sound directory and AIX extension:

1. Environment override (`EC_SOUND_DIR`, `EC_AIX_EXTENSION`); invalid paths
   fall through.
2. `<exe dir>/<resource>` and `<exe dir>/resources/<resource>` (Windows NSIS
   and local/development layouts).
3. macOS: `<exe dir>/../Resources/<resource>`.
4. Linux: `<exe dir>/../lib/ec-gpui/<resource>` (normally
   `/usr/lib/ec-gpui/...`) and `$APPDIR/usr/lib/ec-gpui/<resource>` for
   AppImage.
5. AIX extension on Linux only: legacy Tauri locations
   `/usr/lib/en-croissant`, `/usr/lib64/en-croissant`,
   `/usr/share/en-croissant`, `/usr/libexec/en-croissant` and
   `/libexec/en-croissant`.
6. Repository paths for local builds (repo-root `sound/`, repo-root
   `aixchess.duckdb_extension`).

The optional ChessQ vision model resolves separately in
[`apps/ec-gpui/src/vision_model.rs`](../../apps/ec-gpui/src/vision_model.rs):
`EC_VISION_MODEL` override → `<profile>/models/chessq-lite-v4.safetensors` →
repository development copy only in debug builds (`cfg(debug_assertions)`);
release builds never use repository paths. It is downloaded only after an
explicit click, respects Settings → Data → Network access, checks size
(63,147,914 bytes) and SHA-256
(`fd269bcfdefe6208b75490d7ac72524c0970f8212470a88012ce755b5f092d10`), writes
to a temp file in `models/`, fsyncs, atomically renames and never overwrites an
existing model; notice/licence files are embedded in
[`apps/ec-gpui/assets/vision/`](../../apps/ec-gpui/assets/vision) and written
beside the downloaded model. The pinned download host is
`raw.githubusercontent.com` (upstream commit; may move to a Kingfisher release
asset later).

Pieces, Tabler icons and translations are compiled into the binary, so no UI
resource directory is installed.

### Profile Directories and Stores

The profile directory name comes from the build-time channel
(`apps/ec-gpui/src/brand.rs`), not from the bundle identifier:

| OS        | Profile directory                                                                                |
| --------- | ------------------------------------------------------------------------------------------------ |
| macOS     | `~/Library/Application Support/<profile-dir>`                                                    |
| Windows   | `%APPDATA%/<profile-dir>` (backslash separator; fallback `%LOCALAPPDATA%`)                       |
| Linux/BSD | `$XDG_CONFIG_HOME/<profile-dir>`, fallback `~/.config/<profile-dir>`                             |
| Any       | `EC_GPUI_PROFILE` overrides the directory and disables the automatic preview-to-stable migration |

`<profile-dir>` is `ec-gpui-preview` for preview and `kingfisher-chess` for stable.
Tauri keeps its own app-data directory under `org.encroissant.app`.

| Store                                                                                               | Location    | Content                                                                                                    |
| --------------------------------------------------------------------------------------------------- | ----------- | ---------------------------------------------------------------------------------------------------------- |
| `preferences.json`                                                                                  | profile dir | Settings, board/engine/report defaults, language, shortcuts                                                |
| `tabs.json`                                                                                         | profile dir | Session: open tabs and panel state                                                                         |
| `window.json`                                                                                       | profile dir | Window size, position, maximized state                                                                     |
| `engines.json`                                                                                      | profile dir | Configured UCI engines                                                                                     |
| `databases.json`                                                                                    | profile dir | Registered databases                                                                                       |
| `puzzles.json`                                                                                      | profile dir | Puzzle databases and solve state                                                                           |
| `accounts.json`                                                                                     | profile dir | Linked account metadata (tokens are in the OS keychain)                                                    |
| `directories.json`                                                                                  | profile dir | File browser directories                                                                                   |
| `practice/decks.json`, `practice/settings.json`                                                     | profile dir | Repertoire practice decks and settings                                                                     |
| `instance.json`                                                                                     | profile dir | Single-instance port and random token (mode 0600)                                                          |
| `profile_migration.json`                                                                            | profile dir | Marker of the one-time preview→stable migration (source path and time)                                     |
| `<profile>/databases/*.duckdb`                                                                      | profile dir | Default writable DuckDB databases; databases outside this directory are opened read-only                   |
| `<profile>/models/chessq-lite-v4.safetensors` + `NOTICE-ChessQ`, `LICENSE-ChessQ`, `LICENSE-DINOv2` | profile dir | Optional verified ChessQ board-recognition model and its notice/licence files; not installed by the bundle |

The default documents folder is `Documents/EnCroissant` for preview and
`Documents/Kingfisher` for stable (with a `$HOME/...` fallback). Stable starts
with its own folder and leaves preview/Tauri folders untouched. All JSON
stores use atomic temp + fsync + rename writes; session writes are sequenced
off the main thread (ADR-011).

### Coexistence and Migration

| Item              | Tauri (shipping)      | Preview                                              | Stable: Kingfisher                       |
| ----------------- | --------------------- | ---------------------------------------------------- | ---------------------------------------- |
| Product / package | `en-croissant`        | `En Croissant Preview` / `en-croissant-preview`      | `Kingfisher` / `kingfisher-chess`        |
| Bundle identifier | `org.encroissant.app` | `org.encroissant.preview`                            | `io.github.martinotten.kingfisher-chess` |
| URL scheme        | `encroissant://`      | `encroissant-preview://` (+ legacy `encroissant://`) | `kingfisher-chess://`                    |
| Profile directory | Tauri app data dir    | `ec-gpui-preview`                                    | `kingfisher-chess`                       |
| Release tags      | `v*`                  | `gpui-v*`                                            | `kingfisher-chess-v*`                    |

The three identities install side by side without sharing profile data,
schemes or packages. On first stable launch, if the `kingfisher-chess` profile is
missing or empty and `ec-gpui-preview` exists, the known stores are staged,
fsynced, verified (JSON parse plus size/hash) and atomically renamed into
place; preview stays untouched as backup. The Tauri profile is never read or
written, and there is no automatic import from En Croissant (Tauri) (removed
by decision 2026-12-21, [ADR-014](09_architecture_decisions.md#adr-014-remove-tauri-import-no-automatic-migration-from-en-croissant)).
Tauri users install Kingfisher alongside Tauri, start fresh from the
language/theme welcome screen, and add databases manually; the Databases page
help note lists `org.encroissant.app`'s `db/` and `puzzles/` paths and **Add
database → Open database** opens external files read-only.

### Signing, Updates and Channels

| Target                     | Default (first stable releases, ADR-010)                         | With repository secrets                                                                                                                                 |
| -------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| macOS `.app` / `.dmg`      | Ad-hoc signed with `apps/ec-gpui/Entitlements.plist`, not notarised | Certificate imported into a temporary keychain; `APPLE_SIGNING_IDENTITY` replaces `"-"`; notarisation via `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` |
| Windows NSIS               | Unsigned                                                         | Optional PFX imported into `Cert:\CurrentUser\My`; `signtool.exe` via certificate thumbprint                                                            |
| Linux `.deb` / `.AppImage` | Unsigned                                                         | Unsigned (no Linux signing configured)                                                                                                                  |

Empty or missing secrets are skipped, so the workflow falls back to
ad-hoc/unsigned automatically. There is no in-app updater or GPUI update feed:
`Help → Check for updates` is user-initiated, respects the network setting,
matches the channel tag prefix (`gpui-v*` for preview, `kingfisher-chess-v*` for
stable) in the configured repository, and only offers to open the release
page. Tauri's updater keys and feed are never reused.

See [`docs/gpui/packaging.md`](../gpui/packaging.md) for the packaging
configuration, the channel identity inventory, installed-build checks and the
rollback procedure.

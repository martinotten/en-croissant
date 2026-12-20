# GPUI release packaging

`apps/ec-gpui` is packaged with [`cargo-packager`](https://docs.crabnebula.dev/packager/)
0.11.8 using the standalone [`apps/ec-gpui/Packager.toml`](../../apps/ec-gpui/Packager.toml)
configuration. The shipping Tauri app (`src-tauri/tauri.conf.json`,
`.github/workflows/release.yml`) is unchanged.

The preview intentionally uses a separate identity from Tauri:

| Item | Tauri (shipping) | GPUI preview |
| --- | --- | --- |
| Product name | `en-croissant` | `En Croissant Preview` |
| Bundle identifier | `org.encroissant.app` | `org.encroissant.preview` |
| URL scheme | `encroissant://` | `encroissant-preview://` |
| Profile directory | Tauri app data dir (`org.encroissant.app`) | `ec-gpui-preview` in the OS config dir |
| Update feed | `https://www.encroissant.org/updates` | none |

Nothing in the preview touches Tauri's profile, URL scheme, updater key or
update feed.

## Rebrand

The GPUI app's product identity lives in one Rust inventory:

- `apps/ec-gpui/src/brand.rs` exposes the shared network identity from
  `crates/ec-accounts/src/brand.rs` and holds the app-facing strings
  (`DISPLAY_NAME`, `SHORT_NAME`, `BUNDLE_ID`, `PROFILE_DIR_NAME`,
  `DEEP_LINK_SCHEMES`, `DOCUMENTS_FOLDER_NAME`, `WINDOW_TITLE`,
  `ABOUT_ATTRIBUTION`, `LICENSE`, `RELEASES_REPO`, catalog hosts and the
  localization keys that embed the current product name).
- `crates/ec-accounts/src/brand.rs` holds the UI-free network/service values
  shared with other shells: User-Agent token and repository URL, Lichess OAuth
  client id, keyring service name, and catalog hosts/endpoints.
- `apps/ec-gpui/Packager.toml` still has to mirror `DISPLAY_NAME`/`BUNDLE_ID`
  and the primary deep-link scheme in `product-name`, `identifier`,
  `[[deep-link-protocols]]`, and the deb package name. Change those alongside
  the Rust inventory; `brand.rs` does not generate the TOML.
- Keep the `encroissant-migration` snapshot format identifiers, the
  "Import from En Croissant (Tauri)" wording, and the read-only Tauri import
  path unchanged when rebranding. React/`src-tauri` code and existing
  translation catalogs are separate work.

The unit test `no_product_literals_outside_brand_inventory` in
`apps/ec-gpui/src/brand.rs` rejects product-name literals elsewhere in the GPUI
source except the migration/i18n files, the unchanged Tauri-import wording,
and tests.

### Safe to change in code

These values are presentation or network metadata with no persisted local
format that needs migration:

- display name, short name, window title, About attribution and license label;
- releases repository (`RELEASES_REPO` and the derived endpoint/base URL);
- User-Agent product token/repository URL and catalog/website URLs (update the
  server endpoints and OAuth client registration in the same change);
- bundle/application identifier and package metadata (update
  `Packager.toml`, installers, update feed and workflow asset names together;
  a bundle-id change does **not** by itself move any user data below, and a
  new bundle id cannot upgrade an installed bundle in place).

### Values that need a one-time migration

Changing any of these values makes existing users look like fresh installs
unless the new version migrates old data. Each migration must read the old
location **once**, copy/move into the new location safely, and then use only
the new location (never fall back forever to the old name).

| Value | Current value | One-time migration requirements |
| --- | --- | --- |
| Profile directory | `ec-gpui-preview` in the OS config dir (`PROFILE_DIR_NAME`) | On first launch with the new name, if the new profile directory is missing/empty and the old directory exists, copy or move the known profile stores (`preferences.json`, `window.json`, `engines.json`, `tabs.json`, `puzzles.json`, `databases.json`, `directories.json`, `accounts.json`, `practice/`) with interrupted-write safety. Verify the copy before removing/archiving the old directory; leave the old directory untouched on any error so startup can retry. Never read the Tauri profile automatically. |
| Keyring service | `org.encroissant.accounts` (`KEYRING_SERVICE`) | On first credential-store use, if the new service has no token for an account, look up the old service once, write the token into the new service, and verify it. Delete the old entry only after the new write succeeds; if the keyring is locked or fails, keep the old entry and retry or ask the user to sign in again. Never log or write tokens to plain files. |
| Default documents folder | `Documents/EnCroissant` (fallback `$HOME/EnCroissant`, `DOCUMENTS_FOLDER_NAME`) | If `directories.json` has no custom `document-dir`, the new default folder is absent and the old folder exists, move/copy its contents to the new default folder once without overwriting conflicts; keep the old folder as backup until the copy is verified. Custom document directories stay untouched. |
| Deep-link schemes | `encroissant-preview://` (primary) and legacy `encroissant://` (`DEEP_LINK_SCHEMES`) | Register the new scheme and keep the old scheme(s) registered and parsed for at least one release so existing links still resolve. Handle old and new schemes with identical `import` parsing/forwarding, then remove the old registration only after that release. Update `Packager.toml`, desktop entries and workflows together. |

## Local build

Prerequisites: stable Rust, Node 24 for the AIX extension download, and the
[GPUI platform dependencies](https://gpui.rs/docs/installation/). On Ubuntu
24.04 the workflow installs `libfontconfig-dev libwayland-dev libxkbcommon-dev
libxcb1-dev libxkbcommon-x11-dev libvulkan1 libasound2-dev patchelf`.

From the repository root:

```sh
# Fetch the platform-specific AIX extension to <repo>/aixchess.duckdb_extension.
# The script detects the host target; set AIX_EXTENSION_TARGET to override
# (linux_amd64, osx_arm64, osx_amd64, windows_amd64, ...).
AIX_EXTENSION_FORCE_DOWNLOAD=1 node scripts/prepare-aix-extension.mjs

# Packager.toml expects the binary at apps/ec-gpui/target/release/ec-gpui(.exe).
CARGO_TARGET_DIR="$PWD/apps/ec-gpui/target" \
  cargo build --locked --release --manifest-path apps/ec-gpui/Cargo.toml

cargo install cargo-packager --locked --version 0.11.8

# Linux: deb + AppImage; macOS: app + dmg; Windows: nsis.
cargo packager --release --formats deb,appimage --config apps/ec-gpui/Packager.toml
# macOS:   cargo packager --release --formats app,dmg --config apps/ec-gpui/Packager.toml
# Windows: cargo packager --release --formats nsis --config apps/ec-gpui/Packager.toml
```

Outputs are written to `apps/ec-gpui/dist/` (ignored by git), with
cargo-packager intermediates in `apps/ec-gpui/dist/.cargo-packager/`.

Path resolution matters:

- cargo-packager 0.11.8 changes its working directory to the directory
  containing `Packager.toml` before packaging. All paths in `Packager.toml`
  are therefore relative to `apps/ec-gpui/`: resources are `../../sound`,
  `../../aixchess.duckdb_extension`, `../../src-tauri/resources/vision`, icons
  are `../../src-tauri/icons/*`, and entitlements are
  `../../src-tauri/Entitlements.plist`.
- `binaries-dir = "target/release"` is relative to `apps/ec-gpui/` and the
  binary is `ec-gpui` (cargo-packager appends `.exe` for Windows NSIS).
- A standalone `Packager.toml` does **not** inherit `version` from
  `Cargo.toml` in cargo-packager 0.11.8. `Packager.toml` carries `version =
  "0.1.0"` and `.github/workflows/gpui-release.yml` fails if it drifts from
  `apps/ec-gpui/Cargo.toml`. Update both when bumping the app version.
- `name = "ec-gpui"` is set explicitly. In cargo-packager 0.11.8, leaving
  `name` unset makes a standalone `--config` run try to read the config file
  path as a directory while looking for the nearest `Cargo.toml`
  (`Not a directory (os error 20)`).

### What is packaged

`Packager.toml` mirrors `src-tauri/tauri.conf.json`:

- macOS: `.app` (bundle `En Croissant Preview.app`) and `.dmg`.
- Windows: NSIS installer (`ec-gpui_<version>_x64-setup.exe`), current-user
  install mode (default).
- Linux: `.deb` (`en-croissant-preview`) and `.AppImage`.
- Resources: `sound/` → `sound/`, `aixchess.duckdb_extension` →
  `aixchess.duckdb_extension`, `src-tauri/resources/vision/` → `vision/`, and
  the Tauri icons from `src-tauri/icons`.
- File association: `.pgn` (`application/x-chess-pgn`). Tauri does **not**
  register `.pgn` in `tauri.conf.json` or an Info.plist; the preview adds it.
- Deep link: `encroissant-preview://` (not Tauri's `encroissant://`).
- UI assets: pieces and Tabler icons are embedded in the `ec-gpui` binary via
  GPUI's `AssetSource` (`apps/ec-gpui/src/board.rs`); translations are
  compiled into the app. No separate UI resource directory is needed.

## Signing, notarization and updates

| Target | Default | With repository secrets in `.github/workflows/gpui-release.yml` |
| --- | --- | --- |
| macOS `.app` / `.dmg` | Ad-hoc signed with `src-tauri/Entitlements.plist` (`signing-identity = "-"`), same entitlement as Tauri (`com.apple.security.cs.disable-library-validation`). Not notarized. | `APPLE_CERTIFICATE` + `APPLE_CERTIFICATE_PASSWORD` import the p12 into a temporary keychain; `APPLE_SIGNING_IDENTITY` replaces `"-"` in `Packager.toml`; `APPLE_ID` + `APPLE_PASSWORD` + `APPLE_TEAM_ID` enable `notarytool` notarization of the `.app` (cargo-packager signs the `.dmg` after creating it). |
| Windows NSIS | Unsigned. | Optional `WINDOWS_CERTIFICATE` (base64 PFX) + `WINDOWS_CERTIFICATE_PASSWORD` are imported into `Cert:\CurrentUser\My`; `WINDOWS_CERTIFICATE_THUMBPRINT` (or the imported certificate's thumbprint) is written into a temporary `[windows]` table so cargo-packager invokes `signtool.exe` (SHA-256, `http://timestamp.digicert.com` by default, override with `WINDOWS_TIMESTAMP_URL`). |
| Linux deb / AppImage | Unsigned (no Linux signing configured). | Unsigned. |

Empty or missing secrets are skipped: the workflow only exports the Apple
environment variables to cargo-packager when non-empty (cargo-packager treats
an empty `APPLE_*` variable as present), and keeps ad-hoc signing/unsigned
Windows when secrets are absent. `scripts/gpui/configure-packager.mjs` applies
the optional identity/thumbprint overrides to the CI checkout only; the
committed `Packager.toml` stays ad-hoc/unsigned. No GPUI updater artifacts are
created and no update signing key is used.

There is **no updater** for the preview and no update feed of its own. Help →
Check for updates (`apps/ec-gpui/src/updates.rs`) only runs when the user asks
and network access is enabled. It reads the public GitHub releases list of
this project's own repository (`releases_repo!` in `updates.rs`; the project is
a fork of `franciscoBSalgueiro/en-croissant` and never uses upstream's or
Tauri's update feed), picks the newest published `gpui-v*` release (`v*` once
the `Stable` channel is enabled) and offers to open its release page. It never
downloads anything. Manual installers are the distribution mechanism:

- `workflow_dispatch` produces per-platform workflow artifacts.
- Pushing a `gpui-v*` tag builds all platforms and attaches the installers to a
  **draft** GitHub release only. Publishing the draft is a manual step.
- Because the preview identifier, installer name and profile differ from
  Tauri, installing the preview does not upgrade or modify an installed Tauri
  app. If `cargo-packager`'s installer/updater formats later differ from
  Tauri's updater format, the signed manual installers above remain the
  fallback for upgrades.

### Signing caveats to verify on real runners

- cargo-packager 0.11.8 passes `--timestamp` to `codesign` even for the ad-hoc
  identity `"-"`. Verify the first macOS run works with ad-hoc signing; if
  `codesign` rejects timestamping with an ad-hoc signature, omit
  `signing-identity` for unsigned builds or sign with a Developer ID. CI with
  Apple secrets should always override `signing-identity`.
- cargo-packager notarizes the `.app` before creating the `.dmg`; it signs the
  `.dmg` but does not run a separate notarization/staple on the `.dmg`. Check
  Gatekeeper on the first notarized release; add a `notarytool submit` /`stapler`
  step if needed.
- Windows signing is configured through `windows.certificate-thumbprint` and
  `signtool.exe`; cargo-packager has no native `WINDOWS_*` environment
  variable contract, so the workflow patches the config and relies on the
  imported certificate.
- No signing material is stored in the repository; the Apple/Windows secrets
  must be configured in GitHub before signed release artifacts can be
  produced.

## Runtime resource lookup vs. cargo-packager layout

cargo-packager 0.11.8 places mapped resources as follows:

- macOS `.app`: `Contents/Resources/<target>`, executable at
  `Contents/MacOS/ec-gpui`.
- Windows NSIS: next to the executable in `$INSTDIR` (current-user default
  `%LOCALAPPDATA%\En Croissant Preview\`).
- Linux `.deb`: executable `/usr/bin/ec-gpui`, resources
  `/usr/lib/<main-binary-name>/<target>` = `/usr/lib/ec-gpui/...`.
- Linux AppImage: same deb-style AppDir layout (`usr/bin/ec-gpui`,
  `usr/lib/ec-gpui/...`) wrapped by linuxdeploy; resources stay in
  `usr/lib/ec-gpui/...`.

The runtime lookups now go through **one shared resolver**,
`apps/ec-gpui/src/resources.rs`, used for:

- Vision: `apps/ec-gpui/src/diagram.rs` (`model()`) passes the resolved
  `vision/chessq-lite-v4.safetensors` path to `ec-services::vision::recognize`.
- Sound: `apps/ec-gpui/src/sound.rs` resolves `sound/` and creates the one
  workspace-wide `ec_sound::SoundPlayer` (the crate keeps
  `resolve_sound_dir()` for standalone callers with the same Linux libdir
  candidate).
- AIX extension: `apps/ec-gpui/src/pages/databases.rs`
  (`resolve_aix_extension()`) passes the resolved path to `ec-db`'s
  `DbConfig`.

Candidate order for every resource:

1. environment override: `EC_VISION_MODEL`, `EC_SOUND_DIR` or
   `EC_AIX_EXTENSION` (first candidate; invalid paths fall through);
2. `<exe dir>/<resource>` and `<exe dir>/resources/<resource>` (Windows NSIS
   and local/dev layouts);
3. macOS: `<exe dir>/../Resources/<resource>`;
4. Linux: `<exe dir>/../lib/ec-gpui/<resource>` = `/usr/lib/ec-gpui/<resource>`,
   plus `$APPDIR/usr/lib/ec-gpui/<resource>` for AppImage (normalized and
   deduplicated);
5. AIX only, Linux legacy Tauri paths: `/usr/lib/en-croissant`,
   `/usr/lib64/en-croissant`, `/usr/share/en-croissant`,
   `/usr/libexec/en-croissant` and `/libexec/en-croissant`;
6. repository paths for local builds (`src-tauri/resources/vision`,
   repo-root `sound/`, repo-root `aixchess.duckdb_extension`).

Sound and vision candidates are directories/files respectively (vision probes
`<dir>/vision/chessq-lite-v4.safetensors`; sound probes `<dir>/sound`). The
candidate order is a pure function unit-tested with fake executable paths for
macOS, Windows, Linux deb, Linux AppImage and legacy AIX layouts.

| Resource | Platform / format | Packaged location | Runtime lookup result | Status |
| --- | --- | --- | --- | --- |
| Vision model | macOS `.app` | `En Croissant Preview.app/Contents/Resources/vision/chessq-lite-v4.safetensors` | `Contents/MacOS/../Resources/vision/...` | Covered |
| Vision model | Windows NSIS | `%LOCALAPPDATA%\En Croissant Preview\vision\chessq-lite-v4.safetensors` (next to `ec-gpui.exe`) | `<exe dir>/vision/...` | Covered |
| Vision model | Linux `.deb` | `/usr/lib/ec-gpui/vision/chessq-lite-v4.safetensors` | `<exe dir>/../lib/ec-gpui/vision/...` = `/usr/lib/ec-gpui/vision/...` | Covered |
| Vision model | Linux AppImage | `<mount>/usr/lib/ec-gpui/vision/chessq-lite-v4.safetensors` | `<mount>/usr/bin/../lib/ec-gpui/vision/...` / `$APPDIR/usr/lib/ec-gpui/vision/...` | Covered |
| Sound | macOS `.app` | `Contents/Resources/sound/...` | `Contents/MacOS/../Resources/sound` | Covered |
| Sound | Windows NSIS | `<install dir>\sound\...` | `<exe dir>/sound` | Covered |
| Sound | Linux `.deb` | `/usr/lib/ec-gpui/sound/...` | `<exe dir>/../lib/ec-gpui/sound` = `/usr/lib/ec-gpui/sound` | Covered |
| Sound | Linux AppImage | `<mount>/usr/lib/ec-gpui/sound/...` | `<mount>/usr/bin/../lib/ec-gpui/sound` / `$APPDIR/usr/lib/ec-gpui/sound` | Covered |
| AIX extension | macOS `.app` | `Contents/Resources/aixchess.duckdb_extension` | `<exe dir>/../Resources/aixchess.duckdb_extension` | Covered |
| AIX extension | Windows NSIS | `<install dir>\aixchess.duckdb_extension` | `<exe dir>/aixchess.duckdb_extension` | Covered |
| AIX extension | Linux `.deb` | `/usr/lib/ec-gpui/aixchess.duckdb_extension` | `<exe dir>/../lib/ec-gpui/aixchess.duckdb_extension` | Covered (legacy deb compatibility copy removed) |
| AIX extension | Linux AppImage | Canonical `<mount>/usr/lib/ec-gpui/aixchess.duckdb_extension`; `[appimage.files]` copy at `<mount>/usr/libexec/en-croissant/aixchess.duckdb_extension` | canonical path first; legacy `<mount>/usr/libexec/en-croissant/...` fallback | Covered; AppImage compatibility copy retained |

The Linux AIX AppImage compatibility copy stays in `Packager.toml`
(`[appimage.files]` → `/usr/libexec/en-croissant/aixchess.duckdb_extension`):
linuxdeploy rewrites ELF files under `usr/lib`, which corrupts DuckDB
extension footers. The resolver now checks `/usr/lib/ec-gpui` first and falls
back to `/usr/libexec/en-croissant`, so this copy can be removed once an
AppImage build has been verified not to rewrite/corrupt the extension. The
`[deb.files]` `/usr/lib/en-croissant` copy was removed; the resolver still
accepts that legacy path.

### Installed runtime handling (phase 1 follow-ups completed)

- **CLI and file URLs** (`apps/ec-gpui/src/launch.rs`): plain paths, relative
  paths resolved against the process cwd, `--` to stop option parsing, and
  `file://` URLs (percent-decoded, `localhost`/empty authority only, Windows
  drive paths normalised) are parsed into open-file actions.
- **Deep links**: `encroissant-preview://import?url=<game URL>` (and legacy
  `encroissant://` spelling) mirrors Tauri's `handleDeepLink` →
  `importDeepLink`: only the `import` host is accepted, the `url` query
  parameter is required and must be `http(s)`, the game PGN is fetched with
  `ec-accounts::get_game_from_url` and opened in a new analysis tab; missing
  or unsupported parameters show a status message. No other scheme/host is
  acted on and nothing from a URL is executed.
- **Single instance** (`apps/ec-gpui/src/instance.rs`): a second launch
  forwards its exact arguments and cwd over a loopback socket to the running
  instance and exits. The endpoint file (`instance.json`, port + random
  token) lives in the GPUI profile directory with mode 0600 (0700 directory on
  Unix); requests require the token, are size/count/UTF-8-or-bytes validated
  (base64 for non-UTF-8 argv/cwd) and go through the same safe CLI parser. No
  shell is ever invoked.
- **macOS open/reopen events**: `Application::on_open_urls` queues file and
  deep-link URLs into the same workspace inbox; `Application::on_reopen`
  activates the existing window and focuses it. (Real Finder/LaunchServices
  and Windows/Linux desktop-launch verification remains an installed-build
  gate; see below.)

### Remaining installed-build checks

1. Verify on macOS arm64/x64, Windows x64 and Linux x64 (X11, Wayland, AppImage)
   that a desktop `.pgn` launch passes `file://`/`%U` or `%1` correctly, an
   `encroissant-preview://import?url=...` link opens an analysis tab, and a
   second launch forwards to the first while rejecting other local users.
2. Verify the AppImage AIX extension loads without the `/usr/libexec` copy
   after checking linuxdeploy behaviour; then remove `[appimage.files]`.
3. Confirm GPUI's macOS platform delivers open-file URLs through
   `on_open_urls` and dock double-click through `on_reopen` on real hardware.

## Preview profile and identifier switch-over

The GPUI profile is **not** derived from the bundle identifier:
`apps/ec-gpui/src/preferences.rs` uses `brand::PROFILE_DIR_NAME` (currently
`ec-gpui-preview`):

- Windows: `%APPDATA%\ec-gpui-preview` (fallback `%LOCALAPPDATA%`)
- macOS: `~/Library/Application Support/ec-gpui-preview`
- Linux/BSD: `$XDG_CONFIG_HOME/ec-gpui-preview`, fallback
  `~/.config/ec-gpui-preview`
- `EC_GPUI_PROFILE` overrides the directory.

Tauri's app data directory is separate (its `org.encroissant.app` identifier).
Changing the GPUI bundle identifier alone will not move `ec-gpui-preview` and
will not read or write Tauri's profile. On a first launch with no
`preferences.json`, the GPUI app shows a welcome screen; it only stats the
default Tauri app-data directory (`$XDG_DATA_HOME`/`~/.local/share`,
`~/Library/Application Support`, or `%APPDATA%` + `org.encroissant.app`) to
offer a pre-filled import wizard path. No Tauri files are read until the user
clicks Import; the marker is `first_run_done` in the GPUI profile, and a seeded
`preferences.json` or `EC_GPUI_PERF` perf run skips the welcome. OAuth tokens in
both shells use the keyring service `brand::KEYRING_SERVICE` (currently
`org.encroissant.accounts`, defined in `crates/ec-accounts/src/brand.rs`), which
is also independent of the bundle identifier.

### Decision

Keep `org.encroissant.preview`, `En Croissant Preview`, and
`encroissant-preview` while Tauri ships and the preview is opt-in/fallback.
**Adopt Tauri's `org.encroissant.app` and `encroissant://` only at the final
switch**, after the Tauri fallback window closes and the runtime URL/file
handling and migration rehearsals pass. A shared identifier cannot safely
coexist with an installed Tauri app (OS protocol/document registration and
installer identity collide), and the release gate requires a side-by-side
Tauri fallback for at least one stable release.

### Switch-over checklist

1. Runtime work above is implemented for the preview scheme (`encroissant-preview://`
   plus legacy `encroissant://` parsing, CLI/file `file://` URLs, single-instance
   forwarding, `on_open_urls`/`on_reopen`); finish tests on installed builds.
2. Decide the final profile directory. During the identifier flip, keeping the
   data directory named `ec-gpui-preview` avoids silently relocating user data;
   if it is renamed (e.g. to `org.encroissant.app` or `en-croissant`), ship a
   versioned migration with backup, validation, interrupted-write handling and
   a rollback path. Never read the Tauri profile directly; the existing Tauri
   exporter remains the import path.
3. Verify the first-run welcome/import flow on every target: empty profile
   shows the welcome, a seeded `preferences.json` or `EC_GPUI_PERF` perf/smoke
   run skips it, detection only stats the default Tauri app-data directory
   (`brand::TAURI_BUNDLE_ID`), Start fresh/Apply writes `first_run_done`,
   Settings → Import and Help → Import from En Croissant… remain available, and
   an imported Tauri folder or exporter JSON reloads a migrated workspace.
4. Only after Tauri is no longer published as the default: update
   `Packager.toml` to `identifier = "org.encroissant.app"`,
   `product-name = "En Croissant"` (if taking over the Tauri name), and
   `schemes = ["encroissant"]`. Update the workflow/release asset names and
   docs; remove the preview scheme.
5. Leave Tauri's updater feed/keys untouched while Tauri ships. If GPUI gains an
   updater later, give it its own feed/key until the switch, then decide
   whether to reuse the Tauri update channel; manual signed installers remain
   the fallback whenever updater formats differ.
6. Rehearse on every target: install over/alongside Tauri, open a `.pgn` by
   CLI and file association, open an `encroissant://` link, verify only one
   instance and forwarding, verify profile/data isolation and rollback to
   Tauri, and run a signed upgrade and downgrade. Publish an opt-in beta before
   changing the default.

## CI validation

`.github/workflows/gpui-release.yml` runs on manual dispatch and on `gpui-v*`
tags. It mirrors `release.yml`'s platform/AIX targets: macOS arm64
(`macos-latest`), macOS x64 (`macos-15-intel`), Ubuntu 24.04 (`linux_amd64`)
and Windows x64 (`windows_amd64`). It installs the GPUI Linux build
dependencies (including `libasound2-dev`), checks `Packager.toml`'s version
against the crate, runs the shared crate tests/shell-independence check and
the GPUI app tests, downloads the target AIX extension with
`AIX_EXTENSION_TARGET`, builds the release binary, installs the pinned
`cargo-packager`, packages, uploads artifacts for every run, and creates a
draft GitHub release only for `gpui-v*` tags. Third-party actions are pinned by
commit SHA matching the repository's other workflows.

## Local validation performed

On the Linux arm64 musl host, with `cargo-packager 0.11.8` installed from
crates.io:

```sh
cargo packager --help
python3 -c 'import tomllib; ...'  # Packager.toml parses with Python tomllib
node --check scripts/gpui/configure-packager.mjs
node -e 'require("yaml").parse(fs.readFileSync(".github/workflows/gpui-release.yml", "utf8"))'
cargo packager --release --formats deb \
  --config apps/ec-gpui/Packager.toml \
  --out-dir /tmp/opencode/gpui-packager-out -v
```

The last command succeeded and produced
`/tmp/opencode/gpui-packager-out/ec-gpui_0.1.0_arm64.deb` (69.4 MB). Inspecting
the archive confirmed:

- control: `Package: en-croissant-preview`, `Version: 0.1.0`, `Maintainer:
  Francisco Salgueiro <fgcdbs@gmail.com>`, all GPUI dependencies, description
  `Ultimate Chess Toolkit`;
- `usr/bin/ec-gpui`;
- `usr/lib/ec-gpui/sound/...` (32 files), `usr/lib/ec-gpui/vision/...`,
  `usr/lib/ec-gpui/aixchess.duckdb_extension`;
- the earlier archive included the deb compatibility copy at
  `/usr/lib/en-croissant/aixchess.duckdb_extension`; `[deb.files]` is now
  removed from `Packager.toml` (the config still parses with `tomllib`), while
  AppImage keeps `[appimage.files]` under `/usr/libexec/en-croissant` (see
  above). Re-run packaging after the resolver change to confirm the rebuilt
  deb contains only `/usr/lib/ec-gpui/...`;
- `usr/share/applications/ec-gpui.desktop` with `Exec=ec-gpui %U`,
  `MimeType=application/x-chess-pgn;x-scheme-handler/encroissant-preview`;
- hicolor icons from `src-tauri/icons`.

`cargo-packager` has no `--dry-run` flag; the deb package run was the config
parse/validation. The existing `apps/ec-gpui/target/release/ec-gpui` file on
this host was a Mach-O cross-build artifact and was used only as the file
payload for the deb layout test. A full Linux release build of `ec-gpui`, and
macOS/Windows packaging runs, were not executed here; those formats were
checked against the cargo-packager 0.11.8 source and schema.

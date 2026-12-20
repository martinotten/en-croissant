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

There is **no updater** for the preview and no update feed. Manual installers
are the distribution mechanism:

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

The runtime lookups in this tree are:

- Vision: `apps/ec-gpui/src/diagram.rs` (`model()`), **not**
  `crates/ec-services/src/vision.rs` (`ec_services::vision::recognize` takes a
  caller-supplied weights path). Order: `EC_VISION_MODEL`, then
  `<exe dir>/vision/chessq-lite-v4.safetensors`, then
  `<CARGO_MANIFEST_DIR>/../../src-tauri/resources/vision/...` for local builds.
- Sound: `crates/ec-sound/src/lib.rs` (`resolve_sound_dir()`). Order:
  `EC_SOUND_DIR`, `<exe dir>/sound`, on macOS `<exe dir>/../Resources/sound`,
  then repository `sound/` for local builds. `apps/ec-gpui` does not currently
  depend on or invoke `ec-sound` (the README documents no audio facility; the
  crate and archive payload are prepared for wiring it in).
- AIX extension: `apps/ec-gpui/src/pages/databases.rs`
  (`resolve_aix_extension()`). Order: `EC_AIX_EXTENSION`, then for each of
  `<exe dir>`, `<exe dir>/resources`, `<exe dir>/../Resources`,
  `<exe dir>/../lib/en-croissant`, `<exe dir>/../lib64/en-croissant`,
  `<exe dir>/../share/en-croissant` it tries
  `<resource>/aixchess.duckdb_extension` and
  `<resource>/../../libexec/en-croissant/aixchess.duckdb_extension`, then
  `<exe dir>/../libexec/en-croissant/...` and
  `<exe dir>/../../libexec/en-croissant/...`.

| Resource | Platform / format | Packaged location | Runtime lookup result | Status |
| --- | --- | --- | --- | --- |
| Vision model | macOS `.app` | `En Croissant Preview.app/Contents/Resources/vision/chessq-lite-v4.safetensors` | `Contents/MacOS/vision/...` is checked; `Contents/Resources/vision/...` is **not** checked. | **Mismatch** (needs app follow-up or `EC_VISION_MODEL`) |
| Vision model | Windows NSIS | `%LOCALAPPDATA%\En Croissant Preview\vision\chessq-lite-v4.safetensors` (next to `ec-gpui.exe`) | `<exe dir>/vision/...` | Covered |
| Vision model | Linux `.deb` | `/usr/lib/ec-gpui/vision/chessq-lite-v4.safetensors` | `<exe dir>/vision/...` = `/usr/bin/vision/...`; no libdir fallback. | **Mismatch** (needs app follow-up or `EC_VISION_MODEL`) |
| Vision model | Linux AppImage | `<mount>/usr/lib/ec-gpui/vision/chessq-lite-v4.safetensors` | `<exe dir>/vision/...` = `<mount>/usr/bin/vision/...`; no libdir fallback. | **Mismatch** (needs app follow-up or `EC_VISION_MODEL`) |
| Sound | macOS `.app` | `Contents/Resources/sound/...` | `Contents/MacOS/../Resources/sound` | Covered by `resolve_sound_dir()` (once the app wires audio) |
| Sound | Windows NSIS | `<install dir>\sound\...` | `<exe dir>/sound` | Covered by `resolve_sound_dir()` (once wired) |
| Sound | Linux `.deb` | `/usr/lib/ec-gpui/sound/...` | `/usr/bin/sound`; no libdir fallback. | **Mismatch** (needs `crates/ec-sound` follow-up or `EC_SOUND_DIR`; also not wired in app yet) |
| Sound | Linux AppImage | `<mount>/usr/lib/ec-gpui/sound/...` | `<mount>/usr/bin/sound`; no libdir fallback. | **Mismatch** (same as deb) |
| AIX extension | macOS `.app` | `Contents/Resources/aixchess.duckdb_extension` | `<exe dir>/../Resources/aixchess.duckdb_extension` | Covered |
| AIX extension | Windows NSIS | `<install dir>\aixchess.duckdb_extension` | `<exe dir>/aixchess.duckdb_extension` | Covered |
| AIX extension | Linux `.deb` | Canonical `/usr/lib/ec-gpui/aixchess.duckdb_extension`; compatibility copy from `[deb.files]` at `/usr/lib/en-croissant/aixchess.duckdb_extension` | Canonical path is not checked; `<exe dir>/../lib/en-croissant/...` finds the compatibility copy. | Covered by compatibility copy; **canonical path mismatch** |
| AIX extension | Linux AppImage | Canonical `<mount>/usr/lib/ec-gpui/aixchess.duckdb_extension`; compatibility copy from `[appimage.files]` at `<mount>/usr/libexec/en-croissant/aixchess.duckdb_extension` | Final fallback `<exe dir>/../libexec/en-croissant/...` finds the compatibility copy. | Covered by compatibility copy; **canonical path mismatch** |

The Linux AIX compatibility copies mirror `src-tauri/tauri.linux.conf.json`.
Tauri moves the extension out of `usr/lib` for AppImage because linuxdeploy
rewrites ELF files under `usr/lib`, which corrupts DuckDB extension footers;
the `[appimage.files]` copy under `usr/libexec` avoids that rewrite and is
found by the existing fallback. Do not remove these until the runtime lookup
learns the canonical `/usr/lib/ec-gpui` directory (and the AppImage handling
is re-verified). Tauri's deb path was `/usr/lib/en-croissant`; GPUI's
cargo-packager deb path is `/usr/lib/ec-gpui`.

### Required app/crate follow-ups (not changed here)

1. `apps/ec-gpui/src/diagram.rs::model()`: add
   `<exe dir>/../Resources/vision/<model>` for macOS bundles and
   `<exe dir>/../lib/ec-gpui/vision/<model>` for Linux deb/AppImage, before
   falling back to the source tree. Keep `EC_VISION_MODEL` for overrides.
2. `crates/ec-sound/src/lib.rs::resolve_sound_dir()`: add
   `<exe dir>/../lib/ec-gpui/sound` for Linux deb/AppImage (macOS and Windows
   already resolve). Separately, `apps/ec-gpui` does not depend on `ec-sound`
   or expose a player yet; wire the audio player when the UI adopts it.
3. `apps/ec-gpui/src/pages/databases.rs::resolve_aix_extension()`: add
   `<exe dir>/../lib/ec-gpui` (or resolve the packaged resource directory) so
   the canonical cargo-packager location works, then decide whether
   `Packager.toml` still needs the `deb.files`/`appimage.files` compatibility
   copies (keep the AppImage `libexec` copy while linuxdeploy rewrites `usr/lib`).
4. Runtime CLI/file-association/deep-link handling:
   - `main.rs` only reads `args_os().nth(1)` as a plain path. It does not parse
     `file://` URLs, `encroissant-preview://` URLs, `--`, or macOS open
     events, and has no single-instance forwarding. The Tauri app has
     `tauri-plugin-single-instance`, `tauri-plugin-cli` and
     `tauri-plugin-deep-link`; GPUI needs equivalent adapters and installed-app
     tests.
   - On Linux, registering both file associations and deep-link protocols
     makes cargo-packager emit `Exec=ec-gpui %U` in the desktop file. File
     managers therefore invoke the app with `file://` URLs rather than plain
     paths; until URL parsing is added, opening `.pgn` through a desktop file
     association will not open the file. Windows registers `%1` for both `.pgn`
     and `encroissant-preview://`; scheme URLs also need handling.
   - On macOS, `CFBundleDocumentTypes` and `CFBundleURLTypes` are written to
     `Info.plist`, but launching via Finder/URL event arguments is not handled
     by GPUI yet.

## Preview profile and identifier switch-over

The GPUI profile is **not** derived from the bundle identifier:
`apps/ec-gpui/src/preferences.rs` hardcodes `APP_DIR = "ec-gpui-preview"`:

- Windows: `%APPDATA%\ec-gpui-preview` (fallback `%LOCALAPPDATA%`)
- macOS: `~/Library/Application Support/ec-gpui-preview`
- Linux/BSD: `$XDG_CONFIG_HOME/ec-gpui-preview`, fallback
  `~/.config/ec-gpui-preview`
- `EC_GPUI_PROFILE` overrides the directory.

Tauri's app data directory is separate (its `org.encroissant.app` identifier).
Changing the GPUI bundle identifier alone will not move `ec-gpui-preview` and
will not read or write Tauri's profile. OAuth tokens in both shells use the
keyring service `org.encroissant.accounts` (`crates/ec-accounts`), which is
also independent of the bundle identifier.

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

1. Finish runtime work above: CLI/file opening (plain paths and `file://`
   URLs), `encroissant://` parsing, single-instance forwarding, macOS open
   events, and tests on installed builds.
2. Decide the final profile directory. During the identifier flip, keeping the
   data directory named `ec-gpui-preview` avoids silently relocating user data;
   if it is renamed (e.g. to `org.encroissant.app` or `en-croissant`), ship a
   versioned migration with backup, validation, interrupted-write handling and
   a rollback path. Never read the Tauri profile directly; the existing Tauri
   exporter remains the import path.
3. Only after Tauri is no longer published as the default: update
   `Packager.toml` to `identifier = "org.encroissant.app"`,
   `product-name = "En Croissant"` (if taking over the Tauri name), and
   `schemes = ["encroissant"]`. Update the workflow/release asset names and
   docs; remove the preview scheme.
4. Leave Tauri's updater feed/keys untouched while Tauri ships. If GPUI gains an
   updater later, give it its own feed/key until the switch, then decide
   whether to reuse the Tauri update channel; manual signed installers remain
   the fallback whenever updater formats differ.
5. Rehearse on every target: install over/alongside Tauri, open a `.pgn` by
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
- `usr/lib/en-croissant/aixchess.duckdb_extension` compatibility copy;
- `usr/share/applications/ec-gpui.desktop` with `Exec=ec-gpui %U`,
  `MimeType=application/x-chess-pgn;x-scheme-handler/encroissant-preview`;
- hicolor icons from `src-tauri/icons`.

`cargo-packager` has no `--dry-run` flag; the deb package run was the config
parse/validation. The existing `apps/ec-gpui/target/release/ec-gpui` file on
this host was a Mach-O cross-build artifact and was used only as the file
payload for the deb layout test. A full Linux release build of `ec-gpui`, and
macOS/Windows packaging runs, were not executed here; those formats were
checked against the cargo-packager 0.11.8 source and schema.

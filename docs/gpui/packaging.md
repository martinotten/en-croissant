# GPUI release packaging

`apps/ec-gpui` is packaged with [`cargo-packager`](https://docs.crabnebula.dev/packager/)
0.11.8 using the standalone [`apps/ec-gpui/Packager.toml`](../../apps/ec-gpui/Packager.toml)
configuration. The shipping Tauri app (`src-tauri/tauri.conf.json`,
`.github/workflows/release.yml`) is unchanged.

The build-time channel flag `EC_GPUI_CHANNEL=preview|stable` (default
`preview`) selects the GPUI identity. Preview uses its existing separate
preview identity. **The stable build gets its own new name/identity and must
never take over Tauri's `org.encroissant.app` / `En Croissant` /
`encroissant://` / `en-croissant` identity**, so stable can install alongside
Tauri and preview. The final stable name is still undecided; the stable block
contains neutral `REPLACE_STABLE_*` placeholders guarded by
`brand::STABLE_IDENTITY_PENDING = true`:

| Item | Tauri (shipping) | GPUI preview (default) | GPUI stable (`EC_GPUI_CHANNEL=stable`) |
| --- | --- | --- | --- |
| Product name | `en-croissant` | `En Croissant Preview` | `REPLACE_STABLE_DISPLAY_NAME` (placeholder; pending final name) |
| Bundle identifier | `org.encroissant.app` | `org.encroissant.preview` | `REPLACE_STABLE_BUNDLE_ID` (placeholder) |
| URL scheme | `encroissant://` | `encroissant-preview://` (+ legacy `encroissant://`) | `replace-stable-scheme://` (placeholder) |
| Profile directory | Tauri app data dir (`org.encroissant.app`) | `ec-gpui-preview` in the OS config dir | `REPLACE_STABLE_PROFILE_DIR` (placeholder) |
| Update feed | `https://www.encroissant.org/updates` | none (GitHub `gpui-v*` release page) | none (first stable release keeps check → open release page; updater deferred) |

Nothing in the GPUI app touches Tauri's profile, URL scheme, updater key or
update feed. All stable identity values live in the single clearly marked
`stable_identity` placeholder block in `apps/ec-gpui/src/brand.rs` (display
and short names, bundle id, deep-link scheme/name, profile dir, file-association
names, installer/package name, release repo/endpoints, documents folder) and
are mirrored by `scripts/gpui/configure-packager.mjs` for CI packaging. The
committed `Packager.toml` remains preview; CI refuses stable packaging while
`STABLE_IDENTITY_PENDING` is true.

## Rebrand

The GPUI app's product identity lives in one Rust inventory:

- `apps/ec-gpui/src/brand.rs` exposes the shared network identity from
  `crates/ec-accounts/src/brand.rs` and holds the app-facing strings
  (`DISPLAY_NAME`, `SHORT_NAME`, `BUNDLE_ID`, `PROFILE_DIR_NAME`,
  `DEEP_LINK_SCHEMES`, `UPDATE_CHANNEL` (`Preview` for `gpui-v*` tags; stable
  tag prefix/release repo is still open, see
  [Default switch](#default-switch)), `DEEP_LINK_NAME`, `FILE_ASSOCIATION_NAME`,
  `FILE_ASSOCIATION_DESCRIPTION`, `PACKAGE_NAME`, `DOCUMENTS_FOLDER_NAME`,
  `WINDOW_TITLE`, `ABOUT_ATTRIBUTION`, `LICENSE`, `RELEASES_REPO`,
  `RELEASES_ENDPOINT`, `RELEASES_BASE_URL`, `PROJECT_REPO_URL`, catalog hosts
  and the localization keys that embed the current product name). The
  build-time `EC_GPUI_CHANNEL=preview|stable` flag (read by
  `apps/ec-gpui/build.rs`, default `preview`) selects the channel identity.
  The `pub mod stable_identity` block contains neutral `REPLACE_STABLE_*`
  placeholders for the stable channel's own name/identity, plus
  `pub const STABLE_IDENTITY_PENDING: bool = true`; stable identity must never
  equal Tauri's bundle id, URL scheme, profile dir or product name.
- `crates/ec-accounts/src/brand.rs` holds the UI-free network/service values
  shared with other shells: User-Agent token and repository URL, Lichess OAuth
  client id, keyring service name, and catalog hosts/endpoints.
- `apps/ec-gpui/Packager.toml` mirrors the preview `DISPLAY_NAME`/`BUNDLE_ID`
  and primary deep-link scheme in `product-name`, `identifier`,
  `[[deep-link-protocols]]`, the file-association names and the deb package
  name. CI rewrites the checkout copy for stable with
  `node scripts/gpui/configure-packager.mjs --channel stable`; change the
  stable mirror values in that script alongside the stable block in
  `brand.rs`; `brand.rs` does not generate the TOML. `--channel stable` (and
  the workflow's early guard step) fails with a clear message while
  `STABLE_IDENTITY_PENDING` is true or placeholders remain, so no stable
  artifact can be built with placeholders. Local dev builds with
  `EC_GPUI_CHANNEL=stable` remain available for testing.
- Keep the `encroissant-migration` snapshot format identifiers, the
  "Import from En Croissant (Tauri)" wording, and the read-only Tauri import
  path unchanged when rebranding. React/`src-tauri` code and existing
  translation catalogs are separate work.

### When the final stable name is chosen

The stable name is intentionally undecided. Before any stable package can be
built, fill all of these in one coordinated change and set
`STABLE_IDENTITY_PENDING = false`:

1. **`apps/ec-gpui/src/brand.rs` stable block:** replace every
   `REPLACE_STABLE_*`/`replace-stable-*` placeholder in `stable_identity`
   (`DISPLAY_NAME`, `SHORT_NAME`, `BUNDLE_ID`, `PROFILE_DIR_NAME`,
   `LEGACY_DEEP_LINK_SCHEME`/`DEEP_LINK_SCHEMES`, `DEEP_LINK_NAME`,
   `FILE_ASSOCIATION_NAME`, `FILE_ASSOCIATION_DESCRIPTION`, `PACKAGE_NAME`,
   `RELEASES_REPO`, `RELEASES_ENDPOINT`, `RELEASES_BASE_URL`,
   `PROJECT_REPO_URL`, `DOCUMENTS_FOLDER_NAME`) and set
   `STABLE_IDENTITY_PENDING = false`. Keep every value distinct from Tauri's
   `org.encroissant.app`, `En Croissant`, `encroissant` scheme and
   `en-croissant` profile dir (enforced by
   `brand::tests::stable_identity_is_distinct_from_tauri_identity`). Also
   update any shared product-name user-facing strings/localization catalogs
   that should change with the new name (`WELCOME_*`, menu/About labels,
   telemetry/messages, `src/translation/*.json`). The Tauri-import wording
   ("Import from En Croissant (Tauri)") stays unchanged because it refers to
   the Tauri app.
2. **`crates/ec-accounts/src/brand.rs`:** choose the new shared network/service
   identity (`HTTP_USER_AGENT_TOKEN`, `HTTP_REPO_URL`,
   `LICHESS_OAUTH_CLIENT_ID`, `KEYRING_SERVICE_NAME`, `CATALOG_HOST`,
   `CATALOG_DB_HOST`, `CATALOG_BASE_URL`, `PUZZLE_CATALOG_URL`,
   `DATABASE_CATALOG_URL`, `ENGINE_CATALOG_BASE_URL`); register the OAuth
   client/catalog hosts/keyring service as needed and plan keyring/credential
   migration before changing `KEYRING_SERVICE_NAME` for existing users.
3. **`scripts/gpui/configure-packager.mjs` stable mirror:** update
   `productName`, `identifier`, `fileAssociationDescription`,
   `fileAssociationName`, `deepLinkScheme`, `deepLinkName` and
   `debPackageName` to match `stable_identity` exactly (backs the packaging
   guard).
4. **Update code/docs/tests that mirror those values:** release tag prefix in
   `apps/ec-gpui/src/updates.rs` if the chosen stable prefix differs from `v*`
   (see [Default switch](#default-switch)), workflow artifact/release metadata,
   `docs/gpui/packaging.md`, `apps/ec-gpui/README.md`, and test expectations.
   `Packager.toml` itself stays preview; CI applies the stable mirror.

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
| Profile directory | preview `ec-gpui-preview`; stable uses its own `PROFILE_DIR_NAME` placeholder (`REPLACE_STABLE_PROFILE_DIR`) | On first stable launch, if the stable profile is missing/empty and the preview directory exists, the known stores (`preferences.json`, `window.json`, `engines.json`, `tabs.json`, `puzzles.json`, `databases.json`, `directories.json`, `accounts.json`, `practice/`) are staged, fsynced, verified (JSON parse + size/hash) and atomically renamed into the stable profile, with a `profile_migration.json` marker (source + time); preview stays untouched as backup and errors fall back to the welcome screen. Never read the Tauri profile automatically. |
| Keyring service | `org.encroissant.accounts` (`KEYRING_SERVICE`) | On first credential-store use, if the new service has no token for an account, look up the old service once, write the token into the new service, and verify it. Delete the old entry only after the new write succeeds; if the keyring is locked or fails, keep the old entry and retry or ask the user to sign in again. Never log or write tokens to plain files. |
| Default documents folder | `Documents/EnCroissant` (fallback `$HOME/EnCroissant`, `DOCUMENTS_FOLDER_NAME`) | If `directories.json` has no custom `document-dir`, the new default folder is absent and the old folder exists, move/copy its contents to the new default folder once without overwriting conflicts; keep the old folder as backup until the copy is verified. Custom document directories stay untouched. |
| Deep-link schemes | preview `encroissant-preview://` (plus legacy `encroissant://`); stable has its own pending `replace-stable-scheme` placeholder | Stable must register/parse only its own chosen scheme (never Tauri's `encroissant://` or preview's schemes, so the apps coexist without protocol-handler conflicts); update the stable placeholder in the [name checklist](#when-the-final-stable-name-is-chosen), `Packager.toml`/CI mirror, desktop entries and workflow together. Preview remains unchanged. |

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

There is **no in-app updater** and no GPUI update feed of its own. Help →
Check for updates (`apps/ec-gpui/src/updates.rs`) only runs when the user asks
and network access is enabled. It reads the public GitHub releases list of the
configured `brand::RELEASES_REPO`/endpoints (`martinotten/en-croissant` for
preview; the stable repo is part of the pending stable identity), picks the
newest published release matching the channel tag prefix (`gpui-v*` for
preview; stable tag prefix is still open, see [Default switch](#default-switch))
and offers to open its release page. It never downloads or installs anything.
The first stable release keeps this check → open release page flow; in-app
updater download/install/rollback is deferred until after the first stable
release and never reuses Tauri's updater keys/feed. Manual installers are the
distribution mechanism:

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
`apps/ec-gpui/src/preferences.rs` uses `brand::PROFILE_DIR_NAME` (preview uses
`ec-gpui-preview`; stable uses its own pending placeholder `PROFILE_DIR_NAME` in
`brand::stable_identity`, never Tauri's or the preview directory):

- Windows: `%APPDATA%\<profile-dir>` (fallback `%LOCALAPPDATA%`)
- macOS: `~/Library/Application Support/<profile-dir>`
- Linux/BSD: `$XDG_CONFIG_HOME/<profile-dir>`, fallback
  `~/.config/<profile-dir>`
- `EC_GPUI_PROFILE` overrides the directory (and disables the automatic
  preview-to-stable migration).

On the first stable launch, if the stable profile is missing/empty and an
`ec-gpui-preview` profile exists, the known stores (`preferences.json`,
`window.json`, `engines.json`, `tabs.json`, `puzzles.json`, `databases.json`,
`directories.json`, `accounts.json`, `practice/`) are copied to a private
staging directory next to the stable profile, fsynced, verified by JSON parse
plus size/hash comparison, and atomically renamed into place. A marker
(`profile_migration.json`) records the source path and time; the preview
directory is never modified and remains the rollback source. Any failure
leaves the stable profile untouched, logs the error and falls back to the
first-run welcome screen. The Tauri profile is never read automatically.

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

Keep the default build on preview's `org.encroissant.preview`,
`En Croissant Preview` and `encroissant-preview` while Tauri ships and the
preview is opt-in/fallback. **The stable default build must NOT take over
Tauri's name, bundle id, URL scheme or profile directory.** It gets its own new
identity so it can install alongside an installed Tauri app and preview; the
final stable name is still undecided, so stable values are neutral
`REPLACE_STABLE_*` placeholders in `brand::stable_identity` behind
`STABLE_IDENTITY_PENDING = true` (see [Default switch](#default-switch)).
Choose and fill the final stable identity, including
`crates/ec-accounts/src/brand.rs` and the packaging mirror, before building
stable artifacts; CI guards refuse stable packaging while placeholders remain.
First stable launch migrates the preview profile if present, or otherwise the
welcome screen offers the existing read-only Tauri import (Tauri detection
always looks up `brand::TAURI_BUNDLE_ID`, never the stable bundle id). Tauri's
own profile, updater feed and keys remain untouched.

### Switch-over checklist

1. Runtime work above is implemented for the preview scheme (`encroissant-preview://`
   plus legacy `encroissant://` parsing, CLI/file `file://` URLs, single-instance
   forwarding, `on_open_urls`/`on_reopen`) and for the stable channel's own
   placeholder scheme; finish tests on installed builds.
2. Choose the stable channel's own name/identity and fill every item in the
   [When the final stable name is chosen](#when-the-final-stable-name-is-chosen)
   checklist (`apps/ec-gpui/src/brand.rs`, `crates/ec-accounts/src/brand.rs`,
   `scripts/gpui/configure-packager.mjs`, docs/workflow/tests), then set
   `STABLE_IDENTITY_PENDING = false`. All stable values must differ from
   Tauri's `org.encroissant.app` / `En Croissant` / `encroissant://` /
   `en-croissant` and from preview's ids so stable installs alongside Tauri.
3. Verify the first-run welcome/import flow on every target: empty profile
   shows the welcome, a seeded `preferences.json` or `EC_GPUI_PERF` perf/smoke
   run skips it, Tauri detection only stats the default Tauri app-data
   directory using `brand::TAURI_BUNDLE_ID` (`org.encroissant.app`) even in
   stable builds, Start fresh/Apply writes `first_run_done`, and an imported
   Tauri folder or exporter JSON reloads a migrated workspace. Never read the
   Tauri profile automatically.
4. Verify the preview-to-stable migration (`profile_migration::tests::*`):
   stable first launch with no preview profile shows the welcome/Tauri import
   path, with a preview profile migrates known stores atomically and leaves
   preview untouched, and errors leave nothing half-written.
5. Packaging: `configure-packager.mjs --channel stable` and the release
   workflow's guard fail while `STABLE_IDENTITY_PENDING` is true; keep manual
   `workflow_dispatch` `channel: stable` (no automatic `v*` trigger) and choose
   a stable release tag prefix/release repo that does not collide with Tauri's
   `release.yml` (proposal in [Default switch](#default-switch); final choice
   left to the user). Never modify Tauri's updater keys/feed or
   `tauri.conf.json`. The first stable release keeps **Check for updates →
   open release page**; in-app download/install/rollback is deferred until
   after the first stable release.
6. Rehearse on every target: install stable alongside Tauri and preview, open
   a `.pgn` by CLI/file association, open a stable `replace-stable-scheme://`
   (replaced with the chosen scheme) link, verify only one instance and
   forwarding, verify profile/data isolation and rollback to Tauri/preview,
   and run signed upgrade/downgrade. Publish an opt-in beta before changing
   the default.

## Default switch

This is the exact runbook for turning the GPUI app into the default release.
Nothing here flips automatically: `EC_GPUI_CHANNEL` defaults to `preview`, and
the shipped identity remains preview until the release flag is changed below.
Stable has its own pending name/identity and is blocked from packaging until
that identity is finalized.

### 1. Gates that must be green first

Do not start the switch until all of these are recorded and reviewed:

1. The functional gaps and installed-build gates in
   [`docs/gpui/parity-checklist.md#default-switch-readiness`](./parity-checklist.md#default-switch-readiness)
   are closed or explicitly waived: signing/notarisation, upgrade/rollback,
   file associations/deep links, native runtime/accessibility, and the real
   Tauri-profile migration rehearsal.
2. The fixed-hardware performance protocol is complete and the gate passes:
   run [`apps/ec-gpui/scripts/perf-suite-mac.py`](../../apps/ec-gpui/scripts/perf-suite-mac.py)
   (full protocol, not `--quick`) as described in
   [`docs/gpui/measurement-protocol.md`](./measurement-protocol.md), including
   the Tauri baseline, cold/warm launches, large-PGN, database scroll, memory,
   auto-save and the drag frame gate at the required scales.
3. The stable channel test suite is green on all targets:
   `EC_GPUI_CHANNEL=stable` GPUI tests and clippy, `ec-domain` / `ec-accounts`
   tests, Tauri `src-tauri` tests, and a packaged/signed dry run of
   `cargo packager --config apps/ec-gpui/Packager.toml` after
   `node scripts/gpui/configure-packager.mjs --channel stable`.
4. The final stable name/identity decision is recorded and every fill-in item
   in [When the final stable name is chosen](#when-the-final-stable-name-is-chosen)
   is complete: one block in `apps/ec-gpui/src/brand.rs` (including
   `STABLE_IDENTITY_PENDING = false`), `crates/ec-accounts/src/brand.rs`, the
   stable mirror in `scripts/gpui/configure-packager.mjs`, release repo/tag
   naming, docs/workflow asset names, and tests. Stable values must stay
   distinct from Tauri's `org.encroissant.app` / `En Croissant` /
   `encroissant://` / `en-croissant` and from preview's ids so stable installs
   alongside Tauri.

### 2. Flip the build/release flag

1. Preview remains the local default (`EC_GPUI_CHANNEL` unset or `preview`).
   Local dev stable builds work with `EC_GPUI_CHANNEL=stable` for testing,
   using placeholders until the final identity is chosen. The release workflow
   exposes stable manually through `workflow_dispatch` input `channel: stable`;
   its early guard and `configure-packager.mjs --channel stable` both refuse
   to build/package stable artifacts while `STABLE_IDENTITY_PENDING` is true or
   placeholders remain.
2. After the identity is finalized and the guards pass,
   `configure-packager.mjs --channel stable` rewrites the CI checkout copy of
   `Packager.toml` from the stable mirror (`product-name`, `identifier`,
   `schemes`, deep-link/file-association names and installer/deb package name).
   The committed `Packager.toml` stays preview. Verify the packaged artifact
   names and draft release notes.
3. Keep stable release publishing manual (`workflow_dispatch` `channel:
   stable`) and do not add an automatic `v*` trigger while Tauri's
   `release.yml` owns `v*` tags and its updater feed/keys. Since stable no
   longer replaces Tauri, the `v*` tag collision remains if both release from
   the same repo: **proposal** — use a distinct stable tag prefix such as
   `gpui-stable-v*` (or another agreed prefix) and update
   `updates.rs::STABLE_TAG_PREFIX`, the workflow/manual release assets and docs
   together; the final tag prefix/release repo choice is left to the user.
   Never modify Tauri's updater keys, signing feed or `tauri.conf.json` updater
   plugin.
4. Updater policy for the first stable release: keep the existing **Check for
   updates → open the GitHub release page** behaviour (it never downloads or
   installs). In-app updater download/install/rollback — and any decision to
   adopt a feed/key — is deferred until after the first stable release; never
   reuse Tauri's updater keys/feed while Tauri still ships.
5. When ready to flip the default release path, change the workflow's
   channel expression/default and tag trigger to the chosen stable identity/tag
   prefix (keeping preview available via manual `channel: preview` dispatch if
   desired), and keep `EC_GPUI_CHANNEL=preview` builds working from the same
   commit so preview rollback remains testable.

### 3. How users upgrade

- **Preview users:** install stable alongside preview. Stable has its own
  bundle identifier, URL scheme and profile directory, so both can coexist.
  On the first stable launch, if the stable profile is missing/empty and an
  `ec-gpui-preview` profile exists, the app migrates the preview profile
  automatically: known stores are staged, flushed, verified (JSON parse plus
  size/hash check) and atomically renamed, then `profile_migration.json`
  records the source and time. The preview profile is left untouched as the
  backup/rollback source. If migration fails, the error is logged and stable
  leaves the profile empty and opens the welcome screen; the user can retry or
  start fresh/import from Tauri.
- **Tauri users:** install stable alongside Tauri. Stable has its own bundle
  identifier, URL scheme and profile directory (never Tauri's), so the two
  apps coexist without installer/protocol collisions. The GPUI app never reads
  or modifies the Tauri profile automatically. With no preview profile to
  migrate, an empty stable first launch shows the welcome screen, which only
  stats the default Tauri app-data directory (`brand::TAURI_BUNDLE_ID`
  `org.encroissant.app`, not the stable bundle id) and offers **Import from En
  Croissant (Tauri)** or Start fresh; import is read-only on the Tauri side.
  The Tauri profile stays in place for rollback.
- **Fresh users:** an empty stable profile shows the welcome screen, Tauri
  detection by directory stat only, and Start fresh/Import choices.

### 4. Roll back

- **Back to preview:** uninstall/close stable and launch the previous preview
  installer (preview builds remain available; `EC_GPUI_CHANNEL=preview` is the
  build default). The preview profile was never modified by migration and
  stable has its own identity/profile, so taking stable away leaves no
  conflict. If changes made in stable after migration need rescuing, copy the
  known stores from the stable profile into the preview profile after closing
  both apps.
- **Back to Tauri:** uninstall/close stable and launch/reinstall the signed
  Tauri build. Because stable has its own bundle id, scheme and profile, Tauri's
  app data, protocol registration and updater feed remain intact and
  independent. Re-enable Tauri's release path if a tag handover had already
  happened.
- In CI, revert the workflow channel/tag change to preview and stop publishing
  stable drafts; existing `gpui-v*` preview releases remain the fallback
  channel.

## CI validation

`.github/workflows/gpui-release.yml` runs on manual dispatch (`channel`
input `preview` or `stable`, default `preview`) and on `gpui-v*` tags (always
preview). There is intentionally no automatic `v*`/stable trigger: Tauri's
`release.yml` owns `v*` tags and its updater feed/keys today, and stable keeps
its own pending name/identity (see [Default switch](#default-switch) for the
handover and stable tag-prefix proposal). The build job's early guard refuses
stable dispatch with a clear error while `STABLE_IDENTITY_PENDING` is true.
It mirrors `release.yml`'s platform/AIX targets: macOS arm64 (`macos-latest`),
macOS x64 (`macos-15-intel`), Ubuntu 24.04 (`linux_amd64`) and Windows x64
(`windows_amd64`). It installs the GPUI Linux build dependencies (including
`libasound2-dev`), checks `Packager.toml`'s version against the crate, runs the
shared crate tests/shell-independence check and the GPUI app tests, downloads
the target AIX extension with `AIX_EXTENSION_TARGET`, builds the release binary
with the selected `EC_GPUI_CHANNEL`, installs the pinned `cargo-packager`,
applies `configure-packager.mjs --channel "$EC_GPUI_CHANNEL"` to the checkout
copy (which also refuses stable placeholders), packages, uploads artifacts for
every run, and creates a draft GitHub release only for `gpui-v*` preview tag
runs (never for stable dispatch). Third-party actions are pinned by commit SHA
matching the repository's other workflows.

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

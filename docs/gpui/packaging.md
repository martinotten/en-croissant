# GPUI release packaging

`apps/ec-gpui` is packaged with [`cargo-packager`](https://docs.crabnebula.dev/packager/)
0.11.8 using the standalone [`apps/ec-gpui/Packager.toml`](../../apps/ec-gpui/Packager.toml)
configuration. The former Tauri app and its release workflow were
removed ([ADR-016](../architecture/09_architecture_decisions.md#adr-016-remove-the-reacttauri-app-before-the-release-gates-pass)); comparisons with Tauri below refer to upstream.

The build-time channel flag `EC_GPUI_CHANNEL=preview|stable` (default
`preview`) selects the GPUI identity. Preview keeps the existing preview
identity. **Stable is Kingfisher** (renamed from its earlier name on 2026-12-22, ADR-017), with its own identity so
it installs alongside Tauri and preview; it never reuses Tauri's
`org.encroissant.app` / `En Croissant` / `encroissant://` / `en-croissant`:

| Item                 | Tauri (shipping)                           | GPUI preview (default)                                  | GPUI stable: Kingfisher (`EC_GPUI_CHANNEL=stable`)                                           |
| -------------------- | ------------------------------------------ | ------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Product / short name | `en-croissant`                             | `En Croissant Preview` / `En Croissant`                 | `Kingfisher`                                                                                 |
| Bundle identifier    | `org.encroissant.app`                      | `org.encroissant.preview`                               | `io.github.martinotten.kingfisher-chess`                                                     |
| URL scheme           | `encroissant://`                           | `encroissant-preview://` (+ legacy `encroissant://`)    | `kingfisher-chess://`                                                                        |
| Profile directory    | Tauri app data dir (`org.encroissant.app`) | `ec-gpui-preview` in the OS config dir                  | `kingfisher-chess` in the OS config dir                                                      |
| Release tag prefix   | `v*` (Tauri `release.yml`)                 | `gpui-v*`                                               | `kingfisher-chess-v*`                                                                        |
| Release repo         | current Tauri repo                         | `martinotten/en-croissant` (unchanged until rename)     | `martinotten/kingfisher-chess` (pending GitHub rename)                                       |
| Update feed          | Tauri updater feed                         | none (`Check for updates` opens `gpui-v*` release page) | none (`Check for updates` opens `kingfisher-chess-v*` release page; in-app updater deferred) |

Nothing in the GPUI app touches Tauri's profile, URL scheme, updater key or
update feed. Stable identity values live in the one `stable_identity` block in
`apps/ec-gpui/src/brand.rs` (display/short names, bundle id, deep-link scheme
and name, profile dir, file-association names/description, package/installer
name, release repo/endpoints, documents folder, and channel-specific
user-facing strings); shared network identity/User-Agent/OAuth values live in
`crates/ec-accounts/src/brand.rs`. The stable mirror in
`scripts/gpui/configure-packager.mjs` matches `brand.rs` exactly. The committed
`Packager.toml` remains preview. Preview release-repo values stay
`martinotten/en-croissant` on purpose while the GitHub rename is pending
(GitHub redirects old URLs; preview values can be updated after the rename).

## Rebrand

The GPUI app's product identity lives in one Rust inventory:

- `apps/ec-gpui/src/brand.rs` exposes the shared network identity from
  `crates/ec-accounts/src/brand.rs` and holds the channel-specific app-facing
  strings selected by the build-time `EC_GPUI_CHANNEL=preview|stable` flag
  (`apps/ec-gpui/build.rs`, default `preview`):
  `DISPLAY_NAME`, `SHORT_NAME`, `BUNDLE_ID`, `PROFILE_DIR_NAME`,
  `DEEP_LINK_SCHEMES`/`DEEP_LINK_NAME`, `UPDATE_CHANNEL` (`Preview` for
  `gpui-v*` tags vs `Stable` for `kingfisher-chess-v*` tags), `FILE_ASSOCIATION_NAME`,
  `FILE_ASSOCIATION_DESCRIPTION`, `PACKAGE_NAME`, `DOCUMENTS_FOLDER_NAME`,
  `RELEASES_REPO`/`RELEASES_ENDPOINT`/`RELEASES_BASE_URL`, `PROJECT_REPO_URL`,
  `WINDOW_TITLE`, `WELCOME_TITLE`, menu/About labels, telemetry/update/error
  messages and the update-empty message. The stable channel lives in
  `pub mod stable_identity` (Kingfisher, decided 2026-12-22) and re-exports the
  same names when `EC_GPUI_CHANNEL=stable`.
- Shared, non-channel identity: upstream credit stays `En Croissant` by
  Francisco Salgueiro (`ABOUT_ATTRIBUTION = "Based on {name} by {author}"`).
  Preview's own name remains `En Croissant Preview`; stable calls itself
  `Kingfisher` in the window title, About, welcome, menus and update/error
  messages.
- `crates/ec-accounts/src/brand.rs` holds the UI-free network/service identity:
  `HTTP_USER_AGENT_TOKEN = "Kingfisher"`, `HTTP_REPO_URL =
  "https://github.com/martinotten/kingfisher-chess"`, `LICHESS_OAUTH_CLIENT_ID =
  "io.github.martinotten.kingfisher-chess"`. `KEYRING_SERVICE_NAME` stays
  `org.encroissant.accounts` and all catalog hosts/URLs stay unchanged so saved
  logins and upstream-hosted catalog downloads keep working; the keychain
  rename is a later explicit migration.
- `apps/ec-gpui/Packager.toml` mirrors the preview `DISPLAY_NAME`/`BUNDLE_ID`
  and primary deep-link scheme in `product-name`, `identifier`,
  `[[deep-link-protocols]]`, file-association names/description and deb
  package name. CI rewrites the checkout copy for stable with
  `node scripts/gpui/configure-packager.mjs --channel stable` (Kingfisher mirror:
  `Kingfisher`, `io.github.martinotten.kingfisher-chess`, `kingfisher-chess`, Kingfisher link/file-association
  names, `kingfisher-chess` package). `brand.rs` does not generate the TOML.
  `STABLE_IDENTITY_PENDING` is now `false`, so the stable guard passes; the
  script and workflow guard still fail clearly if `STABLE_IDENTITY_PENDING` is
  set back to `true` or a placeholder is reintroduced.
- The En Croissant (Tauri) importer, exporter snapshot/folder import, welcome
  Tauri detection and GPUI profile export were removed by decision 2026-12-21
  (ADR-014); existing preview profile JSON stores stay compatible
  (`existing_preview_*` tests). Preview's release-repo values remain
  `martinotten/en-croissant` until the user renames the GitHub repository;
  GitHub redirects make them safe to update after the rename.

### When the final stable name is chosen

**Decided 2026-12-22: the stable channel is Kingfisher**, with the technical
name `kingfisher-chess` (see
[ADR-017](../architecture/09_architecture_decisions.md#adr-017-rename-the-stable-channel-to-kingfisher)). The identity is filled in `brand::stable_identity`
(`STABLE_IDENTITY_PENDING = false`) and mirrored in
`scripts/gpui/configure-packager.mjs`:

| Identity / value          | Stable Kingfisher                                                            | Preview (unchanged)                                                              |
| ------------------------- | ---------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| Display / short name      | `Kingfisher`                                                                 | `En Croissant Preview` / `En Croissant`                                          |
| Bundle identifier         | `io.github.martinotten.kingfisher-chess`                                     | `org.encroissant.preview`                                                        |
| Lichess OAuth client id   | `io.github.martinotten.kingfisher-chess`                                     | shared value now Kingfisher                                                      |
| Deep-link scheme / name   | `kingfisher-chess://` / `Kingfisher link`                                    | `encroissant-preview://` + legacy `encroissant://` / `En Croissant Preview link` |
| Profile directory         | `kingfisher-chess`                                                           | `ec-gpui-preview`                                                                |
| Package / deb / installer | `kingfisher-chess`                                                           | `en-croissant-preview`                                                           |
| Documents folder          | `Kingfisher`                                                                 | `EnCroissant`                                                                    |
| File association          | `Kingfisher PGN chess game` / `Kingfisher Portable Game Notation chess game` | `PGN chess game` / `Portable Game Notation chess game`                           |
| Release repo / endpoints  | `martinotten/kingfisher-chess`                                               | `martinotten/en-croissant` (leave until rename; redirects work)                  |
| Release tag prefix        | `kingfisher-chess-v*`                                                        | `gpui-v*`                                                                        |
| User-Agent token / repo   | `Kingfisher` / `https://github.com/martinotten/kingfisher-chess`             | same shared ec-accounts values                                                   |
| Keyring service           | kept `org.encroissant.accounts` (later migration)                            | unchanged                                                                        |
| Catalog hosts/endpoints   | kept `www.encroissant.org` etc.                                              | unchanged                                                                        |

Remaining **user actions** outside this code change:

1. **Try the Lichess sign-in** with the client id `io.github.martinotten.kingfisher-chess`. No
   domain is needed: the bundle id uses the GitHub account's namespace.
2. **Rename the GitHub repository** from `martinotten/en-croissant` to
   `martinotten/kingfisher-chess`. Stable release repo/endpoints already point at
   `martinotten/kingfisher-chess`; preview values deliberately stay
   `martinotten/en-croissant` and can be updated after the rename (GitHub
   redirects old release/repo URLs).
3. **Trademark question**: handled by the maintainer outside this repository;
   this documentation/code does not clear legal trademark availability.
4. **Signing / notarisation — deferred to a later version (2026-12-21).**
   The first stable releases are ad-hoc signed (macOS, not notarised) and
   unsigned (Windows/Linux); the workflow already falls back to that without
   secrets. Mention it in the release notes, and still run the installed-build
   gates before making stable the default. The 60 Hz frame-pacing gate is
   likewise deferred (see `docs/gpui/parity-checklist.md`).
5. **Stable release tag:** create `kingfisher-chess-v*` (for example
   `kingfisher-chess-v0.1.0`) when cutting a stable release. The release workflow is
   still manual-only (`workflow_dispatch` `channel: stable`); there is no
   automatic `kingfisher-chess-v*`/`v*` push trigger yet because the perf and
   installed-build gates are not green.
6. **Keychain rename (later migration):** `KEYRING_SERVICE_NAME` remains
   `org.encroissant.accounts`; when renamed, ship a credential migration that
   reads the old service once and verifies new writes before deleting old
   entries. Catalog host/URL values intentionally remain upstream.

Stable packages also replace the app icons and the publisher:
`configure-packager.mjs --channel stable` points to
`apps/ec-gpui/assets/app-icons/kingfisher/` and names the fork's maintainer.
`authors`, licence and the About attribution keep crediting upstream. Preview
keeps the En Croissant icons and publisher.

No stable placeholder values remain; the packaging guards still protect
against reintroducing `STABLE_IDENTITY_PENDING = true` or stable placeholders.

The unit test `no_product_literals_outside_brand_inventory` in
`apps/ec-gpui/src/brand.rs` rejects product-name literals elsewhere in the GPUI
source except `i18n.rs` and tests.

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

| Value                    | Current value                                                                                                         | One-time migration requirements                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Profile directory        | preview `ec-gpui-preview`; stable `kingfisher-chess` (`PROFILE_DIR_NAME`)                                             | On first stable launch, if the stable `kingfisher-chess` profile is missing/empty and the preview directory exists, the known stores (`preferences.json`, `window.json`, `engines.json`, `tabs.json`, `puzzles.json`, `databases.json`, `directories.json`, `accounts.json`, `practice/`) are staged, fsynced, verified (JSON parse + size/hash) and atomically renamed into `kingfisher-chess`, with a `profile_migration.json` marker (source + time); preview stays untouched as backup and errors fall back to the welcome screen. Never read the Tauri profile automatically. |
| Keyring service          | kept `org.encroissant.accounts` (`KEYRING_SERVICE`) for Kingfisher too                                                | Saved logins keep working. A keychain rename is a later migration: on first credential-store use, if a new service has no token, look up the old service once, write/verify the new entry, and delete the old only after success. Never log or write tokens to plain files.                                                                                                                                                                                                                                                                                                        |
| Default documents folder | preview `Documents/EnCroissant`; stable `Documents/Kingfisher` (fallback `$HOME/Kingfisher`, `DOCUMENTS_FOLDER_NAME`) | Stable starts with its own `Kingfisher` folder and leaves preview/Tauri folders untouched; if a custom `document-dir` is saved it stays as-is.                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Deep-link schemes        | preview `encroissant-preview://` (plus legacy `encroissant://`); stable `kingfisher-chess://`                         | Stable registers/parses only its own `kingfisher-chess://` scheme (never Tauri's `encroissant://` or preview's schemes, so the apps coexist without protocol-handler conflicts). Preview remains unchanged.                                                                                                                                                                                                                                                                                                                                                                        |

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
  are therefore relative to `apps/ec-gpui/`: resources are `../../sound` and
  `../../aixchess.duckdb_extension`, icons are `assets/app-icons/*`, and
  entitlements are `Entitlements.plist`. The ChessQ vision
  model is not a packaged resource (ADR-013).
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
  `aixchess.duckdb_extension`, and the icons from `apps/ec-gpui/assets/app-icons`.
  The 63 MB ChessQ board-recognition model is deliberately **not** packaged;
  GPUI installers contain only free assets, and CI's preview artifact no longer
  copies `apps/ec-gpui/resources/vision/`.
- File association: `.pgn` (`application/x-chess-pgn`). Tauri does **not**
  register `.pgn` in `tauri.conf.json` or an Info.plist; the preview adds it.
- Deep link: `encroissant-preview://` (not Tauri's `encroissant://`).
- UI assets: pieces and Tabler icons are embedded in the `ec-gpui` binary via
  GPUI's `AssetSource` (`apps/ec-gpui/src/board.rs`); translations and the
  ChessQ/DINOv2 notice and licence texts (`apps/ec-gpui/assets/vision/`) are
  compiled into the app. No separate UI resource directory is needed.

## Signing, notarization and updates

| Target                | Default                                                                                                                                                                      | With repository secrets in `.github/workflows/gpui-release.yml`                                                                                                                                                                                                                                                                                                                         |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| macOS `.app` / `.dmg` | Ad-hoc signed with `apps/ec-gpui/Entitlements.plist` (`signing-identity = "-"`), same entitlement as Tauri (`com.apple.security.cs.disable-library-validation`). Not notarized. | `APPLE_CERTIFICATE` + `APPLE_CERTIFICATE_PASSWORD` import the p12 into a temporary keychain; `APPLE_SIGNING_IDENTITY` replaces `"-"` in `Packager.toml`; `APPLE_ID` + `APPLE_PASSWORD` + `APPLE_TEAM_ID` enable `notarytool` notarization of the `.app` (cargo-packager signs the `.dmg` after creating it).                                                                            |
| Windows NSIS          | Unsigned.                                                                                                                                                                    | Optional `WINDOWS_CERTIFICATE` (base64 PFX) + `WINDOWS_CERTIFICATE_PASSWORD` are imported into `Cert:\CurrentUser\My`; `WINDOWS_CERTIFICATE_THUMBPRINT` (or the imported certificate's thumbprint) is written into a temporary `[windows]` table so cargo-packager invokes `signtool.exe` (SHA-256, `http://timestamp.digicert.com` by default, override with `WINDOWS_TIMESTAMP_URL`). |
| Linux deb / AppImage  | Unsigned (no Linux signing configured).                                                                                                                                      | Unsigned.                                                                                                                                                                                                                                                                                                                                                                               |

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
preview; `martinotten/kingfisher-chess` for stable Kingfisher), picks the newest
published release matching the channel tag prefix (`gpui-v*` for preview;
`kingfisher-chess-v*` only for stable, see [Default switch](#default-switch)) and
offers to open its release page. It never downloads or installs anything.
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

Runtime lookup has two parts:

- [`apps/ec-gpui/src/resources.rs`](../../apps/ec-gpui/src/resources.rs)
  resolves the packaged **sound** directory and **AIX DuckDB extension** with
  one shared resolver, used by `sound.rs` and `pages/databases.rs`. Candidate
  order: environment override (`EC_SOUND_DIR`, `EC_AIX_EXTENSION`) →
  `<exe dir>/<resource>` and `<exe dir>/resources/<resource>` → macOS
  `Contents/Resources` → Linux `/usr/lib/ec-gpui` and `$APPDIR` → legacy Tauri
  AIX paths on Linux → repository paths for local development.
- [`apps/ec-gpui/src/vision_model.rs`](../../apps/ec-gpui/src/vision_model.rs)
  resolves the optional vision model in this order:
  1. `EC_VISION_MODEL` override (when it points at a readable file);
  2. `<profile>/models/chessq-lite-v4.safetensors`;
  3. the repository copy `apps/ec-gpui/resources/vision/chessq-lite-v4.safetensors`
     **only in debug builds** (`cfg(debug_assertions)`); release builds never
     use repository paths.
     Nothing is downloaded automatically. When recognition is requested and the
     model is missing, a modal explains the feature, 63 MB size, PolyForm
     Noncommercial 1.0.0 licence, notice and pinned upstream source; Download is
     the only action that starts a request and respects Settings → Data → Network
     access (ADR-012). The download uses the shared `ec-accounts` HTTP stack
     (`HttpClient`/`NetworkClient` stream, `run_in_tokio`, User-Agent,
     cancellation and progress), writes a temporary file in `<profile>/models/`,
     fsyncs, verifies the exact size (63,147,914 bytes) and SHA-256
     (`fd269bcfdefe6208b75490d7ac72524c0970f8212470a88012ce755b5f092d10`), and
     atomically renames it without overwriting an existing model; a mismatch
     deletes the temp file. `NOTICE-ChessQ`, `LICENSE-ChessQ` and `LICENSE-DINOv2`
     are written next to the installed model. The pinned URL is
     `https://raw.githubusercontent.com/franciscoBSalgueiro/en-croissant/dcfd4fcc5e52e434007656e1c4e56f6a3fcda2ac/src-tauri/resources/vision/chessq-lite-v4.safetensors`
     (may later move to a Kingfisher release asset). Settings → Data shows the
     "Board recognition model" row with status (installed size or not installed)
     and Download/Remove buttons.

| Resource            | Platform / format | Packaged location                                                                                                                                      | Runtime lookup result                                                        | Status                                           |
| ------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------ |
| Sound               | macOS `.app`      | `Contents/Resources/sound/...`                                                                                                                         | `Contents/MacOS/../Resources/sound`                                          | Packaged                                         |
| Sound               | Windows NSIS      | `<install dir>\sound\...`                                                                                                                              | `<exe dir>/sound`                                                            | Packaged                                         |
| Sound               | Linux `.deb`      | `/usr/lib/ec-gpui/sound/...`                                                                                                                           | `<exe dir>/../lib/ec-gpui/sound` = `/usr/lib/ec-gpui/sound`                  | Packaged                                         |
| Sound               | Linux AppImage    | `<mount>/usr/lib/ec-gpui/sound/...`                                                                                                                    | `<mount>/usr/bin/../lib/ec-gpui/sound` / `$APPDIR/usr/lib/ec-gpui/sound`     | Packaged                                         |
| AIX extension       | macOS `.app`      | `Contents/Resources/aixchess.duckdb_extension`                                                                                                         | `<exe dir>/../Resources/aixchess.duckdb_extension`                           | Packaged                                         |
| AIX extension       | Windows NSIS      | `<install dir>\aixchess.duckdb_extension`                                                                                                              | `<exe dir>/aixchess.duckdb_extension`                                        | Packaged                                         |
| AIX extension       | Linux `.deb`      | `/usr/lib/ec-gpui/aixchess.duckdb_extension`                                                                                                           | `<exe dir>/../lib/ec-gpui/aixchess.duckdb_extension`                         | Packaged (legacy deb compatibility copy removed) |
| AIX extension       | Linux AppImage    | Canonical `<mount>/usr/lib/ec-gpui/aixchess.duckdb_extension`; `[appimage.files]` copy at `<mount>/usr/libexec/en-croissant/aixchess.duckdb_extension` | canonical path first; legacy `<mount>/usr/libexec/en-croissant/...` fallback | Packaged; AppImage compatibility copy retained   |
| ChessQ vision model | All (optional)    | Not packaged; downloaded on explicit click to `<profile>/models/chessq-lite-v4.safetensors` (+ notice/licence files)                                   | `EC_VISION_MODEL` → profile model → repo path (debug only)                   | Optional download (ADR-013)                      |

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
`apps/ec-gpui/src/preferences.rs` uses `brand::PROFILE_DIR_NAME` (preview
`ec-gpui-preview`; stable `kingfisher-chess`, never Tauri's or the preview directory):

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
`preferences.json`, the GPUI app shows a welcome screen with language/theme
selection and **Start fresh** only; there is no Tauri detection or automatic
import (decision 2026-12-21). The marker is `first_run_done` in the GPUI
profile, and a seeded `preferences.json` or `EC_GPUI_PERF` perf run skips the
welcome. Users coming from Tauri add their databases manually: the Databases
page help note points to the Tauri app-data folder for `org.encroissant.app`
(`db/` and `puzzles/` subfolders; per-OS paths shown in the note), and **Add
database → Open database** opens an external database read-only and remembers
its path (there is no copy-into-library option). OAuth tokens in both shells
use the keyring service `brand::KEYRING_SERVICE` (currently
`org.encroissant.accounts`, defined in `crates/ec-accounts/src/brand.rs`), which
is also independent of the bundle identifier.

### Decision

Preview remains `org.encroissant.preview` / `En Croissant Preview` / profile
`ec-gpui-preview`. Stable is **Kingfisher** with its own identity
(`io.github.martinotten.kingfisher-chess`, `kingfisher-chess://`, profile `kingfisher-chess`, package `kingfisher-chess`,
repo `martinotten/kingfisher-chess`, tag prefix `kingfisher-chess-v*`) so it installs alongside
Tauri and preview. It never takes over Tauri's `org.encroissant.app` /
`En Croissant` / `encroissant://` / `en-croissant` identity. First stable
launch copies an existing preview profile (`profile_migration::tests::*`);
otherwise it shows the clean language/theme + Start fresh welcome screen.
There is no Tauri import (removed 2026-12-21); Tauri users add databases
manually. Updater
policy: the first stable release keeps **Check for updates → open release
page**; in-app download/install/rollback is deferred until after the first
stable release and never uses Tauri's updater keys/feed.

### Switch-over checklist

- [x] Stable identity chosen and filled (**Kingfisher**, 2026-12-22) in
      `brand::stable_identity` and the `configure-packager.mjs` mirror; tests
      enforce distinctness from Tauri and preview.
- [x] Stable profile migration, stable-specific welcome/update strings, and
      update-channel tag matching (`gpui-v*` preview vs `kingfisher-chess-v*` stable only).
- [x] Stable packaging guards pass with the final identity and still reject
      `STABLE_IDENTITY_PENDING = true` or placeholders.
- [ ] Rename GitHub repo `martinotten/en-croissant` →
      `martinotten/kingfisher-chess` (preview values can follow after redirects) and
      try the Lichess sign-in.
- [ ] Installed-build rehearsal, performance gates (60 Hz frame pacing
      deferred), and stable draft release
      (`kingfisher-chess-v*` tag, manual `workflow_dispatch` `channel: stable`; no
      automatic tag trigger yet).
- [ ] Later: in-app updater download/install/rollback and keychain service
      rename migration (`org.encroissant.accounts` stays for now).

## Default switch

This is the exact runbook for making Kingfisher (stable) the default GPUI
release. Nothing here flips automatically: `EC_GPUI_CHANNEL` defaults to
`preview`, and the release workflow keeps stable manual-only until the gates
below are green.

### 1. Gates that must be green first

1. Close or explicitly waive the functional and installed-build gates in
   [`docs/gpui/parity-checklist.md#default-switch-readiness`](./parity-checklist.md#default-switch-readiness):
   coexistence/upgrade/rollback, file associations/deep links, and native
   runtime/accessibility. Real Tauri-profile migration rehearsal was removed
   with the Tauri import decision (2026-12-21).
   **Waived for the first stable versions (2026-12-21):** signing/notarisation
   (ship ad-hoc/unsigned, say so in the release notes) and the 60 Hz
   frame-pacing gate.
2. Complete the fixed-hardware performance protocol and pass the gate
   (except the deferred 60 Hz frame-pacing criterion):
   run [`apps/ec-gpui/scripts/perf-suite-mac.py`](../../apps/ec-gpui/scripts/perf-suite-mac.py)
   per [`docs/gpui/measurement-protocol.md`](./measurement-protocol.md),
   including the Tauri baseline, cold/warm launches, large-PGN, database scroll,
   memory, auto-save and drag frame gates at required scales.
3. Verify both channels: `EC_GPUI_CHANNEL=preview` and
   `EC_GPUI_CHANNEL=stable` GPUI fmt/clippy/tests, `ec-accounts` tests, Tauri
   tests, and a packaged (ad-hoc/unsigned) dry run after
   `node scripts/gpui/configure-packager.mjs --channel stable`.
4. Complete the remaining Kingfisher user actions in
   [When the final stable name is chosen](#when-the-final-stable-name-is-chosen):
   try the Lichess sign-in with client id `io.github.martinotten.kingfisher-chess` and rename
   GitHub `martinotten/en-croissant` → `martinotten/kingfisher-chess` (preview values
   stay old until then; redirects work). Signing
   secrets/certificates are deferred to a later version.

### 2. Build, tag and flip the release path

1. Preview remains the local default (`EC_GPUI_CHANNEL` unset/`preview`).
   Stable builds use `EC_GPUI_CHANNEL=stable` and the Kingfisher identity.
   `configure-packager.mjs --channel stable` rewrites the checkout copy of
   `Packager.toml` to `Kingfisher` / `io.github.martinotten.kingfisher-chess` / `kingfisher-chess://` /
   `kingfisher-chess`; committed `Packager.toml` stays preview. The workflow guard and
   script guard pass now and still fail if `STABLE_IDENTITY_PENDING = true` or
   any `replace[-_]stable` placeholder is reintroduced.
2. Keep stable packaging **manual-only** via `workflow_dispatch` input
   `channel: stable`. Do **not** add an automatic tag push trigger yet (the
   perf and installed-build gates are not green, and Tauri's `release.yml`
   still owns `v*` tags/updater keys/feed). When creating a stable release,
   create the tag **`kingfisher-chess-v*`** (for example `kingfisher-chess-v0.1.0`). Stable
   update checks match only `kingfisher-chess-v*` — never `v*` or `gpui-v*` and never
   Tauri's feed/keys.
3. Updater policy: the first stable release keeps **Check for updates → open
   the GitHub release page** (`updates.rs::STABLE_TAG_PREFIX = "kingfisher-chess-v"`,
   repo `martinotten/kingfisher-chess`). In-app updater download/install/rollback and
   any updater key/feed decision are deferred until after the first stable
   release; never reuse Tauri's updater keys/feed while Tauri ships.
4. Only after the gates, user actions and a successful stable manual release
   are done, flip the default release path in `.github/workflows/gpui-release.yml`
   (change the channel/tag trigger/default to stable for `kingfisher-chess-v*`, keeping
   preview on manual `channel: preview` or `gpui-v*`) and continue building
   preview from the same commit for rollback.
5. Preview release-repo values stay `martinotten/en-croissant` until the user
   renames the GitHub repo; after the rename update preview's `RELEASES_REPO`,
   endpoints, `PROJECT_REPO_URL` (and docs) if desired — old URLs redirect.

### 3. How users upgrade

- **Preview users:** install Kingfisher alongside preview (`io.github.martinotten.kingfisher-chess`
  vs `org.encroissant.preview`, `kingfisher-chess://` vs `encroissant-preview://`,
  profile `kingfisher-chess` vs `ec-gpui-preview`). On first stable launch, if the
  `kingfisher-chess` profile is missing/empty and an `ec-gpui-preview` profile exists,
  GPUI migrates the known stores: staged in a private dir, fsynced, verified
  (JSON parse + size/hash), atomically renamed, and `profile_migration.json`
  records source + time. The preview profile stays untouched as backup/rollback
  source; failures log and fall back to the welcome screen.
- **Tauri users:** install Kingfisher alongside Tauri (separate bundle id,
  scheme, profile and package names, so no collision). Nothing is migrated
  automatically from the Tauri profile and the welcome screen has no import
  button; start fresh with language/theme, then add databases manually. The
  Databases page help note lists the Tauri app-data `org.encroissant.app`
  paths and its `db/` and `puzzles/` subfolders (macOS
  `~/Library/Application Support/org.encroissant.app`, Windows
  `%APPDATA%\org.encroissant.app`, Linux
  `~/.local/share/org.encroissant.app`), and **Add database → Open database**
  opens an external database read-only and remembers it in `databases.json`.
  The Tauri profile stays intact for rollback.
- **Fresh users:** empty `kingfisher-chess` profile shows welcome with language/theme
  and **Start fresh** only.

### 4. Roll back

- **Back to preview:** uninstall/close Kingfisher and launch the previous preview
  installer; `ec-gpui-preview` was never modified and Kingfisher has the separate
  `kingfisher-chess` profile. Copy known stores back from `kingfisher-chess` to preview if
  post-migration edits must be rescued.
- **No return to Tauri is planned** (decided 2026-12-21): React/Tauri are
  removed together with the default switch. Kingfisher still never touches
  Tauri's app data, `org.encroissant.app`, `encroissant://` registration or
  updater feed, so an existing Tauri installation keeps working for users who
  have it.
- In CI revert the workflow default/tag change to preview and stop publishing
  stable drafts; existing `gpui-v*` preview releases remain the fallback.

## CI validation

`.github/workflows/gpui-release.yml` runs on manual dispatch (`channel`
input `preview` or `stable`, default `preview`) and on `gpui-v*` tags (always
preview). Stable Kingfisher is manual-only via `channel: stable`; there is
intentionally no automatic `v*`/`kingfisher-chess-v*` push trigger yet because the
perf/installed-build gates are not green and Tauri's `release.yml` still owns
`v*` tags/updater feed/keys. Stable releases use the `kingfisher-chess-v*` tag prefix
for update checks. The build job's early guard refuses stable dispatch while
`STABLE_IDENTITY_PENDING` is true or placeholders are reintroduced (the
Kingfisher fill currently passes). It mirrors `release.yml`'s platform/AIX
targets: macOS arm64 (`macos-latest`), macOS x64 (`macos-15-intel`), Ubuntu
24.04 (`linux_amd64`) and Windows x64 (`windows_amd64`). It installs the GPUI
Linux build dependencies (including `libasound2-dev`), checks `Packager.toml`'s
version against the crate, runs the shared crate tests/shell-independence check
and the GPUI app tests, downloads the target AIX extension with
`AIX_EXTENSION_TARGET`, builds the release binary with the selected
`EC_GPUI_CHANNEL`, installs the pinned `cargo-packager`, applies
`configure-packager.mjs --channel "$EC_GPUI_CHANNEL"` to the checkout copy,
packages, uploads artifacts for every run, and creates a draft GitHub release
only for `gpui-v*` preview tag runs (never for stable dispatch). Third-party
actions are pinned by commit SHA matching the repository's other workflows.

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
- `usr/lib/ec-gpui/sound/...` (32 files) and
  `usr/lib/ec-gpui/aixchess.duckdb_extension`; the earlier pre-ADR-013 archive
  also contained `usr/lib/ec-gpui/vision/...`, which is now removed from
  `Packager.toml` and CI staging (re-run packaging on a target to confirm the
  archive has no `vision/` directory);
- the earlier archive included the deb compatibility copy at
  `/usr/lib/en-croissant/aixchess.duckdb_extension`; `[deb.files]` is now
  removed from `Packager.toml` (the config still parses with `tomllib`), while
  AppImage keeps `[appimage.files]` under `/usr/libexec/en-croissant` (see
  above). Re-run packaging after the resolver change to confirm the rebuilt
  deb contains only `/usr/lib/ec-gpui/...`;
- `usr/share/applications/ec-gpui.desktop` with `Exec=ec-gpui %U`,
  `MimeType=application/x-chess-pgn;x-scheme-handler/encroissant-preview`;
- hicolor icons from `apps/ec-gpui/assets/app-icons`.

`cargo-packager` has no `--dry-run` flag; the deb package run was the config
parse/validation. The existing `apps/ec-gpui/target/release/ec-gpui` file on
this host was a Mach-O cross-build artifact and was used only as the file
payload for the deb layout test. A full Linux release build of `ec-gpui`, and
macOS/Windows packaging runs, were not executed here; those formats were
checked against the cargo-packager 0.11.8 source and schema.

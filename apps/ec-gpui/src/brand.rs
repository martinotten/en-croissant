//! Single inventory of product identity strings for the GPUI application.
//!
//! Presentation and runtime identity live here; shared network/service
//! identity comes from `ec_accounts::brand` and is re-exported so a rebrand
//! has one Rust-facing inventory while shared crates stay UI-free. Changing
//! persisted identity values requires a one-time migration; see
//! `docs/gpui/packaging.md`.

#![allow(dead_code)]

pub const CATALOG_HOST: &str = ec_accounts::brand::CATALOG_HOST;
pub const CATALOG_DB_HOST: &str = ec_accounts::brand::CATALOG_DB_HOST;
pub const USER_AGENT_TOKEN: &str = ec_accounts::brand::HTTP_USER_AGENT_TOKEN;
pub const USER_AGENT_REPO_URL: &str = ec_accounts::brand::HTTP_REPO_URL;
pub const KEYRING_SERVICE: &str = ec_accounts::brand::KEYRING_SERVICE_NAME;
pub const LICHESS_CLIENT_ID: &str = ec_accounts::brand::LICHESS_OAUTH_CLIENT_ID;

/// Update feed / release-tag channel for this build. Preview reads
/// `gpui-v*` releases, stable reads `tempozug-v*` releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateChannel {
    Preview,
    Stable,
}

impl UpdateChannel {
    pub(crate) const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Preview => "gpui-v",
            Self::Stable => "tempozug-v",
        }
    }
}

/// Historical preview profile directory used as the one-time migration source
/// when the stable channel starts with a fresh profile.
pub(crate) const PREVIEW_PROFILE_DIR_NAME: &str = "ec-gpui-preview";
/// Historical preview deep-link scheme.
pub const PREVIEW_DEEP_LINK_SCHEME: &str = "encroissant-preview";

/// True while the stable channel identity still needs placeholder/fill-in
/// work. The Tempozug identity below is final (2026-12-20) so this is false;
/// CI packaging guards still fail with a clear message if it is set back to
/// true or if placeholders are reintroduced.
pub const STABLE_IDENTITY_PENDING: bool = false;

#[cfg(gpui_channel_preview)]
mod identity {
    use super::UpdateChannel;

    pub const DISPLAY_NAME: &str = "En Croissant Preview";
    pub const SHORT_NAME: &str = "En Croissant";
    pub const BUNDLE_ID: &str = "org.encroissant.preview";
    pub const PROFILE_DIR_NAME: &str = super::PREVIEW_PROFILE_DIR_NAME;
    pub const LEGACY_DEEP_LINK_SCHEME: &str = "encroissant";
    pub const DEEP_LINK_SCHEMES: &[&str] =
        &[super::PREVIEW_DEEP_LINK_SCHEME, LEGACY_DEEP_LINK_SCHEME];
    pub const DEEP_LINK_NAME: &str = "En Croissant Preview link";
    pub const FILE_ASSOCIATION_NAME: &str = "PGN chess game";
    pub const FILE_ASSOCIATION_DESCRIPTION: &str = "Portable Game Notation chess game";
    pub const PACKAGE_NAME: &str = "en-croissant-preview";
    pub const RELEASES_REPO: &str = "martinotten/en-croissant";
    pub const RELEASES_ENDPOINT: &str =
        "https://api.github.com/repos/martinotten/en-croissant/releases?per_page=30";
    pub const RELEASES_BASE_URL: &str = "https://github.com/martinotten/en-croissant/releases";
    pub const PROJECT_REPO_URL: &str = "https://github.com/martinotten/en-croissant";
    pub const DOCUMENTS_FOLDER_NAME: &str = "EnCroissant";
    pub const WELCOME_TITLE: &str = "Welcome to En Croissant";
    pub const MENU_ABOUT_LABEL: &str = "About En Croissant";
    pub const MENU_HIDE_LABEL: &str = "Hide En Croissant";
    pub const MENU_QUIT_LABEL: &str = "Quit En Croissant";
    pub const TELEMETRY_DESCRIPTION: &str =
        "Help improve En Croissant by sending anonymous usage data";
    pub const EXTERNAL_CHANGE_MESSAGE: &str =
        "{path} was modified outside En Croissant. Overwrite it with your changes?";
    pub const REMOVE_ENGINE_MESSAGE: &str =
        "Are you sure you want to remove this engine from En Croissant?";
    pub const LEGACY_DATABASE_FORMAT_MESSAGE: &str = "This database uses an older En Croissant format. Convert it to use it in this version. A new database will be created and the original file will be kept.";
    pub const SVG_METADATA_ERROR: &str = "Expected an SVG with En Croissant position metadata.";
    pub const NO_RELEASE_MESSAGE: &str = "No preview release has been published yet";
    pub(crate) const UPDATE_CHANNEL: UpdateChannel = UpdateChannel::Preview;
    pub(crate) const CHANNEL_NAME: &str = "preview";
}

// ===========================================================================
// STABLE CHANNEL IDENTITY -- TEMPOZUG (decided 2026-12-20)
// ===========================================================================
// The stable app has its OWN identity and coexists with an installed Tauri
// app and preview: it never reuses Tauri's `org.encroissant.app`,
// `En Croissant`, `encroissant` scheme or `en-croissant` profile dir.
// Remaining non-code user actions (register tempozug.app, rename the GitHub
// repo, trademark check, signing, tag/release handover) are tracked in
// docs/gpui/packaging.md#when-the-final-stable-name-is-chosen.
pub mod stable_identity {
    use super::UpdateChannel;

    pub const DISPLAY_NAME: &str = "Tempozug";
    pub const SHORT_NAME: &str = "Tempozug";
    pub const BUNDLE_ID: &str = "app.tempozug.desktop";
    pub const PROFILE_DIR_NAME: &str = "tempozug";
    pub const LEGACY_DEEP_LINK_SCHEME: &str = "tempozug";
    pub const DEEP_LINK_SCHEMES: &[&str] = &[LEGACY_DEEP_LINK_SCHEME];
    pub const DEEP_LINK_NAME: &str = "Tempozug link";
    pub const FILE_ASSOCIATION_NAME: &str = "Tempozug PGN chess game";
    pub const FILE_ASSOCIATION_DESCRIPTION: &str = "Tempozug Portable Game Notation chess game";
    pub const PACKAGE_NAME: &str = "tempozug";
    pub const RELEASES_REPO: &str = "martinotten/tempozug";
    pub const RELEASES_ENDPOINT: &str =
        "https://api.github.com/repos/martinotten/tempozug/releases?per_page=30";
    pub const RELEASES_BASE_URL: &str = "https://github.com/martinotten/tempozug/releases";
    pub const PROJECT_REPO_URL: &str = "https://github.com/martinotten/tempozug";
    pub const DOCUMENTS_FOLDER_NAME: &str = "Tempozug";
    pub const WELCOME_TITLE: &str = "Welcome to Tempozug";
    pub const MENU_ABOUT_LABEL: &str = "About Tempozug";
    pub const MENU_HIDE_LABEL: &str = "Hide Tempozug";
    pub const MENU_QUIT_LABEL: &str = "Quit Tempozug";
    pub const TELEMETRY_DESCRIPTION: &str = "Help improve Tempozug by sending anonymous usage data";
    pub const EXTERNAL_CHANGE_MESSAGE: &str =
        "{path} was modified outside Tempozug. Overwrite it with your changes?";
    pub const REMOVE_ENGINE_MESSAGE: &str =
        "Are you sure you want to remove this engine from Tempozug?";
    pub const LEGACY_DATABASE_FORMAT_MESSAGE: &str = "This database uses an older Tempozug format. Convert it to use it in this version. A new database will be created and the original file will be kept.";
    pub const SVG_METADATA_ERROR: &str = "Expected an SVG with Tempozug position metadata.";
    pub const NO_RELEASE_MESSAGE: &str = "No stable release has been published yet";
    pub(crate) const UPDATE_CHANNEL: UpdateChannel = UpdateChannel::Stable;
    pub(crate) const CHANNEL_NAME: &str = "stable";
}

#[cfg(gpui_channel_preview)]
#[allow(unused_imports)]
pub use identity::{
    BUNDLE_ID, DEEP_LINK_NAME, DEEP_LINK_SCHEMES, DISPLAY_NAME, DOCUMENTS_FOLDER_NAME,
    EXTERNAL_CHANGE_MESSAGE, FILE_ASSOCIATION_DESCRIPTION, FILE_ASSOCIATION_NAME,
    LEGACY_DATABASE_FORMAT_MESSAGE, LEGACY_DEEP_LINK_SCHEME, MENU_ABOUT_LABEL, MENU_HIDE_LABEL,
    MENU_QUIT_LABEL, NO_RELEASE_MESSAGE, PACKAGE_NAME, PROFILE_DIR_NAME, PROJECT_REPO_URL,
    RELEASES_BASE_URL, RELEASES_ENDPOINT, RELEASES_REPO, REMOVE_ENGINE_MESSAGE, SHORT_NAME,
    SVG_METADATA_ERROR, TELEMETRY_DESCRIPTION, WELCOME_TITLE,
};
#[cfg(gpui_channel_preview)]
#[allow(unused_imports)]
pub(crate) use identity::{CHANNEL_NAME, UPDATE_CHANNEL};

#[cfg(gpui_channel_stable)]
#[allow(unused_imports)]
pub use stable_identity::{
    BUNDLE_ID, DEEP_LINK_NAME, DEEP_LINK_SCHEMES, DISPLAY_NAME, DOCUMENTS_FOLDER_NAME,
    EXTERNAL_CHANGE_MESSAGE, FILE_ASSOCIATION_DESCRIPTION, FILE_ASSOCIATION_NAME,
    LEGACY_DATABASE_FORMAT_MESSAGE, LEGACY_DEEP_LINK_SCHEME, MENU_ABOUT_LABEL, MENU_HIDE_LABEL,
    MENU_QUIT_LABEL, NO_RELEASE_MESSAGE, PACKAGE_NAME, PROFILE_DIR_NAME, PROJECT_REPO_URL,
    RELEASES_BASE_URL, RELEASES_ENDPOINT, RELEASES_REPO, REMOVE_ENGINE_MESSAGE, SHORT_NAME,
    SVG_METADATA_ERROR, TELEMETRY_DESCRIPTION, WELCOME_TITLE,
};
#[cfg(gpui_channel_stable)]
#[allow(unused_imports)]
pub(crate) use stable_identity::{CHANNEL_NAME, UPDATE_CHANNEL};

/// Native window title.
pub const WINDOW_TITLE: &str = DISPLAY_NAME;
/// Upstream project name shown in the About attribution.
pub const UPSTREAM_NAME: &str = "En Croissant";
/// Upstream author shown in the About attribution.
pub const UPSTREAM_AUTHOR: &str = "Francisco Salgueiro";
/// Upstream repository linked from the About attribution.
pub const UPSTREAM_REPO_URL: &str = "https://github.com/franciscoBSalgueiro/en-croissant";
/// Pinned upstream ChessQ model download (see ADR-013; can later move to a
/// Tempozug release asset with the same file name, size and checksum).
pub const VISION_MODEL_URL: &str = "https://raw.githubusercontent.com/franciscoBSalgueiro/en-croissant/dcfd4fcc5e52e434007656e1c4e56f6a3fcda2ac/src-tauri/resources/vision/chessq-lite-v4.safetensors";
pub const VISION_MODEL_SOURCE: &str =
    "github.com/franciscoBSalgueiro/en-croissant (dcfd4fcc5e52e434007656e1c4e56f6a3fcda2ac)";
/// About-dialog upstream attribution sentence template. `{name}` and
/// `{author}` are filled from [`UPSTREAM_NAME`] and [`UPSTREAM_AUTHOR`] so the
/// upstream credit stays owned by this inventory.
pub const ABOUT_ATTRIBUTION: &str = "Based on {name} by {author}";
/// License identifier shown with the About attribution.
pub const LICENSE: &str = "GPL-3.0";
/// Project website.
pub const WEBSITE_URL: &str = ec_accounts::brand::CATALOG_BASE_URL;
/// Documentation URL.
pub const DOCS_URL: &str = "https://encroissant.org/docs/";
/// Legacy upstream package/application slug (compatibility paths and logs).
pub const LEGACY_SLUG: &str = "en-croissant";
/// Tauri bundle/application identifier from `src-tauri/tauri.conf.json`
/// (used only to locate the default Tauri app-data directory for detection).
pub const TAURI_BUNDLE_ID: &str = "org.encroissant.app";
/// Welcome screen short introduction (En Croissant names the Tauri app).
pub const WELCOME_INTRO: &str =
    "This app keeps its own profile. Bring your data from En Croissant, or start fresh.";
/// Existing Tauri data callout (path placeholder).
pub const WELCOME_TAURI_FOUND: &str = "Existing En Croissant data found at {path}";
/// Shown when the default Tauri app-data directory does not exist.
pub const WELCOME_TAURI_NOT_FOUND: &str =
    "No existing En Croissant data found at the default location.";
/// Explains the exporter JSON option for tabs/unsaved trees.
pub const WELCOME_EXPORT_NOTE: &str =
    "For open tabs and unsaved trees, export a migration JSON from En Croissant (Tauri).";
/// Welcome import action label (names the Tauri app).
pub const WELCOME_IMPORT_LABEL: &str = "Import from En Croissant (Tauri)";
/// Help menu import action label (names the Tauri app).
pub const MENU_IMPORT_LABEL: &str = "Import from En Croissant…";

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Files that intentionally keep upstream/migration identifiers or are
    /// owned by the translation/import streams.
    const ALLOWED_FILES: &[&str] = &["brand.rs", "i18n.rs", "migration.rs"];
    /// Exact import-from-Tauri wording must remain unchanged.
    const ALLOWED_LITERALS: &[&str] = &["Import from En Croissant (Tauri)"];

    fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name == "acceptance") {
                    continue;
                }
                collect_rust_files(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn no_product_literals_outside_brand_inventory() {
        let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect_rust_files(&src, &mut files);
        let needles = ["encroissant", "en croissant", "en-croissant", "tempozug"];
        let mut failures = Vec::new();
        for path in files {
            let name = path.file_name().unwrap().to_string_lossy();
            if ALLOWED_FILES.contains(&name.as_ref()) {
                continue;
            }
            let source = fs::read_to_string(&path).unwrap();
            // Tests and fixtures are allowlisted.
            let production = source
                .find("mod tests {")
                .map(|index| &source[..index])
                .unwrap_or(&source);
            for literal in string_literals(production) {
                let lower = literal.to_ascii_lowercase();
                if needles.iter().any(|needle| lower.contains(needle))
                    && !ALLOWED_LITERALS.contains(&literal.as_str())
                {
                    failures.push(format!(
                        "{}: product literal {:?}",
                        path.strip_prefix(&src).unwrap_or(&path).display(),
                        literal
                    ));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "product identity literals must live in brand.rs:\n{}",
            failures.join("\n")
        );
    }

    /// Extracts ordinary and raw Rust string literal contents while ignoring
    /// line/block comments and character literals.
    fn string_literals(source: &str) -> Vec<String> {
        let bytes = source.as_bytes();
        let mut literals = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'/' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'/' {
                    i += 2;
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                if bytes[i + 1] == b'*' {
                    i += 2;
                    let mut depth = 1usize;
                    while i + 1 < bytes.len() && depth > 0 {
                        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                            depth += 1;
                            i += 2;
                        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                            depth -= 1;
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
            }
            if bytes[i] == b'r' {
                let mut j = i + 1;
                let mut hashes = 0usize;
                while j < bytes.len() && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    j += 1;
                    let start = j;
                    while j < bytes.len() {
                        if bytes[j] == b'"' {
                            let suffix_ok = j + 1 + hashes <= bytes.len()
                                && bytes[j + 1..j + 1 + hashes]
                                    .iter()
                                    .all(|byte| *byte == b'#');
                            if suffix_ok {
                                literals.push(source[start..j].to_string());
                                i = j + 1 + hashes;
                                break;
                            }
                        }
                        j += 1;
                    }
                    if j >= bytes.len() {
                        i = j;
                    }
                    continue;
                }
            }
            if bytes[i] == b'"' {
                let start = i + 1;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        literals.push(source[start..i].to_string());
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'\'' {
                if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                    i += 3;
                    continue;
                }
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    i += 4;
                    continue;
                }
            }
            i += 1;
        }
        literals
    }

    #[test]
    fn brand_inventory_keeps_current_values() {
        #[cfg(gpui_channel_preview)]
        {
            assert_eq!(CHANNEL_NAME, "preview");
            assert_eq!(UPDATE_CHANNEL, UpdateChannel::Preview);
            assert_eq!(UPDATE_CHANNEL.tag_prefix(), "gpui-v");
            assert_eq!(DISPLAY_NAME, "En Croissant Preview");
            assert_eq!(SHORT_NAME, "En Croissant");
            assert_eq!(BUNDLE_ID, "org.encroissant.preview");
            assert_eq!(PROFILE_DIR_NAME, "ec-gpui-preview");
            assert_eq!(DEEP_LINK_SCHEMES, ["encroissant-preview", "encroissant"]);
            assert_eq!(WINDOW_TITLE, "En Croissant Preview");
            assert_eq!(WELCOME_TITLE, "Welcome to En Croissant");
            assert_eq!(MENU_ABOUT_LABEL, "About En Croissant");
            assert_eq!(MENU_HIDE_LABEL, "Hide En Croissant");
            assert_eq!(MENU_QUIT_LABEL, "Quit En Croissant");
            assert_eq!(DOCUMENTS_FOLDER_NAME, "EnCroissant");
            assert_eq!(PACKAGE_NAME, "en-croissant-preview");
            assert_eq!(FILE_ASSOCIATION_NAME, "PGN chess game");
            assert_eq!(
                FILE_ASSOCIATION_DESCRIPTION,
                "Portable Game Notation chess game"
            );
            assert_eq!(RELEASES_REPO, "martinotten/en-croissant");
            assert_eq!(
                RELEASES_ENDPOINT,
                "https://api.github.com/repos/martinotten/en-croissant/releases?per_page=30"
            );
            assert_eq!(
                RELEASES_BASE_URL,
                "https://github.com/martinotten/en-croissant/releases"
            );
            assert_eq!(
                NO_RELEASE_MESSAGE,
                "No preview release has been published yet"
            );
        }
        #[cfg(gpui_channel_stable)]
        {
            assert_eq!(CHANNEL_NAME, "stable");
            assert_eq!(UPDATE_CHANNEL, UpdateChannel::Stable);
            assert_eq!(UPDATE_CHANNEL.tag_prefix(), "tempozug-v");
            assert_eq!(DISPLAY_NAME, "Tempozug");
            assert_eq!(SHORT_NAME, "Tempozug");
            assert_eq!(BUNDLE_ID, "app.tempozug.desktop");
            assert_eq!(PROFILE_DIR_NAME, "tempozug");
            assert_eq!(DEEP_LINK_SCHEMES, ["tempozug"]);
            assert_eq!(WINDOW_TITLE, "Tempozug");
            assert_eq!(WELCOME_TITLE, "Welcome to Tempozug");
            assert_eq!(MENU_ABOUT_LABEL, "About Tempozug");
            assert_eq!(MENU_HIDE_LABEL, "Hide Tempozug");
            assert_eq!(MENU_QUIT_LABEL, "Quit Tempozug");
            assert_eq!(DOCUMENTS_FOLDER_NAME, "Tempozug");
            assert_eq!(PACKAGE_NAME, "tempozug");
            assert_eq!(FILE_ASSOCIATION_NAME, "Tempozug PGN chess game");
            assert_eq!(
                FILE_ASSOCIATION_DESCRIPTION,
                "Tempozug Portable Game Notation chess game"
            );
            assert_eq!(RELEASES_REPO, "martinotten/tempozug");
            assert_eq!(
                RELEASES_ENDPOINT,
                "https://api.github.com/repos/martinotten/tempozug/releases?per_page=30"
            );
            assert_eq!(
                RELEASES_BASE_URL,
                "https://github.com/martinotten/tempozug/releases"
            );
            assert_eq!(
                NO_RELEASE_MESSAGE,
                "No stable release has been published yet"
            );
            let pending = STABLE_IDENTITY_PENDING;
            assert!(!pending);
        }
        assert_eq!(USER_AGENT_TOKEN, "Tempozug");
        assert_eq!(
            USER_AGENT_REPO_URL,
            "https://github.com/martinotten/tempozug"
        );
        assert_eq!(LICHESS_CLIENT_ID, "app.tempozug.desktop");
        assert_eq!(KEYRING_SERVICE, "org.encroissant.accounts");
        assert_eq!(UPSTREAM_NAME, "En Croissant");
        assert_eq!(UPSTREAM_AUTHOR, "Francisco Salgueiro");
        assert_eq!(
            UPSTREAM_REPO_URL,
            "https://github.com/franciscoBSalgueiro/en-croissant"
        );
        assert_eq!(ABOUT_ATTRIBUTION, "Based on {name} by {author}");
        assert_eq!(LICENSE, "GPL-3.0");
        assert_eq!(
            PROJECT_REPO_URL,
            format!("https://github.com/{RELEASES_REPO}")
        );
        assert_eq!(CATALOG_HOST, "www.encroissant.org");
        assert_eq!(CATALOG_DB_HOST, "db.encroissant.org");
        assert_eq!(WEBSITE_URL, "https://www.encroissant.org");
    }

    #[test]
    fn stable_identity_is_distinct_from_tauri_identity() {
        let stable = stable_identity::BUNDLE_ID;
        assert_ne!(
            stable, TAURI_BUNDLE_ID,
            "stable bundle id must not take over Tauri"
        );
        assert_ne!(stable, "org.encroissant.preview");
        assert_ne!(stable, "org.encroissant.app");
        assert_ne!(stable_identity::DISPLAY_NAME, "En Croissant");
        assert_ne!(stable_identity::DISPLAY_NAME, "En Croissant Preview");
        assert_ne!(stable_identity::SHORT_NAME, "En Croissant");
        assert_ne!(stable_identity::PROFILE_DIR_NAME, "en-croissant");
        assert_ne!(stable_identity::PROFILE_DIR_NAME, PREVIEW_PROFILE_DIR_NAME);
        assert_ne!(stable_identity::DOCUMENTS_FOLDER_NAME, "EnCroissant");
        assert_ne!(stable_identity::PROFILE_DIR_NAME, "ec-gpui-preview");
        assert_ne!(stable_identity::DISPLAY_NAME, "En Croissant");
        assert_ne!(stable_identity::PACKAGE_NAME, "en-croissant-preview");
        for scheme in stable_identity::DEEP_LINK_SCHEMES {
            assert_ne!(*scheme, "encroissant");
            assert_ne!(*scheme, "encroissant-preview");
        }
    }
}

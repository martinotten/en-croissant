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
/// `gpui-v*` releases, stable reads `v*` releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateChannel {
    Preview,
    Stable,
}

impl UpdateChannel {
    pub(crate) const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Preview => "gpui-v",
            Self::Stable => "v",
        }
    }
}

/// Historical preview profile directory used as the one-time migration source
/// when the stable channel starts with a fresh profile.
pub(crate) const PREVIEW_PROFILE_DIR_NAME: &str = "ec-gpui-preview";
/// Historical preview deep-link scheme.
pub const PREVIEW_DEEP_LINK_SCHEME: &str = "encroissant-preview";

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
    pub(crate) const UPDATE_CHANNEL: UpdateChannel = UpdateChannel::Preview;
    pub(crate) const CHANNEL_NAME: &str = "preview";
}

// ===========================================================================
// STABLE CHANNEL IDENTITY (DEFAULT SWITCH) -- SUBJECT TO PENDING RENAME
// ===========================================================================
// `EC_GPUI_CHANNEL=stable` selects the default-switch identity. All stable
// values live in this block and intentionally match Tauri's current values
// from docs/gpui/packaging.md (product `En Croissant`, bundle id
// `org.encroissant.app`, scheme `encroissant://`). The final product rename
// is still pending: if it lands, update this block together with the stable
// values in scripts/gpui/configure-packager.mjs, the release workflow/docs.
#[cfg(gpui_channel_stable)]
mod identity {
    use super::UpdateChannel;

    pub const DISPLAY_NAME: &str = "En Croissant";
    pub const SHORT_NAME: &str = "En Croissant";
    pub const BUNDLE_ID: &str = "org.encroissant.app";
    pub const PROFILE_DIR_NAME: &str = "en-croissant";
    pub const LEGACY_DEEP_LINK_SCHEME: &str = "encroissant";
    pub const DEEP_LINK_SCHEMES: &[&str] = &[LEGACY_DEEP_LINK_SCHEME];
    pub(crate) const UPDATE_CHANNEL: UpdateChannel = UpdateChannel::Stable;
    pub(crate) const CHANNEL_NAME: &str = "stable";
}

#[allow(unused_imports)]
pub use identity::BUNDLE_ID;
#[allow(unused_imports)]
pub(crate) use identity::{CHANNEL_NAME, UPDATE_CHANNEL};
pub use identity::{
    DEEP_LINK_SCHEMES, DISPLAY_NAME, LEGACY_DEEP_LINK_SCHEME, PROFILE_DIR_NAME, SHORT_NAME,
};

/// Default documents subfolder under the user's Documents directory.
pub const DOCUMENTS_FOLDER_NAME: &str = "EnCroissant";
/// Native window title.
pub const WINDOW_TITLE: &str = DISPLAY_NAME;
/// Upstream project name shown in the About attribution.
pub const UPSTREAM_NAME: &str = "En Croissant";
/// Upstream author shown in the About attribution.
pub const UPSTREAM_AUTHOR: &str = "Francisco Salgueiro";
/// Upstream repository linked from the About attribution.
pub const UPSTREAM_REPO_URL: &str = "https://github.com/franciscoBSalgueiro/en-croissant";
/// About-dialog fork attribution sentence template. `{name}` and `{author}`
/// are filled from [`UPSTREAM_NAME`] and [`UPSTREAM_AUTHOR`] so the names
/// stay owned by this inventory.
pub const ABOUT_ATTRIBUTION: &str = "forked from {name} by {author}";
/// License identifier shown with the About attribution.
pub const LICENSE: &str = "GPL-3.0";
/// GitHub `owner/name` publishing this project's GPUI releases.
pub const RELEASES_REPO: &str = "martinotten/en-croissant";
/// GitHub releases API listing for this project.
pub const RELEASES_ENDPOINT: &str =
    "https://api.github.com/repos/martinotten/en-croissant/releases?per_page=30";
/// GitHub releases web base URL for this project.
pub const RELEASES_BASE_URL: &str = "https://github.com/martinotten/en-croissant/releases";
/// Project repository homepage shown as the About dialog link.
pub const PROJECT_REPO_URL: &str = "https://github.com/martinotten/en-croissant";
/// Project website.
pub const WEBSITE_URL: &str = ec_accounts::brand::CATALOG_BASE_URL;
/// Documentation URL.
pub const DOCS_URL: &str = "https://encroissant.org/docs/";
/// Legacy upstream package/application slug (compatibility paths and logs).
pub const LEGACY_SLUG: &str = "en-croissant";
/// Tauri bundle/application identifier from `src-tauri/tauri.conf.json`
/// (used only to locate the default Tauri app-data directory for detection).
pub const TAURI_BUNDLE_ID: &str = "org.encroissant.app";
/// Welcome screen title.
pub const WELCOME_TITLE: &str = "Welcome to En Croissant";
/// Welcome screen short introduction.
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
/// Welcome import action label.
pub const WELCOME_IMPORT_LABEL: &str = "Import from En Croissant (Tauri)";
/// Help menu import action label.
pub const MENU_IMPORT_LABEL: &str = "Import from En Croissant…";

// Localized UI keys/messages that embed the short product name. Keeping them
// here lets the translation catalogs stay untouched until a language pass.
pub const MENU_ABOUT_LABEL: &str = "About En Croissant";
pub const MENU_HIDE_LABEL: &str = "Hide En Croissant";
pub const MENU_QUIT_LABEL: &str = "Quit En Croissant";
pub const TELEMETRY_DESCRIPTION: &str = "Help improve En Croissant by sending anonymous usage data";
pub const EXTERNAL_CHANGE_MESSAGE: &str =
    "{path} was modified outside En Croissant. Overwrite it with your changes?";
pub const REMOVE_ENGINE_MESSAGE: &str =
    "Are you sure you want to remove this engine from En Croissant?";
pub const LEGACY_DATABASE_FORMAT_MESSAGE: &str = "This database uses an older En Croissant format. Convert it to use it in this version. A new database will be created and the original file will be kept.";
pub const SVG_METADATA_ERROR: &str = "Expected an SVG with En Croissant position metadata.";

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
        let needles = ["encroissant", "en croissant", "en-croissant"];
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
        }
        #[cfg(gpui_channel_stable)]
        {
            assert_eq!(CHANNEL_NAME, "stable");
            assert_eq!(UPDATE_CHANNEL, UpdateChannel::Stable);
            assert_eq!(UPDATE_CHANNEL.tag_prefix(), "v");
            assert_eq!(DISPLAY_NAME, "En Croissant");
            assert_eq!(SHORT_NAME, "En Croissant");
            assert_eq!(BUNDLE_ID, "org.encroissant.app");
            assert_eq!(PROFILE_DIR_NAME, "en-croissant");
            assert_ne!(PROFILE_DIR_NAME, PREVIEW_PROFILE_DIR_NAME);
            assert_eq!(DEEP_LINK_SCHEMES, ["encroissant"]);
            assert_eq!(WINDOW_TITLE, "En Croissant");
        }
        assert_eq!(USER_AGENT_TOKEN, "EnCroissant");
        assert_eq!(
            USER_AGENT_REPO_URL,
            "https://github.com/franciscoBSalgueiro/en-croissant"
        );
        assert_eq!(LICHESS_CLIENT_ID, "org.encroissant.app");
        assert_eq!(KEYRING_SERVICE, "org.encroissant.accounts");
        assert_eq!(DOCUMENTS_FOLDER_NAME, "EnCroissant");
        assert_eq!(UPSTREAM_NAME, "En Croissant");
        assert_eq!(UPSTREAM_AUTHOR, "Francisco Salgueiro");
        assert_eq!(
            UPSTREAM_REPO_URL,
            "https://github.com/franciscoBSalgueiro/en-croissant"
        );
        assert_eq!(ABOUT_ATTRIBUTION, "forked from {name} by {author}");
        assert_eq!(LICENSE, "GPL-3.0");
        assert_eq!(RELEASES_REPO, "martinotten/en-croissant");
        assert_eq!(
            PROJECT_REPO_URL,
            format!("https://github.com/{RELEASES_REPO}")
        );
        assert_eq!(CATALOG_HOST, "www.encroissant.org");
        assert_eq!(CATALOG_DB_HOST, "db.encroissant.org");
    }
}

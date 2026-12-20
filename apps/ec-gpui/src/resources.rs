//! Shared installed-app resource lookup for vision models, sound and the AIX
//! DuckDB extension.
//!
//! `cargo-packager` places mapped resources in a format-specific directory:
//!
//! - macOS `.app`: `<App>.app/Contents/Resources/<name>`
//! - Windows NSIS: next to `ec-gpui.exe` in `$INSTDIR`
//! - Linux deb: `/usr/lib/ec-gpui/<name>`
//! - Linux AppImage: `<mount>/usr/lib/ec-gpui/<name>` (`usr/bin/ec-gpui`)
//!
//! The resolver checks an explicit environment override first, then packaged
//! locations next to the executable, then optional legacy Tauri locations for
//! the AIX extension, and finally the repository tree for local builds. The
//! candidate order is computed by a pure function so every OS layout can be
//! unit-tested on the host.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

pub(crate) const VISION_MODEL: &str = "chessq-lite-v4.safetensors";
pub(crate) const SOUND_DIR: &str = "sound";
pub(crate) const AIX_EXTENSION: &str = "aixchess.duckdb_extension";

const LIB_RESOURCE_DIR: &str = "ec-gpui";

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostOs {
    MacOs,
    Windows,
    Linux,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResourceKind {
    Vision,
    Sound,
    Aix,
}

impl ResourceKind {
    pub(crate) fn env_name(self) -> &'static str {
        match self {
            Self::Vision => "EC_VISION_MODEL",
            Self::Sound => "EC_SOUND_DIR",
            Self::Aix => "EC_AIX_EXTENSION",
        }
    }

    fn matches(self, path: &Path) -> bool {
        match self {
            Self::Sound => path.is_dir(),
            Self::Vision | Self::Aix => path.is_file(),
        }
    }

    fn resource_path(self, resource_root: &Path) -> PathBuf {
        match self {
            Self::Vision => resource_root.join("vision").join(VISION_MODEL),
            Self::Sound => resource_root.join(SOUND_DIR),
            Self::Aix => resource_root.join(AIX_EXTENSION),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ResourceLayout<'a> {
    pub os: HostOs,
    pub exe: &'a Path,
    /// Linux AppImage mount root (`$APPDIR`).
    pub appdir: Option<&'a Path>,
    /// Repository root used for local development builds.
    pub repo: Option<&'a Path>,
}

impl HostOs {
    pub(crate) fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }
}

/// Lexically resolves `.`/`..` without touching the filesystem so tests can
/// use fake nonexistent executable paths and compare clean candidates.
fn normalize(path: &Path) -> PathBuf {
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let pop = matches!(cleaned.components().next_back(), Some(Component::Normal(_)));
                if pop {
                    cleaned.pop();
                } else if !matches!(cleaned.components().next_back(), Some(Component::RootDir)) {
                    cleaned.push(component.as_os_str());
                }
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    cleaned
}

/// Ordered candidate paths for `kind` in `layout`, with the environment
/// override first when present and non-empty.
pub(crate) fn candidates(
    kind: ResourceKind,
    layout: &ResourceLayout<'_>,
    override_path: Option<&OsStr>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let mut push = |path: PathBuf| {
        let path = normalize(&path);
        if !path.as_os_str().is_empty() && !candidates.contains(&path) {
            candidates.push(path);
        }
    };

    if let Some(override_path) = override_path
        && !override_path.is_empty()
    {
        push(PathBuf::from(override_path));
    }

    let exe_dir = layout.exe.parent().unwrap_or_else(|| Path::new(""));
    // Beside the executable (Windows NSIS and local builds) and a
    // `resources/` subdirectory used by development layouts.
    push(kind.resource_path(exe_dir));
    push(kind.resource_path(&exe_dir.join("resources")));

    match layout.os {
        HostOs::MacOs => {
            push(kind.resource_path(&exe_dir.join("../Resources")));
        }
        HostOs::Windows => {}
        HostOs::Linux => {
            push(kind.resource_path(&exe_dir.join("../lib").join(LIB_RESOURCE_DIR)));
            if let Some(appdir) = layout.appdir {
                push(kind.resource_path(&appdir.join("usr/lib").join(LIB_RESOURCE_DIR)));
            }
        }
    }

    if kind == ResourceKind::Aix && layout.os == HostOs::Linux {
        // Legacy Tauri deb/AppImage locations. The AppImage compatibility copy
        // lives under `/usr/libexec/en-croissant` because linuxdeploy rewrites
        // ELF files in `usr/lib`.
        let legacy = crate::brand::LEGACY_SLUG;
        for relative in [
            format!("../lib/{legacy}"),
            format!("../lib64/{legacy}"),
            format!("../share/{legacy}"),
            format!("../libexec/{legacy}"),
            format!("../../libexec/{legacy}"),
        ] {
            push(kind.resource_path(&exe_dir.join(relative)));
        }
    }

    if let Some(repo) = layout.repo {
        match kind {
            ResourceKind::Vision => {
                push(repo.join("src-tauri/resources/vision").join(VISION_MODEL));
            }
            ResourceKind::Sound => push(repo.join(SOUND_DIR)),
            ResourceKind::Aix => {
                push(repo.join(AIX_EXTENSION));
                push(repo.join("src-tauri/resources").join(AIX_EXTENSION));
            }
        }
    }

    candidates
}

/// Returns the first candidate accepted by `present`.
pub(crate) fn resolve_with(
    kind: ResourceKind,
    layout: &ResourceLayout<'_>,
    override_path: Option<&OsStr>,
    present: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    candidates(kind, layout, override_path)
        .into_iter()
        .find(|path| present(path))
}

fn resolve_installed(kind: ResourceKind) -> Option<PathBuf> {
    let override_path = std::env::var_os(kind.env_name());
    let exe = std::env::current_exe().ok()?;
    let appdir = std::env::var_os("APPDIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .to_path_buf();
    let layout = ResourceLayout {
        os: HostOs::current(),
        exe: &exe,
        appdir: appdir.as_deref(),
        repo: Some(&repo),
    };
    resolve_with(kind, &layout, override_path.as_deref(), |path| {
        kind.matches(path)
    })
}

/// Resolves the bundled ChessQ vision model path.
pub(crate) fn vision_model_path() -> Option<PathBuf> {
    resolve_installed(ResourceKind::Vision)
}

/// Resolves the bundled `sound/` directory.
pub(crate) fn sound_dir() -> Option<PathBuf> {
    resolve_installed(ResourceKind::Sound)
}

/// Resolves the AIX DuckDB extension.
pub(crate) fn aix_extension_path() -> Option<PathBuf> {
    resolve_installed(ResourceKind::Aix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout<'a>(
        os: HostOs,
        exe: &'a Path,
        appdir: Option<&'a Path>,
        repo: Option<&'a Path>,
    ) -> ResourceLayout<'a> {
        ResourceLayout {
            os,
            exe,
            appdir,
            repo,
        }
    }

    #[test]
    fn macos_bundle_candidates_prefer_resources_over_repo() {
        let exe = Path::new("/Applications/En Croissant Preview.app/Contents/MacOS/ec-gpui");
        let repo = Path::new("/repo");
        let layout = layout(HostOs::MacOs, exe, None, Some(repo));
        assert_eq!(
            candidates(ResourceKind::Vision, &layout, None),
            vec![
                PathBuf::from(
                    "/Applications/En Croissant Preview.app/Contents/MacOS/vision/chessq-lite-v4.safetensors"
                ),
                PathBuf::from(
                    "/Applications/En Croissant Preview.app/Contents/MacOS/resources/vision/chessq-lite-v4.safetensors"
                ),
                PathBuf::from(
                    "/Applications/En Croissant Preview.app/Contents/Resources/vision/chessq-lite-v4.safetensors"
                ),
                PathBuf::from("/repo/src-tauri/resources/vision/chessq-lite-v4.safetensors"),
            ]
        );
        assert_eq!(
            candidates(ResourceKind::Sound, &layout, None),
            vec![
                PathBuf::from("/Applications/En Croissant Preview.app/Contents/MacOS/sound"),
                PathBuf::from(
                    "/Applications/En Croissant Preview.app/Contents/MacOS/resources/sound"
                ),
                PathBuf::from("/Applications/En Croissant Preview.app/Contents/Resources/sound"),
                PathBuf::from("/repo/sound"),
            ]
        );
        assert_eq!(
            candidates(ResourceKind::Aix, &layout, None),
            vec![
                PathBuf::from(
                    "/Applications/En Croissant Preview.app/Contents/MacOS/aixchess.duckdb_extension"
                ),
                PathBuf::from(
                    "/Applications/En Croissant Preview.app/Contents/MacOS/resources/aixchess.duckdb_extension"
                ),
                PathBuf::from(
                    "/Applications/En Croissant Preview.app/Contents/Resources/aixchess.duckdb_extension"
                ),
                PathBuf::from("/repo/aixchess.duckdb_extension"),
                PathBuf::from("/repo/src-tauri/resources/aixchess.duckdb_extension"),
            ]
        );

        // Env override is always the first candidate.
        let override_path = OsStr::new("/custom/model");
        assert_eq!(
            candidates(ResourceKind::Vision, &layout, Some(override_path))[0],
            PathBuf::from("/custom/model")
        );
    }

    #[test]
    fn windows_candidates_use_exe_dir_and_repo() {
        let exe =
            Path::new("C:/Users/test/AppData/Local/Programs/En Croissant Preview/ec-gpui.exe");
        let repo = Path::new("C:/repo");
        let layout = layout(HostOs::Windows, exe, None, Some(repo));
        assert_eq!(
            candidates(ResourceKind::Vision, &layout, None),
            vec![
                PathBuf::from(
                    "C:/Users/test/AppData/Local/Programs/En Croissant Preview/vision/chessq-lite-v4.safetensors"
                ),
                PathBuf::from(
                    "C:/Users/test/AppData/Local/Programs/En Croissant Preview/resources/vision/chessq-lite-v4.safetensors"
                ),
                PathBuf::from("C:/repo/src-tauri/resources/vision/chessq-lite-v4.safetensors"),
            ]
        );
        assert_eq!(
            candidates(ResourceKind::Sound, &layout, None),
            vec![
                PathBuf::from("C:/Users/test/AppData/Local/Programs/En Croissant Preview/sound"),
                PathBuf::from(
                    "C:/Users/test/AppData/Local/Programs/En Croissant Preview/resources/sound"
                ),
                PathBuf::from("C:/repo/sound"),
            ]
        );
        assert_eq!(
            candidates(
                ResourceKind::Aix,
                &layout,
                Some(OsStr::new("D:/aix.duckdb_extension"))
            )[0],
            PathBuf::from("D:/aix.duckdb_extension")
        );
    }

    #[test]
    fn linux_deb_candidates_use_usr_lib_ec_gpui() {
        let exe = Path::new("/usr/bin/ec-gpui");
        let repo = Path::new("/repo");
        let layout = layout(HostOs::Linux, exe, None, Some(repo));
        assert_eq!(
            candidates(ResourceKind::Vision, &layout, None),
            vec![
                PathBuf::from("/usr/bin/vision/chessq-lite-v4.safetensors"),
                PathBuf::from("/usr/bin/resources/vision/chessq-lite-v4.safetensors"),
                PathBuf::from("/usr/lib/ec-gpui/vision/chessq-lite-v4.safetensors"),
                PathBuf::from("/repo/src-tauri/resources/vision/chessq-lite-v4.safetensors"),
            ]
        );
        assert_eq!(
            candidates(ResourceKind::Sound, &layout, None),
            vec![
                PathBuf::from("/usr/bin/sound"),
                PathBuf::from("/usr/bin/resources/sound"),
                PathBuf::from("/usr/lib/ec-gpui/sound"),
                PathBuf::from("/repo/sound"),
            ]
        );
        assert_eq!(
            candidates(ResourceKind::Aix, &layout, None),
            vec![
                PathBuf::from("/usr/bin/aixchess.duckdb_extension"),
                PathBuf::from("/usr/bin/resources/aixchess.duckdb_extension"),
                PathBuf::from("/usr/lib/ec-gpui/aixchess.duckdb_extension"),
                PathBuf::from("/usr/lib/en-croissant/aixchess.duckdb_extension"),
                PathBuf::from("/usr/lib64/en-croissant/aixchess.duckdb_extension"),
                PathBuf::from("/usr/share/en-croissant/aixchess.duckdb_extension"),
                PathBuf::from("/usr/libexec/en-croissant/aixchess.duckdb_extension"),
                PathBuf::from("/libexec/en-croissant/aixchess.duckdb_extension"),
                PathBuf::from("/repo/aixchess.duckdb_extension"),
                PathBuf::from("/repo/src-tauri/resources/aixchess.duckdb_extension"),
            ]
        );
    }

    #[test]
    fn linux_appimage_candidates_include_appdir_and_deduplicate() {
        let exe = Path::new("/tmp/.mount_ecgpui/usr/bin/ec-gpui");
        let appdir = Path::new("/tmp/.mount_ecgpui");
        let layout = layout(HostOs::Linux, exe, Some(appdir), None);
        let sound = candidates(ResourceKind::Sound, &layout, None);
        assert_eq!(
            sound,
            vec![
                PathBuf::from("/tmp/.mount_ecgpui/usr/bin/sound"),
                PathBuf::from("/tmp/.mount_ecgpui/usr/bin/resources/sound"),
                // `usr/bin/../lib/ec-gpui` and `$APPDIR/usr/lib/ec-gpui`
                // normalize to the same directory, which is kept once.
                PathBuf::from("/tmp/.mount_ecgpui/usr/lib/ec-gpui/sound"),
            ]
        );
        let aix = candidates(ResourceKind::Aix, &layout, None);
        assert!(aix.contains(&PathBuf::from(
            "/tmp/.mount_ecgpui/usr/lib/ec-gpui/aixchess.duckdb_extension"
        )));
        assert!(aix.contains(&PathBuf::from(
            "/tmp/.mount_ecgpui/usr/libexec/en-croissant/aixchess.duckdb_extension"
        )));
    }

    #[test]
    fn resolves_by_layout_and_presence_order() {
        let root = tempfile::tempdir().unwrap();
        let root_path = root.path();

        // macOS Resources layout.
        let mac = root_path.join("En Croissant Preview.app/Contents");
        std::fs::create_dir_all(mac.join("MacOS")).unwrap();
        std::fs::create_dir_all(mac.join("Resources/vision")).unwrap();
        let mac_exe = mac.join("MacOS/ec-gpui");
        let mac_layout = layout(HostOs::MacOs, &mac_exe, None, None);
        let model = mac.join("Resources/vision/chessq-lite-v4.safetensors");
        std::fs::write(&model, "model").unwrap();
        assert_eq!(
            resolve_with(ResourceKind::Vision, &mac_layout, None, |path| path
                .is_file()),
            Some(normalize(&model))
        );

        // Linux deb layout.
        let linux = root_path.join("linux");
        std::fs::create_dir_all(linux.join("bin")).unwrap();
        std::fs::create_dir_all(linux.join("lib/ec-gpui/sound")).unwrap();
        let linux_exe = linux.join("bin/ec-gpui");
        let linux_layout = layout(HostOs::Linux, &linux_exe, None, None);
        assert_eq!(
            resolve_with(ResourceKind::Sound, &linux_layout, None, |path| path
                .is_dir()),
            Some(normalize(&linux.join("lib/ec-gpui/sound")))
        );

        // Legacy Linux AIX compat copy.
        let compat = linux.join("libexec/en-croissant/aixchess.duckdb_extension");
        std::fs::create_dir_all(compat.parent().unwrap()).unwrap();
        std::fs::write(&compat, "extension").unwrap();
        assert_eq!(
            resolve_with(ResourceKind::Aix, &linux_layout, None, |path| path
                .is_file()),
            Some(normalize(&compat))
        );

        // AppImage APPDIR layout without the relative directory (symlinked
        // mount layout).
        let mount = root_path.join("mount");
        std::fs::create_dir_all(mount.join("usr/bin")).unwrap();
        std::fs::create_dir_all(mount.join("usr/lib/ec-gpui")).unwrap();
        let app_exe = mount.join("usr/bin/ec-gpui");
        let app_layout = layout(HostOs::Linux, &app_exe, Some(&mount), None);
        let aix = mount.join("usr/lib/ec-gpui/aixchess.duckdb_extension");
        std::fs::write(&aix, "extension").unwrap();
        assert_eq!(
            resolve_with(ResourceKind::Aix, &app_layout, None, |path| path.is_file()),
            Some(normalize(&aix))
        );

        // Explicit environment override beats every packaged location.
        let custom = root_path.join("custom-sound");
        std::fs::create_dir_all(&custom).unwrap();
        assert_eq!(
            resolve_with(
                ResourceKind::Sound,
                &linux_layout,
                Some(custom.as_os_str()),
                |path| path.is_dir()
            ),
            Some(normalize(&custom))
        );

        // Nothing present -> None.
        assert_eq!(
            resolve_with(ResourceKind::Vision, &linux_layout, None, |path| path
                .is_file()),
            None
        );
    }
}

//! One-time stable-channel migration of the preview profile.
//!
//! When a stable build starts with a missing/empty stable profile and an
//! existing `kingfisher-chess-preview` profile, the known stores are copied into a
//! private staging directory next to the stable profile, flushed, verified
//! (JSON parse plus size/hash equality), and atomically renamed into place.
//! A marker records the source path and time. The preview directory is never
//! modified, so it remains the rollback source. Any failure leaves the stable
//! profile untouched and the caller logs the error and falls back to the first
//! run welcome screen. The Tauri profile is never consulted here.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const MIGRATION_MARKER_FILE: &str = "profile_migration.json";
const MARKER_VERSION: u32 = 1;

/// Known profile stores documented in `docs/gpui/packaging.md`.
const KNOWN_PROFILE_FILES: &[&str] = &[
    "preferences.json",
    "window.json",
    "engines.json",
    "tabs.json",
    "puzzles.json",
    "databases.json",
    "directories.json",
    "accounts.json",
];
const KNOWN_PROFILE_DIRS: &[&str] = &["practice"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProfileMigrationOutcome {
    Migrated {
        files: usize,
    },
    AlreadyInitialized,
    NoSource,
    #[cfg(gpui_channel_stable)]
    OverrideSkipped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MigrationMarker {
    pub version: u32,
    /// Path of the preview profile that supplied the copied stores.
    pub source: String,
    /// Unix timestamp in seconds when the migration was published.
    pub migrated_at: u64,
}

struct SourceStore {
    relative: PathBuf,
    len: u64,
    hash: u64,
    json: bool,
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn bytes_hash(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn is_json_path(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

fn inspect_target(target: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(target) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(format!(
            "failed to inspect stable profile {}: {error}",
            target.display()
        )),
        Ok(metadata) if metadata.file_type().is_symlink() => Err(format!(
            "stable profile {} is a symbolic link",
            target.display()
        )),
        Ok(metadata) if !metadata.file_type().is_dir() => Err(format!(
            "stable profile {} is not a directory",
            target.display()
        )),
        Ok(_) => {
            let mut entries = fs::read_dir(target).map_err(|error| {
                format!(
                    "failed to read stable profile {}: {error}",
                    target.display()
                )
            })?;
            Ok(entries.next().is_none())
        }
    }
}

fn collect_source_files(source: &Path) -> Result<Vec<PathBuf>, String> {
    let metadata = match fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "failed to inspect preview profile {}: {error}",
                source.display()
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return Err(format!(
            "preview profile {} is not a directory",
            source.display()
        ));
    }
    let mut files = Vec::new();
    for name in KNOWN_PROFILE_FILES {
        let relative = PathBuf::from(name);
        let path = source.join(&relative);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "failed to inspect preview profile store {}: {error}",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "preview profile store {} is a symbolic link",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.file_type().is_file() => files.push(relative),
            Ok(_) => {
                return Err(format!(
                    "preview profile store {} is not a regular file",
                    path.display()
                ));
            }
        }
    }
    for name in KNOWN_PROFILE_DIRS {
        let path = source.join(name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "failed to inspect preview profile directory {}: {error}",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!(
                    "preview profile directory {} is a symbolic link",
                    path.display()
                ));
            }
            Ok(metadata) if metadata.file_type().is_dir() => {
                collect_directory_files(source, &path, &mut files)?;
            }
            Ok(_) => {
                return Err(format!(
                    "preview profile path {} is not a directory",
                    path.display()
                ));
            }
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn collect_directory_files(
    source: &Path,
    directory: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(directory)
        .map_err(|error| {
            format!(
                "failed to read preview profile directory {}: {error}",
                directory.display()
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            format!(
                "failed to read preview profile directory {}: {error}",
                directory.display()
            )
        })?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            format!(
                "failed to inspect preview profile entry {}: {error}",
                path.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "preview profile entry {} is a symbolic link",
                path.display()
            ));
        }
        if metadata.file_type().is_dir() {
            collect_directory_files(source, &path, files)?;
        } else if metadata.file_type().is_file() {
            let relative = path
                .strip_prefix(source)
                .map_err(|error| format!("invalid preview profile path: {error}"))?
                .to_path_buf();
            files.push(relative);
        } else {
            return Err(format!(
                "preview profile entry {} is not a regular file or directory",
                path.display()
            ));
        }
    }
    Ok(())
}

fn validate_source_entries(source: &Path, files: &[PathBuf]) -> Result<Vec<SourceStore>, String> {
    let mut stores = Vec::with_capacity(files.len());
    for relative in files {
        let path = source.join(relative);
        let bytes = fs::read(&path).map_err(|error| {
            format!(
                "failed to read preview profile store {}: {error}",
                path.display()
            )
        })?;
        let json = is_json_path(relative);
        if json {
            serde_json::from_slice::<Value>(&bytes).map_err(|error| {
                format!(
                    "invalid preview profile JSON at {}: {error}",
                    path.display()
                )
            })?;
        }
        stores.push(SourceStore {
            relative: relative.clone(),
            len: bytes.len() as u64,
            hash: bytes_hash(&bytes),
            json,
        });
    }
    Ok(stores)
}

fn copy_regular_file(source: &Path, target: &Path) -> Result<(), String> {
    let bytes = fs::read(source)
        .map_err(|error| format!("failed to read {}: {error}", source.display()))?;
    let mut file = fs::File::create(target)
        .map_err(|error| format!("failed to create {}: {error}", target.display()))?;
    file.write_all(&bytes)
        .map_err(|error| format!("failed to write {}: {error}", target.display()))?;
    file.sync_all()
        .map_err(|error| format!("failed to flush {}: {error}", target.display()))?;
    Ok(())
}

fn sync_directory(path: &Path) {
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(path) {
        let _ = directory.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn sync_staged_directories(root: &Path) {
    let mut directories = vec![root.to_path_buf()];
    let mut index = 0;
    while index < directories.len() {
        let directory = directories[index].clone();
        index += 1;
        if let Ok(entries) = fs::read_dir(&directory) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.file_type().is_dir())
                {
                    directories.push(path);
                }
            }
        }
    }
    for directory in directories.into_iter().rev() {
        sync_directory(&directory);
    }
}

fn cleanup_directory(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn migrate_preview_profile_with<F>(
    target: &Path,
    source: &Path,
    mut copy: F,
) -> Result<ProfileMigrationOutcome, String>
where
    F: FnMut(&Path, &Path) -> Result<(), String>,
{
    if !inspect_target(target)? {
        return Ok(ProfileMigrationOutcome::AlreadyInitialized);
    }
    let files = collect_source_files(source)?;
    if files.is_empty() {
        return Ok(ProfileMigrationOutcome::NoSource);
    }
    let stores = validate_source_entries(source, &files)?;
    let parent = target.parent().ok_or_else(|| {
        format!(
            "stable profile {} has no parent directory",
            target.display()
        )
    })?;
    fs::create_dir_all(parent).map_err(|error| {
        format!(
            "failed to create stable profile parent {}: {error}",
            parent.display()
        )
    })?;
    let staging = tempfile::Builder::new()
        .prefix(".ec-gpui-profile-migration-")
        .tempdir_in(parent)
        .map_err(|error| {
            format!(
                "failed to create profile migration staging directory in {}: {error}",
                parent.display()
            )
        })?;
    let mut staged_dirs = BTreeSet::new();
    staged_dirs.insert(staging.path().to_path_buf());
    for store in &stores {
        let source_path = source.join(&store.relative);
        let target_path = staging.path().join(&store.relative);
        if let Some(directory) = target_path.parent() {
            fs::create_dir_all(directory).map_err(|error| {
                format!(
                    "failed to create staging directory {}: {error}",
                    directory.display()
                )
            })?;
            staged_dirs.insert(directory.to_path_buf());
        }
        copy(&source_path, &target_path).map_err(|error| {
            format!(
                "failed to copy preview profile store {}: {error}",
                source_path.display()
            )
        })?;
    }

    // Verify every copied file by size and content hash; JSON stores are
    // parsed again from the staged copy before the marker is written.
    for store in &stores {
        let staged_path = staging.path().join(&store.relative);
        let metadata = fs::symlink_metadata(&staged_path).map_err(|error| {
            format!(
                "failed to inspect staged profile store {}: {error}",
                staged_path.display()
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(format!(
                "staged profile store {} is not a regular file",
                staged_path.display()
            ));
        }
        let bytes = fs::read(&staged_path).map_err(|error| {
            format!(
                "failed to read staged profile store {}: {error}",
                staged_path.display()
            )
        })?;
        if bytes.len() as u64 != store.len || bytes_hash(&bytes) != store.hash {
            return Err(format!(
                "verification failed for staged profile store {} (size/hash mismatch)",
                staged_path.display()
            ));
        }
        if store.json {
            serde_json::from_slice::<Value>(&bytes).map_err(|error| {
                format!(
                    "verification failed: invalid staged profile JSON at {}: {error}",
                    staged_path.display()
                )
            })?;
        }
    }

    let marker = MigrationMarker {
        version: MARKER_VERSION,
        source: source.display().to_string(),
        migrated_at: unix_timestamp(),
    };
    let mut marker_bytes = serde_json::to_vec_pretty(&marker)
        .map_err(|error| format!("failed to serialize migration marker: {error}"))?;
    marker_bytes.push(b'\n');
    let marker_path = staging.path().join(MIGRATION_MARKER_FILE);
    let mut file = fs::File::create(&marker_path).map_err(|error| {
        format!(
            "failed to create migration marker {}: {error}",
            marker_path.display()
        )
    })?;
    file.write_all(&marker_bytes)
        .map_err(|error| format!("failed to write migration marker: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("failed to flush migration marker: {error}"))?;
    // Windows does not rename a directory while a file in it is still open.
    drop(file);
    for directory in staged_dirs.iter().rev() {
        sync_directory(directory);
    }
    sync_staged_directories(staging.path());

    // Publish atomically. If the stable profile directory already existed but
    // was empty, remove only that empty directory immediately before rename.
    let staged_path = staging.keep();
    let target_existed = fs::symlink_metadata(target).is_ok();
    if target_existed {
        let mut entries = match fs::read_dir(target) {
            Ok(entries) => entries,
            Err(error) => {
                cleanup_directory(&staged_path);
                return Err(format!(
                    "failed to re-check stable profile {}: {error}",
                    target.display()
                ));
            }
        };
        if entries.next().is_some() {
            cleanup_directory(&staged_path);
            return Err(format!(
                "stable profile {} became non-empty during migration",
                target.display()
            ));
        }
        // Release the directory handle too, for the same reason.
        drop(entries);
        if let Err(error) = fs::remove_dir(target) {
            cleanup_directory(&staged_path);
            return Err(format!(
                "failed to prepare stable profile {}: {error}",
                target.display()
            ));
        }
    }
    if let Err(error) = fs::rename(&staged_path, target) {
        cleanup_directory(&staged_path);
        if target_existed {
            let _ = fs::create_dir(target);
        }
        return Err(format!(
            "failed to publish stable profile {}: {error}",
            target.display()
        ));
    }
    sync_directory(parent);
    Ok(ProfileMigrationOutcome::Migrated {
        files: stores.len(),
    })
}

/// Stable startup hook. Runs before single-instance binding so the stable
/// profile is still missing/empty if a migration is due.
#[cfg(gpui_channel_stable)]
pub(crate) fn prepare_stable_profile_on_startup() -> Result<ProfileMigrationOutcome, String> {
    if crate::preferences::profile_override_active() {
        return Ok(ProfileMigrationOutcome::OverrideSkipped);
    }
    let target = crate::preferences::profile_dir_path()?;
    let source = crate::preferences::preview_profile_dir_path()?;
    migrate_preview_profile_if_needed(&target, &source)
}

pub(crate) fn migrate_preview_profile_if_needed(
    target: &Path,
    source: &Path,
) -> Result<ProfileMigrationOutcome, String> {
    migrate_preview_profile_with(target, source, copy_regular_file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn write_json(path: &Path, value: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, value).unwrap();
    }

    fn fixture_source(source: &Path) {
        for (name, value) in [
            ("preferences.json", "{\"version\":1}\n"),
            ("window.json", "{\"version\":1,\"x\":0}\n"),
            ("engines.json", "{\"version\":1,\"engines\":[]}\n"),
            ("tabs.json", "{\"version\":1,\"tabs\":[]}\n"),
            ("puzzles.json", "{\"version\":1}\n"),
            ("databases.json", "{\"version\":1}\n"),
            ("directories.json", "{\"document-dir\":\"/games\"}\n"),
            ("accounts.json", "{\"version\":1,\"accounts\":[]}\n"),
            ("practice/decks.json", "{\"version\":1,\"decks\":{}}\n"),
            ("practice/settings.json", "{\"coverage_min_games\":10}\n"),
        ] {
            write_json(&source.join(name), value);
        }
        write_json(&source.join("logs/ec-gpui.log"), "not a profile store\n");
        write_json(&source.join("notes.txt"), "unknown\n");
    }

    fn tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(root: &Path, directory: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(directory)
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path).unwrap();
                if metadata.file_type().is_dir() {
                    walk(root, &path, out);
                } else {
                    out.insert(
                        path.strip_prefix(root).unwrap().to_path_buf(),
                        fs::read(&path).unwrap(),
                    );
                }
            }
        }
        let mut out = BTreeMap::new();
        if root.is_dir() {
            walk(root, root, &mut out);
        }
        out
    }

    fn assert_no_staging_left(parent: &Path) {
        for entry in fs::read_dir(parent).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".ec-gpui-profile-migration-"),
                "staging directory left behind: {name}"
            );
        }
    }

    #[test]
    fn happy_path_copies_verifies_marks_and_preserves_preview() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("kingfisher-chess-preview");
        let target = root.path().join("stable-profile");
        fixture_source(&source);
        let before = tree(&source);

        let outcome = migrate_preview_profile_if_needed(&target, &source).unwrap();
        assert_eq!(outcome, ProfileMigrationOutcome::Migrated { files: 10 });
        assert_eq!(tree(&source), before, "preview profile must stay untouched");

        let copied = tree(&target);
        for path in [
            "preferences.json",
            "window.json",
            "engines.json",
            "tabs.json",
            "puzzles.json",
            "databases.json",
            "directories.json",
            "accounts.json",
            "practice/decks.json",
            "practice/settings.json",
        ] {
            assert_eq!(
                copied.get(&PathBuf::from(path)),
                before.get(&PathBuf::from(path)),
                "missing or changed migrated store {path}"
            );
        }
        assert!(!copied.contains_key(&PathBuf::from("logs/ec-gpui.log")));
        assert!(!copied.contains_key(&PathBuf::from("notes.txt")));
        assert!(!copied.contains_key(&PathBuf::from("instance.json")));

        let marker: MigrationMarker =
            serde_json::from_slice(&fs::read(target.join(MIGRATION_MARKER_FILE)).unwrap()).unwrap();
        assert_eq!(marker.version, MARKER_VERSION);
        assert_eq!(marker.source, source.display().to_string());
        assert!(marker.migrated_at > 0);
        assert_no_staging_left(root.path());
    }

    #[test]
    fn interrupted_copy_leaves_nothing_half_written() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("kingfisher-chess-preview");
        let target = root.path().join("stable-profile");
        fixture_source(&source);
        fs::create_dir_all(&target).unwrap();
        let before = tree(&source);
        let mut calls = 0usize;
        let result = migrate_preview_profile_with(&target, &source, |from, to| {
            calls += 1;
            if calls == 2 {
                return Err("simulated interruption".into());
            }
            copy_regular_file(from, to)
        });
        assert!(result.unwrap_err().contains("simulated interruption"));
        assert!(target.is_dir());
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        assert_eq!(tree(&source), before);
        assert_no_staging_left(root.path());
    }

    #[test]
    fn corrupt_source_json_fails_cleanly_and_falls_back_to_welcome() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("kingfisher-chess-preview");
        let target = root.path().join("stable-profile");
        fixture_source(&source);
        write_json(&source.join("engines.json"), "{ not valid json");
        let before = tree(&source);

        let error = migrate_preview_profile_if_needed(&target, &source).unwrap_err();
        assert!(error.contains("invalid preview profile JSON"), "{error}");
        assert!(!target.exists(), "target must not be created on failure");
        assert_eq!(tree(&source), before);
        assert_no_staging_left(root.path());
        assert!(
            crate::welcome::welcome_required(Some(&target), false),
            "failed migration must fall back to the welcome screen"
        );
    }

    #[test]
    fn already_migrated_or_populated_target_is_left_untouched() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("kingfisher-chess-preview");
        let target = root.path().join("stable-profile");
        fixture_source(&source);
        migrate_preview_profile_if_needed(&target, &source).unwrap();
        let target_before = tree(&target);
        let source_before = tree(&source);

        let outcome = migrate_preview_profile_if_needed(&target, &source).unwrap();
        assert_eq!(outcome, ProfileMigrationOutcome::AlreadyInitialized);
        assert_eq!(tree(&target), target_before);
        assert_eq!(tree(&source), source_before);
        assert_no_staging_left(root.path());

        // A pre-existing populated stable profile (even without our marker)
        // is never overwritten.
        let other_target = root.path().join("custom-stable");
        write_json(&other_target.join("preferences.json"), "{\"user\":true}\n");
        let outcome = migrate_preview_profile_if_needed(&other_target, &source).unwrap();
        assert_eq!(outcome, ProfileMigrationOutcome::AlreadyInitialized);
        assert_eq!(
            fs::read_to_string(other_target.join("preferences.json")).unwrap(),
            "{\"user\":true}\n"
        );
    }

    #[test]
    fn verifies_staged_copy_and_rejects_mismatch() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("kingfisher-chess-preview");
        let target = root.path().join("stable-profile");
        fixture_source(&source);
        fs::create_dir_all(&target).unwrap();
        let before = tree(&source);
        let mut calls = 0usize;
        let result = migrate_preview_profile_with(&target, &source, |from, to| {
            calls += 1;
            if calls == 1 {
                fs::write(to, b"{}").map_err(|error| error.to_string())
            } else {
                copy_regular_file(from, to)
            }
        });
        let error = result.unwrap_err();
        assert!(error.contains("verification failed"), "{error}");
        assert!(target.is_dir());
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        assert_eq!(tree(&source), before);
        assert_no_staging_left(root.path());
    }

    #[test]
    fn existing_empty_stable_profile_is_migrated() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("kingfisher-chess-preview");
        let target = root.path().join("stable-profile");
        fixture_source(&source);
        fs::create_dir_all(&target).unwrap();
        let outcome = migrate_preview_profile_if_needed(&target, &source).unwrap();
        assert_eq!(outcome, ProfileMigrationOutcome::Migrated { files: 10 });
        assert!(target.join("preferences.json").is_file());
        assert!(target.join(MIGRATION_MARKER_FILE).is_file());
        assert_no_staging_left(root.path());
    }

    #[test]
    fn both_empty_or_missing_profiles_are_a_noop() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("kingfisher-chess-preview");
        let target = root.path().join("stable-profile");
        assert_eq!(
            migrate_preview_profile_if_needed(&target, &source).unwrap(),
            ProfileMigrationOutcome::NoSource
        );
        assert!(!target.exists());

        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&target).unwrap();
        assert_eq!(
            migrate_preview_profile_if_needed(&target, &source).unwrap(),
            ProfileMigrationOutcome::NoSource
        );
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        assert!(fs::read_dir(&source).unwrap().next().is_none());
        assert!(!target.join(MIGRATION_MARKER_FILE).exists());
        assert_no_staging_left(root.path());
    }
}

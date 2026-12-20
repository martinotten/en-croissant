//! PGN file browser storage helpers.
//!
//! Mirrors the Tauri app's Files page: a document directory (customised via
//! `directories.json`), recursive `.pgn` scanning, optional `.info` metadata
//! sidecars (`{"type":"game|repertoire|tournament|puzzle|other","tags":[]}`),
//! and no-clobber create/rename/duplicate/delete operations.

use crate::collection::Collection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub(crate) const DIRECTORIES_FILE: &str = "directories.json";
pub(crate) const DOCUMENT_DIR_KEY: &str = "document-dir";
const DEFAULT_PGN: &str = "[Event \"?\"]\n[Site \"?\"]\n[Date \"????.??.??\"]\n[Round \"?\"]\n[White \"?\"]\n[Black \"?\"]\n[Result \"*\"]\n\n*";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub(crate) enum FileType {
    Game,
    Repertoire,
    Tournament,
    Puzzle,
    #[default]
    Other,
}

impl FileType {
    pub(crate) const ALL: [Self; 5] = [
        Self::Game,
        Self::Repertoire,
        Self::Tournament,
        Self::Puzzle,
        Self::Other,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Game => "game",
            Self::Repertoire => "repertoire",
            Self::Tournament => "tournament",
            Self::Puzzle => "puzzle",
            Self::Other => "other",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Game => "Game",
            Self::Repertoire => "Repertoire",
            Self::Tournament => "Tournament",
            Self::Puzzle => "Puzzle",
            Self::Other => "Other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileInfoMetadata {
    #[serde(rename = "type")]
    pub kind: FileType,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl Default for FileInfoMetadata {
    fn default() -> Self {
        Self {
            kind: FileType::Other,
            tags: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    Directory {
        name: String,
        path: PathBuf,
        children: Vec<Entry>,
    },
    File {
        name: String,
        path: PathBuf,
        num_games: usize,
        metadata: FileInfoMetadata,
        last_modified: u64,
    },
}

impl Entry {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Directory { name, .. } | Self::File { name, .. } => name,
        }
    }

    pub(crate) fn path(&self) -> &Path {
        match self {
            Self::Directory { path, .. } | Self::File { path, .. } => path,
        }
    }

    pub(crate) fn is_directory(&self) -> bool {
        matches!(self, Self::Directory { .. })
    }

    #[cfg(test)]
    pub(crate) fn children(&self) -> &[Entry] {
        match self {
            Self::Directory { children, .. } => children,
            Self::File { .. } => &[],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FileError {
    EmptyName,
    InvalidName,
    AlreadyExists,
    NotFound,
    NotRegularFile,
    Io(String),
}

impl FileError {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::EmptyName => crate::i18n::text("Name is required").to_string(),
            Self::InvalidName => crate::i18n::text("Invalid file name").to_string(),
            Self::AlreadyExists => crate::i18n::text("File already exists").to_string(),
            Self::NotFound => crate::i18n::text("File not found").to_string(),
            Self::NotRegularFile => crate::i18n::text("Not a regular file").to_string(),
            Self::Io(error) => error.clone(),
        }
    }
}

impl std::fmt::Display for FileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message())
    }
}

impl std::error::Error for FileError {}

fn io_error(error: std::io::Error) -> FileError {
    match error.kind() {
        std::io::ErrorKind::AlreadyExists => FileError::AlreadyExists,
        std::io::ErrorKind::NotFound => FileError::NotFound,
        _ => FileError::Io(error.to_string()),
    }
}

/// Default documents directory, mirroring Tauri's `documentDir()/EnCroissant`
/// with a fallback to `$HOME/EnCroissant`.
pub(crate) fn default_document_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    match home {
        Some(home) => {
            let documents = home.join("Documents");
            let base = if documents.is_dir() { documents } else { home };
            base.join("EnCroissant")
        }
        None => PathBuf::from("EnCroissant"),
    }
}

pub(crate) fn read_directories(profile_dir: Option<&Path>) -> BTreeMap<String, PathBuf> {
    let Some(dir) = profile_dir else {
        return BTreeMap::new();
    };
    let path = dir.join(DIRECTORIES_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default()
        }
        _ => BTreeMap::new(),
    }
}

pub(crate) fn document_dir(profile_dir: Option<&Path>) -> PathBuf {
    let directories = read_directories(profile_dir);
    directories
        .get(DOCUMENT_DIR_KEY)
        .filter(|path| !path.as_os_str().is_empty())
        .cloned()
        .unwrap_or_else(default_document_dir)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), FileError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(io_error)?;
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.file_type().is_file())
    {
        return Err(FileError::NotRegularFile);
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-files-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(io_error)?;
    temporary
        .write_all(bytes)
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(io_error)?;
    temporary
        .persist(path)
        .map_err(|error| FileError::Io(error.error.to_string()))?;
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// Persists the custom document directory in `<profile>/directories.json`
/// using the same key migration imports (`document-dir`).
pub(crate) fn set_document_dir(profile_dir: &Path, path: &Path) -> Result<(), FileError> {
    let mut directories = read_directories(Some(profile_dir));
    directories.insert(DOCUMENT_DIR_KEY.to_string(), path.to_path_buf());
    let mut bytes = serde_json::to_vec_pretty(&directories)
        .map_err(|error| FileError::Io(error.to_string()))?;
    bytes.push(b'\n');
    atomic_write(&profile_dir.join(DIRECTORIES_FILE), &bytes)
}

fn info_path(pgn_path: &Path) -> PathBuf {
    pgn_path.with_extension("info")
}

fn read_metadata(pgn_path: &Path) -> FileInfoMetadata {
    fs::read(info_path(pgn_path))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn metadata_bytes(metadata: &FileInfoMetadata) -> Result<Vec<u8>, FileError> {
    serde_json::to_vec(metadata).map_err(|error| FileError::Io(error.to_string()))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), FileError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_error)?;
    file.write_all(bytes).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    Ok(())
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn validate_name(name: &str) -> Result<String, FileError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(FileError::EmptyName);
    }
    if trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(FileError::InvalidName);
    }
    Ok(trimmed.to_owned())
}

fn pgn_stem(name: &str) -> Result<String, FileError> {
    let trimmed = validate_name(name)?;
    let stem = trimmed
        .strip_suffix(".pgn")
        .or_else(|| trimmed.strip_suffix(".PGN"))
        .unwrap_or(&trimmed)
        .trim();
    if stem.is_empty() {
        return Err(FileError::EmptyName);
    }
    validate_name(stem)
}

fn count_games(path: &Path) -> usize {
    Collection::open(path.to_path_buf())
        .map(|collection| collection.len())
        .unwrap_or(0)
}

fn modified_secs(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn load_dir(dir: &Path) -> Result<Vec<Entry>, FileError> {
    let mut entries = Vec::new();
    for item in fs::read_dir(dir).map_err(io_error)? {
        let item = item.map_err(io_error)?;
        let path = item.path();
        let file_type = item.file_type().map_err(io_error)?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = item.file_name().to_string_lossy().into_owned();
            let children = load_dir(&path)?;
            entries.push(Entry::Directory {
                name,
                path,
                children,
            });
        } else if file_type.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("pgn"))
        {
            let name = path
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_default();
            let metadata = read_metadata(&path);
            let last_modified = fs::metadata(&path)
                .map(|metadata| modified_secs(&metadata))
                .unwrap_or(0);
            entries.push(Entry::File {
                name,
                path: path.clone(),
                num_games: count_games(&path),
                metadata,
                last_modified,
            });
        }
    }
    sort_entries(&mut entries);
    Ok(entries)
}

fn sort_entries(entries: &mut [Entry]) {
    for entry in entries.iter_mut() {
        if let Entry::Directory { children, .. } = entry {
            sort_entries(children);
        }
    }
    entries.sort_by(|left, right| {
        let left_dir = left.is_directory();
        let right_dir = right.is_directory();
        right_dir
            .cmp(&left_dir)
            .then_with(|| left.name().to_lowercase().cmp(&right.name().to_lowercase()))
            .then_with(|| left.name().cmp(right.name()))
    });
}

/// Recursively scans `root`, creating it when missing.
pub(crate) fn load_entries(root: &Path) -> Result<Vec<Entry>, FileError> {
    match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(FileError::NotRegularFile);
        }
        Ok(metadata) if !metadata.file_type().is_dir() => {
            return Err(FileError::NotRegularFile);
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root).map_err(io_error)?;
        }
        Err(error) => return Err(io_error(error)),
    }
    load_dir(root)
}

fn filter_entries_inner(entries: &[Entry], query: &str, filter: Option<FileType>) -> Vec<Entry> {
    entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::File {
                name,
                path,
                num_games,
                metadata,
                last_modified,
            } => {
                let matches_query = query.is_empty() || name.to_lowercase().contains(query);
                let matches_type = filter.is_none_or(|kind| kind == metadata.kind);
                (matches_query && matches_type).then(|| Entry::File {
                    name: name.clone(),
                    path: path.clone(),
                    num_games: *num_games,
                    metadata: metadata.clone(),
                    last_modified: *last_modified,
                })
            }
            Entry::Directory {
                name,
                path,
                children,
            } => {
                if query.is_empty() && filter.is_none() {
                    return Some(Entry::Directory {
                        name: name.clone(),
                        path: path.clone(),
                        children: children.clone(),
                    });
                }
                let filtered = filter_entries_inner(children, query, filter);
                (!filtered.is_empty()).then(|| Entry::Directory {
                    name: name.clone(),
                    path: path.clone(),
                    children: filtered,
                })
            }
        })
        .collect()
}

/// Filters by case-insensitive name search and/or file type, pruning empty
/// directories only while a filter/search is active (matching DirectoryTree).
pub(crate) fn filter_entries(
    entries: &[Entry],
    search: &str,
    filter: Option<FileType>,
) -> Vec<Entry> {
    let query = search.trim().to_lowercase();
    let mut filtered = filter_entries_inner(entries, &query, filter);
    if query.is_empty() && filter.is_none() {
        sort_entries(&mut filtered);
    }
    filtered
}

/// Flattens the tree for keyboard navigation and rendering.
pub(crate) fn flatten_entries(
    entries: &[Entry],
    expanded: &BTreeSet<PathBuf>,
    expand_all: bool,
) -> Vec<(usize, Entry)> {
    fn push(
        rows: &mut Vec<(usize, Entry)>,
        entries: &[Entry],
        depth: usize,
        expanded: &BTreeSet<PathBuf>,
        expand_all: bool,
    ) {
        for entry in entries {
            rows.push((depth, entry.clone()));
            if let Entry::Directory { path, children, .. } = entry
                && (expand_all || expanded.contains(path))
            {
                push(rows, children, depth + 1, expanded, expand_all);
            }
        }
    }
    let mut rows = Vec::new();
    push(&mut rows, entries, 0, expanded, expand_all);
    rows
}

/// Creates `<dir>/<filename>.pgn` plus its `.info` sidecar without ever
/// overwriting an existing file or symlink.
pub(crate) fn create_file(
    dir: &Path,
    filename: &str,
    kind: FileType,
    pgn: Option<&str>,
) -> Result<PathBuf, FileError> {
    let stem = pgn_stem(filename)?;
    fs::create_dir_all(dir).map_err(io_error)?;
    let path = dir.join(format!("{stem}.pgn"));
    let info = dir.join(format!("{stem}.info"));
    if exists(&path) || exists(&info) {
        return Err(FileError::AlreadyExists);
    }
    let contents = pgn
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or(DEFAULT_PGN);
    write_new(&path, contents.as_bytes())?;
    let metadata = FileInfoMetadata {
        kind,
        tags: Vec::new(),
    };
    let bytes = metadata_bytes(&metadata)?;
    if let Err(error) = write_new(&info, &bytes) {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(path)
}

pub(crate) fn create_directory(base: &Path, name: &str) -> Result<PathBuf, FileError> {
    let name = validate_name(name)?;
    fs::create_dir_all(base).map_err(io_error)?;
    let path = base.join(name);
    if exists(&path) {
        return Err(FileError::AlreadyExists);
    }
    fs::create_dir(&path).map_err(io_error)?;
    Ok(path)
}

fn rename_no_clobber(from: &Path, to: &Path) -> Result<(), FileError> {
    if exists(to) {
        return Err(FileError::AlreadyExists);
    }
    match fs::hard_link(from, to) {
        Ok(()) => {
            if let Err(error) = fs::remove_file(from) {
                let _ = fs::remove_file(to);
                return Err(io_error(error));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(FileError::AlreadyExists)
        }
        Err(_) => {
            if exists(to) {
                return Err(FileError::AlreadyExists);
            }
            fs::rename(from, to).map_err(io_error)
        }
    }
}

/// Renames a PGN and updates/creates its `.info` metadata sidecar.
/// Existing `.pgn` or `.info` targets are refused rather than replaced.
pub(crate) fn edit_file(path: &Path, new_name: &str, kind: FileType) -> Result<PathBuf, FileError> {
    let metadata = fs::symlink_metadata(path).map_err(io_error)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(FileError::NotRegularFile);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = pgn_stem(new_name)?;
    let new_path = parent.join(format!("{stem}.pgn"));
    let old_info = info_path(path);
    let new_info = info_path(&new_path);
    let info_metadata = FileInfoMetadata {
        kind,
        tags: Vec::new(),
    };
    let bytes = metadata_bytes(&info_metadata)?;
    if new_path == path {
        if let Ok(info) = fs::symlink_metadata(&old_info)
            && (info.file_type().is_symlink() || !info.file_type().is_file())
        {
            return Err(FileError::NotRegularFile);
        }
        atomic_write(&old_info, &bytes)?;
        return Ok(new_path);
    }
    if exists(&new_path) || exists(&new_info) {
        return Err(FileError::AlreadyExists);
    }
    let old_info_metadata = fs::symlink_metadata(&old_info).ok();
    if let Some(info) = &old_info_metadata
        && (info.file_type().is_symlink() || !info.file_type().is_file())
    {
        return Err(FileError::NotRegularFile);
    }
    write_new(&new_info, &bytes)?;
    if let Err(error) = rename_no_clobber(path, &new_path) {
        let _ = fs::remove_file(&new_info);
        return Err(error);
    }
    if old_info_metadata.is_some() {
        let _ = fs::remove_file(&old_info);
    }
    Ok(new_path)
}

/// Duplicates a file to the first free `<name> copy[ N].pgn` name.
pub(crate) fn duplicate_file(path: &Path) -> Result<PathBuf, FileError> {
    let metadata = fs::symlink_metadata(path).map_err(io_error)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(FileError::NotRegularFile);
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "game".to_string());
    let pgn = fs::read(path).map_err(io_error)?;
    let old_info = info_path(path);
    let info_bytes = match fs::symlink_metadata(&old_info) {
        Ok(info) if info.file_type().is_file() && !info.file_type().is_symlink() => {
            Some(fs::read(&old_info).map_err(io_error)?)
        }
        _ => None,
    };
    for attempt in 1..1000 {
        let candidate = if attempt == 1 {
            format!("{stem} copy")
        } else {
            format!("{stem} copy {attempt}")
        };
        let new_path = parent.join(format!("{candidate}.pgn"));
        let new_info = parent.join(format!("{candidate}.info"));
        if exists(&new_path) || exists(&new_info) {
            continue;
        }
        match write_new(&new_path, &pgn) {
            Ok(()) => {}
            Err(FileError::AlreadyExists) => continue,
            Err(error) => return Err(error),
        }
        if let Some(bytes) = &info_bytes {
            match write_new(&new_info, bytes) {
                Ok(()) => {}
                Err(FileError::AlreadyExists) => {
                    let _ = fs::remove_file(&new_path);
                    continue;
                }
                Err(error) => {
                    let _ = fs::remove_file(&new_path);
                    return Err(error);
                }
            }
        }
        return Ok(new_path);
    }
    Err(FileError::AlreadyExists)
}

/// Permanently deletes a file with its `.info` sidecar, or a directory tree.
pub(crate) fn delete_entry(entry: &Entry) -> Result<(), FileError> {
    match entry {
        Entry::Directory { path, .. } => {
            let metadata = fs::symlink_metadata(path).map_err(io_error)?;
            if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
                return Err(FileError::NotRegularFile);
            }
            fs::remove_dir_all(path).map_err(io_error)
        }
        Entry::File { path, .. } => {
            let metadata = fs::symlink_metadata(path).map_err(io_error)?;
            if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                return Err(FileError::NotRegularFile);
            }
            fs::remove_file(path).map_err(io_error)?;
            let info = info_path(path);
            if let Ok(metadata) = fs::symlink_metadata(&info)
                && metadata.file_type().is_file()
                && !metadata.file_type().is_symlink()
            {
                let _ = fs::remove_file(info);
            }
            Ok(())
        }
    }
}

pub(crate) fn game_labels(path: &Path) -> Vec<String> {
    Collection::open(path.to_path_buf())
        .map(|collection| {
            (0..collection.len())
                .map(|index| collection.label(index))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn game_preview(path: &Path, game: usize) -> Option<String> {
    let collection = Collection::open(path.to_path_buf()).ok()?;
    if game >= collection.len() {
        return None;
    }
    let tree = collection.parse(game).ok()?;
    let tokens = crate::pages::board::inline_moves_with(&tree, false);
    Some(
        tokens
            .into_iter()
            .map(|token| token.text)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn create_never_overwrites_existing_pgn_or_info() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(&root.join("game.pgn"), "original");
        let error = create_file(root, "game", FileType::Game, Some("new")).unwrap_err();
        assert_eq!(error, FileError::AlreadyExists);
        assert_eq!(
            fs::read_to_string(root.join("game.pgn")).unwrap(),
            "original"
        );

        // A stray sidecar also blocks create so metadata is never clobbered.
        write(
            &root.join("other.info"),
            "{\"type\":\"puzzle\",\"tags\":[]}",
        );
        let error = create_file(root, "other", FileType::Game, None).unwrap_err();
        assert_eq!(error, FileError::AlreadyExists);
        assert!(!root.join("other.pgn").exists());

        let created = create_file(root, "fresh", FileType::Repertoire, Some("1. e4 *")).unwrap();
        assert_eq!(created, root.join("fresh.pgn"));
        assert_eq!(fs::read_to_string(&created).unwrap(), "1. e4 *");
        let info: FileInfoMetadata =
            serde_json::from_slice(&fs::read(root.join("fresh.info")).unwrap()).unwrap();
        assert_eq!(info.kind, FileType::Repertoire);
        assert!(info.tags.is_empty());
        // Second create with the same name is refused.
        assert_eq!(
            create_file(root, "fresh", FileType::Game, None).unwrap_err(),
            FileError::AlreadyExists
        );
        // Default PGN parses as a game.
        let blank = create_file(root, "blank", FileType::Game, None).unwrap();
        assert_eq!(count_games(&blank), 1);
    }

    #[test]
    fn rename_refuses_collision_and_updates_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let first = create_file(root, "first", FileType::Game, Some("1. e4 *")).unwrap();
        let second = create_file(root, "second", FileType::Puzzle, Some("1. d4 *")).unwrap();
        let error = edit_file(&first, "second", FileType::Tournament).unwrap_err();
        assert_eq!(error, FileError::AlreadyExists);
        assert_eq!(fs::read_to_string(&first).unwrap(), "1. e4 *");
        let first_info: FileInfoMetadata =
            serde_json::from_slice(&fs::read(root.join("first.info")).unwrap()).unwrap();
        assert_eq!(first_info.kind, FileType::Game);

        let renamed = edit_file(&first, "renamed", FileType::Repertoire).unwrap();
        assert_eq!(renamed, root.join("renamed.pgn"));
        assert!(!first.exists());
        assert!(!root.join("first.info").exists());
        let info: FileInfoMetadata =
            serde_json::from_slice(&fs::read(root.join("renamed.info")).unwrap()).unwrap();
        assert_eq!(info.kind, FileType::Repertoire);
        assert!(second.exists());
    }

    #[test]
    fn edit_only_type_keeps_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = create_file(dir.path(), "game", FileType::Game, Some("1. e4 *")).unwrap();
        let same = edit_file(&path, "game", FileType::Tournament).unwrap();
        assert_eq!(same, path);
        let info: FileInfoMetadata =
            serde_json::from_slice(&fs::read(dir.path().join("game.info")).unwrap()).unwrap();
        assert_eq!(info.kind, FileType::Tournament);
    }

    #[test]
    fn duplicate_picks_unique_names_and_copies_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let path = create_file(dir.path(), "study", FileType::Repertoire, Some("1. e4 *")).unwrap();
        let first = duplicate_file(&path).unwrap();
        assert_eq!(first, dir.path().join("study copy.pgn"));
        let second = duplicate_file(&path).unwrap();
        assert_eq!(second, dir.path().join("study copy 2.pgn"));
        assert_eq!(fs::read_to_string(&first).unwrap(), "1. e4 *");
        // Existing copy name is skipped, never overwritten.
        write(&dir.path().join("study copy 3.pgn"), "keep");
        let third = duplicate_file(&path).unwrap();
        assert_eq!(third, dir.path().join("study copy 4.pgn"));
        assert_eq!(
            fs::read_to_string(dir.path().join("study copy 3.pgn")).unwrap(),
            "keep"
        );
        let info: FileInfoMetadata =
            serde_json::from_slice(&fs::read(dir.path().join("study copy.info")).unwrap()).unwrap();
        assert_eq!(info.kind, FileType::Repertoire);
    }

    #[test]
    fn delete_removes_pgn_and_info_recursively() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("docs");
        let path = create_file(&root, "game", FileType::Game, Some("1. e4 *")).unwrap();
        let entries = load_entries(&root).unwrap();
        assert_eq!(entries.len(), 1);
        delete_entry(&entries[0]).unwrap();
        assert!(!path.exists());
        assert!(!root.join("game.info").exists());

        let folder = create_directory(&root, "openings").unwrap();
        create_file(&folder, "child", FileType::Repertoire, None).unwrap();
        let entries = load_entries(&root).unwrap();
        assert!(matches!(&entries[0], Entry::Directory { .. }));
        delete_entry(&entries[0]).unwrap();
        assert!(!folder.exists());
    }

    #[test]
    fn scan_sorts_filters_and_searches() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        create_file(root, "zeta", FileType::Game, Some("1. e4 *")).unwrap();
        create_file(root, "alpha", FileType::Repertoire, Some("1. d4 *")).unwrap();
        create_file(root, "beta", FileType::Puzzle, Some("1. c4 *")).unwrap();
        let openings = create_directory(root, "openings").unwrap();
        create_file(&openings, "nested", FileType::Tournament, Some("1. Nf3 *")).unwrap();
        let entries = load_entries(root).unwrap();
        let names: Vec<&str> = entries.iter().map(Entry::name).collect();
        assert_eq!(names, ["openings", "alpha", "beta", "zeta"]);
        assert_eq!(entries[0].children()[0].name(), "nested");
        let file = entries
            .iter()
            .find(|entry| entry.name() == "alpha")
            .unwrap();
        let Entry::File {
            num_games,
            metadata,
            ..
        } = file
        else {
            panic!("expected file");
        };
        assert_eq!(*num_games, 1);
        assert_eq!(metadata.kind, FileType::Repertoire);

        let repertoire = filter_entries(&entries, "", Some(FileType::Repertoire));
        assert_eq!(repertoire.len(), 1);
        assert_eq!(repertoire[0].name(), "alpha");
        let nested = filter_entries(&entries, "nested", None);
        assert_eq!(nested.len(), 1);
        assert_eq!(nested[0].name(), "openings");
        assert_eq!(nested[0].children().len(), 1);
        let none = filter_entries(&entries, "missing", None);
        assert!(none.is_empty());

        let rows = flatten_entries(&entries, &BTreeSet::new(), false);
        assert_eq!(rows.len(), 4);
        let rows = flatten_entries(&entries, &BTreeSet::from([openings]), false);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[1].0, 1);
    }

    #[test]
    fn document_directory_reads_and_persists_directories_json() {
        let dir = tempfile::tempdir().unwrap();
        let custom = dir.path().join("games");
        fs::create_dir_all(&custom).unwrap();
        write(
            &dir.path().join(DIRECTORIES_FILE),
            &serde_json::json!({"document-dir": custom, "other": "/tmp/x"}).to_string(),
        );
        assert_eq!(document_dir(Some(dir.path())), custom);
        let new_dir = dir.path().join("other-games");
        set_document_dir(dir.path(), &new_dir).unwrap();
        assert_eq!(document_dir(Some(dir.path())), new_dir);
        let raw: BTreeMap<String, PathBuf> =
            serde_json::from_slice(&fs::read(dir.path().join(DIRECTORIES_FILE)).unwrap()).unwrap();
        assert_eq!(raw.get("other"), Some(&PathBuf::from("/tmp/x")));
        assert_eq!(raw.get("document-dir"), Some(&new_dir));
    }

    #[test]
    fn invalid_names_and_missing_metadata_default_to_other() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("plain.pgn"), "1. e4 *");
        let entries = load_entries(dir.path()).unwrap();
        let Entry::File { metadata, .. } = &entries[0] else {
            panic!("expected file");
        };
        assert_eq!(metadata.kind, FileType::Other);
        assert_eq!(
            create_file(dir.path(), "", FileType::Game, None).unwrap_err(),
            FileError::EmptyName
        );
        assert_eq!(
            create_file(dir.path(), "../escape", FileType::Game, None).unwrap_err(),
            FileError::InvalidName
        );
        assert_eq!(
            create_directory(dir.path(), "a/b").unwrap_err(),
            FileError::InvalidName
        );
    }
}

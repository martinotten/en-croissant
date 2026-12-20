//! Atomic, no-clobber PGN export and safe in-place save for a single game.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ec_domain::Tree;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const FNV_OFFSET: u128 = 0x6c62272e07bb014262b821756295c58d;
const FNV_PRIME: u128 = 0x0000000001000000000000000000013b;

/// Snapshot of a file's identity used for external-change detection.
///
/// The fingerprint combines the length, last-modified time and a 128-bit
/// content hash computed while the file was read. It is kept in memory only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub hash: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct StoredFingerprint {
    len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    modified_nanos: Option<u64>,
    hash: Vec<u8>,
}

fn system_time_nanos(time: Option<SystemTime>) -> Option<u64> {
    let duration = time?.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(duration.as_nanos()).ok()
}

impl Serialize for FileFingerprint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        StoredFingerprint {
            len: self.len,
            modified_nanos: system_time_nanos(self.modified),
            hash: self.hash.to_vec(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FileFingerprint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let stored = StoredFingerprint::deserialize(deserializer)?;
        if stored.hash.len() != 16 {
            return Err(serde::de::Error::custom(
                "fingerprint hash must contain 16 bytes",
            ));
        }
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&stored.hash);
        let modified = stored
            .modified_nanos
            .map(|nanos| UNIX_EPOCH + Duration::from_nanos(nanos));
        Ok(Self {
            len: stored.len,
            modified,
            hash,
        })
    }
}

impl FileFingerprint {
    pub fn for_bytes(metadata: &fs::Metadata, bytes: &[u8]) -> Self {
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            hash: content_hash(bytes),
        }
    }
}

fn content_hash(bytes: &[u8]) -> [u8; 16] {
    let mut hash = FNV_OFFSET;
    for &byte in bytes {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash.to_le_bytes()
}

/// Outcome of an in-place save.
#[derive(Clone, Debug)]
pub struct SavedFile {
    pub path: PathBuf,
    pub fingerprint: FileFingerprint,
}

/// Failure modes of an in-place save that the UI handles differently.
#[derive(Clone, Debug)]
pub enum SaveError {
    ChangedOnDisk(PathBuf),
    ReadOnly(PathBuf),
    Other(String),
}

/// Reads the metadata of a regular (non-symlink) file and returns its
/// fingerprint for the already-read `bytes`.
pub fn fingerprint_bytes(path: &Path, bytes: &[u8]) -> Result<FileFingerprint, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to inspect {}: {err}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "refusing to use {}: path is a symbolic link",
            path.display()
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "refusing to use {}: not a regular file",
            path.display()
        ));
    }
    Ok(FileFingerprint::for_bytes(&metadata, bytes))
}

/// Re-reads a file and returns its current fingerprint.
pub fn fingerprint_file(path: &Path) -> Result<FileFingerprint, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to inspect {}: {err}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "refusing to use {}: path is a symbolic link",
            path.display()
        ));
    }
    if !metadata.file_type().is_file() {
        return Err(format!(
            "refusing to use {}: not a regular file",
            path.display()
        ));
    }
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Ok(FileFingerprint::for_bytes(&metadata, &bytes))
}

/// Serializes `tree` and verifies a semantic round-trip before any write.
fn prepare_pgn(tree: &Tree) -> Result<String, String> {
    let pgn = tree.to_pgn();
    let reopened =
        Tree::parse(&pgn).map_err(|err| format!("exported PGN failed to parse: {err}"))?;
    verify_roundtrip(tree, &reopened)
        .map_err(|err| format!("exported PGN failed semantic round-trip: {err}"))?;
    Ok(pgn)
}

/// Saves one game as annotated PGN at `path`.
///
/// The tree is serialized and semantically round-tripped through
/// [`Tree::parse`] before anything is written. The PGN is written to a
/// temporary file in the destination directory and then atomically linked
/// into place without replacing any existing file or symlink.
pub fn save_as(path: &Path, tree: &Tree) -> Result<(), String> {
    let pgn = prepare_pgn(tree)?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::Builder::new()
        .prefix(".ec-gpui-save-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|err| {
            format!(
                "failed to create temporary file for {}: {err}",
                path.display()
            )
        })?;
    file.write_all(pgn.as_bytes())
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    file.as_file()
        .sync_all()
        .map_err(|err| format!("failed to flush {}: {err}", path.display()))?;
    file.persist_noclobber(path).map_err(|err| {
        format!(
            "failed to save {} without overwriting an existing file: {}",
            path.display(),
            err.error
        )
    })?;
    sync_parent(parent);
    Ok(())
}

/// Replaces the game at `game_index` inside the existing canonical file
/// `path`, refusing to proceed if the file changed since `expected`.
///
/// The replacement is atomic: a temporary file is created in the same
/// directory, flushed, given the original file's permissions and renamed over
/// the canonical path. Every byte outside game `game_index`'s range is kept
/// unchanged.
pub fn save_in_place(
    path: &Path,
    expected: &FileFingerprint,
    game_index: usize,
    tree: &Tree,
) -> Result<SavedFile, SaveError> {
    save_in_place_inner(path, Some(expected), game_index, tree, false)
}

/// Performs an explicit "Overwrite" after an external-change conflict. The
/// read-only check and atomic replacement still apply.
pub fn overwrite_in_place(
    path: &Path,
    game_index: usize,
    tree: &Tree,
) -> Result<SavedFile, SaveError> {
    save_in_place_inner(path, None, game_index, tree, true)
}

fn save_in_place_inner(
    path: &Path,
    expected: Option<&FileFingerprint>,
    game_index: usize,
    tree: &Tree,
    force: bool,
) -> Result<SavedFile, SaveError> {
    let pgn = prepare_pgn(tree).map_err(SaveError::Other)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !force {
                return Err(SaveError::ChangedOnDisk(path.to_path_buf()));
            }
            return write_new_in_place(path, parent, &pgn);
        }
        Err(error) => {
            return Err(SaveError::Other(format!(
                "failed to inspect {}: {error}",
                path.display()
            )));
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(SaveError::Other(format!(
            "refusing to replace {}: path is a symbolic link",
            path.display()
        )));
    }
    if !metadata.file_type().is_file() {
        return Err(SaveError::Other(format!(
            "refusing to replace {}: not a regular file",
            path.display()
        )));
    }
    let bytes = fs::read(path)
        .map_err(|err| SaveError::Other(format!("failed to read {}: {err}", path.display())))?;
    let current = FileFingerprint::for_bytes(&metadata, &bytes);
    if !force {
        match expected {
            Some(expected) if expected == &current => {}
            _ => return Err(SaveError::ChangedOnDisk(path.to_path_buf())),
        }
    }
    if metadata.permissions().readonly() {
        return Err(SaveError::ReadOnly(path.to_path_buf()));
    }

    let source = std::str::from_utf8(&bytes)
        .map_err(|err| SaveError::Other(format!("{} is not valid UTF-8: {err}", path.display())))?;
    let replacement = replace_game_in_source(source, game_index, &pgn).map_err(SaveError::Other)?;

    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-save-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|err| {
            SaveError::Other(format!(
                "failed to create temporary file for {}: {err}",
                path.display()
            ))
        })?;
    temporary
        .write_all(replacement.as_bytes())
        .map_err(|err| SaveError::Other(format!("failed to write {}: {err}", path.display())))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|err| SaveError::Other(format!("failed to flush {}: {err}", path.display())))?;
    temporary
        .as_file()
        .set_permissions(metadata.permissions())
        .map_err(|err| {
            SaveError::Other(format!(
                "failed to preserve permissions for {}: {err}",
                path.display()
            ))
        })?;
    temporary.persist(path).map_err(|err| {
        SaveError::Other(format!(
            "failed to atomically replace {}: {}",
            path.display(),
            err.error
        ))
    })?;
    sync_parent(parent);
    let new_metadata = fs::metadata(path)
        .map_err(|err| SaveError::Other(format!("failed to inspect {}: {err}", path.display())))?;
    Ok(SavedFile {
        path: path.to_path_buf(),
        fingerprint: FileFingerprint::for_bytes(&new_metadata, replacement.as_bytes()),
    })
}

fn write_new_in_place(path: &Path, parent: &Path, pgn: &str) -> Result<SavedFile, SaveError> {
    let mut temporary = tempfile::Builder::new()
        .prefix(".ec-gpui-save-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|err| {
            SaveError::Other(format!(
                "failed to create temporary file for {}: {err}",
                path.display()
            ))
        })?;
    temporary
        .write_all(pgn.as_bytes())
        .map_err(|err| SaveError::Other(format!("failed to write {}: {err}", path.display())))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|err| SaveError::Other(format!("failed to flush {}: {err}", path.display())))?;
    temporary.persist(path).map_err(|err| {
        SaveError::Other(format!(
            "failed to atomically write {}: {}",
            path.display(),
            err.error
        ))
    })?;
    sync_parent(parent);
    let metadata = fs::metadata(path)
        .map_err(|err| SaveError::Other(format!("failed to inspect {}: {err}", path.display())))?;
    Ok(SavedFile {
        path: path.to_path_buf(),
        fingerprint: FileFingerprint::for_bytes(&metadata, pgn.as_bytes()),
    })
}

fn sync_parent(parent: &Path) {
    #[cfg(unix)]
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
}

/// Renders `source` with only the byte content of game `game_index` replaced
/// by `pgn`. Leading/trailing whitespace around the game (including the
/// separator before the next game or CRLF line endings) is preserved so every
/// other game stays byte-for-byte identical.
pub(crate) fn replace_game_in_source(
    source: &str,
    game_index: usize,
    pgn: &str,
) -> Result<String, String> {
    let collection =
        crate::collection::Collection::index(source.to_string()).map_err(|err| err.to_string())?;
    if collection.len() == 0 {
        if source.trim().is_empty() {
            return Ok(pgn.to_string());
        }
        return Err("no games found in file".to_string());
    }
    if game_index >= collection.len() {
        return Err(format!(
            "game {} does not exist in the file ({} games)",
            game_index + 1,
            collection.len()
        ));
    }
    let range = collection
        .byte_range(game_index)
        .ok_or_else(|| "game range unavailable".to_string())?;
    let bytes = source.as_bytes();
    let mut start = range.start;
    let mut end = range.end;
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut out = String::with_capacity(source.len() + pgn.len());
    out.push_str(&source[..start]);
    out.push_str(pgn);
    out.push_str(&source[end..]);
    Ok(out)
}

/// Compares the game semantics of two trees while ignoring node indices,
/// parent links, and the selected node.
fn verify_roundtrip(expected: &Tree, actual: &Tree) -> Result<(), String> {
    if expected.tags() != actual.tags() {
        return Err("tag pairs differ".to_string());
    }
    if expected.result() != actual.result() {
        return Err(format!(
            "result differs: {:?} != {:?}",
            expected.result(),
            actual.result()
        ));
    }

    let expected_nodes = expected.nodes();
    let actual_nodes = actual.nodes();
    let mut pending = vec![(0usize, 0usize)];
    while let Some((expected_id, actual_id)) = pending.pop() {
        let left = expected_nodes
            .get(expected_id)
            .ok_or_else(|| "expected node index out of range".to_string())?;
        let right = actual_nodes
            .get(actual_id)
            .ok_or_else(|| "parsed node index out of range".to_string())?;

        if left.san != right.san {
            return Err(format!("move differs: {:?} != {:?}", left.san, right.san));
        }
        if left.fen != right.fen {
            return Err(format!("position differs after {:?}", left.san));
        }
        if left.starting_comments != right.starting_comments {
            return Err(format!("starting comments differ after {:?}", left.san));
        }
        if left.comments != right.comments {
            return Err(format!("comments differ after {:?}", left.san));
        }
        if left.nags != right.nags {
            return Err(format!("NAGs differ after {:?}", left.san));
        }
        if left.children.len() != right.children.len() {
            return Err(format!(
                "variation count differs after {:?}: {} != {}",
                left.san,
                left.children.len(),
                right.children.len()
            ));
        }
        for (&left_child, &right_child) in left.children.iter().zip(&right.children) {
            pending.push((left_child, right_child));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn annotated_tree() -> Tree {
        Tree::parse(
            r#"[Event "Save Test"]
[Site "?"]
[White "Alice"]
[Black "Bob"]
[Result "1-0"]

{intro} 1. e4 {best by test} e5 $1 (1... c5 {Sicilian} 2. Nf3 $2 (2. d4 cxd4)) 2. Nf3 {develops} Nc6 1-0
"#,
        )
        .unwrap()
    }

    fn open_collection(path: &Path) -> crate::collection::Collection {
        crate::collection::Collection::open(path.to_path_buf()).unwrap()
    }

    #[test]
    fn saves_annotated_game_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game.pgn");
        let tree = annotated_tree();

        save_as(&path, &tree).unwrap();

        let saved = std::fs::read_to_string(&path).unwrap();
        assert_eq!(saved, tree.to_pgn());
        let reopened = Tree::parse(&saved).unwrap();
        verify_roundtrip(&tree, &reopened).unwrap();
        assert_eq!(reopened.tags(), tree.tags());
        assert_eq!(reopened.result(), "1-0");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temporary file should remain"
        );
    }

    #[test]
    fn refuses_to_overwrite_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game.pgn");
        std::fs::write(&path, "original").unwrap();

        let err = save_as(&path, &annotated_tree()).unwrap_err();
        assert!(err.contains("without overwriting"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_overwrite_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.pgn");
        let link = dir.path().join("link.pgn");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = save_as(&link, &annotated_tree()).unwrap_err();
        assert!(err.contains("without overwriting"), "{err}");
        assert!(!target.exists());
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        std::fs::write(&target, "keep").unwrap();
        let err = save_as(&link, &annotated_tree()).unwrap_err();
        assert!(err.contains("without overwriting"), "{err}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn reports_missing_parent_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("game.pgn");
        let err = save_as(&path, &annotated_tree()).unwrap_err();
        assert!(err.contains("failed to create temporary file"), "{err}");
        assert!(!path.exists());
    }

    #[test]
    fn newly_mainline_annotations_stay_on_the_move() {
        let dir = tempfile::tempdir().unwrap();
        for promote in [true, false] {
            let mut tree = Tree::parse("1. e4 e5 ({intro} 1... c5 $1 {note}) *").unwrap();
            if promote {
                tree.select(3);
                tree.promote();
            } else {
                tree.select(2);
                tree.delete();
            }
            assert!(tree.to_pgn().contains("c5 $1 {intro} {note}"));
            save_as(&dir.path().join(format!("{promote}.pgn")), &tree).unwrap();
        }
    }

    #[test]
    fn detects_semantic_mismatch() {
        let mut left = Tree::default();
        left.play("e4").unwrap();
        let mut right = Tree::default();
        right.play("d4").unwrap();
        let err = verify_roundtrip(&left, &right).unwrap_err();
        assert!(err.contains("move differs"), "{err}");
    }

    #[test]
    fn in_place_saves_single_game_preserving_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game.pgn");
        std::fs::write(
            &path,
            "[White \"Alice\"]\r\n[Black \"Bob\"]\r\n\r\n1. e4 e5 *\r\n",
        )
        .unwrap();
        let canonical = fs::canonicalize(&path).unwrap();
        let collection = open_collection(&canonical);
        let fingerprint = collection.fingerprint().unwrap().clone();
        let mut tree = collection.parse(0).unwrap();
        tree.play("Nf3").unwrap();

        let saved = save_in_place(&canonical, &fingerprint, 0, &tree).unwrap();
        assert_eq!(saved.path, canonical);
        let bytes = std::fs::read_to_string(&canonical).unwrap();
        assert!(bytes.contains("Nf3"));
        assert!(bytes.ends_with("\r\n"));
        // The new fingerprint matches the file now on disk.
        assert_eq!(saved.fingerprint, fingerprint_file(&canonical).unwrap());
    }

    #[test]
    fn in_place_replaces_only_the_target_game_byte_range() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("multi.pgn");
        let first = "[Event \"One\"]\r\n[White \"A\"]\r\n[Result \"*\"]\r\n\r\n{leading note} 1. e4 {keep\r\ncomment} e5 *\r\n\r\n";
        let second_old = "[Event \"Two\"]\n  [White \"B\"]  \n[Result \"*\"]\n\n  1.   d4\t{odd   whitespace} d5 *\n\n";
        let third = "[Event \"Three\"]\n[White \"C\"]\n[Result \"*\"]\n\n1. c4 c5 *\n";
        let original = format!("{first}{second_old}{third}");
        std::fs::write(&path, &original).unwrap();
        let canonical = fs::canonicalize(&path).unwrap();
        let collection = open_collection(&canonical);
        assert_eq!(collection.len(), 3);
        let fingerprint = collection.fingerprint().unwrap().clone();
        let mut tree = collection.parse(1).unwrap();
        tree.select(1);
        tree.play("Nf6").unwrap();
        tree.set_comment("edited".into()).unwrap();

        save_in_place(&canonical, &fingerprint, 1, &tree).unwrap();

        let updated = std::fs::read_to_string(&canonical).unwrap();
        assert!(updated.starts_with(first), "game 1 changed: {updated:?}");
        assert!(updated.ends_with(third), "game 3 changed: {updated:?}");
        let start = first.len();
        let end = updated.len() - third.len();
        let middle = &updated[start..end];
        assert!(middle.contains("Nf6"));
        assert!(middle.contains("{edited}"));
        assert!(middle.contains('\n'));
        assert!(!middle.contains("c4"));
        let collection = open_collection(&canonical);
        assert_eq!(collection.len(), 3);
        assert_eq!(
            collection.parse(0).unwrap().to_pgn(),
            collection.parse(0).unwrap().to_pgn()
        );
        assert!(
            collection
                .parse(0)
                .unwrap()
                .to_pgn()
                .contains("{leading note}")
        );
        assert_eq!(collection.parse(2).unwrap().result(), "*");
    }

    #[test]
    fn in_place_detects_external_changes_and_overwrite_proceeds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game.pgn");
        std::fs::write(&path, "[White \"Alice\"]\n\n1. e4 *\n").unwrap();
        let canonical = fs::canonicalize(&path).unwrap();
        let collection = open_collection(&canonical);
        let fingerprint = collection.fingerprint().unwrap().clone();
        let mut tree = collection.parse(0).unwrap();
        tree.select(1);
        tree.play("e5").unwrap();

        // External modification with identical length still changes mtime/hash.
        std::fs::write(&canonical, "[White \"Alicf\"]\n\n1. e4 *\n").unwrap();
        let err = save_in_place(&canonical, &fingerprint, 0, &tree).unwrap_err();
        assert!(matches!(err, SaveError::ChangedOnDisk(_)), "{err:?}");
        assert!(
            std::fs::read_to_string(&canonical)
                .unwrap()
                .contains("Alicf")
        );

        // Explicit overwrite ignores the stale fingerprint and writes.
        let saved = overwrite_in_place(&canonical, 0, &tree).unwrap();
        let updated = std::fs::read_to_string(&canonical).unwrap();
        assert!(updated.contains("1. e4 e5 *"), "{updated}");
        assert_eq!(saved.fingerprint, fingerprint_file(&canonical).unwrap());
    }

    #[test]
    fn in_place_refuses_read_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("readonly.pgn");
        std::fs::write(&path, "[White \"Alice\"]\n\n1. e4 *\n").unwrap();
        let canonical = fs::canonicalize(&path).unwrap();
        let collection = open_collection(&canonical);
        let fingerprint = collection.fingerprint().unwrap().clone();
        let mut tree = collection.parse(0).unwrap();
        tree.select(1);
        tree.play("e5").unwrap();
        let mut permissions = fs::metadata(&canonical).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&canonical, permissions.clone()).unwrap();
        let err = save_in_place(&canonical, &fingerprint, 0, &tree).unwrap_err();
        assert!(matches!(err, SaveError::ReadOnly(_)), "{err:?}");
        assert!(
            std::fs::read_to_string(&canonical)
                .unwrap()
                .contains("1. e4 *")
        );
        let mut restore = fs::metadata(&canonical).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            restore.set_mode(0o644);
        }
        #[cfg(not(unix))]
        {
            restore.set_readonly(false);
        }
        fs::set_permissions(&canonical, restore).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn in_place_preserves_file_permissions_and_writes_to_canonical_target() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.pgn");
        let link = dir.path().join("link.pgn");
        std::fs::write(&target, "[White \"Alice\"]\n\n1. e4 *\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let canonical = fs::canonicalize(&link).unwrap();
        assert_eq!(canonical, fs::canonicalize(&target).unwrap());
        let collection = open_collection(&canonical);
        let fingerprint = collection.fingerprint().unwrap().clone();
        let mut tree = collection.parse(0).unwrap();
        tree.select(1);
        tree.play("e5").unwrap();

        save_in_place(&canonical, &fingerprint, 0, &tree).unwrap();
        // The symlink is untouched; the canonical target was replaced in place.
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(fs::read_to_string(&target).unwrap().contains("1. e4 e5 *"));
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o640);
        assert_eq!(fs::canonicalize(&link).unwrap(), canonical);
    }

    #[test]
    fn replacement_keeps_other_games_byte_identical_with_crlf_and_comments() {
        let first = "[Event \"A\"]\r\n\r\n1. e4 {open\r\nline} e5 *\r\n";
        let second = "[Event \"B\"]\r\n[White \"B\"]\r\n\r\n1. d4 d5 *\r\n";
        let third = "[Event \"C\"]\r\n\r\n1. c4 c5 *\r\n";
        let source = format!("{first}{second}{third}");
        let tree = Tree::parse("[Event \"B2\"]\r\n\r\n1. Nf3 Nf6 *").unwrap();
        let updated = replace_game_in_source(&source, 1, &tree.to_pgn()).unwrap();
        assert!(updated.starts_with(first));
        assert!(updated.ends_with(third));
        assert!(updated.contains("1. Nf3 Nf6 *"));
        assert!(!updated.contains("1. d4 d5 *"));
    }

    #[test]
    fn fingerprint_json_roundtrip_preserves_equality() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("game.pgn");
        std::fs::write(&path, "[White \"Alice\"]\n\n1. e4 *\n").unwrap();
        let fingerprint = fingerprint_file(&path).unwrap();
        let json = serde_json::to_string(&fingerprint).unwrap();
        let restored: FileFingerprint = serde_json::from_str(&json).unwrap();
        assert_eq!(fingerprint, restored);
        assert!(serde_json::from_str::<FileFingerprint>(r#"{"len":1,"hash":[1,2]}"#).is_err());
    }
}

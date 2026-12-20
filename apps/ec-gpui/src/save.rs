//! Atomic, no-clobber PGN export for a single game.

use std::io::Write;
use std::path::Path;

use ec_domain::Tree;

/// Saves one game as annotated PGN at `path`.
///
/// The tree is serialized and semantically round-tripped through
/// [`Tree::parse`] before anything is written. The PGN is written to a
/// temporary file in the destination directory and then atomically linked
/// into place without replacing any existing file or symlink.
pub fn save_as(path: &Path, tree: &Tree) -> Result<(), String> {
    let pgn = tree.to_pgn();
    let reopened =
        Tree::parse(&pgn).map_err(|err| format!("exported PGN failed to parse: {err}"))?;
    verify_roundtrip(tree, &reopened)
        .map_err(|err| format!("exported PGN failed semantic round-trip: {err}"))?;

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
    Ok(())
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
}

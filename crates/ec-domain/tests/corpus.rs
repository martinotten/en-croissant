//! Compares the native PGN parser with React's on a large set of games.
//!
//! The former `scripts/gpui/export-pgn-corpus.ts` wrote each game with the tree React
//! builds from it. The committed corpus always runs; set `EC_PGN_CORPUS` to
//! compare another export, for example of your own PGN files.

use ec_domain::{comment_text, unsupported_content, Tree};
use serde_json::Value;
use std::path::PathBuf;

const COMMITTED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/gpui/fixtures/pgn/corpus.jsonl"
);

/// Failures printed before the list is cut off.
const MAX_REPORTED: usize = 10;

fn hash(text: &str) -> String {
    let value = text.bytes().fold(0x811c_9dc5_u32, |value, byte| {
        (value ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    format!("{value:x}")
}

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The node in the exporter's shape.
fn actual_node(tree: &Tree, id: usize) -> Value {
    let node = &tree.nodes()[id];
    let mut nags = node.nags.clone();
    nags.sort_unstable();
    let comments: Vec<_> = node
        .comments
        .iter()
        .map(|text| comment_text(text))
        .collect();
    serde_json::json!([
        node.san,
        hash(&node.fen),
        nags,
        words(&comments.join(" ")),
        node.starting_comments,
        node.children.len()
    ])
}

/// Node ids in reading order: main move first, then its alternatives.
fn reading_order(tree: &Tree) -> Vec<usize> {
    let mut pending = vec![0];
    let mut order = Vec::new();
    while let Some(id) = pending.pop() {
        order.push(id);
        pending.extend(tree.nodes()[id].children.iter().rev());
    }
    order
}

/// First difference between `tree` and React's nodes. Comparing every child
/// count in reading order pins down the shape of the tree as well.
fn compare(tree: &Tree, expected: &Value) -> Result<(), String> {
    let expected = expected.as_array().ok_or("malformed corpus entry")?;
    let order = reading_order(tree);
    for (index, (&id, react)) in order.iter().zip(expected).enumerate() {
        let native = actual_node(tree, id);
        if native != *react {
            return Err(format!("move {index}: React {react}, native {native}"));
        }
    }
    if order.len() != expected.len() {
        let (react, native) = (expected.len(), order.len());
        return Err(format!("React has {react} nodes, native {native}"));
    }
    Ok(())
}

fn outline(tree: &Tree) -> Vec<(&str, usize)> {
    reading_order(tree)
        .into_iter()
        .map(|id| &tree.nodes()[id])
        .map(|node| (node.san.as_str(), node.children.len()))
        .collect()
}

/// What an in-place save relies on: exporting and reopening changes nothing,
/// and editing one comment leaves every move where it was.
fn check_saving(pgn: &str, tree: &Tree, expected: &Value) -> Result<(), String> {
    let lost = unsupported_content(pgn);
    if !lost.is_empty() {
        return Err(format!("reported as unsupported: {lost:?}"));
    }
    let reopen = |tree: &Tree| Tree::parse(&tree.to_pgn()).map_err(|error| error.to_string());
    compare(&reopen(tree)?, expected).map_err(|error| format!("saved and reopened, {error}"))?;

    let mut edited = tree.clone();
    edited.select(edited.nodes().len() - 1);
    edited
        .set_comment("edited".into())
        .map_err(|error| error.to_string())?;
    if outline(&reopen(&edited)?) != outline(tree) {
        return Err("editing a comment changed the moves".into());
    }
    Ok(())
}

fn check_game(line: &str) -> Result<(), String> {
    let entry: Value = serde_json::from_str(line).map_err(|error| error.to_string())?;
    let pgn = entry[0].as_str().ok_or("missing PGN")?;
    let result = match (Tree::parse(pgn), &entry[1]) {
        (Err(_), Value::Null) => Ok(()),
        (Ok(_), Value::Null) => Err("React had to skip moves, native did not refuse".into()),
        (Err(error), _) => Err(format!("React opens it, native fails: {error}")),
        (Ok(tree), expected) => {
            compare(&tree, expected).and_then(|()| check_saving(pgn, &tree, expected))
        }
    };
    result.map_err(|error: String| format!("{error}\n{pgn}"))
}

#[test]
fn native_parser_matches_react_on_the_corpus() {
    let path = std::env::var_os("EC_PGN_CORPUS").map_or_else(|| COMMITTED.into(), PathBuf::from);
    let corpus = std::fs::read_to_string(&path).unwrap();
    let games = corpus.lines().count();
    assert!(games > 0, "{} is empty", path.display());
    let failures: Vec<_> = corpus
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let error = check_game(line).err()?;
            Some(format!("game {}: {error}", index + 1))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {games} games differ:\n\n{}",
        failures.len(),
        failures[..failures.len().min(MAX_REPORTED)].join("\n\n")
    );
    println!("{games} games match");
}

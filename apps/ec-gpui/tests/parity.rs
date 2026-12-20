use ec_domain::Tree;
use serde_json::Value;

fn compare(tree: &Tree, id: usize, snapshot: &Value, annotations: bool) {
    let node = &tree.nodes()[id];
    assert_eq!(node.san, snapshot["san"].as_str().unwrap_or_default());
    assert_eq!(node.fen, snapshot["fen"]);
    if annotations {
        let mut nags: Vec<u8> = snapshot["annotations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|glyph| match glyph.as_str().unwrap() {
                "!" => 1,
                "?" => 2,
                "!!" => 3,
                "??" => 4,
                "!?" => 5,
                "+-" => 18,
                other => panic!("unmapped NAG {other}"),
            })
            .collect();
        nags.extend(
            snapshot["unknownNags"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_u64().unwrap() as u8),
        );
        assert_eq!(node.nags, nags);
        let raw = node.comments.join(" ");
        assert_eq!(
            snapshot["startingComments"],
            serde_json::json!(node.starting_comments)
        );
        assert!(raw.contains(snapshot["comment"].as_str().unwrap()));
        for shape in snapshot["shapes"].as_array().unwrap() {
            let color = shape["brush"].as_str().unwrap()[..1].to_uppercase();
            let code = format!(
                "{color}{}{}",
                shape["orig"].as_str().unwrap(),
                shape["dest"].as_str().unwrap_or("")
            );
            assert!(raw.contains(&code), "missing shape {code} in {raw}");
        }
    }
    let children = snapshot["children"].as_array().unwrap();
    assert_eq!(node.children.len(), children.len(), "after {}", node.san);
    for (&child, expected) in node.children.iter().zip(children) {
        compare(tree, child, expected, annotations);
    }
}

fn select(tree: &mut Tree, path: &Value) {
    let mut id = 0;
    for index in path.as_array().unwrap() {
        id = tree.nodes()[id].children[index.as_u64().unwrap() as usize];
    }
    tree.select(id);
}

#[test]
fn typescript_fixture_subset() {
    let corpus: Value =
        serde_json::from_str(include_str!("../../../tests/gpui/fixtures/pgn/cases.json")).unwrap();
    assert_eq!(corpus["schemaVersion"], 1);
    for case in corpus["fixtures"].as_array().unwrap() {
        let name = case["id"].as_str().unwrap();
        println!("checking {name}");
        let parsed = Tree::parse(case["input"]["pgn"].as_str().unwrap());
        if matches!(name, "malformed-invalid-fen" | "malformed-illegal-moves") {
            assert!(parsed.is_err());
            continue;
        }
        let mut tree = parsed.unwrap();
        compare(&tree, 0, &case["expected"]["tree"], true);
        let reopened = Tree::parse(&tree.to_pgn()).unwrap();
        compare(&reopened, 0, &case["expected"]["tree"], true);
        let ts_export = Tree::parse(case["expected"]["exportedPgn"].as_str().unwrap()).unwrap();
        compare(&ts_export, 0, &case["expected"]["tree"], true);
        assert_eq!(reopened.tags(), tree.tags());
        assert_eq!(reopened.result(), tree.result());
        if name == "mainline-basic" {
            let headers = &case["expected"]["headers"];
            for (key, value) in tree.tags() {
                match key.as_str() {
                    "CustomTag" => assert_eq!(headers["other"][key], *value),
                    "WhiteElo" | "BlackElo" => assert_eq!(
                        headers[if key == "WhiteElo" {
                            "white_elo"
                        } else {
                            "black_elo"
                        }],
                        value.parse::<u32>().unwrap()
                    ),
                    "TimeControl" => assert_eq!(headers["time_control"], *value),
                    _ => assert_eq!(headers[key.to_lowercase()], *value),
                }
            }
        }
        if let Some(operations) = case["edits"]["operations"].as_array() {
            for operation in operations {
                let before = tree.current();
                if operation["path"].is_array() {
                    select(&mut tree, &operation["path"]);
                }
                match operation["op"].as_str().unwrap() {
                    "makeMove" => tree.play(operation["san"].as_str().unwrap()).unwrap(),
                    "goToMove" => {}
                    "promoteVariation" => tree.promote(),
                    "deleteMove" => tree.delete(),
                    "setComment" => tree
                        .set_comment(operation["comment"].as_str().unwrap().into())
                        .unwrap(),
                    "setAnnotation" => {
                        tree.annotate(match operation["annotation"].as_str().unwrap() {
                            "!" => 1,
                            "?" => 2,
                            "!!" => 3,
                            "??" => 4,
                            "!?" => 5,
                            "+-" => 18,
                            g => panic!("unsupported glyph {g}"),
                        })
                    }
                    "setResult" => tree.set_result(operation["result"].as_str().unwrap()),
                    "setFen" => tree = Tree::from_fen(operation["fen"].as_str().unwrap()).unwrap(),
                    "clearShapes" => tree.clear_shapes(),
                    "replaceShapes" => {
                        tree.clear_shapes();
                        for shape in operation["shapes"].as_array().unwrap() {
                            let color = shape["brush"]
                                .as_str()
                                .unwrap()
                                .chars()
                                .next()
                                .unwrap()
                                .to_ascii_uppercase();
                            let from = shape["orig"].as_str().unwrap();
                            tree.toggle_shape(color, from, shape["dest"].as_str().unwrap_or(from));
                        }
                    }
                    op => panic!("unexpected fixture operation {op}"),
                }
                // Store edits can target a different node without navigating.
                if matches!(
                    operation["op"].as_str(),
                    Some("setComment" | "setAnnotation" | "replaceShapes" | "clearShapes")
                ) {
                    tree.select(before);
                }
            }
            let current = tree.current();
            select(&mut tree, &case["edits"]["expected"]["position"]);
            assert_eq!(current, tree.current());
            compare(&tree, 0, &case["edits"]["expected"]["tree"], true);
            let ts_export =
                Tree::parse(case["edits"]["expected"]["exportedPgn"].as_str().unwrap()).unwrap();
            assert_eq!(tree.result(), ts_export.result());
            compare(&ts_export, 0, &case["edits"]["expected"]["tree"], true);
            compare(
                &Tree::parse(&tree.to_pgn()).unwrap(),
                0,
                &case["edits"]["expected"]["tree"],
                true,
            );
        }
    }
}

#[test]
fn long_comments_escaped_tags_nags_shapes_and_malformed_input() {
    // Mirrors the React lexer/parser/export tests: long comments survive,
    // quoted tag escapes round-trip, symbolic and unknown NAGs are preserved,
    // and edit operations keep metadata/shapes/export consistent.
    let comment = "é".repeat(20_000);
    let pgn = format!(
        "[Annotator \"Ana \\\"Quoted\\\" \\\\ Name\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1-0\"]\n[WhiteElo \"+1501\"]\n\n1. e4! {{[%cal Ge2e4] [%csl Rh8] [%eval 0.35] {comment}}} e5?! $99 1-0"
    );
    let mut tree = Tree::parse(&pgn).unwrap();
    assert_eq!(tree.result(), "1-0");
    let tags = tree.tags();
    let annotator = tags.iter().find(|(k, _)| k == "Annotator").unwrap();
    assert_eq!(annotator.1, "Ana \"Quoted\" \\ Name");
    let nodes = tree.nodes();
    let e4 = nodes[0].children[0];
    assert_eq!(nodes[e4].nags, vec![1]);
    assert!(nodes[e4].comments[0].contains(&comment));
    assert!(nodes[e4].comments[0].contains("[%cal Ge2e4]"));
    let e5 = nodes[e4].children[0];
    assert_eq!(nodes[e5].nags, vec![6, 99]);
    let exported = tree.to_pgn();
    let reopened = Tree::parse(&exported).unwrap();
    assert_eq!(reopened.result(), "1-0");
    assert_eq!(reopened.tags(), tags);
    assert_eq!(reopened.nodes()[e5].nags, vec![6, 99]);

    // Edits: annotation replacement, shape clearing and FEN reset.
    tree.select(e4);
    tree.annotate(3);
    assert_eq!(tree.nodes()[e4].nags, vec![3]);
    tree.clear_shapes();
    assert!(!tree.nodes()[e4].comments[0].contains("[%cal"));
    assert!(!tree.nodes()[e4].comments[0].contains("[%csl"));
    let setup = Tree::from_fen("4k3/8/8/8/8/8/8/4K3 w - - 0 1").unwrap();
    assert!(
        setup
            .to_pgn()
            .contains("[FEN \"4k3/8/8/8/8/8/8/4K3 w - - 0 1\"]")
    );

    // Malformed inputs: illegal SAN is skipped, empty PGN is an empty tree.
    let illegal = Tree::parse("1. e4 Zz9 e5 *").unwrap();
    assert_eq!(illegal.nodes().len(), 3);
    assert_eq!(illegal.nodes()[1].san, "e4");
    assert_eq!(illegal.nodes()[2].san, "e5");
    assert_eq!(Tree::parse("").unwrap(), Tree::default());
}

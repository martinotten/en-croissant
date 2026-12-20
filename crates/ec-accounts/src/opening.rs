//! Opening-name lookup helper ported from `src/adapters/tauri/openingLookup.ts`.
//!
//! The actual opening database lives in `ec-db`; this module only collects
//! FENs along a move-tree position and delegates to an [`OpeningLookupPort`],
//! returning an empty name on errors like the shipping UI adapter.

use async_trait::async_trait;

use crate::error::AccountsError;

/// Minimal tree view required to walk FENs along a child-index position.
pub trait OpeningTreeNode {
    fn fen(&self) -> &str;
    fn child(&self, index: usize) -> Option<&Self>;
}

#[async_trait]
pub trait OpeningLookupPort: Send + Sync {
    async fn get_opening_from_fens(&self, fens: Vec<String>) -> Result<String, AccountsError>;
}

/// Collects the root FEN plus each FEN along `position`, stopping at a
/// missing/out-of-range child, then asks the lookup port for the opening name.
/// Lookup failures return `""` (matching `openingLookup.ts`).
pub async fn get_opening<T: OpeningTreeNode + ?Sized>(
    root: &T,
    position: &[usize],
    lookup: &dyn OpeningLookupPort,
) -> String {
    let mut fens = vec![root.fen().to_string()];
    let mut current = root;
    for &index in position {
        let Some(child) = current.child(index) else {
            break;
        };
        current = child;
        fens.push(current.fen().to_string());
    }
    lookup.get_opening_from_fens(fens).await.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug)]
    struct Node {
        fen: String,
        children: Vec<Node>,
    }

    impl Node {
        fn leaf(fen: &str) -> Self {
            Self {
                fen: fen.to_string(),
                children: Vec::new(),
            }
        }

        fn parent(fen: &str, children: Vec<Node>) -> Self {
            Self {
                fen: fen.to_string(),
                children,
            }
        }
    }

    impl OpeningTreeNode for Node {
        fn fen(&self) -> &str {
            &self.fen
        }

        fn child(&self, index: usize) -> Option<&Self> {
            self.children.get(index)
        }
    }

    struct MockLookup {
        result: Option<String>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl MockLookup {
        fn ok(name: &str) -> Self {
            Self {
                result: Some(name.to_string()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn err() -> Self {
            Self {
                result: None,
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl OpeningLookupPort for MockLookup {
        async fn get_opening_from_fens(&self, fens: Vec<String>) -> Result<String, AccountsError> {
            self.calls.lock().unwrap().push(fens);
            match &self.result {
                Some(name) => Ok(name.clone()),
                None => Err(AccountsError::InvalidResponse("boom".into())),
            }
        }
    }

    fn tree(moves: &[&str]) -> Node {
        let mut fens = vec!["start".to_string()];
        for mv in moves {
            let last = fens.last().unwrap().clone();
            fens.push(format!("{last} {mv}"));
        }
        let mut node = Node::leaf(fens.last().unwrap());
        for i in (0..moves.len()).rev() {
            node = Node::parent(&fens[i], vec![node]);
        }
        node
    }

    #[tokio::test]
    async fn get_opening_collects_the_fens_along_the_position() {
        let lookup = MockLookup::ok("Sicilian Defense");
        let parsed = tree(&["e4", "e5", "Nf3"]);
        let result = get_opening(&parsed, &[0, 0], &lookup).await;
        assert_eq!(result, "Sicilian Defense");
        let calls = lookup.calls.lock().unwrap();
        assert_eq!(
            calls[0],
            vec![
                "start".to_string(),
                "start e4".to_string(),
                "start e4 e5".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn get_opening_stops_at_a_missing_child_and_reports_failures() {
        let lookup = MockLookup::err();
        let parsed = tree(&["e4"]);
        let result = get_opening(&parsed, &[3, 4], &lookup).await;
        assert_eq!(result, "");
        let calls = lookup.calls.lock().unwrap();
        assert_eq!(calls[0], vec!["start".to_string()]);
    }

    #[tokio::test]
    async fn get_opening_over_reads_a_child_index_past_the_last_child() {
        let lookup = MockLookup::err();
        let parsed = tree(&["e4", "e5"]);
        let result = get_opening(&parsed, &[0, 1], &lookup).await;
        assert_eq!(result, "");
        let calls = lookup.calls.lock().unwrap();
        assert_eq!(calls[0], vec!["start".to_string(), "start e4".to_string()]);
    }
}

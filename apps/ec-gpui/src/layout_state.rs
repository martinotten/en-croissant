//! Persisted React Mosaic layout (`windowsState` / `compactWindowsState`).
//!
//! React's `BoardsPage.tsx` renders a plain `react-mosaic-component` Mosaic
//! over three fixed leaves (`left`, `topRight`, `bottomRight`). The persisted
//! JSON shape is kept byte-compatible with existing preview profiles and
//! `tabs.json` files:
//!
//! ```json
//! { "currentNode": { "direction": "row", "first": "left", "second": ... } }
//! ```
//!
//! Leaves are the three fixed pane ids (`left`, `topRight`, `bottomRight`).
//! Branches are `row`/`column` splits with an optional `splitPercentage`
//! (Mosaic defaults to 50). A `null` `currentNode` means "use the default
//! layout", matching React's `currentNode ?? defaultNode`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum PaneId {
    Left,
    TopRight,
    BottomRight,
}

impl PaneId {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "left" => PaneId::Left,
            "topRight" => PaneId::TopRight,
            "bottomRight" => PaneId::BottomRight,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LayoutDirection {
    Row,
    Column,
}

fn default_split_percentage() -> f32 {
    50.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum LayoutNode {
    Leaf(PaneId),
    Split {
        direction: LayoutDirection,
        first: Box<LayoutNode>,
        second: Box<LayoutNode>,
        #[serde(rename = "splitPercentage", default = "default_split_percentage")]
        split_percentage: f32,
    },
}

impl LayoutNode {
    pub(crate) fn leaf(pane: PaneId) -> Self {
        Self::Leaf(pane)
    }

    pub(crate) fn split(
        direction: LayoutDirection,
        first: LayoutNode,
        second: LayoutNode,
        split_percentage: f32,
    ) -> Self {
        Self::Split {
            direction,
            first: Box::new(first),
            second: Box::new(second),
            split_percentage,
        }
    }

    /// React `defaultWideNode`: left board, right column of panel + moves.
    #[cfg(test)]
    pub(crate) fn default_wide() -> Self {
        Self::split(
            LayoutDirection::Row,
            Self::leaf(PaneId::Left),
            Self::split(
                LayoutDirection::Column,
                Self::leaf(PaneId::TopRight),
                Self::leaf(PaneId::BottomRight),
                50.0,
            ),
            50.0,
        )
    }

    /// React `defaultCompactNode`: board above the panel tab strip.
    pub(crate) fn default_compact() -> Self {
        Self::split(
            LayoutDirection::Column,
            Self::leaf(PaneId::Left),
            Self::leaf(PaneId::TopRight),
            50.0,
        )
    }

    #[cfg(test)]
    pub(crate) fn leaves(&self) -> Vec<PaneId> {
        let mut leaves = Vec::new();
        self.collect_leaves(&mut leaves);
        leaves
    }

    #[cfg(test)]
    fn collect_leaves(&self, leaves: &mut Vec<PaneId>) {
        match self {
            LayoutNode::Leaf(pane) => leaves.push(*pane),
            LayoutNode::Split { first, second, .. } => {
                first.collect_leaves(leaves);
                second.collect_leaves(leaves);
            }
        }
    }

    /// Looks up the split at a Mosaic path (`""` root, `first`, `second`,
    /// `second.first`, ...).
    pub(crate) fn split_at(&self, path: &str) -> Option<(LayoutDirection, f32)> {
        let mut node = self;
        if !path.is_empty() {
            for component in path.split('.') {
                let next = match (node, component) {
                    (LayoutNode::Split { first, .. }, "first") => first.as_ref(),
                    (LayoutNode::Split { second, .. }, "second") => second.as_ref(),
                    _ => return None,
                };
                node = next;
            }
        }
        match node {
            LayoutNode::Split {
                direction,
                split_percentage,
                ..
            } => Some((*direction, *split_percentage)),
            LayoutNode::Leaf(_) => None,
        }
    }

    pub(crate) fn set_split_at(&mut self, path: &str, percentage: f32) -> bool {
        if !percentage.is_finite() {
            return false;
        }
        let percentage = percentage.clamp(0.0, 100.0);
        let mut node = self;
        if !path.is_empty() {
            for component in path.split('.') {
                let next = match (node, component) {
                    (LayoutNode::Split { first, .. }, "first") => first.as_mut(),
                    (LayoutNode::Split { second, .. }, "second") => second.as_mut(),
                    _ => return false,
                };
                node = next;
            }
        }
        match node {
            LayoutNode::Split {
                split_percentage, ..
            } => {
                *split_percentage = percentage;
                true
            }
            LayoutNode::Leaf(_) => false,
        }
    }

    /// Repairs a React layout value by dropping unknown/duplicate leaves and
    /// clamping invalid split percentages instead of rejecting the session.
    pub(crate) fn repair_from_value(value: &Value) -> Option<Self> {
        let mut seen = BTreeSet::new();
        repair_node(value, &mut seen)
    }
}

fn repair_node(value: &Value, seen: &mut BTreeSet<PaneId>) -> Option<LayoutNode> {
    match value {
        Value::String(text) => {
            let pane = PaneId::parse(text)?;
            if !seen.insert(pane) {
                return None;
            }
            Some(LayoutNode::Leaf(pane))
        }
        Value::Object(object) => {
            let direction = match object.get("direction").and_then(Value::as_str) {
                Some("row") => LayoutDirection::Row,
                Some("column") => LayoutDirection::Column,
                _ => return None,
            };
            let first = object
                .get("first")
                .and_then(|value| repair_node(value, seen));
            let second = object
                .get("second")
                .and_then(|value| repair_node(value, seen));
            let split_percentage = object
                .get("splitPercentage")
                .and_then(Value::as_f64)
                .filter(|value| value.is_finite())
                .map(|value| (value as f32).clamp(0.0, 100.0))
                .unwrap_or(50.0);
            match (first, second) {
                (Some(first), Some(second)) => Some(LayoutNode::Split {
                    direction,
                    first: Box::new(first),
                    second: Box::new(second),
                    split_percentage,
                }),
                (Some(only), None) | (None, Some(only)) => Some(only),
                (None, None) => None,
            }
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LayoutState {
    #[serde(default)]
    pub(crate) current_node: Option<LayoutNode>,
}

impl LayoutState {
    /// Lenient parser used when restoring `tabs.json`: repairs bad/unknown
    /// panes and percentages, returning `None` only when there is no layout
    /// value to repair.
    pub(crate) fn repair_from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;
        let current = object.get("currentNode")?;
        if current.is_null() {
            return Some(Self { current_node: None });
        }
        let node = LayoutNode::repair_from_value(current)?;
        Some(Self {
            current_node: Some(node),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_layout_json_repairs_and_roundtrips() {
        let raw = r#"{"currentNode":{"direction":"row","first":"left","second":{"direction":"column","first":"topRight","second":"bottomRight","splitPercentage":42.5},"splitPercentage":58}}"#;
        let state: LayoutState = serde_json::from_str(raw).unwrap();
        let node = state.current_node.clone().unwrap();
        assert_eq!(
            node.leaves(),
            vec![PaneId::Left, PaneId::TopRight, PaneId::BottomRight]
        );
        assert_eq!(node.split_at(""), Some((LayoutDirection::Row, 58.0)));
        assert_eq!(
            node.split_at("second"),
            Some((LayoutDirection::Column, 42.5))
        );
        let repaired = LayoutState::repair_from_value(
            &serde_json::from_str(r#"{"currentNode":{"direction":"row","first":"left","second":"left","splitPercentage":150}}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(repaired.current_node, Some(LayoutNode::Leaf(PaneId::Left)));
        let serialized = serde_json::to_string(&state).unwrap();
        let reparsed: LayoutState = serde_json::from_str(&serialized).unwrap();
        assert_eq!(reparsed, state);
        assert_eq!(
            LayoutState::repair_from_value(&serde_json::json!({"currentNode": null})),
            Some(LayoutState::default())
        );
    }
}

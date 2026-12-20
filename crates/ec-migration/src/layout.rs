//! React `windowsState` / `compactWindowsState` Mosaic layout model.
//!
//! The shipping app stores two layout atoms in `localStorage`:
//!
//! ```json
//! { "currentNode": { "direction": "row", "first": "left", "second": ... } }
//! ```
//!
//! Leaves are the three fixed pane ids rendered by `BoardsPage.tsx`
//! (`left`, `topRight`, `bottomRight`). Branches are `row`/`column` splits
//! with an optional `splitPercentage` (Mosaic defaults to 50). A `null`
//! `currentNode` means "use the default layout", matching React's
//! `currentNode ?? defaultNode`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PaneId {
    Left,
    TopRight,
    BottomRight,
}

impl PaneId {
    pub const ALL: [PaneId; 3] = [PaneId::Left, PaneId::TopRight, PaneId::BottomRight];

    pub fn as_str(self) -> &'static str {
        match self {
            PaneId::Left => "left",
            PaneId::TopRight => "topRight",
            PaneId::BottomRight => "bottomRight",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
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
pub enum LayoutDirection {
    Row,
    Column,
}

fn default_split_percentage() -> f32 {
    50.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LayoutNode {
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
    pub fn leaf(pane: PaneId) -> Self {
        Self::Leaf(pane)
    }

    pub fn split(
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
    pub fn default_wide() -> Self {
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
    pub fn default_compact() -> Self {
        Self::split(
            LayoutDirection::Column,
            Self::leaf(PaneId::Left),
            Self::leaf(PaneId::TopRight),
            50.0,
        )
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        self.validate_unique(&mut seen)
    }

    fn validate_unique(&self, seen: &mut BTreeSet<PaneId>) -> Result<(), String> {
        match self {
            LayoutNode::Leaf(pane) => {
                if !seen.insert(*pane) {
                    return Err(format!("duplicate pane `{}`", pane.as_str()));
                }
                Ok(())
            }
            LayoutNode::Split {
                first,
                second,
                split_percentage,
                ..
            } => {
                if !split_percentage.is_finite() || !(0.0..=100.0).contains(split_percentage) {
                    return Err(format!(
                        "split percentage must be between 0 and 100, got {split_percentage}"
                    ));
                }
                first.validate_unique(seen)?;
                second.validate_unique(seen)
            }
        }
    }

    pub fn leaves(&self) -> Vec<PaneId> {
        let mut leaves = Vec::new();
        self.collect_leaves(&mut leaves);
        leaves
    }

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
    pub fn split_at(&self, path: &str) -> Option<(LayoutDirection, f32)> {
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

    pub fn set_split_at(&mut self, path: &str, percentage: f32) -> bool {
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
    pub fn repair_from_value(value: &Value) -> Option<Self> {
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
pub struct LayoutState {
    #[serde(default)]
    pub current_node: Option<LayoutNode>,
}

impl LayoutState {
    pub fn new(current_node: Option<LayoutNode>) -> Self {
        Self { current_node }
    }

    pub fn default_wide() -> Self {
        Self {
            current_node: Some(LayoutNode::default_wide()),
        }
    }

    pub fn default_compact() -> Self {
        Self {
            current_node: Some(LayoutNode::default_compact()),
        }
    }

    pub fn node_or(&self, default: LayoutNode) -> LayoutNode {
        self.current_node.clone().unwrap_or(default)
    }

    /// Strictly parses one React `windowsState` localStorage value.
    pub fn from_react_json(raw: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(raw).map_err(|error| format!("invalid JSON: {error}"))?;
        Self::from_react_value(&value)
    }

    pub fn from_react_value(value: &Value) -> Result<Self, String> {
        let Some(object) = value.as_object() else {
            return Err("layout state must be a JSON object".into());
        };
        let Some(current) = object.get("currentNode") else {
            return Err("layout state is missing `currentNode`".into());
        };
        if current.is_null() {
            return Ok(Self { current_node: None });
        }
        let node: LayoutNode = serde_json::from_value(current.clone())
            .map_err(|error| format!("invalid Mosaic layout: {error}"))?;
        node.validate()?;
        Ok(Self {
            current_node: Some(node),
        })
    }

    /// Lenient parser used when restoring `tabs.json`: repairs bad/unknown
    /// panes and percentages, returning `None` only when there is no layout
    /// value to repair.
    pub fn repair_from_value(value: &Value) -> Option<Self> {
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

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct LayoutPlan {
    pub windows_state: Option<LayoutState>,
    pub compact_windows_state: Option<LayoutState>,
}

impl LayoutPlan {
    pub fn is_empty(&self) -> bool {
        self.windows_state.is_none() && self.compact_windows_state.is_none()
    }
}

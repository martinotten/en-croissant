//! Scoutfish advanced-search query builder.
//!
//! Ports `src/components/databases/scoutfishQuery.ts`: rule types, query mode
//! switching, duplicate detection and the JSON object passed to DuckDB's
//! `scoutfish_query` function as `position.fen` (with `type_: "scoutfish"`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConditionRuleType {
    Material,
    Imbalance,
    SubFen,
    WhiteMove,
    BlackMove,
    Moved,
    Captured,
    Stm,
    Pass,
}

impl ConditionRuleType {
    pub const ALL: [Self; 9] = [
        Self::Material,
        Self::Imbalance,
        Self::SubFen,
        Self::WhiteMove,
        Self::BlackMove,
        Self::Moved,
        Self::Captured,
        Self::Stm,
        Self::Pass,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Material => "material",
            Self::Imbalance => "imbalance",
            Self::SubFen => "sub-fen",
            Self::WhiteMove => "white-move",
            Self::BlackMove => "black-move",
            Self::Moved => "moved",
            Self::Captured => "captured",
            Self::Stm => "stm",
            Self::Pass => "pass",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Material => "Material",
            Self::Imbalance => "Imbalance",
            Self::SubFen => "Sub-FEN",
            Self::WhiteMove => "White Move",
            Self::BlackMove => "Black Move",
            Self::Moved => "Moved Piece(s)",
            Self::Captured => "Captured Piece(s)",
            Self::Stm => "Side to Move",
            Self::Pass => "Pass (any)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionRule {
    #[serde(rename = "type")]
    pub rule_type: ConditionRuleType,
    #[serde(default)]
    pub values: Vec<String>,
}

impl ConditionRule {
    pub fn new(rule_type: ConditionRuleType, values: Vec<String>) -> Self {
        Self { rule_type, values }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoutfishCondition {
    pub id: String,
    pub rules: Vec<ConditionRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryMode {
    Simple,
    Sequence,
    Streak,
}

impl QueryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Sequence => "sequence",
            Self::Streak => "streak",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Simple => "Simple",
            Self::Sequence => "Sequence",
            Self::Streak => "Streak",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Simple => "All rules must match the same position.",
            Self::Sequence => {
                "Each step must match in order, but can occur at any later point in the game. Useful for finding piece paths and maneuvers."
            }
            Self::Streak => {
                "Each step must match on consecutive half-moves. Useful for finding capture sequences or specific move patterns."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoutfishQueryState {
    pub mode: QueryMode,
    pub conditions: Vec<ScoutfishCondition>,
    /// Ordered steps retained while Simple displays a flattened rule list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered_conditions: Option<Vec<ScoutfishCondition>>,
}

static NEXT_CONDITION_ID: AtomicU64 = AtomicU64::new(1);

fn generate_id() -> String {
    let counter = NEXT_CONDITION_ID.fetch_add(1, Ordering::Relaxed);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    format!("cond-{counter}-{millis}")
}

pub fn create_empty_rule(rule_type: ConditionRuleType) -> ConditionRule {
    ConditionRule::new(rule_type, Vec::new())
}

pub fn create_empty_condition() -> ScoutfishCondition {
    ScoutfishCondition {
        id: generate_id(),
        rules: vec![create_empty_rule(ConditionRuleType::Material)],
    }
}

pub fn get_default_query_state() -> ScoutfishQueryState {
    ScoutfishQueryState {
        mode: QueryMode::Simple,
        conditions: vec![create_empty_condition()],
        ordered_conditions: None,
    }
}

pub fn change_query_mode(state: &ScoutfishQueryState, mode: QueryMode) -> ScoutfishQueryState {
    if mode == QueryMode::Simple && state.mode != QueryMode::Simple {
        let conditions = if state.conditions.len() > 1 {
            let first = &state.conditions[0];
            let rules = state
                .conditions
                .iter()
                .flat_map(|condition| condition.rules.iter().cloned())
                .collect();
            vec![ScoutfishCondition {
                id: first.id.clone(),
                rules,
            }]
        } else {
            state.conditions.clone()
        };
        return ScoutfishQueryState {
            mode,
            conditions,
            ordered_conditions: Some(state.conditions.clone()),
        };
    }
    if mode != QueryMode::Simple && state.mode == QueryMode::Simple {
        if let Some(ordered) = &state.ordered_conditions {
            return ScoutfishQueryState {
                mode,
                conditions: ordered.clone(),
                ordered_conditions: state.ordered_conditions.clone(),
            };
        }
    }
    ScoutfishQueryState {
        mode,
        ..state.clone()
    }
}

pub const STM_OPTIONS: [(&str, &str); 2] = [("white", "White"), ("black", "Black")];

pub fn get_available_rule_types(rules: &[ConditionRule]) -> Vec<ConditionRuleType> {
    ConditionRuleType::ALL
        .into_iter()
        .filter(|rule_type| !rules.iter().any(|rule| rule.rule_type == *rule_type))
        .collect()
}

pub fn get_duplicate_rule_types(rules: &[ConditionRule]) -> Vec<ConditionRuleType> {
    let mut seen = Vec::new();
    let mut duplicates = Vec::new();
    for rule in rules {
        if seen.contains(&rule.rule_type) {
            if !duplicates.contains(&rule.rule_type) {
                duplicates.push(rule.rule_type);
            }
        } else {
            seen.push(rule.rule_type);
        }
    }
    duplicates
}

pub fn has_duplicate_rules(state: &ScoutfishQueryState) -> bool {
    if state.mode == QueryMode::Simple {
        let flattened: Vec<ConditionRule> = state
            .conditions
            .iter()
            .flat_map(|condition| condition.rules.iter().cloned())
            .collect();
        return !get_duplicate_rule_types(&flattened).is_empty();
    }
    state
        .conditions
        .iter()
        .any(|condition| !get_duplicate_rule_types(&condition.rules).is_empty())
}

fn rule_to_json(rule: &ConditionRule) -> Option<Map<String, Value>> {
    let mut map = Map::new();
    let key = rule.rule_type.as_str().to_string();
    match rule.rule_type {
        ConditionRuleType::Material
        | ConditionRuleType::Imbalance
        | ConditionRuleType::SubFen
        | ConditionRuleType::WhiteMove
        | ConditionRuleType::BlackMove => {
            if rule.values.is_empty() {
                return None;
            }
            let value = if rule.values.len() == 1 {
                Value::String(rule.values[0].clone())
            } else {
                Value::Array(rule.values.iter().cloned().map(Value::String).collect())
            };
            map.insert(key, value);
        }
        ConditionRuleType::Moved | ConditionRuleType::Captured => {
            map.insert(
                key,
                Value::String(rule.values.first().cloned().unwrap_or_default()),
            );
        }
        ConditionRuleType::Stm => {
            let side = rule.values.first().filter(|value| !value.is_empty())?;
            map.insert(key, Value::String(side.clone()));
        }
        ConditionRuleType::Pass => {
            map.insert(key, Value::String(String::new()));
        }
    }
    Some(map)
}

fn combine_rules(rules: Vec<Map<String, Value>>) -> Option<Map<String, Value>> {
    let mut merged = Map::new();
    for rule in rules {
        for (key, value) in rule {
            merged.insert(key, value);
        }
    }
    (!merged.is_empty()).then_some(merged)
}

fn condition_to_json(condition: &ScoutfishCondition) -> Option<Map<String, Value>> {
    let rules: Vec<Map<String, Value>> = condition.rules.iter().filter_map(rule_to_json).collect();
    combine_rules(rules)
}

/// Converts the UI state into a Scoutfish JSON query object. Returns `None`
/// when the query is empty or contains duplicate rule types.
pub fn build_scoutfish_json(state: &ScoutfishQueryState) -> Option<Map<String, Value>> {
    if has_duplicate_rules(state) {
        return None;
    }
    let json_conditions: Vec<Map<String, Value>> = state
        .conditions
        .iter()
        .filter_map(condition_to_json)
        .collect();
    if json_conditions.is_empty() {
        return None;
    }
    match state.mode {
        QueryMode::Simple => combine_rules(json_conditions),
        QueryMode::Sequence => {
            let mut map = Map::new();
            map.insert(
                "sequence".into(),
                Value::Array(json_conditions.into_iter().map(Value::Object).collect()),
            );
            Some(map)
        }
        QueryMode::Streak => {
            let mut map = Map::new();
            map.insert(
                "streak".into(),
                Value::Array(json_conditions.into_iter().map(Value::Object).collect()),
            );
            Some(map)
        }
    }
}

/// JSON string form applied to `GameQuery.position.fen` for a scoutfish query.
pub fn build_scoutfish_json_string(state: &ScoutfishQueryState) -> Option<String> {
    build_scoutfish_json(state).map(|value| Value::Object(value).to_string())
}

// ---------------------------------------------------------------------------
// Piece-count editors (PieceInput.tsx)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PieceInfo {
    pub role: char,
    pub symbol: &'static str,
    pub label: &'static str,
}

pub const PIECES: [PieceInfo; 6] = [
    PieceInfo {
        role: 'K',
        symbol: "♔",
        label: "King",
    },
    PieceInfo {
        role: 'Q',
        symbol: "♕",
        label: "Queen",
    },
    PieceInfo {
        role: 'R',
        symbol: "♖",
        label: "Rook",
    },
    PieceInfo {
        role: 'B',
        symbol: "♗",
        label: "Bishop",
    },
    PieceInfo {
        role: 'N',
        symbol: "♘",
        label: "Knight",
    },
    PieceInfo {
        role: 'P',
        symbol: "♙",
        label: "Pawn",
    },
];

pub fn counted_pieces() -> impl Iterator<Item = PieceInfo> {
    PIECES.into_iter().filter(|piece| piece.role != 'K')
}

pub fn parse_piece_counts(input: &str) -> [u8; 6] {
    let mut counts = [0u8; 6];
    for ch in input.to_ascii_uppercase().chars() {
        if let Some(index) = PIECES.iter().position(|piece| piece.role == ch) {
            counts[index] = counts[index].saturating_add(1);
        }
    }
    counts
}

pub fn serialize_piece_counts(counts: &[u8; 6]) -> String {
    let mut out = String::new();
    for (index, piece) in PIECES.iter().enumerate() {
        for _ in 0..counts[index] {
            out.push(piece.role);
        }
    }
    out
}

/// Parses `K<white>K<black>` material strings into white/black piece counts.
pub fn parse_material(value: &str) -> ([u8; 6], [u8; 6]) {
    let upper = value.to_ascii_uppercase();
    let mut parts = upper.split('K');
    let _prefix = parts.next();
    let white = parts.next().unwrap_or("");
    let black = parts.next().unwrap_or("");
    (parse_piece_counts(white), parse_piece_counts(black))
}

pub fn build_material(white: &[u8; 6], black: &[u8; 6]) -> String {
    format!(
        "K{}K{}",
        serialize_piece_counts(white),
        serialize_piece_counts(black)
    )
}

/// Parses `whitevblack` imbalance strings into white/black piece counts.
pub fn parse_imbalance(value: &str) -> ([u8; 6], [u8; 6]) {
    match value.find('v') {
        Some(index) => (
            parse_piece_counts(&value[..index]),
            parse_piece_counts(&value[index + 1..]),
        ),
        None => (parse_piece_counts(value), [0; 6]),
    }
}

pub fn build_imbalance(white: &[u8; 6], black: &[u8; 6]) -> String {
    let white = serialize_piece_counts(white);
    let black = serialize_piece_counts(black);
    if white.is_empty() && black.is_empty() {
        return String::new();
    }
    format!("{white}v{black}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(rule_type: ConditionRuleType, values: &[&str]) -> ConditionRule {
        ConditionRule::new(
            rule_type,
            values.iter().map(|value| value.to_string()).collect(),
        )
    }

    fn condition(id: &str, rules: Vec<ConditionRule>) -> ScoutfishCondition {
        ScoutfishCondition {
            id: id.into(),
            rules,
        }
    }

    #[test]
    fn factories_default_to_material_simple() {
        assert_eq!(
            create_empty_rule(ConditionRuleType::Material),
            ConditionRule {
                rule_type: ConditionRuleType::Material,
                values: vec![]
            }
        );
        assert_eq!(
            create_empty_rule(ConditionRuleType::Stm).rule_type,
            ConditionRuleType::Stm
        );
        let a = create_empty_condition();
        let b = create_empty_condition();
        assert_eq!(a.rules.len(), 1);
        assert_eq!(a.rules[0].rule_type, ConditionRuleType::Material);
        assert_ne!(a.id, b.id);
        let state = get_default_query_state();
        assert_eq!(state.mode, QueryMode::Simple);
        assert_eq!(state.conditions.len(), 1);
        assert!(state.ordered_conditions.is_none());
    }

    #[test]
    fn rule_labels_and_stm_options_match_shipping() {
        assert_eq!(ConditionRuleType::ALL.len(), 9);
        assert_eq!(ConditionRuleType::Material.label(), "Material");
        assert_eq!(ConditionRuleType::SubFen.label(), "Sub-FEN");
        assert_eq!(ConditionRuleType::SubFen.as_str(), "sub-fen");
        assert_eq!(STM_OPTIONS, [("white", "White"), ("black", "Black")]);
    }

    #[test]
    fn available_and_duplicate_rule_types() {
        let rules = vec![
            rule(ConditionRuleType::Material, &[]),
            rule(ConditionRuleType::Stm, &[]),
        ];
        let available = get_available_rule_types(&rules);
        assert!(!available.contains(&ConditionRuleType::Material));
        assert!(!available.contains(&ConditionRuleType::Stm));
        assert!(available.contains(&ConditionRuleType::Pass));
        assert_eq!(available.len(), 7);
        assert_eq!(
            get_available_rule_types(&[]).len(),
            ConditionRuleType::ALL.len()
        );

        assert_eq!(
            get_duplicate_rule_types(&[
                rule(ConditionRuleType::Material, &[]),
                rule(ConditionRuleType::Material, &[]),
                rule(ConditionRuleType::Material, &[]),
            ]),
            vec![ConditionRuleType::Material]
        );
        assert!(get_duplicate_rule_types(&rules).is_empty());
    }

    #[test]
    fn duplicate_detection_flattens_simple_and_per_condition_ordered() {
        let simple = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![
                condition("a", vec![rule(ConditionRuleType::Material, &[])]),
                condition("b", vec![rule(ConditionRuleType::Material, &[])]),
            ],
            ordered_conditions: None,
        };
        assert!(has_duplicate_rules(&simple));
        let across = ScoutfishQueryState {
            mode: QueryMode::Sequence,
            conditions: vec![
                condition("a", vec![rule(ConditionRuleType::Material, &[])]),
                condition("b", vec![rule(ConditionRuleType::Material, &[])]),
            ],
            ordered_conditions: None,
        };
        assert!(!has_duplicate_rules(&across));
        let within = ScoutfishQueryState {
            mode: QueryMode::Sequence,
            conditions: vec![condition(
                "a",
                vec![
                    rule(ConditionRuleType::Material, &[]),
                    rule(ConditionRuleType::Material, &[]),
                ],
            )],
            ordered_conditions: None,
        };
        assert!(has_duplicate_rules(&within));
    }

    #[test]
    fn change_query_mode_flattens_and_restores_ordered_steps() {
        let ordered = vec![
            condition("a", vec![rule(ConditionRuleType::Material, &["1"])]),
            condition("b", vec![rule(ConditionRuleType::Stm, &["white"])]),
        ];
        let state = ScoutfishQueryState {
            mode: QueryMode::Sequence,
            conditions: ordered.clone(),
            ordered_conditions: None,
        };
        let next = change_query_mode(&state, QueryMode::Simple);
        assert_eq!(next.mode, QueryMode::Simple);
        assert_eq!(next.ordered_conditions.as_deref(), Some(ordered.as_slice()));
        assert_eq!(next.conditions.len(), 1);
        assert_eq!(next.conditions[0].id, "a");
        assert_eq!(
            next.conditions[0].rules,
            vec![
                rule(ConditionRuleType::Material, &["1"]),
                rule(ConditionRuleType::Stm, &["white"]),
            ]
        );
        let restored = change_query_mode(&next, QueryMode::Sequence);
        assert_eq!(restored.mode, QueryMode::Sequence);
        assert_eq!(restored.conditions, ordered);

        let single = ScoutfishQueryState {
            mode: QueryMode::Sequence,
            conditions: vec![condition(
                "a",
                vec![rule(ConditionRuleType::Material, &["1"])],
            )],
            ordered_conditions: None,
        };
        let next = change_query_mode(&single, QueryMode::Simple);
        assert_eq!(next.conditions, single.conditions);
        assert_eq!(next.ordered_conditions.as_ref().map(Vec::len), Some(1));

        let seq = ScoutfishQueryState {
            mode: QueryMode::Sequence,
            conditions: vec![condition("a", vec![])],
            ordered_conditions: None,
        };
        let streak = change_query_mode(&seq, QueryMode::Streak);
        assert_eq!(streak.mode, QueryMode::Streak);
        assert_eq!(streak.conditions, seq.conditions);

        let simple = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition("a", vec![rule(ConditionRuleType::Pass, &[])])],
            ordered_conditions: None,
        };
        let streak = change_query_mode(&simple, QueryMode::Streak);
        assert_eq!(streak.mode, QueryMode::Streak);
        assert_eq!(streak.conditions, simple.conditions);

        let simple_again = change_query_mode(&simple, QueryMode::Simple);
        assert_eq!(simple_again.mode, QueryMode::Simple);
        assert_eq!(simple_again.conditions, simple.conditions);
    }

    #[test]
    fn build_json_matches_shipping_cases() {
        let json = |state| build_scoutfish_json(&state).map(Value::Object);
        let duplicate = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition(
                "a",
                vec![
                    rule(ConditionRuleType::Material, &[]),
                    rule(ConditionRuleType::Material, &[]),
                ],
            )],
            ordered_conditions: None,
        };
        assert!(json(duplicate).is_none());

        let empty = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition("a", vec![rule(ConditionRuleType::Material, &[])])],
            ordered_conditions: None,
        };
        assert!(json(empty).is_none());

        let collapsed = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition(
                "a",
                vec![
                    rule(ConditionRuleType::Material, &["queen"]),
                    rule(ConditionRuleType::Stm, &["white"]),
                ],
            )],
            ordered_conditions: None,
        };
        assert_eq!(
            json(collapsed).unwrap(),
            serde_json::json!({"material": "queen", "stm": "white"})
        );

        let multi = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition(
                "a",
                vec![rule(ConditionRuleType::Material, &["queen", "rook"])],
            )],
            ordered_conditions: None,
        };
        assert_eq!(
            json(multi).unwrap(),
            serde_json::json!({"material": ["queen", "rook"]})
        );
        let single = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition(
                "a",
                vec![rule(ConditionRuleType::Imbalance, &["queen"])],
            )],
            ordered_conditions: None,
        };
        assert_eq!(
            json(single).unwrap(),
            serde_json::json!({"imbalance": "queen"})
        );

        let moved = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition(
                "a",
                vec![rule(ConditionRuleType::Moved, &["e4"])],
            )],
            ordered_conditions: None,
        };
        assert_eq!(json(moved).unwrap(), serde_json::json!({"moved": "e4"}));
        let captured = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition("b", vec![rule(ConditionRuleType::Captured, &[])])],
            ordered_conditions: None,
        };
        assert_eq!(json(captured).unwrap(), serde_json::json!({"captured": ""}));

        let skipped_stm = ScoutfishQueryState {
            mode: QueryMode::Simple,
            conditions: vec![condition(
                "a",
                vec![
                    rule(ConditionRuleType::Stm, &[]),
                    rule(ConditionRuleType::Pass, &[]),
                ],
            )],
            ordered_conditions: None,
        };
        assert_eq!(json(skipped_stm).unwrap(), serde_json::json!({"pass": ""}));

        let sequence = ScoutfishQueryState {
            mode: QueryMode::Sequence,
            conditions: vec![
                condition("a", vec![rule(ConditionRuleType::Material, &["queen"])]),
                condition("b", vec![rule(ConditionRuleType::Stm, &["black"])]),
            ],
            ordered_conditions: None,
        };
        assert_eq!(
            json(sequence).unwrap(),
            serde_json::json!({"sequence": [{"material": "queen"}, {"stm": "black"}]})
        );
        let streak = ScoutfishQueryState {
            mode: QueryMode::Streak,
            conditions: vec![condition(
                "a",
                vec![rule(ConditionRuleType::Material, &["queen"])],
            )],
            ordered_conditions: None,
        };
        assert_eq!(
            build_scoutfish_json_string(&streak).unwrap(),
            r#"{"streak":[{"material":"queen"}]}"#
        );
    }

    #[test]
    fn piece_count_helpers_match_piece_input() {
        assert_eq!(counted_pieces().count(), 5);
        let counts = parse_piece_counts("KQRBNPqq");
        assert_eq!(counts, [1, 3, 1, 1, 1, 1]);
        assert_eq!(serialize_piece_counts(&counts), "KQQQRBNP");
        let (white, black) = parse_material("KQRKPP");
        assert_eq!(white, [0, 1, 1, 0, 0, 0]);
        assert_eq!(black, [0, 0, 0, 0, 0, 2]);
        assert_eq!(build_material(&white, &black), "KQRKPP");
        let (white, black) = parse_imbalance("QRvpp");
        assert_eq!(white, [0, 1, 1, 0, 0, 0]);
        assert_eq!(black, [0, 0, 0, 0, 0, 2]);
        assert_eq!(build_imbalance(&white, &black), "QRvPP");
        assert_eq!(build_imbalance(&[0; 6], &[0; 6]), "");
        let (white, black) = parse_imbalance("BN");
        assert_eq!(white, [0, 0, 0, 1, 1, 0]);
        assert_eq!(black, [0; 6]);
    }
}

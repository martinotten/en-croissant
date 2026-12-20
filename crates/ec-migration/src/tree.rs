//! Converts persisted Tauri tree sessions (`TreeState`, version 0) into
//! `ec_domain::Tree` values, preserving moves, variations, comments, NAGs,
//! eval/clock markup and basic Chessground arrows/circles.
//!
//! The legacy Chessground sentinel square `a0` from older persisted shapes is
//! recognised as valid input but skipped individually (reported) because GPUI
//! only accepts real board squares.

use std::fmt;

use ec_domain::{Tree, INITIAL_FEN};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::keys::find_credential_path;
use crate::preferences::ImportedTree;
use crate::report::{ImportReport, SkipReason, UnsupportedKind};

pub const TREE_SESSION_VERSION: u32 = 0;
const MAX_TREE_NODES: usize = 100_000;
const MAX_TREE_DEPTH: usize = 512;

/// Stored shape from `src/domain/tree/shape.ts`, including the legacy `a0`
/// Chessground sentinel square.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BoardShape {
    pub orig: String,
    #[serde(default)]
    pub dest: Option<String>,
    #[serde(default)]
    pub brush: Option<String>,
    #[serde(default)]
    pub modifiers: Option<ShapeModifiers>,
    #[serde(default)]
    pub piece: Option<ShapePiece>,
    #[serde(default)]
    pub custom_svg: Option<ShapeCustomSvg>,
    #[serde(default)]
    pub label: Option<ShapeLabel>,
    #[serde(default)]
    pub below: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShapeModifiers {
    #[serde(default)]
    pub line_width: Option<f64>,
    #[serde(default)]
    pub hilite: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShapePiece {
    pub role: String,
    pub color: String,
    #[serde(default)]
    pub scale: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShapeCustomSvg {
    pub html: String,
    #[serde(default)]
    pub center: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShapeLabel {
    pub text: String,
    #[serde(default)]
    pub fill: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapeIssue {
    LegacySentinel(String),
    InvalidSquare(String),
    InvalidBrush(String),
}

impl fmt::Display for ShapeIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShapeIssue::LegacySentinel(square) => {
                write!(
                    f,
                    "legacy Chessground sentinel square `{square}` is not a GPUI square"
                )
            }
            ShapeIssue::InvalidSquare(square) => write!(f, "invalid board square `{square}`"),
            ShapeIssue::InvalidBrush(brush) => write!(f, "unknown shape brush `{brush}`"),
        }
    }
}

impl std::error::Error for ShapeIssue {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeMarkup {
    pub color: char,
    pub orig: String,
    pub dest: Option<String>,
}

fn validate_square(square: &str) -> Result<(), ShapeIssue> {
    if square == "a0" {
        return Err(ShapeIssue::LegacySentinel(square.to_string()));
    }
    let bytes = square.as_bytes();
    if bytes.len() == 2 && (b'a'..=b'h').contains(&bytes[0]) && (b'1'..=b'8').contains(&bytes[1]) {
        Ok(())
    } else {
        Err(ShapeIssue::InvalidSquare(square.to_string()))
    }
}

/// Validates a persisted BoardShape and converts it to the basic GPUI
/// arrow/circle representation (color plus squares).
pub fn classify_board_shape(shape: &BoardShape) -> Result<ShapeMarkup, ShapeIssue> {
    validate_square(&shape.orig)?;
    if let Some(dest) = &shape.dest {
        validate_square(dest)?;
    }
    let brush = shape
        .brush
        .as_deref()
        .ok_or_else(|| ShapeIssue::InvalidBrush("<missing>".to_string()))?;
    let color = match brush.trim().to_ascii_lowercase().as_str() {
        "green" | "g" => 'G',
        "red" | "r" => 'R',
        "yellow" | "y" => 'Y',
        "blue" | "b" => 'B',
        other => return Err(ShapeIssue::InvalidBrush(other.to_string())),
    };
    Ok(ShapeMarkup {
        color,
        orig: shape.orig.clone(),
        dest: shape.dest.clone(),
    })
}

/// Parsed `treeSessionStorage[tabId]` value (`{ version, state }`).
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredTree {
    #[serde(default)]
    pub version: Option<u32>,
    pub state: Value,
}

/// Parses a raw stored tree session JSON string, rejecting unknown versions
/// and unknown top-level fields.
pub fn parse_stored_tree(raw: &str) -> Result<StoredTree, String> {
    let tree: StoredTree =
        serde_json::from_str(raw).map_err(|error| format!("invalid tree session JSON: {error}"))?;
    match tree.version {
        None | Some(TREE_SESSION_VERSION) => Ok(tree),
        Some(version) => Err(format!(
            "unsupported tree session version {version} (expected {TREE_SESSION_VERSION})"
        )),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TauriTreeState {
    #[serde(default)]
    dirty: bool,
    #[serde(default)]
    position: Vec<usize>,
    root: TauriTreeNode,
    #[serde(default)]
    headers: Option<Value>,
    #[serde(default)]
    report: Option<Value>,
    #[serde(rename = "practicePath", default)]
    practice_path: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TauriTreeNode {
    fen: String,
    #[serde(rename = "move", default)]
    _mv: Option<Value>,
    #[serde(default)]
    san: Option<String>,
    #[serde(default)]
    children: Vec<TauriTreeNode>,
    #[serde(default)]
    score: Option<TauriScore>,
    #[serde(default)]
    depth: Option<i64>,
    #[serde(default)]
    half_moves: Option<u32>,
    #[serde(default)]
    shapes: Vec<BoardShape>,
    #[serde(default)]
    annotations: Vec<String>,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    clock: Option<f64>,
    #[serde(default)]
    elapsed_time: Option<f64>,
    #[serde(default)]
    unknown_nags: Option<Vec<i64>>,
    #[serde(default)]
    starting_comments: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TauriScore {
    value: TauriScoreValue,
    #[serde(default)]
    wdl: Option<[f64; 3]>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TauriScoreValue {
    #[serde(rename = "type")]
    kind: String,
    value: f64,
}

#[derive(Default)]
struct PendingReport {
    skipped: Vec<(String, SkipReason)>,
    unsupported: Vec<(String, UnsupportedKind, String)>,
}

impl PendingReport {
    fn skip(&mut self, key: impl Into<String>, reason: SkipReason) {
        self.skipped.push((key.into(), reason));
    }

    fn unsupported(&mut self, key: impl Into<String>, kind: UnsupportedKind, reason: String) {
        self.unsupported.push((key.into(), kind, reason));
    }

    fn commit(self, report: &mut ImportReport) {
        for (key, reason) in self.skipped {
            report.push_skipped(key, reason);
        }
        for (key, kind, reason) in self.unsupported {
            report.push_unsupported(key, kind, reason);
        }
    }
}

struct BuildContext<'a> {
    base_key: &'a str,
    node_count: usize,
    pending: PendingReport,
}

impl<'a> BuildContext<'a> {
    fn key(&self, suffix: impl AsRef<str>) -> String {
        format!("{}.{}", self.base_key, suffix.as_ref())
    }
}

fn annotation_to_nag(annotation: &str) -> Option<u16> {
    Some(match annotation {
        "!" => 1,
        "?" => 2,
        "!!" => 3,
        "??" => 4,
        "!?" => 5,
        "?!" => 6,
        "□" => 7,
        "⊗" => 9,
        "=" => 10,
        "∞" => 13,
        "⩲" => 14,
        "⩱" => 15,
        "±" => 16,
        "∓" => 17,
        "+-" => 18,
        "-+" => 19,
        "⨀" => 22,
        "↑↑" => 32,
        "↑" => 36,
        "→" => 40,
        "=∞" => 44,
        "⇆" => 132,
        "⊕" => 138,
        "∆" => 140,
        "N" => 146,
        _ => return None,
    })
}

fn escape_tag(value: &str) -> Option<String> {
    if value
        .chars()
        .any(|character| character == '\0' || character.is_control())
    {
        return None;
    }
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character == '\\' || character == '"' {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    Some(escaped)
}

fn sanitize_comment(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '{' => '(',
            '}' => ')',
            character if character == '\n' || character == '\t' => character,
            character if character.is_control() => ' ',
            character => character,
        })
        .collect()
}

fn format_clock(seconds: f64) -> Option<String> {
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    let hours = (seconds / 3600.0).floor() as u64;
    let minutes = ((seconds % 3600.0) / 60.0).floor() as u64;
    let remaining = seconds - (hours as f64) * 3600.0 - (minutes as f64) * 60.0;
    Some(format!("{hours}:{minutes:02}:{remaining:05.3}"))
}

fn format_eval_number(value: f64) -> Option<String> {
    if !value.is_finite() {
        return None;
    }
    if value.fract() == 0.0 {
        Some(format!("{}", value as i64))
    } else {
        let mut text = format!("{value:.3}");
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.pop();
        }
        Some(text)
    }
}

fn push_token(out: &mut String, token: &str) {
    if !out.is_empty() && !out.ends_with('(') {
        out.push(' ');
    }
    out.push_str(token);
}

fn push_comment(out: &mut String, content: &str) {
    if content.is_empty() {
        return;
    }
    push_token(out, &format!("{{{content}}}"));
}

fn write_node_markup(
    ctx: &mut BuildContext<'_>,
    node: &TauriTreeNode,
    index_path: &str,
    markup: &mut Vec<String>,
) {
    if let Some(score) = &node.score {
        let value = score.value.value;
        match score.value.kind.as_str() {
            "cp" => {
                if let Some(formatted) = format_eval_number(value) {
                    if let Some(depth) = node.depth {
                        if depth >= 0 {
                            markup.push(format!("[%eval {formatted},{depth}]"));
                        }
                    } else {
                        markup.push(format!("[%eval {formatted}]"));
                    }
                } else {
                    ctx.pending.skip(
                        ctx.key(format!("{index_path}.score")),
                        SkipReason::InvalidValue("non-finite evaluation".into()),
                    );
                }
            }
            "mate" => {
                if value.fract() == 0.0 && value >= i32::MIN as f64 && value <= i32::MAX as f64 {
                    let mate = value as i32;
                    if let Some(depth) = node.depth.filter(|depth| *depth >= 0) {
                        markup.push(format!("[%eval #{mate},{depth}]"));
                    } else {
                        markup.push(format!("[%eval #{mate}]"));
                    }
                } else {
                    ctx.pending.skip(
                        ctx.key(format!("{index_path}.score")),
                        SkipReason::InvalidValue("mate score must be an integer".into()),
                    );
                }
            }
            other => {
                ctx.pending.unsupported(
                    ctx.key(format!("{index_path}.score")),
                    UnsupportedKind::NotYetSupported,
                    format!("GPUI eval markup cannot represent `{other}` scores"),
                );
            }
        }
        if let Some(wdl) = score.wdl {
            if wdl.iter().any(|value| !value.is_finite() || *value < 0.0) {
                ctx.pending.skip(
                    ctx.key(format!("{index_path}.wdl")),
                    SkipReason::InvalidValue("invalid WDL tuple".into()),
                );
            }
        }
    }
    if let Some(elapsed) = node.elapsed_time {
        if let Some(formatted) = format_clock(elapsed) {
            markup.push(format!("[%emt {formatted}]"));
        } else {
            ctx.pending.skip(
                ctx.key(format!("{index_path}.elapsedTime")),
                SkipReason::InvalidValue("invalid elapsed time".into()),
            );
        }
    }
    if let Some(clock) = node.clock {
        if let Some(formatted) = format_clock(clock) {
            markup.push(format!("[%clk {formatted}]"));
        } else {
            ctx.pending.skip(
                ctx.key(format!("{index_path}.clock")),
                SkipReason::InvalidValue("invalid clock time".into()),
            );
        }
    }

    let mut circles: Vec<String> = Vec::new();
    let mut arrows: Vec<String> = Vec::new();
    for (shape_index, shape) in node.shapes.iter().enumerate() {
        match classify_board_shape(shape) {
            Ok(markup) => {
                if let Some(dest) = markup.dest {
                    arrows.push(format!("{}{}{}", markup.color, markup.orig, dest));
                } else {
                    circles.push(format!("{}{}", markup.color, markup.orig));
                }
            }
            Err(issue) => {
                ctx.pending.skip(
                    ctx.key(format!("{index_path}.shapes[{shape_index}]")),
                    SkipReason::InvalidValue(issue.to_string()),
                );
            }
        }
    }
    if !circles.is_empty() {
        markup.push(format!("[%csl {}]", circles.join(",")));
    }
    if !arrows.is_empty() {
        markup.push(format!("[%cal {}]", arrows.join(",")));
    }
}

fn write_comment(
    ctx: &mut BuildContext<'_>,
    node: &TauriTreeNode,
    index_path: &str,
    out: &mut String,
) {
    let mut markup: Vec<String> = Vec::new();
    write_node_markup(ctx, node, index_path, &mut markup);
    let mut content = markup.join(" ");
    if !node.comment.is_empty() {
        if !content.is_empty() {
            content.push(' ');
        }
        content.push_str(&sanitize_comment(&node.comment));
    }
    push_comment(out, &content);
}

fn write_node(
    ctx: &mut BuildContext<'_>,
    node: &TauriTreeNode,
    index_path: &str,
    half_moves: u32,
    line_start: bool,
    out: &mut String,
) -> Result<(), String> {
    if let Some(starting_comments) = &node.starting_comments {
        for comment in starting_comments {
            push_comment(out, &sanitize_comment(comment));
        }
    }
    if let Some(san) = &node.san {
        let san = san.trim();
        if san.is_empty() {
            return Err("non-root node has an empty SAN".into());
        }
        if san.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || matches!(character, '{' | '}' | '(' | ')')
        }) {
            return Err(format!("invalid SAN `{san}`"));
        }
        let is_black = half_moves.is_multiple_of(2);
        let move_number = half_moves.div_ceil(2);
        let token = if is_black {
            if line_start {
                format!("{move_number}... {san}")
            } else {
                san.to_string()
            }
        } else {
            format!("{move_number}. {san}")
        };
        push_token(out, &token);

        for annotation in &node.annotations {
            if annotation.is_empty() {
                continue;
            }
            match annotation_to_nag(annotation) {
                Some(nag) => push_token(out, &format!("${nag}")),
                None => ctx.pending.skip(
                    ctx.key(format!("{index_path}.annotations")),
                    SkipReason::InvalidValue(format!("unknown annotation `{annotation}`")),
                ),
            }
        }
        if let Some(unknown_nags) = &node.unknown_nags {
            for nag in unknown_nags {
                if !(0..=u16::MAX as i64).contains(nag) {
                    ctx.pending.skip(
                        ctx.key(format!("{index_path}.unknownNags")),
                        SkipReason::InvalidValue(format!("invalid NAG `{nag}`")),
                    );
                } else if !node
                    .annotations
                    .iter()
                    .any(|annotation| annotation_to_nag(annotation) == Some(*nag as u16))
                {
                    push_token(out, &format!("${nag}"));
                }
            }
        }
        write_comment(ctx, node, index_path, out);
    } else if !node.comment.is_empty() || !node.shapes.is_empty() || node.score.is_some() {
        write_comment(ctx, node, index_path, out);
    }
    Ok(())
}

fn write_children(
    ctx: &mut BuildContext<'_>,
    parent: &TauriTreeNode,
    index_path: &str,
    parent_half_moves: u32,
    line_start: bool,
    depth: usize,
    out: &mut String,
) -> Result<(), String> {
    if depth > MAX_TREE_DEPTH {
        return Err("tree exceeds the maximum variation depth".into());
    }
    let Some((main, alternatives)) = parent.children.split_first() else {
        return Ok(());
    };
    let main_path = format!("{index_path}.children[0]");
    let main_half = main.half_moves.unwrap_or(parent_half_moves + 1);
    write_node(ctx, main, &main_path, main_half, line_start, out)?;
    for (offset, alternative) in alternatives.iter().enumerate() {
        let alt_path = format!("{index_path}.children[{}]", offset + 1);
        out.push('(');
        let alt_half = alternative.half_moves.unwrap_or(parent_half_moves + 1);
        write_node(ctx, alternative, &alt_path, alt_half, true, out)?;
        write_children(ctx, alternative, &alt_path, alt_half, false, depth + 1, out)?;
        out.push(')');
    }
    write_children(ctx, main, &main_path, main_half, false, depth + 1, out)?;
    Ok(())
}

fn count_nodes(
    node: &TauriTreeNode,
    ctx: &mut BuildContext<'_>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_TREE_DEPTH {
        return Err("tree exceeds the maximum variation depth".into());
    }
    ctx.node_count += 1;
    if ctx.node_count > MAX_TREE_NODES {
        return Err(format!("tree exceeds the {MAX_TREE_NODES}-node limit"));
    }
    for child in &node.children {
        count_nodes(child, ctx, depth + 1)?;
    }
    Ok(())
}

fn extract_headers(
    headers: Option<&Value>,
    root_fen: &str,
    ctx: &mut BuildContext<'_>,
) -> Vec<(String, String)> {
    let mut tags: Vec<(String, String)> = Vec::new();
    let mut event = String::new();
    let mut site = String::new();
    let mut white = String::new();
    let mut black = String::new();
    let mut result = "*".to_string();
    let mut other: Vec<(String, String)> = Vec::new();
    if let Some(value) = headers {
        if let Value::Object(map) = value {
            let read_string = |map: &serde_json::Map<String, Value>,
                               field: &str,
                               ctx: &mut BuildContext<'_>|
             -> Option<String> {
                let value = map.get(field)?;
                match value {
                    Value::String(text) => Some(text.clone()),
                    Value::Null => None,
                    _ => {
                        ctx.pending.skip(
                            ctx.key(format!("headers.{field}")),
                            SkipReason::InvalidValue("header must be a string".into()),
                        );
                        None
                    }
                }
            };
            if let Some(value) = read_string(map, "event", ctx) {
                event = value;
            }
            if let Some(value) = read_string(map, "site", ctx) {
                site = value;
            }
            if let Some(value) = read_string(map, "white", ctx) {
                white = value;
            }
            if let Some(value) = read_string(map, "black", ctx) {
                black = value;
            }
            if let Some(value) = read_string(map, "result", ctx) {
                if matches!(value.as_str(), "1-0" | "0-1" | "1/2-1/2" | "*") {
                    result = value;
                } else {
                    ctx.pending.skip(
                        ctx.key("headers.result"),
                        SkipReason::InvalidValue(format!("invalid result `{value}`")),
                    );
                }
            }
            for (field, tag) in [
                ("date", "Date"),
                ("round", "Round"),
                ("time_control", "TimeControl"),
                ("white_time_control", "WhiteTimeControl"),
                ("black_time_control", "BlackTimeControl"),
                ("eco", "ECO"),
                ("variant", "Variant"),
            ] {
                if let Some(value) = read_string(map, field, ctx) {
                    if !value.is_empty() {
                        other.push((tag.to_string(), value));
                    }
                }
            }
            for field in ["white_elo", "black_elo"] {
                if let Some(value) = map.get(field) {
                    if value.is_null() {
                        continue;
                    }
                    match value {
                        Value::Number(number) if number.is_i64() || number.is_u64() => {
                            let tag = if field == "white_elo" {
                                "WhiteElo"
                            } else {
                                "BlackElo"
                            };
                            other.push((tag.to_string(), number.to_string()));
                        }
                        _ => ctx.pending.skip(
                            ctx.key(format!("headers.{field}")),
                            SkipReason::InvalidValue("elo header must be an integer".into()),
                        ),
                    }
                }
            }
            if let Some(Value::Object(extra)) = map.get("other") {
                for (key, value) in extra {
                    match value {
                        Value::String(text) => {
                            if key.is_empty()
                                || !key.bytes().all(|byte| {
                                    byte.is_ascii_graphic() && byte != b'"' && byte != b']'
                                })
                            {
                                ctx.pending.skip(
                                    ctx.key(format!("headers.other.{key}")),
                                    SkipReason::InvalidValue("invalid PGN tag name".into()),
                                );
                            } else {
                                other.push((key.clone(), text.clone()));
                            }
                        }
                        _ => ctx.pending.skip(
                            ctx.key(format!("headers.other.{key}")),
                            SkipReason::InvalidValue("extra header must be a string".into()),
                        ),
                    }
                }
            }
        } else {
            ctx.pending.skip(
                ctx.key("headers"),
                SkipReason::InvalidValue("headers must be an object".into()),
            );
        }
    }

    let mut push_tag = |name: &str, value: &str, ctx: &mut BuildContext<'_>| match escape_tag(value)
    {
        Some(escaped) => tags.push((name.to_string(), escaped)),
        None => ctx.pending.skip(
            ctx.key(format!("headers.{name}")),
            SkipReason::InvalidValue("header contains control characters".into()),
        ),
    };
    push_tag("Event", &event, ctx);
    push_tag("Site", &site, ctx);
    push_tag("White", &white, ctx);
    push_tag("Black", &black, ctx);
    push_tag("Result", &result, ctx);
    for (name, value) in other {
        if tags.iter().any(|(existing, _)| existing == &name) {
            continue;
        }
        match escape_tag(&value) {
            Some(escaped) => tags.push((name, escaped)),
            None => ctx.pending.skip(
                ctx.key(format!("headers.{name}")),
                SkipReason::InvalidValue("header contains control characters".into()),
            ),
        }
    }
    let trimmed_fen = root_fen.trim();
    if trimmed_fen != INITIAL_FEN {
        tags.push(("SetUp".to_string(), "1".to_string()));
        match escape_tag(trimmed_fen) {
            Some(escaped) => tags.push(("FEN".to_string(), escaped)),
            None => ctx.pending.skip(
                ctx.key("headers.fen"),
                SkipReason::InvalidValue("FEN contains control characters".into()),
            ),
        }
    }
    tags
}

struct BuiltTree {
    tree: Tree,
    practice_path: Option<Vec<usize>>,
    dirty: bool,
    position: Vec<usize>,
}

fn build_pgn(stored: &StoredTree, ctx: &mut BuildContext<'_>) -> Result<BuiltTree, String> {
    let state: TauriTreeState = serde_json::from_value(stored.state.clone())
        .map_err(|error| format!("invalid tree state: {error}"))?;
    if let Some(report) = &state.report {
        if !report.is_object() {
            ctx.pending.skip(
                ctx.key("state.report"),
                SkipReason::InvalidValue("report state must be an object".into()),
            );
        }
    }
    let root_fen = state.root.fen.trim();
    if root_fen.is_empty() {
        return Err("root node has an empty FEN".into());
    }
    count_nodes(&state.root, ctx, 0)?;

    let mut practice_path: Option<Vec<usize>> = None;
    match &state.practice_path {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            let mut path = Vec::with_capacity(items.len());
            let mut valid = true;
            for item in items {
                match item.as_u64().and_then(|value| usize::try_from(value).ok()) {
                    Some(index) => path.push(index),
                    None => {
                        valid = false;
                        break;
                    }
                }
            }
            if valid {
                practice_path = Some(path);
            } else {
                ctx.pending.skip(
                    ctx.key("state.practicePath"),
                    SkipReason::InvalidValue("practicePath must be an array of indices".into()),
                );
            }
        }
        Some(_) => ctx.pending.skip(
            ctx.key("state.practicePath"),
            SkipReason::InvalidValue("practicePath must be an array or null".into()),
        ),
    }
    // Cross-check with the ec-practice persistence parser used by the native
    // practice layer; it validates the same stored shape.
    let raw_stored = serde_json::to_string(stored).map_err(|error| error.to_string())?;
    let ec_practice_path = ec_practice::parse_tree_session_practice(&raw_stored)
        .and_then(|session| session.practice_path);
    if practice_path.is_some() && ec_practice_path != practice_path {
        ctx.pending.skip(
            ctx.key("state.practicePath"),
            SkipReason::InvalidValue("practice path rejected by ec-practice".into()),
        );
        practice_path = None;
    }

    let tags = extract_headers(state.headers.as_ref(), root_fen, ctx);
    let mut movetext = String::new();
    if !state.root.comment.is_empty() {
        push_comment(&mut movetext, &sanitize_comment(&state.root.comment));
    }
    if !state.root.shapes.is_empty() || state.root.score.is_some() {
        let mut markup = Vec::new();
        write_node_markup(ctx, &state.root, "state.root", &mut markup);
        push_comment(&mut movetext, &markup.join(" "));
    }
    let root_half = state.root.half_moves.unwrap_or(0);
    write_children(
        ctx,
        &state.root,
        "state.root",
        root_half,
        true,
        0,
        &mut movetext,
    )?;
    if movetext.is_empty() || !movetext.ends_with(' ') {
        // A result token always terminates the movetext.
    }
    let result = tags
        .iter()
        .find(|(name, _)| name == "Result")
        .map(|(_, value)| value.replace("\\\"", "\"").replace("\\\\", "\\"))
        .unwrap_or_else(|| "*".to_string());
    let result = match result.as_str() {
        "1-0" | "0-1" | "1/2-1/2" | "*" => result,
        _ => "*".to_string(),
    };
    push_token(&mut movetext, &result);

    let mut pgn = String::new();
    for (name, value) in &tags {
        pgn.push('[');
        pgn.push_str(name);
        pgn.push_str(" \"");
        pgn.push_str(value);
        pgn.push_str("\"]\n");
    }
    if !tags.is_empty() {
        pgn.push('\n');
    }
    pgn.push_str(&movetext);
    pgn.push('\n');

    let tree = Tree::parse(&pgn).map_err(|error| format!("PGN conversion failed: {error}"))?;
    Ok(BuiltTree {
        tree,
        practice_path,
        dirty: state.dirty,
        position: state.position,
    })
}

/// Converts one stored tree session value into an [`ImportedTree`], reporting
/// skipped sub-values individually. Only the tree itself failing validation is
/// an error (`SkipReason::InvalidTree`).
pub fn plan_tree_session(
    value: &Value,
    base_key: &str,
    report: &mut ImportReport,
) -> Result<ImportedTree, SkipReason> {
    let object = value
        .as_object()
        .ok_or_else(|| SkipReason::InvalidTree("tree session must be an object".into()))?;
    for key in object.keys() {
        if key != "version" && key != "state" {
            return Err(SkipReason::InvalidTree(format!(
                "unknown field `{key}` in tree session"
            )));
        }
    }
    if let Some(path) = find_credential_path(value, "$") {
        let _ = path;
        return Err(SkipReason::CredentialRejected);
    }
    match object.get("version") {
        None | Some(Value::Null) => {}
        Some(value) => match value.as_u64() {
            Some(0) => {}
            Some(version) => {
                return Err(SkipReason::UnsupportedTreeVersion(
                    u32::try_from(version).unwrap_or(u32::MAX),
                ));
            }
            None => {
                return Err(SkipReason::InvalidTree(
                    "tree session version must be a non-negative integer".into(),
                ));
            }
        },
    }
    let state = object
        .get("state")
        .cloned()
        .ok_or_else(|| SkipReason::InvalidTree("tree session is missing `state`".into()))?;
    if !state.is_object() {
        return Err(SkipReason::InvalidTree(
            "tree session `state` must be an object".into(),
        ));
    }
    let stored = StoredTree {
        version: Some(TREE_SESSION_VERSION),
        state,
    };
    let mut ctx = BuildContext {
        base_key,
        node_count: 0,
        pending: PendingReport::default(),
    };
    let built = match build_pgn(&stored, &mut ctx) {
        Ok(result) => result,
        Err(reason) => {
            return Err(SkipReason::InvalidTree(reason));
        }
    };
    let node_count = built.tree.nodes().len();
    ctx.pending.commit(report);
    report.push_imported(
        base_key,
        format!(
            "converted tree session to ec-domain PGN ({node_count} nodes, dirty={})",
            built.dirty
        ),
    );
    Ok(ImportedTree {
        tree: built.tree,
        dirty: built.dirty,
        position: built.position,
        practice_path: built.practice_path,
    })
}

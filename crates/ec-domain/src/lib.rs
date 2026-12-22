//! Pure chess domain layer for En Croissant.
//!
//! This crate owns the editable move tree used by the native UI: annotated
//! nested PGN parsing, board positions and legal moves, navigation, and move
//! edits. It intentionally has no UI, storage, or engine dependencies.

use std::fmt;
use std::io::Cursor;
use std::ops::ControlFlow;
use std::str::FromStr;

use pgn_reader::reader::ReaderBuilder;
use pgn_reader::{Nag, RawComment, RawTag, SanPlus as PgnSanPlus, Skip, Visitor};
use shakmaty::fen::Fen;
use shakmaty::san::SanPlus;
use shakmaty::uci::UciMove;
use shakmaty::{CastlingMode, Chess, EnPassantMode, Move, Position};

mod analysis;
pub mod eval_arrows;
pub mod lan;
pub mod material;
pub mod report;
mod source;

pub use analysis::{
    annotation_nag, get_accuracy, get_annotation, get_cp_loss, get_win_chance, normalize_score,
    AnalysisMove, AnalysisStep, ApplyOptions, MoveAnalysisLike, ScoreValue,
};
pub use eval_arrows::{build_eval_arrows, EvalArrow, EvalArrowBrush, EvalLine};
pub use lan::{force_en_passant_moves, make_lan, move_endpoints, move_uci};
pub use material::{
    get_material_diff, material_display, MaterialDiff, MaterialDisplay, PiecesCount,
};
pub use report::{
    annotation_for_nag, annotation_info, annotations_from_nags, backrank_sparse,
    basic_annotation_index, eval_chart_series, eval_chart_series_with_wdl, get_game_phases,
    get_game_phases_for_tree, get_game_stats, gradient_offset, harmonic_mean, is_basic_annotation,
    majors_and_minors, mean, mixedness, mixedness_region_score, node_score, node_wdl,
    parse_eval_comment, resolve_mate_score, AnnotationGroup, AnnotationInfo, AnnotationRow,
    EvalChartMode, EvalChartPlotValue, EvalChartPoint, EvalChartSeries, GamePhase, GamePhases,
    GameStats, PhaseMarker, TerminalKind, ADVANTAGE_ANNOTATIONS, ANNOTATION_INFO,
    BASIC_ANNOTATIONS, ENDGAME_LABEL_KEY, EXTRA_ANNOTATIONS, INITIAL_SCORE, MIDDLEGAME_LABEL_KEY,
};
pub use source::unsupported_content;

/// Standard initial position FEN.
pub const INITIAL_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

/// Error returned by [`Tree`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TreeError {
    /// A FEN string could not be parsed into a valid standard chess position.
    InvalidFen(String),
    /// A move was syntactically invalid or illegal in the current position.
    IllegalMove(String),
    /// The game contains a null move (`--` or `Z0`), which the move tree
    /// cannot represent. The game is refused instead of dropping moves.
    NullMove,
    /// The PGN could not be read.
    Pgn(String),
    /// A comment contained a closing brace, which cannot be represented in PGN.
    InvalidComment(String),
    /// A PGN tag name was empty or contained characters not allowed in a tag.
    InvalidTag(String),
    /// A PGN tag value contained control characters or an invalid result token.
    InvalidTagValue(String),
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TreeError::InvalidFen(fen) => write!(f, "invalid FEN: {fen}"),
            TreeError::IllegalMove(mv) => write!(f, "illegal move: {mv}"),
            TreeError::NullMove => write!(
                f,
                "this game contains a null move (--), which is not supported yet"
            ),
            TreeError::Pgn(message) => write!(f, "invalid PGN: {message}"),
            TreeError::InvalidComment(comment) => {
                write!(f, "invalid comment: {comment}")
            }
            TreeError::InvalidTag(name) => write!(f, "invalid tag name: {name}"),
            TreeError::InvalidTagValue(value) => write!(f, "invalid tag value: {value}"),
        }
    }
}

impl std::error::Error for TreeError {}

/// One position in a [`Tree`]. The root has an empty `san`; every other node
/// is reached by playing `san` from its parent's position.
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// Standard algebraic notation of the move leading to this node. Empty on
    /// the root.
    pub san: String,
    /// Indices of child nodes. Index 0 is the mainline; later entries are
    /// variations.
    pub children: Vec<usize>,
    /// Comments preceding the first move of a variation.
    pub starting_comments: Vec<String>,
    /// Annotated comments attached to this node, in PGN order.
    pub comments: Vec<String>,
    /// Numeric annotation glyphs attached to this node, in PGN order.
    pub nags: Vec<u8>,
    /// Position after the move leading to this node (or the starting FEN for
    /// the root).
    pub fen: String,
    /// Engine evaluation from `[%eval ...]` markup or report analysis
    /// (White's point of view), matching React's `node.score.value`.
    pub score: Option<ScoreValue>,
    /// Engine WDL triple `[White, Draw, Black]` in tenths of a percent when
    /// the engine reports it, matching React's `node.score.wdl`. Kept in
    /// memory only: React's PGN export writes only the score, not WDL.
    pub wdl: Option<[u16; 3]>,
}

/// Options controlling PGN export (React `getPGN` options).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PgnOptions {
    pub comments: bool,
    pub glyphs: bool,
    pub variations: bool,
    pub extra_markups: bool,
}

impl Default for PgnOptions {
    fn default() -> Self {
        Self {
            comments: true,
            glyphs: true,
            variations: true,
            extra_markups: true,
        }
    }
}

/// An editable tree of chess positions.
#[derive(Clone, Debug, PartialEq)]
pub struct Tree {
    nodes: Vec<Node>,
    parents: Vec<Option<usize>>,
    current: usize,
    tags: Vec<(String, String)>,
    result: String,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new(INITIAL_FEN.to_string())
    }
}

impl Tree {
    fn new(root_fen: String) -> Self {
        Tree {
            nodes: vec![Node {
                san: String::new(),
                children: Vec::new(),
                starting_comments: Vec::new(),
                comments: Vec::new(),
                nags: Vec::new(),
                fen: root_fen,
                score: None,
                wdl: None,
            }],
            parents: vec![None],
            current: 0,
            tags: Vec::new(),
            result: "*".to_string(),
        }
    }

    /// Creates an empty tree rooted at `fen`.
    ///
    /// The FEN is validated, and non-standard starting positions include the
    /// `SetUp` and `FEN` tag pairs so serialized PGN preserves the setup.
    pub fn from_fen(fen: &str) -> Result<Self, TreeError> {
        let trimmed = fen.trim();
        position_from_fen(trimmed)?;
        let mut tree = Tree::new(trimmed.to_string());
        if trimmed != INITIAL_FEN {
            tree.tags.push(("SetUp".to_string(), "1".to_string()));
            tree.tags.push(("FEN".to_string(), trimmed.to_string()));
        }
        Ok(tree)
    }

    /// Parses the first game in an annotated PGN.
    ///
    /// Supports nested variations, comments (including long comments and
    /// comments before variations), numeric glyphs and symbolic NAGs, setup
    /// FEN headers, castling, promotions and custom starting positions.
    pub fn parse(pgn: &str) -> Result<Self, TreeError> {
        // pgn-reader needs a token terminator after a trailing NAG/header.
        let mut input = source::brace_line_comments(pgn);
        input.push('\n');
        let mut reader = ReaderBuilder::new(Cursor::new(input.as_bytes()))
            .set_supported_tag_line_length(1 << 20)
            .set_supported_comment_length(1 << 20)
            .finish();
        let mut visitor = PgnVisitor;
        match reader.read_game(&mut visitor) {
            Ok(Some(result)) => result,
            Ok(None) => Ok(Tree::default()),
            Err(err) => Err(TreeError::Pgn(err.to_string())),
        }
    }

    /// FEN of the current position.
    pub fn fen(&self) -> String {
        self.nodes[self.current].fen.clone()
    }

    /// Legal moves in the current position as standard UCI strings (for
    /// example `e2e4`, `e1g1`, `e7e8q`).
    pub fn legal_moves(&self) -> Vec<String> {
        let pos = position_from_fen(&self.nodes[self.current].fen)
            .expect("tree nodes always contain a valid position");
        pos.legal_moves()
            .iter()
            .map(|m| uci_in_position(&pos, *m))
            .collect()
    }

    /// Plays a move from the current position.
    ///
    /// The move may be written in SAN (`Nf3`, `O-O`, `e8=Q`) or UCI
    /// (`g1f3`, `e1g1`, `e7e8q`). If the resulting move already exists as a
    /// child, navigation selects it instead of creating a duplicate; otherwise
    /// a new child is appended and selected.
    pub fn play(&mut self, mv: &str) -> Result<(), TreeError> {
        let pos = position_from_fen(&self.nodes[self.current].fen)
            .expect("tree nodes always contain a valid position");
        let parsed = parse_move(&pos, mv)?;
        let san = SanPlus::from_move(pos.clone(), parsed).to_string();
        let child = self.add_move(self.current, parsed, san, &pos)?;
        self.current = child;
        Ok(())
    }

    /// Replaces the comment attached to the selected node.
    ///
    /// Existing comment markup tokens such as `[%eval ...]` or `[%clk ...]`
    /// are retained unless the new text supplies its own markup. Comments
    /// containing `}` are rejected because they cannot be serialized as PGN.
    pub fn set_comment(&mut self, text: String) -> Result<(), TreeError> {
        let text = text.trim().to_owned();
        if text.contains('}') {
            return Err(TreeError::InvalidComment(text));
        }
        let existing_markup: Vec<String> = self.nodes[self.current]
            .comments
            .iter()
            .flat_map(|comment| extract_comment_markup(comment))
            .collect();
        let comment = if text.contains("[%") || existing_markup.is_empty() {
            text
        } else if text.is_empty() {
            existing_markup.join(" ")
        } else {
            format!("{} {}", existing_markup.join(" "), text)
        };
        let node = &mut self.nodes[self.current];
        if comment.is_empty() {
            node.comments.clear();
        } else {
            node.comments = vec![comment];
        }
        sync_node_score(node);
        Ok(())
    }

    /// Toggle a PGN colored square (same endpoints) or arrow in the current
    /// position. Keep other tags and separate comment blocks intact.
    pub fn toggle_shape(&mut self, color: char, from: &str, to: &str) {
        let valid = |sq: &str| matches!(sq.as_bytes(), [b'a'..=b'h', b'1'..=b'8']);
        if !matches!(color, 'G' | 'R' | 'Y' | 'B') || !valid(from) || !valid(to) {
            return;
        }
        let (tag, code) = if from == to {
            ("csl", format!("{color}{from}"))
        } else {
            ("cal", format!("{color}{from}{to}"))
        };
        let prefix = format!("[%{tag} ");
        let comments = &mut self.nodes[self.current].comments;
        let mut first = None;
        for (i, text) in comments.iter_mut().enumerate() {
            let mut offset = 0;
            while let Some(start) = text[offset..].find(&prefix).map(|p| p + offset) {
                let begin = start + prefix.len();
                let Some(end) = text[begin..].find(']').map(|p| p + begin) else {
                    break;
                };
                let mut codes: Vec<_> = text[begin..end].split(',').map(str::trim).collect();
                if codes.contains(&code.as_str()) {
                    codes.retain(|&s| s != code);
                    let replacement = if codes.is_empty() {
                        String::new()
                    } else {
                        format!("{prefix}{}]", codes.join(","))
                    };
                    text.replace_range(start..=end, &replacement);
                    *text = text.trim().to_owned();
                    if text.is_empty() {
                        comments.remove(i);
                    }
                    return;
                }
                first.get_or_insert((i, end));
                offset = end + 1;
            }
        }
        if let Some((i, end)) = first {
            comments[i].insert_str(end, &format!(",{code}"));
        } else {
            comments.push(format!("{prefix}{code}]"));
        }
    }

    pub fn clear_shapes(&mut self) {
        let comments = &mut self.nodes[self.current].comments;
        for text in comments.iter_mut() {
            for tag in ["[%cal ", "[%csl "] {
                while let Some(start) = text.find(tag) {
                    let Some(end) = text[start..].find(']') else {
                        break;
                    };
                    text.replace_range(start..=start + end, "");
                }
            }
            *text = text.trim().to_owned();
        }
        comments.retain(|text| !text.is_empty());
    }

    pub fn set_result(&mut self, result: &str) {
        if !matches!(result, "1-0" | "0-1" | "1/2-1/2" | "*") {
            return;
        }
        self.result = result.to_owned();
        if let Some((_, value)) = self.tags.iter_mut().find(|(k, _)| k == "Result") {
            *value = self.result.clone();
        } else {
            self.tags.push(("Result".into(), self.result.clone()));
        }
    }

    /// Apply the editor's mutually exclusive move quality and advantage groups.
    pub fn annotate(&mut self, nag: u8) {
        let nags = &mut self.nodes[self.current].nags;
        if !nags.contains(&nag) {
            match nag {
                1..=6 => nags.retain(|n| !(1..=6).contains(n)),
                10 | 13..=19 => nags.retain(|n| !matches!(n, 10 | 13..=19)),
                _ => {}
            }
        }
        self.toggle_nag(nag);
        self.nodes[self.current].nags.sort_unstable();
    }

    /// Toggles a numeric annotation glyph on the selected node.
    pub fn toggle_nag(&mut self, nag: u8) {
        let nags = &mut self.nodes[self.current].nags;
        if nags.contains(&nag) {
            nags.retain(|&existing| existing != nag);
        } else {
            nags.push(nag);
        }
    }

    /// Promotes the nearest variation on the path to the selected node to the
    /// mainline of its parent, keeping the selected node selected.
    pub fn promote(&mut self) {
        let mut child = self.current;
        while child != 0 {
            let Some(parent) = self.parents[child] else {
                break;
            };
            if let Some(position) = self.nodes[parent]
                .children
                .iter()
                .position(|&candidate| candidate == child)
            {
                if position > 0 {
                    let promoted = self.nodes[parent].children.remove(position);
                    self.nodes[parent].children.insert(0, promoted);
                    self.normalize_mainline_comment(parent);
                    return;
                }
            }
            child = parent;
        }
    }

    // PGN only distinguishes a pre-move comment inside parentheses.
    // When a variation becomes the main line, keep its notes on that move.
    fn normalize_mainline_comment(&mut self, parent: usize) {
        if let Some(&first) = self.nodes[parent].children.first() {
            let node = &mut self.nodes[first];
            if !node.starting_comments.is_empty() {
                let mut notes = std::mem::take(&mut node.starting_comments);
                notes.append(&mut node.comments);
                node.comments = notes;
                sync_node_score(node);
            }
        }
    }

    /// Deletes the selected node and its subtree.
    ///
    /// The root cannot be deleted. Selection moves to the deleted node's
    /// parent, and remaining node indices are compacted and remapped.
    pub fn delete(&mut self) {
        if self.current == 0 {
            return;
        }
        let parent = match self.parents[self.current] {
            Some(parent) => parent,
            None => return,
        };

        let mut removed = vec![false; self.nodes.len()];
        let mut stack = vec![self.current];
        while let Some(index) = stack.pop() {
            if removed[index] {
                continue;
            }
            removed[index] = true;
            stack.extend_from_slice(&self.nodes[index].children);
        }

        let mut remap = vec![usize::MAX; self.nodes.len()];
        let mut nodes = Vec::with_capacity(self.nodes.len());
        let mut parents = Vec::with_capacity(self.nodes.len());
        for (old_index, node) in self.nodes.iter().enumerate() {
            if removed[old_index] {
                continue;
            }
            let new_index = nodes.len();
            remap[old_index] = new_index;
            nodes.push(node.clone());
            parents.push(self.parents[old_index].map(|old_parent| remap[old_parent]));
        }
        for node in &mut nodes {
            node.children.retain(|&child| !removed[child]);
            for child in &mut node.children {
                *child = remap[*child];
            }
        }
        self.nodes = nodes;
        self.parents = parents;
        self.current = remap[parent];
        self.normalize_mainline_comment(self.current);
    }

    /// PGN tag pairs in source order, including `FEN`, `Result` and custom
    /// tags when present.
    pub fn tags(&self) -> &[(String, String)] {
        &self.tags
    }

    /// Sets (or removes, when `value` is empty) a PGN tag pair.
    ///
    /// Tag names follow the PGN symbol syntax (an ASCII letter followed by
    /// ASCII letters, digits, `_`, `+`, `#`, `=`, `:`, or `-`). Values are
    /// stored decoded; `to_pgn` escapes quotes and backslashes so every
    /// accepted value round-trips through PGN. Control characters are
    /// rejected because they cannot appear in a PGN tag value. `Result` is
    /// restricted to the four PGN outcomes and updates the movetext result.
    pub fn set_tag(&mut self, name: &str, value: &str) -> Result<(), TreeError> {
        let mut chars = name.chars();
        let valid_name = chars.next().is_some_and(|ch| ch.is_ascii_alphabetic())
            && chars.all(|ch| {
                ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '#' | '=' | ':' | '-')
            });
        if !valid_name {
            return Err(TreeError::InvalidTag(name.to_owned()));
        }
        if value.chars().any(char::is_control) {
            return Err(TreeError::InvalidTagValue(value.to_owned()));
        }
        if name == "Result" {
            if !matches!(value, "1-0" | "0-1" | "1/2-1/2" | "*") {
                return Err(TreeError::InvalidTagValue(value.to_owned()));
            }
            self.set_result(value);
            return Ok(());
        }
        if value.is_empty() {
            self.tags.retain(|(key, _)| key != name);
            return Ok(());
        }
        if let Some((_, existing)) = self.tags.iter_mut().find(|(key, _)| key == name) {
            *existing = value.to_owned();
        } else {
            self.tags.push((name.to_owned(), value.to_owned()));
        }
        Ok(())
    }

    /// Game result token (`1-0`, `0-1`, `1/2-1/2` or `*`). An explicit
    /// movetext outcome takes precedence over the `Result` tag, matching PGN
    /// readers.
    pub fn result(&self) -> &str {
        &self.result
    }

    /// Serializes the tree as PGN, preserving tags, result, comments, NAGs and
    /// nested variations.
    pub fn to_pgn(&self) -> String {
        let mut out = String::new();
        for (name, value) in &self.tags {
            out.push('[');
            out.push_str(name);
            out.push_str(" \"");
            for ch in value.chars() {
                if ch == '\\' || ch == '"' {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push_str("\"]\n");
        }
        if !self.tags.is_empty() {
            out.push('\n');
        }

        let mut movetext = String::new();
        for comment in &self.nodes[0].comments {
            push_token(&mut movetext, &format!("{{{comment}}}"));
        }
        for nag in &self.nodes[0].nags {
            push_token(&mut movetext, &format!("${nag}"));
        }
        // Avoid recursing on user-controlled game length and variation depth.
        enum Step {
            Continue(usize),
            Alternative(usize, usize),
            Close,
        }
        let mut stack = vec![Step::Continue(0)];
        while let Some(step) = stack.pop() {
            match step {
                Step::Continue(parent) => {
                    let node = &self.nodes[parent];
                    if let Some((&main, alternatives)) = node.children.split_first() {
                        self.write_move(main, &node.fen, parent == 0, &mut movetext);
                        stack.push(Step::Continue(main));
                        stack.extend(
                            alternatives
                                .iter()
                                .rev()
                                .map(|&id| Step::Alternative(parent, id)),
                        );
                    }
                }
                Step::Alternative(parent, id) => {
                    push_token(&mut movetext, "(");
                    self.write_move(id, &self.nodes[parent].fen, true, &mut movetext);
                    stack.push(Step::Close);
                    stack.push(Step::Continue(id));
                }
                Step::Close => movetext.push(')'),
            }
        }
        push_token(&mut movetext, &self.result);
        out.push_str(&movetext);
        out
    }

    /// Serializes the tree as PGN using the React export options.
    ///
    /// Unlike [`Tree::to_pgn`] (which round-trips only the tags present), this
    /// always emits the seven-roster headers with PGN defaults, omits tags
    /// controlled by [`PgnOptions`] and filters comments, marks and markup.
    pub fn to_pgn_with(&self, options: PgnOptions) -> String {
        let mut out = String::new();
        let roster = [
            ("Event", "?"),
            ("Site", "?"),
            ("Date", "????.??.??"),
            ("Round", "?"),
            ("White", "?"),
            ("Black", "?"),
        ];
        let tag = |name: &str| {
            self.tags
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let mut write_tag = |name: &str, value: &str| {
            out.push('[');
            out.push_str(name);
            out.push_str(" \"");
            for ch in value.chars() {
                if ch == '\\' || ch == '"' {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push_str("\"]\n");
        };
        for (name, default) in roster {
            write_tag(name, tag(name).unwrap_or(default));
        }
        write_tag("Result", &self.result);
        for (name, value) in &self.tags {
            if roster.iter().any(|(key, _)| key == name)
                || matches!(name.as_str(), "Result" | "SetUp" | "FEN")
            {
                continue;
            }
            write_tag(name, value);
        }
        if self.nodes[0].fen != INITIAL_FEN {
            write_tag("SetUp", "1");
            write_tag("FEN", &self.nodes[0].fen);
        }
        out.push('\n');

        let mut movetext = String::new();
        for comment in &self.nodes[0].comments {
            if let Some(token) = format_comment(comment, options) {
                push_token(&mut movetext, &token);
            }
        }
        if options.glyphs {
            for nag in &self.nodes[0].nags {
                push_token(&mut movetext, &format!("${nag}"));
            }
        }
        enum Step {
            Continue(usize),
            Alternative(usize, usize),
            Close,
        }
        let mut stack = vec![Step::Continue(0)];
        while let Some(step) = stack.pop() {
            match step {
                Step::Continue(parent) => {
                    let node = &self.nodes[parent];
                    if let Some((&main, alternatives)) = node.children.split_first() {
                        self.write_move_with(main, &node.fen, parent == 0, options, &mut movetext);
                        stack.push(Step::Continue(main));
                        if options.variations {
                            stack.extend(
                                alternatives
                                    .iter()
                                    .rev()
                                    .map(|&id| Step::Alternative(parent, id)),
                            );
                        }
                    }
                }
                Step::Alternative(parent, id) => {
                    push_token(&mut movetext, "(");
                    self.write_move_with(id, &self.nodes[parent].fen, true, options, &mut movetext);
                    stack.push(Step::Close);
                    stack.push(Step::Continue(id));
                }
                Step::Close => movetext.push(')'),
            }
        }
        push_token(&mut movetext, &self.result);
        out.push_str(&movetext);
        out
    }

    fn write_move_with(
        &self,
        index: usize,
        parent_fen: &str,
        line_start: bool,
        options: PgnOptions,
        out: &mut String,
    ) {
        let node = &self.nodes[index];
        for comment in &node.starting_comments {
            if let Some(token) = format_comment(comment, options) {
                push_token(out, &token);
            }
        }
        let fen_parts: Vec<&str> = parent_fen.split_whitespace().collect();
        let turn = fen_parts.get(1).copied().unwrap_or("w");
        let fullmove = fen_parts
            .get(5)
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(1);
        let token = if turn == "b" {
            if line_start {
                format!("{fullmove}... {}", node.san)
            } else {
                node.san.clone()
            }
        } else {
            format!("{fullmove}. {}", node.san)
        };
        push_token(out, &token);
        if options.glyphs {
            for nag in &node.nags {
                push_token(out, &format!("${nag}"));
            }
        }
        for comment in &node.comments {
            if let Some(token) = format_comment(comment, options) {
                push_token(out, &token);
            }
        }
    }

    fn write_move(&self, index: usize, parent_fen: &str, line_start: bool, out: &mut String) {
        let node = &self.nodes[index];
        for comment in &node.starting_comments {
            push_token(out, &format!("{{{comment}}}"));
        }
        let fen_parts: Vec<&str> = parent_fen.split_whitespace().collect();
        let turn = fen_parts.get(1).copied().unwrap_or("w");
        let fullmove = fen_parts
            .get(5)
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(1);
        let token = if turn == "b" {
            if line_start {
                format!("{fullmove}... {}", node.san)
            } else {
                node.san.clone()
            }
        } else {
            format!("{fullmove}. {}", node.san)
        };
        push_token(out, &token);
        for nag in &node.nags {
            push_token(out, &format!("${nag}"));
        }
        for comment in &node.comments {
            push_token(out, &format!("{{{comment}}}"));
        }
    }

    /// Index of the current node. The root is index 0.
    pub fn current(&self) -> usize {
        self.current
    }

    /// Selects a node by index. Out-of-range indices are ignored.
    pub fn select(&mut self, index: usize) {
        if index < self.nodes.len() {
            self.current = index;
        }
    }

    /// Moves to the parent of the current node, if any.
    pub fn back(&mut self) {
        if let Some(parent) = self.parents[self.current] {
            self.current = parent;
        }
    }

    /// Moves to the mainline child of the current node, if any.
    pub fn forward(&mut self) {
        if let Some(&child) = self.nodes[self.current].children.first() {
            self.current = child;
        }
    }

    /// All nodes in the tree. Index 0 is the root.
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    pub(crate) fn add_move(
        &mut self,
        parent: usize,
        mv: Move,
        san: String,
        pos: &Chess,
    ) -> Result<usize, TreeError> {
        if let Some(&existing) = self.nodes[parent]
            .children
            .iter()
            .find(|&&idx| self.nodes[idx].san == san)
        {
            return Ok(existing);
        }
        self.append_move(parent, mv, san, pos)
    }

    /// Appends a child even if a sibling already plays the same move.
    ///
    /// The PGN reader uses this instead of [`Tree::add_move`]: a variation may
    /// legally repeat the main-line move, and merging both would let the
    /// variation's continuation replace the main line on the next save.
    fn append_move(
        &mut self,
        parent: usize,
        mv: Move,
        san: String,
        pos: &Chess,
    ) -> Result<usize, TreeError> {
        let next = pos
            .clone()
            .play(mv)
            .map_err(|_| TreeError::IllegalMove(san.clone()))?;
        let fen = Fen::from_position(&next, EnPassantMode::Legal).to_string();
        let index = self.nodes.len();
        self.nodes.push(Node {
            san,
            children: Vec::new(),
            starting_comments: Vec::new(),
            comments: Vec::new(),
            nags: Vec::new(),
            fen,
            score: None,
            wdl: None,
        });
        self.parents.push(Some(parent));
        self.nodes[parent].children.push(index);
        Ok(index)
    }
}

/// Last `[%eval ...]` score in `comments`, matching React's PGN parser
/// (`node.score.wdl` is always `None` when restored from PGN).
pub(crate) fn score_from_comments(comments: &[String]) -> Option<ScoreValue> {
    comments
        .iter()
        .rev()
        .find_map(|comment| crate::report::parse_eval_comment(comment))
}

/// Keeps the stored evaluation in sync with edited comment markup. A changed
/// evaluation invalidates any WDL triple obtained from an earlier engine run.
fn sync_node_score(node: &mut Node) {
    let score = score_from_comments(&node.comments);
    if node.score != score {
        node.wdl = None;
    }
    node.score = score;
}

/// The readable part of a PGN comment: command markup such as
/// `[%eval 0.25]`, `[%clk 0:01:00]` or `[%cal Ge2e4]` removed while preserving
/// Markdown line layout and indentation. Horizontal whitespace adjacent to a
/// removed markup token collapses to one separator. Editors show this;
/// [`Tree::set_comment`] keeps the markup.
pub fn comment_text(comment: &str) -> String {
    let mut output = String::with_capacity(comment.len());
    for (index, line) in comment.split('\n').enumerate() {
        if index > 0 {
            output.push('\n');
        }
        let mut segments = Vec::new();
        let mut rest = line;
        let mut had_markup = false;
        loop {
            let token = rest.find("[%").and_then(|start| {
                rest[start + 2..]
                    .find(']')
                    .map(|end| (start, start + 2 + end + 1))
            });
            if let Some((start, end)) = token {
                segments.push(rest[..start].to_string());
                rest = &rest[end..];
                had_markup = true;
            } else {
                segments.push(rest.to_string());
                break;
            }
        }
        if !had_markup {
            output.push_str(line);
            continue;
        }
        let mut line_output = segments[0].clone();
        for part in segments.iter().skip(1) {
            if line_output
                .chars()
                .any(|ch| !matches!(ch, ' ' | '\t' | '\r'))
            {
                while line_output.ends_with([' ', '\t']) {
                    line_output.pop();
                }
                let next = part.trim_start_matches([' ', '\t']);
                if !next.is_empty() {
                    if !line_output.is_empty() && !line_output.ends_with(' ') {
                        line_output.push(' ');
                    }
                    line_output.push_str(next);
                }
            } else {
                line_output.push_str(part.trim_start_matches([' ', '\t']));
            }
        }
        output.push_str(&line_output);
    }
    output.trim().to_string()
}

fn extract_comment_markup(comment: &str) -> Vec<String> {
    let mut markups = Vec::new();
    let mut rest = comment;
    while let Some(start) = rest.find("[%") {
        let after_start = &rest[start + 2..];
        let Some(relative_end) = after_start.find(']') else {
            break;
        };
        let end = start + 2 + relative_end + 1;
        markups.push(rest[start..end].to_string());
        rest = &rest[end..];
    }
    markups
}

fn format_comment(comment: &str, options: PgnOptions) -> Option<String> {
    let markup = if options.extra_markups {
        extract_comment_markup(comment).join(" ")
    } else {
        String::new()
    };
    let text = if options.comments {
        comment_text(comment)
    } else {
        String::new()
    };
    let content = match (markup.is_empty(), text.is_empty()) {
        (true, true) => return None,
        (true, false) => text,
        (false, true) => markup,
        (false, false) => format!("{markup} {text}"),
    };
    Some(format!("{{{}}}", content.trim()))
}

fn push_token(out: &mut String, token: &str) {
    if !out.is_empty() && !out.ends_with('(') {
        out.push(' ');
    }
    out.push_str(token);
}

pub(crate) fn position_from_fen(fen: &str) -> Result<Chess, TreeError> {
    let parsed = Fen::from_str(fen.trim()).map_err(|_| TreeError::InvalidFen(fen.to_string()))?;
    let castling_mode = CastlingMode::detect(parsed.as_setup());
    parsed
        .into_position::<Chess>(castling_mode)
        .map_err(|_| TreeError::InvalidFen(fen.to_string()))
}

/// UCI notation of `mv` played in `pos`. Chess960 castling is written as
/// "king takes own rook", because the king's target square alone can also be
/// an ordinary king move there.
pub(crate) fn uci_in_position(pos: &Chess, mv: Move) -> String {
    let mode = pos.castles().mode();
    UciMove::from_move(mv, mode).to_string()
}

fn parse_move(pos: &Chess, input: &str) -> Result<Move, TreeError> {
    let text = input.trim();
    if text.is_empty() {
        return Err(TreeError::IllegalMove(input.to_string()));
    }

    if let Ok(san_plus) = SanPlus::from_str(text) {
        if let Ok(mv) = san_plus.san.to_move(pos) {
            if pos.is_legal(mv) {
                return Ok(mv);
            }
        }
    }

    if let Ok(uci) = UciMove::from_str(text) {
        if let Ok(mv) = uci.to_move(pos) {
            if pos.is_legal(mv) {
                return Ok(mv);
            }
        }
    }

    Err(TreeError::IllegalMove(text.to_string()))
}

struct VariationContext {
    current: usize,
    has_move: bool,
    is_main: bool,
    pending_comments: Vec<String>,
}

struct ParseState {
    tree: Tree,
    stack: Vec<VariationContext>,
    partial_comment: Vec<u8>,
}

impl ParseState {
    fn current_context(&mut self) -> &mut VariationContext {
        self.stack
            .last_mut()
            .expect("parser always has a mainline context")
    }

    fn push_comment(&mut self, text: String) {
        let text = text.trim().to_string();
        if text.is_empty() {
            return;
        }
        let ctx = self.current_context();
        if ctx.has_move || ctx.is_main {
            let current = ctx.current;
            self.tree.nodes[current].comments.push(text);
        } else {
            ctx.pending_comments.push(text);
        }
    }

    fn play_san(&mut self, san_plus: PgnSanPlus) -> Result<(), TreeError> {
        let current = self
            .stack
            .last()
            .expect("parser always has a mainline context")
            .current;
        if san_plus.san == shakmaty::san::San::Null {
            return Err(TreeError::NullMove);
        }
        let pos = position_from_fen(&self.tree.nodes[current].fen)?;
        let mv = san_plus
            .san
            .to_move(&pos)
            .map_err(|_| TreeError::IllegalMove(san_plus.to_string()))?;
        if !pos.is_legal(mv) {
            return Err(TreeError::IllegalMove(san_plus.to_string()));
        }
        let canonical = SanPlus::from_move(pos.clone(), mv).to_string();
        let child = self.tree.append_move(current, mv, canonical, &pos)?;

        let ctx = self.stack.last_mut().expect("context");
        ctx.current = child;
        ctx.has_move = true;
        let pending = std::mem::take(&mut ctx.pending_comments);
        self.tree.nodes[child].starting_comments.extend(pending);
        Ok(())
    }
}

#[derive(Default)]
struct ParsedTags {
    pairs: Vec<(String, String)>,
    fen: Option<String>,
    result: Option<String>,
}

struct PgnVisitor;

impl Visitor for PgnVisitor {
    type Tags = ParsedTags;
    type Movetext = ParseState;
    type Output = Result<Tree, TreeError>;

    fn begin_tags(&mut self) -> ControlFlow<Self::Output, Self::Tags> {
        ControlFlow::Continue(ParsedTags::default())
    }

    fn tag(
        &mut self,
        tags: &mut Self::Tags,
        name: &[u8],
        value: RawTag<'_>,
    ) -> ControlFlow<Self::Output> {
        let name = String::from_utf8_lossy(name).into_owned();
        let value = value.decode_utf8_lossy().into_owned();
        if name == "FEN" {
            tags.fen = Some(value.trim().to_string());
        } else if name == "Result" {
            let result = value.trim();
            if matches!(result, "*" | "1-0" | "0-1" | "1/2-1/2") {
                tags.result = Some(result.to_string());
            }
        }
        tags.pairs.push((name, value));
        ControlFlow::Continue(())
    }

    fn begin_movetext(
        &mut self,
        mut tags: Self::Tags,
    ) -> ControlFlow<Self::Output, Self::Movetext> {
        let fen = match tags.fen.take() {
            Some(fen) if !fen.trim().is_empty() => fen,
            _ => INITIAL_FEN.to_string(),
        };
        if let Err(err) = position_from_fen(&fen) {
            return ControlFlow::Break(Err(err));
        }
        let mut tree = Tree::new(fen);
        tree.tags = tags.pairs;
        if let Some(result) = tags.result {
            tree.result = result;
        }
        ControlFlow::Continue(ParseState {
            tree,
            stack: vec![VariationContext {
                current: 0,
                has_move: false,
                is_main: true,
                pending_comments: Vec::new(),
            }],
            partial_comment: Vec::new(),
        })
    }

    fn san(
        &mut self,
        movetext: &mut Self::Movetext,
        san_plus: PgnSanPlus,
    ) -> ControlFlow<Self::Output> {
        match movetext.play_san(san_plus) {
            Ok(()) => ControlFlow::Continue(()),
            Err(err) => ControlFlow::Break(Err(err)),
        }
    }

    fn nag(&mut self, movetext: &mut Self::Movetext, nag: Nag) -> ControlFlow<Self::Output> {
        let current = movetext
            .stack
            .last()
            .expect("parser always has a mainline context")
            .current;
        movetext.tree.nodes[current].nags.push(nag.0);
        ControlFlow::Continue(())
    }

    fn partial_comment(
        &mut self,
        movetext: &mut Self::Movetext,
        comment: RawComment<'_>,
    ) -> ControlFlow<Self::Output> {
        movetext
            .partial_comment
            .extend_from_slice(comment.as_bytes());
        ControlFlow::Continue(())
    }

    fn comment(
        &mut self,
        movetext: &mut Self::Movetext,
        comment: RawComment<'_>,
    ) -> ControlFlow<Self::Output> {
        let mut text = std::mem::take(&mut movetext.partial_comment);
        text.extend_from_slice(comment.as_bytes());
        movetext.push_comment(String::from_utf8_lossy(&text).into_owned());
        ControlFlow::Continue(())
    }

    fn begin_variation(
        &mut self,
        movetext: &mut Self::Movetext,
    ) -> ControlFlow<Self::Output, Skip> {
        let current = movetext
            .stack
            .last()
            .expect("parser always has a mainline context")
            .current;
        let base = movetext.tree.parents[current].unwrap_or(0);
        movetext.stack.push(VariationContext {
            current: base,
            has_move: false,
            is_main: false,
            pending_comments: Vec::new(),
        });
        ControlFlow::Continue(Skip(false))
    }

    fn end_variation(&mut self, movetext: &mut Self::Movetext) -> ControlFlow<Self::Output> {
        if movetext.stack.len() > 1 {
            if let Some(closed) = movetext.stack.pop() {
                // A variation without moves has no node of its own: keep its
                // comments on the move it follows.
                for comment in closed.pending_comments {
                    movetext.push_comment(comment);
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn outcome(
        &mut self,
        movetext: &mut Self::Movetext,
        outcome: shakmaty::Outcome,
    ) -> ControlFlow<Self::Output> {
        movetext.tree.result = outcome.as_str().to_string();
        ControlFlow::Continue(())
    }

    fn end_game(&mut self, mut movetext: Self::Movetext) -> Self::Output {
        for node in &mut movetext.tree.nodes {
            node.score = score_from_comments(&node.comments);
            node.wdl = None;
        }
        Ok(movetext.tree)
    }
}

/// Display glyph for a numeric annotation glyph (NAG), matching the React
/// notation (`src/domain/pgn/nag.ts`). `None` for NAGs without a glyph, which
/// are shown as `$n`.
pub fn nag_glyph(nag: u8) -> Option<&'static str> {
    Some(match nag {
        1 => "!",
        2 => "?",
        3 => "!!",
        4 => "??",
        5 => "!?",
        6 => "?!",
        7 => "□",
        9 => "⊗",
        10 => "=",
        13 => "∞",
        14 => "⩲",
        15 => "⩱",
        16 => "±",
        17 => "∓",
        18 => "+-",
        19 => "-+",
        22 | 23 => "⨀",
        32 | 33 => "↑↑",
        36 | 37 => "↑",
        40 | 41 => "→",
        44 | 45 => "=∞",
        132 | 133 => "⇆",
        138 | 139 => "⊕",
        140 => "∆",
        146 => "N",
        _ => return None,
    })
}

/// Whether a NAG judges the move itself (`!`, `?`, `!!`, `??`, `!?`, `?!`),
/// which notation attaches directly to the move.
pub fn is_move_quality_nag(nag: u8) -> bool {
    (1..=6).contains(&nag)
}

#[cfg(test)]
mod tests {
    #[test]
    fn comment_text_hides_command_markup() {
        assert_eq!(super::comment_text("[%eval 0.25]"), "");
        assert_eq!(
            super::comment_text("[%eval 0.25] strong move [%clk 0:01:00]  here"),
            "strong move here"
        );
        assert_eq!(super::comment_text("unclosed [%eval"), "unclosed [%eval");
    }

    #[test]
    fn comment_text_preserves_markdown_line_layout_and_indentation() {
        assert_eq!(
            super::comment_text(
                "[%eval 0.25] # Heading\n\n- one [%clk 0:01:00]  two\n  - nested  \n> quote"
            ),
            "# Heading\n\n- one two\n  - nested  \n> quote"
        );
        assert_eq!(
            super::comment_text("[%eval 1]\n## Heading\n[%clk 0:01:00]"),
            "## Heading"
        );
    }

    #[test]
    fn editing_the_text_keeps_engine_evaluations() {
        let mut tree = Tree::parse("1. e4 { [%eval 0.25] } *").unwrap();
        tree.select(1);
        tree.set_comment("my note".into()).unwrap();
        assert_eq!(tree.nodes()[1].comments, ["[%eval 0.25] my note"]);
        tree.set_comment(String::new()).unwrap();
        assert_eq!(tree.nodes()[1].comments, ["[%eval 0.25]"]);
    }

    #[test]
    fn pgn_eval_markup_populates_stored_score_without_wdl() {
        let pgn = "1. e4 {[%eval +0.35,18] best} e5 {[%eval #-2]} *";
        let tree = Tree::parse(pgn).unwrap();
        assert_eq!(tree.nodes()[1].score, Some(ScoreValue::Cp(35.0)));
        assert_eq!(tree.nodes()[1].wdl, None);
        assert_eq!(tree.nodes()[2].score, Some(ScoreValue::Mate(-2)));
        assert_eq!(tree.nodes()[2].wdl, None);
        // PGN export preserves the source eval comments byte for byte.
        assert_eq!(tree.to_pgn(), pgn);

        let mut edited = tree.clone();
        edited.select(1);
        edited.set_comment("new note".into()).unwrap();
        assert_eq!(edited.nodes()[1].score, Some(ScoreValue::Cp(35.0)));
        edited
            .set_comment("[%clk 0:01:00] clock only".into())
            .unwrap();
        assert_eq!(edited.nodes()[1].score, None);
        edited.set_comment("[%eval +1.25]".into()).unwrap();
        assert_eq!(edited.nodes()[1].score, Some(ScoreValue::Cp(125.0)));
    }

    #[test]
    fn nag_glyphs_match_the_react_notation() {
        let expected = [
            (1, "!"),
            (2, "?"),
            (3, "!!"),
            (4, "??"),
            (5, "!?"),
            (6, "?!"),
        ];
        for (nag, glyph) in expected {
            assert_eq!(super::nag_glyph(nag), Some(glyph));
            assert!(super::is_move_quality_nag(nag));
        }
        assert_eq!(super::nag_glyph(16), Some("±"));
        assert_eq!(super::nag_glyph(146), Some("N"));
        assert!(!super::is_move_quality_nag(16));
        assert_eq!(super::nag_glyph(99), None);
    }

    use super::*;

    #[test]
    fn toggle_shapes_keeps_annotations_and_text() {
        let mut tree = Tree::parse("1. e4 {[%clk 0:01:00] [%cal Ge2e4,Ra1a2] note} *").unwrap();
        tree.select(1);
        tree.toggle_shape('G', "e2", "e4");
        tree.toggle_shape('B', "a1", "a1");
        tree.toggle_shape('Y', "c1", "h6");
        assert_eq!(
            tree.nodes()[1].comments,
            ["[%clk 0:01:00] [%cal Ra1a2,Yc1h6] note", "[%csl Ba1]"]
        );
        tree.toggle_shape('B', "a1", "a1");
        assert_eq!(tree.nodes()[1].comments.len(), 1);
        assert_eq!(Tree::parse(&tree.to_pgn()).unwrap().to_pgn(), tree.to_pgn());
    }

    fn has_move(tree: &Tree, mv: &str) -> bool {
        tree.legal_moves().iter().any(|m| m == mv)
    }

    #[test]
    fn default_tree_is_initial_position() {
        let mut tree = Tree::default();
        assert_eq!(tree.current(), 0);
        assert_eq!(tree.nodes().len(), 1);
        assert_eq!(tree.nodes()[0].san, "");
        assert_eq!(tree.fen(), INITIAL_FEN);
        let moves = tree.legal_moves();
        assert_eq!(moves.len(), 20);
        assert!(moves.contains(&"e2e4".to_string()));
        assert!(moves.contains(&"g1f3".to_string()));
        // default position has no castling or promotion moves
        assert!(!moves.contains(&"e1g1".to_string()));

        tree.play("e4").unwrap();
        assert_eq!(tree.current(), 1);
        assert_eq!(tree.nodes()[1].san, "e4");
        assert_eq!(
            tree.fen(),
            "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1"
        );
        assert!(has_move(&tree, "e7e5"));
        assert!(has_move(&tree, "e7e6"));
        assert_eq!(tree.legal_moves().len(), 20);
    }

    #[test]
    fn navigates_back_forward_and_select() {
        let mut tree = Tree::default();
        tree.play("e4").unwrap();
        tree.play("e5").unwrap();
        tree.play("Nf3").unwrap();
        assert_eq!(tree.current(), 3);
        tree.back();
        assert_eq!(tree.current(), 2);
        tree.back();
        assert_eq!(tree.current(), 1);
        tree.back();
        assert_eq!(tree.current(), 0);
        tree.back();
        assert_eq!(tree.current(), 0);
        tree.forward();
        assert_eq!(tree.current(), 1);
        tree.select(3);
        assert_eq!(tree.current(), 3);
        tree.select(999);
        assert_eq!(tree.current(), 3);
    }

    #[test]
    fn plays_san_and_uci_and_reuses_existing_child() {
        let mut tree = Tree::default();
        tree.play("e2e4").unwrap();
        assert_eq!(tree.nodes()[1].san, "e4");
        tree.back();
        tree.play("e4").unwrap();
        assert_eq!(tree.current(), 1);
        assert_eq!(tree.nodes()[0].children.len(), 1);
        assert_eq!(tree.nodes().len(), 2);

        tree.play("e7e5").unwrap();
        assert_eq!(tree.nodes()[2].san, "e5");
        tree.play("g1f3").unwrap();
        assert_eq!(tree.nodes()[3].san, "Nf3");
    }

    #[test]
    fn rejects_illegal_and_malformed_moves() {
        let mut tree = Tree::default();
        assert!(tree.play("e5").is_err());
        assert!(tree.play("Zz9").is_err());
        assert!(tree.play("").is_err());
        assert!(tree.play("e2e5").is_err());
        assert_eq!(tree.nodes().len(), 1);
        assert_eq!(tree.current(), 0);
    }

    #[test]
    fn creates_variation_when_playing_alternative_from_parent() {
        let mut tree = Tree::default();
        tree.play("e4").unwrap();
        tree.play("e5").unwrap();
        tree.back();
        tree.play("c5").unwrap();

        assert_eq!(tree.nodes()[0].children, vec![1]);
        assert_eq!(tree.nodes()[1].children, vec![2, 3]);
        assert_eq!(tree.nodes()[2].san, "e5");
        assert_eq!(tree.nodes()[3].san, "c5");
        assert_eq!(tree.current(), 3);
        assert_eq!(tree.nodes()[3].fen, {
            "rnbqkbnr/pp1ppppp/8/2p5/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2"
        });
        // forward from a variation follows the mainline child of that node
        tree.play("Nf3").unwrap();
        assert_eq!(tree.nodes()[4].san, "Nf3");
        tree.back();
        assert_eq!(tree.current(), 3);
    }

    #[test]
    fn parses_nested_annotated_pgn() {
        let pgn = r#"[Event "Test"]
[Site "?"]
[White "Alice"]
[Black "Bob"]
[Result "*"]

1. e4 {best by test} e5 $1 (1... c5 {Sicilian} 2. Nf3 $2 (2. d4 cxd4)) 2. Nf3 {develops} Nc6 *
"#;
        let tree = Tree::parse(pgn).unwrap();
        let nodes = tree.nodes();
        assert_eq!(nodes[0].san, "");
        // root has only e4
        assert_eq!(nodes[0].children.len(), 1);
        let e4 = nodes[0].children[0];
        assert_eq!(nodes[e4].san, "e4");
        assert_eq!(nodes[e4].comments, vec!["best by test"]);

        // e4 has e5 (mainline) and c5 (variation)
        assert_eq!(nodes[e4].children.len(), 2);
        let e5 = nodes[e4].children[0];
        let c5 = nodes[e4].children[1];
        assert_eq!(nodes[e5].san, "e5");
        assert_eq!(nodes[e5].nags, vec![1]);
        assert_eq!(nodes[c5].san, "c5");
        assert_eq!(nodes[c5].comments, vec!["Sicilian"]);

        // Mainline after the variation continues under e5: 2. Nf3 Nc6
        assert_eq!(nodes[e5].children.len(), 1);
        let nf3_main = nodes[e5].children[0];
        assert_eq!(nodes[nf3_main].san, "Nf3");
        assert_eq!(nodes[nf3_main].comments, vec!["develops"]);
        assert_eq!(nodes[nf3_main].children.len(), 1);
        let nc6 = nodes[nf3_main].children[0];
        assert_eq!(nodes[nc6].san, "Nc6");

        // c5 has Nf3 (with $2) and the nested d4 cxd4 variation
        assert_eq!(nodes[c5].children.len(), 2);
        let nf3_var = nodes[c5].children[0];
        let d4 = nodes[c5].children[1];
        assert_eq!(nodes[nf3_var].san, "Nf3");
        assert_eq!(nodes[nf3_var].nags, vec![2]);
        assert_eq!(nodes[d4].san, "d4");
        assert_eq!(nodes[d4].children.len(), 1);
        assert_eq!(nodes[nodes[d4].children[0]].san, "cxd4");
        // parsing leaves the selection at the root
        assert_eq!(tree.current(), 0);
        assert_eq!(tree.fen(), INITIAL_FEN);
    }

    #[test]
    fn parses_symbolic_and_unknown_nags_and_multiple_comments() {
        let pgn = "1. e4! {first} {second} e5?! $99";
        let tree = Tree::parse(pgn).unwrap();
        let nodes = tree.nodes();
        assert_eq!(nodes[1].san, "e4");
        assert_eq!(nodes[1].nags, vec![1]);
        assert_eq!(nodes[1].comments, vec!["first", "second"]);
        assert_eq!(nodes[2].san, "e5");
        assert_eq!(nodes[2].nags, vec![6, 99]);
    }

    #[test]
    fn parses_comments_before_first_move_and_before_variation() {
        let pgn = "{intro} 1. e4 ( {alternative} d4 d5 ) e5";
        let tree = Tree::parse(pgn).unwrap();
        let nodes = tree.nodes();
        assert_eq!(nodes[0].comments, vec!["intro"]);
        assert_eq!(nodes[1].san, "e4");
        // leading variation move attaches to root as a sibling
        assert_eq!(nodes[0].children.len(), 2);
        let d4 = nodes.iter().position(|n| n.san == "d4").unwrap();
        assert_eq!(nodes[d4].starting_comments, vec!["alternative"]);
        let d5 = nodes.iter().position(|n| n.san == "d5").unwrap();
        assert_eq!(nodes[d4].children, vec![d5]);
    }

    #[test]
    fn parses_setup_fen_header_and_custom_start() {
        let pgn =
            "[FEN \"rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1\"]\n\n1... e5 2. Nf3";
        let tree = Tree::parse(pgn).unwrap();
        assert_eq!(
            tree.nodes()[0].fen,
            "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1"
        );
        assert_eq!(tree.nodes()[1].san, "e5");
        assert_eq!(tree.nodes()[2].san, "Nf3");
    }

    #[test]
    fn parses_castling_promotion_and_checkmate() {
        let pgn = "1. f3 e5 2. g4 Qh4#";
        let mut tree = Tree::parse(pgn).unwrap();
        let mate = tree.nodes().iter().position(|n| n.san == "Qh4#").unwrap();
        assert_eq!(tree.nodes()[mate].san, "Qh4#");
        tree.select(mate);
        assert!(tree.legal_moves().is_empty());

        let castle_fen = "r3k2r/8/8/8/8/8/8/R3K2R w KQkq - 0 1";
        let mut tree = Tree::parse(&format!("[FEN \"{castle_fen}\"]\n\n1. O-O")).unwrap();
        assert_eq!(tree.nodes()[1].san, "O-O");
        tree.select(0);
        assert!(tree.legal_moves().contains(&"e1g1".to_string()));
        assert!(tree.legal_moves().contains(&"e1c1".to_string()));
        tree.play("e1g1").unwrap();
        assert_eq!(tree.nodes()[tree.current()].san, "O-O");
        // Black cannot castle kingside after white O-O: the rook on f1
        // attacks the f8 transit square.
        tree.play("O-O").unwrap_err();

        // Black queenside castling is legal from the mirrored setup.
        let black_castle_fen = "r3k2r/8/8/8/8/8/8/R3K2R b KQkq - 0 1";
        let tree = Tree::parse(&format!("[FEN \"{black_castle_fen}\"]\n\n1... O-O-O")).unwrap();
        assert_eq!(tree.nodes()[1].san, "O-O-O");
        assert_eq!(tree.nodes()[1].fen, "2kr3r/8/8/8/8/8/8/R3K2R w KQ - 1 2");

        let promo_fen = "8/P7/8/8/8/8/8/K6k w - - 0 1";
        let mut tree = Tree::parse(&format!("[FEN \"{promo_fen}\"]\n\n1. a8=Q")).unwrap();
        assert_eq!(tree.nodes()[1].san, "a8=Q+");
        tree.select(0);
        assert!(tree.legal_moves().contains(&"a7a8q".to_string()));
        tree.play("a7a8n").unwrap();
        assert_eq!(tree.nodes()[tree.current()].san, "a8=N");
    }

    #[test]
    fn empty_pgn_is_default_tree() {
        let tree = Tree::parse("").unwrap();
        assert_eq!(tree.fen(), INITIAL_FEN);
        assert_eq!(tree.nodes().len(), 1);
        let tree = Tree::parse("   \n\t").unwrap();
        assert_eq!(tree.fen(), INITIAL_FEN);
    }

    #[test]
    fn malformed_fen_and_illegal_pgn_move_are_errors() {
        assert!(Tree::parse("[FEN \"not a fen\"]\n\n1. e4").is_err());
        let err = Tree::parse("1. e5").unwrap_err();
        assert!(matches!(err, TreeError::IllegalMove(_)));
        assert!(err.to_string().contains("illegal move"));
    }

    #[test]
    fn variation_navigation_accepts_moves_after_variation_close() {
        let pgn = "1. e4 e5 (1... c5 2. Nf3) 2. Nf3 Nc6";
        let tree = Tree::parse(pgn).unwrap();
        let nodes = tree.nodes();
        let e5 = nodes.iter().position(|n| n.san == "e5").unwrap();
        let nf3_main = nodes[e5].children[0];
        assert_eq!(nodes[nf3_main].san, "Nf3");
        assert_eq!(nodes[nf3_main].children.len(), 1);
        assert_eq!(nodes[nodes[nf3_main].children[0]].san, "Nc6");
    }

    #[test]
    fn preserves_tags_and_result() {
        let pgn = "[Event \"Roundtrip \\\"Test\\\"\"]\n[Site \"Somewhere\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"0-1\"]\n[Custom \"back\\\\slash\"]\n[SkipMe \"x\"]\n\n1. e4 e5 0-1";
        let tree = Tree::parse(pgn).unwrap();
        assert_eq!(
            tree.tags(),
            [
                ("Event".to_string(), "Roundtrip \"Test\"".to_string()),
                ("Site".to_string(), "Somewhere".to_string()),
                ("White".to_string(), "Alice".to_string()),
                ("Black".to_string(), "Bob".to_string()),
                ("Result".to_string(), "0-1".to_string()),
                ("Custom".to_string(), "back\\slash".to_string()),
                ("SkipMe".to_string(), "x".to_string()),
            ]
        );
        assert_eq!(tree.result(), "0-1");
        let out = tree.to_pgn();
        assert!(out.starts_with("[Event \"Roundtrip \\\"Test\\\"\"]\n"));
        assert!(out.contains("[Custom \"back\\\\slash\"]\n"));
        assert!(out.ends_with("\n1. e4 e5 0-1"));
        assert_eq!(Tree::parse(&out).unwrap(), tree);
    }

    #[test]
    fn result_tag_is_preserved_without_movetext_outcome() {
        let tree = Tree::parse("[White \"A\"]\n[Result \"1-0\"]\n\n1. e4").unwrap();
        assert_eq!(tree.result(), "1-0");
        assert!(tree.to_pgn().ends_with("1. e4 1-0"));
        let reparsed = Tree::parse(&tree.to_pgn()).unwrap();
        assert_eq!(reparsed.result(), "1-0");
        assert_eq!(reparsed.tags(), tree.tags());
    }

    #[test]
    fn pgn_roundtrip_preserves_comments_nags_and_nested_variations() {
        let pgn = "[Event \"Test\"]\n[Result \"1-0\"]\n\n{intro} 1. e4 {best by test} e5 $1 (1... c5 {Sicilian} 2. Nf3 $2 (2. d4 cxd4)) 2. Nf3 {develops} Nc6 1-0";
        let tree = Tree::parse(pgn).unwrap();
        let out = tree.to_pgn();
        assert_eq!(
            out,
            "[Event \"Test\"]\n[Result \"1-0\"]\n\n{intro} 1. e4 {best by test} e5 $1 (1... c5 {Sicilian} 2. Nf3 $2 (2. d4 cxd4)) 2. Nf3 {develops} Nc6 1-0"
        );
        let reparsed = Tree::parse(&out).unwrap();
        assert_eq!(reparsed, tree);
        assert_eq!(reparsed.tags(), tree.tags());
        assert_eq!(reparsed.result(), "1-0");
        assert_eq!(reparsed.to_pgn(), out);
    }

    #[test]
    fn pgn_roundtrip_preserves_custom_start_and_black_move_numbers() {
        let pgn = "[SetUp \"1\"]\n[FEN \"rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 7\"]\n\n7... e5 8. Nf3 *";
        let tree = Tree::parse(pgn).unwrap();
        let out = tree.to_pgn();
        assert!(out.contains("7... e5 8. Nf3 *"));
        let reparsed = Tree::parse(&out).unwrap();
        assert_eq!(reparsed, tree);
        assert_eq!(
            reparsed.tags(),
            [
                ("SetUp".to_string(), "1".to_string()),
                (
                    "FEN".to_string(),
                    "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 7".to_string()
                ),
            ]
        );
        assert_eq!(reparsed.result(), "*");
    }

    #[test]
    fn default_and_edited_trees_serialize_as_parseable_pgn() {
        let default = Tree::default();
        assert_eq!(default.tags(), &[]);
        assert_eq!(default.result(), "*");
        assert_eq!(default.to_pgn(), "*");
        assert_eq!(Tree::parse(&default.to_pgn()).unwrap(), default);

        let mut tree = Tree::default();
        tree.play("e4").unwrap();
        tree.play("e5").unwrap();
        tree.back();
        tree.play("c5").unwrap();
        let pgn = tree.to_pgn();
        assert_eq!(pgn, "1. e4 e5 (1... c5) *");
        tree.select(0);
        assert_eq!(Tree::parse(&pgn).unwrap(), tree);
    }

    #[test]
    fn set_comment_replaces_validates_and_keeps_markup() {
        let mut tree = Tree::parse("1. e4 {old} e5").unwrap();
        tree.select(1);
        tree.set_comment("new comment".to_string()).unwrap();
        assert_eq!(tree.nodes()[1].comments, vec!["new comment"]);
        assert!(tree.to_pgn().contains("e4 {new comment}"));

        let before = tree.clone();
        let err = tree.set_comment("bad } brace".to_string()).unwrap_err();
        assert!(matches!(err, TreeError::InvalidComment(_)));
        assert_eq!(tree, before);

        // Existing markup is kept when only the comment text changes.
        let mut tree = Tree::parse("1. e4 {[%eval 0.5] [%clk 0:01:00] old}").unwrap();
        tree.select(1);
        tree.set_comment("new note".to_string()).unwrap();
        assert_eq!(
            tree.nodes()[1].comments,
            vec!["[%eval 0.5] [%clk 0:01:00] new note"]
        );
        // Explicit markup in the new text is preserved verbatim.
        tree.set_comment("[%eval 0.8] rewritten".to_string())
            .unwrap();
        assert_eq!(tree.nodes()[1].comments, vec!["[%eval 0.8] rewritten"]);
        // Clearing the text retains markup only; no markup clears the comment.
        tree.set_comment(String::new()).unwrap();
        assert_eq!(tree.nodes()[1].comments, vec!["[%eval 0.8]"]);
        let mut plain = Tree::parse("1. e4 {old}").unwrap();
        plain.select(1);
        plain.set_comment(String::new()).unwrap();
        assert!(plain.nodes()[1].comments.is_empty());

        let pgn = tree.to_pgn();
        let roundtrip = Tree::parse(&pgn).unwrap();
        let mut expected = tree.clone();
        expected.select(0);
        assert_eq!(roundtrip, expected);
        assert_eq!(roundtrip.to_pgn(), pgn);
    }

    #[test]
    fn comment_backslashes_round_trip_byte_identically() {
        let pgn = "1. e4 {escape \\* and C:\\path\\\\file} e5 *";
        let parsed = Tree::parse(pgn).unwrap();
        assert_eq!(
            parsed.nodes()[1].comments,
            vec!["escape \\* and C:\\path\\\\file"]
        );
        assert_eq!(parsed.to_pgn(), pgn);

        let mut tree = Tree::parse("1. e4 {old} *").unwrap();
        tree.select(1);
        let comment = "escape \\* and C:\\path";
        tree.set_comment(comment.to_string()).unwrap();
        let pgn = tree.to_pgn();
        assert_eq!(pgn, "1. e4 {escape \\* and C:\\path} *");
        assert_eq!(Tree::parse(&pgn).unwrap().to_pgn(), pgn);
    }

    #[test]
    fn react_multiline_markdown_comment_round_trips_byte_identically() {
        // Shape produced by React's raw `{${comment}}` export with Tiptap
        // Markdown headings, lists, blockquote and inline marks spanning lines.
        let pgn = "[Event \"?\"]\n[Site \"?\"]\n[Date \"????.??.??\"]\n[Round \"?\"]\n[White \"?\"]\n[Black \"?\"]\n[Result \"*\"]\n\n1. e4 {# Plan\n\n- **develop** *pieces*\n  - nested ++item++\n> keep `pressure` ~~low~~} e5 *";
        let tree = Tree::parse(pgn).unwrap();
        assert_eq!(
            tree.nodes()[1].comments,
            vec![
                "# Plan\n\n- **develop** *pieces*\n  - nested ++item++\n> keep `pressure` ~~low~~"
            ]
        );
        assert_eq!(tree.to_pgn(), pgn);
    }

    #[test]
    fn set_comment_refuses_closing_braces() {
        let mut tree = Tree::parse("1. e4 {old} *").unwrap();
        tree.select(1);
        let before = tree.clone();
        let err = tree.set_comment("bad } brace".to_string()).unwrap_err();
        assert!(matches!(err, TreeError::InvalidComment(_)));
        assert_eq!(tree, before);
        assert_eq!(tree.to_pgn(), before.to_pgn());
    }

    #[test]
    fn toggle_nag_adds_and_removes_and_roundtrips() {
        let mut tree = Tree::default();
        tree.play("e4").unwrap();
        tree.toggle_nag(1);
        assert_eq!(tree.nodes()[1].nags, vec![1]);
        tree.toggle_nag(6);
        assert_eq!(tree.nodes()[1].nags, vec![1, 6]);
        tree.toggle_nag(1);
        assert_eq!(tree.nodes()[1].nags, vec![6]);
        tree.toggle_nag(6);
        assert!(tree.nodes()[1].nags.is_empty());

        tree.toggle_nag(4);
        let pgn = tree.to_pgn();
        assert!(pgn.contains("e4 $4"));
        let mut expected = tree.clone();
        expected.select(0);
        assert_eq!(Tree::parse(&pgn).unwrap(), expected);
    }

    #[test]
    fn promote_moves_nearest_variation_and_keeps_selection() {
        let mut tree = Tree::default();
        tree.play("e4").unwrap();
        tree.play("e5").unwrap();
        tree.back();
        tree.play("c5").unwrap();
        tree.play("Nf3").unwrap();
        tree.back();
        tree.play("d4").unwrap();
        tree.play("cxd4").unwrap();
        assert_eq!(tree.current(), 6);

        // Nearest variation is d4 under c5.
        tree.promote();
        assert_eq!(tree.current(), 6);
        assert_eq!(tree.nodes()[5].san, "d4");
        assert_eq!(tree.nodes()[4].san, "Nf3");
        assert_eq!(tree.nodes()[3].children, vec![5, 4]);
        assert_eq!(tree.nodes()[6].san, "cxd4");

        // Next nearest variation is c5 under e4; selected node stays selected.
        tree.promote();
        assert_eq!(tree.current(), 6);
        assert_eq!(tree.nodes()[1].children, vec![3, 2]);
        assert_eq!(tree.nodes()[tree.current()].san, "cxd4");
        let pgn = tree.to_pgn();
        assert_eq!(Tree::parse(&pgn).unwrap().to_pgn(), pgn);

        // Mainline selection is a no-op.
        let mut mainline = Tree::default();
        mainline.play("e4").unwrap();
        mainline.play("e5").unwrap();
        let before = mainline.clone();
        mainline.promote();
        assert_eq!(mainline, before);
    }

    #[test]
    fn delete_removes_subtree_repairs_selection_and_compacts_indices() {
        let mut tree = Tree::default();
        tree.play("e4").unwrap();
        tree.play("e5").unwrap();
        tree.play("Nf3").unwrap();
        tree.back();
        tree.back();
        tree.play("c5").unwrap();
        tree.play("Nf3").unwrap();
        tree.play("Nc6").unwrap();
        // Tree currently: 0:{1}; 1:{2,4}; 2:{3}; 4:{5}; 5:{6}.
        tree.select(2); // e5 subtree contains 2 and 3

        tree.delete();
        assert_eq!(tree.current(), 1);
        assert_eq!(tree.nodes().len(), 5);
        let nodes = tree.nodes();
        assert_eq!(nodes[0].san, "");
        assert_eq!(nodes[0].children, vec![1]);
        assert_eq!(nodes[1].san, "e4");
        assert_eq!(nodes[1].children, vec![2]);
        assert_eq!(nodes[2].san, "c5");
        assert_eq!(nodes[2].children, vec![3]);
        assert_eq!(nodes[3].san, "Nf3");
        assert_eq!(nodes[3].children, vec![4]);
        assert_eq!(nodes[4].san, "Nc6");
        assert_eq!(tree.fen(), nodes[1].fen);

        let pgn = tree.to_pgn();
        assert_eq!(pgn, "1. e4 c5 2. Nf3 Nc6 *");
        let mut expected = tree.clone();
        expected.select(0);
        assert_eq!(Tree::parse(&pgn).unwrap(), expected);

        // Root deletion is ignored.
        tree.select(0);
        let before = tree.clone();
        tree.delete();
        assert_eq!(tree, before);
    }

    #[test]
    fn set_tag_updates_inserts_removes_and_validates() {
        let mut tree = Tree::parse("[Event \"Old\"]\n[White \"Alice\"]\n\n1. e4 *").unwrap();
        tree.set_tag("Event", "New").unwrap();
        assert_eq!(tree.tags()[0], ("Event".to_string(), "New".to_string()));
        tree.set_tag("Site", "Paris").unwrap();
        tree.set_tag("WhiteElo", "2100").unwrap();
        assert_eq!(
            tree.tags(),
            [
                ("Event".to_string(), "New".to_string()),
                ("White".to_string(), "Alice".to_string()),
                ("Site".to_string(), "Paris".to_string()),
                ("WhiteElo".to_string(), "2100".to_string()),
            ]
        );
        // Empty values remove the tag instead of writing an empty pair.
        tree.set_tag("Site", "").unwrap();
        assert!(tree.tags().iter().all(|(key, _)| key != "Site"));
        tree.set_tag("White", "").unwrap();
        assert!(tree.tags().iter().all(|(key, _)| key != "White"));

        // Result stays in sync with the movetext outcome.
        tree.set_tag("Result", "1-0").unwrap();
        assert_eq!(tree.result(), "1-0");
        assert!(tree.to_pgn().ends_with("1. e4 1-0"));
        assert!(tree
            .tags()
            .iter()
            .any(|(key, value)| key == "Result" && value == "1-0"));
        tree.set_tag("Result", "0-1").unwrap();
        assert_eq!(tree.result(), "0-1");
        assert_eq!(
            tree.tags()
                .iter()
                .find(|(key, _)| key == "Result")
                .unwrap()
                .1,
            "0-1"
        );

        // Quotes and backslashes are escaped on export and decode back.
        let value = "A \"quoted\" name \\ path";
        tree.set_tag("Event", value).unwrap();
        let pgn = tree.to_pgn();
        assert!(
            pgn.contains("[Event \"A \\\"quoted\\\" name \\\\ path\"]\n"),
            "{pgn}"
        );
        assert_eq!(
            Tree::parse(&pgn)
                .unwrap()
                .tags()
                .iter()
                .find(|(key, _)| key == "Event")
                .unwrap()
                .1,
            value
        );

        // Invalid names, control characters and result tokens are rejected
        // without mutating the tree.
        let before = tree.clone();
        for name in ["", "White Player", "1White", "White\"", "Whi te"] {
            assert!(matches!(
                tree.set_tag(name, "x"),
                Err(TreeError::InvalidTag(_))
            ));
        }
        for value in ["line\nbreak", "nul\0", "tab\t"] {
            assert!(matches!(
                tree.set_tag("Site", value),
                Err(TreeError::InvalidTagValue(_))
            ));
        }
        for result in ["", "2-0", "white"] {
            assert!(matches!(
                tree.set_tag("Result", result),
                Err(TreeError::InvalidTagValue(_))
            ));
        }
        assert_eq!(tree, before);
        assert!(tree.set_tag("Custom-Tag_1", "ok").is_ok());
    }

    #[test]
    fn to_pgn_with_matches_react_export_options() {
        // An empty tree exports the full default header roster.
        assert_eq!(
            Tree::default().to_pgn_with(PgnOptions::default()),
            "[Event \"?\"]\n[Site \"?\"]\n[Date \"????.??.??\"]\n[Round \"?\"]\n[White \"?\"]\n[Black \"?\"]\n[Result \"*\"]\n\n*"
        );

        let mut tree = Tree::parse(
            "[Event \"Test \\\"Cup\\\"\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[TimeControl \"300+3\"]\n[Result \"1-0\"]\n\n1. e4 {best} $1 e5 (1... c5 2. Nf3) 2. Nf3 { [%eval 0.3] good } 1-0",
        )
        .unwrap();
        tree.set_tag("White", "A \\ \"B\"").unwrap();
        let full = tree.to_pgn_with(PgnOptions::default());
        assert!(full.starts_with(
            "[Event \"Test \\\"Cup\\\"\"]\n[Site \"?\"]\n[Date \"????.??.??\"]\n[Round \"?\"]\n[White \"A \\\\ \\\"B\\\"\"]\n[Black \"Bob\"]\n[Result \"1-0\"]\n[TimeControl \"300+3\"]\n\n"
        ));
        assert!(full.contains("1. e4 $1 {best} e5"));
        assert!(full.contains("(1... c5 2. Nf3)"));
        assert!(full.contains("{[%eval 0.3] good}"));
        assert!(full.ends_with("1-0"));

        let plain = tree.to_pgn_with(PgnOptions {
            comments: false,
            glyphs: false,
            variations: false,
            extra_markups: false,
        });
        assert!(plain.contains("1. e4 e5 2. Nf3 1-0"));
        assert!(!plain.contains("{best}"));
        assert!(!plain.contains("$1"));
        assert!(!plain.contains("(1... c5"));
        assert!(!plain.contains("[%eval"));

        let markup_only = tree.to_pgn_with(PgnOptions {
            comments: false,
            glyphs: true,
            variations: true,
            extra_markups: true,
        });
        assert!(markup_only.contains("[%eval 0.3]"));
        assert!(!markup_only.contains("good"));
        assert!(markup_only.contains("$1"));
        assert!(markup_only.contains("(1... c5 2. Nf3)"));

        let text_only = tree.to_pgn_with(PgnOptions {
            comments: true,
            glyphs: false,
            variations: false,
            extra_markups: false,
        });
        assert!(text_only.contains("{best}"));
        assert!(text_only.contains("{good}"));
        assert!(!text_only.contains("[%eval"));

        // Custom starting positions export SetUp/FEN after the roster.
        let custom =
            Tree::parse("[FEN \"r3k2r/8/8/8/8/8/8/R3K2R b KQkq - 0 7\"]\n\n7... O-O-O *").unwrap();
        let out = custom.to_pgn_with(PgnOptions::default());
        assert!(out.contains(
            "[SetUp \"1\"]\n[FEN \"r3k2r/8/8/8/8/8/8/R3K2R b KQkq - 0 7\"]\n\n7... O-O-O *"
        ));
        // Existing round-trip export is unaffected by the new helper.
        assert_eq!(tree.to_pgn(), Tree::parse(&tree.to_pgn()).unwrap().to_pgn());
    }

    #[test]
    fn from_fen_validates_and_preserves_setup_headers() {
        let initial = Tree::from_fen(INITIAL_FEN).unwrap();
        assert_eq!(initial.fen(), INITIAL_FEN);
        assert!(initial.tags().is_empty());
        assert_eq!(Tree::parse(&initial.to_pgn()).unwrap(), initial);

        let fen = "r3k2r/8/8/8/8/8/8/R3K2R b KQkq - 0 7";
        let mut tree = Tree::from_fen(fen).unwrap();
        assert_eq!(tree.fen(), fen);
        assert_eq!(
            tree.tags(),
            [
                ("SetUp".to_string(), "1".to_string()),
                ("FEN".to_string(), fen.to_string()),
            ]
        );
        let pgn = tree.to_pgn();
        assert!(pgn.contains("[SetUp \"1\"]\n"));
        assert!(pgn.contains(&format!("[FEN \"{fen}\"]\n")));
        let reparsed = Tree::parse(&pgn).unwrap();
        assert_eq!(reparsed, tree);
        assert_eq!(reparsed.tags(), tree.tags());

        tree.play("O-O-O").unwrap();
        assert_eq!(tree.nodes()[1].san, "O-O-O");
        assert_eq!(tree.nodes()[1].fen, "2kr3r/8/8/8/8/8/8/R3K2R w KQ - 1 8");
        let edited_pgn = tree.to_pgn();
        let edited = Tree::parse(&edited_pgn).unwrap();
        let mut expected = tree.clone();
        expected.select(0);
        assert_eq!(edited, expected);
        assert_eq!(edited.to_pgn(), edited_pgn);

        let err = Tree::from_fen("not a fen").unwrap_err();
        assert!(matches!(err, TreeError::InvalidFen(_)));
    }

    #[test]
    fn variation_repeating_the_main_move_never_becomes_the_main_line() {
        let pgn = "1. e4 e5 (1... e5 {see game 2} 2. d4 exd4) 2. Nf3 Nc6 *";
        assert_eq!(Tree::parse(pgn).unwrap().to_pgn(), pgn);
        let pgn = "1. e4 (1. e4 c5 2. Nf3) 1... e5 2. Nc3 *";
        let mut tree = Tree::parse(pgn).unwrap();
        for san in ["e4", "e5", "Nc3"] {
            tree.forward();
            assert_eq!(tree.nodes()[tree.current()].san, san);
        }
        // Playing an existing move still selects it instead of duplicating.
        tree.select(0);
        let count = tree.nodes().len();
        tree.play("e4").unwrap();
        assert_eq!(tree.nodes().len(), count);
        assert_eq!(tree.current(), tree.nodes()[0].children[0]);
    }

    #[test]
    fn chess960_games_open_castle_and_round_trip() {
        let fen = "bqnbrkrn/pppppppp/8/8/8/8/PPPPPPPP/BQNBRKRN w KQkq - 0 1";
        let pgn = format!(
            "[Variant \"Chess960\"]\n[SetUp \"1\"]\n[FEN \"{fen}\"]\n\n1. Ng3 Ng6 2. O-O O-O *"
        );
        let tree = Tree::parse(&pgn).unwrap();
        assert_eq!(tree.to_pgn(), pgn);

        // King b1, rook a1: c1 is both a plain king move and the castling
        // target, so castling must be spelled as king takes rook.
        let mut tree = Tree::from_fen("1k6/8/8/8/8/8/8/RK6 w Q - 0 1").unwrap();
        let moves = tree.legal_moves();
        let unique: std::collections::HashSet<_> = moves.iter().collect();
        assert_eq!(unique.len(), moves.len(), "{moves:?}");
        assert!(has_move(&tree, "b1a1") && has_move(&tree, "b1c1"));
        tree.play("b1a1").unwrap();
        assert_eq!(tree.nodes()[tree.current()].san, "O-O-O");
        assert_eq!(
            move_uci("1k6/8/8/8/8/8/8/RK6 w Q - 0 1", "O-O-O").as_deref(),
            Some("b1a1")
        );
    }

    #[test]
    fn null_moves_are_refused_with_a_clear_reason() {
        for pgn in ["1. e4 -- 2. d4 *", "1. e4 Z0 2. d4 *"] {
            assert_eq!(Tree::parse(pgn), Err(TreeError::NullMove));
        }
        assert!(TreeError::NullMove.to_string().contains("null move"));
    }

    #[test]
    fn comments_of_a_variation_without_moves_are_kept() {
        let tree = Tree::parse("1. e4 e5 ({only a remark}) 2. Nf3 *").unwrap();
        assert_eq!(tree.to_pgn(), "1. e4 e5 {only a remark} 2. Nf3 *");
    }
}

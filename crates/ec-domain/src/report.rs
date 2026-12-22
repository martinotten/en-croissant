//! Data model behind React's Analysis → Report sub-tab.
//!
//! This is a pure port of the report panel's non-visual logic:
//!
//! - the evaluation chart series from
//!   `src/components/common/EvalChart.tsx` (CS/WDL modes, labels, terminal
//!   fallbacks, annotation dots and gradient offset), with move labels from
//!   `src/components/common/evalChartMoveLabel.ts` and mainline iteration from
//!   `src/utils/treeReducer.ts`;
//! - the Lichess phase divider in `src/utils/phase.ts`;
//! - accuracy/ACPL and annotation counts from
//!   `src/domain/tree/gameStats.ts` and `src/domain/score/evaluation.ts`.
//!   The evaluation formulas themselves live in [`crate::analysis`] and are
//!   reused here.
//!
//! Scores are stored on [`Node::score`], parsed from the tree's `[%eval ...]`
//! comment markup at PGN load time and written by report analysis, matching
//! `src/domain/pgn/parser.ts` and `node.score` in the React tree. Engine WDL
//! triples are stored on [`Node::wdl`] in memory when the engine reports them
//! (`UCI_ShowWDL`); React's PGN export writes only the evaluation score, so
//! WDL does not round-trip through PGN. When no point has a WDL triple, WDL
//! mode behaves like React's "Enable WDL" alert (`is_wdl_available() == false`).

use shakmaty::{Bitboard, Chess, Color, Position, Rank, Square};

use crate::analysis::{get_accuracy, get_cp_loss, get_win_chance, normalize_score};
use crate::nag_glyph;
use crate::{position_from_fen, Node, ScoreValue, Tree};

/// Translation key for the "Middlegame" reference line
/// (`Board.Analysis.Middlegame` in `EvalChart.tsx`).
pub const MIDDLEGAME_LABEL_KEY: &str = "Board.Analysis.Middlegame";
/// Translation key for the "Endgame" reference line
/// (`Board.Analysis.Endgame` in `EvalChart.tsx`).
pub const ENDGAME_LABEL_KEY: &str = "Board.Analysis.Endgame";

/// React `gameStats.ts` `INITIAL_SCORE`: neutral +0.15 when the root has no
/// evaluation.
pub const INITIAL_SCORE: ScoreValue = ScoreValue::Cp(15.0);

/// Basic move-quality annotation glyphs in React's `ANNOTATION_INFO` order
/// (`src/presentation/annotation.ts`), which is also the Report panel's table
/// row order.
pub const BASIC_ANNOTATIONS: [&str; 6] = ["!!", "!", "!?", "?!", "?", "??"];

/// Advantage evaluation glyphs in React `AnnotationPanel` order
/// (`src/components/panels/annotation/AnnotationPanel.tsx`).
pub const ADVANTAGE_ANNOTATIONS: [&str; 8] = ["+-", "±", "⩲", "=", "∞", "⩱", "∓", "-+"];

/// Extra annotation glyphs in React `AnnotationPanel` order (shown under the
/// collapsible "more" control).
pub const EXTRA_ANNOTATIONS: [&str; 11] = ["N", "↑↑", "↑", "→", "⇆", "=∞", "⊕", "∆", "□", "⨀", "⊗"];

/// Annotation groups from `src/domain/annotation/annotation.ts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnotationGroup {
    Basic,
    Advantage,
}

/// One row of React's `ANNOTATION_INFO`
/// (`src/presentation/annotation.ts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnotationInfo {
    pub glyph: &'static str,
    pub group: Option<AnnotationGroup>,
    pub name: &'static str,
    pub translation_key: Option<&'static str>,
    pub color: Option<&'static str>,
    pub nag: u8,
}

/// The complete `ANNOTATION_INFO` table in React insertion order.
pub const ANNOTATION_INFO: [AnnotationInfo; 26] = [
    AnnotationInfo {
        glyph: "",
        group: None,
        name: "None",
        translation_key: None,
        color: Some("gray"),
        nag: 0,
    },
    AnnotationInfo {
        glyph: "!!",
        group: Some(AnnotationGroup::Basic),
        name: "Brilliant",
        translation_key: Some("Brilliant"),
        color: Some("cyan"),
        nag: 3,
    },
    AnnotationInfo {
        glyph: "!",
        group: Some(AnnotationGroup::Basic),
        name: "Good",
        translation_key: Some("Good"),
        color: Some("teal"),
        nag: 1,
    },
    AnnotationInfo {
        glyph: "!?",
        group: Some(AnnotationGroup::Basic),
        name: "Interesting",
        translation_key: Some("Interesting"),
        color: Some("lime"),
        nag: 5,
    },
    AnnotationInfo {
        glyph: "?!",
        group: Some(AnnotationGroup::Basic),
        name: "Dubious",
        translation_key: Some("Dubious"),
        color: Some("yellow"),
        nag: 6,
    },
    AnnotationInfo {
        glyph: "?",
        group: Some(AnnotationGroup::Basic),
        name: "Mistake",
        translation_key: Some("Mistake"),
        color: Some("orange"),
        nag: 2,
    },
    AnnotationInfo {
        glyph: "??",
        group: Some(AnnotationGroup::Basic),
        name: "Blunder",
        translation_key: Some("Blunder"),
        color: Some("red"),
        nag: 4,
    },
    AnnotationInfo {
        glyph: "+-",
        group: Some(AnnotationGroup::Advantage),
        name: "White is winning",
        translation_key: Some("WhiteWinning"),
        color: None,
        nag: 18,
    },
    AnnotationInfo {
        glyph: "±",
        group: Some(AnnotationGroup::Advantage),
        name: "White has a clear advantage",
        translation_key: Some("WhiteAdvantage"),
        color: None,
        nag: 16,
    },
    AnnotationInfo {
        glyph: "⩲",
        group: Some(AnnotationGroup::Advantage),
        name: "White has a slight advantage",
        translation_key: Some("WhiteEdge"),
        color: None,
        nag: 14,
    },
    AnnotationInfo {
        glyph: "=",
        group: Some(AnnotationGroup::Advantage),
        name: "Equal position",
        translation_key: Some("Equal"),
        color: None,
        nag: 10,
    },
    AnnotationInfo {
        glyph: "∞",
        group: Some(AnnotationGroup::Advantage),
        name: "Unclear position",
        translation_key: Some("Unclear"),
        color: None,
        nag: 13,
    },
    AnnotationInfo {
        glyph: "⩱",
        group: Some(AnnotationGroup::Advantage),
        name: "Black has a slight advantage",
        translation_key: Some("BlackEdge"),
        color: None,
        nag: 15,
    },
    AnnotationInfo {
        glyph: "∓",
        group: Some(AnnotationGroup::Advantage),
        name: "Black has a clear advantage",
        translation_key: Some("BlackAdvantage"),
        color: None,
        nag: 17,
    },
    AnnotationInfo {
        glyph: "-+",
        group: Some(AnnotationGroup::Advantage),
        name: "Black is winning",
        translation_key: Some("BlackWinning"),
        color: None,
        nag: 19,
    },
    AnnotationInfo {
        glyph: "N",
        group: None,
        name: "Novelty",
        translation_key: Some("Novelty"),
        color: None,
        nag: 146,
    },
    AnnotationInfo {
        glyph: "↑↑",
        group: None,
        name: "Development",
        translation_key: Some("Development"),
        color: None,
        nag: 32,
    },
    AnnotationInfo {
        glyph: "↑",
        group: None,
        name: "Initiative",
        translation_key: Some("Initiative"),
        color: None,
        nag: 36,
    },
    AnnotationInfo {
        glyph: "→",
        group: None,
        name: "Attack",
        translation_key: Some("Attack"),
        color: None,
        nag: 40,
    },
    AnnotationInfo {
        glyph: "⇆",
        group: None,
        name: "Counterplay",
        translation_key: Some("Counterplay"),
        color: None,
        nag: 132,
    },
    AnnotationInfo {
        glyph: "=∞",
        group: None,
        name: "With compensation",
        translation_key: Some("WithCompensation"),
        color: None,
        nag: 44,
    },
    AnnotationInfo {
        glyph: "⊕",
        group: None,
        name: "Time Trouble",
        translation_key: Some("TimeTrouble"),
        color: None,
        nag: 138,
    },
    AnnotationInfo {
        glyph: "∆",
        group: None,
        name: "With the idea",
        translation_key: Some("WithIdea"),
        color: None,
        nag: 140,
    },
    AnnotationInfo {
        glyph: "□",
        group: None,
        name: "Only move",
        translation_key: Some("OnlyMove"),
        color: None,
        nag: 7,
    },
    AnnotationInfo {
        glyph: "⨀",
        group: None,
        name: "Zugzwang",
        translation_key: Some("Zugzwang"),
        color: None,
        nag: 22,
    },
    AnnotationInfo {
        glyph: "⊗",
        group: None,
        name: "Miss",
        translation_key: Some("Miss"),
        color: Some("red"),
        nag: 9,
    },
];

/// Looks up an annotation in [`ANNOTATION_INFO`].
pub fn annotation_info(glyph: &str) -> Option<&'static AnnotationInfo> {
    ANNOTATION_INFO.iter().find(|info| info.glyph == glyph)
}

/// Maps a NAG to its annotation info using React's `NAG_INFO` glyphs.
pub fn annotation_for_nag(nag: u8) -> Option<&'static AnnotationInfo> {
    annotation_info(nag_glyph(nag)?)
}

/// Position of a basic glyph in [`BASIC_ANNOTATIONS`].
pub fn basic_annotation_index(glyph: &str) -> Option<usize> {
    BASIC_ANNOTATIONS
        .iter()
        .position(|candidate| *candidate == glyph)
}

/// React `isBasicAnnotation`: only `!`, `!!`, `?`, `??`, `!?`, `?!` draw
/// chart dots and count in the Report summary table.
pub fn is_basic_annotation(glyph: &str) -> bool {
    basic_annotation_index(glyph).is_some()
}

/// Parses a single `[%eval ...]` markup token from a comment.
///
/// Mirrors chessops `parseComment` in `src/domain/pgn/parser.ts`
/// (`/\\[%eval\\s(?:#([+-]?\\d+)|([+-]?\\d+(?:\\.\\d+)?))(?:,(\\d+))?\\]/`):
/// pawns are converted to centipawns (`* 100`) and `#n` becomes a mate score.
/// The optional `,depth` suffix is ignored. If a comment contains more than one
/// eval markup, the last one wins, as in the global regex replace.
pub fn parse_eval_comment(comment: &str) -> Option<ScoreValue> {
    let mut found = None;
    let mut offset = 0;
    while let Some(relative) = comment[offset..].find("[%eval") {
        let start = offset + relative;
        let after = start + "[%eval".len();
        let Some(first) = comment.as_bytes().get(after) else {
            break;
        };
        if !first.is_ascii_whitespace() {
            offset = after;
            continue;
        }
        let Some(relative_end) = comment[after..].find(']') else {
            break;
        };
        let end = after + relative_end;
        if let Some(value) = parse_eval_token(comment[after..end].trim()) {
            found = Some(value);
        }
        offset = end + 1;
    }
    found
}

fn parse_eval_token(token: &str) -> Option<ScoreValue> {
    let token = token.split(',').next()?.trim();
    if let Some(mate) = token.strip_prefix('#') {
        return mate.trim().parse::<i32>().ok().map(ScoreValue::Mate);
    }
    let value = token.parse::<f64>().ok()?;
    value.is_finite().then_some(ScoreValue::Cp(value * 100.0))
}

/// The evaluation attached to a [`Node`], stored as React's `node.score.value`
/// from `[%eval ...]` markup or report analysis. Falls back to parsing comment
/// markup for nodes constructed before the stored field was populated.
pub fn node_score(node: &Node) -> Option<ScoreValue> {
    node.score
        .or_else(|| crate::score_from_comments(&node.comments))
}

/// Gives a `#0` score the sign of the side that delivered mate in `fen`.
///
/// `[%eval #0]` does not say who won, so the winner has to come from the
/// position. The stored score stays `#0` for the PGN round trip; the returned
/// `Mate(1)` / `Mate(-1)` is only for consumers that look at the sign. Any
/// other score, and `#0` outside a checkmate, is returned unchanged.
pub fn resolve_mate_score(score: ScoreValue, fen: &str) -> ScoreValue {
    if score != ScoreValue::Mate(0) {
        return score;
    }
    match position_from_fen(fen) {
        Ok(position) if position.is_checkmate() => {
            ScoreValue::Mate(if position.turn() == Color::White {
                -1
            } else {
                1
            })
        }
        _ => score,
    }
}

fn resolved_node_score(node: &Node) -> Option<ScoreValue> {
    node_score(node).map(|score| resolve_mate_score(score, &node.fen))
}

/// The WDL triple attached to a [`Node`] in memory (tenths of a percent,
/// matching React's `node.score.wdl` and [`EvalChartPoint::wdl`]). React's PGN
/// parser and exporter do not carry WDL, so values are `None` after a PGN
/// round-trip.
pub fn node_wdl(node: &Node) -> Option<[f64; 3]> {
    node.wdl
        .map(|[white, draw, black]| [f64::from(white), f64::from(draw), f64::from(black)])
}

/// Annotation glyphs for a node's NAGs, sorted by canonical NAG like React's
/// `root.annotations.sort((a, b) => ANNOTATION_NAGS[a] - ANNOTATION_NAGS[b])`.
/// Unknown NAGs are ignored (React keeps them in `unknownNags`).
pub fn annotations_from_nags(nags: &[u8]) -> Vec<&'static str> {
    let mut annotations: Vec<&'static AnnotationInfo> = nags
        .iter()
        .filter_map(|&nag| annotation_for_nag(nag))
        .collect();
    annotations.sort_by_key(|info| info.nag);
    annotations.into_iter().map(|info| info.glyph).collect()
}

/// Which evaluation chart React's `reportTypeAtom` renders.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EvalChartMode {
    /// `CP` tab: plots `yValue` in `[-1, 1]`.
    #[default]
    Cp,
    /// `WDL` tab: plots White/Draw/Black percentages.
    Wdl,
}

/// A point plotted by WDL mode, or the CP-mode y-value.
#[derive(Clone, PartialEq)]
pub enum EvalChartPlotValue {
    /// CP-mode `yValue` from `2 / (1 + exp(-0.004 * cp)) - 1`.
    Cp(f64),
    /// Raw WDL triple `[White, Draw, Black]` in tenths of a percent (the
    /// tooltip divides each by 10, matching `EvalChart.tsx`).
    Wdl([f64; 3]),
}

impl std::fmt::Debug for EvalChartPlotValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cp(value) => f.debug_tuple("Cp").field(value).finish(),
            Self::Wdl(values) => f.debug_tuple("Wdl").field(values).finish(),
        }
    }
}

/// Whether a terminal leaf has a fallback evaluation in `EvalChart.tsx`
/// (`getYValue` / `getEvalText` checkmate and stalemate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalKind {
    Checkmate,
    Stalemate,
}

/// One mainline move's data point in the evaluation chart
/// (`DataPoint` in `src/components/common/EvalChart.tsx`).
#[derive(Clone, Debug, PartialEq)]
pub struct EvalChartPoint {
    /// 1-based half-move number along the mainline (first move = 1).
    pub ply: usize,
    /// 0-based index into the chart data array. React's `middlegamePly` and
    /// `endgamePly` index this same array.
    pub data_index: usize,
    /// Full-move number from React's `moveLabel` (`ceil(halfMoves / 2)`).
    pub move_number: u32,
    /// Side that played the move.
    pub side: Color,
    /// Move SAN.
    pub san: String,
    /// React `moveLabel`: `"1. e4"`, `"1... e5"`, plus comma-joined annotations.
    pub label: String,
    /// Global index in `Tree::nodes()`; pass to `Tree::select` to jump here.
    pub node_id: usize,
    /// Child-index path from the root (`[0]`, `[0, 0]`, ...), React's
    /// `movePath`.
    pub path: Vec<usize>,
    /// Parsed `node.score.value`, if any.
    pub score: Option<ScoreValue>,
    /// White-perspective centipawns clamped to +/-1000 by React's
    /// `normalizeScore` (mate pinned to +/-1000, mate 0 to 0).
    pub cp: Option<f64>,
    /// Mate distance when the score is a mate.
    pub mate: Option<i32>,
    /// React `getYValue` for CP mode in `[-1, 1]`; `None` means `"none"` (a gap).
    /// Mate > 0 maps to +1 and mate <= 0 to -1; unscored terminal leaves use
    /// checkmate/stalemate fallbacks.
    pub y_value: Option<f64>,
    /// Win chance derived from [`Self::cp`] with React's `getWinChance` (0..100).
    pub win_chance: Option<f64>,
    /// Raw WDL triple `[White, Draw, Black]` (tenths of a percent) when the
    /// caller supplied one; `None` from tree comments alone.
    pub wdl: Option<[f64; 3]>,
    /// First annotation glyph (`node.annotations[0]`), if any.
    pub annotation: Option<&'static str>,
    /// Canonical NAG of [`Self::annotation`].
    pub annotation_nag: Option<u8>,
    /// Mantine colour name for the tooltip title / dot, `"gray"` when absent
    /// (React `ANNOTATION_INFO[annotation]?.color || "gray"`).
    pub annotation_color: &'static str,
    /// Whether the chart draws a dot (`isBasicAnnotation(annotation)`).
    pub is_basic_annotation: bool,
    /// Checkmate/stalemate fallback used when the node has no score and is a
    /// leaf.
    pub terminal: Option<TerminalKind>,
}

impl EvalChartPoint {
    /// WDL percentages for React's tooltip (`wdl[i] / 10`).
    pub fn wdl_percentages(&self) -> Option<[f64; 3]> {
        self.wdl
            .map(|wdl| [wdl[0] / 10.0, wdl[1] / 10.0, wdl[2] / 10.0])
    }

    /// Returns this point's plotted value in `mode`.
    pub fn plot_value(&self, mode: EvalChartMode) -> Option<EvalChartPlotValue> {
        match mode {
            EvalChartMode::Cp => self.y_value.map(EvalChartPlotValue::Cp),
            EvalChartMode::Wdl => self.wdl.map(EvalChartPlotValue::Wdl),
        }
    }
}

/// One phase marker line drawn on the chart (`EvalChart.tsx` reference lines).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhaseMarker {
    pub phase: GamePhase,
    /// 0-based index into the chart data array (React's `*Ply` value).
    pub ply: usize,
    /// Translation key for the reference-line label.
    pub label_key: &'static str,
}

/// Phase of a move according to `getGamePhases`
/// (`src/utils/phase.ts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GamePhase {
    Opening,
    Middlegame,
    Endgame,
}

impl GamePhase {
    /// React only labels the middlegame and endgame reference lines.
    pub fn label_key(self) -> Option<&'static str> {
        match self {
            GamePhase::Opening => None,
            GamePhase::Middlegame => Some(MIDDLEGAME_LABEL_KEY),
            GamePhase::Endgame => Some(ENDGAME_LABEL_KEY),
        }
    }
}

/// Result of React's `getGamePhases`
/// (`src/utils/phase.ts`): 0-based indices into the move/board array.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GamePhases {
    pub middlegame_ply: Option<usize>,
    pub endgame_ply: Option<usize>,
}

impl GamePhases {
    /// Phase active at `ply` (React's 0-based chart data index). Opening runs
    /// from index 0 until the middlegame marker, matching the absence of an
    /// opening reference line in `EvalChart.tsx`.
    pub fn phase_at(&self, ply: usize) -> GamePhase {
        if self.endgame_ply.is_some_and(|end| ply >= end) {
            GamePhase::Endgame
        } else if self.middlegame_ply.is_some_and(|mid| ply >= mid) {
            GamePhase::Middlegame
        } else {
            GamePhase::Opening
        }
    }

    /// Reference lines to draw, middlegame before endgame, with translation
    /// keys.
    pub fn markers(&self) -> Vec<PhaseMarker> {
        let mut markers = Vec::new();
        if let Some(ply) = self.middlegame_ply {
            markers.push(PhaseMarker {
                phase: GamePhase::Middlegame,
                ply,
                label_key: MIDDLEGAME_LABEL_KEY,
            });
        }
        if let Some(ply) = self.endgame_ply {
            markers.push(PhaseMarker {
                phase: GamePhase::Endgame,
                ply,
                label_key: ENDGAME_LABEL_KEY,
            });
        }
        markers
    }
}

/// Complete evaluation chart model for a tree's mainline.
#[derive(Clone, Debug, PartialEq)]
pub struct EvalChartSeries {
    pub mode: EvalChartMode,
    pub points: Vec<EvalChartPoint>,
    pub phases: GamePhases,
    /// React `gradientOffset(data)` for the CP area chart's zero split.
    pub gradient_offset: f64,
}

impl EvalChartSeries {
    /// React `!isWDLDisabled`: at least one point has a non-zero WDL triple.
    pub fn is_wdl_available(&self) -> bool {
        self.points.iter().any(|point| {
            point
                .wdl
                .is_some_and(|wdl| wdl.iter().any(|value| *value != 0.0))
        })
    }

    /// Data values in the active mode, `None` for gaps.
    pub fn plot_values(&self) -> Vec<Option<EvalChartPlotValue>> {
        self.points
            .iter()
            .map(|point| point.plot_value(self.mode))
            .collect()
    }

    /// CP-mode `yValue` series.
    pub fn cp_values(&self) -> Vec<Option<f64>> {
        self.points.iter().map(|point| point.y_value).collect()
    }

    /// WDL-mode raw triples.
    pub fn wdl_values(&self) -> Vec<Option<[f64; 3]>> {
        self.points.iter().map(|point| point.wdl).collect()
    }

    /// Finds the chart point for a tree node (click / current-position line).
    pub fn point_for_node(&self, node_id: usize) -> Option<&EvalChartPoint> {
        self.points.iter().find(|point| point.node_id == node_id)
    }
}

fn mainline_nodes(tree: &Tree) -> Vec<usize> {
    let nodes = tree.nodes();
    let mut line = Vec::new();
    let mut current = 0usize;
    while let Some(&child) = nodes.get(current).and_then(|node| node.children.first()) {
        line.push(child);
        current = child;
    }
    line
}

fn root_half_moves(tree: &Tree) -> usize {
    let Some(root) = tree.nodes().first() else {
        return 0;
    };
    match position_from_fen(&root.fen) {
        Ok(position) => {
            let fullmoves = position.fullmoves().get() as usize;
            (fullmoves.saturating_sub(1)) * 2 + usize::from(position.turn() == Color::Black)
        }
        Err(_) => 0,
    }
}

fn move_label(node: &Node, move_number: u32, annotations: &[&str]) -> String {
    let turn = position_from_fen(&node.fen)
        .ok()
        .map(|position| position.turn());
    let dots = if turn == Some(Color::Black) { "" } else { ".." };
    format!("{move_number}.{dots} {}{}", node.san, annotations.join(","))
}

/// Chart height of a score, `None` for a `#0` whose winner is unknown.
fn react_y_value(score: ScoreValue) -> Option<f64> {
    match score {
        ScoreValue::Cp(cp) => Some(2.0 / (1.0 + (-0.004 * cp).exp()) - 1.0),
        ScoreValue::Mate(0) => None,
        ScoreValue::Mate(mate) => Some(if mate > 0 { 1.0 } else { -1.0 }),
    }
}

/// React `gradientOffset(data)`: fraction of the area chart above zero.
pub fn gradient_offset(points: &[EvalChartPoint]) -> f64 {
    let mut data_max = f64::NEG_INFINITY;
    let mut data_min = f64::INFINITY;
    for point in points {
        let value = point.y_value.unwrap_or(0.0);
        if value.is_nan() {
            data_max = f64::NAN;
            data_min = f64::NAN;
        } else {
            data_max = data_max.max(value);
            data_min = data_min.min(value);
        }
    }
    if data_max <= 0.0 {
        return 0.0;
    }
    if data_min >= 0.0 {
        return 1.0;
    }
    data_max / (data_max - data_min)
}

/// Builds the eval chart series for `tree`'s mainline, like `EvalChart.tsx`
/// (`getNodes` / `getData`).
///
/// The root node is excluded and iteration stops at a node without children;
/// each point carries its tree node id (`node_id`) and child-index path
/// (`path`). WDL points come from [`Node::wdl`] when available.
pub fn eval_chart_series(tree: &Tree, mode: EvalChartMode) -> EvalChartSeries {
    eval_chart_series_with_wdl(tree, mode, &[])
}

/// Same as [`eval_chart_series`], overlaying optional WDL triples indexed by
/// each point's [`EvalChartPoint::data_index`] before falling back to the
/// node's stored WDL.
pub fn eval_chart_series_with_wdl(
    tree: &Tree,
    mode: EvalChartMode,
    wdl: &[Option<[f64; 3]>],
) -> EvalChartSeries {
    let nodes = tree.nodes();
    let line = mainline_nodes(tree);
    let root_half = root_half_moves(tree);
    let mut points = Vec::with_capacity(line.len());
    let mut boards = Vec::new();

    for (index, &node_id) in line.iter().enumerate() {
        let node = &nodes[node_id];
        let ply = index + 1;
        let half_moves = root_half + ply;
        let move_number = half_moves.div_ceil(2) as u32;
        let side = if half_moves % 2 == 1 {
            Color::White
        } else {
            Color::Black
        };
        let annotations = annotations_from_nags(&node.nags);
        let annotation = annotations.first().copied();
        let info = annotation.and_then(annotation_info);
        let annotation_nag = info.map(|info| info.nag);
        let annotation_color = info.and_then(|info| info.color).unwrap_or("gray");
        let is_basic = info.is_some_and(|info| info.group == Some(AnnotationGroup::Basic));
        let score = node_score(node);
        let resolved = resolved_node_score(node);
        let cp = resolved.map(|score| normalize_score(score, Color::White));
        let mate = match score {
            Some(ScoreValue::Mate(mate)) => Some(mate),
            _ => None,
        };
        let mut terminal = None;
        let y_value = if let Some(resolved) = resolved {
            if score != Some(resolved) {
                terminal = Some(TerminalKind::Checkmate);
            }
            react_y_value(resolved)
        } else if node.children.is_empty() {
            match position_from_fen(&node.fen) {
                Ok(position) if position.is_checkmate() => {
                    terminal = Some(TerminalKind::Checkmate);
                    Some(if position.turn() == Color::White {
                        -1.0
                    } else {
                        1.0
                    })
                }
                Ok(position) if position.is_stalemate() => {
                    terminal = Some(TerminalKind::Stalemate);
                    Some(0.0)
                }
                _ => None,
            }
        } else {
            None
        };
        let win_chance = cp.map(get_win_chance);
        let point_wdl = wdl.get(index).copied().flatten().or_else(|| node_wdl(node));
        if let Ok(board) = position_from_fen(&node.fen) {
            boards.push(board);
        }
        points.push(EvalChartPoint {
            ply,
            data_index: index,
            move_number,
            side,
            san: node.san.clone(),
            label: move_label(node, move_number, &annotations),
            node_id,
            path: vec![0; ply],
            score,
            cp,
            mate,
            y_value,
            win_chance,
            wdl: point_wdl,
            annotation,
            annotation_nag,
            annotation_color,
            is_basic_annotation: is_basic,
            terminal,
        });
    }

    let phases = get_game_phases(&boards);
    let gradient_offset = gradient_offset(&points);
    EvalChartSeries {
        mode,
        points,
        phases,
        gradient_offset,
    }
}

/// Number of pieces that are neither pawns nor kings
/// (`majorsAndMinors` in `src/utils/phase.ts`).
pub fn majors_and_minors(position: &Chess) -> usize {
    let board = position.board();
    board.knights().count()
        + board.bishops().count()
        + board.rooks().count()
        + board.queens().count()
}

/// Whether either backrank has fewer than four pieces
/// (`backrankSparse` in `src/utils/phase.ts`).
pub fn backrank_sparse(position: &Chess) -> bool {
    let board = position.board();
    let first_rank = Bitboard::from_rank(Rank::First);
    let last_rank = Bitboard::from_rank(Rank::Eighth);
    let white_backrank = board.white().intersect(first_rank).count();
    let black_backrank = board.black().intersect(last_rank).count();
    white_backrank < 4 || black_backrank < 4
}

/// One 2x2 block's mixedness contribution (`mixednessRegionScore` in
/// `src/utils/phase.ts`, copied from Lichess scalachess `Divider.scala`).
pub fn mixedness_region_score(y: i32, white: i32, black: i32) -> i32 {
    if white == 0 && black == 0 {
        return 0;
    }
    if white == 1 && black == 0 {
        return 1 + (8 - y);
    }
    if white == 2 && black == 0 {
        return if y > 2 { 2 + (y - 2) } else { 0 };
    }
    if white == 3 && black == 0 {
        return if y > 1 { 3 + (y - 1) } else { 0 };
    }
    if white == 4 && black == 0 {
        return if y > 1 { 3 + (y - 1) } else { 0 };
    }

    if white == 0 && black == 1 {
        return 1 + y;
    }
    if white == 1 && black == 1 {
        return 5 + (4 - y).abs();
    }
    if white == 2 && black == 1 {
        return 4 + (y - 1);
    }
    if white == 3 && black == 1 {
        return 5 + (y - 1);
    }

    if white == 0 && black == 2 {
        return if y < 6 { 2 + (6 - y) } else { 0 };
    }
    if white == 1 && black == 2 {
        return 4 + (7 - y);
    }
    if white == 2 && black == 2 {
        return 7;
    }

    if white == 0 && black == 3 {
        return if y < 7 { 3 + (7 - y) } else { 0 };
    }
    if white == 1 && black == 3 {
        return 5 + (7 - y);
    }

    if white == 0 && black == 4 {
        return if y < 7 { 3 + (7 - y) } else { 0 };
    }

    0
}

/// Total mixedness over all 49 2x2 regions, with the same coordinates as
/// `mixedness` in `src/utils/phase.ts` (`y` is 1-based).
pub fn mixedness(position: &Chess) -> i32 {
    let board = position.board();
    let white = board.white();
    let black = board.black();
    let mut total = 0;
    for y in 0..=6u32 {
        for x in 0..=6u32 {
            let mut white_pieces = 0;
            let mut black_pieces = 0;
            for dy in 0..=1u32 {
                for dx in 0..=1u32 {
                    let square = Square::new((x + dx) | ((y + dy) << 3));
                    if white.contains(square) {
                        white_pieces += 1;
                    }
                    if black.contains(square) {
                        black_pieces += 1;
                    }
                }
            }
            total += mixedness_region_score(y as i32 + 1, white_pieces, black_pieces);
        }
    }
    total
}

/// Lichess phase divider from `src/utils/phase.ts`: the first board with ten or
/// fewer majors/minors, a sparse backrank, or mixedness > 150 starts the
/// middlegame; once the middlegame started, the first board with six or fewer
/// majors/minors starts the endgame. Returns 0-based indices into `boards`.
pub fn get_game_phases(boards: &[Chess]) -> GamePhases {
    let mut middlegame_ply = None;
    let mut endgame_ply = None;
    for (i, board) in boards.iter().enumerate() {
        if middlegame_ply.is_none()
            && (majors_and_minors(board) <= 10 || backrank_sparse(board) || mixedness(board) > 150)
        {
            middlegame_ply = Some(i);
        }
        if middlegame_ply.is_some() && endgame_ply.is_none() && majors_and_minors(board) <= 6 {
            endgame_ply = Some(i);
        }
    }
    GamePhases {
        middlegame_ply,
        endgame_ply,
    }
}

/// Phase markers for a tree's mainline, using the same move-node boards as
/// `EvalChart.tsx` (root excluded, invalid FENs filtered out).
pub fn get_game_phases_for_tree(tree: &Tree) -> GamePhases {
    let nodes = tree.nodes();
    let boards: Vec<Chess> = mainline_nodes(tree)
        .into_iter()
        .filter_map(|node_id| position_from_fen(&nodes[node_id].fen).ok())
        .collect();
    get_game_phases(&boards)
}

/// One row of the Report panel's annotation table (`GameStats` in
/// `src/components/panels/analysis/ReportPanel.tsx`):
/// White count · glyph · name · Black count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnotationRow {
    /// Move-quality glyph (`!!`, `!`, `!?`, `?!`, `?`, `??`).
    pub glyph: &'static str,
    /// English name from React's `ANNOTATION_INFO`.
    pub name: &'static str,
    /// Translation key under `Annotate.*`.
    pub translation_key: &'static str,
    /// Mantine colour name.
    pub color: &'static str,
    pub nag: u8,
    pub white: usize,
    pub black: usize,
}

/// Output of React's `getGameStats` plus the rendered annotation rows.
#[derive(Clone, Debug, PartialEq)]
pub struct GameStats {
    pub white_cpl: f64,
    pub black_cpl: f64,
    pub white_accuracy: f64,
    pub black_accuracy: f64,
    /// Counts indexed like [`BASIC_ANNOTATIONS`].
    pub white_annotations: [usize; 6],
    pub black_annotations: [usize; 6],
    /// Always six rows, in React's `ANNOTATION_INFO` order, including zero
    /// rows. Indexed like [`BASIC_ANNOTATIONS`].
    pub annotation_rows: [AnnotationRow; 6],
}

impl Default for GameStats {
    fn default() -> Self {
        let white_annotations = [0; 6];
        let black_annotations = [0; 6];
        Self {
            white_cpl: 0.0,
            black_cpl: 0.0,
            white_accuracy: 0.0,
            black_accuracy: 0.0,
            white_annotations,
            black_annotations,
            annotation_rows: build_annotation_rows(&white_annotations, &black_annotations),
        }
    }
}

impl GameStats {
    /// React `ReportPanel` shows accuracy cards only when both sides have a
    /// positive accuracy (`stats.whiteAccuracy > 0 && stats.blackAccuracy > 0`).
    pub fn shows_accuracy_cards(&self) -> bool {
        self.white_accuracy > 0.0 && self.black_accuracy > 0.0
    }

    /// Reduces a [`AnnotationRow`] lookup to a count.
    pub fn white_annotation_count(&self, glyph: &str) -> Option<usize> {
        basic_annotation_index(glyph).map(|index| self.white_annotations[index])
    }

    /// Reduces a [`AnnotationRow`] lookup to a count.
    pub fn black_annotation_count(&self, glyph: &str) -> Option<usize> {
        basic_annotation_index(glyph).map(|index| self.black_annotations[index])
    }
}

fn build_annotation_rows(
    white_annotations: &[usize; 6],
    black_annotations: &[usize; 6],
) -> [AnnotationRow; 6] {
    std::array::from_fn(|index| {
        let info = annotation_info(BASIC_ANNOTATIONS[index]).expect("basic annotation exists");
        AnnotationRow {
            glyph: info.glyph,
            name: info.name,
            translation_key: info.translation_key.unwrap_or(info.name),
            color: info.color.unwrap_or("gray"),
            nag: info.nag,
            white: white_annotations[index],
            black: black_annotations[index],
        }
    })
}

/// React `mean`: `arr.reduce((a, b) => a + b, 0) / arr.length` (NaN when empty).
pub fn mean(values: &[f64]) -> f64 {
    let sum = values.iter().fold(0.0, |acc, value| acc + value);
    sum / values.len() as f64
}

/// React `harmonicMean`: `length / sum(1 / Math.max(1, value))` (NaN when
/// empty; values below 1 or NaN follow `Math.max(1, value)`).
pub fn harmonic_mean(values: &[f64]) -> f64 {
    let sum = values.iter().fold(0.0, |acc, value| {
        let denominator = if value.is_nan() {
            f64::NAN
        } else {
            value.max(1.0)
        };
        acc + 1.0 / denominator
    });
    values.len() as f64 / sum
}

/// Port of React's `getGameStats` (`src/domain/tree/gameStats.ts`) reading
/// scores from `[%eval ...]` comments and annotations from NAGs.
///
/// An empty game returns the all-zero result. A non-empty game with no scores
/// yields NaN CPL/accuracy, as React's `mean([])` / `harmonicMean([])` do.
/// The score at the root defaults to [`INITIAL_SCORE`] when absent.
pub fn get_game_stats(tree: &Tree) -> GameStats {
    let nodes = tree.nodes();
    let line = mainline_nodes(tree);
    if line.is_empty() {
        return GameStats::default();
    }

    let root_half = root_half_moves(tree);
    let mut white_annotations = [0usize; 6];
    let mut black_annotations = [0usize; 6];
    let mut white_cpl = Vec::new();
    let mut black_cpl = Vec::new();
    let mut white_accuracies = Vec::new();
    let mut black_accuracies = Vec::new();
    let mut prev_score = nodes
        .first()
        .and_then(resolved_node_score)
        .unwrap_or(INITIAL_SCORE);

    for (index, &node_id) in line.iter().enumerate() {
        let node = &nodes[node_id];
        let half_moves = root_half + index + 1;
        let white_moved = half_moves % 2 == 1;
        for &nag in &node.nags {
            let Some(info) = annotation_for_nag(nag) else {
                continue;
            };
            if info.group != Some(AnnotationGroup::Basic) {
                continue;
            }
            let Some(slot) = basic_annotation_index(info.glyph) else {
                continue;
            };
            if white_moved {
                white_annotations[slot] += 1;
            } else {
                black_annotations[slot] += 1;
            }
        }
        let color = if white_moved {
            Color::White
        } else {
            Color::Black
        };
        if let Some(score) = resolved_node_score(node) {
            let cpl = get_cp_loss(prev_score, score, color);
            let accuracy = get_accuracy(prev_score, score, color);
            if white_moved {
                white_cpl.push(cpl);
                white_accuracies.push(accuracy);
            } else {
                black_cpl.push(cpl);
                black_accuracies.push(accuracy);
            }
            prev_score = score;
        }
    }

    GameStats {
        white_cpl: mean(&white_cpl),
        black_cpl: mean(&black_cpl),
        white_accuracy: harmonic_mean(&white_accuracies),
        black_accuracy: harmonic_mean(&black_accuracies),
        white_annotations,
        black_annotations,
        annotation_rows: build_annotation_rows(&white_annotations, &black_annotations),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Tree;

    fn board(fen: &str) -> Chess {
        // Some React phase fixtures are synthetic positions that shakmaty's
        // strict legality check rejects (e.g. an impossible double check);
        // phase detection only inspects piece placement, so ignore that flag.
        let parsed: shakmaty::fen::Fen = fen.parse().unwrap();
        parsed
            .as_setup()
            .clone()
            .position::<Chess>(shakmaty::CastlingMode::Standard)
            .or_else(shakmaty::PositionError::ignore_impossible_check)
            .or_else(shakmaty::PositionError::ignore_too_much_material)
            .unwrap()
    }

    fn tree(pgn: &str) -> Tree {
        Tree::parse(pgn).unwrap()
    }

    fn close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-9, "{actual} != {expected}");
    }

    fn close_to(actual: f64, expected: f64, tolerance: f64) {
        assert!(
            (actual - expected).abs() < tolerance,
            "{actual} != {expected} (tolerance {tolerance})"
        );
    }

    // --- evaluation markup and annotation info ---------------------------

    #[test]
    fn parses_numeric_and_mate_eval_markup() {
        assert_eq!(
            parse_eval_comment("[%eval +0.35,18]"),
            Some(ScoreValue::Cp(35.0))
        );
        assert_eq!(
            parse_eval_comment("[%eval -1.25] [%clk 0:00:12]"),
            Some(ScoreValue::Cp(-125.0))
        );
        assert_eq!(
            parse_eval_comment("[%eval +0.3][%eval 0.75]"),
            Some(ScoreValue::Cp(75.0))
        );
        assert_eq!(parse_eval_comment("[%eval #3]"), Some(ScoreValue::Mate(3)));
        assert_eq!(
            parse_eval_comment("[%eval #-2]"),
            Some(ScoreValue::Mate(-2))
        );
        assert_eq!(parse_eval_comment("[%eval #0]"), Some(ScoreValue::Mate(0)));
        assert_eq!(parse_eval_comment("[%eval nonsense]"), None);
        assert_eq!(parse_eval_comment("[%clk 0:01:00]"), None);
        assert_eq!(parse_eval_comment("[%eval NaN]"), None);
    }

    #[test]
    fn node_score_reads_last_eval_comment() {
        let tree = tree("1. e4 {[%eval -1.25]} {[%eval +0.50]} e5 *");
        let nodes = tree.nodes();
        assert_eq!(node_score(&nodes[0]), None);
        assert_eq!(node_score(&nodes[1]), Some(ScoreValue::Cp(50.0)));
        assert_eq!(node_score(&nodes[2]), None);
    }

    #[test]
    fn annotation_table_matches_react_order_and_colors() {
        type Row = (
            &'static str,
            &'static str,
            u8,
            Option<&'static str>,
            Option<AnnotationGroup>,
        );
        let rows: Vec<Row> = ANNOTATION_INFO
            .iter()
            .map(|info| (info.glyph, info.name, info.nag, info.color, info.group))
            .collect();
        assert_eq!(rows.len(), 26);
        assert_eq!(rows[0], ("", "None", 0, Some("gray"), None));
        assert_eq!(
            rows[1],
            (
                "!!",
                "Brilliant",
                3,
                Some("cyan"),
                Some(AnnotationGroup::Basic)
            )
        );
        assert_eq!(
            rows[6],
            (
                "??",
                "Blunder",
                4,
                Some("red"),
                Some(AnnotationGroup::Basic)
            )
        );
        assert_eq!(rows[25], ("⊗", "Miss", 9, Some("red"), None));
        let basic: Vec<&str> = ANNOTATION_INFO
            .iter()
            .filter(|info| info.group == Some(AnnotationGroup::Basic))
            .map(|info| info.glyph)
            .collect();
        assert_eq!(basic, BASIC_ANNOTATIONS);
        assert_eq!(annotation_info("!!").unwrap().nag, 3);
        assert_eq!(annotation_for_nag(23).unwrap().glyph, "⨀");
        assert_eq!(annotation_for_nag(99), None);
        assert!(is_basic_annotation("?!"));
        assert!(!is_basic_annotation("N"));
    }

    #[test]
    fn annotations_from_nags_sorts_like_react_parser() {
        assert_eq!(
            annotations_from_nags(&[146, 3, 22, 23]),
            vec!["!!", "⨀", "⨀", "N"]
        );
        assert_eq!(annotations_from_nags(&[99]), Vec::<&str>::new());
    }

    // --- EvalChart series (EvalChart.tsx) --------------------------------

    #[test]
    fn move_labels_match_eval_chart_move_label_test() {
        // Port of src/components/common/evalChartMoveLabel.test.ts fixture.
        let tree = tree("1. e4 e5 *");
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        assert_eq!(series.points.len(), 2);
        assert_eq!(series.points[0].label, "1. e4");
        assert_eq!(series.points[1].label, "1... e5");
        assert_eq!(series.points[0].move_number, 1);
        assert_eq!(series.points[1].move_number, 1);
        assert_eq!(series.points[0].side, Color::White);
        assert_eq!(series.points[1].side, Color::Black);
        assert_eq!(series.points[0].san, "e4");
        assert_eq!(series.points[0].path, vec![0]);
        assert_eq!(series.points[1].path, vec![0, 0]);
        assert_eq!(series.points[0].ply, 1);
        assert_eq!(series.points[1].ply, 2);
        assert_eq!(series.points[0].data_index, 0);
        assert_eq!(series.points[0].node_id, 1);
        assert_eq!(series.points[1].node_id, 2);
    }

    #[test]
    fn series_follows_only_the_mainline_and_excludes_root() {
        let tree = tree("1. e4 e5 (1... c5 2. Nf3) 2. Nf3 *");
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        let sans: Vec<&str> = series.points.iter().map(|p| p.san.as_str()).collect();
        assert_eq!(sans, ["e4", "e5", "Nf3"]);
        // Node ids resolve the variation nodes skipped on the mainline.
        let tree_nodes = tree.nodes();
        let first = &tree_nodes[series.points[0].node_id];
        assert_eq!(first.san, "e4");
        assert_eq!(first.children.len(), 2);
    }

    #[test]
    fn cp_and_mate_values_follow_react_formulas() {
        let series = eval_chart_series(
            &tree(
                "1. e4 {[%eval +0.50]} e5 {[%eval -2.00]} 2. Nf3 {[%eval #3]} Nc6 {[%eval #-2]} *",
            ),
            EvalChartMode::Cp,
        );
        let points = &series.points;
        assert_eq!(points[0].score, Some(ScoreValue::Cp(50.0)));
        close(points[0].cp.unwrap(), 50.0);
        close(
            points[0].y_value.unwrap(),
            2.0 / (1.0 + (-0.004 * 50.0_f64).exp()) - 1.0,
        );
        close(points[1].cp.unwrap(), -200.0);
        assert_eq!(points[2].mate, Some(3));
        close(points[2].cp.unwrap(), 1000.0);
        close(points[2].y_value.unwrap(), 1.0);
        assert_eq!(points[3].mate, Some(-2));
        close(points[3].cp.unwrap(), -1000.0);
        close(points[3].y_value.unwrap(), -1.0);
        assert_eq!(points[0].win_chance, Some(get_win_chance(50.0)));
    }

    #[test]
    fn cp_values_clamp_to_the_react_ceiling() {
        let series = eval_chart_series(
            &tree("1. e4 {[%eval +25.00]} e5 {[%eval -25.00]} *"),
            EvalChartMode::Cp,
        );
        close(series.points[0].cp.unwrap(), 1000.0);
        close(series.points[1].cp.unwrap(), -1000.0);
        // EvalChart plots the unscaled raw cp before normalization.
        close(
            series.points[0].y_value.unwrap(),
            2.0 / (1.0 + (-0.004 * 2500.0_f64).exp()) - 1.0,
        );
    }

    #[test]
    fn zero_mate_counts_for_the_side_that_delivered_mate() {
        let white_mates = "1. e4 e5 2. Bc4 Nc6 3. Qh5 Nf6 {[%eval #1]} 4. Qxf7# {[%eval #0]} 1-0";
        let black_mates = "1. f3 e5 2. g4 {[%eval #-1]} Qh4# {[%eval #0]} 0-1";
        for (pgn, sign) in [(white_mates, 1.0), (black_mates, -1.0)] {
            let game = tree(pgn);
            let series = eval_chart_series(&game, EvalChartMode::Cp);
            let last = series.points.last().unwrap();
            assert_eq!(last.score, Some(ScoreValue::Mate(0)));
            assert_eq!(last.mate, Some(0));
            assert_eq!(last.terminal, Some(TerminalKind::Checkmate));
            close(last.y_value.unwrap(), sign);
            close(last.cp.unwrap(), sign * 1000.0);
            assert!(game.to_pgn().contains("[%eval #0]"));
        }

        // The mating move is flawless, not a blunder.
        let stats = get_game_stats(&tree(white_mates));
        close(stats.white_cpl, 0.0);
        close(stats.white_accuracy, 100.0);
    }

    #[test]
    fn zero_mate_without_a_checkmate_is_a_chart_gap() {
        let series = eval_chart_series(&tree("1. e4 {[%eval #0]} *"), EvalChartMode::Cp);
        let point = &series.points[0];
        assert_eq!(point.mate, Some(0));
        assert_eq!(point.terminal, None);
        assert_eq!(point.y_value, None);
        close(point.cp.unwrap(), 0.0);
    }

    #[test]
    fn unscored_terminal_leaves_fall_back_to_checkmate_and_stalemate() {
        let mate = Tree::parse("1. f3 e5 2. g4 Qh4#").unwrap();
        let series = eval_chart_series(&mate, EvalChartMode::Cp);
        let last = series.points.last().unwrap();
        assert_eq!(last.terminal, Some(TerminalKind::Checkmate));
        // White is checkmated (White to move), so the chart value is -1.
        close(last.y_value.unwrap(), -1.0);
        assert_eq!(last.score, None);

        let stalemate = Tree::parse("[FEN \"7k/5Q2/6K1/8/8/8/8/8 b - - 0 1\"]\n\n1... *").unwrap();
        let series = eval_chart_series(&stalemate, EvalChartMode::Cp);
        assert!(series.points.is_empty());

        // Build a tree whose leaf is stalemate: Kh6-h7?? is not needed; use a
        // FEN after a legal move that stalemates Black.
        let stalemate_tree =
            Tree::parse("[FEN \"7k/5K2/8/6Q1/8/8/8/8 w - - 0 1\"]\n\n1. Qg6 *").unwrap();
        let series = eval_chart_series(&stalemate_tree, EvalChartMode::Cp);
        let last = series.points.last().unwrap();
        assert_eq!(last.terminal, Some(TerminalKind::Stalemate));
        close(last.y_value.unwrap(), 0.0);
    }

    #[test]
    fn terminal_fallback_is_ignored_when_a_score_exists() {
        let tree = tree("1. f3 e5 2. g4 Qh4# {[%eval -1.00]} *");
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        let last = series.points.last().unwrap();
        assert_eq!(last.terminal, None);
        close(
            last.y_value.unwrap(),
            2.0 / (1.0 + (0.004 * 100.0_f64).exp()) - 1.0,
        );
    }

    #[test]
    fn gradient_offset_matches_react_split_math() {
        let mut points = vec![
            EvalChartPoint {
                y_value: Some(0.5),
                ..eval_chart_series(&tree("1. e4"), EvalChartMode::Cp).points[0].clone()
            },
            EvalChartPoint {
                y_value: Some(-0.5),
                ..eval_chart_series(&tree("1. e4"), EvalChartMode::Cp).points[0].clone()
            },
        ];
        close(gradient_offset(&points), 0.5);
        points[0].y_value = Some(0.25);
        points[1].y_value = Some(0.75);
        close(gradient_offset(&points), 1.0);
        points[0].y_value = Some(-0.25);
        points[1].y_value = Some(-0.75);
        close(gradient_offset(&points), 0.0);
        assert!(!gradient_offset(&[]).is_nan());
        assert_eq!(gradient_offset(&[]), 0.0);
    }

    #[test]
    fn gradient_offset_treats_missing_values_as_zero() {
        let series = eval_chart_series(&tree("1. e4 e5 *"), EvalChartMode::Cp);
        // Both points have no evaluation -> yValue "none" -> 0.
        assert_eq!(series.gradient_offset, 0.0);
        let mut points = series.points.clone();
        points[0].y_value = Some(0.25);
        // min is 0 from the missing point, max is 0.25.
        close(gradient_offset(&points), 1.0);
        points[1].y_value = Some(-0.25);
        close(gradient_offset(&points), 0.5);
    }

    #[test]
    fn annotation_dot_color_and_nag_follow_first_annotation() {
        let tree = tree("1. e4 $1 {[%eval +0.20]} e5 $6 *");
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        let e4 = &series.points[0];
        assert_eq!(e4.annotation, Some("!"));
        assert_eq!(e4.annotation_nag, Some(1));
        assert_eq!(e4.annotation_color, "teal");
        assert!(e4.is_basic_annotation);
        assert_eq!(e4.label, "1. e4!");
        let e5 = &series.points[1];
        assert_eq!(e5.annotation, Some("?!"));
        assert_eq!(e5.annotation_nag, Some(6));
        assert_eq!(e5.annotation_color, "yellow");
        assert!(e5.is_basic_annotation);
        assert_eq!(e5.label, "1... e5?!");
    }

    #[test]
    fn non_basic_annotations_have_gray_color_and_no_dot() {
        let tree = tree("1. e4 $146 e5 $16 *");
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        assert_eq!(series.points[0].annotation, Some("N"));
        assert_eq!(series.points[0].annotation_color, "gray");
        assert!(!series.points[0].is_basic_annotation);
        assert_eq!(series.points[1].annotation, Some("±"));
        assert_eq!(series.points[1].annotation_color, "gray");
        assert!(!series.points[1].is_basic_annotation);
    }

    #[test]
    fn unannotated_points_use_gray_and_no_dot() {
        let series = eval_chart_series(&tree("1. e4 e5 *"), EvalChartMode::Cp);
        assert_eq!(series.points[0].annotation, None);
        assert_eq!(series.points[0].annotation_nag, None);
        assert_eq!(series.points[0].annotation_color, "gray");
        assert!(!series.points[0].is_basic_annotation);
    }

    #[test]
    fn wdl_mode_is_disabled_without_triples_and_plots_supplied_triples() {
        let tree = tree("1. e4 {[%eval +0.50]} e5 {[%eval -0.20]} *");
        let cp = eval_chart_series(&tree, EvalChartMode::Cp);
        assert!(!cp.is_wdl_available());
        assert_eq!(cp.wdl_values(), vec![None, None]);
        assert!(cp.plot_values().iter().all(Option::is_some));

        let wdl = [Some([700.0, 200.0, 100.0]), Some([200.0, 500.0, 300.0])];
        let series = eval_chart_series_with_wdl(&tree, EvalChartMode::Wdl, &wdl);
        assert!(series.is_wdl_available());
        assert_eq!(series.wdl_values(), vec![wdl[0], wdl[1]]);
        assert_eq!(
            series.plot_values(),
            vec![
                Some(EvalChartPlotValue::Wdl([700.0, 200.0, 100.0])),
                Some(EvalChartPlotValue::Wdl([200.0, 500.0, 300.0])),
            ]
        );
        assert_eq!(series.points[0].wdl_percentages(), Some([70.0, 20.0, 10.0]));
        // CP values remain available in the same points regardless of mode.
        assert!(series.cp_values()[0].is_some());

        let zeros = [Some([0.0, 0.0, 0.0]), None];
        let zero_series = eval_chart_series_with_wdl(&tree, EvalChartMode::Wdl, &zeros);
        assert!(!zero_series.is_wdl_available());
    }

    #[test]
    fn wdl_mode_reads_node_wdl_stored_by_analysis() {
        let mut tree = tree("1. e4 e5 *");
        let analysis = vec![
            crate::AnalysisStep {
                best: vec![crate::AnalysisMove {
                    score: ScoreValue::Cp(20.0),
                    wdl: None,
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
            crate::AnalysisStep {
                best: vec![crate::AnalysisMove {
                    score: ScoreValue::Cp(50.0),
                    wdl: Some([650, 250, 100]),
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
            crate::AnalysisStep {
                best: vec![crate::AnalysisMove {
                    score: ScoreValue::Cp(-20.0),
                    wdl: None,
                    uci_moves: Vec::new(),
                    san_moves: Vec::new(),
                }],
                novelty: false,
                is_sacrifice: false,
            },
        ];
        tree.apply_analysis(&analysis, crate::ApplyOptions::default());
        let series = eval_chart_series(&tree, EvalChartMode::Wdl);
        assert!(series.is_wdl_available());
        assert_eq!(series.wdl_values(), vec![Some([650.0, 250.0, 100.0]), None]);
        assert_eq!(
            series.plot_values(),
            vec![Some(EvalChartPlotValue::Wdl([650.0, 250.0, 100.0])), None]
        );
        assert_eq!(series.points[0].wdl_percentages(), Some([65.0, 25.0, 10.0]));
        assert_eq!(node_wdl(&tree.nodes()[1]), Some([650.0, 250.0, 100.0]));
        assert_eq!(node_wdl(&tree.nodes()[2]), None);
        // WDL is not part of PGN export.
        let pgn = tree.to_pgn();
        assert_eq!(Tree::parse(&pgn).unwrap().nodes()[1].wdl, None);
    }

    #[test]
    fn point_lookup_by_node_id_and_mode_is_default_cp() {
        let tree = tree("1. e4 e5 *");
        let series = eval_chart_series(&tree, EvalChartMode::default());
        assert_eq!(series.mode, EvalChartMode::Cp);
        assert_eq!(series.point_for_node(2).unwrap().san, "e5");
        assert!(series.point_for_node(99).is_none());
    }

    #[test]
    fn move_labels_include_sorted_annotations_and_custom_fen_turn() {
        let tree = tree("1. e4 $1 $146 e5 *");
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        assert_eq!(series.points[0].label, "1. e4!,N");
        assert_eq!(series.points[1].label, "1... e5");

        let black_first = Tree::parse(
            "[FEN \"rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1\"]\n\n1... e5 2. Nf3",
        )
        .unwrap();
        let series = eval_chart_series(&black_first, EvalChartMode::Cp);
        assert_eq!(series.points[0].label, "1... e5");
        assert_eq!(series.points[0].side, Color::Black);
        assert_eq!(series.points[0].move_number, 1);
        assert_eq!(series.points[1].label, "2. Nf3");
        assert_eq!(series.points[1].side, Color::White);
    }

    // --- phases (src/utils/phase.ts) -------------------------------------

    const START: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    const KNIGHTS_AND_BISHOPS: &str = "rnb1kbnr/pppppppp/8/8/8/8/PPPPPPPP/RNB1KBNR w KQkq - 0 1";
    const KINGS_ONLY: &str = "8/8/8/4k3/8/8/8/4K3 w - - 0 1";
    const KING_AND_PAWN: &str = "8/5k2/8/8/8/8/4P3/4K3 w - - 0 1";
    const OPEN_BACKRANK: &str = "rnbqkbnr/pppppppp/8/8/3QK3/R5NR/PPPPPPPP/1NB2B2 w - - 0 1";
    const MIXED_CENTRE: &str = "3k4/8/1nbq1bnr/8/PpPpPpPp/1NBQKBNR/8/8 w - - 0 1";
    const NAKED_CENTRE: &str = "1nb1kbn1/pppppppp/8/8/8/8/PPPPPPPP/1NB1KBN1 w - - 0 1";
    const FOUR_PER_BACKRANK: &str = "r1kbr3/8/8/8/8/8/8/R1KBR3 w - - 0 1";
    const FIVE_VS_THREE_BACKRANK: &str = "r1k1r3/8/8/8/8/8/8/R1KBR2N w - - 0 1";
    const TEN_PIECES: &str = "rrnqbk2/8/8/8/8/8/8/RRNBQK2 w - - 0 1";
    const SIX_PIECES: &str = "rrn1k3/8/8/8/8/8/8/RRN1K3 w - - 0 1";
    const MIXED_165: &str = "rnbqkbnr/8/1nbq1bnr/8/PpPpPpPp/1NBQKBNR/8/RNBQ1BN1 w - - 0 1";
    const MIXED_150: &str = "rnbqkbnr/8/2n2b2/2N2B2/2n2b2/2N2B2/ppPp4/RNBQKBNR w - - 0 1";

    #[test]
    fn majors_and_minors_matches_react_phase_tests() {
        assert_eq!(majors_and_minors(&board(START)), 14);
        assert_eq!(majors_and_minors(&board(KNIGHTS_AND_BISHOPS)), 12);
        assert_eq!(majors_and_minors(&board(NAKED_CENTRE)), 8);
        assert_eq!(majors_and_minors(&board(KINGS_ONLY)), 0);
        assert_eq!(majors_and_minors(&board(KING_AND_PAWN)), 0);
    }

    #[test]
    fn backrank_sparse_matches_react_phase_tests() {
        assert!(!backrank_sparse(&board(START)));
        assert!(backrank_sparse(&board(OPEN_BACKRANK)));
        assert!(backrank_sparse(&board(KINGS_ONLY)));
        assert!(!backrank_sparse(&board(FOUR_PER_BACKRANK)));
        assert!(backrank_sparse(&board(FIVE_VS_THREE_BACKRANK)));
    }

    #[test]
    fn mixedness_region_score_matches_react_phase_tests() {
        assert_eq!(mixedness_region_score(4, 0, 0), 0);
        assert_eq!(mixedness_region_score(0, 1, 0), 9);
        assert_eq!(mixedness_region_score(4, 1, 0), 5);
        assert_eq!(mixedness_region_score(7, 1, 0), 2);
        assert_eq!(mixedness_region_score(2, 2, 0), 0);
        assert_eq!(mixedness_region_score(3, 2, 0), 3);
        assert_eq!(mixedness_region_score(6, 2, 0), 6);
        assert_eq!(mixedness_region_score(1, 3, 0), 0);
        assert_eq!(mixedness_region_score(4, 3, 0), 6);
        assert_eq!(mixedness_region_score(1, 4, 0), 0);
        assert_eq!(mixedness_region_score(4, 4, 0), 6);
        assert_eq!(mixedness_region_score(0, 0, 1), 1);
        assert_eq!(mixedness_region_score(6, 0, 1), 7);
        assert_eq!(mixedness_region_score(0, 1, 1), 9);
        assert_eq!(mixedness_region_score(4, 1, 1), 5);
        assert_eq!(mixedness_region_score(7, 1, 1), 8);
        assert_eq!(mixedness_region_score(1, 2, 1), 4);
        assert_eq!(mixedness_region_score(5, 2, 1), 8);
        assert_eq!(mixedness_region_score(1, 3, 1), 5);
        assert_eq!(mixedness_region_score(5, 3, 1), 9);
        assert_eq!(mixedness_region_score(0, 0, 2), 8);
        assert_eq!(mixedness_region_score(5, 0, 2), 3);
        assert_eq!(mixedness_region_score(6, 0, 2), 0);
        assert_eq!(mixedness_region_score(0, 0, 3), 10);
        assert_eq!(mixedness_region_score(6, 0, 3), 4);
        assert_eq!(mixedness_region_score(7, 0, 3), 0);
        assert_eq!(mixedness_region_score(0, 0, 4), 10);
        assert_eq!(mixedness_region_score(6, 0, 4), 4);
        assert_eq!(mixedness_region_score(7, 0, 4), 0);
        assert_eq!(mixedness_region_score(0, 1, 2), 11);
        assert_eq!(mixedness_region_score(3, 1, 2), 8);
        assert_eq!(mixedness_region_score(0, 1, 3), 12);
        assert_eq!(mixedness_region_score(3, 1, 3), 9);
        assert_eq!(mixedness_region_score(1, 2, 2), 7);
        assert_eq!(mixedness_region_score(6, 2, 2), 7);
        assert_eq!(mixedness_region_score(4, 5, 0), 0);
        assert_eq!(mixedness_region_score(4, 2, 3), 0);
        assert_eq!(mixedness_region_score(4, 4, 4), 0);
        assert_eq!(mixedness_region_score(4, 4, 1), 0);
        assert_eq!(mixedness_region_score(4, 3, 2), 0);
        assert_eq!(mixedness_region_score(4, 0, 5), 0);
        assert_eq!(mixedness_region_score(4, 1, 4), 0);
    }

    #[test]
    fn mixedness_matches_react_phase_tests() {
        assert_eq!(mixedness(&board(START)), 0);
        assert!(mixedness(&board(MIXED_CENTRE)) > 150);
    }

    #[test]
    fn get_game_phases_matches_react_phase_tests() {
        assert_eq!(
            get_game_phases(&[]),
            GamePhases {
                middlegame_ply: None,
                endgame_ply: None
            }
        );
        let full = [board(START), board(START), board(START)];
        assert_eq!(
            get_game_phases(&full),
            GamePhases {
                middlegame_ply: None,
                endgame_ply: None
            }
        );
        let boards = [
            board(START),
            board(START),
            board(NAKED_CENTRE),
            board(KINGS_ONLY),
        ];
        assert_eq!(get_game_phases(&boards).middlegame_ply, Some(2));
        let boards = [
            board(START),
            board(NAKED_CENTRE),
            board(NAKED_CENTRE),
            board(KINGS_ONLY),
        ];
        assert_eq!(
            get_game_phases(&boards),
            GamePhases {
                middlegame_ply: Some(1),
                endgame_ply: Some(3)
            }
        );
        let boards = [board(START), board(KING_AND_PAWN)];
        assert_eq!(
            get_game_phases(&boards),
            GamePhases {
                middlegame_ply: Some(1),
                endgame_ply: Some(1)
            }
        );
        let boards = [board(KING_AND_PAWN), board(KING_AND_PAWN)];
        assert_eq!(
            get_game_phases(&boards),
            GamePhases {
                middlegame_ply: Some(0),
                endgame_ply: Some(0)
            }
        );
        assert_eq!(
            get_game_phases(&[board(START), board(OPEN_BACKRANK)]).middlegame_ply,
            Some(1)
        );
        assert_eq!(
            get_game_phases(&[board(START), board(MIXED_CENTRE)]).middlegame_ply,
            Some(1)
        );
        assert_eq!(
            get_game_phases(&[board(START), board(TEN_PIECES)]).middlegame_ply,
            Some(1)
        );
        assert_eq!(
            get_game_phases(&[board(START), board(SIX_PIECES)]),
            GamePhases {
                middlegame_ply: Some(1),
                endgame_ply: Some(1)
            }
        );
        assert_eq!(get_game_phases(&[board(MIXED_165)]).middlegame_ply, Some(0));
        assert_eq!(get_game_phases(&[board(MIXED_150)]).middlegame_ply, None);
    }

    #[test]
    fn phase_markers_and_phase_labels() {
        let phases = GamePhases {
            middlegame_ply: Some(8),
            endgame_ply: Some(30),
        };
        assert_eq!(phases.phase_at(0), GamePhase::Opening);
        assert_eq!(phases.phase_at(7), GamePhase::Opening);
        assert_eq!(phases.phase_at(8), GamePhase::Middlegame);
        assert_eq!(phases.phase_at(30), GamePhase::Endgame);
        assert_eq!(GamePhase::Opening.label_key(), None);
        assert_eq!(
            GamePhase::Middlegame.label_key(),
            Some(MIDDLEGAME_LABEL_KEY)
        );
        assert_eq!(GamePhase::Endgame.label_key(), Some(ENDGAME_LABEL_KEY));
        let markers = phases.markers();
        assert_eq!(markers.len(), 2);
        assert_eq!(
            markers[0],
            PhaseMarker {
                phase: GamePhase::Middlegame,
                ply: 8,
                label_key: MIDDLEGAME_LABEL_KEY
            }
        );
        assert_eq!(
            markers[1],
            PhaseMarker {
                phase: GamePhase::Endgame,
                ply: 30,
                label_key: ENDGAME_LABEL_KEY
            }
        );
        let same = GamePhases {
            middlegame_ply: Some(1),
            endgame_ply: Some(1),
        };
        assert_eq!(same.phase_at(1), GamePhase::Endgame);
    }

    #[test]
    fn game_phases_for_tree_uses_move_nodes_like_eval_chart() {
        let tree = tree("1. e4 e5 *");
        assert_eq!(
            get_game_phases_for_tree(&tree),
            GamePhases {
                middlegame_ply: None,
                endgame_ply: None
            }
        );
    }

    // --- game stats (src/domain/tree/gameStats.ts) -----------------------

    #[test]
    fn initial_score_is_the_neutral_cp_15() {
        assert_eq!(INITIAL_SCORE, ScoreValue::Cp(15.0));
    }

    #[test]
    fn get_game_stats_returns_zeros_for_an_empty_game() {
        let stats = get_game_stats(&tree(""));
        assert_eq!(
            stats,
            GameStats {
                white_cpl: 0.0,
                black_cpl: 0.0,
                white_accuracy: 0.0,
                black_accuracy: 0.0,
                white_annotations: [0; 6],
                black_annotations: [0; 6],
                annotation_rows: GameStats::default().annotation_rows,
            }
        );
        assert!(!stats.shows_accuracy_cards());
        assert_eq!(stats.annotation_rows.len(), 6);
        assert_eq!(stats.annotation_rows[0].glyph, "!!");
        assert_eq!(stats.annotation_rows[5].glyph, "??");
    }

    #[test]
    fn get_game_stats_counts_annotations_per_colour() {
        // React gameStats.test.ts: e4 gets ["!!","N"], e5 gets ["??"].
        let tree = tree("1. e4 $3 $146 e5 $4 Nf3 *");
        let stats = get_game_stats(&tree);
        assert_eq!(stats.white_annotation_count("!!"), Some(1));
        assert_eq!(stats.black_annotation_count("??"), Some(1));
        assert_eq!(stats.white_annotation_count("N"), None);
        assert_eq!(stats.annotation_rows[0].white, 1);
        assert_eq!(stats.annotation_rows[0].black, 0);
        assert_eq!(stats.annotation_rows[5].white, 0);
        assert_eq!(stats.annotation_rows[5].black, 1);
    }

    #[test]
    fn get_game_stats_averages_the_centipawn_losses_of_the_main_line() {
        // React gameStats.test.ts fixture: root 20, e4 0, e5 100.
        let tree = tree("{[%eval +0.20]} 1. e4 {[%eval 0.00]} e5 {[%eval +1.00]} *");
        let stats = get_game_stats(&tree);
        assert_eq!(stats.white_cpl, 20.0);
        assert_eq!(stats.black_cpl, 100.0);
        assert!(stats.white_accuracy > 0.0);
        assert!(stats.black_accuracy > 0.0);
        assert!(stats.shows_accuracy_cards());
    }

    #[test]
    fn get_game_stats_counts_only_basic_annotations() {
        // React gameStats.test.ts: white has ["!!","N"], only "!!" counts.
        let tree = tree("1. e4 $3 $146 e5 Nf3 *");
        let stats = get_game_stats(&tree);
        assert_eq!(stats.white_annotations, [1, 0, 0, 0, 0, 0]);
        assert_eq!(stats.black_annotations, [0; 6]);
    }

    #[test]
    fn mean_matches_react_semantics() {
        assert_eq!(mean(&[1.0, 2.0, 3.0, 4.0]), 2.5);
        assert_eq!(mean(&[7.0]), 7.0);
        assert!(mean(&[]).is_nan());
    }

    #[test]
    fn harmonic_mean_matches_react_semantics() {
        close_to(harmonic_mean(&[1.0, 2.0, 4.0]), 3.0 / 1.75, 1e-10);
        close(harmonic_mean(&[2.0, 2.0]), 2.0);
        assert_eq!(harmonic_mean(&[0.0, 0.0]), 1.0);
        assert_eq!(harmonic_mean(&[0.0, 1.0]), 1.0);
        assert_eq!(harmonic_mean(&[-5.0, 0.0]), 1.0);
        assert!(harmonic_mean(&[]).is_nan());
        // Math.max(1, -5) and Math.max(1, 1) are both 1 -> mean 1.
        assert_eq!(harmonic_mean(&[-5.0, 1.0]), 1.0);
    }

    #[test]
    fn empty_arrays_are_nan_only_when_the_game_has_moves_without_scores() {
        let stats = get_game_stats(&tree("1. e4 e5 *"));
        assert!(stats.white_cpl.is_nan());
        assert!(stats.black_cpl.is_nan());
        assert!(stats.white_accuracy.is_nan());
        assert!(stats.black_accuracy.is_nan());
        assert!(!stats.shows_accuracy_cards());
    }

    #[test]
    fn root_score_defaults_to_initial_score_when_missing() {
        let tree = tree("1. e4 {[%eval +0.35]} *");
        let stats = get_game_stats(&tree);
        // INITIAL_SCORE = 15cp; white move leaves 35cp => no loss.
        assert_eq!(stats.white_cpl, 0.0);
    }

    #[test]
    fn scored_move_sequence_skips_unscored_nodes_but_keeps_previous_score() {
        let tree = tree(
            "{[%eval +0.15]} 1. e4 {[%eval +0.05]} e5 {[%eval -0.20]} 2. Nf3 Nc6 {[%eval -0.10]} *",
        );
        let stats = get_game_stats(&tree);
        // White: 15 -> 5 (loss 10); Nf3 unscored so skipped.
        // Black: 5 -> -20 (loss 0); Nc6 scores -10 from the last scored
        // position -20 (black perspective 20 -> 10, loss 10) -> mean 5.
        assert_eq!(stats.white_cpl, 10.0);
        assert_eq!(stats.black_cpl, 5.0);
    }

    #[test]
    fn hand_checked_game_fixture() {
        // Manual fixture:
        // root +0.15, e4 $3 $146 +0.05, e5 $6 -0.20, Nf3 -0.70, Nc6 $1 -0.10
        // White losses: max(0, 15-5)=10, max(0, -20-(-70))=50 -> mean 30.
        // Black losses: max(0, -5-20)=0, max(0, 70-10)=60 -> mean 30.
        // White accuracies: getAccuracy(15,5,w), getAccuracy(-20,-70,w).
        // Black accuracies: getAccuracy(5,-20,b), getAccuracy(-70,-10,b).
        let tree = tree(
            "{[%eval +0.15]} 1. e4 $3 $146 {[%eval +0.05]} e5 $6 {[%eval -0.20]} 2. Nf3 {[%eval -0.70]} Nc6 $1 {[%eval -0.10]} *",
        );
        let stats = get_game_stats(&tree);
        let expected_white_acc = harmonic_mean(&[
            get_accuracy(ScoreValue::Cp(15.0), ScoreValue::Cp(5.0), Color::White),
            get_accuracy(ScoreValue::Cp(-20.0), ScoreValue::Cp(-70.0), Color::White),
        ]);
        let expected_black_acc = harmonic_mean(&[
            get_accuracy(ScoreValue::Cp(5.0), ScoreValue::Cp(-20.0), Color::Black),
            get_accuracy(ScoreValue::Cp(-70.0), ScoreValue::Cp(-10.0), Color::Black),
        ]);
        assert_eq!(stats.white_cpl, 30.0);
        assert_eq!(stats.black_cpl, 30.0);
        close_to(stats.white_accuracy, expected_white_acc, 1e-12);
        close_to(stats.black_accuracy, expected_black_acc, 1e-12);
        // Hand-computed from the React constants:
        // winChance(15)=51.3804291029..., winChance(5)=50.4602470003...
        // accuracy(15,5,w) = clamp(103.1668*exp(-0.04354*(0.9201821026...)) - 3.1669 + 1)
        close_to(stats.white_accuracy, 89.07980379677883, 1e-9);
        close_to(stats.black_accuracy, 88.31382330731306, 1e-9);
        assert_eq!(stats.white_annotations, [1, 0, 0, 0, 0, 0]);
        assert_eq!(stats.black_annotations, [0, 1, 0, 1, 0, 0]);
        let rows = stats.annotation_rows;
        assert_eq!(
            rows.iter()
                .map(|row| (row.glyph, row.white, row.black))
                .collect::<Vec<_>>(),
            vec![
                ("!!", 1, 0),
                ("!", 0, 1),
                ("!?", 0, 0),
                ("?!", 0, 1),
                ("?", 0, 0),
                ("??", 0, 0),
            ]
        );
        assert_eq!(rows[0].name, "Brilliant");
        assert_eq!(rows[0].color, "cyan");
        assert_eq!(rows[0].translation_key, "Brilliant");
        assert!(stats.shows_accuracy_cards());

        // The same fixture drives the chart: points carry the sampled scores
        // and annotations, with node ids and paths that jump via Tree::select.
        let series = eval_chart_series(&tree, EvalChartMode::Cp);
        assert_eq!(series.points.len(), 4);
        assert_eq!(series.points[0].annotation, Some("!!"));
        assert_eq!(series.points[0].annotation_nag, Some(3));
        assert_eq!(series.points[0].annotation_color, "cyan");
        assert!(series.points[0].is_basic_annotation);
        assert_eq!(series.points[0].label, "1. e4!!,N");
        assert_eq!(series.points[1].annotation, Some("?!"));
        assert_eq!(series.points[1].annotation_color, "yellow");
        assert_eq!(series.points[2].annotation, None);
        assert_eq!(series.points[3].annotation, Some("!"));
        assert_eq!(series.points[3].annotation_color, "teal");
        assert_eq!(
            series
                .points
                .iter()
                .map(|point| point.node_id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        let mut jump = tree.clone();
        jump.select(series.points[2].node_id);
        assert_eq!(jump.nodes()[jump.current()].san, "Nf3");
    }

    #[test]
    fn annotation_panel_groups_match_react_and_have_unique_nags() {
        let mut glyphs = Vec::new();
        glyphs.extend(BASIC_ANNOTATIONS);
        glyphs.extend(ADVANTAGE_ANNOTATIONS);
        glyphs.extend(EXTRA_ANNOTATIONS);
        assert_eq!(glyphs.len(), 25);
        for glyph in &glyphs {
            let info = annotation_info(glyph)
                .unwrap_or_else(|| panic!("missing annotation info for {glyph}"));
            assert!(!info.name.is_empty());
            assert!(info.nag > 0);
        }
        let mut nags: Vec<u8> = glyphs
            .iter()
            .map(|glyph| annotation_info(glyph).unwrap().nag)
            .collect();
        nags.sort_unstable();
        nags.dedup();
        assert_eq!(nags.len(), glyphs.len());
        for glyph in ADVANTAGE_ANNOTATIONS.iter().chain(EXTRA_ANNOTATIONS.iter()) {
            assert!(!is_basic_annotation(glyph));
        }
    }

    #[test]
    fn annotation_panel_groups_cover_every_react_group() {
        assert_eq!(BASIC_ANNOTATIONS, ["!!", "!", "!?", "?!", "?", "??"]);
        assert_eq!(
            ADVANTAGE_ANNOTATIONS,
            ["+-", "±", "⩲", "=", "∞", "⩱", "∓", "-+"]
        );
        assert_eq!(
            EXTRA_ANNOTATIONS,
            ["N", "↑↑", "↑", "→", "⇆", "=∞", "⊕", "∆", "□", "⨀", "⊗"]
        );
    }
}

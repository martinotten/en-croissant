//! Shared UCI info parsing and score formatting.
//!
//! Both the Tauri analysis commands and the GPUI streaming [`Analysis`](crate::Analysis)
//! consume this module, so score normalization, SAN/UCI PV conversion and error
//! handling stay in one place.

use std::fmt;

use serde::{Deserialize, Serialize};
use shakmaty::{fen::Fen, san::SanPlus, uci::UciMove, CastlingMode, Chess, Color, Position};
use vampirc_uci::{
    uci::{Score, ScoreValue},
    UciInfoAttribute,
};

/// Parsed UCI `info` line, independent of any UI/serde DTO.
#[derive(Debug, Default, Clone)]
pub struct ParsedInfo {
    pub nodes: u64,
    pub depth: u32,
    pub seldepth: u32,
    pub score: Score,
    pub uci_moves: Vec<String>,
    pub san_moves: Vec<String>,
    pub multipv: u16,
    pub nps: u32,
}

/// White-perspective engine score. Serialized like the Tauri bindings
/// (`{ "type": "cp" | "mate", "value": n }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "camelCase")]
pub enum AnalysisScore {
    Cp(i32),
    Mate(i32),
}

impl AnalysisScore {
    pub fn from_uci(score: &Score) -> Self {
        match score.value {
            ScoreValue::Cp(cp) => Self::Cp(cp),
            ScoreValue::Mate(mate) => Self::Mate(mate),
        }
    }

    pub fn to_domain(self) -> ec_domain::ScoreValue {
        match self {
            Self::Cp(cp) => ec_domain::ScoreValue::Cp(cp as f64),
            Self::Mate(mate) => ec_domain::ScoreValue::Mate(mate),
        }
    }

    /// White win chance in percent (0..=100), using the shared
    /// `ec_domain::get_win_chance` / `normalize_score` helpers. Mate scores
    /// normalize to the +/-1000 ceiling.
    pub fn win_chance(self) -> f64 {
        let cp = ec_domain::normalize_score(self.to_domain(), Color::White);
        ec_domain::get_win_chance(cp)
    }

    /// Format like the analysis panel (`+0.35`, `-M3`, `0.00`).
    pub fn format(self) -> String {
        match self {
            Self::Cp(cp) => {
                let magnitude = format!("{:.2}", (cp as f64).abs() / 100.0);
                if cp > 0 {
                    format!("+{magnitude}")
                } else if cp < 0 {
                    format!("-{magnitude}")
                } else {
                    magnitude
                }
            }
            Self::Mate(mate) => {
                if mate > 0 {
                    format!("+M{mate}")
                } else if mate < 0 {
                    format!("-M{}", -mate)
                } else {
                    "M0".to_string()
                }
            }
        }
    }
}

/// One typed MultiPV line streamed by [`crate::Analysis`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisLine {
    pub multipv: u16,
    pub score: AnalysisScore,
    pub depth: u32,
    pub seldepth: u32,
    pub nodes: u64,
    pub nps: u32,
    /// Principal variation in UCI notation.
    pub pv_uci: Vec<String>,
    /// Principal variation in SAN notation.
    pub pv_san: Vec<String>,
    /// White win chance in percent, from [`AnalysisScore::win_chance`].
    pub win_chance: f64,
    /// Optional UCI WDL estimate (win/draw/loss permille, 0..=1000) when the
    /// engine reports `wdl` in its score info.
    #[serde(default)]
    pub wdl: Option<[u16; 3]>,
}

impl AnalysisLine {
    /// Build a typed line from parsed UCI info. Returns `None` when the info
    /// line had no principal variation.
    pub fn from_parsed(info: &ParsedInfo) -> Option<Self> {
        if info.san_moves.is_empty() {
            return None;
        }
        let score = AnalysisScore::from_uci(&info.score);
        Some(Self {
            multipv: info.multipv,
            score,
            depth: info.depth,
            seldepth: info.seldepth,
            nodes: info.nodes,
            nps: info.nps,
            pv_uci: info.uci_moves.clone(),
            pv_san: info.san_moves.clone(),
            win_chance: score.win_chance(),
            wdl: info
                .score
                .wdl
                .map(|(w, d, l)| [w, d, l].map(|v| v.clamp(0, 1000) as u16)),
        })
    }

    /// Text form used by the legacy string stream (`+0.35 e4 e5 Nf3`).
    pub fn format(&self) -> String {
        format!("{} {}", self.score.format(), self.pv_san.join(" "))
    }
}

/// Failure while parsing a UCI `info` line against a position.
#[derive(Debug)]
pub enum UciParseError {
    Fen(shakmaty::fen::ParseFenError),
    ChessPosition(Box<shakmaty::PositionError<Chess>>),
    IllegalUciMove(shakmaty::uci::IllegalUciMoveError),
    ParseUciMove(shakmaty::uci::ParseUciMoveError),
    NoMoves,
}

impl fmt::Display for UciParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fen(error) => write!(f, "{error}"),
            Self::ChessPosition(error) => write!(f, "{error}"),
            Self::IllegalUciMove(error) => write!(f, "{error}"),
            Self::ParseUciMove(error) => write!(f, "{error}"),
            Self::NoMoves => write!(f, "No moves found"),
        }
    }
}

impl std::error::Error for UciParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fen(error) => Some(error),
            Self::ChessPosition(error) => Some(error.as_ref()),
            Self::IllegalUciMove(error) => Some(error),
            Self::ParseUciMove(error) => Some(error),
            Self::NoMoves => None,
        }
    }
}

impl From<UciParseError> for crate::AnalysisError {
    fn from(value: UciParseError) -> Self {
        Self::Engine(value.to_string())
    }
}

/// Flip a UCI score to the other player's point of view.
pub fn invert_score(score: Score) -> Score {
    let value = match score.value {
        ScoreValue::Cp(cp) => ScoreValue::Cp(-cp),
        ScoreValue::Mate(mate) => ScoreValue::Mate(-mate),
    };
    let wdl = score.wdl.map(|(w, d, l)| (l, d, w));
    Score {
        value,
        wdl,
        ..score
    }
}

/// Parse UCI `info` attributes for the position reached by `fen` + `moves`.
pub fn parse_uci_attrs(
    attrs: Vec<UciInfoAttribute>,
    fen: &Fen,
    moves: &[String],
) -> Result<ParsedInfo, UciParseError> {
    let setup = fen.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);
    let mut pos = match setup.position(castling_mode) {
        Ok(position) => position,
        Err(error) => error
            .ignore_too_much_material()
            .map_err(|error| UciParseError::ChessPosition(Box::new(error)))?,
    };

    for mv in moves {
        let uci = UciMove::from_ascii(mv.as_bytes()).map_err(UciParseError::ParseUciMove)?;
        let legal = uci.to_move(&pos).map_err(UciParseError::IllegalUciMove)?;
        pos.play_unchecked(legal);
    }

    parse_uci_attrs_from_position(attrs, pos)
}

/// Parse UCI `info` attributes for an already-built position.
pub fn parse_uci_attrs_from_position(
    attrs: Vec<UciInfoAttribute>,
    mut pos: Chess,
) -> Result<ParsedInfo, UciParseError> {
    let turn = pos.turn();
    // UCI defaults to the first line when the engine omits `multipv`.
    let mut parsed = ParsedInfo {
        multipv: 1,
        ..Default::default()
    };

    for attr in attrs {
        match attr {
            UciInfoAttribute::Pv(moves) => {
                for mv in moves {
                    let uci: UciMove = mv
                        .to_string()
                        .parse()
                        .map_err(UciParseError::ParseUciMove)?;
                    let legal = uci.to_move(&pos).map_err(UciParseError::IllegalUciMove)?;
                    let san = SanPlus::from_move_and_play_unchecked(&mut pos, legal);
                    parsed.san_moves.push(san.to_string());
                    parsed.uci_moves.push(uci.to_string());
                }
            }
            UciInfoAttribute::Nps(nps) => parsed.nps = nps as u32,
            UciInfoAttribute::Nodes(nodes) => parsed.nodes = nodes,
            UciInfoAttribute::Depth(depth) => parsed.depth = depth,
            UciInfoAttribute::SelDepth(seldepth) => parsed.seldepth = seldepth,
            UciInfoAttribute::MultiPv(multipv) => parsed.multipv = multipv,
            UciInfoAttribute::Score(score) => parsed.score = score,
            _ => {}
        }
    }

    if parsed.san_moves.is_empty() {
        return Err(UciParseError::NoMoves);
    }

    if turn == Color::Black {
        parsed.score = invert_score(parsed.score);
    }

    Ok(parsed)
}

/// Format a white-perspective UCI score like the analysis panel.
pub fn format_score(score: &Score) -> String {
    AnalysisScore::from_uci(score).format()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_score_formats_and_computes_win_chance() {
        assert_eq!(AnalysisScore::Cp(35).format(), "+0.35");
        assert_eq!(AnalysisScore::Cp(-125).format(), "-1.25");
        assert_eq!(AnalysisScore::Cp(0).format(), "0.00");
        assert_eq!(AnalysisScore::Mate(3).format(), "+M3");
        assert_eq!(AnalysisScore::Mate(-2).format(), "-M2");
        assert!((AnalysisScore::Cp(0).win_chance() - 50.0).abs() < 1e-9);
        assert!(AnalysisScore::Mate(3).win_chance() > 97.0);
        assert!(AnalysisScore::Mate(-3).win_chance() < 3.0);
    }

    #[test]
    fn analysis_score_serializes_like_the_bindings() {
        let cp = serde_json::to_value(AnalysisScore::Cp(35)).unwrap();
        assert_eq!(cp, serde_json::json!({ "type": "cp", "value": 35 }));
        let mate = serde_json::to_value(AnalysisScore::Mate(-2)).unwrap();
        assert_eq!(mate, serde_json::json!({ "type": "mate", "value": -2 }));
        assert_eq!(
            serde_json::from_value::<AnalysisScore>(mate).unwrap(),
            AnalysisScore::Mate(-2)
        );
    }

    #[test]
    fn parsed_info_maps_seldepth() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let attrs = vec![
            UciInfoAttribute::Depth(10),
            UciInfoAttribute::SelDepth(18),
            UciInfoAttribute::Pv(vec![vampirc_uci::UciMove::from_to(
                vampirc_uci::UciSquare::from('e', 2),
                vampirc_uci::UciSquare::from('e', 4),
            )]),
        ];
        let parsed = parse_uci_attrs(attrs, &fen, &[]).unwrap();
        assert_eq!(parsed.depth, 10);
        assert_eq!(parsed.seldepth, 18);
        let line = AnalysisLine::from_parsed(&parsed).unwrap();
        assert_eq!(line.seldepth, 18);
        assert_eq!(line.pv_uci, vec!["e2e4"]);
        assert_eq!(line.pv_san, vec!["e4"]);
        assert_eq!(line.multipv, 1);
        assert!((line.win_chance - 50.0).abs() < 1e-9);
        assert_eq!(line.wdl, None);
    }

    #[test]
    fn node_counts_above_u32_max_are_kept() {
        let vampirc_uci::UciMessage::Info(attrs) = vampirc_uci::parse_one(
            "info depth 40 nodes 10400457464 nps 9000000 score cp 20 pv e2e4",
        ) else {
            panic!("not an info line");
        };
        let parsed = parse_uci_attrs_from_position(attrs, Chess::default()).unwrap();
        assert_eq!(parsed.nodes, 10_400_457_464);
        assert_eq!(parsed.nps, 9_000_000);
        let line = AnalysisLine::from_parsed(&parsed).unwrap();
        assert_eq!(line.nodes, 10_400_457_464);
    }

    #[test]
    fn parsed_info_maps_wdl_permille() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let attrs = vec![
            UciInfoAttribute::Score(Score {
                value: ScoreValue::Cp(35),
                wdl: Some((400, 350, 250)),
                lower_bound: None,
                upper_bound: None,
            }),
            UciInfoAttribute::Pv(vec![vampirc_uci::UciMove::from_to(
                vampirc_uci::UciSquare::from('e', 2),
                vampirc_uci::UciSquare::from('e', 4),
            )]),
        ];
        let parsed = parse_uci_attrs(attrs, &fen, &[]).unwrap();
        let line = AnalysisLine::from_parsed(&parsed).unwrap();
        assert_eq!(line.wdl, Some([400, 350, 250]));
    }
}

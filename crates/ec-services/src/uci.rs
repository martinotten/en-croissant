//! Shared UCI info parsing and score formatting.
//!
//! Both the Tauri analysis commands and the GPUI streaming [`Analysis`](crate::Analysis)
//! consume this module, so score normalization, SAN/UCI PV conversion and error
//! handling stay in one place.

use std::fmt;

use shakmaty::{fen::Fen, san::SanPlus, uci::UciMove, CastlingMode, Chess, Color, Position};
use vampirc_uci::{
    uci::{Score, ScoreValue},
    UciInfoAttribute,
};

/// Parsed UCI `info` line, independent of any UI/serde DTO.
#[derive(Debug, Default, Clone)]
pub struct ParsedInfo {
    pub nodes: u32,
    pub depth: u32,
    pub score: Score,
    pub uci_moves: Vec<String>,
    pub san_moves: Vec<String>,
    pub multipv: u16,
    pub nps: u32,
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
            UciInfoAttribute::Nodes(nodes) => parsed.nodes = nodes as u32,
            UciInfoAttribute::Depth(depth) => parsed.depth = depth,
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
    match score.value {
        ScoreValue::Cp(cp) => {
            let magnitude = format!("{:.2}", (cp as f64).abs() / 100.0);
            if cp > 0 {
                format!("+{magnitude}")
            } else if cp < 0 {
                format!("-{magnitude}")
            } else {
                magnitude
            }
        }
        ScoreValue::Mate(mate) => {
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

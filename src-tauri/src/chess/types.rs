use std::path::PathBuf;

use derivative::Derivative;
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri_specta::Event;
use vampirc_uci::{uci::Score, UciOptionConfig};

use crate::engine::EngineOption;

#[derive(Clone, Serialize, Debug, Derivative, Type)]
#[derivative(Default)]
pub struct BestMoves {
    // Still a TypeScript `number`, which is exact up to 2^53.
    #[specta(type = f64)]
    pub(super) nodes: u64,
    pub(super) depth: u32,
    pub(super) score: Score,
    #[serde(rename = "uciMoves")]
    pub(super) uci_moves: Vec<String>,
    #[serde(rename = "sanMoves")]
    pub(super) san_moves: Vec<String>,
    #[derivative(Default(value = "1"))]
    pub(super) multipv: u16,
    pub(super) nps: u32,
}

#[derive(Serialize, Debug, Clone, Type, Event)]
#[serde(rename_all = "camelCase")]
pub struct BestMovesPayload {
    pub best_lines: Vec<BestMoves>,
    pub engine: String,
    pub tab: String,
    pub fen: String,
    pub moves: Vec<String>,
    pub progress: f64,
    /// The client-generated id of the search this payload belongs to (R-30):
    /// the frontend correlates by it, so a stale search's lines cannot
    /// decorate a newer search's position.
    pub search_id: u32,
}

#[derive(Deserialize, Debug, Clone, Type, Derivative, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
#[derivative(Default)]
pub struct EngineOptions {
    pub fen: String,
    pub moves: Vec<String>,
    pub extra_options: Vec<EngineOption>,
}

#[derive(Serialize, Debug, Default, Type)]
pub struct MoveAnalysis {
    pub(super) best: Vec<BestMoves>,
    pub(super) novelty: bool,
    pub(super) is_sacrifice: bool,
}

#[derive(Deserialize, Debug, Default, Type)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisOptions {
    pub fen: String,
    pub moves: Vec<String>,
    pub annotate_novelties: bool,
    pub reference_db: Option<PathBuf>,
    pub reversed: bool,
}

#[derive(Type, Default, Serialize, Debug)]
pub struct EngineConfig {
    pub name: String,
    pub options: Vec<UciOptionConfig>,
}

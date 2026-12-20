//! Shared non-UI services for En Croissant shells.
//!
//! Phase 1 exposes the non-blocking UCI analysis stream consumed by the GPUI
//! client. Tauri keeps its existing command and binding surface.

mod analysis;
pub mod game_analysis;
pub mod report;
pub mod uci;
#[cfg(feature = "vision")]
pub mod vision;

pub use analysis::{Analysis, AnalysisError, AnalysisEvent};
pub use game_analysis::{
    analyze_game, build_analysis_fens, naive_eval, AnalysisOptions, AnalysisProgress, BestMoves,
    CancelToken, EngineOption, FnNoveltyLookup, GameAnalysisError, GoMode, MoveAnalysis,
    NoveltyLookup, PlayersTime,
};
pub use uci::{AnalysisLine, AnalysisScore};

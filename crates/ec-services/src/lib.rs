//! Shared non-UI services for En Croissant shells.
//!
//! Phase 1 exposes the non-blocking UCI analysis stream consumed by the GPUI
//! client. Tauri keeps its existing command and binding surface.

mod analysis;
pub mod report;
pub mod uci;
#[cfg(feature = "vision")]
pub mod vision;

pub use analysis::{Analysis, AnalysisError, AnalysisEvent};

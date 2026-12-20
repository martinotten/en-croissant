//! Typed, UI-free result of planning an import.

use crate::preferences::{
    CustomDirectory, DatabasesPatch, EngineEntry, GpuiPreferences, GpuiPreferencesPatch,
    ImportedTab, PracticeImport, PuzzleSettingsPatch, RecentFile, TabPlan,
};
use crate::report::ImportReport;

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ImportPlan {
    pub exported_at: Option<String>,
    pub preferences: GpuiPreferencesPatch,
    pub recent_files: Vec<RecentFile>,
    pub custom_directories: Vec<CustomDirectory>,
    pub engines: Vec<EngineEntry>,
    pub tabs: TabPlan,
    pub layout: crate::layout::LayoutPlan,
    pub puzzles: PuzzleSettingsPatch,
    pub databases: DatabasesPatch,
    pub database_panel: crate::database_panel::DatabasePanelPatch,
    pub practice: PracticeImport,
    pub report: ImportReport,
}

impl ImportPlan {
    /// Resolves the imported preference patch against existing GPUI
    /// preferences without mutating the plan.
    pub fn resolve_preferences(&self, existing: &GpuiPreferences) -> GpuiPreferences {
        let mut resolved = existing.clone();
        self.preferences.apply_to(&mut resolved);
        resolved
    }

    pub fn tabs_with_trees(&self) -> usize {
        self.tabs
            .tabs
            .iter()
            .filter(|tab: &&ImportedTab| tab.tree.is_some())
            .count()
    }
}

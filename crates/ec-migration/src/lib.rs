//! UI-free importer for the Tauri app's versioned migration export.
//!
//! The shipping React app exports a `format = "encroissant-migration"`,
//! `version = 1` snapshot (see `src/application/migration/exportMigration.ts`).
//! This crate validates that snapshot, drops credentials rather than accepting
//! them, and turns every allowlisted value into a typed [`ImportPlan`] for the
//! native GPUI app. Applying a plan is delegated to a [`ProfileWriter`] trait so
//! the GPUI profile code stays in `apps/ec-gpui`; a file-based reference
//! implementation is provided for tests and simple hosts.
//!
//! Nothing here depends on Tauri, Specta or GPUI.

pub mod apply;
pub mod database_panel;
pub mod engines;
pub mod error;
pub mod folder;
pub mod keybinds;
pub mod keys;
pub mod layout;
pub mod plan;
pub mod preferences;
pub mod report;
pub mod snapshot;
pub mod tree;

pub use apply::{DatabasePanelProfile, FileProfileWriter, ProfileWriter, ReferenceProfile};
pub use database_panel::{DatabasePanelPatch, LichessPanelOptions, MastersPanelOptions};
pub use error::{ApplyFault, MigrationError};
pub use folder::plan_tauri_app_data_dir;
pub use keys::{
    EXCLUDED_CREDENTIAL_KEYS, LOCAL_STORAGE_ALLOWLIST, LOCAL_STORAGE_ALLOWLIST_PREFIXES,
    SESSION_STORAGE_ALLOWLIST, SNAPSHOT_FORMAT, SNAPSHOT_VERSION,
};
pub use layout::{LayoutDirection, LayoutNode, LayoutPlan, LayoutState, PaneId};
pub use plan::ImportPlan;
pub use preferences::{
    map_imported_locale, parse_deck_storage_key, CustomDirectory, DatabasesPatch, DirectoryKey,
    EngineEntry, GameInputColor, GpuiPreferences, GpuiPreferencesPatch, ImportedFileMetadata,
    ImportedFileType, ImportedGameOrigin, ImportedTab, ImportedTree, PlayEngine, PlayGoMode,
    PlayOpponentSettings, PlayTimeControl, PlayTimeUnit, PracticeImport, PuzzleSettings,
    PuzzleSettingsPatch, RecentFile, RecentFileKind, ReportGoMode, ReportSettings, TabKind,
    TabPlan,
};
pub use report::{
    ImportReport, ImportReportSummary, ReportItem, SkipReason, SkippedItem, UnsupportedItem,
    UnsupportedKind,
};
pub use snapshot::{plan_import_json, plan_import_value, MigrationExportV1};
pub use tree::{parse_stored_tree, BoardShape, StoredTree};

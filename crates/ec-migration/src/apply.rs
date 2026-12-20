//! Applying an [`ImportPlan`] to a native profile.
//!
//! The GPUI app owns its profile code, so applying is expressed as the
//! [`ProfileWriter`] trait. [`FileProfileWriter`] is a file-based reference
//! implementation used by tests: it merges a plan into one JSON document and
//! commits it atomically with a temporary file + rename. Because the whole
//! profile is one file, interrupting a write always leaves either the old or
//! the new profile, never a mix.
//!
//! Repeat imports are idempotent: recent files, engines and tabs are deduped
//! by path/id, preferences are patched in place and shortcut conflicts are
//! resolved deterministically.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{ApplyFault, MigrationError};
use crate::plan::ImportPlan;
use crate::preferences::{
    merge_paths_front, parse_deck_storage_key, DatabasesProfile, GpuiPreferences, PuzzleSettings,
    TabKind, MAX_ENGINES, MAX_RECENT,
};
use crate::report::UnsupportedKind;

/// Target profile abstraction implemented by `apps/ec-gpui`.
pub trait ProfileWriter {
    fn apply(&mut self, plan: &ImportPlan) -> Result<(), MigrationError>;
}

/// Convenience helper for callers holding a generic writer.
pub fn apply_plan<W: ProfileWriter + ?Sized>(
    writer: &mut W,
    plan: &ImportPlan,
) -> Result<(), MigrationError> {
    writer.apply(plan)
}

pub const PROFILE_FILE_NAME: &str = "migration-profile.json";
pub const PROFILE_SCHEMA_VERSION: u32 = 1;
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTabSession {
    pub id: String,
    pub name: String,
    pub kind: TabKind,
    pub origin: String,
    #[serde(default)]
    pub pgn: Option<String>,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default)]
    pub position: Vec<usize>,
    #[serde(default)]
    pub practice_path: Option<Vec<usize>>,
}

fn default_schema_version() -> u32 {
    PROFILE_SCHEMA_VERSION
}

/// Serializable reference profile combining GPUI preferences with the extra
/// imported collections for assertions and manual-save hosts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DatabasePanelProfile {
    #[serde(default)]
    pub lichess: Option<crate::database_panel::LichessPanelOptions>,
    #[serde(default)]
    pub masters: Option<crate::database_panel::MastersPanelOptions>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReferenceProfile {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub preferences: GpuiPreferences,
    #[serde(default)]
    pub tabs: Vec<StoredTabSession>,
    #[serde(default)]
    pub active_tab: Option<String>,
    #[serde(default)]
    pub layout: crate::layout::LayoutPlan,
    #[serde(default)]
    pub puzzles: PuzzleSettings,
    #[serde(default)]
    pub databases: DatabasesProfile,
    #[serde(default)]
    pub database_panel: DatabasePanelProfile,
    #[serde(default)]
    pub practice: crate::preferences::ReferencePractice,
    #[serde(default)]
    pub directories: BTreeMap<String, PathBuf>,
}

impl Default for ReferenceProfile {
    fn default() -> Self {
        Self {
            version: PROFILE_SCHEMA_VERSION,
            preferences: GpuiPreferences::default(),
            tabs: Vec::new(),
            active_tab: None,
            layout: crate::layout::LayoutPlan::default(),
            puzzles: PuzzleSettings::default(),
            databases: DatabasesProfile::default(),
            database_panel: DatabasePanelProfile::default(),
            practice: crate::preferences::ReferencePractice::default(),
            directories: BTreeMap::new(),
        }
    }
}

impl ReferenceProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != PROFILE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported reference profile version {} (expected {PROFILE_SCHEMA_VERSION})",
                self.version
            ));
        }
        self.preferences.validate()?;
        if self.puzzles.min_rating > self.puzzles.max_rating {
            return Err(format!(
                "inverted puzzle rating range {}..{}",
                self.puzzles.min_rating, self.puzzles.max_rating
            ));
        }
        let mut tab_ids = BTreeSet::new();
        for tab in &self.tabs {
            if tab.id.is_empty() || !tab_ids.insert(tab.id.clone()) {
                return Err(format!("duplicate or empty tab id `{}`", tab.id));
            }
        }
        for key in self.practice.decks.keys() {
            if parse_deck_storage_key(key).is_none() {
                return Err(format!("invalid practice deck key `{key}`"));
            }
        }
        for state in [
            self.layout.windows_state.as_ref(),
            self.layout.compact_windows_state.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(node) = &state.current_node {
                node.validate()?;
            }
        }
        Ok(())
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self, MigrationError> {
        let path = dir.join(PROFILE_FILE_NAME);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(MigrationError::Io(error)),
        };
        if metadata.file_type().is_symlink() {
            return Err(MigrationError::Profile(format!(
                "refusing to read reference profile at {}: path is a symbolic link",
                path.display()
            )));
        }
        if !metadata.file_type().is_file() {
            return Err(MigrationError::Profile(format!(
                "refusing to read reference profile at {}: not a regular file",
                path.display()
            )));
        }
        if metadata.len() > MAX_FILE_BYTES {
            return Err(MigrationError::Profile(format!(
                "reference profile at {} is too large",
                path.display()
            )));
        }
        let bytes = fs::read(&path)?;
        let profile: Self = serde_json::from_slice(&bytes).map_err(|error| {
            MigrationError::Profile(format!(
                "failed to parse reference profile at {}: {error}",
                path.display()
            ))
        })?;
        profile.validate().map_err(|error| {
            MigrationError::Profile(format!("invalid reference profile: {error}"))
        })?;
        Ok(profile)
    }
}

/// Merges a plan into an existing reference profile idempotently.
pub fn merge_plan(profile: &mut ReferenceProfile, plan: &ImportPlan) -> Result<(), MigrationError> {
    plan.preferences.apply_to(&mut profile.preferences);

    for engine in plan.engines.iter().filter(|engine| engine.is_local()) {
        if engine.exists && !profile.preferences.engines.contains(&engine.path) {
            profile.preferences.engines.push(engine.path.clone());
        }
    }
    profile.preferences.engines.truncate(MAX_ENGINES);

    let incoming_recent: Vec<PathBuf> = plan
        .recent_files
        .iter()
        .filter(|entry| entry.exists)
        .map(|entry| entry.path.clone())
        .collect();
    profile.preferences.recent = merge_paths_front(
        incoming_recent,
        std::mem::take(&mut profile.preferences.recent),
        MAX_RECENT,
    );

    for tab in &plan.tabs.tabs {
        let stored = StoredTabSession {
            id: tab.id.clone(),
            name: tab.name.clone(),
            kind: tab.kind,
            origin: tab.origin.prefix().to_string(),
            pgn: tab.tree.as_ref().map(|tree| tree.tree.to_pgn()),
            dirty: tab.tree.as_ref().is_some_and(|tree| tree.dirty),
            position: tab
                .tree
                .as_ref()
                .map(|tree| tree.position.clone())
                .unwrap_or_default(),
            practice_path: tab
                .tree
                .as_ref()
                .and_then(|tree| tree.practice_path.clone()),
        };
        if let Some(existing) = profile.tabs.iter_mut().find(|item| item.id == stored.id) {
            *existing = stored;
        } else {
            profile.tabs.push(stored);
        }
    }
    if let Some(active) = &plan.tabs.active {
        if profile.tabs.iter().any(|tab| &tab.id == active) {
            profile.active_tab = Some(active.clone());
        }
    }
    if let Some(layout) = &plan.layout.windows_state {
        profile.layout.windows_state = Some(layout.clone());
    }
    if let Some(layout) = &plan.layout.compact_windows_state {
        profile.layout.compact_windows_state = Some(layout.clone());
    }

    plan.puzzles
        .apply_to(&mut profile.puzzles)
        .map_err(MigrationError::Profile)?;
    plan.databases.apply_to(&mut profile.databases);
    if let Some(lichess) = &plan.database_panel.lichess {
        profile.database_panel.lichess = Some(lichess.clone());
    }
    if let Some(masters) = &plan.database_panel.masters {
        profile.database_panel.masters = Some(masters.clone());
    }
    plan.practice.apply_to(&mut profile.practice);
    for directory in &plan.custom_directories {
        if directory.exists {
            profile.directories.insert(
                directory.key.storage_key().to_string(),
                directory.path.clone(),
            );
        }
    }
    profile.validate().map_err(MigrationError::Profile)
}

/// File-based reference [`ProfileWriter`] writing one atomic profile document
/// inside a profile directory (typically a temp dir in tests).
#[derive(Debug, Clone)]
pub struct FileProfileWriter {
    dir: PathBuf,
    fault: Option<ApplyFault>,
}

impl FileProfileWriter {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            fault: None,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn load(&self) -> Result<ReferenceProfile, MigrationError> {
        ReferenceProfile::load_from_dir(&self.dir)
    }

    /// Test hook for simulated interruptions.
    pub fn set_fault(&mut self, fault: Option<ApplyFault>) {
        self.fault = fault;
    }

    pub fn apply_with_fault(
        &mut self,
        plan: &ImportPlan,
        fault: Option<ApplyFault>,
    ) -> Result<(), MigrationError> {
        if let Some(fault) = fault {
            if matches!(fault, ApplyFault::BeforeWrite) {
                return Err(MigrationError::SimulatedFailure(fault));
            }
        }
        let mut profile = self.load()?;
        merge_plan(&mut profile, plan)?;
        profile.validate().map_err(MigrationError::Profile)?;
        let mut bytes = serde_json::to_vec_pretty(&profile)
            .map_err(|error| MigrationError::Profile(error.to_string()))?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(MigrationError::Profile(format!(
                "serialized reference profile exceeds the {MAX_FILE_BYTES}-byte limit"
            )));
        }

        fs::create_dir_all(&self.dir)?;
        let final_path = self.dir.join(PROFILE_FILE_NAME);
        match fs::symlink_metadata(&final_path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(MigrationError::Profile(format!(
                        "refusing to replace reference profile at {}: symlink",
                        final_path.display()
                    )));
                }
                if !metadata.file_type().is_file() {
                    return Err(MigrationError::Profile(format!(
                        "refusing to replace reference profile at {}: not a regular file",
                        final_path.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(MigrationError::Io(error)),
        }

        let (mut file, temp_path) = self.create_temp_file()?;
        let write_result = (|| -> Result<(), MigrationError> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            if let Some(fault @ ApplyFault::AfterTempWriteBeforeRename) = fault {
                return Err(MigrationError::SimulatedFailure(fault));
            }
            fs::rename(&temp_path, &final_path)?;
            #[cfg(unix)]
            if let Ok(directory) = fs::File::open(&self.dir) {
                let _ = directory.sync_all();
            }
            if let Some(fault @ ApplyFault::AfterRename) = fault {
                return Err(MigrationError::SimulatedFailure(fault));
            }
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_result
    }

    fn create_temp_file(&self) -> Result<(fs::File, PathBuf), MigrationError> {
        for _ in 0..1024 {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = self.dir.join(format!(
                ".ec-migration-{}-{counter}.tmp",
                std::process::id()
            ));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((file, path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(MigrationError::Io(error)),
            }
        }
        Err(MigrationError::Profile(
            "could not allocate a temporary profile file".into(),
        ))
    }
}

impl ProfileWriter for FileProfileWriter {
    fn apply(&mut self, plan: &ImportPlan) -> Result<(), MigrationError> {
        let fault = self.fault;
        self.apply_with_fault(plan, fault)
    }
}

/// Marker so UI code can label unsupported items without importing report
/// internals directly.
pub fn unsupported_label(kind: UnsupportedKind) -> &'static str {
    match kind {
        UnsupportedKind::NotYetSupported => "not yet supported",
        UnsupportedKind::Obsolete => "obsolete",
    }
}

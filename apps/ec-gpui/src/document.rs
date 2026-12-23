use crate::collection::Collection;
use crate::pages::databases::{DbPanelSource, DbPanelTab, LocalPanelOptions};
use crate::pages::play::PlayTab;
use crate::review::AnalysisTab;
use ec_domain::{PgnOptions, Tree, TreeError};
use ec_practice::PracticeSession;
use gpui::{App, Entity};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

struct Snapshot {
    tree: Tree,
    revision: u64,
}

/// Failure that paused auto-save for one tab until the user resolves it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoSaveFailure {
    ChangedOnDisk(PathBuf),
    ReadOnly(PathBuf),
    Encoding(PathBuf),
    /// Saving would delete content of the original game that the move tree
    /// cannot hold (see `save::SaveError::ContentLoss`).
    ContentLoss {
        path: PathBuf,
        fragments: Vec<String>,
    },
    Other {
        path: Option<PathBuf>,
        message: String,
    },
}

impl AutoSaveFailure {
    pub fn can_overwrite(&self) -> bool {
        matches!(self, Self::ChangedOnDisk(_) | Self::ContentLoss { .. })
    }
}

/// Identifies one background game switch and the edit state it started from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GameSwitch {
    request: u64,
    revision: u64,
}

/// Origin of a game opened from a DuckDB chess database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseOrigin {
    pub path: PathBuf,
    pub game_id: i32,
    pub managed: bool,
    pub title: String,
}

#[derive(Default)]
pub struct Document {
    pub tree: Tree,
    pub source: Option<Arc<Collection>>,
    pub index: usize,
    pub path: Option<PathBuf>,
    /// File identity captured at open or the last successful in-place save.
    pub file_state: Option<crate::save::FileFingerprint>,
    pub database: Option<DatabaseOrigin>,
    pub custom_title: Option<String>,
    pub saved_tab_id: Option<String>,
    /// A per-tab "New Tab" chooser (React `type: "new"`). Clicking one of
    /// its cards (or a recent file) converts this tab in place.
    pub new_tab: bool,
    pub flipped: bool,
    pub engine: Option<PathBuf>,
    pub lines: u16,
    /// Whether the evaluation bar (and engine arrows) are shown for this tab.
    pub eval_open: bool,
    /// Whether the move list is blurred/hidden for this tab.
    pub notation_blurred: bool,
    /// Notation header toggles (React tab-scoped `currentShowCommentsAtom` /
    /// `currentShowVariationsAtom`).
    pub show_comments: bool,
    pub show_variations: bool,
    /// Notation table view toggle (React `tableViewAtom`).
    pub notation_table: bool,
    /// Collapsed variation groups in the notation tree, keyed by parent path.
    pub collapsed_variations: HashSet<String>,
    /// Selected Analysis sub-tab (React tab-scoped `currentAnalysisTabAtom`).
    pub analysis_tab: AnalysisTab,
    /// Database panel source, sub-tab and local filters (React tab-scoped
    /// `currentDbTypeAtom` / `currentDbTabAtom` / `currentLocalOptionsAtom`).
    pub database_source: DbPanelSource,
    pub database_tab: DbPanelTab,
    pub database_local: LocalPanelOptions,
    /// Whether the active analysis engine runs for this tab.
    pub analysis_enabled: bool,
    /// Threat view (React tab-scoped `currentThreatAtom`): search the final
    /// position with the opponent to move.
    pub threat: bool,
    /// Per-tab per-engine analysis settings (React
    /// `tabEngineSettingsFamily`), keyed by `review::engine_key`.
    pub analysis_engines:
        std::collections::BTreeMap<String, crate::pages::analysis_panel::TabEngineSettings>,
    /// Info panel PGN export checkbox state (React tab-scoped `currentPgnOptionsAtom`).
    pub pgn_options: PgnOptions,
    pub revision: u64,
    pub saved: u64,
    pub saving: bool,
    /// Non-modal auto-save failure that pauses retries for this tab until the
    /// user chooses Save As… / Overwrite or makes a successful save.
    pub auto_save_paused: Option<AutoSaveFailure>,
    pub play: Option<Entity<PlayTab>>,
    /// Per-tab spaced-repetition session (deck, drill state and counters).
    pub practice: Option<PracticeSession>,
    /// Drill branch loaded from migrated tab sessions (`practicePath`).
    pub practice_path: Option<Vec<usize>>,
    next_revision: u64,
    switch_request: u64,
    undo: VecDeque<Snapshot>,
    redo: Vec<Snapshot>,
}

impl Document {
    pub fn from_setup(tree: Tree) -> Self {
        let mut doc = Self::new(tree, None, 0, None);
        doc.next_revision = 1;
        doc.revision = 1;
        doc
    }

    pub fn new(
        tree: Tree,
        source: Option<Arc<Collection>>,
        index: usize,
        path: Option<PathBuf>,
    ) -> Self {
        let canonical = source
            .as_ref()
            .and_then(|collection| collection.path().map(PathBuf::from))
            .or(path);
        let file_state = source
            .as_ref()
            .and_then(|collection| collection.fingerprint().cloned());
        Self {
            tree,
            source,
            index,
            path: canonical,
            file_state,
            lines: 1,
            eval_open: true,
            notation_blurred: false,
            show_comments: true,
            show_variations: true,
            notation_table: false,
            collapsed_variations: HashSet::new(),
            analysis_tab: AnalysisTab::Engines,
            database_source: DbPanelSource::Local,
            database_tab: DbPanelTab::Stats,
            database_local: LocalPanelOptions::default(),
            analysis_enabled: true,
            threat: false,
            analysis_engines: std::collections::BTreeMap::new(),
            ..Default::default()
        }
    }

    /// Creates the empty "New Tab" chooser (five cards + recent files).
    pub fn new_tab_home() -> Self {
        let mut doc = Self::new(Tree::default(), None, 0, None);
        doc.new_tab = true;
        doc
    }

    pub fn is_play(&self) -> bool {
        self.play.is_some()
    }

    /// An untouched New Tab chooser (React `type: "new"`): opening a file or
    /// URL while it is active converts it in place instead of adding a tab.
    pub fn is_untouched_new_tab(&self) -> bool {
        self.new_tab
            && self.source.is_none()
            && self.path.is_none()
            && self.database.is_none()
            && self.play.is_none()
            && self.tree == Tree::default()
            && !self.dirty()
    }

    pub fn title(&self, cx: &App) -> String {
        if let Some(play) = &self.play {
            return play.read(cx).title();
        }
        if let Some(title) = &self.custom_title {
            return title.clone();
        }
        if self.new_tab {
            return crate::i18n::text("New Tab").to_string();
        }
        if let Some(origin) = &self.database {
            return origin.title.clone();
        }
        let name = self
            .path
            .as_deref()
            .and_then(|path| path.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "New game".into());
        if self.source.as_ref().is_some_and(|s| s.len() > 1) {
            format!("{name} · {}", self.index + 1)
        } else {
            name
        }
    }

    pub fn note(&self) -> String {
        // Engine evaluations and other [%...] markup stay hidden from the
        // editor; set_comment keeps them when the text is changed.
        ec_domain::comment_text(&self.tree.nodes()[self.tree.current()].comments.join(" "))
    }

    pub fn dirty(&self) -> bool {
        self.saved != self.revision
    }

    /// Creates an independent copy of this document's editable state,
    /// including unsaved edits, origin, title and view flags. Play tabs are
    /// not cloneable because their live session is owned by `PlayTab`.
    pub fn duplicate(&self) -> Option<Self> {
        if self.is_play() {
            return None;
        }
        let mut copy = Self::new(
            self.tree.clone(),
            self.source.clone(),
            self.index,
            self.path.clone(),
        );
        copy.database = self.database.clone();
        copy.file_state = self.file_state.clone();
        copy.custom_title = self.custom_title.clone();
        copy.new_tab = self.new_tab;
        copy.flipped = self.flipped;
        copy.engine = self.engine.clone();
        copy.lines = self.lines;
        copy.eval_open = self.eval_open;
        copy.notation_blurred = self.notation_blurred;
        copy.show_comments = self.show_comments;
        copy.show_variations = self.show_variations;
        copy.notation_table = self.notation_table;
        copy.collapsed_variations = self.collapsed_variations.clone();
        copy.analysis_tab = self.analysis_tab;
        copy.database_source = self.database_source;
        copy.database_tab = self.database_tab;
        copy.database_local = self.database_local.clone();
        copy.analysis_enabled = self.analysis_enabled;
        copy.threat = self.threat;
        copy.analysis_engines = self.analysis_engines.clone();
        copy.practice_path = self.practice_path.clone();
        copy.revision = 1;
        copy.next_revision = 1;
        copy.saved = if self.dirty() { 0 } else { 1 };
        Some(copy)
    }

    /// Restores persisted session state (dirty flag and orientation) with a
    /// consistent revision/savepoint so subsequent edits always mark dirty.
    pub(crate) fn restore_session_state(&mut self, dirty: bool, flipped: bool) {
        self.flipped = flipped;
        self.revision = 1;
        self.next_revision = 1;
        self.saved = if dirty { 0 } else { 1 };
    }

    /// Replaces the active game inside this tab while keeping its identity
    /// (title, engine choice and view flags), mirroring React's `setPage`.
    pub fn replace_game(&mut self, tree: Tree, index: usize) {
        self.tree = tree;
        self.index = index;
        self.undo.clear();
        self.redo.clear();
        self.next_revision = 0;
        self.revision = 0;
        self.saved = 0;
        self.saving = false;
        self.auto_save_paused = None;
        self.practice = None;
        self.practice_path = None;
    }

    /// Starts a background game switch and invalidates earlier ones, so a
    /// slow parse can never replace the result of a later request.
    pub(crate) fn begin_game_switch(&mut self) -> GameSwitch {
        self.switch_request = self.switch_request.wrapping_add(1);
        GameSwitch {
            request: self.switch_request,
            revision: self.revision,
        }
    }

    pub(crate) fn is_latest_switch(&self, switch: GameSwitch) -> bool {
        self.switch_request == switch.request
    }

    /// Whether the game was edited after `switch` started.
    pub(crate) fn edited_since(&self, switch: GameSwitch) -> bool {
        self.revision != switch.revision
    }

    /// Replaces the whole tree as one undoable edit (Edit Position in place).
    /// The new tree is already rooted at the edited FEN, so the current node
    /// resets to its root. Returns whether the tree actually changed.
    pub fn replace_tree_undoable(&mut self, tree: Tree) -> bool {
        if tree == self.tree {
            return false;
        }
        self.next_revision += 1;
        let previous = self.swap(Snapshot {
            tree,
            revision: self.next_revision,
        });
        if self.undo.len() == 64 {
            self.undo.pop_front();
        }
        self.undo.push_back(previous);
        self.redo.clear();
        true
    }

    // Keep selection with each edit, but don't add history for navigation
    // (including playing a move that is already in the tree).
    pub fn edit(
        &mut self,
        change: impl FnOnce(&mut Tree) -> Result<(), TreeError>,
    ) -> Result<(), TreeError> {
        let mut next = self.tree.clone();
        change(&mut next)?;
        let current = next.current();
        next.select(self.tree.current());
        if next == self.tree {
            self.tree.select(current);
            return Ok(());
        }
        next.select(current);
        self.next_revision += 1;
        let previous = self.swap(Snapshot {
            tree: next,
            revision: self.next_revision,
        });
        if self.undo.len() == 64 {
            self.undo.pop_front();
        }
        self.undo.push_back(previous);
        self.redo.clear();
        Ok(())
    }
    fn swap(&mut self, mut other: Snapshot) -> Snapshot {
        std::mem::swap(&mut self.tree, &mut other.tree);
        std::mem::swap(&mut self.revision, &mut other.revision);
        other
    }
    pub fn undo(&mut self) {
        if let Some(old) = self.undo.pop_back() {
            let current = self.swap(old);
            self.redo.push(current);
        }
    }
    pub fn redo(&mut self) {
        if let Some(next) = self.redo.pop() {
            let current = self.swap(next);
            self.undo.push_back(current);
        }
    }
}

#[test]
fn navigation_and_savepoints_are_independent() {
    let mut doc = Document::default();
    doc.edit(|t| t.play("e4")).unwrap();
    let saving = doc.revision;
    doc.tree.back();
    doc.edit(|t| t.play("e4")).unwrap();
    assert_eq!(doc.revision, saving);
    doc.edit(|t| t.play("c5")).unwrap();
    doc.saved = saving;
    assert!(doc.dirty());
    doc.undo();
    assert!(!doc.dirty());
    assert_eq!(doc.tree.current(), 1);
    doc.redo();
    assert!(doc.dirty());
    doc.undo();
    doc.edit(|t| t.play("e5")).unwrap();
    doc.redo();
    assert_eq!(doc.tree.nodes()[doc.tree.current()].san, "e5");
    assert!(doc.dirty());
}

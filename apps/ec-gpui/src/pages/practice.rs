//! Practice panel: spaced-repetition training for repertoire tabs.
//!
//! Uses the UI-free `ec-practice` crate for deck construction/sync, FSRS
//! scheduling, session state and persisted storage (`practice/decks.json`,
//! `practice/settings.json` in the same format as existing preview profiles).

use crate::document::Document;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{
    activate_with_key, button, button_as, danger_button, icon, icon_button, tooltip_owned,
};
use crate::{PanelTab, Workspace};
use ec_db::{CancelToken, GameQuery, PositionQueryJs, PositionStats};
use ec_domain::Tree;
use ec_practice::{
    AutoAdvanceOutcome, Color, CoverageError, CoverageMaps, DeckStats, MoveOutcome, Opening,
    PositionMove, PracticeAutoDifficulty, PracticeData, PracticePhase, PracticeSession,
    RepertoireNode, SessionMode, SyncEvent,
};
use ec_puzzles::Grade;
use gpui::{Context, Div, Role, Stateful, div, prelude::*, px, relative};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PracticeTab {
    Train,
    Build,
}

#[derive(Clone, PartialEq)]
struct BuildCoverageKey {
    reference: PathBuf,
    tree: Tree,
    color: Color,
    start: Vec<usize>,
    min_games: i64,
}

struct CoverageOutcome {
    result: Result<CoverageMaps, CoverageError>,
    error: Option<String>,
}

pub(crate) struct BuildUi {
    openings_key: Option<(PathBuf, String)>,
    openings_generation: u64,
    openings: Vec<Opening>,
    openings_loading: bool,
    openings_error: Option<String>,
    coverage_key: Option<BuildCoverageKey>,
    coverage_generation: u64,
    coverage: CoverageMaps,
    coverage_loading: bool,
    coverage_error: Option<String>,
    coverage_cancel: Arc<AtomicBool>,
    pub(crate) show_rare: bool,
}

impl Default for BuildUi {
    fn default() -> Self {
        Self {
            openings_key: None,
            openings_generation: 0,
            openings: Vec::new(),
            openings_loading: false,
            openings_error: None,
            coverage_key: None,
            coverage_generation: 0,
            coverage: CoverageMaps::default(),
            coverage_loading: false,
            coverage_error: None,
            coverage_cancel: Arc::new(AtomicBool::new(false)),
            show_rare: false,
        }
    }
}

impl BuildUi {
    fn reset(&mut self) {
        self.coverage_cancel.store(true, Ordering::Relaxed);
        self.openings_generation += 1;
        self.coverage_generation += 1;
        self.openings_key = None;
        self.openings.clear();
        self.openings_loading = false;
        self.openings_error = None;
        self.coverage_key = None;
        self.coverage = CoverageMaps::default();
        self.coverage_loading = false;
        self.coverage_error = None;
        self.coverage_cancel = Arc::new(AtomicBool::new(false));
        self.show_rare = false;
    }
}

pub(crate) struct PracticeUi {
    pub(crate) tab: PracticeTab,
    pub(crate) reset_confirm: bool,
    pub(crate) positions_open: bool,
    pub(crate) logs_open: bool,
    pub(crate) sync_alert: Option<SyncEvent>,
    pub(crate) error: Option<String>,
    pub(crate) build: BuildUi,
}

impl Default for PracticeUi {
    fn default() -> Self {
        Self {
            tab: PracticeTab::Train,
            reset_confirm: false,
            positions_open: false,
            logs_open: false,
            sync_alert: None,
            error: None,
            build: BuildUi::default(),
        }
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

pub(crate) fn tree_color(tree: &Tree) -> Color {
    tree.tags()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Orientation"))
        .and_then(|(_, value)| Color::from_storage_value(&value.trim().to_lowercase()))
        .unwrap_or(Color::White)
}

pub(crate) fn tree_start(tree: &Tree) -> Vec<usize> {
    tree.tags()
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Start"))
        .and_then(|(_, value)| serde_json::from_str::<Vec<usize>>(value).ok())
        .unwrap_or_default()
}

pub(crate) fn select_path(tree: &mut Tree, path: &[usize]) {
    let mut node = 0usize;
    for &index in path {
        let Some(&child) = tree.nodes()[node].children.get(index) else {
            break;
        };
        node = child;
    }
    tree.select(node);
}

pub(crate) fn node_index_at_path(tree: &Tree, path: &[usize]) -> usize {
    let mut node = 0usize;
    for &index in path {
        let Some(&child) = tree.nodes()[node].children.get(index) else {
            break;
        };
        node = child;
    }
    node
}

/// `makeMoves` from the React tree store: plays each SAN move in order and
/// stops at the first rejected token. Existing children are reused.
pub(crate) fn make_moves(tree: &mut Tree, moves: &[&str]) {
    for san in moves {
        if tree.play(san).is_err() {
            break;
        }
    }
}

pub(crate) fn set_start(tree: &mut Tree, path: &[usize]) {
    if let Ok(value) = serde_json::to_string(path) {
        let _ = tree.set_tag("Start", &value);
    }
}

pub(crate) const WHITE_PRESETS: &[(&str, &[&str])] = &[
    ("Italian Game", &["e4", "e5", "Nf3", "Nc6", "Bc4"]),
    ("Ruy Lopez", &["e4", "e5", "Nf3", "Nc6", "Bb5"]),
    ("Catalan", &["d4", "Nf6", "c4", "e6", "g3"]),
];

pub(crate) const BLACK_PRESETS: &[(&str, &[&str])] = &[
    ("French Defense", &["e4", "e6", "d4", "d5"]),
    ("King's Indian", &["d4", "Nf6", "c4", "g6"]),
    (
        "Najdorf",
        &[
            "e4", "c5", "Nf3", "d6", "d4", "cxd4", "Nxd4", "Nf6", "Nc3", "a6",
        ],
    ),
];

pub(crate) fn preset_start_path(moves: &[&str]) -> Vec<usize> {
    vec![0; moves.len()]
}

pub(crate) fn openings_from_stats(stats: &[PositionStats]) -> Vec<Opening> {
    stats
        .iter()
        .map(|stat| {
            Opening::new(
                stat.move_.clone(),
                stat.total.max(0) as f64,
                stat.white.max(0) as f64,
                stat.draw.max(0) as f64,
                stat.black.max(0) as f64,
            )
        })
        .collect()
}

pub(crate) fn exact_position_query(fen: &str) -> GameQuery {
    GameQuery {
        position: Some(PositionQueryJs {
            fen: fen.to_string(),
            type_: "exact".into(),
        }),
        ..Default::default()
    }
}

pub(crate) fn format_games(games: f64) -> String {
    if games <= 0.0 {
        return "—".into();
    }
    crate::catalog::format_count(games.round().max(0.0) as u64)
}

/// `roundKeepSum` from `src/utils/format.ts`.
pub(crate) fn round_keep_sum(numbers: [f64; 3], target: f64) -> [i64; 3] {
    if numbers.iter().all(|value| *value == 0.0) {
        return [0; 3];
    }
    let mut mapped: Vec<(usize, f64, i64)> = numbers
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let floored = value.floor();
            (index, value - floored, floored as i64)
        })
        .collect();
    let current_sum: i64 = mapped.iter().map(|(_, _, value)| *value).sum();
    let remainder = (target - current_sum as f64).round() as i64;
    mapped.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let mut result = [0i64; 3];
    for (position, (index, _, value)) in mapped.into_iter().enumerate() {
        let add = if (position as i64) < remainder { 1 } else { 0 };
        result[index] = value + add;
    }
    result
}

fn poll_background<T: Send + 'static>(
    cx: &mut Context<Workspace>,
    slot: Arc<Mutex<Option<T>>>,
    handler: impl FnOnce(&mut Workspace, T, &mut Context<Workspace>) + 'static,
) {
    let executor = cx.background_executor().clone();
    cx.spawn(async move |this, cx| {
        loop {
            let value = slot.lock().ok().and_then(|mut slot| slot.take());
            if let Some(value) = value {
                this.update(cx, |view, cx| {
                    handler(view, value, cx);
                    cx.notify();
                })
                .ok();
                return;
            }
            executor.timer(Duration::from_millis(10)).await;
            if this.update(cx, |_, _| ()).is_err() {
                return;
            }
        }
    })
    .detach();
}

impl Workspace {
    pub(crate) fn auto_difficulty(&self) -> PracticeAutoDifficulty {
        PracticeAutoDifficulty::from_storage_value(&self.practice_settings.auto_difficulty)
            .unwrap_or_default()
    }

    pub(crate) fn practice_key_for_active(&self, cx: &Context<Self>) -> String {
        let doc = self.documents[self.game].read(cx);
        let file = doc
            .path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        ec_practice::deck_storage_key(&file, doc.index as i64)
    }

    pub(crate) fn practice_key_for_document(&self, doc: &Document) -> String {
        let file = doc
            .path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        ec_practice::deck_storage_key(&file, doc.index as i64)
    }

    /// True when the active tab is a repertoire file (or already owns a
    /// non-empty practice deck).
    pub(crate) fn practice_is_repertoire_doc(&self, index: usize, cx: &Context<Self>) -> bool {
        let Some(document) = self.documents.get(index) else {
            return false;
        };
        let doc = document.read(cx);
        if doc.is_play() {
            return false;
        }
        if doc
            .practice
            .as_ref()
            .is_some_and(|session| !session.deck.positions.is_empty())
        {
            return true;
        }
        let Some(path) = &doc.path else {
            return false;
        };
        if let Ok(bytes) = std::fs::read(path.with_extension("info"))
            && let Ok(metadata) = serde_json::from_slice::<crate::files::FileInfoMetadata>(&bytes)
            && metadata.kind == crate::files::FileType::Repertoire
        {
            return true;
        }
        if let Some(dir) = &self.profile_dir
            && let Ok(decks) = crate::practice_store::read_practice_decks(dir)
        {
            let key = self.practice_key_for_document(doc);
            if decks
                .get(&key)
                .is_some_and(|deck| !deck.positions.is_empty())
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn practice_is_repertoire_active(&self, cx: &Context<Self>) -> bool {
        self.practice_is_repertoire_doc(self.game, cx)
    }

    fn practice_stored_decks(&self) -> Result<BTreeMap<String, PracticeData>, String> {
        match &self.profile_dir {
            Some(dir) => crate::practice_store::read_practice_state(dir).map(|state| state.decks),
            None => Ok(BTreeMap::new()),
        }
    }

    /// Loads the persisted deck (if any) and synchronises it with the current
    /// tree, keeping one [`PracticeSession`] per document.
    pub(crate) fn practice_ensure_for_active(&mut self, cx: &mut Context<Self>) {
        if self.documents.is_empty() || self.documents[self.game].read(cx).is_play() {
            return;
        }
        let needs_session = self.documents[self.game].read(cx).practice.is_none();
        let stored = if needs_session {
            match self.practice_stored_decks() {
                Ok(decks) => {
                    let key = self.practice_key_for_active(cx);
                    Some(decks.get(&key).cloned())
                }
                Err(error) => {
                    self.practice_ui.error = Some(error);
                    None
                }
            }
        } else {
            None
        };
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let mut event = None;
        let mut changed = false;
        target.update(cx, |doc, _| {
            if doc.practice.is_none() {
                let deck = stored.flatten().unwrap_or_default();
                let mut session = PracticeSession::new(deck);
                session.practice_path = doc.practice_path.clone();
                doc.practice = Some(session);
            }
            if let Some(session) = doc.practice.as_mut() {
                let color = tree_color(&doc.tree);
                let start = tree_start(&doc.tree);
                if let Some(sync) = session.sync_with_tree(&doc.tree, color, &start, now) {
                    changed = true;
                    event = Some(sync);
                }
            }
        });
        if let Some(sync) = event
            && matches!(sync, SyncEvent::Synced { .. })
        {
            self.practice_ui.sync_alert = Some(sync);
            let executor = cx.background_executor().clone();
            cx.spawn(async move |this, cx| {
                executor
                    .timer(Duration::from_millis(ec_practice::SYNC_MESSAGE_TIMEOUT_MS))
                    .await;
                this.update(cx, |view, cx| {
                    view.practice_ui.sync_alert = None;
                    cx.notify();
                })
                .ok();
            })
            .detach();
        }
        if changed {
            self.practice_persist_active(cx);
        }
        self.practice_sync_build(cx);
    }

    /// Keeps the Build tab's reference-database data (current-position openings
    /// and whole-tree coverage) in sync with the active tab, selected position
    /// and reference database.
    pub(crate) fn practice_sync_build(&mut self, cx: &mut Context<Self>) {
        if self.documents.is_empty()
            || self.page != crate::Page::Board
            || self.panel_tab != PanelTab::Practice
            || self.practice_ui.tab != PracticeTab::Build
            || self.documents[self.game].read(cx).is_play()
            || self.documents[self.game].read(cx).practice.is_none()
        {
            return;
        }
        let reference = self.databases.reference.clone().filter(|path| {
            self.databases
                .entries
                .iter()
                .any(|entry| entry.path == *path && entry.ready().is_some())
        });
        let Some(reference) = reference else {
            if self.practice_ui.build.openings_key.is_some()
                || self.practice_ui.build.coverage_key.is_some()
            {
                self.practice_ui.build.reset();
            }
            return;
        };
        if self.databases.service.db.extension_path().is_none() {
            if self.practice_ui.build.openings_key.is_some()
                || self.practice_ui.build.coverage_key.is_some()
                || self.practice_ui.build.coverage_loading
                || self.practice_ui.build.openings_loading
            {
                self.practice_ui.build.reset();
            }
            return;
        }
        let (tree, fen) = {
            let doc = self.documents[self.game].read(cx);
            (doc.tree.clone(), doc.tree.fen())
        };
        let openings_key = (reference.clone(), fen.clone());
        if self.practice_ui.build.openings_key.as_ref() != Some(&openings_key) {
            self.start_build_openings_query(reference.clone(), fen.clone(), cx);
        }
        let color = tree_color(&tree);
        let start = tree_start(&tree);
        let min_games = self.practice_settings.coverage_min_games;
        let coverage_key = BuildCoverageKey {
            reference: reference.clone(),
            tree: tree.clone(),
            color,
            start,
            min_games,
        };
        if self.practice_ui.build.coverage_key.as_ref() != Some(&coverage_key) {
            self.start_build_coverage_query(coverage_key, tree, color, cx);
        }
    }

    fn start_build_openings_query(
        &mut self,
        reference: PathBuf,
        fen: String,
        cx: &mut Context<Self>,
    ) {
        let generation = {
            let build = &mut self.practice_ui.build;
            build.openings_generation += 1;
            build.openings_key = Some((reference.clone(), fen.clone()));
            build.openings_loading = true;
            build.openings_error = None;
            build.openings.clear();
            build.show_rare = false;
            build.openings_generation
        };
        let db = self.databases.service.db.clone();
        let handle = self.databases.service.runtime.handle().clone();
        let slot = Arc::new(Mutex::new(None::<Result<Vec<Opening>, String>>));
        let worker_slot = Arc::clone(&slot);
        let query = exact_position_query(&fen);
        std::thread::spawn(move || {
            let result = handle.block_on(async move {
                db.search_position(reference, query, CancelToken::new())
                    .await
            });
            let value = match result {
                Ok((stats, _)) => Ok(openings_from_stats(&stats)),
                Err(error) => Err(error.to_string()),
            };
            if let Ok(mut slot) = worker_slot.lock() {
                *slot = Some(value);
            }
        });
        poll_background(cx, slot, move |view, value, cx| {
            let build = &mut view.practice_ui.build;
            if build.openings_generation != generation {
                return;
            }
            build.openings_loading = false;
            match value {
                Ok(openings) => {
                    build.openings = openings
                        .into_iter()
                        .filter(|opening| opening.move_san != "*")
                        .collect();
                    build.openings_error = None;
                }
                Err(error) => {
                    build.openings.clear();
                    build.openings_error = Some(error);
                }
            }
            let _ = cx;
        });
    }

    fn start_build_coverage_query(
        &mut self,
        key: BuildCoverageKey,
        tree: Tree,
        color: Color,
        cx: &mut Context<Self>,
    ) {
        self.practice_ui
            .build
            .coverage_cancel
            .store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        let generation = {
            let build = &mut self.practice_ui.build;
            build.coverage_generation += 1;
            build.coverage_key = Some(key.clone());
            build.coverage = CoverageMaps::default();
            build.coverage_loading = true;
            build.coverage_error = None;
            build.coverage_cancel = Arc::clone(&cancel);
            build.coverage_generation
        };
        let db = self.databases.service.db.clone();
        let handle = self.databases.service.runtime.handle().clone();
        let slot = Arc::new(Mutex::new(None::<CoverageOutcome>));
        let worker_slot = Arc::clone(&slot);
        let reference = key.reference.clone();
        let start = key.start.clone();
        let min_games = key.min_games as f64;
        let cancel_flag = Arc::clone(&cancel);
        std::thread::spawn(move || {
            let mut first_error: Option<String> = None;
            let tree_node = RepertoireNode::from_ec_tree(&tree);
            let aborted = Arc::clone(&cancel_flag);
            let mut query = |fen: &str| -> Result<Vec<Opening>, ()> {
                if aborted.load(Ordering::Relaxed) {
                    return Err(());
                }
                let db = db.clone();
                let reference = reference.clone();
                let query = exact_position_query(fen);
                let result = handle.block_on(async move {
                    db.search_position(reference, query, CancelToken::new())
                        .await
                });
                match result {
                    Ok((stats, _)) => Ok(openings_from_stats(&stats)),
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error.to_string());
                        }
                        Err(())
                    }
                }
            };
            let should_abort = || cancel_flag.load(Ordering::Relaxed);
            let result = ec_practice::compute_tree_coverage(
                &tree_node,
                color,
                min_games,
                &start,
                &should_abort,
                &mut query,
            );
            if let Ok(mut slot) = worker_slot.lock() {
                *slot = Some(CoverageOutcome {
                    result,
                    error: first_error,
                });
            }
        });
        poll_background(cx, slot, move |view, outcome, cx| {
            let build = &mut view.practice_ui.build;
            if build.coverage_generation != generation {
                return;
            }
            build.coverage_loading = false;
            match outcome.result {
                Ok(maps) => {
                    build.coverage = maps;
                    build.coverage_error = outcome.error.filter(|error| !error.is_empty());
                }
                Err(CoverageError::Aborted) => {}
            }
            let _ = cx;
        });
    }

    pub(crate) fn practice_persist_active(&mut self, cx: &mut Context<Self>) {
        let Some(dir) = self.profile_dir.clone() else {
            return;
        };
        let key = self.practice_key_for_active(cx);
        let deck = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .map(|session| session.deck.clone());
        let Some(deck) = deck else {
            return;
        };
        if let Err(error) = crate::practice_store::save_practice_deck(&dir, &key, &deck) {
            self.practice_ui.error = Some(error);
        }
    }

    pub(crate) fn practice_settings_changed(&mut self) {
        if let Some(dir) = self.profile_dir.clone()
            && let Err(error) =
                crate::practice_store::save_practice_settings(&dir, &self.practice_settings)
        {
            self.practice_ui.error = Some(error);
        }
    }

    pub(crate) fn practice_set_auto_difficulty(&mut self, value: &str, cx: &mut Context<Self>) {
        if PracticeAutoDifficulty::from_storage_value(value).is_none() {
            return;
        }
        self.practice_settings.auto_difficulty = value.to_string();
        self.practice_settings_changed();
        cx.notify();
    }

    pub(crate) fn practice_set_coverage_min_games(&mut self, value: i64, cx: &mut Context<Self>) {
        self.practice_settings.coverage_min_games = value.clamp(1, 10_000);
        self.practice_settings_changed();
        self.practice_sync_build(cx);
        cx.notify();
    }

    pub(crate) fn practice_set_tab(&mut self, tab: PracticeTab, cx: &mut Context<Self>) {
        self.practice_ui.tab = tab;
        if tab == PracticeTab::Build {
            self.practice_sync_build(cx);
        }
        cx.notify();
    }

    pub(crate) fn practice_dismiss_sync_alert(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.sync_alert = None;
        cx.notify();
    }

    pub(crate) fn practice_start(&mut self, mode: SessionMode, cx: &mut Context<Self>) {
        self.practice_ensure_for_active(cx);
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let started = target.update(cx, |doc, _| {
            let Some(session) = doc.practice.as_mut() else {
                return false;
            };
            session.start_practice(mode, &mut doc.tree, now).is_some()
        });
        if started {
            self.refresh(false, cx);
        } else {
            cx.notify();
        }
    }

    pub(crate) fn practice_stop(&mut self, cx: &mut Context<Self>) {
        let target = self.documents[self.game].clone();
        target.update(cx, |doc, _| {
            if let Some(session) = doc.practice.as_mut() {
                session.reset_to_idle();
            }
        });
        self.practice_ui.tab = PracticeTab::Train;
        self.refresh(false, cx);
    }

    pub(crate) fn practice_skip(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        let target = self.documents[self.game].clone();
        target.update(cx, |doc, _| {
            if let Some(session) = doc.practice.as_mut() {
                session.skip_card(&mut doc.tree, now);
            }
        });
        self.refresh(false, cx);
    }

    pub(crate) fn practice_rate(&mut self, grade: Grade, cx: &mut Context<Self>) {
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let changed = target.update(cx, |doc, _| {
            let Some(session) = doc.practice.as_mut() else {
                return false;
            };
            let Ok(qualified) = session.qualify_current(grade, &mut doc.tree, now) else {
                return false;
            };
            qualified
        });
        if changed {
            self.practice_persist_active(cx);
            self.refresh(false, cx);
        } else {
            cx.notify();
        }
    }

    pub(crate) fn practice_auto_advance(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        let auto = self.auto_difficulty();
        let target = self.documents[self.game].clone();
        let outcome = target.update(cx, |doc, _| {
            let Some(session) = doc.practice.as_mut() else {
                return AutoAdvanceOutcome::Ignored;
            };
            session
                .auto_advance_correct(&mut doc.tree, auto, now)
                .unwrap_or(AutoAdvanceOutcome::Ignored)
        });
        match outcome {
            AutoAdvanceOutcome::Rated(_) | AutoAdvanceOutcome::AdvancedFull => {
                self.practice_persist_active(cx);
                self.refresh(false, cx);
            }
            _ => cx.notify(),
        }
    }

    fn practice_schedule_auto_advance(&mut self, cx: &mut Context<Self>) {
        let should = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .is_some_and(|session| {
                session.state.phase == PracticePhase::Correct
                    && (session.stats.mode == SessionMode::Full
                        || self.auto_difficulty().grade().is_some())
            });
        if !should {
            return;
        }
        let target = self.documents[self.game].clone();
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor
                .timer(Duration::from_millis(ec_practice::AUTO_ADVANCE_DELAY_MS))
                .await;
            this.update(cx, |view, cx| {
                if view.documents.get(view.game) == Some(&target)
                    && target
                        .read(cx)
                        .practice
                        .as_ref()
                        .is_some_and(|session| session.state.phase == PracticePhase::Correct)
                {
                    view.practice_auto_advance(cx);
                }
            })
            .ok();
        })
        .detach();
    }

    /// Intercepts a move made while a practice card is waiting. Always returns
    /// true when the board is in the waiting phase (locked positions and
    /// incorrect moves are not applied to the tree).
    pub(crate) fn practice_board_move(&mut self, uci: &str, cx: &mut Context<Self>) -> bool {
        let (current_fen, expected_fen, waiting) = {
            let doc = self.documents[self.game].read(cx);
            let Some(session) = doc.practice.as_ref() else {
                return false;
            };
            (
                doc.tree.fen(),
                session.state.current_fen.clone(),
                session.state.phase == PracticePhase::Waiting,
            )
        };
        if !waiting {
            return false;
        }
        if expected_fen.as_deref() != Some(current_fen.as_str()) {
            return true;
        }
        let san = {
            let doc = self.documents[self.game].read(cx);
            let mut probe = doc.tree.clone();
            if probe.play(uci).is_err() {
                return true;
            }
            let current = probe.current();
            probe
                .nodes()
                .get(current)
                .map(|node| node.san.clone())
                .unwrap_or_default()
        };
        if san.is_empty() {
            return true;
        }
        let now = now_ms();
        let target = self.documents[self.game].clone();
        let outcome = target.update(cx, |doc, _| {
            let session = doc.practice.as_mut()?;
            Some(session.record_move(&mut doc.tree, &current_fen, &san, now))
        });
        match outcome {
            Some(MoveOutcome::Correct { .. }) => {
                self.play_san_sound(&san);
                self.refresh(false, cx);
                self.practice_schedule_auto_advance(cx);
            }
            Some(MoveOutcome::Incorrect { .. }) => {
                self.practice_persist_active(cx);
                self.refresh(false, cx);
            }
            _ => cx.notify(),
        }
        true
    }

    pub(crate) fn practice_reset_confirm_open(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.reset_confirm = true;
        cx.notify();
    }

    pub(crate) fn practice_reset_cancel(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.reset_confirm = false;
        cx.notify();
    }

    pub(crate) fn practice_reset(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.reset_confirm = false;
        let now = now_ms();
        let target = self.documents[self.game].clone();
        target.update(cx, |doc, _| {
            if let Some(session) = doc.practice.as_mut() {
                let color = tree_color(&doc.tree);
                let start = tree_start(&doc.tree);
                session.reset_deck(&doc.tree, color, &start, now);
            }
        });
        self.practice_persist_active(cx);
        self.refresh(false, cx);
    }

    pub(crate) fn practice_go_to_fen(&mut self, fen: &str, cx: &mut Context<Self>) {
        let path = ec_practice::find_fen(self.tree(cx), fen);
        self.navigate(
            |tree| {
                select_path(tree, &path);
            },
            cx,
        );
    }

    pub(crate) fn practice_go_back(&mut self, cx: &mut Context<Self>) {
        let fen = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .and_then(|session| session.state.current_fen.clone());
        if let Some(fen) = fen {
            self.practice_go_to_fen(&fen, cx);
        }
    }

    pub(crate) fn practice_open_positions(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.positions_open = true;
        cx.notify();
    }

    pub(crate) fn practice_open_logs(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.logs_open = true;
        cx.notify();
    }

    pub(crate) fn practice_close_modals(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.positions_open = false;
        self.practice_ui.logs_open = false;
        cx.notify();
    }

    pub(crate) fn practice_ui_key(&mut self, key: &str, cx: &mut Context<Self>) -> bool {
        if self.panel_tab != PanelTab::Practice {
            return false;
        }
        let phase = self.documents[self.game]
            .read(cx)
            .practice
            .as_ref()
            .map(|session| session.state.phase);
        match (phase, key) {
            (Some(PracticePhase::Correct), "1") => {
                self.practice_rate(Grade::Again, cx);
                true
            }
            (Some(PracticePhase::Correct), "2") => {
                self.practice_rate(Grade::Hard, cx);
                true
            }
            (Some(PracticePhase::Correct), "3") => {
                self.practice_rate(Grade::Good, cx);
                true
            }
            (Some(PracticePhase::Correct), "4") => {
                self.practice_rate(Grade::Easy, cx);
                true
            }
            (Some(PracticePhase::Incorrect), "space") => {
                self.practice_skip(cx);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn practice_panel(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let now = now_ms();
        let decor = self
            .documents
            .get(self.game)
            .map(|doc| doc.read(cx))
            .and_then(|doc| {
                doc.practice.clone().map(|session| {
                    let stats = ec_practice::get_stats(&session.deck.positions, now);
                    (doc.tree.clone(), session, stats)
                })
            });
        let mut panel = div()
            .id("practice-panel")
            .debug_selector(|| "practice-panel".into())
            .relative()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0();

        let mut tabs = div()
            .flex()
            .items_center()
            .gap(px(4.))
            .flex_none()
            .pb(px(6.))
            .border_b_1()
            .border_color(theme::border());
        for (tab, key, icon_name, debug) in [
            (
                PracticeTab::Train,
                "Train",
                "target",
                "practice-subtab-train",
            ),
            (PracticeTab::Build, "Build", "book", "practice-subtab-build"),
        ] {
            let active = self.practice_ui.tab == tab;
            tabs = tabs.child(
                div()
                    .id(debug)
                    .debug_selector(move || debug.into())
                    .role(Role::Tab)
                    .aria_label(t(key))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(6.))
                    .flex_1()
                    .h(px(34.))
                    .rounded(px(theme::RADIUS_SM))
                    .cursor_pointer()
                    .border_b_2()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border().opacity(0.0)
                    })
                    .bg(if active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(icon(
                        icon_name,
                        16.,
                        if active {
                            theme::primary_light_text()
                        } else {
                            theme::dimmed()
                        },
                    ))
                    .child(t(key))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.practice_set_tab(tab, cx);
                    })),
            );
        }
        panel = panel.child(tabs);

        if let Some(error) = self.practice_ui.error.clone() {
            panel = panel.child(
                div()
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.6))
                    .bg(theme::danger().opacity(0.12))
                    .px(px(10.))
                    .py(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(error),
            );
        }

        let body = match self.practice_ui.tab {
            PracticeTab::Train => self.practice_train_body(decor.clone(), now, cx),
            PracticeTab::Build => self.practice_build_body(decor.clone(), cx),
        };
        panel = panel.child(body);

        if self.practice_ui.reset_confirm {
            let name = self
                .documents
                .get(self.game)
                .and_then(|doc| doc.read(cx).path.clone())
                .and_then(|path| path.file_stem().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_else(|| {
                    self.documents
                        .get(self.game)
                        .map(|doc| doc.read(cx).title(cx))
                        .unwrap_or_default()
                });
            panel = panel.child(
                div()
                    .id("practice-reset-dialog")
                    .debug_selector(|| "practice-reset-dialog".into())
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(theme::dim_black())
                    .child(
                        crate::ui::dialog_card(340.)
                            .gap(px(theme::SPACE_SM))
                            .p(px(theme::SPACE_MD))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t("Reset opening data")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::text())
                                    .child(
                                        t("Are you sure you want to reset the opening data for \"{name}\"? All the learning progress will be lost.")
                                            .replace("{name}", &name),
                                    ),
                            )
                            .child(
                                crate::ui::dialog_buttons()
                                    .child(
                                        button("Cancel")
                                            .debug_selector(|| {
                                                "practice-reset-cancel".into()
                                            })
                                            .on_click(cx.listener(|view, _, _, cx| {
                                                view.practice_reset_cancel(cx);
                                            })),
                                    )
                                    .child(
                                        danger_button(
                                            "practice-reset-confirm",
                                            "Reset",
                                            "Confirm reset practice data",
                                        )
                                        .debug_selector(|| "practice-reset-confirm".into())
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.practice_reset(cx);
                                        })),
                                    ),
                            ),
                    ),
            );
        }
        if self.practice_ui.positions_open {
            panel = panel.child(self.practice_positions_modal(decor.as_ref(), now, cx));
        }
        if self.practice_ui.logs_open {
            panel = panel.child(self.practice_logs_modal(decor.as_ref(), cx));
        }
        panel
    }

    fn practice_train_body(
        &self,
        decor: Option<(Tree, PracticeSession, DeckStats)>,
        now: i64,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0();
        let Some((tree, session, stats)) = decor else {
            return body.child(
                div()
                    .p(px(theme::SPACE_SM))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("There are no positions to practice. Use the Build tab to add moves to your repertoire.")),
            );
        };
        if stats.total == 0 {
            body = body
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .p(px(theme::SPACE_SM))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(icon("info-circle", 18., theme::dimmed()))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                        .text_color(theme::text())
                                        .child(t("There are no positions to practice. Use the Build tab to add moves to your repertoire.")),
                                ),
                        )
                        .child(
                            button("Go to Build")
                                .debug_selector(|| "practice-go-build".into())
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.practice_set_tab(PracticeTab::Build, cx);
                                })),
                        ),
                );
            return body;
        }

        if let Some(sync) = self.practice_ui.sync_alert {
            let (added, removed) = match sync {
                SyncEvent::Built { count } => (count, 0),
                SyncEvent::Synced { added, removed } => (added, removed),
            };
            let mut message = Vec::new();
            if added > 0 {
                message.push(
                    t("{{number}} new positions added").replace("{{number}}", &added.to_string()),
                );
            }
            if removed > 0 {
                message.push(
                    t("{{number}} positions removed").replace("{{number}}", &removed.to_string()),
                );
            }
            body = body.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::primary().opacity(0.5))
                    .bg(theme::primary_light())
                    .child(icon("refresh", 16., theme::primary_light_text()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::text())
                            .child(format!("{}: {}", t("Deck synced"), message.join(" · "))),
                    )
                    .child(
                        icon_button("practice-sync-close", "x", "Close", false, 20.).on_click(
                            cx.listener(|view, _, _, cx| {
                                view.practice_dismiss_sync_alert(cx);
                            }),
                        ),
                    ),
            );
        }

        // Progress bar.
        let percent = stats.progress_percent();
        let mut bar = div()
            .flex()
            .flex_none()
            .items_center()
            .w_full()
            .h(px(8.))
            .rounded_full()
            .overflow_hidden()
            .bg(theme::surface_hover());
        for (count, color) in [
            (stats.practiced, theme::primary()),
            (stats.due, theme::warning()),
            (stats.unseen, theme::dimmed().opacity(0.6)),
        ] {
            if count > 0 && stats.total > 0 {
                let fraction = (count as f32 / stats.total as f32).clamp(0.0, 1.0);
                bar = bar.child(div().h_full().w(relative(fraction)).bg(color));
            }
        }
        body = body
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::text())
                            .child(t("Progress")),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(format!("{percent}%")),
                    ),
            )
            .child(bar);

        // Deck stats.
        let mut deck_stats = div().grid().grid_cols(3).gap(px(6.)).w_full();
        for (label, value, color) in [
            (t("Practiced"), stats.practiced, theme::primary_light_text()),
            (t("Due"), stats.due, theme::warning()),
            (t("Unseen"), stats.unseen, theme::dimmed()),
        ] {
            deck_stats = deck_stats.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(10.)))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::dimmed())
                            .child(label.to_uppercase()),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_LG)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(color)
                            .child(value.to_string()),
                    ),
            );
        }
        body = body.child(deck_stats);

        if session.state.phase != PracticePhase::Idle
            || session.stats.correct > 0
            || session.stats.incorrect > 0
        {
            let accuracy = session.stats.accuracy_percent();
            let answered = session.stats.answered();
            let mut session_stats = div().grid().grid_cols(3).gap(px(6.)).w_full();
            for (label, value, color) in [
                (
                    t("Correct"),
                    session.stats.correct.to_string(),
                    theme::success(),
                ),
                (
                    t("Incorrect"),
                    session.stats.incorrect.to_string(),
                    theme::danger(),
                ),
                (
                    if answered { t("Accuracy") } else { t("Streak") },
                    accuracy
                        .map(|value| format!("{value}%"))
                        .unwrap_or_else(|| session.stats.streak.to_string()),
                    if answered {
                        theme::primary_light_text()
                    } else {
                        theme::warning()
                    },
                ),
            ] {
                session_stats = session_stats.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .p(px(8.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(10.)))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(theme::dimmed())
                                .child(label.to_uppercase()),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(color)
                                .child(value),
                        ),
                );
            }
            body = body.child(session_stats);
        }

        match session.state.phase {
            PracticePhase::Idle => {
                if stats.due == 0 && stats.unseen == 0 {
                    let next = stats
                        .next_due
                        .map(format_datetime)
                        .unwrap_or_else(|| "—".to_string());
                    body = body.child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(8.))
                            .p(px(theme::SPACE_SM))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size(px(40.))
                                    .rounded_full()
                                    .bg(theme::success().opacity(0.16))
                                    .child(icon("circle-check", 22., theme::success())),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .child(t("You have practiced all positions.")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(format!("{} {next}", t("The next review is on"))),
                            ),
                    );
                } else {
                    body = body.child(self.practice_start_button(
                        "practice-start",
                        "Start Practice",
                        stats.due + stats.unseen,
                        "target",
                        SessionMode::Anki,
                        cx,
                    ));
                }
                body = body.child(self.practice_start_button(
                    "practice-start-full",
                    "Practice Full Repertoire",
                    session.deck.positions.len(),
                    "book",
                    SessionMode::Full,
                    cx,
                ));
            }
            PracticePhase::Waiting => {
                let off_position = session.state.is_off_position(&tree.fen());
                if off_position {
                    body = body.child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(8.))
                            .p(px(theme::SPACE_SM))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::dimmed())
                                    .child(t("You've navigated away from the practice position.")),
                            )
                            .child(
                                button("Go back to position")
                                    .debug_selector(|| "practice-go-back".into())
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.practice_go_back(cx);
                                    })),
                            ),
                    );
                } else {
                    body = body.child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(8.))
                            .flex_wrap()
                            .p(px(theme::SPACE_SM))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::dimmed())
                                    .child(t("Make your move on the board...")),
                            )
                            .child(
                                button("Stop")
                                    .text_color(theme::danger())
                                    .debug_selector(|| "practice-stop".into())
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.practice_stop(cx);
                                    })),
                            ),
                    );
                }
            }
            PracticePhase::Correct => {
                let grade_card = session
                    .state
                    .position_index
                    .and_then(|index| session.deck.positions.get(index))
                    .map(|position| position.card.clone());
                let intervals = grade_card
                    .as_ref()
                    .map(|grade_card| ec_practice::get_next_review_times(grade_card, now));
                let mut rating = div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .p(px(theme::SPACE_SM))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size(px(26.))
                                    .rounded_full()
                                    .bg(theme::success().opacity(0.16))
                                    .child(icon("circle-check", 16., theme::success())),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::success())
                                    .child(t("Correct!")),
                            )
                            .when(session.state.time_taken.is_some(), |row| {
                                row.child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(format!(
                                            "({:.1}s)",
                                            session.state.time_taken.unwrap_or(0) as f64 / 1000.0
                                        )),
                                )
                            }),
                    );
                if session.stats.mode == SessionMode::Anki {
                    rating = rating.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("How difficult was this?")),
                    );
                    let mut grid = div().grid().grid_cols(4).gap(px(6.)).w_full();
                    for (grade, key, hint, color) in [
                        (Grade::Again, "1", "Show again soon (1)", theme::danger()),
                        (
                            Grade::Hard,
                            "2",
                            "Took effort to recall (2)",
                            theme::warning(),
                        ),
                        (
                            Grade::Good,
                            "3",
                            "Recalled with some thought (3)",
                            theme::primary_light_text(),
                        ),
                        (Grade::Easy, "4", "Knew it instantly (4)", theme::success()),
                    ] {
                        let label_key = match grade {
                            Grade::Again => "Again",
                            Grade::Hard => "Hard",
                            Grade::Good => "Good",
                            Grade::Easy => "Easy",
                        };
                        let interval = intervals
                            .map(|times| ec_practice::format_review_interval(times.get(grade), now))
                            .unwrap_or_default();
                        grid = grid.child(
                            div()
                                .id(format!("practice-rate-{key}"))
                                .debug_selector(move || format!("practice-rate-{key}"))
                                .role(Role::Button)
                                .aria_label(format!("{} {} {}", t(label_key), t(hint), interval))
                                .tab_index(0)
                                .focus(|style| style.border_1().border_color(theme::focus_ring()))
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .gap(px(1.))
                                .py(px(5.))
                                .rounded(px(theme::RADIUS_SM))
                                .border_1()
                                .border_color(color.opacity(0.5))
                                .bg(color.opacity(0.12))
                                .cursor_pointer()
                                .hover(|style| style.bg(color.opacity(0.22)))
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .font_weight(theme::WEIGHT_SEMIBOLD)
                                        .text_color(color)
                                        .child(t(label_key)),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(10.)))
                                        .text_color(theme::dimmed())
                                        .child(interval),
                                )
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.practice_rate(grade, cx);
                                })),
                        );
                    }
                    rating = rating.child(grid).child(
                        div()
                            .text_size(px(theme::scaled_font(10.)))
                            .text_color(theme::dimmed())
                            .child(t("Press 1-4 to rate quickly")),
                    );
                }
                body = body.child(rating);
            }
            PracticePhase::Incorrect => {
                body = body.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(8.))
                        .p(px(theme::SPACE_SM))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .size(px(26.))
                                        .rounded_full()
                                        .bg(theme::danger().opacity(0.16))
                                        .child(icon("circle-x", 16., theme::danger())),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                        .font_weight(theme::WEIGHT_MEDIUM)
                                        .text_color(theme::danger())
                                        .child(t("Incorrect")),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::dimmed())
                                .child(t("The correct move was {move}").replace(
                                    "{move}",
                                    session.state.answer.as_deref().unwrap_or(""),
                                )),
                        )
                        .child(
                            button("Next")
                                .debug_selector(|| "practice-next".into())
                                .on_click(cx.listener(|view, _, _, cx| {
                                    view.practice_skip(cx);
                                })),
                        ),
                );
            }
        }

        let mut footer_actions = div().flex().items_center().gap(px(6.)).flex_wrap();
        for (id, label, debug, danger) in [
            (
                "practice-show-positions",
                "Show all positions",
                "practice-show-positions",
                false,
            ),
            (
                "practice-show-logs",
                "Show logs",
                "practice-show-logs",
                false,
            ),
            ("practice-reset", "Reset", "practice-reset", true),
        ] {
            let mut item = button_as(id, label, label)
                .debug_selector(move || debug.into())
                .h(px(26.))
                .px(px(8.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)));
            if danger {
                item = item.text_color(theme::danger());
            }
            item = match id {
                "practice-show-positions" => {
                    item.on_click(cx.listener(|view, _, _, cx| view.practice_open_positions(cx)))
                }
                "practice-show-logs" => {
                    item.on_click(cx.listener(|view, _, _, cx| view.practice_open_logs(cx)))
                }
                _ => item
                    .on_click(cx.listener(|view, _, _, cx| view.practice_reset_confirm_open(cx))),
            };
            footer_actions = footer_actions.child(item);
        }
        body = body
            .child(div().h(px(1.)).bg(theme::border()).flex_none())
            .child(footer_actions);
        body
    }

    fn practice_start_button(
        &self,
        id: &'static str,
        label: &'static str,
        count: usize,
        icon_name: &'static str,
        mode: SessionMode,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let primary = mode == SessionMode::Anki;
        let mut button = div()
            .id(id)
            .debug_selector(move || id.into())
            .role(Role::Button)
            .aria_label(t(label))
            .tab_index(0)
            .focus(|style| style.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .w_full()
            .h(px(theme::CONTROL_HEIGHT))
            .px(px(theme::SPACE_MD))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(if primary {
                theme::primary().opacity(0.5)
            } else {
                theme::border()
            })
            .bg(if primary {
                theme::primary_light()
            } else {
                theme::surface()
            })
            .text_size(px(theme::scaled_font(theme::FONT_SM)))
            .font_weight(theme::WEIGHT_MEDIUM)
            .text_color(if primary {
                theme::primary_light_text()
            } else {
                theme::text()
            })
            .cursor_pointer()
            .hover(|style| {
                style.bg(if primary {
                    theme::primary_light_hover()
                } else {
                    theme::surface_hover()
                })
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .min_w_0()
                    .child(icon(icon_name, 18., theme::text()))
                    .child(div().truncate().child(t(label))),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .px(px(6.))
                    .h(px(20.))
                    .rounded(px(theme::RADIUS_XS))
                    .bg(theme::background().opacity(0.5))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .child(count.to_string()),
            )
            .on_click(cx.listener(move |view, _, _, cx| {
                view.practice_start(mode, cx);
            }));
        button = activate_with_key(button, cx, move |view, _, cx| {
            view.practice_start(mode, cx);
        });
        button
    }

    fn practice_build_go_to(&mut self, path: Vec<usize>, cx: &mut Context<Self>) {
        self.navigate(|tree| select_path(tree, &path), cx);
    }

    fn practice_build_play_san(&mut self, san: String, cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return;
        }
        let result = self.documents[self.game].update(cx, |doc, _| {
            doc.edit(|tree| tree.play(&san))
                .map_err(|error| error.to_string())
        });
        match result {
            Ok(()) => {
                self.play_san_sound(&san);
                self.refresh(true, cx);
            }
            Err(error) => {
                self.message = error;
                cx.notify();
            }
        }
    }

    fn practice_toggle_rare(&mut self, cx: &mut Context<Self>) {
        self.practice_ui.build.show_rare = !self.practice_ui.build.show_rare;
        cx.notify();
    }

    #[allow(clippy::too_many_arguments)]
    fn practice_build_row<A>(
        &self,
        cx: &mut Context<Self>,
        index: usize,
        debug_prefix: &'static str,
        notation: String,
        half_moves: i64,
        games: f64,
        total_games: f64,
        frequency: f64,
        white: f64,
        draw: f64,
        black: f64,
        in_repertoire: bool,
        coverage: f64,
        dimmed: bool,
        show_coverage: bool,
        min_games: f64,
        action: A,
    ) -> Stateful<Div>
    where
        A: Fn(&mut Workspace, &mut Context<Workspace>) + Clone + 'static,
    {
        let _ = half_moves;
        let pct = if frequency > 0.0 {
            format!("{:.0}%", frequency * 100.0)
        } else {
            "—".to_string()
        };
        let games_text = format_games(games);
        let [w_pct, d_pct, b_pct] =
            round_keep_sum([white * 100.0, draw * 100.0, black * 100.0], 100.0);
        let tooltip_text = format!("{w_pct}% / {d_pct}% / {b_pct}%");
        let debug = format!("{debug_prefix}-{index}");
        let _ = total_games;

        let mut row = div()
            .id(("practice-build-row", index))
            .debug_selector(move || debug.clone())
            .role(Role::Button)
            .aria_label(notation.clone())
            .tab_index(0)
            .focus(|style| style.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_between()
            .flex_none()
            .px(px(8.))
            .py(px(8.))
            .border_b_1()
            .border_color(theme::border_subtle())
            .cursor_pointer()
            .opacity(if dimmed { 0.45 } else { 1.0 })
            .hover(|style| style.bg(theme::surface_hover()))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text_bright())
                            .truncate()
                            .child(notation.clone()),
                    )
                    .when(in_repertoire, |d| {
                        d.child(icon("circle-check", 12., theme::success()))
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .flex_none()
                    .child(
                        div()
                            .w(px(50.))
                            .flex()
                            .justify_center()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(pct),
                    )
                    .child(
                        div()
                            .w(px(70.))
                            .flex()
                            .justify_center()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(games_text),
                    )
                    .child(
                        div()
                            .id(("practice-result-tip", index))
                            .w(px(100.))
                            .flex()
                            .justify_center()
                            .tooltip(tooltip_owned(tooltip_text))
                            .child(result_progress_bar(w_pct, d_pct, b_pct)),
                    )
                    .when(show_coverage, |d| {
                        d.child(build_coverage_cell(
                            index,
                            coverage,
                            in_repertoire,
                            dimmed || games < min_games,
                        ))
                    }),
            );
        let on_key = action.clone();
        row = activate_with_key(row, cx, move |view, _, cx| on_key(view, cx));
        row.on_click(cx.listener(move |view, _, _, cx| action(view, cx)))
    }

    fn practice_build_body(
        &self,
        decor: Option<(Tree, PracticeSession, DeckStats)>,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0();
        let tree = decor.map(|(tree, _, _)| tree).unwrap_or_default();
        let stats = ec_practice::tree_stats(&tree);
        let start_path = tree_start(&tree);
        let color = tree_color(&tree);
        let root_half = ec_practice::root_half_moves(&tree);
        let current_index = tree.current();
        let current_path = ec_practice::node_path(&tree, current_index);
        let current_half = ec_practice::half_moves_at(root_half, &current_path);
        let current_node = tree.nodes().get(current_index).cloned();
        let current_children: Vec<(String, i64)> = current_node
            .as_ref()
            .map(|node| {
                node.children
                    .iter()
                    .enumerate()
                    .map(|(index, &child)| {
                        let child_node = &tree.nodes()[child];
                        let mut path = current_path.clone();
                        path.push(index);
                        (
                            child_node.san.clone(),
                            ec_practice::half_moves_at(root_half, &path),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let has_responses = !current_children.is_empty();
        let is_user_turn = current_half.rem_euclid(2) == color.parity();
        let has_start = !start_path.is_empty();
        let is_before_start = ec_practice::is_before_start(&current_path, &start_path);
        let is_empty_tree = tree
            .nodes()
            .first()
            .is_some_and(|root| root.children.is_empty());
        let min_games = self.practice_settings.coverage_min_games as f64;

        // Reference database check (React `RepertoireInfo`).
        if self.databases.reference.is_none() {
            body = body.child(tree_stats_bar(stats));
            body = body.child(
                div()
                    .id("practice-build-no-ref-db")
                    .debug_selector(|| "practice-build-no-ref-db".into())
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(icon("info-circle", 16., theme::dimmed()))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(t("Select a reference database to use the Build view.")),
                    ),
            );
            body = body.child(self.practice_build_settings_card(cx));
            return body;
        }

        if is_before_start {
            body = body.child(
                build_paper()
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("This position is before your Start position")),
                    )
                    .child(
                        light_icon_button(
                            "practice-go-start",
                            "Go to Start position",
                            "player-play",
                        )
                        .debug_selector(|| "practice-go-start".into())
                        .on_click(cx.listener({
                            let start_path = start_path.clone();
                            move |view, _, _, cx| {
                                view.practice_build_go_to(start_path.clone(), cx);
                            }
                        })),
                    ),
            );
        }

        if !has_start && !is_empty_tree {
            body = body.child(
                build_paper()
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t(
                                "Play some moves and mark as Start when you reach the starting position of the desired opening.",
                            )),
                    )
                    .child(
                        light_icon_button("practice-set-start", "Set as Start", "flag")
                            .debug_selector(|| "practice-set-start".into())
                            .on_click(cx.listener({
                                let current_path = current_path.clone();
                                move |view, _, _, cx| {
                                    let path = current_path.clone();
                                    view.navigate(|tree| set_start(tree, &path), cx);
                                }
                            })),
                    ),
            );
        }

        if is_empty_tree && current_path.is_empty() {
            let presets = if color == Color::White {
                WHITE_PRESETS
            } else {
                BLACK_PRESETS
            };
            let mut preset_list = div().flex().flex_col().gap(px(4.));
            for (preset_index, (name, moves)) in presets.iter().enumerate() {
                let moves = *moves;
                let debug = format!("practice-preset-{preset_index}");
                let preset_id = *name;
                preset_list = preset_list.child(
                    div()
                        .id(("practice-preset", preset_index))
                        .debug_selector(move || debug.clone())
                        .role(Role::Button)
                        .aria_label(t(name))
                        .tab_index(0)
                        .focus(|style| style.border_1().border_color(theme::focus_ring()))
                        .flex()
                        .items_center()
                        .justify_start()
                        .h(px(30.))
                        .px(px(10.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::text_bright())
                        .cursor_pointer()
                        .hover(|style| style.bg(theme::surface_hover()))
                        .child(t(preset_id))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            let start = preset_start_path(moves);
                            view.navigate(
                                |tree| {
                                    make_moves(tree, moves);
                                    set_start(tree, &start);
                                },
                                cx,
                            );
                        })),
                );
            }
            body = body.child(
                build_paper()
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(theme::text_bright())
                            .child(t("Quick start")),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t(
                                "Choose one of these presets to begin, or start making moves on the board.",
                            )),
                    )
                    .child(preset_list),
            );
        }

        let build = &self.practice_ui.build;
        let raw_openings = build.openings.clone();
        let coverage = build.coverage.clone();
        let coverage_loading = build.coverage_loading;
        let openings_loading = build.openings_loading;
        let openings_error = build.openings_error.clone();
        let coverage_error = build.coverage_error.clone();
        let show_rare = build.show_rare;
        let extension_available = self.databases.service.db.extension_path().is_some();

        if !extension_available {
            body = body.child(
                div()
                    .id("practice-build-no-extension")
                    .debug_selector(|| "practice-build-no-extension".into())
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::warning().opacity(0.6))
                    .bg(theme::warning().opacity(0.12))
                    .child(icon("alert-triangle", 16., theme::warning()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::text())
                            .child(t(
                                "Position search needs the AIX extension, which is not available on this platform.",
                            )),
                    ),
            );
        }
        if let Some(error) = openings_error.or(coverage_error) {
            body = body.child(
                div()
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.6))
                    .bg(theme::danger().opacity(0.12))
                    .px(px(10.))
                    .py(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(error),
            );
        }

        if openings_loading {
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .py(px(24.))
                    .child(icon("loader", 18., theme::dimmed()))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(t("Loading position data...")),
                    ),
            );
            body = body.child(self.practice_build_settings_card(cx));
            return body;
        }

        let children_sans: Vec<Option<String>> = current_children
            .iter()
            .map(|(san, _)| (!san.is_empty()).then(|| san.clone()))
            .collect();
        let children_info: Vec<ec_practice::ChildNodeInfo> = current_children
            .iter()
            .map(|(san, half_moves)| ec_practice::ChildNodeInfo {
                san: (!san.is_empty()).then(|| san.clone()),
                half_moves: *half_moves,
            })
            .collect();
        let position_moves = ec_practice::build_position_moves(
            &raw_openings,
            &children_sans,
            &current_path,
            &coverage.coverage_map,
        );
        let responses = ec_practice::build_responses(
            &children_info,
            &position_moves,
            &current_path,
            &coverage.coverage_map,
            is_user_turn,
            has_responses,
        );
        let (relevant_moves, rare_moves) =
            ec_practice::split_relevant_rare(&position_moves, min_games, is_user_turn);
        let next_gap = ec_practice::find_next_gap(
            &tree,
            &current_path,
            color,
            &coverage.coverage_map,
            &coverage.games_map,
            min_games,
        );
        let biggest_gap = ec_practice::find_biggest_gap(
            &tree,
            color,
            &coverage.coverage_map,
            &coverage.games_map,
            &coverage.missing_games_map,
            min_games,
            &start_path,
        );
        let next_gap_label = ec_practice::gap_label(&tree, next_gap.as_deref());
        let biggest_gap_label = ec_practice::gap_label(&tree, biggest_gap.as_deref());
        let row_half_moves = current_half + 1;
        let has_position_moves = !position_moves.is_empty();
        let has_relevant_moves = !relevant_moves.is_empty();
        let title = if is_user_turn {
            t("Your response")
        } else {
            t("Opponent's moves")
        };

        let mut moves_view = div().flex().flex_col().gap(px(12.)).flex_none().min_w_0();

        if position_moves.is_empty() && !has_responses {
            moves_view = moves_view.child(
                div()
                    .id("practice-no-moves")
                    .debug_selector(|| "practice-no-moves".into())
                    .flex()
                    .justify_center()
                    .py(px(20.))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(t(
                                "No moves found in the reference database for this position.",
                            )),
                    ),
            );
        } else {
            let mut header = div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .mb(px(4.))
                .px(px(8.));
            header = header
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .font_weight(theme::WEIGHT_SEMIBOLD)
                        .text_color(theme::text_bright())
                        .child(title),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .flex_none()
                        .child(header_cell("%", 50.))
                        .child(header_cell(t("Games"), 70.))
                        .child(header_cell(t("Results"), 100.))
                        .when(has_responses, |d| {
                            d.child(
                                div()
                                    .w(px(100.))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .gap(px(4.))
                                    .child(header_cell(t("Your coverage"), 0.))
                                    .when(coverage_loading, |d| {
                                        d.child(icon("loader", 10., theme::dimmed()))
                                    }),
                            )
                        }),
                );
            let mut rows = div().flex().flex_col().min_w_0();
            let mut row_index = 0usize;
            if is_user_turn {
                if has_responses {
                    for response in responses {
                        let action_path = response.child_path.clone();
                        rows = rows.child(self.practice_build_row(
                            cx,
                            row_index,
                            "practice-response",
                            ec_practice::format_move_notation(response.half_moves, &response.san),
                            response.half_moves,
                            response.db_games,
                            0.0,
                            response.db_frequency,
                            response.white,
                            response.draw,
                            response.black,
                            true,
                            response.coverage,
                            false,
                            true,
                            min_games,
                            move |view, cx| view.practice_build_go_to(action_path.clone(), cx),
                        ));
                        row_index += 1;
                    }
                } else {
                    for pm in &position_moves {
                        let action = build_move_action(&current_path, pm);
                        let notation = ec_practice::format_move_notation(row_half_moves, &pm.san);
                        rows = rows.child(self.practice_build_row(
                            cx,
                            row_index,
                            "practice-move",
                            notation,
                            row_half_moves,
                            pm.games,
                            pm.total_games,
                            pm.frequency,
                            pm.white,
                            pm.draw,
                            pm.black,
                            pm.in_repertoire,
                            pm.coverage,
                            false,
                            false,
                            min_games,
                            move |view, cx| view.practice_apply_build_action(action.clone(), cx),
                        ));
                        row_index += 1;
                    }
                }
            } else {
                for pm in &relevant_moves {
                    let action = build_move_action(&current_path, pm);
                    let notation = ec_practice::format_move_notation(row_half_moves, &pm.san);
                    rows = rows.child(self.practice_build_row(
                        cx,
                        row_index,
                        "practice-move",
                        notation,
                        row_half_moves,
                        pm.games,
                        pm.total_games,
                        pm.frequency,
                        pm.white,
                        pm.draw,
                        pm.black,
                        pm.in_repertoire,
                        pm.coverage,
                        false,
                        true,
                        min_games,
                        move |view, cx| view.practice_apply_build_action(action.clone(), cx),
                    ));
                    row_index += 1;
                }
                if !rare_moves.is_empty() && has_relevant_moves {
                    let debug = "practice-rare-toggle".to_string();
                    rows = rows.child(
                        div()
                            .id("practice-rare-toggle")
                            .debug_selector(move || debug.clone())
                            .role(Role::Button)
                            .aria_label(t("Rare moves"))
                            .tab_index(0)
                            .focus(|style| style.border_1().border_color(theme::focus_ring()))
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(8.))
                            .w_full()
                            .px(px(8.))
                            .py(px(6.))
                            .cursor_pointer()
                            .hover(|style| style.bg(theme::surface_hover()))
                            .child(div().flex_1().h(px(1.)).bg(theme::border_subtle()))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.))
                                    .child(icon(
                                        if show_rare {
                                            "chevron-down"
                                        } else {
                                            "chevron-right"
                                        },
                                        12.,
                                        theme::dimmed(),
                                    ))
                                    .child(
                                        div()
                                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                            .text_color(theme::dimmed())
                                            .child(t("Rare moves")),
                                    ),
                            )
                            .child(div().flex_1().h(px(1.)).bg(theme::border_subtle()))
                            .on_click(cx.listener(|view, _, _, cx| view.practice_toggle_rare(cx))),
                    );
                }
                if show_rare || !has_relevant_moves {
                    for pm in &rare_moves {
                        let action = build_move_action(&current_path, pm);
                        let notation = ec_practice::format_move_notation(row_half_moves, &pm.san);
                        rows = rows.child(self.practice_build_row(
                            cx,
                            row_index,
                            "practice-move",
                            notation,
                            row_half_moves,
                            pm.games,
                            pm.total_games,
                            pm.frequency,
                            pm.white,
                            pm.draw,
                            pm.black,
                            pm.in_repertoire,
                            pm.coverage,
                            true,
                            true,
                            min_games,
                            move |view, cx| view.practice_apply_build_action(action.clone(), cx),
                        ));
                        row_index += 1;
                    }
                }
            }
            moves_view = moves_view.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(0.))
                    .child(header)
                    .child(rows),
            );
        }

        // Gap panel.
        let show_success = next_gap.is_none()
            && biggest_gap.is_none()
            && (if is_user_turn {
                has_responses
            } else {
                has_position_moves
            });
        if coverage_loading {
            moves_view = moves_view
                .child(div().h(px(1.)).w_full().bg(theme::border_subtle()))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .gap(px(8.))
                        .py(px(12.))
                        .child(icon("loader", 12., theme::dimmed()))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Loading position data...")),
                        ),
                );
        } else {
            if let Some(next_gap) = &next_gap {
                let path = next_gap.clone();
                moves_view = moves_view.child(
                    gap_button(
                        "practice-next-gap",
                        t("Go to your next gap"),
                        next_gap_label,
                    )
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.practice_build_go_to(path.clone(), cx);
                    })),
                );
            }
            if let Some(biggest_gap) = &biggest_gap {
                let path = biggest_gap.clone();
                moves_view = moves_view.child(
                    gap_button(
                        "practice-biggest-gap",
                        t("Go to your biggest gap"),
                        biggest_gap_label,
                    )
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.practice_build_go_to(path.clone(), cx);
                    })),
                );
            }
            if show_success {
                moves_view = moves_view
                    .child(div().h(px(1.)).w_full().bg(theme::border_subtle()))
                    .child(
                        div()
                            .id("practice-no-gaps")
                            .debug_selector(|| "practice-no-gaps".into())
                            .m(px(8.))
                            .p(px(8.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(8.))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .child(icon("circle-check", 14., theme::success()))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::success())
                                    .child(t("No gaps found — your repertoire is complete!")),
                            ),
                    );
            }
        }
        body = body.child(moves_view);
        body = body.child(
            div()
                .h(px(1.))
                .w_full()
                .bg(theme::border_subtle())
                .mb(px(8.)),
        );
        body = body.child(tree_stats_bar(stats));
        body = body.child(self.practice_build_settings_card(cx));
        body
    }

    fn practice_apply_build_action(&mut self, action: BuildMoveAction, cx: &mut Context<Self>) {
        match action {
            BuildMoveAction::GoTo(path) => self.practice_build_go_to(path, cx),
            BuildMoveAction::Play(san) => self.practice_build_play_san(san, cx),
        }
    }

    fn practice_build_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let mut auto_row = div().flex().items_center().gap(px(4.)).flex_wrap();
        for (value, label, key) in [
            ("none", "None", "practice-auto-diff-none"),
            ("1", "Again", "practice-auto-diff-1"),
            ("2", "Hard", "practice-auto-diff-2"),
            ("3", "Good", "practice-auto-diff-3"),
            ("4", "Easy", "practice-auto-diff-4"),
        ] {
            let active = self.practice_settings.auto_difficulty == value;
            auto_row = auto_row.child(
                div()
                    .id(key)
                    .debug_selector(move || key.into())
                    .role(Role::RadioButton)
                    .aria_label(t(label))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(26.))
                    .px(px(8.))
                    .rounded(px(theme::RADIUS_XS))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if active {
                        theme::primary()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::text()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(t(label))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.practice_set_auto_difficulty(value, cx);
                    })),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .font_weight(theme::WEIGHT_SEMIBOLD)
                    .text_color(theme::dimmed())
                    .child(t("Practice settings")),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(10.)))
                            .text_color(theme::dimmed())
                            .child(t("Auto-select Difficulty")),
                    )
                    .child(auto_row),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::text())
                                    .child(t("Repertoire Depth")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(10.)))
                                    .text_color(theme::dimmed())
                                    .child(t(
                                        "Minimum number of games for a move to be considered relevant",
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .flex_none()
                            .child(
                                button("-")
                                    .debug_selector(|| "practice-min-games-minus".into())
                                    .w(px(26.))
                                    .h(px(26.))
                                    .px(px(0.))
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        let next =
                                            view.practice_settings.coverage_min_games - 5;
                                        view.practice_set_coverage_min_games(next, cx);
                                    })),
                            )
                            .child(
                                div()
                                    .debug_selector(|| "practice-min-games-value".into())
                                    .w(px(36.))
                                    .text_center()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::text_bright())
                                    .child(self.practice_settings.coverage_min_games.to_string()),
                            )
                            .child(
                                button("+")
                                    .debug_selector(|| "practice-min-games-plus".into())
                                    .w(px(26.))
                                    .h(px(26.))
                                    .px(px(0.))
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        let next =
                                            view.practice_settings.coverage_min_games + 5;
                                        view.practice_set_coverage_min_games(next, cx);
                                    })),
                            ),
                    ),
            )
    }

    fn practice_positions_modal(
        &self,
        decor: Option<&(Tree, PracticeSession, DeckStats)>,
        now: i64,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let rows = decor.map(|(tree, session, _)| {
            session
                .deck
                .positions
                .iter()
                .map(|position| {
                    let path = ec_practice::find_fen(tree, &position.fen);
                    let node = tree.nodes().get(node_index_at_path(tree, &path));
                    (
                        position.clone(),
                        node.map(|node| node.san.clone()).unwrap_or_default(),
                    )
                })
                .collect::<Vec<_>>()
        });
        let mut list = div()
            .id("practice-positions-list")
            .flex()
            .flex_col()
            .gap(px(4.))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        match rows {
            Some(rows) if !rows.is_empty() => {
                for (index, (position, _)) in rows.into_iter().enumerate() {
                    let due = position.card.due;
                    let (status, color) = if position.card.reps == 0 {
                        (t("Unseen"), theme::dimmed())
                    } else if due <= now {
                        (t("Due"), theme::warning())
                    } else {
                        (t("Practiced"), theme::primary_light_text())
                    };
                    let fen = position.fen.clone();
                    let debug_fen = fen.clone();
                    list = list.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .p(px(8.))
                            .rounded(px(theme::RADIUS_SM))
                            .border_1()
                            .border_color(theme::border())
                            .bg(theme::surface())
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.))
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                            .font_weight(theme::WEIGHT_MEDIUM)
                                            .child(format!("1. {}", position.answer)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(theme::scaled_font(10.)))
                                            .text_color(theme::dimmed())
                                            .child(format!(
                                                "{} · {}",
                                                t("Due"),
                                                format_datetime(due)
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .px(px(6.))
                                    .py(px(2.))
                                    .rounded(px(theme::RADIUS_XS))
                                    .bg(color.opacity(0.16))
                                    .text_size(px(theme::scaled_font(10.)))
                                    .text_color(color)
                                    .child(status),
                            )
                            .child(
                                icon_button(
                                    ("practice-jump-position", index),
                                    "arrow-right",
                                    "Go to position",
                                    false,
                                    26.,
                                )
                                .debug_selector(move || format!("practice-position-{debug_fen}"))
                                .on_click(cx.listener(
                                    move |view, _, _, cx| {
                                        view.practice_close_modals(cx);
                                        view.practice_go_to_fen(&fen, cx);
                                    },
                                )),
                            ),
                    );
                }
            }
            _ => {
                list = list.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::dimmed())
                        .child(t("You haven't added any positions to practice yet.")),
                );
            }
        }
        self.practice_modal_shell(
            "practice-positions-modal",
            "Practice Positions",
            list.into_any_element(),
            cx,
        )
    }

    fn practice_logs_modal(
        &self,
        decor: Option<&(Tree, PracticeSession, DeckStats)>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let logs = decor
            .map(|(_, session, _)| session.deck.logs.clone())
            .unwrap_or_default();
        let mut list = div()
            .id("practice-logs-list")
            .flex()
            .flex_col()
            .gap(px(4.))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll();
        if logs.is_empty() {
            list = list.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("No logs yet")),
            );
        }
        for (index, log) in logs.into_iter().enumerate() {
            let (label, color) = match log.rating {
                ec_puzzles::Rating::Again => (t("Again"), theme::danger()),
                ec_puzzles::Rating::Hard => (t("Hard"), theme::warning()),
                ec_puzzles::Rating::Good => (t("Good"), theme::primary_light_text()),
                _ => (t("Easy"), theme::success()),
            };
            let fen = log.fen.clone();
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(10.)))
                                    .text_color(theme::dimmed())
                                    .child(log.fen.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(10.)))
                                    .text_color(theme::dimmed())
                                    .child(format!(
                                        "{} {}",
                                        t("Date"),
                                        format_datetime(log.review)
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .px(px(6.))
                            .py(px(2.))
                            .rounded(px(theme::RADIUS_XS))
                            .bg(color.opacity(0.16))
                            .text_size(px(theme::scaled_font(10.)))
                            .text_color(color)
                            .child(label),
                    )
                    .child(
                        icon_button(
                            ("practice-jump-log", index),
                            "arrow-right",
                            "Go to position",
                            false,
                            26.,
                        )
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.practice_close_modals(cx);
                            view.practice_go_to_fen(&fen, cx);
                        })),
                    ),
            );
        }
        self.practice_modal_shell(
            "practice-logs-modal",
            "Practice Logs",
            list.into_any_element(),
            cx,
        )
    }

    fn practice_modal_shell(
        &self,
        id: &'static str,
        title: &'static str,
        body: impl gpui::IntoElement,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .debug_selector(move || id.into())
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme::dim_black())
            .child(
                crate::ui::dialog_card(420.)
                    .max_h(px(460.))
                    .gap(px(8.))
                    .p(px(theme::SPACE_MD))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_MD)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t(title)),
                            )
                            .child(
                                icon_button(
                                    format!("practice-modal-close-{id}"),
                                    "x",
                                    "Close",
                                    false,
                                    26.,
                                )
                                .on_click(cx.listener(
                                    |view, _, _, cx| {
                                        view.practice_close_modals(cx);
                                    },
                                )),
                            ),
                    )
                    .child(body),
            )
    }
}

pub(crate) fn format_datetime(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}",
        day_secs / 3600,
        (day_secs % 3600) / 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[derive(Clone)]
enum BuildMoveAction {
    GoTo(Vec<usize>),
    Play(String),
}

fn build_move_action(position: &[usize], mv: &PositionMove) -> BuildMoveAction {
    if mv.child_index >= 0 {
        let mut path = position.to_vec();
        path.push(mv.child_index as usize);
        BuildMoveAction::GoTo(path)
    } else {
        BuildMoveAction::Play(mv.san.clone())
    }
}

fn build_paper() -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(8.))
        .p(px(8.))
        .my(px(4.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
}

fn light_icon_button(
    id: &'static str,
    label: &'static str,
    icon_name: &'static str,
) -> Stateful<Div> {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(t(label))
        .tab_index(0)
        .focus(|style| style.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .w_full()
        .h(px(30.))
        .px(px(10.))
        .rounded(px(theme::RADIUS_SM))
        .bg(theme::primary_light())
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .font_weight(theme::WEIGHT_MEDIUM)
        .text_color(theme::primary_light_text())
        .cursor_pointer()
        .hover(|style| style.bg(theme::primary_light_hover()))
        .child(icon(icon_name, 16., theme::primary_light_text()))
        .child(t(label))
}

fn header_cell(label: &str, width: f32) -> Div {
    let mut cell = div()
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(theme::dimmed())
        .child(label.to_string());
    if width > 0.0 {
        cell = cell.w(px(width)).flex().justify_center();
    }
    cell
}

fn tree_stats_bar(stats: ec_practice::TreeStats) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(12.))
        .flex_wrap()
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(format!("{}: {}", t("Variations"), stats.leafs)),
        )
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(format!("{}: {}", t("Max Depth"), stats.depth)),
        )
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(format!("{}: {}", t("Total moves"), stats.total)),
        )
}

fn coverage_bar_color(coverage: f64) -> gpui::Rgba {
    match ec_practice::get_coverage_color(coverage) {
        "red" => gpui::rgb(theme::RED_4),
        "yellow" => gpui::rgb(theme::YELLOW_4),
        "green" => gpui::rgb(theme::GREEN_4),
        _ => theme::placeholder(),
    }
}

fn result_progress_bar(white: i64, draw: i64, black: i64) -> Div {
    let white_color = gpui::rgb(theme::WHITE);
    let draw_color = gpui::rgb(theme::DARK_2);
    let black_color = gpui::rgb(theme::DARK_8);
    let label_dark = gpui::rgb(0x000000);
    let label_light = gpui::rgb(theme::WHITE);
    let segment = |value: i64, background: gpui::Rgba, label_color: gpui::Rgba| {
        div()
            .h_full()
            .w(px(value as f32))
            .bg(background)
            .flex()
            .items_center()
            .justify_center()
            .when(value > 20, |element| {
                element.child(
                    div()
                        .text_size(px(theme::scaled_font(10.)))
                        .text_color(label_color)
                        .child(value.to_string()),
                )
            })
    };
    div()
        .w(px(100.))
        .h(px(12.))
        .rounded(px(theme::RADIUS_SM))
        .overflow_hidden()
        .flex()
        .border_1()
        .border_color(theme::border_subtle())
        .bg(theme::surface_deep())
        .child(segment(white, white_color, label_dark))
        .child(segment(draw, draw_color, label_light))
        .child(segment(black, black_color, label_light))
}

fn build_coverage_cell(
    index: usize,
    coverage: f64,
    in_repertoire: bool,
    unavailable: bool,
) -> Stateful<Div> {
    let mut cell = div()
        .id(("practice-coverage", index))
        .w(px(100.))
        .flex()
        .items_center()
        .justify_center();
    if unavailable {
        cell = cell
            .tooltip(tooltip_owned(
                t("Too few games to require preparation").to_string(),
            ))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("N/A")),
            );
    } else {
        let fraction = if in_repertoire {
            (coverage * 100.0).clamp(3.0, 100.0) / 100.0
        } else {
            0.0
        };
        let color = coverage_bar_color(coverage);
        cell = cell.child(
            div()
                .w_full()
                .h(px(8.))
                .rounded_full()
                .bg(theme::switch_off())
                .overflow_hidden()
                .when(in_repertoire && fraction > 0.0, |bar| {
                    bar.child(
                        div()
                            .h_full()
                            .w(relative(fraction as f32))
                            .rounded_full()
                            .bg(color),
                    )
                }),
        );
    }
    cell
}

fn gap_button(id: &'static str, label: &'static str, detail: Option<String>) -> Stateful<Div> {
    div()
        .id(id)
        .debug_selector(move || id.into())
        .role(Role::Button)
        .aria_label(t(label))
        .tab_index(0)
        .focus(|style| style.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.))
        .w_full()
        .px(px(8.))
        .py(px(10.))
        .border_b_1()
        .border_color(theme::border_subtle())
        .cursor_pointer()
        .hover(|style| style.bg(theme::surface_hover()))
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::text_bright())
                .child(t(label)),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .flex_none()
                .when(detail.is_some(), |d| {
                    d.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(detail.unwrap_or_default()),
                    )
                })
                .child(icon("chevron-right", 16., theme::dimmed())),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use crate::files::{self, FileType};
    use gpui::{Entity, TestAppContext, VisualTestContext};
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    type SoundCapture = Option<Arc<Mutex<Vec<ec_sound::PlayRequest>>>>;

    fn open_practice<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
        with_sound: bool,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext, SoundCapture) {
        cx.update(crate::bind_keys);
        let profile_dir = profile.to_path_buf();
        let sound = with_sound.then(crate::sound::recording_player);
        let player = sound.as_ref().map(|(player, _, _)| player.clone());
        let played = sound.as_ref().map(|(_, played, _)| played.clone());
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            // A checkout prepared for the Tauri app has the extension in its
            // root, so don't depend on whether it is found.
            view.databases.service =
                std::sync::Arc::new(crate::pages::databases::DatabaseService::without_extension());
            if let Some(player) = player {
                view.set_sound(player);
            }
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        (workspace, cx, played)
    }

    fn create_repertoire(docs: &Path, name: &str, pgn: &str) -> std::path::PathBuf {
        files::create_file(docs, name, FileType::Repertoire, Some(pgn)).unwrap()
    }

    fn open_repertoire(workspace: &Entity<Workspace>, cx: &mut VisualTestContext, pgn: &Path) {
        workspace.update(cx, |view, cx| {
            view.load_game(Some(pgn.to_path_buf()), 0, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("panel-tab-practice").is_some());
        let bounds = cx.debug_bounds("panel-tab-practice").unwrap().center();
        cx.simulate_click(bounds, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-panel").is_some());
    }

    #[gpui::test]
    fn deck_builds_grades_and_persists_across_correct_and_incorrect(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let pgn = create_repertoire(
            docs.path(),
            "repertoire",
            "[Event \"Repertoire\"]\n\n1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *",
        );
        let (workspace, cx, played) = open_practice(cx, profile.path(), true);
        open_repertoire(&workspace, cx, &pgn);

        let key = ec_practice::deck_storage_key(&pgn.to_string_lossy(), 0);
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().expect("practice session");
            let answers: Vec<&str> = session
                .deck
                .positions
                .iter()
                .map(|position| position.answer.as_str())
                .collect();
            assert_eq!(answers, ["Nf3", "Bb5"]);
        });
        let stored = crate::practice_store::read_practice_decks(profile.path()).unwrap();
        assert_eq!(stored.get(&key).unwrap().positions.len(), 2);

        // Start due practice: the first card is the position after 1.e4 e5.
        let start = cx.debug_bounds("practice-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Waiting);
            assert_eq!(
                session.state.current_fen.as_deref(),
                Some(session.deck.positions[0].fen.as_str())
            );
            assert_eq!(doc.tree.current(), 2);
        });

        // Correct move: phase Correct, move sound plays, card waits for rating.
        workspace.update(cx, |view, cx| view.play("g1f3", cx));
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Correct);
            assert_eq!(session.deck.positions[0].card.reps, 0);
            assert_eq!(doc.tree.current(), 3);
        });
        assert_eq!(played.as_ref().unwrap().lock().unwrap().len(), 1);
        assert_eq!(
            played.as_ref().unwrap().lock().unwrap()[0].kind,
            ec_sound::SoundKind::Move
        );

        // Manual quality rating schedules the card, advances and persists.
        let rate = cx.debug_bounds("practice-rate-3").unwrap().center();
        cx.simulate_click(rate, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Waiting);
            assert_eq!(session.deck.positions[0].card.reps, 1);
            assert_eq!(session.deck.logs.len(), 1);
            assert_eq!(
                session.state.current_fen.as_deref(),
                Some(session.deck.positions[1].fen.as_str())
            );
            assert_eq!(doc.tree.current(), 4);
        });
        let stored = crate::practice_store::read_practice_decks(profile.path()).unwrap();
        let persisted = stored.get(&key).unwrap();
        assert_eq!(persisted.positions[0].card.reps, 1);
        assert_eq!(persisted.logs.len(), 1);

        // Incorrect move on the second card (2.Nf3 Nc6, answer Bb5): not
        // added to the tree, rescheduled Again and persisted.
        workspace.update(cx, |view, cx| view.play("d2d4", cx));
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.state.phase, PracticePhase::Incorrect);
            assert_eq!(session.state.answer.as_deref(), Some("Bb5"));
            assert!(session.state.time_taken.is_some());
            assert_eq!(session.stats.correct, 1);
            assert_eq!(session.stats.incorrect, 1);
            assert_eq!(session.stats.streak, 0);
            assert_eq!(doc.tree.current(), 4);
            assert!(session.deck.positions[1].card.reps >= 1);
            assert_eq!(session.deck.logs.len(), 2);
        });
        assert_eq!(played.as_ref().unwrap().lock().unwrap().len(), 1);
        let raw_store: serde_json::Value = serde_json::from_slice(
            &std::fs::read(profile.path().join("practice/decks.json")).unwrap(),
        )
        .unwrap();
        let raw = raw_store["decks"][&key].as_str().unwrap();
        let persisted = PracticeData::from_storage_json(raw).unwrap();
        assert_eq!(persisted.logs.len(), 2);
        assert_eq!(persisted.positions[1].answer, "Bb5");
        assert_eq!(persisted.positions[1].card.reps, 1);
        // Reset confirmation works and is persisted.
        workspace.update(cx, |view, cx| view.practice_reset_confirm_open(cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-reset-dialog").is_some());
        let confirm = cx.debug_bounds("practice-reset-confirm").unwrap().center();
        cx.simulate_click(confirm, Default::default());
        cx.run_until_parked();
        let stored = crate::practice_store::read_practice_decks(profile.path()).unwrap();
        let reset_deck = stored.get(&key).unwrap();
        assert!(reset_deck.logs.is_empty());
        assert!(
            reset_deck
                .positions
                .iter()
                .all(|position| position.card.reps == 0)
        );
    }

    #[gpui::test]
    fn existing_practice_deck_and_settings_load(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let pgn = create_repertoire(
            docs.path(),
            "imported",
            "[Event \"Imported\"]\n\n1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *",
        );
        let tree = Tree::parse("1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 *").unwrap();
        let now = now_ms() - 60_000;
        let mut deck = ec_practice::build_deck(&tree, Color::White, &[], now);
        assert_eq!(deck.positions.len(), 2);
        ec_practice::update_card_performance(&mut deck, 0, Grade::Good, now).unwrap();
        let key = ec_practice::deck_storage_key(&pgn.to_string_lossy(), 0);
        // Same writer format as existing preview practice/decks.json.
        crate::practice_store::save_practice_deck(profile.path(), &key, &deck).unwrap();
        crate::practice_store::save_practice_settings(
            profile.path(),
            &crate::practice_store::PracticeSettingsStore {
                coverage_min_games: 25,
                auto_difficulty: "2".to_string(),
            },
        )
        .unwrap();

        let (workspace, cx, _) = open_practice(cx, profile.path(), false);
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.practice_settings.coverage_min_games, 25);
            assert_eq!(view.practice_settings.auto_difficulty, "2");
            assert_eq!(view.auto_difficulty(), PracticeAutoDifficulty::Hard);
        });
        open_repertoire(&workspace, cx, &pgn);
        workspace.read_with(cx, |view, app| {
            let doc = view.documents[view.game].read(app);
            let session = doc.practice.as_ref().unwrap();
            assert_eq!(session.deck, deck);
            assert_eq!(session.deck.logs.len(), 1);
            assert_eq!(session.deck.positions[0].card.reps, 1);
            assert_eq!(session.deck.positions[1].answer, "Bb5");
        });
    }

    #[test]
    fn datetime_formatting_is_utc_calendar_time() {
        assert_eq!(format_datetime(0), "1970-01-01 00:00");
        assert_eq!(format_datetime(1_767_225_600_000), "2026-01-01 00:00");
    }

    fn click_debug(cx: &mut VisualTestContext, id: &'static str) {
        let bounds = cx
            .debug_bounds(id)
            .unwrap_or_else(|| panic!("missing bounds for {id}"))
            .center();
        cx.simulate_click(bounds, Default::default());
        cx.run_until_parked();
    }

    #[gpui::test]
    fn build_view_presets_mark_start_and_before_start_paper(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let preset_pgn = create_repertoire(
            docs.path(),
            "build-presets",
            "[Event \"Repertoire\"]\n\n*\n",
        );
        let (workspace, cx, _) = open_practice(cx, profile.path(), false);
        open_repertoire(&workspace, cx, &preset_pgn);
        click_debug(cx, "practice-subtab-build");
        assert!(cx.debug_bounds("practice-panel").is_some());
        assert!(cx.debug_bounds("practice-build-no-ref-db").is_some());
        assert!(cx.debug_bounds("practice-preset-0").is_none());
        // With a reference database selected the empty tree shows presets and
        // no Mark-as-Start (the AIX extension is unavailable in tests).
        workspace.update(cx, |view, cx| {
            view.databases.reference = Some(std::path::PathBuf::from("/missing/reference.duckdb"));
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-build-no-extension").is_some());
        assert!(cx.debug_bounds("practice-set-start").is_none());
        assert!(cx.debug_bounds("practice-go-start").is_none());
        assert!(cx.debug_bounds("practice-preset-0").is_some());
        assert!(cx.debug_bounds("practice-preset-1").is_some());
        assert!(cx.debug_bounds("practice-preset-2").is_some());

        // Choosing a preset plays its moves from the root and marks the start.
        click_debug(cx, "practice-preset-0");
        let start_value = workspace.read_with(cx, |view, app| {
            let tree = &view.documents[view.game].read(app).tree;
            assert_eq!(tree.nodes().len(), 6);
            let start = tree_start(tree);
            assert_eq!(start, vec![0, 0, 0, 0, 0]);
            assert_eq!(tree.current(), 5);
            tree.tags()
                .iter()
                .find(|(name, _)| name == "Start")
                .map(|(_, value)| value.clone())
        });
        assert_eq!(start_value.as_deref(), Some("[0,0,0,0,0]"));
        assert!(cx.debug_bounds("practice-preset-0").is_none());

        // Navigating above the start shows the before-start paper.
        workspace.update(cx, |view, cx| {
            view.navigate(|tree| tree.select(0), cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-go-start").is_some());
        click_debug(cx, "practice-go-start");
        workspace.read_with(cx, |view, app| {
            let tree = &view.documents[view.game].read(app).tree;
            assert_eq!(tree.current(), 5);
        });

        // A non-empty tree without a Start tag shows Mark as Start.
        let second = create_repertoire(
            docs.path(),
            "build-start",
            "[Event \"Repertoire\"]\n\n1. e4 e5 *\n",
        );
        workspace.update(cx, |view, cx| {
            view.load_game(Some(second.clone()), 0, cx);
        });
        cx.run_until_parked();
        click_debug(cx, "practice-subtab-build");
        workspace.update(cx, |view, cx| {
            view.navigate(|tree| select_path(tree, &[0]), cx);
        });
        cx.run_until_parked();
        click_debug(cx, "practice-set-start");
        workspace.read_with(cx, |view, app| {
            let tree = &view.documents[view.game].read(app).tree;
            let start = tree_start(tree);
            assert_eq!(start, vec![0]);
            assert_eq!(tree.nodes().len(), 3);
        });
        // The preset paper is not shown for a non-empty tree, and Mark as Start
        // disappears once a start is set.
        assert!(cx.debug_bounds("practice-preset-0").is_none());
        assert!(cx.debug_bounds("practice-set-start").is_none());
        assert!(cx.debug_bounds("practice-go-start").is_none());
    }

    #[gpui::test]
    fn build_rows_rare_toggle_gaps_and_move_clicks(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let pgn = create_repertoire(
            docs.path(),
            "build-rows",
            "[Event \"Repertoire\"]\n\n1. e4 e5 2. Nf3 (2. Bc4 Nc6) *\n",
        );
        let (workspace, cx, _) = open_practice(cx, profile.path(), false);
        open_repertoire(&workspace, cx, &pgn);
        click_debug(cx, "practice-subtab-build");

        // Navigate to the position after 1.e4 (opponent's turn) before
        // injecting reference-database results.
        workspace.update(cx, |view, cx| {
            view.navigate(|tree| select_path(tree, &[0]), cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.databases.reference = Some(std::path::PathBuf::from("/missing/reference.duckdb"));
            view.practice_settings.coverage_min_games = 10;
            view.practice_ui.build.openings = vec![
                ec_practice::Opening::new("e5", 90.0, 45.0, 25.0, 20.0),
                ec_practice::Opening::new("c5", 40.0, 20.0, 10.0, 10.0),
                ec_practice::Opening::new("a6", 2.0, 1.0, 1.0, 0.0),
            ];
            let mut coverage = ec_practice::CoverageMaps::default();
            for (key, cov, games, missing) in [
                ("", 0.8, 500.0, 0.0),
                ("0", 0.4, 132.0, 60.0),
                ("0,0", 0.5, 80.0, 40.0),
                ("0,0,0", 0.5, 50.0, 20.0),
                ("0,0,1", 0.5, 30.0, 10.0),
            ] {
                coverage.coverage_map.insert(key.into(), cov);
                coverage.games_map.insert(key.into(), games);
                coverage.missing_games_map.insert(key.into(), missing);
            }
            view.practice_ui.build.coverage = coverage;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-build-no-extension").is_some());
        assert!(cx.debug_bounds("practice-move-0").is_some());
        assert!(cx.debug_bounds("practice-move-1").is_some());
        // Rare move hidden until toggled.
        assert!(cx.debug_bounds("practice-move-2").is_none());
        assert!(cx.debug_bounds("practice-rare-toggle").is_some());
        assert!(cx.debug_bounds("practice-next-gap").is_some());
        assert!(cx.debug_bounds("practice-biggest-gap").is_some());
        assert!(cx.debug_bounds("practice-no-gaps").is_none());
        click_debug(cx, "practice-rare-toggle");
        assert!(cx.debug_bounds("practice-move-2").is_some());
        workspace.read_with(cx, |view, _| {
            assert!(view.practice_ui.build.show_rare);
        });

        // Clicking an in-repertoire move navigates into the existing child.
        let before_nodes = workspace.read_with(cx, |view, app| {
            view.documents[view.game].read(app).tree.nodes().len()
        });
        click_debug(cx, "practice-move-0");
        workspace.read_with(cx, |view, app| {
            let tree = &view.documents[view.game].read(app).tree;
            assert_eq!(tree.nodes().len(), before_nodes);
            assert_eq!(ec_practice::node_path(tree, tree.current()), vec![0, 0]);
        });

        // Fully covered position shows the success state and a move outside the
        // repertoire is played from the current node.
        workspace.update(cx, |view, cx| {
            view.databases.reference = Some(std::path::PathBuf::from("/missing/reference.duckdb"));
            view.practice_settings.coverage_min_games = 10;
            view.practice_ui.build.openings =
                vec![ec_practice::Opening::new("Bc4", 100.0, 50.0, 30.0, 20.0)];
            let mut coverage = ec_practice::CoverageMaps::default();
            for key in ["0", "0,0"] {
                coverage.coverage_map.insert(key.into(), 1.0);
                coverage.games_map.insert(key.into(), 200.0);
            }
            view.practice_ui.build.coverage = coverage;
            view.practice_ui.build.coverage_loading = false;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-next-gap").is_none());
        assert!(cx.debug_bounds("practice-biggest-gap").is_none());
        assert!(cx.debug_bounds("practice-no-gaps").is_some());
        assert!(cx.debug_bounds("practice-response-0").is_some());

        // At a user-turn leaf without responses, database moves are listed and
        // clicking one plays it from the current node.
        workspace.update(cx, |view, cx| {
            view.navigate(|tree| select_path(tree, &[0, 0, 1, 0]), cx);
        });
        cx.run_until_parked();
        let before_nodes = workspace.read_with(cx, |view, app| {
            view.documents[view.game].read(app).tree.nodes().len()
        });
        workspace.update(cx, |view, cx| {
            view.databases.reference = Some(std::path::PathBuf::from("/missing/reference.duckdb"));
            view.practice_settings.coverage_min_games = 10;
            view.practice_ui.build.openings =
                vec![ec_practice::Opening::new("d3", 100.0, 50.0, 30.0, 20.0)];
            view.practice_ui.build.coverage = ec_practice::CoverageMaps::default();
            view.practice_ui.build.coverage_loading = false;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-move-0").is_some());
        click_debug(cx, "practice-move-0");
        workspace.read_with(cx, |view, app| {
            let tree = &view.documents[view.game].read(app).tree;
            assert_eq!(tree.nodes().len(), before_nodes + 1);
            assert_eq!(
                ec_practice::node_path(tree, tree.current()),
                vec![0, 0, 1, 0, 0]
            );
            assert_eq!(tree.nodes()[tree.current()].san, "d3");
        });
    }

    #[gpui::test]
    fn build_response_rows_and_no_moves_state(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let pgn = create_repertoire(
            docs.path(),
            "build-responses",
            "[Event \"Repertoire\"]\n\n1. e4 *\n",
        );
        let (workspace, cx, _) = open_practice(cx, profile.path(), false);
        open_repertoire(&workspace, cx, &pgn);
        click_debug(cx, "practice-subtab-build");

        // Root is White's turn with one response (1.e4).
        workspace.update(cx, |view, cx| {
            view.navigate(|tree| tree.select(0), cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.databases.reference = Some(std::path::PathBuf::from("/missing/reference.duckdb"));
            view.practice_ui.build.openings = vec![
                ec_practice::Opening::new("e4", 500.0, 250.0, 150.0, 100.0),
                ec_practice::Opening::new("d4", 300.0, 150.0, 100.0, 50.0),
            ];
            let mut coverage = ec_practice::CoverageMaps::default();
            coverage.coverage_map.insert("0".into(), 0.5);
            coverage.games_map.insert("0".into(), 400.0);
            view.practice_ui.build.coverage = coverage;
            cx.notify();
        });
        cx.run_until_parked();
        // User turn with responses renders only the response rows.
        assert!(cx.debug_bounds("practice-response-0").is_some());
        assert!(cx.debug_bounds("practice-move-0").is_none());

        // No database moves and no children shows the empty moves state.
        let empty = create_repertoire(
            docs.path(),
            "build-empty-moves",
            "[Event \"Repertoire\"]\n\n*\n",
        );
        workspace.update(cx, |view, cx| {
            view.load_game(Some(empty.clone()), 0, cx);
        });
        cx.run_until_parked();
        click_debug(cx, "practice-subtab-build");
        workspace.update(cx, |view, cx| {
            view.databases.reference = Some(std::path::PathBuf::from("/missing/reference.duckdb"));
            view.practice_ui.build.openings.clear();
            view.practice_ui.build.coverage = ec_practice::CoverageMaps::default();
            view.practice_ui.build.coverage_loading = false;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-no-moves").is_some());
        assert!(cx.debug_bounds("practice-response-0").is_none());
    }

    #[test]
    fn build_helpers_format_presets_and_round_results() {
        assert_eq!(format_games(0.0), "—");
        assert_eq!(format_games(1234.0), "1,234");
        assert_eq!(format_games(999.6), "1,000");
        assert_eq!(round_keep_sum([60.3, 20.3, 19.4], 100.0), [60, 20, 20]);
        assert_eq!(round_keep_sum([0.0, 0.0, 0.0], 100.0), [0, 0, 0]);
        assert_eq!(
            round_keep_sum([33.333, 33.333, 33.333], 100.0),
            [34, 33, 33]
        );
        assert_eq!(preset_start_path(&["e4", "e5", "Nf3"]), vec![0, 0, 0]);

        let mut tree = Tree::parse("1. e4 *").unwrap();
        make_moves(&mut tree, &["e4", "e5", "Nf3"]);
        assert_eq!(tree.nodes().len(), 4);
        assert_eq!(ec_practice::node_path(&tree, tree.current()), vec![0, 0, 0]);
        // A rejected SAN stops the sequence.
        let mut tree = Tree::default();
        make_moves(&mut tree, &["e4", "Zz9", "e5"]);
        assert_eq!(tree.nodes().len(), 2);
        set_start(&mut tree, &[0]);

        let stats = vec![PositionStats {
            move_: "e4".into(),
            total: 10,
            white: 5,
            draw: 3,
            black: 2,
        }];
        let openings = openings_from_stats(&stats);
        assert_eq!(openings.len(), 1);
        assert_eq!(openings[0].move_san, "e4");
        assert_eq!(openings[0].total, 10.0);
        assert_eq!(exact_position_query("fen").position.unwrap().type_, "exact");
        // Both preset tables produce valid move sequences.
        assert_eq!(WHITE_PRESETS.len(), 3);
        assert_eq!(BLACK_PRESETS.len(), 3);
        for (_, moves) in WHITE_PRESETS.iter().chain(BLACK_PRESETS.iter()) {
            let mut tree = Tree::default();
            make_moves(&mut tree, moves);
            assert_eq!(tree.nodes().len(), moves.len() + 1);
        }
    }

    // Keep Page imported for explicit navigation assertions in future tests.
    #[allow(dead_code)]
    fn _page_marker(_: Page) {}
}

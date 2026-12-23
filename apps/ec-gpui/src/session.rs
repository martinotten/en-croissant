//! Live session persistence: writes the open tabs, their trees (including
//! unsaved edits and dirty flags), origins, orientation, active tab and
//! side-panel tab to `<profile>/tabs.json` and restores them on startup.
//!
//! Play tabs persist their setup settings, clocks, moves and result as a
//! PlaySnapshot plus a reviewable PGN tree. In-progress games restore as a
//! finished board for review; engines and the live GameManager session never
//! resume after a restart.

use crate::Workspace;
use crate::document::Document;
use crate::i18n::text as t;
use crate::perf;
use crate::session_store::{self, SavedTab, SavedTabs};
use crate::{PanelTab, navigation};
use gpui::{AppContext, Context, Entity};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Session writes can overlap (a slow background write still running when the
/// next debounced write or the synchronous quit flush starts). Every snapshot
/// gets a sequence number when it is taken on the UI thread; a write only
/// lands if no newer snapshot for the same profile has been written already,
/// so `tabs.json` always ends at the newest state.
static SESSION_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

fn session_written() -> &'static Mutex<HashMap<PathBuf, u64>> {
    static WRITTEN: OnceLock<Mutex<HashMap<PathBuf, u64>>> = OnceLock::new();
    WRITTEN.get_or_init(|| Mutex::new(HashMap::new()))
}

fn next_session_write_seq() -> u64 {
    SESSION_WRITE_SEQ.fetch_add(1, Ordering::SeqCst) + 1
}

/// Writes `store` unless a newer snapshot (higher `seq`) already reached
/// `dir`. Returns `Ok(false)` when the write was skipped as stale.
fn write_saved_tabs_ordered(dir: &Path, store: &SavedTabs, seq: u64) -> Result<bool, String> {
    let mut written = session_written()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if written.get(dir).is_some_and(|&last| last >= seq) {
        return Ok(false);
    }
    session_store::write_saved_tabs(dir, store)?;
    written.insert(dir.to_path_buf(), seq);
    Ok(true)
}

fn panel_key(tab: PanelTab) -> &'static str {
    match tab {
        PanelTab::Analysis => "analysis",
        PanelTab::Annotate => "annotate",
        PanelTab::Info => "info",
        PanelTab::Practice => "practice",
        PanelTab::Database => "database",
        PanelTab::Moves => "moves",
    }
}

fn panel_from_key(key: &str) -> Option<PanelTab> {
    Some(match key {
        "analysis" => PanelTab::Analysis,
        "annotate" => PanelTab::Annotate,
        "info" => PanelTab::Info,
        "practice" => PanelTab::Practice,
        "database" => PanelTab::Database,
        "moves" => PanelTab::Moves,
        _ => return None,
    })
}

/// Moves a damaged `tabs.json` aside. Never overwrites an earlier backup.
fn quarantine_corrupt_tabs(dir: &Path, path: &Path) -> Option<String> {
    let name = free_backup_name(dir)?;
    fs::rename(path, dir.join(&name)).ok()?;
    Some(name)
}

/// Copies a readable `tabs.json` that contains unreadable tabs, because the
/// next session write replaces the original.
fn back_up_tabs(dir: &Path, path: &Path) -> Option<String> {
    let name = free_backup_name(dir)?;
    fs::copy(path, dir.join(&name)).ok()?;
    Some(name)
}

fn free_backup_name(dir: &Path) -> Option<String> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    for attempt in 0..1000 {
        let name = if attempt == 0 {
            format!("tabs.json.corrupt-{stamp}")
        } else {
            format!("tabs.json.corrupt-{stamp}-{attempt}")
        };
        if fs::symlink_metadata(dir.join(&name)).is_err() {
            return Some(name);
        }
    }
    None
}

impl Workspace {
    /// Registers a document change observer so edits, title/origin changes
    /// and dirty flags schedule a debounced session write.
    pub(crate) fn observe_document(&self, document: &Entity<Document>, cx: &mut Context<Self>) {
        cx.observe(document, |view, _, cx| {
            view.mark_session_dirty(cx);
            view.schedule_auto_save(cx);
        })
        .detach();
    }

    /// Restores `<profile>/tabs.json` on startup. A corrupt file is moved to
    /// `tabs.json.corrupt-<timestamp>` (never deleted) and reported in the
    /// status area while the workspace keeps its blank analysis tab.
    pub(crate) fn restore_session_from_dir(&mut self, dir: &Path, cx: &mut Context<Self>) {
        let path = session_store::tabs_file_path(dir);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.message = t("Saved tabs could not be read: {error}")
                    .replace("{error}", &error.to_string());
                return;
            }
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            self.message = t("Saved tabs could not be read: {error}").replace(
                "{error}",
                &format!("{} is not a regular file", path.display()),
            );
            return;
        }
        let store = match session_store::read_saved_tabs(dir) {
            Ok(store) => store,
            Err(error) => {
                self.message = match quarantine_corrupt_tabs(dir, &path) {
                    Some(name) => {
                        t("Saved tabs could not be read. Moved the damaged file to {file}.")
                            .replace("{file}", &name)
                    }
                    None => t("Saved tabs could not be read: {error}").replace("{error}", &error),
                };
                return;
            }
        };
        if store.tabs.is_empty() {
            if let Some(panel) = store.panel.as_deref().and_then(panel_from_key) {
                self.panel_tab = panel;
            }
            if let Some(layout) = store.windows_state.clone() {
                self.wide_layout = layout;
            }
            if let Some(layout) = store.compact_windows_state.clone() {
                self.compact_layout = layout;
            }
            return;
        }
        let mut documents = Vec::new();
        for tab in &store.tabs {
            let entity = if tab.kind == "play" {
                match tab.play.clone() {
                    Some(snapshot) => {
                        Some(self.play_document_from_snapshot(snapshot, Some(tab.id.clone()), cx))
                    }
                    None => {
                        session_store::document_from_saved(tab).map(|document| cx.new(|_| document))
                    }
                }
            } else {
                session_store::document_from_saved(tab).map(|document| cx.new(|_| document))
            };
            if let Some(entity) = entity {
                documents.push((tab.id.clone(), entity));
            }
        }
        let unreadable = store.tabs.len() - documents.len();
        if documents.is_empty() {
            self.report_unreadable_tabs(dir, &path, unreadable);
            return;
        }
        self.documents.clear();
        let mut active_index = 0;
        for (index, (id, entity)) in documents.into_iter().enumerate() {
            if store.active.as_deref() == Some(id.as_str()) {
                active_index = index;
            }
            if entity.read(cx).play.is_none() {
                self.observe_document(&entity, cx);
            }
            self.documents.push(entity);
        }
        if self.documents.is_empty() {
            let lines = self.preferences.lines.clamp(1, 5);
            let entity = cx.new(|_| {
                let mut doc = Document::new(ec_domain::Tree::default(), None, 0, None);
                doc.lines = lines;
                doc
            });
            self.observe_document(&entity, cx);
            self.documents.push(entity);
            active_index = 0;
        }
        self.game = active_index.min(self.documents.len() - 1);
        if let Some(panel) = store.panel.as_deref().and_then(panel_from_key) {
            self.panel_tab = panel;
        }
        if let Some(layout) = store.windows_state.clone() {
            self.wide_layout = layout;
        }
        if let Some(layout) = store.compact_windows_state.clone() {
            self.compact_layout = layout;
        }
        self.refresh(true, cx);
        // After the refresh, which clears the status message.
        self.report_unreadable_tabs(dir, &path, unreadable);
        self.schedule_auto_save(cx);
    }

    /// Tells the user about tabs that could not be restored and keeps their
    /// data: in a backup or, if that fails, by not replacing `tabs.json`.
    fn report_unreadable_tabs(&mut self, dir: &Path, path: &Path, count: usize) {
        if count == 0 {
            return;
        }
        let message = match back_up_tabs(dir, path) {
            Some(name) => {
                t("{count} saved tabs could not be read. A copy of all tabs is in {file}.")
                    .replace("{file}", &name)
            }
            None => {
                self.session_writes_blocked = true;
                t("{count} saved tabs could not be read and no backup could be written. Tabs are not saved until you restart.").to_string()
            }
        };
        self.message = message.replace("{count}", &count.to_string());
    }

    fn ensure_saved_tab_id(&mut self, index: usize, cx: &mut Context<Self>) -> String {
        if let Some(id) = self.documents[index]
            .read(cx)
            .saved_tab_id
            .clone()
            .filter(|id| !id.is_empty())
        {
            return id;
        }
        loop {
            self.session_tab_counter = self.session_tab_counter.wrapping_add(1);
            let candidate = format!("gpui-tab-{}", self.session_tab_counter);
            let exists = self.documents.iter().any(|document| {
                document.read(cx).saved_tab_id.as_deref() == Some(candidate.as_str())
            });
            if exists {
                continue;
            }
            let entity = self.documents[index].clone();
            entity.update(cx, |document, _| {
                document.saved_tab_id = Some(candidate.clone());
            });
            return candidate;
        }
    }

    /// Builds a `tabs.json` snapshot from the live workspace. The active
    /// comment editor text (which may not yet be committed to the tree) is
    /// folded into the persisted tree and dirty flag.
    pub(crate) fn session_snapshot(&mut self, cx: &mut Context<Self>) -> SavedTabs {
        let active_index = self.game;
        let mut tabs = Vec::new();
        let mut active_id = None;
        for index in 0..self.documents.len() {
            let entity = self.documents[index].clone();
            let id = self.ensure_saved_tab_id(index, cx);
            let (is_play, is_new_tab, play) = {
                let document = entity.read(cx);
                (
                    document.play.is_some(),
                    document.new_tab,
                    document.play.clone(),
                )
            };
            if is_new_tab {
                let title = entity.read(cx).title(cx);
                if index == active_index {
                    active_id = Some(id.clone());
                }
                tabs.push(SavedTab {
                    id,
                    name: title,
                    kind: "new".into(),
                    origin: "none".into(),
                    pgn: None,
                    dirty: false,
                    position: Vec::new(),
                    practice_path: None,
                    origin_path: None,
                    game: 0,
                    flipped: false,
                    fingerprint: None,
                    database: None,
                    play: None,
                });
                continue;
            }
            if is_play {
                // Play tabs persist their full snapshot (setup fields, clocks,
                // moves and result plus a reviewable PGN tree). Restoring never
                // restarts an engine; played/interrupted games open as a
                // reviewable finished board instead of a live session.
                let Some(play) = play else {
                    continue;
                };
                let snapshot = play.read(cx).snapshot(cx);
                let (tree, flipped) = play
                    .read(cx)
                    .analysis_tree(cx)
                    .unwrap_or_else(|| snapshot.fallback_analysis_tree());
                let title = play.read(cx).title();
                if index == active_index {
                    active_id = Some(id.clone());
                }
                tabs.push(SavedTab {
                    id,
                    name: title,
                    kind: "play".into(),
                    origin: "none".into(),
                    pgn: Some(tree.to_pgn()),
                    dirty: false,
                    position: navigation::path_of(&tree, tree.current()),
                    practice_path: None,
                    origin_path: None,
                    game: 0,
                    flipped,
                    fingerprint: None,
                    database: None,
                    play: Some(snapshot),
                });
                continue;
            }
            let (mut tree, path, game, practice_path, flipped, database, file_state) = {
                let document = entity.read(cx);
                (
                    document.tree.clone(),
                    document.path.clone(),
                    document.index as i64,
                    document.practice_path.clone(),
                    document.flipped,
                    document.database.clone(),
                    document.file_state.clone(),
                )
            };
            if index == active_index {
                let note = self.editor.read(cx).text();
                let current =
                    ec_domain::comment_text(&tree.nodes()[tree.current()].comments.join(" "));
                if current != note {
                    let _ = tree.set_comment(note);
                }
            }
            let dirty = self.dirty(index, cx);
            let title = entity.read(cx).title(cx);
            let position = navigation::path_of(&tree, tree.current());
            let origin_path = path
                .as_deref()
                .filter(|path| {
                    path.extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("pgn"))
                })
                .map(|path| path.to_string_lossy().into_owned());
            let origin = if origin_path.is_some() {
                "file"
            } else if database.is_some() {
                "database"
            } else {
                "none"
            };
            if index == active_index {
                active_id = Some(id.clone());
            }
            let fingerprint = if origin_path.is_some() {
                file_state
            } else {
                None
            };
            tabs.push(SavedTab {
                id,
                name: title,
                kind: "analysis".into(),
                origin: origin.into(),
                pgn: Some(tree.to_pgn()),
                dirty,
                position,
                practice_path,
                origin_path,
                game: if origin == "file" { game } else { 0 },
                flipped,
                fingerprint,
                database: database.filter(|_| origin == "database"),
                play: None,
            });
        }
        let active = active_id.or_else(|| tabs.first().map(|tab| tab.id.clone()));
        SavedTabs {
            version: crate::session_store::TABS_SCHEMA_VERSION,
            tabs,
            active,
            panel: Some(panel_key(self.panel_tab).to_string()),
            windows_state: Some(self.wide_layout.clone()),
            compact_windows_state: Some(self.compact_layout.clone()),
        }
    }

    /// Writes the live session immediately (used on quit and by tests).
    pub(crate) fn write_session_now(&mut self, cx: &mut Context<Self>) {
        if self.session_writes_blocked {
            return;
        }
        let Some(dir) = self.profile_dir.clone() else {
            return;
        };
        let started = Instant::now();
        let store = self.session_snapshot(cx);
        let seq = next_session_write_seq();
        let result = write_saved_tabs_ordered(&dir, &store, seq);
        perf::note_session_write(started.elapsed());
        if let Err(error) = result {
            self.message = t("Could not save session: {error}").replace("{error}", &error);
            perf::note_notify();
            cx.notify();
        }
    }

    /// Schedules a debounced session write after a tab/document change. The
    /// snapshot is built on the UI thread, but JSON serialization, fsync and
    /// rename run on the background executor so a slow disk cannot stall a
    /// frame.
    pub(crate) fn mark_session_dirty(&mut self, cx: &mut Context<Self>) {
        self.session_generation = self.session_generation.wrapping_add(1);
        if !self.session_ready || self.session_writes_blocked || self.profile_dir.is_none() {
            return;
        }
        let generation = self.session_generation;
        let executor = cx.background_executor().clone();
        self.session_save = Some(cx.spawn(async move |this, cx| {
            executor.timer(Duration::from_millis(300)).await;
            let snapshot = this
                .update(cx, |view, cx| {
                    if view.session_generation != generation {
                        return None;
                    }
                    let dir = view.profile_dir.clone()?;
                    let started = Instant::now();
                    let store = view.session_snapshot(cx);
                    let seq = next_session_write_seq();
                    perf::note_session_write(started.elapsed());
                    Some((dir, store, seq))
                })
                .ok()
                .flatten();
            let Some((dir, store, seq)) = snapshot else {
                return;
            };
            let (result, elapsed) = cx
                .background_spawn(async move {
                    let started = Instant::now();
                    let result = write_saved_tabs_ordered(&dir, &store, seq);
                    (result, started.elapsed())
                })
                .await;
            perf::note_session_background_write(elapsed);
            if let Err(error) = result {
                this.update(cx, |view, cx| {
                    view.message = t("Could not save session: {error}").replace("{error}", &error);
                    perf::note_notify();
                    cx.notify();
                })
                .ok();
            }
        }));
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn stale_session_snapshot_never_overwrites_a_newer_one() {
        let dir = crate::canonical_tempdir().expect("tempdir");
        let newer = SavedTabs {
            active: Some("newer".into()),
            ..SavedTabs::default()
        };
        let older = SavedTabs {
            active: Some("older".into()),
            ..SavedTabs::default()
        };
        let first = next_session_write_seq();
        let second = next_session_write_seq();
        // The newer snapshot (e.g. the quit flush) lands first...
        assert_eq!(
            write_saved_tabs_ordered(dir.path(), &newer, second),
            Ok(true)
        );
        // ...then the slow, older background write finishes and must be dropped.
        assert_eq!(
            write_saved_tabs_ordered(dir.path(), &older, first),
            Ok(false)
        );
        let text =
            std::fs::read_to_string(session_store::tabs_file_path(dir.path())).expect("tabs");
        assert!(text.contains("newer") && !text.contains("older"), "{text}");
    }
    use super::*;
    use crate::bind_keys;
    use ec_domain::Tree;
    use gpui::TestAppContext;
    use std::path::PathBuf;

    #[gpui::test]
    fn session_round_trip_restores_tabs_trees_dirty_active_orientation_and_panel(
        cx: &mut TestAppContext,
    ) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let file = docs.path().join("games.pgn");
        std::fs::write(
            &file,
            "[Event \"One\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"*\"]\n\n1. e4 e5 *\n\n[Event \"Two\"]\n[White \"Carol\"]\n[Black \"Dave\"]\n[Result \"*\"]\n\n1. d4 d5 *\n",
        )
        .unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.preferences.auto_save = false;
            view.load_game(Some(file.clone()), 1, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            // The opened file replaced the untouched startup New Tab.
            assert_eq!(view.documents.len(), 1);
            // Second tab: edit + dirty, custom title + flipped.
            view.add_tab(
                Document::new(
                    Tree::parse("[White \"Eve\"]\n\n1. e4 c5 *").unwrap(),
                    None,
                    0,
                    None,
                ),
                cx,
            );
            view.play("Nf3", cx);
            view.documents[view.game].update(cx, |doc, _| {
                doc.custom_title = Some("Study".into());
                doc.flipped = true;
            });
            view.panel_tab = PanelTab::Info;
            view.switch(0, cx);
            view.documents[view.game].update(cx, |doc, _| doc.tree.select(2));
            view.play("Nc3", cx); // dirty the first (file-backed) tab
            view.switch(1, cx); // active tab is the edited Study tab
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.write_session_now(cx);
        });
        assert!(profile.path().join("tabs.json").is_file());

        let stored = session_store::read_saved_tabs(profile.path()).unwrap();
        assert_eq!(stored.tabs.len(), 2);
        assert_eq!(stored.panel.as_deref(), Some("info"));
        assert_eq!(stored.tabs[0].game, 1);
        assert_eq!(
            stored.tabs[0].origin_path.as_deref(),
            Some(file.to_str().unwrap())
        );
        assert!(stored.tabs[0].fingerprint.is_some());
        assert!(stored.tabs[0].dirty);
        assert!(stored.tabs[1].dirty);
        assert!(stored.tabs[1].flipped);
        assert_eq!(stored.active.as_deref(), Some(stored.tabs[1].id.as_str()));

        // Simulate restart with a fresh workspace from the same profile.
        let profile_dir = profile.path().to_path_buf();
        let (restarted, cx2) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx2.run_until_parked();
        restarted.update(cx2, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.game, 1);
            assert_eq!(view.panel_tab, PanelTab::Info);
            assert!(view.dirty(0, cx));
            assert!(view.dirty(1, cx));
            let first = view.documents[0].read(cx);
            assert_eq!(first.index, 1);
            assert_eq!(first.tree.nodes()[1].san, "d4");
            assert!(first.tree.nodes().iter().any(|node| node.san == "Nc3"));
            assert_eq!(
                first.path.as_deref(),
                Some(std::fs::canonicalize(&file).unwrap().as_path())
            );
            assert_eq!(
                first.file_state.as_ref(),
                session_store::read_saved_tabs(profile.path()).unwrap().tabs[0]
                    .fingerprint
                    .as_ref()
            );
            assert!(first.source.is_some());
            let second = view.documents[1].read(cx);
            assert_eq!(second.custom_title.as_deref(), Some("Study"));
            assert!(second.flipped);
            assert_eq!(second.tree.nodes()[1].san, "e4");
            assert!(second.tree.nodes().iter().any(|node| node.san == "Nf3"));
        });
    }

    #[gpui::test]
    fn session_restores_missing_origin_as_unsaved_and_keeps_tree(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let file = docs.path().join("gone.pgn");
        std::fs::write(&file, "[White \"Alice\"]\n\n1. e4 e5 *").unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.load_game(Some(file.clone()), 0, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.write_session_now(cx);
        });
        std::fs::remove_file(&file).unwrap();

        let profile_dir = profile.path().to_path_buf();
        let (restarted, cx2) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx2.run_until_parked();
        restarted.update(cx2, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            let doc = view.documents[0].read(cx);
            assert_eq!(doc.tree.nodes()[1].san, "e4");
            assert!(doc.dirty());
            assert_eq!(doc.path, None);
            assert!(doc.file_state.is_none());
        });
    }

    #[gpui::test]
    fn corrupt_tabs_json_is_moved_aside_and_reported(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        cx.update(bind_keys);
        std::fs::write(profile.path().join("tabs.json"), "{ not valid json").unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(!view.dirty(0, cx));
            assert!(
                view.message.contains("tabs.json.corrupt-"),
                "message: {}",
                view.message
            );
        });
        let entries: Vec<String> = std::fs::read_dir(profile.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries
                .iter()
                .any(|name| name.starts_with("tabs.json.corrupt-")),
            "entries: {entries:?}"
        );
        assert!(!entries.iter().any(|name| name == "tabs.json"));
        let backup = entries
            .iter()
            .find(|name| name.starts_with("tabs.json.corrupt-"))
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(profile.path().join(backup)).unwrap(),
            "{ not valid json"
        );
    }

    #[gpui::test]
    fn session_debounces_tab_changes_to_disk(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.executor().advance_clock(Duration::from_millis(500));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.run_until_parked();
        // Debounced write is scheduled; no immediate write before the timer.
        cx.executor().advance_clock(Duration::from_millis(400));
        cx.run_until_parked();
        let stored = session_store::read_saved_tabs(profile.path()).unwrap();
        assert_eq!(stored.tabs.len(), 1);
        assert!(stored.tabs[0].pgn.as_ref().unwrap().contains("e4"));
    }

    fn make_pgn_file(dir: &Path, name: &str, content: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn open_profile_workspace(
        cx: &mut TestAppContext,
        profile: PathBuf,
    ) -> (Entity<Workspace>, &mut gpui::VisualTestContext) {
        cx.update(bind_keys);
        cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile.clone());
            view.focus.focus(window, cx);
            view
        })
    }

    fn select_mainline_end(view: &mut Workspace, cx: &mut Context<Workspace>) {
        let doc = view.documents[view.game].clone();
        doc.update(cx, |doc, _| {
            let mut tree = doc.tree.clone();
            while let Some(&child) = tree.nodes()[tree.current()].children.first() {
                tree.select(child);
            }
            doc.tree = tree;
        });
    }

    #[gpui::test]
    fn restored_fingerprint_blocks_silent_overwrite_and_allows_unchanged_save(
        cx: &mut TestAppContext,
    ) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let file = make_pgn_file(
            docs.path(),
            "game.pgn",
            "[White \"Alice\"]\n[Black \"Bob\"]\n\n1. e4 e5 *\n",
        );
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = open_profile_workspace(cx, profile_dir.clone());
        let open_file = file.clone();
        workspace.update(cx, |view, cx| view.load_game(Some(open_file), 0, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            select_mainline_end(view, cx);
            view.play("Nf3", cx);
            view.write_session_now(cx);
        });
        assert!(
            session_store::read_saved_tabs(profile.path()).unwrap().tabs[0]
                .fingerprint
                .is_some()
        );

        // Restart without modifying the file: Ctrl+S saves in place.
        let (restarted, cx2) = open_profile_workspace(cx, profile_dir.clone());
        cx2.run_until_parked();
        restarted.update(cx2, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.dirty(0, cx));
            assert!(view.documents[0].read(cx).file_state.is_some());
        });
        cx2.simulate_keystrokes(shortcut!("s"));
        cx2.run_until_parked();
        assert!(cx2.debug_bounds("file-dialog").is_none());
        assert!(std::fs::read_to_string(&file).unwrap().contains("Nf3"));
        restarted.update(cx2, |view, cx| {
            assert!(!view.dirty(0, cx));
            assert!(view.message.contains("Saved"), "{}", view.message);
        });

        // Edit again, persist, modify the file externally while "closed",
        // then restart: Ctrl+S must show the conflict dialog and not write.
        restarted.update(cx2, |view, cx| {
            view.change(
                |tree| {
                    let _ = tree.set_comment("unsaved after restart".into());
                },
                cx,
            );
            view.write_session_now(cx);
        });
        let external = "[White \"Changed\"]\n\n1. d4 *\n";
        std::fs::write(&file, external).unwrap();
        let (third, cx3) = open_profile_workspace(cx2, profile_dir.clone());
        cx3.run_until_parked();
        third.update(cx3, |view, cx| {
            assert!(view.dirty(0, cx));
            assert!(view.documents[0].read(cx).file_state.is_some());
        });
        cx3.simulate_keystrokes(shortcut!("s"));
        cx3.run_until_parked();
        assert!(cx3.debug_bounds("file-dialog").is_some());
        assert!(cx3.debug_bounds("file-dialog-overwrite").is_some());
        assert!(cx3.debug_bounds("file-dialog-save-as").is_some());
        assert!(cx3.debug_bounds("file-dialog-cancel").is_some());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), external);
        third.update(cx3, |view, cx| {
            assert!(view.dirty(0, cx));
            assert!(view.message.contains("changed on disk"), "{}", view.message);
        });
    }

    #[gpui::test]
    fn old_tabs_without_fingerprint_are_safe_and_reload_clean_tabs(cx: &mut TestAppContext) {
        // Dirty old tab without a fingerprint: unknown baseline -> conflict.
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let file = make_pgn_file(docs.path(), "dirty.pgn", "[White \"Bob\"]\n\n1. d4 *\n");
        let stored = SavedTabs {
            version: 1,
            tabs: vec![SavedTab {
                id: "tab-old".into(),
                name: "Old Dirty".into(),
                kind: "analysis".into(),
                origin: "file".into(),
                pgn: Some("[White \"Alice\"]\n\n1. e4 e5 *".into()),
                dirty: true,
                position: Vec::new(),
                practice_path: None,
                origin_path: Some(file.to_string_lossy().into_owned()),
                game: 0,
                flipped: false,
                fingerprint: None,
                database: None,
                play: None,
            }],
            active: Some("tab-old".into()),
            panel: None,
            windows_state: None,
            compact_windows_state: None,
        };
        session_store::write_saved_tabs(profile.path(), &stored).unwrap();
        let (workspace, cx1) = open_profile_workspace(cx, profile.path().to_path_buf());
        cx1.run_until_parked();
        workspace.update(cx1, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.dirty(0, cx));
            assert!(view.documents[0].read(cx).file_state.is_none());
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });
        cx1.simulate_keystrokes(shortcut!("s"));
        cx1.run_until_parked();
        assert!(cx1.debug_bounds("file-dialog").is_some());
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "[White \"Bob\"]\n\n1. d4 *\n"
        );

        // Clean old tab without a fingerprint: take a fresh baseline and
        // reload the tree from the file when it differs.
        let profile2 = crate::canonical_tempdir().unwrap();
        let docs2 = crate::canonical_tempdir().unwrap();
        let file2 = make_pgn_file(docs2.path(), "clean.pgn", "[White \"Bob\"]\n\n1. d4 d5 *\n");
        let stored2 = SavedTabs {
            version: 1,
            tabs: vec![SavedTab {
                id: "tab-clean".into(),
                name: "Old Clean".into(),
                kind: "analysis".into(),
                origin: "file".into(),
                pgn: Some("[White \"Alice\"]\n\n1. e4 *".into()),
                dirty: false,
                position: Vec::new(),
                practice_path: None,
                origin_path: Some(file2.to_string_lossy().into_owned()),
                game: 0,
                flipped: false,
                fingerprint: None,
                database: None,
                play: None,
            }],
            active: Some("tab-clean".into()),
            panel: None,
            windows_state: None,
            compact_windows_state: None,
        };
        session_store::write_saved_tabs(profile2.path(), &stored2).unwrap();
        let (clean, cx2) = open_profile_workspace(cx1, profile2.path().to_path_buf());
        cx2.run_until_parked();
        clean.update(cx2, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
            assert_eq!(view.tree(cx).nodes()[2].san, "d5");
            assert!(!view.dirty(0, cx));
            assert!(view.documents[0].read(cx).file_state.is_some());
        });
        cx2.simulate_keystrokes(shortcut!("s"));
        cx2.run_until_parked();
        assert!(cx2.debug_bounds("file-dialog").is_none());
        assert!(
            std::fs::read_to_string(&file2)
                .unwrap()
                .contains("1. d4 d5 *")
        );
    }

    #[gpui::test]
    fn session_round_trips_new_tab_and_loads_legacy_file(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        cx.update(bind_keys);
        let (workspace, cx1) = open_profile_workspace(cx, profile.path().to_path_buf());
        cx1.run_until_parked();
        workspace.update(cx1, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.documents[0].read(cx).new_tab);
            assert_eq!(view.documents[0].read(cx).title(cx), t("New Tab"));
            view.write_session_now(cx);
        });
        let stored = session_store::read_saved_tabs(profile.path()).unwrap();
        assert_eq!(stored.tabs.len(), 1);
        assert_eq!(stored.tabs[0].kind, "new");
        assert_eq!(stored.tabs[0].name, t("New Tab"));
        assert!(stored.tabs[0].pgn.is_none());
        assert_eq!(stored.active.as_deref(), Some(stored.tabs[0].id.as_str()));

        let (restarted, cx2) = open_profile_workspace(cx1, profile.path().to_path_buf());
        cx2.run_until_parked();
        restarted.update(cx2, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.documents[0].read(cx).new_tab);
            assert_eq!(view.documents[0].read(cx).title(cx), t("New Tab"));
            assert!(!view.dirty(0, cx));
        });

        // Legacy version-1 tabs.json without `panel`, `fingerprint` or new-tab
        // fields still loads as an analysis tab.
        let legacy_profile = crate::canonical_tempdir().unwrap();
        let legacy_json = r#"{
            "version": 1,
            "tabs": [{
                "id": "legacy-tab",
                "name": "Legacy Game",
                "kind": "analysis",
                "origin": "none",
                "pgn": "[White \"Alice\"]\n[Black \"Bob\"]\n\n1. e4 e5 *"
            }],
            "active": "legacy-tab"
        }"#;
        std::fs::write(legacy_profile.path().join("tabs.json"), legacy_json).unwrap();
        let (legacy, cx3) = open_profile_workspace(cx2, legacy_profile.path().to_path_buf());
        cx3.run_until_parked();
        legacy.update(cx3, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            let doc = view.documents[0].read(cx);
            assert!(!doc.new_tab);
            assert_eq!(doc.title(cx), "Legacy Game");
            assert_eq!(doc.tree.nodes()[1].san, "e4");
            assert_eq!(doc.saved_tab_id.as_deref(), Some("legacy-tab"));
        });
    }

    fn saved_analysis_tab(id: &str, pgn: &str) -> SavedTab {
        SavedTab {
            id: id.into(),
            name: id.into(),
            kind: "analysis".into(),
            origin: "none".into(),
            pgn: Some(pgn.into()),
            dirty: false,
            position: Vec::new(),
            practice_path: None,
            origin_path: None,
            game: 0,
            flipped: false,
            fingerprint: None,
            database: None,
            play: None,
        }
    }

    fn backups(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains("tabs.json.corrupt-"))
            .collect()
    }

    #[gpui::test]
    fn unreadable_tabs_are_backed_up_and_reported(cx: &mut TestAppContext) {
        let unreadable = "1. e4 Ke5 *";
        for readable in [Some("1. d4 *"), None] {
            let profile = crate::canonical_tempdir().unwrap();
            let mut tabs = vec![saved_analysis_tab("broken", unreadable)];
            tabs.extend(readable.map(|pgn| saved_analysis_tab("fine", pgn)));
            let store = SavedTabs {
                tabs,
                ..SavedTabs::default()
            };
            session_store::write_saved_tabs(profile.path(), &store).unwrap();
            let before = fs::read(profile.path().join("tabs.json")).unwrap();

            let (workspace, cx) = open_profile_workspace(cx, profile.path().to_path_buf());
            cx.run_until_parked();
            workspace.update(cx, |view, cx| {
                assert_eq!(view.documents.len(), 1);
                assert!(view.message.starts_with("1 saved tabs"), "{}", view.message);
                view.write_session_now(cx);
            });
            let backups = backups(profile.path());
            assert_eq!(backups.len(), 1);
            assert_eq!(fs::read(&backups[0]).unwrap(), before);
            let current = fs::read_to_string(profile.path().join("tabs.json")).unwrap();
            assert!(!current.contains(unreadable));
        }
    }

    #[gpui::test]
    fn unreadable_tabs_without_a_backup_block_session_writes(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let (workspace, cx) = open_profile_workspace(cx, profile.path().to_path_buf());
        cx.run_until_parked();
        let kept = profile.path().join("tabs.json");
        fs::write(&kept, "only copy").unwrap();
        workspace.update(cx, |view, cx| {
            // A missing source makes the copy fail like a full disk would.
            let missing = profile.path().join("missing.json");
            view.report_unreadable_tabs(profile.path(), &missing, 2);
            assert!(view.message.starts_with("2 saved tabs"), "{}", view.message);
            view.write_session_now(cx);
            view.mark_session_dirty(cx);
        });
        cx.executor().advance_clock(Duration::from_millis(500));
        cx.run_until_parked();
        assert_eq!(fs::read_to_string(&kept).unwrap(), "only copy");
    }

    #[gpui::test]
    fn database_origin_survives_a_restart(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let database = make_pgn_file(profile.path(), "library.duckdb", "placeholder");
        let origin = crate::document::DatabaseOrigin {
            path: database.clone(),
            game_id: 7,
            managed: true,
            title: "Alice - Bob".into(),
        };
        let (workspace, cx) = open_profile_workspace(cx, profile.path().to_path_buf());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let mut doc = Document::new(Tree::parse("1. e4 e5 *").unwrap(), None, 0, None);
            doc.database = Some(origin.clone());
            view.add_or_convert_new_tab(doc, cx);
            view.write_session_now(cx);
        });

        let (restarted, cx) = open_profile_workspace(cx, profile.path().to_path_buf());
        cx.run_until_parked();
        restarted.update(cx, |view, cx| {
            assert_eq!(view.documents[0].read(cx).database, Some(origin.clone()));
            assert!(!view.dirty(0, cx));
            assert!(!view.auto_save_eligible(0, cx));
            view.documents[0].update(cx, |doc, _| doc.edit(|tree| tree.play("d4")).unwrap());
            assert!(view.auto_save_eligible(0, cx));
            // Keep the placeholder file out of DuckDB.
            view.cancel_auto_save();
            view.preferences.auto_save = false;
        });

        // Without its database the game stays open as an unsaved document.
        fs::remove_file(&database).unwrap();
        let (restarted, cx) = open_profile_workspace(cx, profile.path().to_path_buf());
        cx.run_until_parked();
        restarted.update(cx, |view, cx| {
            assert_eq!(view.documents[0].read(cx).database, None);
            assert!(view.dirty(0, cx));
        });
    }
}

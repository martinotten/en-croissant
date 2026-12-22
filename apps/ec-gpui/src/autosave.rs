//! Auto-save for file-backed and database-origin analysis tabs.
//!
//! Mirrors React `BoardAnalysis.tsx`: when `preferences.auto_save` is on, a
//! dirty analysis tab with a persistent origin is saved after a short debounce
//! (and flushed before close/quit/game switch). File tabs use the exact same
//! `save::save_in_place` path as Ctrl/Cmd+S. All file and database I/O runs on
//! GPUI's background executor so a large PGN or DuckDB write cannot hitch the
//! UI thread. Failures never open dialogs unprompted: they pause auto-save for
//! that tab and show one non-modal notice with explicit Save As… / Overwrite
//! actions.

use crate::Workspace;
use crate::collection::Collection;
use crate::document::{AutoSaveFailure, Document};
use crate::i18n::text as t;
use crate::pages::databases::{DatabaseService, db_error_text};
use crate::perf;
use crate::save;
use crate::tabs::{ConfirmKind, ConfirmState};
use crate::theme;
use ec_domain::Tree;
use gpui::{App, Context, Div, Entity, MouseButton, Stateful, Window, div, prelude::*, px};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) const AUTO_SAVE_DEBOUNCE_MS: u64 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoSaveKind {
    File,
    Database,
}

#[derive(Clone)]
pub(crate) enum AutoSaveFlushAction {
    CloseTab {
        target: Entity<Document>,
    },
    CloseAll,
    SwitchGame {
        target: Entity<Document>,
        target_index: usize,
    },
}

struct AutoSaveMeta {
    target: Entity<Document>,
    revision: u64,
    path: PathBuf,
}

enum AutoSavePayload {
    File {
        path: PathBuf,
        expected: Option<save::FileFingerprint>,
        game_index: usize,
        tree: Tree,
    },
    Database {
        service: Arc<DatabaseService>,
        path: PathBuf,
        game_id: i32,
        tree: Tree,
    },
}

enum AutoSaveResult {
    File(Result<(save::SavedFile, Option<Arc<Collection>>), save::SaveError>),
    Database(Result<(), ec_db::DbError>),
}

struct AutoSaveWork {
    meta: AutoSaveMeta,
    payload: AutoSavePayload,
}

enum StartAutoSave {
    Started(Box<AutoSaveWork>),
    NotApplicable,
    Failed,
}

enum AutoSaveOutcome {
    Saved,
    Failed,
}

enum FlushStep {
    Wait,
    Save(Box<AutoSaveWork>),
    Complete,
    Abort,
}

fn auto_save_kind(doc: &Document) -> Option<AutoSaveKind> {
    if doc.is_play() || doc.new_tab {
        return None;
    }
    if let Some(path) = &doc.path {
        if path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("pgn"))
        {
            return Some(AutoSaveKind::File);
        }
        return None;
    }
    doc.database.as_ref().map(|_| AutoSaveKind::Database)
}

async fn execute_auto_save(payload: AutoSavePayload) -> AutoSaveResult {
    match payload {
        AutoSavePayload::File {
            path,
            expected,
            game_index,
            tree,
        } => {
            let result = match expected.as_ref() {
                Some(expected) => save::save_in_place(&path, expected, game_index, &tree),
                // Unknown baseline (for example an old tabs.json without a
                // persisted fingerprint): force a conflict instead of silently
                // overwriting.
                None => Err(save::SaveError::ChangedOnDisk(path.clone())),
            }
            .map(|saved| {
                let collection = Collection::open(saved.path.clone()).ok().map(Arc::new);
                (saved, collection)
            });
            AutoSaveResult::File(result)
        }
        AutoSavePayload::Database {
            service,
            path,
            game_id,
            tree,
        } => {
            // Serialize on the background thread as well; the fingerprint and
            // read-modify-write safety checks stay inside the save primitives.
            let pgn = tree.to_pgn();
            let db = service.db.clone();
            let result = service
                .runtime
                .block_on(db.write_db_game(path, game_id, pgn));
            AutoSaveResult::Database(result)
        }
    }
}

impl Workspace {
    pub(crate) fn auto_save_eligible(&self, index: usize, cx: &App) -> bool {
        if !self.preferences.auto_save {
            return false;
        }
        let Some(doc) = self.documents.get(index).map(|doc| doc.read(cx)) else {
            return false;
        };
        auto_save_kind(doc).is_some()
            && doc.auto_save_paused.is_none()
            && !doc.saving
            && self.dirty(index, cx)
    }

    fn has_pending_auto_save(&self, cx: &App) -> bool {
        (0..self.documents.len()).any(|index| self.auto_save_eligible(index, cx))
    }

    pub(crate) fn cancel_auto_save(&mut self) {
        self.auto_save_generation = self.auto_save_generation.wrapping_add(1);
        self.auto_save_task = None;
    }

    pub(crate) fn schedule_auto_save(&mut self, cx: &mut Context<Self>) {
        self.auto_save_generation = self.auto_save_generation.wrapping_add(1);
        let generation = self.auto_save_generation;
        self.auto_save_task = None;
        if self.auto_save_flush_active
            || !self.preferences.auto_save
            || !self.has_pending_auto_save(cx)
        {
            return;
        }
        let executor = cx.background_executor().clone();
        self.auto_save_task = Some(cx.spawn(async move |this, cx| {
            executor
                .timer(Duration::from_millis(AUTO_SAVE_DEBOUNCE_MS))
                .await;
            this.update(cx, |view, cx| {
                if view.auto_save_generation == generation {
                    view.run_pending_auto_saves(cx);
                }
            })
            .ok();
        }));
    }

    pub(crate) fn run_pending_auto_saves(&mut self, cx: &mut Context<Self>) {
        if self.auto_save_flush_active
            || !self.preferences.auto_save
            || self.confirm.is_some()
            || self.file_dialog.is_some()
        {
            return;
        }
        if self
            .documents
            .get(self.game)
            .is_some_and(|doc| !doc.read(cx).is_play())
        {
            let _ = self.remember_note(cx);
        }
        let indices: Vec<usize> = (0..self.documents.len()).collect();
        for index in indices {
            if self.auto_save_eligible(index, cx) {
                let _ = self.start_auto_save(index, false, cx);
            }
        }
    }

    fn begin_auto_save(
        &mut self,
        index: usize,
        show_saving: bool,
        cx: &mut Context<Self>,
    ) -> StartAutoSave {
        if !self.preferences.auto_save {
            return StartAutoSave::NotApplicable;
        }
        let Some(target) = self.documents.get(index).cloned() else {
            return StartAutoSave::NotApplicable;
        };
        let (saving, kind, revision) = {
            let doc = target.read(cx);
            (doc.saving, auto_save_kind(doc), doc.revision)
        };
        if saving {
            return StartAutoSave::NotApplicable;
        }
        let Some(kind) = kind else {
            return StartAutoSave::NotApplicable;
        };
        let (meta, payload) = match kind {
            AutoSaveKind::File => {
                let (path, expected, game_index, tree) = {
                    let doc = target.read(cx);
                    let Some(path) = doc.path.clone().filter(|path| {
                        path.extension()
                            .is_some_and(|extension| extension.eq_ignore_ascii_case("pgn"))
                    }) else {
                        return StartAutoSave::NotApplicable;
                    };
                    (path, doc.file_state.clone(), doc.index, doc.tree.clone())
                };
                (
                    AutoSaveMeta {
                        target: target.clone(),
                        revision,
                        path: path.clone(),
                    },
                    AutoSavePayload::File {
                        path,
                        expected,
                        game_index,
                        tree,
                    },
                )
            }
            AutoSaveKind::Database => {
                let origin = target.read(cx).database.clone();
                let Some(origin) = origin else {
                    return StartAutoSave::NotApplicable;
                };
                if !origin.managed {
                    self.pause_auto_save(
                        &target,
                        AutoSaveFailure::ReadOnly(origin.path.clone()),
                        cx,
                    );
                    return StartAutoSave::Failed;
                }
                let tree = target.read(cx).tree.clone();
                let service = Arc::clone(&self.databases.service);
                (
                    AutoSaveMeta {
                        target: target.clone(),
                        revision,
                        path: origin.path.clone(),
                    },
                    AutoSavePayload::Database {
                        service,
                        path: origin.path,
                        game_id: origin.game_id,
                        tree,
                    },
                )
            }
        };
        target.update(cx, |doc, _| doc.saving = true);
        if show_saving {
            self.message = t("Saving…").into();
        }
        cx.notify();
        StartAutoSave::Started(Box::new(AutoSaveWork { meta, payload }))
    }

    fn start_auto_save(&mut self, index: usize, show_saving: bool, cx: &mut Context<Self>) -> bool {
        let started = Instant::now();
        let begin = self.begin_auto_save(index, show_saving, cx);
        perf::note_autosave_event(started.elapsed());
        let StartAutoSave::Started(work) = begin else {
            return false;
        };
        let AutoSaveWork { meta, payload } = *work;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { execute_auto_save(payload).await })
                .await;
            this.update(cx, |view, cx| {
                let started = Instant::now();
                view.apply_auto_save_result(meta, result, cx);
                perf::note_autosave_event(started.elapsed());
            })
            .ok();
        })
        .detach();
        true
    }

    /// Starts a background save for the active tab without waiting for it;
    /// used when switching tabs so the old tab flushes immediately while the
    /// new tab can be shown without blocking.
    pub(crate) fn start_auto_save_background(
        &mut self,
        index: usize,
        cx: &mut Context<Self>,
    ) -> bool {
        self.start_auto_save(index, false, cx)
    }

    fn apply_auto_save_result(
        &mut self,
        meta: AutoSaveMeta,
        result: AutoSaveResult,
        cx: &mut Context<Self>,
    ) -> AutoSaveOutcome {
        match result {
            AutoSaveResult::File(Ok((saved, collection))) => {
                meta.target.update(cx, |doc, _| {
                    doc.saving = false;
                    doc.saved = meta.revision;
                    doc.path = Some(saved.path.clone());
                    doc.file_state = Some(saved.fingerprint.clone());
                    doc.auto_save_paused = None;
                    if let Some(collection) = collection {
                        doc.source = Some(collection);
                    }
                });
                Self::recent_entry(&mut self.recent, saved.path.clone());
                self.message =
                    t("Saved {path}").replace("{path}", &saved.path.display().to_string());
                self.persist(cx);
                self.mark_session_dirty(cx);
                perf::note_notify();
                cx.notify();
                if meta.target.read(cx).dirty() {
                    self.schedule_auto_save(cx);
                }
                AutoSaveOutcome::Saved
            }
            AutoSaveResult::File(Err(error)) => {
                let failure = match error {
                    save::SaveError::ChangedOnDisk(path) => AutoSaveFailure::ChangedOnDisk(path),
                    save::SaveError::ReadOnly(path) => AutoSaveFailure::ReadOnly(path),
                    save::SaveError::Encoding(path) => AutoSaveFailure::Encoding(path),
                    save::SaveError::ContentLoss { path, fragments } => {
                        AutoSaveFailure::ContentLoss { path, fragments }
                    }
                    save::SaveError::Other(message) => AutoSaveFailure::Other {
                        path: Some(meta.path),
                        message,
                    },
                };
                self.pause_auto_save(&meta.target, failure, cx);
                AutoSaveOutcome::Failed
            }
            AutoSaveResult::Database(Ok(())) => {
                meta.target.update(cx, |doc, _| {
                    doc.saving = false;
                    doc.saved = meta.revision;
                    doc.auto_save_paused = None;
                });
                self.message = t("Saved to database").to_string();
                if self
                    .databases
                    .view
                    .as_ref()
                    .is_some_and(|state| state.path == meta.path)
                {
                    self.reload_current_view(cx);
                }
                self.mark_session_dirty(cx);
                perf::note_notify();
                cx.notify();
                if meta.target.read(cx).dirty() {
                    self.schedule_auto_save(cx);
                }
                AutoSaveOutcome::Saved
            }
            AutoSaveResult::Database(Err(error)) => {
                let message = format!("{}: {}", t("Database error"), db_error_text(&error));
                self.pause_auto_save(
                    &meta.target,
                    AutoSaveFailure::Other {
                        path: Some(meta.path),
                        message,
                    },
                    cx,
                );
                AutoSaveOutcome::Failed
            }
        }
    }

    fn pause_auto_save(
        &mut self,
        target: &Entity<Document>,
        failure: AutoSaveFailure,
        cx: &mut Context<Self>,
    ) {
        let message = Self::auto_save_failure_message(&failure);
        target.update(cx, |doc, _| {
            doc.saving = false;
            doc.auto_save_paused = Some(failure);
        });
        self.message = message;
        self.mark_session_dirty(cx);
        cx.notify();
    }

    fn show_saving_state(&mut self, cx: &mut Context<Self>) {
        if self.message != t("Saving…") {
            self.message = t("Saving…").into();
            cx.notify();
        }
    }

    fn prepare_flush_step(
        &mut self,
        action: &AutoSaveFlushAction,
        cx: &mut Context<Self>,
    ) -> FlushStep {
        match action {
            AutoSaveFlushAction::CloseTab { target } => {
                let Some(index) = self.documents.iter().position(|doc| doc == target) else {
                    return FlushStep::Complete;
                };
                if self.documents[index].read(cx).saving {
                    self.show_saving_state(cx);
                    return FlushStep::Wait;
                }
                if !self.dirty(index, cx) {
                    return FlushStep::Complete;
                }
                if self.auto_save_eligible(index, cx) {
                    return match self.begin_auto_save(index, true, cx) {
                        StartAutoSave::Started(work) => FlushStep::Save(work),
                        StartAutoSave::Failed => FlushStep::Abort,
                        StartAutoSave::NotApplicable => FlushStep::Complete,
                    };
                }
                FlushStep::Complete
            }
            AutoSaveFlushAction::CloseAll => {
                if self.documents.iter().any(|doc| doc.read(cx).saving) {
                    self.show_saving_state(cx);
                    return FlushStep::Wait;
                }
                let indices: Vec<usize> = (0..self.documents.len()).collect();
                for index in indices {
                    if self.auto_save_eligible(index, cx) {
                        return match self.begin_auto_save(index, true, cx) {
                            StartAutoSave::Started(work) => FlushStep::Save(work),
                            StartAutoSave::Failed => FlushStep::Abort,
                            StartAutoSave::NotApplicable => FlushStep::Complete,
                        };
                    }
                }
                FlushStep::Complete
            }
            AutoSaveFlushAction::SwitchGame { target, .. } => {
                let Some(index) = self.documents.iter().position(|doc| doc == target) else {
                    return FlushStep::Complete;
                };
                if self.documents[index].read(cx).saving {
                    self.show_saving_state(cx);
                    return FlushStep::Wait;
                }
                if !self.dirty(index, cx) {
                    return FlushStep::Complete;
                }
                if self.auto_save_eligible(index, cx) {
                    return match self.begin_auto_save(index, true, cx) {
                        StartAutoSave::Started(work) => FlushStep::Save(work),
                        StartAutoSave::Failed => FlushStep::Abort,
                        StartAutoSave::NotApplicable => FlushStep::Complete,
                    };
                }
                FlushStep::Complete
            }
        }
    }

    fn finish_auto_save_flush(
        &mut self,
        action: AutoSaveFlushAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.auto_save_flush_active = false;
        let mut window_removed = false;
        match action {
            AutoSaveFlushAction::CloseTab { target } => {
                if let Some(index) = self.documents.iter().position(|doc| doc == &target) {
                    if self.dirty(index, cx) {
                        self.remember_dialog_opener(window, cx);
                        self.confirm = Some(ConfirmState::new(ConfirmKind::CloseTab(index)));
                        self.focus_dialog_control(window, cx);
                        cx.notify();
                    } else {
                        self.discard(index, cx);
                    }
                }
            }
            AutoSaveFlushAction::CloseAll => {
                let dirty = (0..self.documents.len()).any(|index| self.dirty(index, cx));
                if dirty {
                    self.remember_dialog_opener(window, cx);
                    self.confirm = Some(ConfirmState::new(ConfirmKind::CloseAll));
                    self.focus_dialog_control(window, cx);
                    cx.notify();
                } else {
                    window_removed = true;
                    window.remove_window();
                }
            }
            AutoSaveFlushAction::SwitchGame {
                target,
                target_index,
            } => {
                if let Some(tab) = self.documents.iter().position(|doc| doc == &target) {
                    if self.dirty(tab, cx) {
                        self.confirm = Some(ConfirmState::new(ConfirmKind::SwitchGame {
                            tab,
                            target: target_index,
                        }));
                        cx.notify();
                    } else {
                        self.switch_game_in_tab(tab, target_index, cx);
                    }
                }
            }
        }
        if !window_removed && self.confirm.is_none() {
            self.schedule_auto_save(cx);
        }
    }

    fn abort_auto_save_flush(&mut self, cx: &mut Context<Self>) {
        self.auto_save_flush_active = false;
        self.schedule_auto_save(cx);
        cx.notify();
    }

    /// Flushes auto-saveable dirty tabs in the background before performing
    /// `action` on the UI thread. The window stays responsive and displays a
    /// "Saving…" state while the flush is in flight.
    pub(crate) fn start_auto_save_flush(
        &mut self,
        action: AutoSaveFlushAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.auto_save_flush_active || self.confirm.is_some() {
            return false;
        }
        if self
            .documents
            .get(self.game)
            .is_some_and(|doc| !doc.read(cx).is_play())
        {
            let _ = self.remember_note(cx);
        }
        self.auto_save_flush_active = true;
        self.cancel_auto_save();
        self.show_saving_state(cx);
        let executor = cx.background_executor().clone();
        cx.spawn_in(window, async move |this, cx| {
            loop {
                let step =
                    this.update_in(cx, |view, _window, cx| view.prepare_flush_step(&action, cx));
                let Ok(step) = step else {
                    return;
                };
                match step {
                    FlushStep::Wait => {
                        executor.timer(Duration::from_millis(10)).await;
                    }
                    FlushStep::Save(work) => {
                        let AutoSaveWork { meta, payload } = *work;
                        let result = cx
                            .background_spawn(async move { execute_auto_save(payload).await })
                            .await;
                        let applied = this.update_in(cx, |view, _window, cx| {
                            view.apply_auto_save_result(meta, result, cx)
                        });
                        match applied {
                            Ok(AutoSaveOutcome::Saved) => {}
                            Ok(AutoSaveOutcome::Failed) | Err(_) => {
                                let _ = this.update_in(cx, |view, _window, cx| {
                                    view.abort_auto_save_flush(cx);
                                });
                                return;
                            }
                        }
                    }
                    FlushStep::Complete => {
                        let _ = this.update_in(cx, |view, window, cx| {
                            view.finish_auto_save_flush(action, window, cx);
                        });
                        return;
                    }
                    FlushStep::Abort => {
                        let _ = this.update_in(cx, |view, _window, cx| {
                            view.abort_auto_save_flush(cx);
                        });
                        return;
                    }
                }
            }
        })
        .detach();
        true
    }

    pub(crate) fn auto_save_failure_message(failure: &AutoSaveFailure) -> String {
        match failure {
            AutoSaveFailure::ChangedOnDisk(path) => {
                t(crate::brand::EXTERNAL_CHANGE_MESSAGE)
                    .replace("{path}", &path.display().to_string())
            }
            AutoSaveFailure::ReadOnly(path) => {
                t("{path} is read-only. Use Save As to save a copy.")
                    .replace("{path}", &path.display().to_string())
            }
            AutoSaveFailure::Encoding(path) => {
                t("{path} is stored in a legacy text encoding that cannot represent some characters in this game. Use Save As to save a copy in UTF-8.")
                    .replace("{path}", &path.display().to_string())
            }
            AutoSaveFailure::ContentLoss { path, fragments } => {
                save::content_loss_message(path, fragments)
            }
            AutoSaveFailure::Other { message, .. } => message.clone(),
        }
    }

    pub(crate) fn auto_save_paused_target(&self, cx: &App) -> Option<(usize, AutoSaveFailure)> {
        if let Some(doc) = self.documents.get(self.game).map(|doc| doc.read(cx))
            && let Some(failure) = &doc.auto_save_paused
        {
            return Some((self.game, failure.clone()));
        }
        self.documents.iter().enumerate().find_map(|(index, doc)| {
            doc.read(cx)
                .auto_save_paused
                .clone()
                .map(|failure| (index, failure))
        })
    }

    pub(crate) fn auto_save_notice(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        if !self.preferences.auto_save {
            return None;
        }
        let (index, failure) = self.auto_save_paused_target(cx)?;
        let message = Self::auto_save_failure_message(&failure);
        let can_overwrite = failure.can_overwrite();
        let mut notice = div()
            .id("auto-save-notice")
            .debug_selector(|| "auto-save-notice".into())
            .absolute()
            .bottom(px(42.))
            .right(px(16.))
            .w(px(390.))
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(theme::SPACE_MD))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::warning())
            .bg(theme::surface())
            .shadow_lg()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(8.))
                    .child(crate::ui::icon("alert-triangle", 18., theme::warning()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::text())
                            .child(format!("{}: {}", t("Auto-save paused"), message)),
                    ),
            );
        let save_as = crate::ui::button_as("auto-save-save-as", "Save As…", "Save As…")
            .debug_selector(|| "auto-save-save-as".into())
            .on_click(cx.listener(move |view, _, window, cx| {
                if view.confirm.is_some() || view.file_dialog.is_some() {
                    return;
                }
                view.save_as_document(index, false, window, None, cx);
            }));
        let mut actions = div().flex().items_center().justify_end().gap(px(8.));
        if can_overwrite {
            let overwrite = crate::ui::button_as("auto-save-overwrite", "Overwrite", "Overwrite")
                .debug_selector(|| "auto-save-overwrite".into())
                .on_click(cx.listener(move |view, _, window, cx| {
                    if view.confirm.is_some() || view.file_dialog.is_some() {
                        return;
                    }
                    view.save_document_in_place(index, true, window, None, cx);
                }));
            actions = actions.child(overwrite);
        }
        actions = actions.child(save_as);
        notice = notice.child(actions);
        Some(notice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;
    use gpui::{Entity, TestAppContext, VisualTestContext};
    use std::path::Path;
    use std::time::{Duration, Instant};

    fn wait_until(
        cx: &mut VisualTestContext,
        workspace: &Entity<Workspace>,
        mut check: impl FnMut(&Workspace, &App) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, app| check(view, app)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for auto-save state"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn open_workspace<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        cx.update(bind_keys);
        let profile = profile.to_path_buf();
        cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile);
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.preferences.flip_board_after_move = false;
            view.focus.focus(window, cx);
            view
        })
    }

    fn load_file(workspace: &Entity<Workspace>, cx: &mut VisualTestContext, path: &Path) {
        workspace.update(cx, |view, cx| {
            view.load_game(Some(path.to_path_buf()), 0, cx)
        });
        wait_until(cx, workspace, |view, cx| {
            view.documents[view.game].read(cx).path.as_deref() == Some(path)
        });
    }

    fn edit_comment(workspace: &Entity<Workspace>, cx: &mut VisualTestContext, text: &str) {
        workspace.update(cx, |view, cx| {
            view.change(
                |tree| {
                    let _ = tree.set_comment(text.to_string());
                },
                cx,
            );
        });
    }

    fn advance(cx: &mut VisualTestContext, millis: u64) {
        cx.executor().advance_clock(Duration::from_millis(millis));
        cx.run_until_parked();
    }

    #[gpui::test]
    fn debounces_and_coalesces_multiple_edits(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("game.pgn");
        let original =
            "[Event \"One\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"*\"]\n\n1. e4 *\n";
        std::fs::write(&path, original).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &path);
        assert!(workspace.read_with(cx, |view, _| view.preferences.auto_save));

        edit_comment(&workspace, cx, "first edit");
        assert!(workspace.read_with(cx, |view, cx| view.dirty(view.game, cx)));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        advance(cx, 500);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        edit_comment(&workspace, cx, "second edit");
        advance(cx, 500);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        advance(cx, 600);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("second edit"), "{saved}");
        assert!(!saved.contains("first edit"), "{saved}");
        workspace.read_with(cx, |view, cx| {
            assert!(!view.dirty(view.game, cx));
            assert!(
                view.documents[view.game]
                    .read(cx)
                    .auto_save_paused
                    .is_none()
            );
        });
        assert!(cx.debug_bounds("auto-save-notice").is_none());
    }

    #[gpui::test]
    fn multi_game_auto_save_keeps_other_games_byte_identical(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("multi.pgn");
        let first = "[Event \"One\"]\r\n[White \"A\"]\r\n[Result \"*\"]\r\n\r\n1. e4 {keep\r\ncomment} e5 *\r\n\r\n";
        let second =
            "[Event \"Two\"]\n[White \"B\"]  \n[Result \"*\"]\n\n  1.   d4\t{odd   space} d5 *\n\n";
        let third = "[Event \"Three\"]\n[White \"C\"]\n[Result \"*\"]\n\n1. c4 c5 *\n";
        std::fs::write(&path, format!("{first}{second}{third}")).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| view.load_game(Some(path.clone()), 1, cx));
        wait_until(cx, &workspace, |view, cx| {
            view.documents[view.game].read(cx).path.as_deref() == Some(path.as_path())
                && view.documents[view.game].read(cx).index == 1
        });
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| doc.tree.select(2));
            view.play("Nc3", cx);
        });
        advance(cx, 1100);
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(
            updated.starts_with(first),
            "game 1 bytes changed: {updated:?}"
        );
        assert!(
            updated.ends_with(third),
            "game 3 bytes changed: {updated:?}"
        );
        assert!(updated.contains("Nc3"), "{updated}");
        workspace.read_with(cx, |view, cx| {
            assert!(!view.dirty(view.game, cx));
            assert!(
                view.documents[view.game]
                    .read(cx)
                    .auto_save_paused
                    .is_none()
            );
        });
    }

    #[gpui::test]
    fn external_change_pauses_with_notice_and_explicit_overwrite(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("game.pgn");
        std::fs::write(&path, "[Event \"One\"]\n\n1. e4 *\n").unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &path);
        edit_comment(&workspace, cx, "first edit");
        let external = "[White \"Changed\"]\n\n1. d4 *\n";
        std::fs::write(&path, external).unwrap();
        advance(cx, 1100);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), external);
        workspace.read_with(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(matches!(
                view.documents[view.game].read(cx).auto_save_paused,
                Some(crate::document::AutoSaveFailure::ChangedOnDisk(_))
            ));
            assert!(
                view.message.contains("modified outside"),
                "{}",
                view.message
            );
        });
        assert!(cx.debug_bounds("auto-save-notice").is_some());
        assert!(cx.debug_bounds("auto-save-save-as").is_some());
        assert!(cx.debug_bounds("auto-save-overwrite").is_some());
        assert!(cx.debug_bounds("file-dialog").is_none());

        // More typing while paused must not retry or write.
        edit_comment(&workspace, cx, "second edit");
        advance(cx, 1500);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), external);
        workspace.read_with(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(
                view.documents[view.game]
                    .read(cx)
                    .auto_save_paused
                    .is_some()
            );
        });
        assert!(cx.debug_bounds("auto-save-notice").is_some());

        // Explicit Overwrite click resolves the notice.
        let overwrite = cx.debug_bounds("auto-save-overwrite").unwrap().center();
        cx.simulate_click(overwrite, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, cx| {
            !view.dirty(view.game, cx)
                && view.documents[view.game]
                    .read(cx)
                    .auto_save_paused
                    .is_none()
        });
        let overwritten = std::fs::read_to_string(&path).unwrap();
        assert!(overwritten.contains("second edit"), "{overwritten}");
        assert!(!overwritten.contains("Changed"), "{overwritten}");
        assert!(cx.debug_bounds("auto-save-notice").is_none());
    }

    #[gpui::test]
    fn read_only_auto_save_pauses_without_dialog_or_write(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("readonly.pgn");
        let original = "[Event \"One\"]\n\n1. e4 *\n";
        std::fs::write(&path, original).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &path);
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        edit_comment(&workspace, cx, "edit");
        advance(cx, 1100);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        workspace.read_with(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(matches!(
                view.documents[view.game].read(cx).auto_save_paused,
                Some(crate::document::AutoSaveFailure::ReadOnly(_))
            ));
        });
        assert!(cx.debug_bounds("auto-save-notice").is_some());
        assert!(cx.debug_bounds("auto-save-save-as").is_some());
        assert!(cx.debug_bounds("auto-save-overwrite").is_none());
        assert!(cx.debug_bounds("file-dialog").is_none());

        edit_comment(&workspace, cx, "edit again");
        advance(cx, 1500);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        }
    }

    #[gpui::test]
    fn untitled_tabs_are_never_auto_saved(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| view.play("e4", cx));
        advance(cx, 1500);
        workspace.read_with(cx, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            assert!(doc.path.is_none());
            assert!(doc.database.is_none());
            assert!(view.dirty(view.game, cx));
            assert!(doc.auto_save_paused.is_none());
        });
        assert!(cx.debug_bounds("auto-save-notice").is_none());

        // Play tabs are never auto-saved either.
        workspace.update(cx, |view, cx| {
            view.open_play_tab(cx);
            view.play("e4", cx);
        });
        advance(cx, 1500);
        workspace.read_with(cx, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            assert!(doc.is_play());
            assert!(doc.path.is_none());
            assert!(doc.database.is_none());
            assert!(doc.auto_save_paused.is_none());
        });
        assert!(cx.debug_bounds("auto-save-notice").is_none());
    }

    #[gpui::test]
    fn toggle_off_stops_auto_save_and_keeps_dirty_close_prompt(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("game.pgn");
        let original = "[Event \"One\"]\n\n1. e4 *\n";
        std::fs::write(&path, original).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &path);
        edit_comment(&workspace, cx, "edit");
        workspace.update(cx, |view, cx| {
            view.preferences.auto_save = false;
            view.schedule_auto_save(cx);
        });
        advance(cx, 1500);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        workspace.read_with(cx, |view, cx| {
            assert!(view.dirty(view.game, cx));
            assert!(
                view.documents[view.game]
                    .read(cx)
                    .auto_save_paused
                    .is_none()
            );
        });

        // With auto-save off, closing a dirty file-backed tab still prompts.
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        let cancel = cx.debug_bounds("confirm-cancel").unwrap().center();
        cx.simulate_click(cancel, Default::default());
        cx.run_until_parked();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert!(cx.debug_bounds("confirm-dialog").is_none());

        // Turning it back on resumes saving on the next edit.
        workspace.update(cx, |view, cx| {
            view.preferences.auto_save = true;
            view.schedule_auto_save(cx);
        });
        edit_comment(&workspace, cx, "after toggle");
        advance(cx, 1100);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("after toggle")
        );
    }

    #[gpui::test]
    fn close_and_game_switch_flush_without_prompt(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("games.pgn");
        std::fs::write(
            &path,
            "[Event \"One\"]\n[Result \"*\"]\n\n1. e4 *\n\n[Event \"Two\"]\n[Result \"*\"]\n\n1. d4 *\n",
        )
        .unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &path);
        edit_comment(&workspace, cx, "edit");
        // Game switch flushes immediately.
        cx.simulate_keystrokes("pagedown");
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("edit"), "{saved}");
        workspace.read_with(cx, |view, cx| {
            assert!(!view.dirty(view.game, cx));
            assert_eq!(view.documents[view.game].read(cx).index, 1);
        });

        // Dirty close flushes and closes without a prompt.
        edit_comment(&workspace, cx, "second edit");
        cx.simulate_keystrokes(shortcut!("w"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("second edit"), "{saved}");
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.tree(cx), &ec_domain::Tree::default());
        });
    }

    #[gpui::test]
    fn quit_flushes_all_dirty_file_tabs(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let first = docs.path().join("one.pgn");
        let second = docs.path().join("two.pgn");
        std::fs::write(&first, "[Event \"One\"]\n\n1. e4 *\n").unwrap();
        std::fs::write(&second, "[Event \"Two\"]\n\n1. d4 *\n").unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &first);
        edit_comment(&workspace, cx, "one edit");
        // Load the second file into a new tab; both remain dirty.
        load_file(&workspace, cx, &second);
        edit_comment(&workspace, cx, "two edit");
        workspace.read_with(cx, |view, cx| {
            let dirty_count = (0..view.documents.len())
                .filter(|&index| view.dirty(index, cx))
                .count();
            assert_eq!(dirty_count, 2);
        });
        workspace.update_in(cx, |view, window, cx| {
            // The close request is deferred until the background flush ends.
            assert!(!view.request_close(true, window, cx));
            assert_eq!(view.message, t("Saving…"));
        });
        wait_until(cx, &workspace, |view, cx| {
            !view.dirty(0, cx)
                && !view.dirty(1, cx)
                && !view.auto_save_flush_active
                && !view.documents.iter().any(|doc| doc.read(cx).saving)
        });
        assert!(
            std::fs::read_to_string(&first)
                .unwrap()
                .contains("one edit")
        );
        assert!(
            std::fs::read_to_string(&second)
                .unwrap()
                .contains("two edit")
        );
    }

    #[gpui::test]
    fn concurrent_edit_during_save_keeps_newer_revision_dirty_and_saves_it_next(
        cx: &mut TestAppContext,
    ) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("game.pgn");
        let original = "[Event \"One\"]\n\n1. e4 *\n";
        std::fs::write(&path, original).unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &path);
        edit_comment(&workspace, cx, "first edit");
        workspace.update(cx, |view, cx| {
            // Start the background save for revision 1 and edit again before
            // the background task can apply its result.
            view.run_pending_auto_saves(cx);
            assert!(view.documents[view.game].read(cx).saving);
            view.change(
                |tree| {
                    let _ = tree.set_comment("second edit".into());
                },
                cx,
            );
        });
        wait_until(cx, &workspace, |view, cx| {
            !view.documents[view.game].read(cx).saving
        });
        let first_save = std::fs::read_to_string(&path).unwrap();
        assert!(first_save.contains("first edit"), "{first_save}");
        assert!(!first_save.contains("second edit"), "{first_save}");
        workspace.read_with(cx, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            assert!(doc.saved < doc.revision);
            assert!(view.dirty(view.game, cx));
            assert!(doc.auto_save_paused.is_none());
        });
        // The newer revision is saved by the next debounced auto-save.
        advance(cx, 1100);
        wait_until(cx, &workspace, |view, cx| {
            !view.dirty(view.game, cx) && !view.documents[view.game].read(cx).saving
        });
        let second_save = std::fs::read_to_string(&path).unwrap();
        assert!(second_save.contains("second edit"), "{second_save}");
        assert!(!second_save.contains("first edit"), "{second_save}");
    }

    #[gpui::test]
    fn close_while_saving_waits_then_closes_without_prompt(cx: &mut TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let path = docs.path().join("game.pgn");
        std::fs::write(&path, "[Event \"One\"]\n\n1. e4 *\n").unwrap();
        let (workspace, cx) = open_workspace(cx, profile.path());
        load_file(&workspace, cx, &path);
        edit_comment(&workspace, cx, "edit while closing");
        workspace.update(cx, |view, cx| {
            view.run_pending_auto_saves(cx);
            assert!(view.documents[view.game].read(cx).saving);
        });
        workspace.update_in(cx, |view, window, cx| {
            assert!(!view.request_close_tab(view.game, window, cx));
            assert_eq!(view.message, t("Saving…"));
        });
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        wait_until(cx, &workspace, |view, cx| {
            view.documents.len() == 1
                && view.tree(cx) == &ec_domain::Tree::default()
                && !view.auto_save_flush_active
        });
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("edit while closing"), "{saved}");
        assert!(cx.debug_bounds("confirm-dialog").is_none());
    }
}

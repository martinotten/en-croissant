//! Auto-save for file-backed and database-origin analysis tabs.
//!
//! Mirrors React `BoardAnalysis.tsx`: when `preferences.auto_save` is on, a
//! dirty analysis tab with a persistent origin is saved after a short debounce
//! (and flushed before close/quit/game switch). File tabs use the exact same
//! `save::save_in_place` path as Ctrl/Cmd+S. Failures never open dialogs
//! unprompted: they pause auto-save for that tab and show one non-modal notice
//! with explicit Save As… / Overwrite actions.

use crate::Workspace;
use crate::document::{AutoSaveFailure, Document};
use crate::i18n::text as t;
use crate::save;
use crate::theme;
use gpui::{App, Context, Div, MouseButton, Stateful, div, prelude::*, px};
use std::sync::Arc;
use std::time::Duration;

pub(crate) const AUTO_SAVE_DEBOUNCE_MS: u64 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoSaveKind {
    File,
    Database,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutoSaveActionOutcome {
    Clean,
    Saved,
    NotApplicable,
    Failed,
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

impl Workspace {
    fn auto_save_eligible(&self, index: usize, cx: &App) -> bool {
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
        if !self.preferences.auto_save || !self.has_pending_auto_save(cx) {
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
        if !self.preferences.auto_save || self.confirm.is_some() || self.file_dialog.is_some() {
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
            if !self.auto_save_eligible(index, cx) {
                continue;
            }
            match auto_save_kind(self.documents[index].read(cx)) {
                Some(AutoSaveKind::File) => {
                    self.auto_save_file_sync(index, cx);
                }
                Some(AutoSaveKind::Database) => {
                    self.auto_save_database_sync(index, cx);
                }
                None => {}
            }
        }
    }

    fn pause_auto_save(
        &mut self,
        target: &gpui::Entity<Document>,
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

    fn auto_save_file_sync(&mut self, index: usize, cx: &mut Context<Self>) -> bool {
        let Some(target) = self.documents.get(index).cloned() else {
            return false;
        };
        let (path, expected, game_index, tree, revision) = {
            let doc = target.read(cx);
            let Some(path) = doc.path.clone().filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("pgn"))
            }) else {
                return false;
            };
            (
                path,
                doc.file_state.clone(),
                doc.index,
                doc.tree.clone(),
                doc.revision,
            )
        };
        target.update(cx, |doc, _| doc.saving = true);
        let result = match expected.as_ref() {
            Some(expected) => save::save_in_place(&path, expected, game_index, &tree),
            None => Err(save::SaveError::ChangedOnDisk(path.clone())),
        };
        match result {
            Ok(saved) => {
                let collection = crate::collection::Collection::open(saved.path.clone())
                    .ok()
                    .map(Arc::new);
                target.update(cx, |doc, _| {
                    doc.saving = false;
                    doc.saved = revision;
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
                cx.notify();
                if target.read(cx).dirty() {
                    self.schedule_auto_save(cx);
                }
                true
            }
            Err(error) => {
                let failure = match error {
                    save::SaveError::ChangedOnDisk(path) => AutoSaveFailure::ChangedOnDisk(path),
                    save::SaveError::ReadOnly(path) => AutoSaveFailure::ReadOnly(path),
                    save::SaveError::Encoding(path) => AutoSaveFailure::Encoding(path),
                    save::SaveError::Other(message) => AutoSaveFailure::Other {
                        path: Some(path.clone()),
                        message,
                    },
                };
                self.pause_auto_save(&target, failure, cx);
                false
            }
        }
    }

    fn auto_save_database_sync(&mut self, index: usize, cx: &mut Context<Self>) -> bool {
        let Some(target) = self.documents.get(index).cloned() else {
            return false;
        };
        let Some(origin) = target.read(cx).database.clone() else {
            return false;
        };
        if !origin.managed {
            self.pause_auto_save(&target, AutoSaveFailure::ReadOnly(origin.path.clone()), cx);
            return false;
        }
        let (tree, revision) = {
            let doc = target.read(cx);
            (doc.tree.clone(), doc.revision)
        };
        let pgn = tree.to_pgn();
        target.update(cx, |doc, _| doc.saving = true);
        let result = {
            let service = Arc::clone(&self.databases.service);
            service.runtime.block_on(service.db.write_db_game(
                origin.path.clone(),
                origin.game_id,
                pgn,
            ))
        };
        match result {
            Ok(()) => {
                target.update(cx, |doc, _| {
                    doc.saving = false;
                    doc.saved = revision;
                    doc.auto_save_paused = None;
                });
                self.message = t("Saved to database").to_string();
                if self
                    .databases
                    .view
                    .as_ref()
                    .is_some_and(|state| state.path == origin.path)
                {
                    self.reload_current_view(cx);
                }
                self.mark_session_dirty(cx);
                cx.notify();
                if target.read(cx).dirty() {
                    self.schedule_auto_save(cx);
                }
                true
            }
            Err(error) => {
                self.pause_auto_save(
                    &target,
                    AutoSaveFailure::Other {
                        path: Some(origin.path.clone()),
                        message: format!("{}: {}", t("Database error"), error),
                    },
                    cx,
                );
                false
            }
        }
    }

    /// Attempts an immediate auto-save for close/quit/game-switch flush.
    pub(crate) fn try_auto_save_for_action(
        &mut self,
        index: usize,
        cx: &mut Context<Self>,
    ) -> AutoSaveActionOutcome {
        if index >= self.documents.len() {
            return AutoSaveActionOutcome::NotApplicable;
        }
        if !self.dirty(index, cx) {
            return AutoSaveActionOutcome::Clean;
        }
        if !self.preferences.auto_save {
            return AutoSaveActionOutcome::NotApplicable;
        }
        {
            let doc = self.documents[index].read(cx);
            if auto_save_kind(doc).is_none() || doc.auto_save_paused.is_some() || doc.saving {
                return AutoSaveActionOutcome::NotApplicable;
            }
        }
        if index == self.game && !self.remember_note(cx) {
            return AutoSaveActionOutcome::NotApplicable;
        }
        let kind = auto_save_kind(self.documents[index].read(cx));
        let saved = match kind {
            Some(AutoSaveKind::File) => self.auto_save_file_sync(index, cx),
            Some(AutoSaveKind::Database) => self.auto_save_database_sync(index, cx),
            None => false,
        };
        if saved && !self.dirty(index, cx) {
            AutoSaveActionOutcome::Saved
        } else if self.documents[index].read(cx).auto_save_paused.is_some() {
            AutoSaveActionOutcome::Failed
        } else {
            AutoSaveActionOutcome::NotApplicable
        }
    }

    /// Flushes every eligible dirty tab before closing the window/application.
    /// Returns false when an attempted auto-save failed and the window must
    /// stay open so the user can resolve the notice.
    pub(crate) fn flush_auto_save_all(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.preferences.auto_save {
            return true;
        }
        if self
            .documents
            .get(self.game)
            .is_some_and(|doc| !doc.read(cx).is_play())
        {
            let _ = self.remember_note(cx);
        }
        let indices: Vec<usize> = (0..self.documents.len()).collect();
        let mut ok = true;
        for index in indices {
            if !self.dirty(index, cx) {
                continue;
            }
            match self.try_auto_save_for_action(index, cx) {
                AutoSaveActionOutcome::Failed => ok = false,
                AutoSaveActionOutcome::Clean
                | AutoSaveActionOutcome::Saved
                | AutoSaveActionOutcome::NotApplicable => {}
            }
        }
        ok
    }

    pub(crate) fn flush_auto_save_on_quit(&mut self, cx: &mut Context<Self>) {
        self.cancel_auto_save();
        if !self.preferences.auto_save {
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
            if !self.dirty(index, cx) {
                continue;
            }
            let _ = self.try_auto_save_for_action(index, cx);
        }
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
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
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
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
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
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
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
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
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
        let profile = tempfile::tempdir().unwrap();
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
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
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
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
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
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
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
            assert!(view.request_close(true, window, cx));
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
        workspace.read_with(cx, |view, cx| {
            assert!(!view.dirty(0, cx));
            assert!(!view.dirty(1, cx));
        });
    }
}

use super::*;
use crate::autosave::AutoSaveFlushAction;
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{activate_with_key, button, danger_button, icon_button, primary_button};
use gpui::{ClipboardItem, Context, Entity, MouseButton, Stateful, Window, div, prelude::*, px};

pub(crate) struct TabRename {
    pub index: usize,
    pub field: Entity<TextField>,
    pub original: Option<String>,
    pub last_text: String,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct TabMenu {
    pub index: usize,
    pub x: f32,
    pub y: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfirmKind {
    CloseTab(usize),
    CloseAll,
    SwitchGame { tab: usize, target: usize },
    ClearData,
}

#[derive(Clone, Debug)]
pub(crate) struct ConfirmState {
    pub kind: ConfirmKind,
    pub saving: bool,
    pub error: Option<String>,
}

impl ConfirmState {
    pub(crate) fn new(kind: ConfirmKind) -> Self {
        Self {
            kind,
            saving: false,
            error: None,
        }
    }
}

pub(crate) type SaveCallback =
    Box<dyn FnOnce(&mut Workspace, &mut Window, bool, &mut Context<Workspace>)>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FileDialogKind {
    ChangedOnDisk {
        index: usize,
        path: PathBuf,
    },
    ReadOnly {
        index: usize,
        path: PathBuf,
    },
    Encoding {
        index: usize,
        path: PathBuf,
    },
    ContentLoss {
        index: usize,
        path: PathBuf,
        fragments: Vec<String>,
    },
}

pub(crate) struct FileDialogState {
    pub(crate) kind: FileDialogKind,
    pub(crate) saving: bool,
    pub(crate) error: Option<String>,
    on_done: Option<SaveCallback>,
}

impl Workspace {
    pub(super) fn recent_entry(entries: &mut Vec<PathBuf>, path: PathBuf) {
        entries.retain(|p| p != &path);
        entries.insert(0, path);
        entries.truncate(10);
    }

    pub(crate) fn add_tab(&mut self, doc: Document, cx: &mut Context<Self>) {
        if !self.remember_note(cx) {
            return;
        }
        self.report_dialog = None;
        self.game = self.documents.len();
        let entity = cx.new(|_| doc);
        self.observe_document(&entity, cx);
        self.documents.push(entity);
        self.refresh(true, cx);
    }

    /// Whether the active tab is the per-tab "New Tab" chooser.
    #[cfg(test)]
    pub(crate) fn active_is_new_tab(&self, cx: &App) -> bool {
        self.documents
            .get(self.game)
            .is_some_and(|doc| doc.read(cx).new_tab)
    }

    /// Converts the active "New Tab" in place (keeping tab identity and
    /// order), or adds a new tab when conversion was not requested from a
    /// New Tab. Used by URL imports and file loading initiated from the
    /// chooser.
    pub(crate) fn add_or_convert_new_tab(&mut self, mut doc: Document, cx: &mut Context<Self>) {
        self.panel_tab = self.default_panel_tab();
        if let Some(entity) = self.documents.get(self.game).cloned()
            && entity.read(cx).is_untouched_new_tab()
        {
            let saved_id = entity.read(cx).saved_tab_id.clone();
            doc.saved_tab_id = saved_id;
            self.report_dialog = None;
            entity.update(cx, |slot, _| *slot = doc);
            self.refresh(true, cx);
        } else {
            self.add_tab(doc, cx);
        }
    }

    /// Converts the active New Tab into an empty analysis board in place.
    pub(crate) fn convert_new_tab_to_analysis(
        &mut self,
        title: Option<&'static str>,
        cx: &mut Context<Self>,
    ) {
        if let Some(entity) = self.documents.get(self.game).cloned()
            && entity.read(cx).new_tab
        {
            entity.update(cx, |doc, _| {
                doc.new_tab = false;
                if let Some(title) = title {
                    doc.custom_title = Some(crate::i18n::text(title).to_string());
                }
            });
            self.page = Page::Board;
            self.panel_tab = self.default_panel_tab();
            self.refresh(true, cx);
        }
    }

    /// Opens the Puzzles page from the New Tab card, converting the tab in
    /// place so returning to the board does not show the chooser again.
    pub(crate) fn open_puzzles_from_new_tab(&mut self, cx: &mut Context<Self>) {
        if let Some(entity) = self.documents.get(self.game).cloned()
            && entity.read(cx).new_tab
        {
            entity.update(cx, |doc, _| {
                doc.new_tab = false;
                doc.custom_title = Some(crate::i18n::text("Puzzle Training").to_string());
            });
            self.page = Page::Board;
            self.refresh(true, cx);
        }
        self.navigate_sidebar(Page::Puzzles, cx);
    }

    pub(super) fn switch(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.documents.len() || !self.remember_note(cx) {
            return;
        }
        if index != self.game && self.game < self.documents.len() {
            self.start_auto_save_background(self.game, cx);
        }
        self.load = None;
        self.report_dialog = None;
        if self.comparison.as_ref() == Some(&self.documents[index]) {
            self.comparison = Some(self.documents[self.game].clone());
        }
        self.game = index;
        self.refresh(true, cx);
    }

    pub(super) fn dirty(&self, index: usize, cx: &App) -> bool {
        let Some(doc) = self.documents.get(index).map(|doc| doc.read(cx)) else {
            return false;
        };
        if doc.is_play() {
            return false;
        }
        doc.dirty() || (self.game == index && self.editor.read(cx).text() != doc.note())
    }

    pub(super) fn new_game(&mut self, _: &New, _: &mut Window, cx: &mut Context<Self>) {
        self.add_tab(Document::new_tab_home(), cx);
    }
    pub(super) fn next(&mut self, _: &NextTab, _: &mut Window, cx: &mut Context<Self>) {
        if self.documents.len() > 1 {
            self.switch((self.game + 1) % self.documents.len(), cx);
        }
    }
    pub(super) fn previous(&mut self, _: &PreviousTab, _: &mut Window, cx: &mut Context<Self>) {
        if self.documents.len() > 1 {
            self.switch(
                (self.game + self.documents.len() - 1) % self.documents.len(),
                cx,
            );
        }
    }
    pub(super) fn reorder(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.documents.len() || index == self.game {
            return;
        }
        self.documents.swap(self.game, index);
        self.game = index;
        self.analyse(cx);
        self.mark_session_dirty(cx);
        cx.notify();
    }
    pub(super) fn left(&mut self, _: &MoveLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.reorder(self.game.saturating_sub(1), cx);
    }
    pub(super) fn right(&mut self, _: &MoveRight, _: &mut Window, cx: &mut Context<Self>) {
        self.reorder(self.game + 1, cx);
    }

    /// Moves a tab to another position (drag reorder), keeping the active
    /// document selected.
    pub(crate) fn move_tab(&mut self, from: usize, to: usize, cx: &mut Context<Self>) {
        if from >= self.documents.len() || to >= self.documents.len() || from == to {
            return;
        }
        let active = self.documents[self.game].clone();
        let moved = self.documents.remove(from);
        self.documents.insert(to, moved);
        self.game = self
            .documents
            .iter()
            .position(|doc| *doc == active)
            .unwrap_or(0);
        self.analyse(cx);
        self.mark_session_dirty(cx);
        cx.notify();
    }

    /// Selects a tab by its 1-based position (9 selects the last tab), using
    /// the same clamping as React's `selectTab`.
    pub(crate) fn select_tab_ordinal(&mut self, digit: usize, cx: &mut Context<Self>) {
        if !(1..=9).contains(&digit) || self.documents.is_empty() {
            return;
        }
        let index = if digit == 9 {
            self.documents.len() - 1
        } else {
            (digit - 1).min(self.documents.len() - 1)
        };
        self.switch(index, cx);
    }

    pub(crate) fn duplicate_tab(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.documents.len() || !self.remember_note(cx) {
            return;
        }
        if let Some(play) = self.documents[index].read(cx).play.clone() {
            let snapshot = play.read(cx).snapshot_for_new_game(cx);
            let entity = self.play_document_from_snapshot(snapshot, None, cx);
            let new_index = self.documents.len();
            self.observe_document(&entity, cx);
            self.documents.push(entity);
            self.game = new_index;
            self.refresh(true, cx);
            return;
        }
        let copy = self.documents[index].read(cx).duplicate();
        let Some(copy) = copy else {
            self.message = t("Playing tabs can't be duplicated.").into();
            cx.notify();
            return;
        };
        let new_index = self.documents.len();
        let entity = cx.new(|_| copy);
        self.observe_document(&entity, cx);
        self.documents.push(entity);
        self.game = new_index;
        self.refresh(true, cx);
    }

    pub(crate) fn begin_rename_tab(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.documents.len() {
            return;
        }
        let (title, original) = {
            let doc = self.documents[index].read(cx);
            (doc.title(cx), doc.custom_title.clone())
        };
        let weak = cx.weak_entity();
        let enter_weak = weak.clone();
        let escape_weak = weak.clone();
        let change_weak = weak;
        let field = cx.new(|cx| {
            TextField::new(cx, "")
                .with_identity("tab-rename-input", "Rename tab")
                .without_icon()
                .with_on_enter(move |window, cx| {
                    let weak = enter_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.finish_rename_tab(true, window, cx);
                        });
                    });
                })
                .with_on_escape(move |window, cx| {
                    let weak = escape_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.finish_rename_tab(false, window, cx);
                        });
                    });
                })
                .with_on_change(move |text, cx| {
                    let weak = change_weak.clone();
                    cx.defer(move |cx| {
                        let _ = weak.update(cx, |view, cx| {
                            if let Some(rename) = view.tab_rename.as_mut() {
                                rename.last_text = text.clone();
                                let index = rename.index;
                                if index < view.documents.len() {
                                    view.documents[index]
                                        .update(cx, |doc, _| doc.custom_title = Some(text));
                                }
                            }
                            cx.notify();
                        });
                    });
                })
        });
        self.tab_menu = None;
        self.tab_rename = Some(TabRename {
            index,
            field: field.clone(),
            original,
            last_text: title.clone(),
        });
        field.update(cx, |field, cx| field.set_text(title, cx));
        field.update(cx, |field, cx| field.focus_select_all(window, cx));
        cx.notify();
    }

    pub(crate) fn finish_rename_tab(
        &mut self,
        commit: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(rename) = self.tab_rename.take() else {
            return;
        };
        if !commit && rename.index < self.documents.len() {
            self.documents[rename.index].update(cx, |doc, _| {
                doc.custom_title = rename.original.clone();
            });
        } else if rename.index < self.documents.len() {
            let trimmed = rename.last_text.trim().to_string();
            let trimmed = trimmed.as_str();
            if trimmed.is_empty() {
                self.documents[rename.index].update(cx, |doc, _| {
                    doc.custom_title = rename.original.clone();
                });
            } else {
                self.documents[rename.index].update(cx, |doc, _| {
                    doc.custom_title = Some(trimmed.to_string());
                });
            }
        }
        self.mark_session_dirty(cx);
        self.focus.focus(window, cx);
        cx.notify();
    }

    pub(super) fn discard(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.documents.len() {
            return;
        }
        self.load = None;
        self.report_dialog = None;
        if self
            .tab_rename
            .as_ref()
            .is_some_and(|rename| rename.index == index)
        {
            self.tab_rename = None;
        }
        if self.tab_menu.is_some_and(|menu| menu.index == index) {
            self.tab_menu = None;
        }
        if let Some(play) = self.documents[index].read(cx).play.clone() {
            play.update(cx, |tab, _| tab.shutdown());
        }
        let removed = self.documents.remove(index);
        self.cancel_report_for(&removed, cx);
        if self.comparison.as_ref() == Some(&removed) {
            self.comparison = None;
        }
        if self.documents.is_empty() {
            let blank = cx.new(|_| Document::new_tab_home());
            self.observe_document(&blank, cx);
            self.documents.push(blank);
        }
        if index < self.game {
            self.game -= 1;
        } else if self.game >= self.documents.len() {
            self.game = self.documents.len() - 1;
        }
        if self.comparison.as_ref() == Some(&self.documents[self.game]) {
            self.comparison = None;
        }
        // Repair an out-of-range rename/menu target after index shifts.
        if let Some(rename) = &mut self.tab_rename {
            if rename.index > index {
                rename.index -= 1;
            } else if rename.index >= self.documents.len() {
                self.tab_rename = None;
            }
        }
        self.refresh(true, cx);
    }

    pub(super) fn close(&mut self, _: &Close, window: &mut Window, cx: &mut Context<Self>) {
        self.request_close(false, window, cx);
    }
    pub(super) fn close_tab(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.request_close_tab(index, window, cx);
    }
    pub(super) fn quit(&mut self, _: &Quit, window: &mut Window, cx: &mut Context<Self>) {
        if self.request_close(true, window, cx) {
            window.remove_window();
        }
    }

    pub(super) fn request_close_tab(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.confirm.is_some() || index >= self.documents.len() {
            return false;
        }
        let dirty = self.dirty(index, cx);
        if self.documents[index].read(cx).saving || (dirty && self.auto_save_eligible(index, cx)) {
            let target = self.documents[index].clone();
            if self.start_auto_save_flush(AutoSaveFlushAction::CloseTab { target }, window, cx) {
                return false;
            }
            if self.auto_save_flush_active || self.confirm.is_some() {
                return false;
            }
        }
        if !dirty {
            self.discard(index, cx);
            return true;
        }
        self.remember_dialog_opener(window, cx);
        self.confirm = Some(ConfirmState::new(ConfirmKind::CloseTab(index)));
        self.focus_dialog_control(window, cx);
        cx.notify();
        false
    }

    /// Return true only if the platform may immediately close the window.
    pub(super) fn request_close(
        &mut self,
        all: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !all {
            self.request_close_tab(self.game, window, cx);
            return false;
        }
        if self.confirm.is_some() {
            return false;
        }
        let any_saving = self.documents.iter().any(|d| d.read(cx).saving);
        let any_auto = (0..self.documents.len()).any(|i| self.auto_save_eligible(i, cx));
        if any_saving || any_auto {
            let _ = self.start_auto_save_flush(AutoSaveFlushAction::CloseAll, window, cx);
            return false;
        }
        let count = (0..self.documents.len())
            .filter(|&i| self.dirty(i, cx))
            .count();
        if count == 0 {
            return true;
        }
        self.remember_dialog_opener(window, cx);
        self.confirm = Some(ConfirmState::new(ConfirmKind::CloseAll));
        self.focus_dialog_control(window, cx);
        cx.notify();
        false
    }

    pub(crate) fn request_switch_game_at(
        &mut self,
        tab: usize,
        target: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.confirm.is_some() || tab >= self.documents.len() {
            return;
        }
        if self.dirty(tab, cx) {
            if self.documents[tab].read(cx).saving || self.auto_save_eligible(tab, cx) {
                let target_doc = self.documents[tab].clone();
                if self.start_auto_save_flush(
                    AutoSaveFlushAction::SwitchGame {
                        target: target_doc,
                        target_index: target,
                    },
                    window,
                    cx,
                ) {
                    return;
                }
                if self.auto_save_flush_active || self.confirm.is_some() {
                    return;
                }
            }
            self.confirm = Some(ConfirmState::new(ConfirmKind::SwitchGame { tab, target }));
            cx.notify();
            return;
        }
        self.switch_game_in_tab(tab, target, cx);
    }

    /// The game was edited while the next one was loading: keep the edit and
    /// let the user decide, as for any other unsaved change.
    fn ask_before_switching_edited_game(
        &mut self,
        tab: usize,
        target: usize,
        cx: &mut Context<Self>,
    ) {
        self.message = t("The game was edited while another one was loading.").into();
        if self.confirm.is_none() {
            self.confirm = Some(ConfirmState::new(ConfirmKind::SwitchGame { tab, target }));
        }
        cx.notify();
    }

    pub(crate) fn switch_game_in_tab(&mut self, tab: usize, target: usize, cx: &mut Context<Self>) {
        let Some(entity) = self.documents.get(tab).cloned() else {
            return;
        };
        let source = entity.read(cx).source.clone();
        let Some(source) = source else {
            return;
        };
        if target >= source.len() {
            return;
        }
        if tab == self.game && !self.remember_note(cx) {
            return;
        }
        let switch = entity.update(cx, |doc, _| doc.begin_game_switch());
        let parse = cx.background_spawn(async move { source.parse(target) });
        cx.spawn(async move |this, cx| {
            let result = parse.await;
            this.update(cx, |view, cx| {
                let Some(position) = view.documents.iter().position(|doc| *doc == entity) else {
                    return;
                };
                if !entity.read(cx).is_latest_switch(switch) {
                    return;
                }
                // A comment still being typed counts as an edit too.
                if view.game == position && !view.remember_note(cx) {
                    return;
                }
                if result.is_ok() && entity.read(cx).edited_since(switch) {
                    view.ask_before_switching_edited_game(position, target, cx);
                    return;
                }
                match result {
                    Ok(tree) => {
                        view.cancel_report_for(&entity, cx);
                        if view.game == position {
                            view.report_dialog = None;
                        }
                        entity.update(cx, |doc, _| doc.replace_game(tree, target));
                        if view.game == position {
                            view.practice_ui = pages::practice::PracticeUi::default();
                            view.refresh(true, cx);
                        } else {
                            cx.notify();
                        }
                    }
                    Err(error) => {
                        view.message = error;
                        cx.notify();
                    }
                }
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn confirm_cancel(&mut self, cx: &mut Context<Self>) {
        self.confirm = None;
        cx.notify();
    }

    pub(crate) fn confirm_discard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.confirm.take() else {
            return;
        };
        if state.saving {
            self.confirm = Some(state);
            return;
        }
        match state.kind {
            ConfirmKind::CloseTab(index) => self.discard(index, cx),
            ConfirmKind::CloseAll => window.remove_window(),
            ConfirmKind::SwitchGame { tab, target } => self.switch_game_in_tab(tab, target, cx),
            ConfirmKind::ClearData => self.clear_saved_data_now(cx),
        }
    }

    pub(crate) fn confirm_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.confirm.clone() else {
            return;
        };
        if state.saving || matches!(state.kind, ConfirmKind::ClearData) {
            return;
        }
        let index = match state.kind {
            ConfirmKind::CloseTab(index) => index,
            ConfirmKind::CloseAll => self.game,
            ConfirmKind::SwitchGame { tab, .. } => tab,
            ConfirmKind::ClearData => return,
        };
        if let Some(current) = &mut self.confirm {
            current.saving = true;
            current.error = None;
        }
        let kind = state.kind;
        self.save_document_in_place(
            index,
            false,
            window,
            Some(Box::new(move |view, window, saved, cx| {
                let Some(current) = view.confirm.as_mut() else {
                    return;
                };
                current.saving = false;
                if saved {
                    view.confirm = None;
                    match kind {
                        ConfirmKind::CloseTab(index) => view.discard(index, cx),
                        ConfirmKind::CloseAll => {
                            let next =
                                (0..view.documents.len()).find(|&index| view.dirty(index, cx));
                            if let Some(next) = next {
                                view.confirm = Some(ConfirmState::new(ConfirmKind::CloseTab(next)));
                                cx.notify();
                            } else {
                                window.remove_window();
                            }
                        }
                        ConfirmKind::SwitchGame { tab, target } => {
                            view.switch_game_in_tab(tab, target, cx)
                        }
                        ConfirmKind::ClearData => {}
                    }
                    if view.confirm.is_none() {
                        view.restore_dialog_opener(window, cx);
                    }
                } else {
                    current.error = Some(t("Could not save changes. Please try again.").into());
                    cx.notify();
                }
            })),
            cx,
        );
    }

    /// Save (Ctrl/Cmd+S): writes back into the file the document was opened
    /// from, or prompts Save As when the document has no PGN file origin.
    pub(super) fn save(&mut self, _: &Save, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.is_some() || self.file_dialog.is_some() {
            return;
        }
        self.save_document_in_place(self.game, false, window, None, cx);
    }

    /// Explicit Save As (Ctrl/Cmd+Shift+S): always prompts for a new file and
    /// never overwrites an existing file or symlink.
    pub(super) fn save_as(&mut self, _: &SaveAs, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.is_some() || self.file_dialog.is_some() {
            return;
        }
        self.save_as_document(self.game, false, window, None, cx);
    }

    pub(super) fn image(&mut self, _: &ExportImage, window: &mut Window, cx: &mut Context<Self>) {
        self.save_as_document(self.game, true, window, None, cx);
    }

    pub(crate) fn save_document_in_place(
        &mut self,
        index: usize,
        overwrite: bool,
        window: &mut Window,
        on_done: Option<SaveCallback>,
        cx: &mut Context<Self>,
    ) {
        if index >= self.documents.len() {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        }
        if self.documents[index].read(cx).is_play() {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        }
        if self.documents[index].read(cx).saving || (index == self.game && !self.remember_note(cx))
        {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        }
        let target = self.documents[index].clone();
        let is_database_tab = {
            let doc = target.read(cx);
            doc.database.is_some() && doc.path.is_none()
        };
        if is_database_tab {
            self.save_document_to_database_at(index, window, on_done, cx);
            return;
        }
        // "Overwrite" after a content-loss warning accepts exactly that loss;
        // external changes must still be detected.
        let accept_loss = overwrite
            && matches!(
                target.read(cx).auto_save_paused,
                Some(crate::document::AutoSaveFailure::ContentLoss { .. })
            );
        let (path, expected, game_index, tree, revision) = {
            let doc = target.read(cx);
            let path = doc.path.clone().filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pgn"))
            });
            (
                path,
                doc.file_state.clone(),
                doc.index,
                doc.tree.clone(),
                doc.revision,
            )
        };
        let Some(path) = path else {
            // No PGN file origin (untitled tab, SVG import, database tab):
            // fall back to the Save As prompt.
            self.save_as_document(index, false, window, on_done, cx);
            return;
        };
        target.update(cx, |doc, _| doc.saving = true);
        let error_path = path.clone();
        self.message = t("Saving…").into();
        cx.notify();
        cx.spawn_in(window, async move |view, cx| {
            let result = cx
                .background_spawn(async move {
                    let saved = if let Some(expected) = expected.as_ref().filter(|_| accept_loss) {
                        save::save_in_place_accepting_loss(&path, expected, game_index, &tree)
                    } else if overwrite {
                        save::overwrite_in_place(&path, game_index, &tree)
                    } else {
                        match expected.as_ref() {
                            Some(expected) => {
                                save::save_in_place(&path, expected, game_index, &tree)
                            }
                            // Unknown baseline (for example an old tabs.json
                            // without a persisted fingerprint): force the
                            // conflict dialog instead of silently overwriting.
                            None => Err(save::SaveError::ChangedOnDisk(path.clone())),
                        }
                    }?;
                    let collection = Collection::open(saved.path.clone()).ok().map(Arc::new);
                    Ok::<_, save::SaveError>((saved, collection))
                })
                .await;
            view.update_in(cx, |view, window, cx| {
                match result {
                    Ok((saved, collection)) => {
                        target.update(cx, |doc, _| {
                            doc.saving = false;
                            doc.saved = revision;
                            doc.path = Some(saved.path.clone());
                            doc.file_state = Some(saved.fingerprint);
                            doc.auto_save_paused = None;
                            if let Some(collection) = collection {
                                doc.source = Some(collection);
                            }
                        });
                        Self::recent_entry(&mut view.recent, saved.path.clone());
                        view.message =
                            t("Saved {path}").replace("{path}", &saved.path.display().to_string());
                        view.persist(cx);
                        view.mark_session_dirty(cx);
                        view.schedule_auto_save(cx);
                        if let Some(callback) = on_done {
                            callback(view, window, true, cx);
                        }
                    }
                    Err(save::SaveError::ChangedOnDisk(path)) => {
                        target.update(cx, |doc, _| {
                            doc.saving = false;
                            doc.auto_save_paused = Some(crate::document::AutoSaveFailure::ChangedOnDisk(
                                path.clone(),
                            ));
                        });
                        view.message = t("The file changed on disk").into();
                        view.file_dialog = Some(FileDialogState {
                            kind: FileDialogKind::ChangedOnDisk { index, path },
                            saving: false,
                            error: None,
                            on_done,
                        });
                        view.remember_dialog_opener(window, cx);
                        view.focus_dialog_control(window, cx);
                    }
                    Err(save::SaveError::ReadOnly(path)) => {
                        target.update(cx, |doc, _| {
                            doc.saving = false;
                            doc.auto_save_paused = Some(crate::document::AutoSaveFailure::ReadOnly(
                                path.clone(),
                            ));
                        });
                        view.message =
                            t("This file is read-only. Use Save As to save a copy.").into();
                        view.file_dialog = Some(FileDialogState {
                            kind: FileDialogKind::ReadOnly { index, path },
                            saving: false,
                            error: None,
                            on_done,
                        });
                        view.remember_dialog_opener(window, cx);
                        view.focus_dialog_control(window, cx);
                    }
                    Err(save::SaveError::Encoding(path)) => {
                        target.update(cx, |doc, _| {
                            doc.saving = false;
                            doc.auto_save_paused = Some(crate::document::AutoSaveFailure::Encoding(
                                path.clone(),
                            ));
                        });
                        view.message = t(
                            "This file's text encoding cannot represent this game. Use Save As to save a copy.",
                        )
                        .into();
                        view.file_dialog = Some(FileDialogState {
                            kind: FileDialogKind::Encoding { index, path },
                            saving: false,
                            error: None,
                            on_done,
                        });
                        view.remember_dialog_opener(window, cx);
                        view.focus_dialog_control(window, cx);
                    }
                    Err(save::SaveError::ContentLoss { path, fragments }) => {
                        target.update(cx, |doc, _| {
                            doc.saving = false;
                            doc.auto_save_paused =
                                Some(crate::document::AutoSaveFailure::ContentLoss {
                                    path: path.clone(),
                                    fragments: fragments.clone(),
                                });
                        });
                        view.message = t("Saving would delete content").into();
                        view.file_dialog = Some(FileDialogState {
                            kind: FileDialogKind::ContentLoss {
                                index,
                                path,
                                fragments,
                            },
                            saving: false,
                            error: None,
                            on_done,
                        });
                        view.remember_dialog_opener(window, cx);
                        view.focus_dialog_control(window, cx);
                    }
                    Err(save::SaveError::Other(error)) => {
                        target.update(cx, |doc, _| {
                            doc.saving = false;
                            doc.auto_save_paused = Some(crate::document::AutoSaveFailure::Other {
                                path: Some(error_path.clone()),
                                message: error.clone(),
                            });
                        });
                        view.message = t("Save failed: {error}").replace("{error}", &error);
                        if let Some(callback) = on_done {
                            callback(view, window, false, cx);
                        }
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Prompts for a new path and exports the active game (or board SVG when
    /// `image` is set). PGN Save As never overwrites an existing file.
    pub(crate) fn save_as_document(
        &mut self,
        index: usize,
        image: bool,
        window: &mut Window,
        on_done: Option<SaveCallback>,
        cx: &mut Context<Self>,
    ) {
        if index >= self.documents.len() {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        }
        if self.documents[index].read(cx).is_play() {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        }
        let colors = self.theme.colors();
        let piece_set = self.piece_set();
        let target = self.documents[index].clone();
        if target.read(cx).saving || (index == self.game && !self.remember_note(cx)) {
            if let Some(callback) = on_done {
                callback(self, window, false, cx);
            }
            return;
        }
        let doc = target.read(cx);
        let folder = doc
            .path
            .as_deref()
            .and_then(|path| path.parent())
            .map(PathBuf::from)
            .or_else(std::env::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let suggested = if image {
            "position.svg"
        } else {
            "game-copy.pgn"
        };
        let prompt = cx.prompt_for_new_path(&folder, Some(suggested));
        let (tree, revision, flipped) = target.update(cx, |doc, _| {
            doc.saving = true;
            (doc.tree.clone(), doc.revision, doc.flipped)
        });
        self.message = t("Choose a new file name…").into();
        cx.notify();
        enum SaveAsOutcome {
            Image(PathBuf),
            Pgn(PathBuf, save::FileFingerprint, Option<Arc<Collection>>),
        }
        cx.spawn_in(window, async move |view, cx| {
            let result = match prompt.await {
                Ok(Ok(Some(path))) => {
                    cx.background_spawn(async move {
                        if image {
                            image_export::export_svg(
                                &path,
                                &tree.fen(),
                                flipped,
                                colors,
                                piece_set,
                            )?;
                            Ok::<_, String>(Some(SaveAsOutcome::Image(path)))
                        } else {
                            save::save_as(&path, &tree)?;
                            let canonical = std::fs::canonicalize(&path).map_err(|err| {
                                format!("failed to resolve {}: {err}", path.display())
                            })?;
                            let fingerprint = save::fingerprint_file(&canonical)?;
                            let collection = Collection::open(canonical.clone()).ok().map(Arc::new);
                            Ok(Some(SaveAsOutcome::Pgn(canonical, fingerprint, collection)))
                        }
                    })
                    .await
                }
                Ok(Err(err)) => Err(err.to_string()),
                _ => Ok(None),
            };
            let saved = matches!(result, Ok(Some(SaveAsOutcome::Pgn(_, _, _))));
            view.update_in(cx, |view, window, cx| {
                target.update(cx, |doc, _| {
                    doc.saving = false;
                    if let Ok(Some(SaveAsOutcome::Pgn(path, fingerprint, collection))) = &result {
                        // A newer edit may have landed while the write was pending.
                        doc.saved = revision;
                        doc.path = Some(path.clone());
                        doc.file_state = Some(fingerprint.clone());
                        doc.index = 0;
                        doc.auto_save_paused = None;
                        doc.source = collection.clone();
                    }
                });
                view.message = match &result {
                    Ok(Some(SaveAsOutcome::Pgn(path, _, _))) => {
                        Self::recent_entry(&mut view.recent, path.clone());
                        t("Saved {path}").replace("{path}", &path.display().to_string())
                    }
                    Ok(Some(SaveAsOutcome::Image(path))) => {
                        t("Exported {path}").replace("{path}", &path.display().to_string())
                    }
                    Ok(None) => String::new(),
                    Err(error) => {
                        if image {
                            t("Export failed: {error}").replace("{error}", error)
                        } else {
                            t("Save failed: {error}").replace("{error}", error)
                        }
                    }
                };
                if let Some(callback) = on_done {
                    callback(view, window, saved, cx);
                }
                view.mark_session_dirty(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn file_dialog_cancel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.file_dialog.take() else {
            return;
        };
        if state.saving {
            self.file_dialog = Some(state);
            return;
        }
        if let Some(callback) = state.on_done {
            callback(self, window, false, cx);
        }
        cx.notify();
    }

    pub(crate) fn file_dialog_overwrite(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.file_dialog.take() else {
            return;
        };
        let (FileDialogKind::ChangedOnDisk { index, .. }
        | FileDialogKind::ContentLoss { index, .. }) = &state.kind
        else {
            self.file_dialog = Some(state);
            return;
        };
        let index = *index;
        self.save_document_in_place(index, true, window, state.on_done, cx);
    }

    pub(crate) fn file_dialog_save_as(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(state) = self.file_dialog.take() else {
            return;
        };
        let index = match state.kind {
            FileDialogKind::ChangedOnDisk { index, .. }
            | FileDialogKind::ReadOnly { index, .. }
            | FileDialogKind::Encoding { index, .. }
            | FileDialogKind::ContentLoss { index, .. } => index,
        };
        self.save_as_document(index, false, window, state.on_done, cx);
    }

    pub(crate) fn file_dialog(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let state = self.file_dialog.as_ref()?;
        let (title, body, changed) = match &state.kind {
            FileDialogKind::ChangedOnDisk { path, .. } => (
                "The file changed on disk",
                t(crate::brand::EXTERNAL_CHANGE_MESSAGE)
                    .replace("{path}", &path.display().to_string()),
                true,
            ),
            FileDialogKind::ReadOnly { path, .. } => (
                "Read-only file",
                t("{path} is read-only. Use Save As to save a copy.")
                    .replace("{path}", &path.display().to_string()),
                false,
            ),
            FileDialogKind::ContentLoss {
                path, fragments, ..
            } => (
                "Saving would delete content",
                save::content_loss_message(path, fragments),
                true,
            ),
            FileDialogKind::Encoding { path, .. } => (
                "Unsupported text encoding",
                t(
                    "{path} is stored in a legacy text encoding that cannot represent some characters in this game. Use Save As to save a copy in UTF-8.",
                )
                .replace("{path}", &path.display().to_string()),
                false,
            ),
        };
        let saving = state.saving;
        let cancel = button("Cancel")
            .debug_selector(|| "file-dialog-cancel".into())
            .track_focus(&self.dialog_focus)
            .on_click(cx.listener(|view, _, window, cx| {
                view.file_dialog_cancel(window, cx);
                view.restore_dialog_opener(window, cx);
            }));
        let cancel = activate_with_key(cancel, cx, |view, window, cx| {
            view.file_dialog_cancel(window, cx);
            view.restore_dialog_opener(window, cx);
        });
        let save_as = primary_button("file-dialog-save-as", "Save As…", "Save As…")
            .debug_selector(|| "file-dialog-save-as".into())
            .h(px(theme::scaled_font(32.)))
            .on_click(cx.listener(|view, _, window, cx| {
                view.file_dialog_save_as(window, cx);
                if view.file_dialog.is_none() {
                    view.restore_dialog_opener(window, cx);
                }
            }));
        let save_as = activate_with_key(save_as, cx, |view, window, cx| {
            view.file_dialog_save_as(window, cx);
            if view.file_dialog.is_none() {
                view.restore_dialog_opener(window, cx);
            }
        });
        let mut buttons = crate::ui::dialog_buttons();
        buttons = buttons.child(cancel);
        if changed {
            let overwrite = danger_button("file-dialog-overwrite", "Overwrite", "Overwrite")
                .debug_selector(|| "file-dialog-overwrite".into())
                .when(saving, |b| b.opacity(0.6))
                .on_click(cx.listener(|view, _, window, cx| {
                    view.file_dialog_overwrite(window, cx);
                    if view.file_dialog.is_none() {
                        view.restore_dialog_opener(window, cx);
                    }
                }));
            let overwrite = activate_with_key(overwrite, cx, |view, window, cx| {
                view.file_dialog_overwrite(window, cx);
                if view.file_dialog.is_none() {
                    view.restore_dialog_opener(window, cx);
                }
            });
            buttons = buttons.child(overwrite);
        }
        buttons = buttons.child(save_as);
        let mut content = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .child(
                div()
                    .min_w_0()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(body),
            );
        if let Some(error) = &state.error {
            content = content.child(
                div()
                    .debug_selector(|| "file-dialog-error".into())
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        }
        content = content.child(div().mt(px(6.)).child(buttons));
        Some(
            div()
                .id("file-dialog")
                .debug_selector(|| "file-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, _, window, cx| {
                        view.file_dialog_cancel(window, cx);
                        view.restore_dialog_opener(window, cx);
                    }),
                )
                .child(
                    crate::ui::dialog_card(460.)
                        .overflow_hidden()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .p(px(theme::SPACE_MD))
                                .border_b_1()
                                .border_color(theme::border())
                                .child(
                                    div()
                                        .min_w_0()
                                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .child(t(title)),
                                )
                                .child(
                                    icon_button("file-dialog-close", "x", "Close", false, 26.)
                                        .debug_selector(|| "file-dialog-close".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.file_dialog_cancel(window, cx);
                                            view.restore_dialog_opener(window, cx);
                                        })),
                                ),
                        )
                        .child(content),
                ),
        )
    }

    pub(crate) fn handle_dropped_paths(
        &mut self,
        paths: impl IntoIterator<Item = PathBuf>,
        cx: &mut Context<Self>,
    ) {
        let pgns: Vec<PathBuf> = paths
            .into_iter()
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pgn"))
            })
            .collect();
        if pgns.is_empty() {
            return;
        }
        self.page = Page::Board;
        for path in pgns {
            self.load_game(Some(path), 0, cx);
        }
    }

    pub(crate) fn prune_recent(&mut self, cx: &mut Context<Self>) {
        let before = self.recent.len();
        self.recent.retain(|path| path.is_file());
        if self.recent.len() != before {
            self.persist(cx);
        }
    }

    pub(crate) fn set_engine(&mut self, path: Option<PathBuf>, cx: &mut Context<Self>) {
        self.documents[self.game].update(cx, |doc, _| doc.engine = path);
        self.page = Page::Board;
        self.analyse(cx);
        cx.notify();
    }

    pub(super) fn change(&mut self, edit: impl FnOnce(&mut Tree), cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() || !self.remember_note(cx) {
            return;
        }
        self.documents[self.game].update(cx, |doc, _| {
            doc.edit(|tree| {
                edit(tree);
                Ok(())
            })
            .expect("infallible tree edit");
        });
        self.refresh(true, cx);
    }
    pub(super) fn promote(&mut self, _: &Promote, _: &mut Window, cx: &mut Context<Self>) {
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.change(
            |tree| {
                tree.promote();
            },
            cx,
        );
    }
    pub(super) fn delete_move(&mut self, _: &DeleteMove, _: &mut Window, cx: &mut Context<Self>) {
        if self.page != Page::Board {
            cx.propagate();
            return;
        }
        cx.stop_propagation();
        self.change(
            |tree| {
                tree.delete();
            },
            cx,
        );
    }
    pub(super) fn undo(&mut self, _: &Undo, _: &mut Window, cx: &mut Context<Self>) {
        if !self.remember_note(cx) {
            return;
        }
        self.documents[self.game].update(cx, |doc, _| doc.undo());
        self.refresh(true, cx);
    }
    pub(super) fn redo(&mut self, _: &Redo, _: &mut Window, cx: &mut Context<Self>) {
        if !self.remember_note(cx) {
            return;
        }
        self.documents[self.game].update(cx, |doc, _| doc.redo());
        self.refresh(true, cx);
    }
    pub(super) fn copy_fen(&mut self, _: &CopyFen, _: &mut Window, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(self.tree(cx).fen()));
        self.message = t("Position copied as FEN.").into();
        cx.notify();
    }
    pub(super) fn setup(&mut self, _: &Setup, _: &mut Window, cx: &mut Context<Self>) {
        let fen = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default();
        match Tree::from_fen(fen.trim()) {
            Ok(tree) => self.add_tab(Document::from_setup(tree), cx),
            Err(_) => {
                self.message = t("Copy a valid FEN to the clipboard first.").into();
                cx.notify();
            }
        }
    }
    pub(crate) fn navigate_sidebar(&mut self, page: crate::Page, cx: &mut Context<Self>) {
        match page {
            crate::Page::Board => self.show_board_page(cx),
            crate::Page::Play => self.show_play_page(cx),
            crate::Page::Databases => self.show_databases_page(cx),
            crate::Page::Files => {
                self.page = page;
                self.files_refresh(cx);
            }
            crate::Page::Home => {
                self.prune_recent(cx);
                self.page = page;
                cx.notify();
            }
            _ => {
                self.page = page;
                cx.notify();
            }
        }
        self.tab_menu = None;
        self.sync_database_panel(cx);
    }

    pub(super) fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        if self.page == Page::Home {
            self.page = Page::Board;
        } else {
            self.prune_recent(cx);
            self.page = Page::Home;
        }
        self.sync_database_panel(cx);
        cx.notify();
    }
    pub(super) fn settings(&mut self, _: &Settings, _: &mut Window, cx: &mut Context<Self>) {
        self.page = if self.page == Page::Settings {
            Page::Board
        } else {
            Page::Settings
        };
        self.sync_database_panel(cx);
        cx.notify();
    }

    pub(crate) fn open_tab_menu(&mut self, index: usize, x: f32, y: f32) {
        if index < self.documents.len() {
            self.tab_menu = Some(TabMenu { index, x, y });
        }
    }

    pub(crate) fn close_tab_menu(&mut self, cx: &mut Context<Self>) {
        if self.tab_menu.take().is_some() {
            cx.notify();
        }
    }

    pub(crate) fn tab_menu_duplicate(&mut self, cx: &mut Context<Self>) {
        if let Some(menu) = self.tab_menu.take() {
            self.duplicate_tab(menu.index, cx);
        }
    }

    pub(crate) fn tab_menu_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(menu) = self.tab_menu.take() {
            self.begin_rename_tab(menu.index, window, cx);
        }
    }

    pub(crate) fn tab_menu_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(menu) = self.tab_menu.take() {
            self.request_close_tab(menu.index, window, cx);
        }
    }

    pub(super) fn rename_active_tab(
        &mut self,
        _: &RenameTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.stop_propagation();
        if self.confirm.is_none() && self.tab_menu.is_none() {
            self.begin_rename_tab(self.game, window, cx);
        }
    }

    pub(crate) fn tab_menu_overlay(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let menu = self.tab_menu?;
        if menu.index >= self.documents.len() {
            return None;
        }
        let item = |id: &'static str, label: &'static str, danger: bool| {
            div()
                .id(id)
                .debug_selector(move || id.into())
                .role(gpui::Role::Button)
                .aria_label(t(label))
                .tab_index(0)
                .border_1()
                .border_color(gpui::transparent_black())
                .focus(|s| {
                    s.bg(theme::surface_hover())
                        .border_1()
                        .border_color(theme::focus_ring())
                })
                .px(px(10.))
                .py(px(6.))
                .rounded(px(theme::RADIUS_XS))
                .cursor_pointer()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(if danger {
                    theme::danger()
                } else {
                    theme::text()
                })
                .hover(|s| s.bg(theme::surface_hover()))
                .child(t(label))
        };
        Some(
            div()
                .id("tab-menu-layer")
                .absolute()
                .inset_0()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, _, _, cx| {
                        cx.stop_propagation();
                        view.close_tab_menu(cx);
                    }),
                )
                .child(
                    div()
                        .id("tab-context-menu")
                        .debug_selector(|| "tab-context-menu".into())
                        .absolute()
                        .left(px(menu.x))
                        .top(px(menu.y))
                        .w(px(180.))
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .p(px(4.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::overlay())
                        .shadow_md()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(activate_with_key(
                            item("tab-menu-duplicate", "Duplicate Tab", false).on_click(
                                cx.listener(|view, _, _, cx| {
                                    view.tab_menu_duplicate(cx);
                                }),
                            ),
                            cx,
                            |view, _, cx| view.tab_menu_duplicate(cx),
                        ))
                        .child(activate_with_key(
                            item("tab-menu-rename", "Rename Tab", false).on_click(cx.listener(
                                |view, _, window, cx| {
                                    view.tab_menu_rename(window, cx);
                                },
                            )),
                            cx,
                            |view, window, cx| view.tab_menu_rename(window, cx),
                        ))
                        .child(activate_with_key(
                            item("tab-menu-close", "Close Tab", true).on_click(cx.listener(
                                |view, _, window, cx| {
                                    view.tab_menu_close(window, cx);
                                },
                            )),
                            cx,
                            |view, window, cx| view.tab_menu_close(window, cx),
                        )),
                ),
        )
    }

    pub(crate) fn confirm_dialog(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let state = self.confirm.as_ref()?;
        let (title, body, discard_label, save_label) = match state.kind {
            ConfirmKind::CloseTab(_) | ConfirmKind::CloseAll => (
                "Unsaved Changes",
                "You have unsaved changes. Do you want to save them before closing?",
                "Close Without Saving",
                Some("Save and Close"),
            ),
            ConfirmKind::SwitchGame { .. } => (
                "Unsaved Changes",
                "You have unsaved changes. Do you want to save them before switching games?",
                "Discard Changes",
                Some("Save and Switch"),
            ),
            ConfirmKind::ClearData => (
                "Clear data",
                "Are you sure you want to clear all saved data?",
                "Clear data",
                None,
            ),
        };
        let saving = state.saving;
        // Wraps instead of clipping when translated labels (e.g. German) are
        // wider than the dialog.
        let mut buttons = crate::ui::dialog_buttons();
        let cancel = button("Cancel")
            .debug_selector(|| "confirm-cancel".into())
            .track_focus(&self.dialog_focus)
            .on_click(cx.listener(|view, _, window, cx| {
                if !view.confirm.as_ref().is_some_and(|state| state.saving) {
                    view.confirm_cancel(cx);
                    view.restore_dialog_opener(window, cx);
                }
            }));
        buttons = buttons.child(activate_with_key(cancel, cx, |view, window, cx| {
            if !view.confirm.as_ref().is_some_and(|state| state.saving) {
                view.confirm_cancel(cx);
                view.restore_dialog_opener(window, cx);
            }
        }));
        let discard = danger_button("confirm-discard", discard_label, discard_label)
            .debug_selector(|| "confirm-discard".into())
            .when(saving, |b| b.opacity(0.6))
            .on_click(cx.listener(|view, _, window, cx| {
                view.confirm_discard(window, cx);
                view.restore_dialog_opener(window, cx);
            }));
        buttons = buttons.child(activate_with_key(discard, cx, |view, window, cx| {
            view.confirm_discard(window, cx);
            view.restore_dialog_opener(window, cx);
        }));
        if let Some(label) = save_label {
            let save = primary_button("confirm-save", label, label)
                .debug_selector(|| "confirm-save".into())
                .h(px(theme::scaled_font(32.)))
                .when(saving, |b| b.opacity(0.6))
                .on_click(cx.listener(|view, _, window, cx| {
                    view.confirm_save(window, cx);
                    if view.confirm.is_none() {
                        view.restore_dialog_opener(window, cx);
                    }
                }));
            buttons = buttons.child(activate_with_key(save, cx, |view, window, cx| {
                view.confirm_save(window, cx);
                if view.confirm.is_none() {
                    view.restore_dialog_opener(window, cx);
                }
            }));
        }
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(t(body)),
            );
        if let Some(error) = &state.error {
            body = body.child(
                div()
                    .debug_selector(|| "confirm-error".into())
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        }
        body = body.child(div().mt(px(6.)).child(buttons));
        Some(
            div()
                .id("confirm-dialog")
                .debug_selector(|| "confirm-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, _, window, cx| {
                        if !view.confirm.as_ref().is_some_and(|state| state.saving) {
                            view.confirm_cancel(cx);
                            view.restore_dialog_opener(window, cx);
                        }
                    }),
                )
                .child(
                    crate::ui::dialog_card(580.)
                        .overflow_hidden()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .p(px(theme::SPACE_MD))
                                .border_b_1()
                                .border_color(theme::border())
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                                        .font_weight(theme::WEIGHT_BOLD)
                                        .child(t(title)),
                                )
                                .child(activate_with_key(
                                    icon_button("confirm-close", "x", "Close", false, 26.)
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            if !view
                                                .confirm
                                                .as_ref()
                                                .is_some_and(|state| state.saving)
                                            {
                                                view.confirm_cancel(cx);
                                                view.restore_dialog_opener(window, cx);
                                            }
                                        })),
                                    cx,
                                    |view, window, cx| {
                                        if !view.confirm.as_ref().is_some_and(|state| state.saving)
                                        {
                                            view.confirm_cancel(cx);
                                            view.restore_dialog_opener(window, cx);
                                        }
                                    },
                                )),
                        )
                        .child(body),
                ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;
    use gpui::{MouseButton, TestAppContext, VisualTestContext};

    fn open(cx: &mut TestAppContext) -> (Entity<Workspace>, &mut VisualTestContext) {
        cx.update(bind_keys);
        cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.focus.focus(window, cx);
            view
        })
    }

    fn double_click(cx: &mut VisualTestContext, position: gpui::Point<gpui::Pixels>) {
        cx.simulate_event(gpui::MouseDownEvent {
            position,
            button: MouseButton::Left,
            click_count: 2,
            ..Default::default()
        });
        cx.simulate_event(gpui::MouseUpEvent {
            position,
            button: MouseButton::Left,
            click_count: 2,
            ..Default::default()
        });
    }

    fn aux_click(
        cx: &mut VisualTestContext,
        position: gpui::Point<gpui::Pixels>,
        button: MouseButton,
    ) {
        cx.simulate_event(gpui::MouseDownEvent {
            position,
            button,
            click_count: 1,
            ..Default::default()
        });
        cx.simulate_event(gpui::MouseUpEvent {
            position,
            button,
            click_count: 1,
            ..Default::default()
        });
    }

    #[gpui::test]
    fn rename_tab_inline_f2_double_click_and_escape(cx: &mut TestAppContext) {
        let (workspace, cx) = open(cx);
        let _ = cx.debug_bounds("tab-0").unwrap().center();
        cx.simulate_keystrokes("f2");
        cx.run_until_parked();
        assert!(cx.debug_bounds("tab-rename-input").is_some());
        workspace.update(cx, |view, cx| {
            let field = view.tab_rename.as_ref().unwrap().field.clone();
            field.update(cx, |field, cx| field.set_text("Renamed".into(), cx));
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.tab_rename.is_none());
            assert_eq!(view.documents[0].read(cx).title(cx), "Renamed");
            assert_eq!(
                view.documents[0].read(cx).custom_title.as_deref(),
                Some("Renamed")
            );
        });

        // Escape restores the previous title and stops editing.
        cx.simulate_keystrokes("f2");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let field = view.tab_rename.as_ref().unwrap().field.clone();
            field.update(cx, |field, cx| field.set_text("Throw away".into(), cx));
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.tab_rename.is_none());
            assert_eq!(view.documents[0].read(cx).title(cx), "Renamed");
        });

        // Double click starts editing too.
        let tab = cx.debug_bounds("tab-0").unwrap().center();
        double_click(cx, tab);
        cx.run_until_parked();
        assert!(cx.debug_bounds("tab-rename-input").is_some());
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        assert!(cx.debug_bounds("tab-rename-input").is_none());

        // Clicking outside commits the inline edit.
        cx.simulate_keystrokes("f2");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let field = view.tab_rename.as_ref().unwrap().field.clone();
            field.update(cx, |field, cx| field.set_text("Outside".into(), cx));
        });
        cx.run_until_parked();
        let board = cx.debug_bounds("e2").unwrap().center();
        cx.simulate_click(board, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.tab_rename.is_none());
            assert_eq!(view.documents[0].read(cx).title(cx), "Outside");
        });
    }

    #[gpui::test]
    fn duplicate_tab_clones_tree_title_and_origin(cx: &mut TestAppContext) {
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| {
            view.play("e4", cx);
            view.play("e5", cx);
            view.documents[0].update(cx, |doc, _| {
                doc.custom_title = Some("Study".into());
                doc.flipped = true;
            });
            view.duplicate_tab(0, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.game, 1);
            let copy = view.documents[1].read(cx);
            assert_eq!(copy.tree, view.documents[0].read(cx).tree);
            assert_eq!(copy.custom_title.as_deref(), Some("Study"));
            assert!(copy.flipped);
            assert!(copy.dirty());
            assert!(view.dirty(1, cx));
        });
    }

    #[gpui::test]
    fn context_menu_and_middle_click_operate_on_tabs(cx: &mut TestAppContext) {
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        // Tab 0 is dirty (e4), tab 1 is a clean blank tab.
        let tab0 = cx.debug_bounds("tab-0").unwrap().center();
        aux_click(cx, tab0, MouseButton::Right);
        cx.run_until_parked();
        assert!(cx.debug_bounds("tab-context-menu").is_some());
        let duplicate = cx.debug_bounds("tab-menu-duplicate").unwrap().center();
        cx.simulate_click(duplicate, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 3);
            assert_eq!(view.game, 2);
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });
        // Right-click rename opens the inline field.
        let tab2 = cx.debug_bounds("tab-2").unwrap().center();
        aux_click(cx, tab2, MouseButton::Right);
        cx.run_until_parked();
        let rename = cx.debug_bounds("tab-menu-rename").unwrap().center();
        cx.simulate_click(rename, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("tab-rename-input").is_some());
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        // Right-click close on a dirty tab asks for confirmation.
        let tab0 = cx.debug_bounds("tab-0").unwrap().center();
        aux_click(cx, tab0, MouseButton::Right);
        cx.run_until_parked();
        let close = cx.debug_bounds("tab-menu-close").unwrap().center();
        cx.simulate_click(close, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        let cancel = cx.debug_bounds("confirm-cancel").unwrap().center();
        cx.simulate_click(cancel, Default::default());
        cx.run_until_parked();
        // Middle-click closes the clean tab immediately.
        let clean = cx.debug_bounds("tab-1").unwrap().center();
        aux_click(cx, clean, MouseButton::Middle);
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.documents.len(), 2));
        assert!(cx.debug_bounds("confirm-dialog").is_none());
    }

    #[gpui::test]
    fn drag_reorder_tab_bar_sidebar_toggles(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        cx.simulate_keystrokes(shortcut!("n"));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 3);
            assert_eq!(view.game, 2);
            view.select_tab_ordinal(2, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.game, 1));

        // Drag the third tab to the first position.
        let order_before: Vec<_> = workspace.read_with(cx, |view, _| view.documents.clone());
        let from = cx.debug_bounds("tab-shell-2").unwrap().center();
        let to = cx.debug_bounds("tab-shell-0").unwrap().center();
        cx.simulate_mouse_down(from, MouseButton::Left, Default::default());
        cx.simulate_mouse_move(
            from + gpui::point(px(8.), px(0.)),
            MouseButton::Left,
            Default::default(),
        );
        cx.simulate_mouse_move(to, MouseButton::Left, Default::default());
        cx.simulate_mouse_up(to, MouseButton::Left, Default::default());
        cx.run_until_parked();
        let order_after: Vec<_> = workspace.read_with(cx, |view, _| view.documents.clone());
        assert_ne!(
            order_before, order_after,
            "drag should reorder the tab strip"
        );
        assert_eq!(order_after[0], order_before[2]);
        // Direct move keeps the active document selected.
        workspace.update(cx, |view, cx| {
            let active_before = view.documents[view.game].clone();
            view.move_tab(0, 2, cx);
            assert_eq!(view.documents[view.game], active_before);
        });

        // Tab bar and sidebar toggles persist in preferences.
        assert!(cx.debug_bounds("tab-new").is_some());
        cx.simulate_keystrokes(shortcut!("shift-t"));
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.preferences.show_tab_bar));
        assert!(cx.debug_bounds("tab-new").is_none());
        cx.simulate_keystrokes(shortcut!("shift-t"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("tab-new").is_some());

        assert!(cx.debug_bounds("sidebar-home").is_some());
        cx.simulate_keystrokes(shortcut!("shift-b"));
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.preferences.show_sidebar));
        assert!(cx.debug_bounds("sidebar-home").is_none());
        cx.run_until_parked();
        let saved = crate::preferences::load_from_dir(profile.path()).unwrap();
        assert!(!saved.show_sidebar);
        assert!(saved.show_tab_bar);
    }

    /// Opens a three-game file on its first game with auto-save off.
    fn open_three_games<'a>(
        cx: &'a mut TestAppContext,
        dir: &std::path::Path,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        let path = dir.join("games.pgn");
        std::fs::write(&path, "1. e4 *\n\n1. d4 *\n\n1. c4 *\n").unwrap();
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| {
            view.preferences.auto_save = false;
            view.load_game(Some(path), 0, cx);
        });
        cx.run_until_parked();
        (workspace, cx)
    }

    #[gpui::test]
    fn edits_made_while_the_next_game_loads_are_kept(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_three_games(cx, dir.path());
        let tab = workspace.update(cx, |view, cx| {
            let tab = view.game;
            view.switch_game_in_tab(tab, 1, cx);
            // The parse has not run yet: this edit used to be thrown away.
            view.play("Nf3", cx);
            tab
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let doc = view.documents[tab].read(cx);
            assert_eq!(doc.index, 0);
            assert!(doc.tree.nodes().iter().any(|node| node.san == "Nf3"));
            assert_eq!(
                view.confirm.as_ref().map(|state| state.kind),
                Some(ConfirmKind::SwitchGame { tab, target: 1 })
            );
            // Discarding in the dialog switches as usual.
            view.confirm = None;
            view.switch_game_in_tab(tab, 1, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let doc = view.documents[tab].read(cx);
            assert_eq!((doc.index, doc.dirty()), (1, false));
            assert_eq!(doc.tree.nodes()[1].san, "d4");
        });
    }

    #[gpui::test]
    fn a_comment_typed_while_the_next_game_loads_is_kept(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_three_games(cx, dir.path());
        workspace.update(cx, |view, cx| {
            view.switch_game_in_tab(view.game, 1, cx);
            view.editor
                .update(cx, |editor, cx| editor.set_text("half-typed".into(), cx));
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            assert_eq!((doc.index, doc.note().as_str()), (0, "half-typed"));
            assert!(view.confirm.is_some());
        });
    }

    #[gpui::test]
    fn a_later_game_switch_replaces_an_earlier_one(cx: &mut TestAppContext) {
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                let first = doc.begin_game_switch();
                assert!(doc.is_latest_switch(first));
                let second = doc.begin_game_switch();
                assert!(!doc.is_latest_switch(first));
                assert!(doc.is_latest_switch(second));
            });
        });
    }

    #[gpui::test]
    fn only_the_latest_game_switch_applies(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_three_games(cx, dir.path());
        workspace.update(cx, |view, cx| {
            view.switch_game_in_tab(view.game, 2, cx);
            view.switch_game_in_tab(view.game, 1, cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].read(cx);
            assert_eq!((doc.index, doc.tree.nodes()[1].san.as_str()), (1, "d4"));
        });
    }

    #[gpui::test]
    fn content_loss_dialog_overwrites_only_after_confirmation(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("escape.pgn");
        std::fs::write(&path, "1. e4\n% private\ne5 *\n").unwrap();
        let (workspace, cx) = open(cx);
        let opened = path.clone();
        workspace.update(cx, |view, cx| view.load_game(Some(opened), 0, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.play("d4", cx));
        // Auto-save pauses with the notice and leaves the file alone.
        cx.executor()
            .advance_clock(std::time::Duration::from_secs(2));
        cx.run_until_parked();
        assert!(cx.debug_bounds("auto-save-notice").is_some());
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("% private")
        );

        cx.simulate_keystrokes(shortcut!("s"));
        cx.run_until_parked();
        assert!(cx.debug_bounds("file-dialog").is_some());
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("% private")
        );
        let overwrite = cx.debug_bounds("file-dialog-overwrite").unwrap().center();
        cx.simulate_click(overwrite, Default::default());
        cx.run_until_parked();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("d4") && !text.contains("% private"), "{text}");
        workspace.update(cx, |view, cx| {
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
    fn duplicated_tabs_get_their_own_saved_id(cx: &mut TestAppContext) {
        let (workspace, cx) = open(cx);
        workspace.update(cx, |view, cx| {
            view.session_snapshot(cx);
            let copy = view.documents[0].read(cx).duplicate().unwrap();
            view.add_tab(copy, cx);
            let ids: Vec<_> = view
                .session_snapshot(cx)
                .tabs
                .into_iter()
                .map(|tab| tab.id)
                .collect();
            assert_eq!(ids.len(), 2);
            assert_ne!(ids[0], ids[1]);
        });
    }
}

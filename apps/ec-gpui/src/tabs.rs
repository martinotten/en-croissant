use super::*;
use gpui::{ClipboardItem, PromptLevel};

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
        self.game = self.documents.len();
        self.documents.push(cx.new(|_| doc));
        self.refresh(true, cx);
    }

    pub(super) fn switch(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.documents.len() || !self.remember_note(cx) {
            return;
        }
        self.load = None;
        if self.comparison.as_ref() == Some(&self.documents[index]) {
            self.comparison = Some(self.documents[self.game].clone());
        }
        self.game = index;
        self.refresh(true, cx);
    }

    pub(super) fn dirty(&self, index: usize, cx: &App) -> bool {
        let doc = self.documents[index].read(cx);
        if doc.is_play() {
            return false;
        }
        doc.dirty() || (self.game == index && self.editor.read(cx).text() != doc.note())
    }

    pub(super) fn new_game(&mut self, _: &New, _: &mut Window, cx: &mut Context<Self>) {
        self.add_tab(Document::new(Tree::default(), None, 0, None), cx);
    }
    pub(super) fn next(&mut self, _: &NextTab, _: &mut Window, cx: &mut Context<Self>) {
        self.switch((self.game + 1) % self.documents.len(), cx);
    }
    pub(super) fn previous(&mut self, _: &PreviousTab, _: &mut Window, cx: &mut Context<Self>) {
        self.switch(
            (self.game + self.documents.len() - 1) % self.documents.len(),
            cx,
        );
    }
    pub(super) fn reorder(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.documents.len() || index == self.game {
            return;
        }
        self.documents.swap(self.game, index);
        self.game = index;
        self.analyse(cx);
        cx.notify();
    }
    pub(super) fn left(&mut self, _: &MoveLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.reorder(self.game.saturating_sub(1), cx);
    }
    pub(super) fn right(&mut self, _: &MoveRight, _: &mut Window, cx: &mut Context<Self>) {
        self.reorder(self.game + 1, cx);
    }

    fn discard(&mut self, index: usize, cx: &mut Context<Self>) {
        if index >= self.documents.len() {
            return;
        }
        self.load = None;
        if let Some(play) = self.documents[index].read(cx).play.clone() {
            play.update(cx, |tab, _| tab.shutdown());
        }
        let removed = self.documents.remove(index);
        if self.comparison.as_ref() == Some(&removed) {
            self.comparison = None;
        }
        if self.documents.is_empty() {
            self.documents
                .push(cx.new(|_| Document::new(Tree::default(), None, 0, None)));
        }
        if index < self.game {
            self.game -= 1;
        } else if self.game >= self.documents.len() {
            self.game = self.documents.len() - 1;
        }
        if self.comparison.as_ref() == Some(&self.documents[self.game]) {
            self.comparison = None;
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

    fn request_close_tab(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.confirming || index >= self.documents.len() {
            return false;
        }
        if self.documents[index].read(cx).saving {
            self.message = t("Wait for the export to finish before closing.").into();
            cx.notify();
            return false;
        }
        if !self.dirty(index, cx) {
            self.discard(index, cx);
            return true;
        }
        let target = self.documents[index].clone();
        self.confirming = true;
        let answer = window.prompt(
            PromptLevel::Warning,
            t("Discard unsaved changes to this game?"),
            Some(t("Cancel to return to the board and use Save As.")),
            &[t("Cancel"), t("Discard")],
            cx,
        );
        cx.spawn_in(window, async move |view, cx| {
            let discard = matches!(answer.await, Ok(1));
            view.update_in(cx, |view, _, cx| {
                view.confirming = false;
                if discard
                    && let Some(position) = view.documents.iter().position(|doc| *doc == target)
                {
                    view.discard(position, cx);
                }
            })
            .ok();
        })
        .detach();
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
        if self.confirming {
            return false;
        }
        if self.documents.iter().any(|d| d.read(cx).saving) {
            self.message = t("Wait for the export to finish before closing.").into();
            cx.notify();
            return false;
        }
        let count = (0..self.documents.len())
            .filter(|&i| self.dirty(i, cx))
            .count();
        if count == 0 {
            return true;
        }
        self.confirming = true;
        let answer = window.prompt(
            PromptLevel::Warning,
            t("Close all games and discard unsaved changes?"),
            Some(t("Cancel to return to the board and use Save As.")),
            &[t("Cancel"), t("Discard")],
            cx,
        );
        cx.spawn_in(window, async move |view, cx| {
            let discard = matches!(answer.await, Ok(1));
            view.update_in(cx, |view, window, _cx| {
                view.confirming = false;
                if discard {
                    window.remove_window();
                }
            })
            .ok();
        })
        .detach();
        false
    }

    pub(super) fn save(&mut self, _: &SaveAs, _: &mut Window, cx: &mut Context<Self>) {
        self.export(false, cx);
    }
    pub(super) fn image(&mut self, _: &ExportImage, _: &mut Window, cx: &mut Context<Self>) {
        self.export(true, cx);
    }
    fn export(&mut self, image: bool, cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        let colors = self.theme.colors();
        let target = self.documents[self.game].clone();
        if target.read(cx).saving || !self.remember_note(cx) {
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
        cx.spawn(async move |view, cx| {
            let result = match prompt.await {
                Ok(Ok(Some(path))) => {
                    cx.background_spawn(async move {
                        if image {
                            image_export::export_svg(&path, &tree.fen(), flipped, colors)?;
                        } else {
                            save::save_as(&path, &tree)?;
                        }
                        Ok(Some(path))
                    })
                    .await
                }
                Ok(Err(err)) => Err(err.to_string()),
                _ => Ok(None),
            };
            view.update(cx, |view, cx| {
                target.update(cx, |doc, _| {
                    doc.saving = false;
                    if !image && let Ok(Some(path)) = &result {
                        // A newer edit may have landed while the write was pending.
                        doc.saved = revision;
                        if doc.source.is_none() {
                            doc.path = Some(path.clone());
                        }
                    }
                });
                view.message = match result {
                    Ok(Some(path)) => {
                        if !image {
                            Self::recent_entry(&mut view.recent, path.clone());
                        }
                        format!("Exported {}", path.display())
                    }
                    Ok(None) => String::new(),
                    Err(error) => format!("Export failed: {error}"),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn set_engine(&mut self, path: Option<PathBuf>, cx: &mut Context<Self>) {
        self.documents[self.game].update(cx, |doc, _| doc.engine = path);
        if self.page != Page::Report {
            self.page = Page::Board;
        }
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
        self.change(
            |tree| {
                tree.promote();
            },
            cx,
        );
    }
    pub(super) fn delete_move(&mut self, _: &DeleteMove, _: &mut Window, cx: &mut Context<Self>) {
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
            _ => {
                self.page = page;
                cx.notify();
            }
        }
        self.sync_database_panel(cx);
    }

    pub(super) fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        self.page = if self.page == Page::Home {
            Page::Board
        } else {
            Page::Home
        };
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
}

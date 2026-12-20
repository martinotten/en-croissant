//! Files page: document directory browser, file metadata, create/edit/
//! duplicate/delete dialogs and opening PGNs in analysis tabs.

use crate::Workspace;
use crate::files::{self, Entry, FileError, FileType};
use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{
    activate_with_key, button, card, danger_button, icon, icon_button, primary_button,
};
use gpui::{Context, Div, Entity, PathPromptOptions, Role, Stateful, Window, div, prelude::*, px};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, PartialEq)]
enum FilesDialog {
    None,
    CreateFile,
    CreateDir,
    Edit {
        path: PathBuf,
    },
    Delete {
        entry: Entry,
    },
    MoveConflict {
        source: PathBuf,
        target_dir: PathBuf,
    },
}

#[derive(Clone)]
struct FileDrag {
    path: PathBuf,
    name: String,
}

struct FileDragPreview {
    name: String,
}

impl gpui::Render for FileDragPreview {
    fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl gpui::IntoElement {
        div()
            .px(px(8.))
            .py(px(4.))
            .rounded(px(theme::RADIUS_SM))
            .bg(theme::surface())
            .border_1()
            .border_color(theme::border())
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .text_color(theme::text())
            .child(self.name.clone())
    }
}

pub(crate) struct FilesState {
    pub(crate) search: Entity<TextField>,
    pub(crate) create_name: Entity<TextField>,
    pub(crate) create_pgn: Entity<TextField>,
    pub(crate) create_dir_name: Entity<TextField>,
    pub(crate) edit_name: Entity<TextField>,
    entries: Vec<Entry>,
    root: Option<PathBuf>,
    pub(crate) error: Option<String>,
    dialog_error: Option<String>,
    selected: Option<PathBuf>,
    filter: Option<FileType>,
    expanded: BTreeSet<PathBuf>,
    dialog: FilesDialog,
    create_type: FileType,
    edit_type: FileType,
    games: Vec<String>,
    selected_game: usize,
    preview: Option<String>,
    due_badges: HashMap<PathBuf, usize>,
    loaded: bool,
}

impl FilesState {
    pub(crate) fn new(cx: &mut Context<Workspace>) -> Self {
        let field = |cx: &mut Context<Workspace>,
                     debug: &'static str,
                     aria: &'static str,
                     placeholder: &'static str,
                     icon: bool| {
            cx.new(|cx| {
                let mut field = TextField::new(cx, t(placeholder)).with_identity(debug, aria);
                if !icon {
                    field = field.without_icon();
                }
                field
            })
        };
        let dialog_field = |cx: &mut Context<Workspace>,
                            debug: &'static str,
                            aria: &'static str,
                            placeholder: &'static str| {
            let weak = cx.weak_entity();
            cx.new(move |cx| {
                TextField::new(cx, t(placeholder))
                    .with_identity(debug, aria)
                    .without_icon()
                    .with_on_escape(move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            if view.files.dialog_open() {
                                view.files_dialog_cancel(window, cx);
                            }
                        });
                    })
            })
        };
        Self {
            search: field(cx, "files-search", "Search files", "Search", true),
            create_name: dialog_field(cx, "files-create-name", "File name", "Enter your filename"),
            create_pgn: dialog_field(
                cx,
                "files-create-pgn",
                "PGN Game",
                "Leave empty to start from scratch",
            ),
            create_dir_name: dialog_field(
                cx,
                "files-create-dir-name",
                "Folder name",
                "Folder name",
            ),
            edit_name: dialog_field(cx, "files-edit-name", "File name", "Enter your filename"),
            entries: Vec::new(),
            root: None,
            error: None,
            dialog_error: None,
            selected: None,
            filter: None,
            expanded: BTreeSet::new(),
            dialog: FilesDialog::None,
            create_type: FileType::Game,
            edit_type: FileType::Game,
            games: Vec::new(),
            selected_game: 0,
            preview: None,
            due_badges: HashMap::new(),
            loaded: false,
        }
    }

    pub(crate) fn dialog_open(&self) -> bool {
        self.dialog != FilesDialog::None
    }

    pub(crate) fn clear_search(&mut self, cx: &mut Context<Workspace>) {
        self.search
            .update(cx, |field, cx| field.set_text(String::new(), cx));
    }

    pub(crate) fn clear_filter(&mut self) {
        self.filter = None;
    }

    fn dialog_title(&self) -> &'static str {
        match self.dialog {
            FilesDialog::CreateFile => "Create file",
            FilesDialog::CreateDir => "New folder",
            FilesDialog::Edit { .. } => "Edit file",
            FilesDialog::Delete { .. } => "Delete file",
            FilesDialog::MoveConflict { .. } => "Move file",
            FilesDialog::None => "",
        }
    }
}

fn find_entry<'a>(entries: &'a [Entry], path: &Path) -> Option<&'a Entry> {
    for entry in entries {
        if entry.path() == path {
            return Some(entry);
        }
        if let Entry::Directory { children, .. } = entry
            && let Some(found) = find_entry(children, path)
        {
            return Some(found);
        }
    }
    None
}

fn file_icon(kind: FileType) -> &'static str {
    match kind {
        FileType::Repertoire => "book",
        FileType::Game => "chess",
        FileType::Tournament => "flag",
        FileType::Puzzle => "puzzle",
        FileType::Other => "file-text",
    }
}

impl Workspace {
    pub(crate) fn files_refresh(&mut self, cx: &mut Context<Self>) {
        let root = files::document_dir(self.profile_dir.as_deref());
        let old_root = self.files.root.clone();
        if old_root.as_deref() != Some(root.as_path()) {
            self.files.selected = None;
            self.files.expanded.clear();
        }
        match files::load_entries(&root) {
            Ok(entries) => {
                self.files.entries = entries;
                self.files.root = Some(root);
                self.files.error = None;
            }
            Err(error) => {
                self.files.entries.clear();
                self.files.root = Some(root);
                self.files.error = Some(error.message());
            }
        }
        self.files.loaded = true;
        self.files_due_badges();
        let selected = self.files.selected.clone();
        if let Some(path) = selected {
            if find_entry(&self.files.entries, &path).is_some() {
                self.files_selection_changed(cx);
            } else {
                self.files.selected = None;
                self.files.games.clear();
                self.files.preview = None;
            }
        }
        cx.notify();
    }

    fn files_due_badges(&mut self) {
        let mut badges = HashMap::new();
        if let Some(dir) = &self.profile_dir
            && let Ok(decks) = crate::migration::read_practice_decks(dir)
        {
            let now = crate::pages::practice::now_ms();
            for (key, deck) in decks {
                if let Some((file, game)) = ec_migration::parse_deck_storage_key(&key)
                    && game == 0
                    && !deck.positions.is_empty()
                {
                    let stats = ec_practice::get_stats(&deck.positions, now);
                    let pending = stats.due + stats.unseen;
                    if pending > 0 {
                        badges.insert(PathBuf::from(file), pending);
                    }
                }
            }
        }
        self.files.due_badges = badges;
    }

    fn files_selection_changed(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.files.selected.clone() else {
            self.files.games.clear();
            self.files.preview = None;
            return;
        };
        let Some(entry) = find_entry(&self.files.entries, &path).cloned() else {
            return;
        };
        match entry {
            Entry::Directory { .. } => {
                self.files.games.clear();
                self.files.preview = None;
            }
            Entry::File { path, .. } => {
                self.files.games = files::game_labels(&path);
                self.files.selected_game = self
                    .files
                    .selected_game
                    .min(self.files.games.len().saturating_sub(1));
                self.files.preview = files::game_preview(&path, self.files.selected_game);
            }
        }
        cx.notify();
    }

    pub(crate) fn files_select_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.files.selected = Some(path);
        self.files_selection_changed(cx);
    }

    pub(crate) fn files_toggle_dir(&mut self, path: &Path) {
        if !self.files.expanded.remove(path) {
            self.files.expanded.insert(path.to_path_buf());
        }
    }

    pub(crate) fn files_click_entry(&mut self, entry: Entry, cx: &mut Context<Self>) {
        let path = entry.path().to_path_buf();
        self.files.selected = Some(path.clone());
        if entry.is_directory() {
            self.files_toggle_dir(&path);
            self.files.games.clear();
            self.files.preview = None;
            self.files.selected_game = 0;
            cx.notify();
        } else {
            self.files.selected_game = 0;
            self.files_selection_changed(cx);
        }
    }

    pub(crate) fn files_open_entry(&mut self, path: PathBuf, game: usize, cx: &mut Context<Self>) {
        self.load_game(Some(path), game, cx);
    }

    pub(crate) fn files_open_selected(&mut self, cx: &mut Context<Self>) {
        let Some(selected) = self.files.selected.clone() else {
            return;
        };
        let Some(entry) = find_entry(&self.files.entries, &selected).cloned() else {
            return;
        };
        match entry {
            Entry::Directory { path, .. } => {
                self.files_toggle_dir(&path);
                cx.notify();
            }
            Entry::File { path, .. } => {
                let game = self.files.selected_game;
                self.files_open_entry(path, game, cx);
            }
        }
    }

    pub(crate) fn files_select_game(&mut self, index: usize, cx: &mut Context<Self>) {
        self.files.selected_game = index;
        if let Some(path) = self.files.selected.clone() {
            self.files.preview = files::game_preview(&path, index);
        }
        cx.notify();
    }

    fn files_target_dir(&self, _cx: &Context<Self>) -> PathBuf {
        if let Some(selected) = &self.files.selected
            && let Some(entry) = find_entry(&self.files.entries, selected)
        {
            return match entry {
                Entry::Directory { path, .. } => path.clone(),
                Entry::File { path, .. } => path
                    .parent()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.files.root.clone().unwrap_or_default()),
            };
        }
        self.files
            .root
            .clone()
            .unwrap_or_else(files::default_document_dir)
    }

    pub(crate) fn files_open_create_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember_dialog_opener(window, cx);
        self.files
            .create_name
            .update(cx, |field, cx| field.set_text(String::new(), cx));
        self.files
            .create_pgn
            .update(cx, |field, cx| field.set_text(String::new(), cx));
        self.files.create_type = FileType::Game;
        self.files.dialog_error = None;
        self.files.dialog = FilesDialog::CreateFile;
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn files_open_create_dir(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember_dialog_opener(window, cx);
        self.files
            .create_dir_name
            .update(cx, |field, cx| field.set_text(String::new(), cx));
        self.files.dialog_error = None;
        self.files.dialog = FilesDialog::CreateDir;
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn files_open_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(selected) = self.files.selected.clone() else {
            return;
        };
        let Some(Entry::File {
            name,
            path,
            metadata,
            ..
        }) = find_entry(&self.files.entries, &selected).cloned()
        else {
            return;
        };
        self.files
            .edit_name
            .update(cx, |field, cx| field.set_text(name, cx));
        self.files.edit_type = metadata.kind;
        self.files.dialog_error = None;
        self.remember_dialog_opener(window, cx);
        self.files.dialog = FilesDialog::Edit { path };
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn files_request_delete(
        &mut self,
        entry: Entry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.remember_dialog_opener(window, cx);
        self.files.selected = Some(entry.path().to_path_buf());
        self.files.dialog_error = None;
        self.files.dialog = FilesDialog::Delete { entry };
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn files_request_delete_selected(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(selected) = self.files.selected.clone() else {
            return;
        };
        let Some(entry) = find_entry(&self.files.entries, &selected).cloned() else {
            return;
        };
        self.files_request_delete(entry, window, cx);
    }

    /// Handles dropping a dragged file/folder onto a directory (or the root
    /// drop zone). Existing destinations are never overwritten; a conflict
    /// opens a confirmation dialog offering a free name.
    pub(crate) fn files_drop_move(
        &mut self,
        source: PathBuf,
        target_dir: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if source == target_dir || source.parent() == Some(target_dir.as_path()) {
            return;
        }
        match files::move_entry(&source, &target_dir) {
            Ok(path) => {
                self.files.expanded.insert(target_dir.clone());
                self.files_refresh(cx);
                self.files_select_path(path.clone(), cx);
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                self.toast_success(
                    format!("{} {} → {}", t("Moved"), name, target_dir.display()),
                    cx,
                );
                cx.notify();
            }
            Err(FileError::AlreadyExists) => {
                let suggested = files::free_move_name(&target_dir, &source);
                self.files
                    .edit_name
                    .update(cx, |field, cx| field.set_text(suggested, cx));
                self.files.dialog_error = None;
                self.remember_dialog_opener(window, cx);
                self.files.dialog = FilesDialog::MoveConflict { source, target_dir };
                self.focus_dialog_control(window, cx);
                cx.notify();
            }
            Err(error) => {
                self.files.error = Some(error.message());
                self.toast_error(error.message(), cx);
                cx.notify();
            }
        }
    }

    pub(crate) fn files_dialog_cancel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.files.dialog = FilesDialog::None;
        self.files.dialog_error = None;
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn files_set_create_type(&mut self, kind: FileType, cx: &mut Context<Self>) {
        self.files.create_type = kind;
        cx.notify();
    }

    pub(crate) fn files_set_edit_type(&mut self, kind: FileType, cx: &mut Context<Self>) {
        self.files.edit_type = kind;
        cx.notify();
    }

    pub(crate) fn files_dialog_submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dialog = self.files.dialog.clone();
        match dialog {
            FilesDialog::CreateFile => {
                let name = self.files.create_name.read(cx).text();
                let pgn = self.files.create_pgn.read(cx).text();
                let dir = self.files_target_dir(cx);
                match files::create_file(&dir, &name, self.files.create_type, Some(pgn.as_str())) {
                    Ok(path) => {
                        self.files.dialog = FilesDialog::None;
                        self.files.dialog_error = None;
                        self.restore_dialog_opener(window, cx);
                        self.files_refresh(cx);
                        self.files_select_path(path, cx);
                    }
                    Err(error) => self.files.dialog_error = Some(error.message()),
                }
            }
            FilesDialog::CreateDir => {
                let name = self.files.create_dir_name.read(cx).text();
                let dir = self.files_target_dir(cx);
                match files::create_directory(&dir, &name) {
                    Ok(path) => {
                        self.files.dialog = FilesDialog::None;
                        self.files.dialog_error = None;
                        self.restore_dialog_opener(window, cx);
                        self.files_refresh(cx);
                        self.files.expanded.insert(dir);
                        self.files_select_path(path, cx);
                    }
                    Err(error) => self.files.dialog_error = Some(error.message()),
                }
            }
            FilesDialog::Edit { path } => {
                let name = self.files.edit_name.read(cx).text();
                match files::edit_file(&path, &name, self.files.edit_type) {
                    Ok(new_path) => {
                        self.files.dialog = FilesDialog::None;
                        self.files.dialog_error = None;
                        self.restore_dialog_opener(window, cx);
                        self.files_refresh(cx);
                        self.files_select_path(new_path, cx);
                    }
                    Err(error) => self.files.dialog_error = Some(error.message()),
                }
            }
            FilesDialog::Delete { entry } => match files::delete_entry(&entry) {
                Ok(()) => {
                    self.files.dialog = FilesDialog::None;
                    self.files.dialog_error = None;
                    self.restore_dialog_opener(window, cx);
                    self.files.selected = None;
                    self.files_refresh(cx);
                    self.toast_success(t("File deleted"), cx);
                }
                Err(error) => {
                    self.files.dialog_error = Some(error.message());
                    self.toast_error(error.message(), cx);
                }
            },
            FilesDialog::MoveConflict { source, target_dir } => {
                let name = self.files.edit_name.read(cx).text();
                match files::move_entry_as(&source, &target_dir, &name) {
                    Ok(path) => {
                        self.files.dialog = FilesDialog::None;
                        self.files.dialog_error = None;
                        self.restore_dialog_opener(window, cx);
                        self.files.expanded.insert(target_dir.clone());
                        self.files_refresh(cx);
                        self.files_select_path(path, cx);
                        self.toast_success(t("Moved"), cx);
                    }
                    Err(error) => {
                        self.files.dialog_error = Some(error.message());
                        self.toast_error(error.message(), cx);
                    }
                }
            }
            FilesDialog::None => {}
        }
        cx.notify();
    }

    pub(crate) fn files_duplicate_selected(&mut self, cx: &mut Context<Self>) {
        let Some(selected) = self.files.selected.clone() else {
            return;
        };
        let Some(Entry::File { .. }) = find_entry(&self.files.entries, &selected) else {
            return;
        };
        match files::duplicate_file(&selected) {
            Ok(path) => {
                self.files.error = None;
                self.files_refresh(cx);
                self.files_select_path(path, cx);
                self.toast_success(t("File duplicated"), cx);
            }
            Err(error) => {
                self.files.error = Some(error.message());
                self.toast_error(error.message(), cx);
                cx.notify();
            }
        }
    }

    pub(crate) fn files_set_document_dir(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let Some(profile) = self.profile_dir.clone() else {
            self.files.error = Some(t("Profile directory unavailable").to_string());
            cx.notify();
            return;
        };
        if let Err(error) =
            std::fs::create_dir_all(&path).map_err(|error| FileError::Io(error.to_string()))
        {
            self.files.error = Some(error.message());
            cx.notify();
            return;
        }
        match files::set_document_dir(&profile, &path) {
            Ok(()) => {
                self.files.error = None;
                self.files_refresh(cx);
                self.toast_success(format!("{}: {}", t("Directory saved"), path.display()), cx);
            }
            Err(error) => {
                self.files.error = Some(error.message());
                self.toast_error(error.message(), cx);
                cx.notify();
            }
        }
    }

    pub(crate) fn files_pick_document_dir(&mut self, cx: &mut Context<Self>) {
        let prompt: gpui::SharedString = t("Choose document directory").into();
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(prompt),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = paths.await
                && let Some(path) = paths.pop()
            {
                this.update(cx, |view, cx| view.files_set_document_dir(path, cx))
                    .ok();
            }
        })
        .detach();
    }

    pub(crate) fn files_open_folder(&mut self, cx: &mut Context<Self>) {
        let Some(root) = self.files.root.clone() else {
            return;
        };
        let command = if cfg!(target_os = "macos") {
            "open"
        } else if cfg!(target_os = "windows") {
            "explorer"
        } else {
            "xdg-open"
        };
        if let Err(error) = Command::new(command).arg(&root).spawn() {
            self.files.error = Some(format!("{}: {error}", t("Open folder failed")));
            cx.notify();
        }
    }

    pub(crate) fn files_visible_rows(&self, cx: &gpui::App) -> Vec<(usize, Entry)> {
        let search = self.files.search.read(cx).text();
        let filtered = files::filter_entries(&self.files.entries, &search, self.files.filter);
        let expand_all = !search.trim().is_empty() || self.files.filter.is_some();
        files::flatten_entries(&filtered, &self.files.expanded, expand_all)
    }

    pub(crate) fn files_key(
        &mut self,
        key: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.files.dialog_open() {
            return false;
        }
        let rows = self.files_visible_rows(cx);
        if rows.is_empty() {
            return false;
        }
        let selected_index = self
            .files
            .selected
            .as_deref()
            .and_then(|path| rows.iter().position(|(_, entry)| entry.path() == path));
        match key {
            "up" | "down" => {
                let next = match (key, selected_index) {
                    ("up", Some(index)) => index.saturating_sub(1),
                    ("up", None) => 0,
                    ("down", Some(index)) => (index + 1).min(rows.len() - 1),
                    _ => 0,
                };
                let entry = rows[next].1.clone();
                let path = entry.path().to_path_buf();
                self.files_select_path(path, cx);
                true
            }
            "enter" => {
                if let Some(index) = selected_index {
                    let entry = rows[index].1.clone();
                    if entry.is_directory() {
                        let path = entry.path().to_path_buf();
                        self.files_toggle_dir(&path);
                        cx.notify();
                    } else {
                        let path = entry.path().to_path_buf();
                        let game = self.files.selected_game;
                        self.files_open_entry(path, game, cx);
                    }
                } else {
                    let entry = rows[0].1.clone();
                    self.files_click_entry(entry, cx);
                }
                true
            }
            "delete" | "backspace" => {
                if selected_index.is_some() {
                    self.files_request_delete_selected(window, cx);
                    true
                } else {
                    false
                }
            }
            "space" => {
                let current = self.files.search.read(cx).text();
                self.files
                    .search
                    .update(cx, |field, cx| field.set_text(format!("{current} "), cx));
                cx.notify();
                true
            }
            _ if key.chars().count() == 1 && key.chars().all(|ch| !ch.is_control()) => {
                let current = self.files.search.read(cx).text();
                self.files.search.update(cx, |field, cx| {
                    field.set_text(format!("{current}{key}"), cx)
                });
                cx.notify();
                true
            }
            _ => false,
        }
    }

    pub(crate) fn files_escape(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.files.dialog_open() {
            self.files_dialog_cancel(window, cx);
            return true;
        }
        if !self.files.search.read(cx).text().is_empty() {
            self.files.clear_search(cx);
            cx.notify();
            return true;
        }
        if self.files.filter.is_some() {
            self.files.clear_filter();
            cx.notify();
            return true;
        }
        false
    }

    pub(crate) fn files_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let root = self.files.root.clone();
        let search_text = self.files.search.read(cx).text();
        let filtered = files::filter_entries(&self.files.entries, &search_text, self.files.filter);
        let expand_all = !search_text.trim().is_empty() || self.files.filter.is_some();
        let rows = files::flatten_entries(&filtered, &self.files.expanded, expand_all);
        let selected_entry = self
            .files
            .selected
            .as_deref()
            .and_then(|path| find_entry(&self.files.entries, path))
            .cloned();

        let mut page = div()
            .id("files-page")
            .debug_selector(|| "files-page".into())
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .gap(px(theme::SPACE_SM))
            .px(px(theme::SPACE_SM))
            .pt(px(8.))
            .pb(px(theme::SPACE_SM));

        let mut header = div()
            .flex()
            .items_center()
            .gap(px(theme::SPACE_SM))
            .flex_wrap()
            .flex_none()
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XL)))
                    .font_weight(theme::WEIGHT_BOLD)
                    .text_color(theme::text_bright())
                    .child(t("Files")),
            );
        if let Some(root) = &root {
            header = header.child(
                div()
                    .flex_1()
                    .min_w(px(120.))
                    .min_w_0()
                    .truncate()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(root.display().to_string()),
            );
        }
        header = header
            .child(
                button("Open folder")
                    .debug_selector(|| "files-open-folder".into())
                    .h(px(30.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.files_open_folder(cx);
                    })),
            )
            .child(
                button("Change folder…")
                    .debug_selector(|| "files-change-dir".into())
                    .h(px(30.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.files_pick_document_dir(cx);
                    })),
            );
        page = page.child(header);

        if let Some(error) = &self.files.error {
            page = page.child(
                div()
                    .flex_none()
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.5))
                    .bg(theme::danger().opacity(0.12))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        }

        let mut left = div()
            .id("files-panel")
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .rounded(px(theme::RADIUS_MD))
            .border_1()
            .border_color(theme::border())
            .bg(theme::background())
            .overflow_hidden();

        let toolbar = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .p(px(8.))
            .flex_none()
            .child(div().flex_1().min_w_0().child(self.files.search.clone()))
            .child(
                icon_button("files-create-file", "file-plus", "New file", false, 30.)
                    .debug_selector(|| "files-create-file".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.files_open_create_file(window, cx);
                    })),
            )
            .child(
                icon_button("files-create-dir", "folder-plus", "New folder", false, 30.)
                    .debug_selector(|| "files-create-dir".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.files_open_create_dir(window, cx);
                    })),
            );
        left = left.child(toolbar);

        let mut filters = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(4.))
            .px(px(8.))
            .pb(px(6.))
            .flex_none();
        for kind in FileType::ALL {
            let active = self.files.filter == Some(kind);
            let debug = format!("files-filter-{}", kind.as_str());
            filters = filters.child(
                div()
                    .id(debug.clone())
                    .debug_selector(move || debug.clone())
                    .role(Role::RadioButton)
                    .aria_label(t(kind.label()))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(24.))
                    .px(px(8.))
                    .rounded(px(theme::RADIUS_XS))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(t(kind.label()))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.files.filter = if view.files.filter == Some(kind) {
                            None
                        } else {
                            Some(kind)
                        };
                        cx.notify();
                    })),
            );
        }
        left = left
            .child(filters)
            .child(div().h(px(1.)).bg(theme::border()).flex_none());

        let mut tree = div()
            .id("files-tree")
            .debug_selector(|| "files-tree".into())
            .flex()
            .flex_col()
            .gap(px(1.))
            .flex_1()
            .min_h(px(120.))
            .min_w_0()
            .overflow_y_scroll()
            .p(px(4.))
            .on_drop(cx.listener(|view, drag: &FileDrag, window, cx| {
                if let Some(root) = view.files.root.clone() {
                    view.files_drop_move(drag.path.clone(), root, window, cx);
                }
            }));
        if let Some(error) = &self.files.error {
            tree = tree.child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .py(px(40.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        } else if rows.is_empty() {
            let searching = !search_text.trim().is_empty() || self.files.filter.is_some();
            tree = tree.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .py(px(48.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(56.))
                            .rounded_full()
                            .bg(theme::surface_hover())
                            .child(icon(
                                if searching { "search" } else { "folder-open" },
                                28.,
                                theme::dimmed(),
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::dimmed())
                            .child(t(if searching {
                                "No results"
                            } else {
                                "No files yet"
                            })),
                    )
                    .when(!searching, |column| {
                        column.child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Create a file or folder to get started")),
                        )
                    }),
            );
        } else {
            for (index, (depth, entry)) in rows.into_iter().enumerate() {
                let path = entry.path().to_path_buf();
                let is_dir = entry.is_directory();
                let is_selected = self.files.selected.as_deref() == Some(path.as_path());
                let expanded = expand_all || self.files.expanded.contains(&path);
                let name = entry.name().to_string();
                let icon_name = match &entry {
                    Entry::Directory { .. } => {
                        if expanded {
                            "folder-open"
                        } else {
                            "folder"
                        }
                    }
                    Entry::File { metadata, .. } => file_icon(metadata.kind),
                };
                let icon_color = if is_selected {
                    theme::primary_light_text()
                } else {
                    theme::text()
                };
                let mut row = div()
                    .id(("file-row", index))
                    .debug_selector(move || format!("file-row-{index}"))
                    .role(Role::Button)
                    .aria_label(name.clone())
                    .aria_selected(is_selected)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .h(px(30.))
                    .flex_none()
                    .pl(px(8. + depth as f32 * 16.))
                    .pr(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .cursor_pointer()
                    .border_1()
                    .border_color(theme::border().opacity(0.0))
                    .when(is_selected, |row| {
                        row.bg(theme::primary_light())
                            .border_color(theme::primary().opacity(0.5))
                    })
                    .when(!is_selected, |row| {
                        row.hover(|style| style.bg(theme::surface_hover()))
                    });
                if is_dir {
                    row = row.child(icon(
                        if expanded {
                            "chevron-down"
                        } else {
                            "chevron-right"
                        },
                        14.,
                        theme::dimmed(),
                    ));
                } else {
                    row = row.child(div().w(px(14.)).flex_none());
                }
                row = row.child(icon(icon_name, 16., icon_color)).child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(if is_selected {
                            theme::primary_light_text()
                        } else {
                            theme::text()
                        })
                        .child(name),
                );
                if let Entry::File { metadata, .. } = &entry
                    && metadata.kind == FileType::Repertoire
                    && let Some(due) = self.files.due_badges.get(&path)
                {
                    row = row.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(3.))
                            .px(px(5.))
                            .h(px(18.))
                            .rounded(px(theme::RADIUS_XS))
                            .bg(theme::warning().opacity(0.16))
                            .text_size(px(theme::scaled_font(10.)))
                            .text_color(theme::warning())
                            .child(icon("target", 10., theme::warning()))
                            .child(due.to_string()),
                    );
                }
                let click_entry = entry.clone();
                row = row.on_click(cx.listener(
                    move |view, event: &gpui::ClickEvent, window, cx| {
                        view.focus.focus(window, cx);
                        view.files_click_entry(click_entry.clone(), cx);
                        if event.click_count() >= 2
                            && let Entry::File { path, .. } = &click_entry
                        {
                            let path = path.clone();
                            view.files_open_entry(path, 0, cx);
                        }
                    },
                ));
                let drag_path = entry.path().to_path_buf();
                let drag_name = entry.name().to_string();
                row = row.on_drag(
                    FileDrag {
                        path: drag_path,
                        name: drag_name,
                    },
                    |drag, _, _, cx| {
                        cx.new(|_| FileDragPreview {
                            name: drag.name.clone(),
                        })
                    },
                );
                if is_dir {
                    let target_path = entry.path().to_path_buf();
                    row = row.on_drop(cx.listener(move |view, drag: &FileDrag, window, cx| {
                        view.files_drop_move(drag.path.clone(), target_path.clone(), window, cx);
                    }));
                }
                tree = tree.child(row);
            }
        }
        left = left.child(tree);

        let right = self.files_selected_panel(selected_entry, cx);

        page = page.child(
            div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .gap(px(theme::SPACE_SM))
                .child(left)
                .child(right),
        );

        if self.files.dialog_open() {
            page = page.child(self.files_dialog(cx));
        }
        page
    }

    fn files_selected_panel(
        &self,
        selected: Option<Entry>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let mut panel = div()
            .id("files-selected")
            .flex()
            .flex_col()
            .w(px(310.))
            .flex_none()
            .min_h_0()
            .rounded(px(theme::RADIUS_MD))
            .border_1()
            .border_color(theme::border())
            .bg(theme::background())
            .overflow_hidden();

        let Some(selected) = selected else {
            return panel.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.))
                    .flex_1()
                    .p(px(theme::SPACE_MD))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(76.))
                            .rounded_full()
                            .bg(theme::surface_hover())
                            .child(icon("file-description", 38., theme::dimmed())),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_MD)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::dimmed())
                            .child(t("No file selected")),
                    ),
            );
        };

        match selected {
            Entry::Directory { name, children, .. } => {
                let count = children.len();
                let count_label = if count == 1 {
                    "1 item".to_string()
                } else {
                    t("{count} items").replace("{count}", &count.to_string())
                };
                panel.child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap(px(8.))
                        .flex_1()
                        .p(px(theme::SPACE_MD))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(76.))
                                .rounded_full()
                                .bg(theme::surface_hover())
                                .child(icon("folder", 38., theme::dimmed())),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(theme::text_bright())
                                .child(name),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::dimmed())
                                .child(count_label),
                        ),
                )
            }
            Entry::File {
                name,
                path,
                num_games,
                metadata,
                ..
            } => {
                let mut header = div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(4.))
                    .p(px(theme::SPACE_SM))
                    .flex_none()
                    .child(
                        div()
                            .min_w_0()
                            .w_full()
                            .text_center()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XL)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::text_bright())
                            .child(name),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.))
                            .px(px(8.))
                            .h(px(22.))
                            .rounded(px(theme::RADIUS_SM))
                            .bg(theme::surface_hover())
                            .child(icon(file_icon(metadata.kind), 13., theme::text()))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::text())
                                    .child(t(metadata.kind.label())),
                            ),
                    );
                header = header.child(div().h(px(1.)).w_full().bg(theme::border()).mt(px(6.)));

                let actions = div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(5.))
                    .flex_wrap()
                    .px(px(8.))
                    .py(px(6.))
                    .flex_none()
                    .child(
                        button("Open")
                            .debug_selector(|| "files-open".into())
                            .h(px(28.))
                            .px(px(8.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.files_open_selected(cx);
                            })),
                    )
                    .child(
                        button("Edit")
                            .debug_selector(|| "files-edit".into())
                            .h(px(28.))
                            .px(px(8.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.files_open_edit(window, cx);
                            })),
                    )
                    .child(
                        button("Duplicate")
                            .debug_selector(|| "files-duplicate".into())
                            .h(px(28.))
                            .px(px(8.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.files_duplicate_selected(cx);
                            })),
                    )
                    .child(
                        button("Delete")
                            .debug_selector(|| "files-delete".into())
                            .h(px(28.))
                            .px(px(8.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::danger())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.files_request_delete_selected(window, cx);
                            })),
                    );
                panel = panel
                    .child(header)
                    .child(actions)
                    .child(
                        div()
                            .flex_none()
                            .pb(px(6.))
                            .text_center()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(if num_games == 1 {
                                t("1 game").to_string()
                            } else {
                                t("{count} games").replace("{count}", &num_games.to_string())
                            }),
                    )
                    .child(div().h(px(1.)).bg(theme::border()).flex_none());

                if self.files.games.is_empty() {
                    panel = panel.child(
                        div()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap(px(6.))
                            .flex_1()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(t("No games in this file")),
                    );
                } else {
                    let mut games = div()
                        .id("files-games")
                        .flex()
                        .flex_col()
                        .gap(px(1.))
                        .max_h(px(132.))
                        .overflow_y_scroll()
                        .p(px(4.))
                        .flex_none();
                    for (index, label) in self.files.games.iter().enumerate() {
                        let active = index == self.files.selected_game;
                        let game_path = path.clone();
                        games = games.child(
                            div()
                                .id(("files-game", index))
                                .debug_selector(move || format!("files-game-{index}"))
                                .role(Role::Button)
                                .aria_label(label.clone())
                                .aria_selected(active)
                                .tab_index(0)
                                .focus(|style| style.border_1().border_color(theme::focus_ring()))
                                .flex_none()
                                .px(px(8.))
                                .py(px(4.))
                                .rounded(px(theme::RADIUS_SM))
                                .truncate()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(if active {
                                    theme::primary_light_text()
                                } else {
                                    theme::text()
                                })
                                .when(active, |row| row.bg(theme::primary_light()))
                                .when(!active, |row| {
                                    row.cursor_pointer()
                                        .hover(|style| style.bg(theme::surface_hover()))
                                })
                                .child(label.clone())
                                .on_click(cx.listener(
                                    move |view, event: &gpui::ClickEvent, window, cx| {
                                        view.focus.focus(window, cx);
                                        if event.click_count() >= 2 {
                                            view.files_open_entry(game_path.clone(), index, cx);
                                        } else {
                                            view.files_select_game(index, cx);
                                        }
                                    },
                                )),
                        );
                    }
                    panel = panel
                        .child(games)
                        .child(div().h(px(1.)).bg(theme::border()).flex_none());
                    let preview = self
                        .files
                        .preview
                        .clone()
                        .unwrap_or_else(|| t("No moves").to_string());
                    panel = panel.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.))
                            .flex_1()
                            .min_h_0()
                            .p(px(8.))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(10.)))
                                    .font_weight(theme::WEIGHT_SEMIBOLD)
                                    .text_color(theme::dimmed())
                                    .child(t("Moves")),
                            )
                            .child(
                                div()
                                    .id("files-preview")
                                    .flex()
                                    .flex_wrap()
                                    .items_start()
                                    .content_start()
                                    .gap(px(4.))
                                    .flex_1()
                                    .min_h_0()
                                    .min_w_0()
                                    .overflow_y_scroll()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::text())
                                    .symbol_fallback()
                                    .children(preview.split_whitespace().map(|token| {
                                        div()
                                            .flex_none()
                                            .px(px(2.))
                                            .rounded(px(theme::RADIUS_XS))
                                            .bg(theme::surface())
                                            .child(token.to_string())
                                    })),
                            ),
                    );
                }
                panel
            }
        }
    }

    fn files_dialog(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let title = self.files.dialog_title();
        let mut body = div()
            .id("files-dialog-body")
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .min_h_0()
            .overflow_y_scroll();

        match &self.files.dialog {
            FilesDialog::CreateFile => {
                body = body
                    .child(self.files_field_row("Name", self.files.create_name.clone()))
                    .child(self.files_type_picker(true, cx))
                    .child(self.files_field_row("PGN Game", self.files.create_pgn.clone()));
            }
            FilesDialog::CreateDir => {
                body = body.child(self.files_field_row("Name", self.files.create_dir_name.clone()));
            }
            FilesDialog::Edit { .. } => {
                body = body
                    .child(self.files_field_row("Name", self.files.edit_name.clone()))
                    .child(self.files_type_picker(false, cx));
            }
            FilesDialog::MoveConflict { source, target_dir } => {
                let source_name = source
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                body = body
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(format!(
                                "{} {}",
                                t("A file with that name already exists in the target folder."),
                                t("Existing files are never overwritten.")
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(format!(
                                "{}: {} → {}",
                                source_name,
                                source.display(),
                                target_dir.display()
                            )),
                    )
                    .child(self.files_field_row("New name", self.files.edit_name.clone()));
                let name = self.files.edit_name.read(cx).text();
                if let Err(error) = files::validate_move_destination(source, target_dir, &name) {
                    body = body.child(
                        div()
                            .debug_selector(|| "files-move-error".into())
                            .px(px(8.))
                            .py(px(6.))
                            .rounded(px(theme::RADIUS_SM))
                            .bg(theme::danger().opacity(0.12))
                            .border_1()
                            .border_color(theme::danger().opacity(0.5))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::danger())
                            .child(error.message()),
                    );
                }
            }
            FilesDialog::Delete { entry } => {
                let name = entry.name().to_string();
                let (message, detail) = match entry {
                    Entry::Directory { .. } => (
                        t("Are you sure you want to delete {fileName}?")
                            .replace("{fileName}", &name),
                        t(
                            "This permanently deletes the folder and all its contents. This cannot be undone.",
                        ),
                    ),
                    Entry::File { .. } => (
                        t("Are you sure you want to delete {fileName}?")
                            .replace("{fileName}", &name),
                        t(
                            "This permanently deletes the PGN and its .info metadata. This cannot be undone.",
                        ),
                    ),
                };
                body = body
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(message),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(detail),
                    );
            }
            FilesDialog::None => {}
        }
        if let Some(error) = &self.files.dialog_error {
            body = body.child(
                div()
                    .px(px(8.))
                    .py(px(6.))
                    .rounded(px(theme::RADIUS_SM))
                    .bg(theme::danger().opacity(0.12))
                    .border_1()
                    .border_color(theme::danger().opacity(0.5))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        }

        let mut footer = div()
            .flex()
            .items_center()
            .justify_end()
            .gap(px(8.))
            .pt(px(4.));
        let cancel = button("Cancel")
            .debug_selector(|| "files-dialog-cancel".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.files_dialog_cancel(window, cx);
            }));
        footer = footer.child(activate_with_key(cancel, cx, |view, window, cx| {
            view.files_dialog_cancel(window, cx);
        }));
        match &self.files.dialog {
            FilesDialog::Delete { .. } => {
                let confirm = danger_button("files-delete-confirm", "Delete", "Confirm delete")
                    .debug_selector(|| "files-delete-confirm".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.files_dialog_submit(window, cx);
                    }));
                footer = footer.child(activate_with_key(confirm, cx, |view, window, cx| {
                    view.files_dialog_submit(window, cx);
                }));
            }
            _ => {
                let label = if matches!(self.files.dialog, FilesDialog::Edit { .. }) {
                    "Save"
                } else if matches!(self.files.dialog, FilesDialog::MoveConflict { .. }) {
                    "Move"
                } else {
                    "Create"
                };
                let submit = primary_button("files-dialog-submit", label, label)
                    .debug_selector(|| "files-dialog-submit".into())
                    .h(px(32.))
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.files_dialog_submit(window, cx);
                    }));
                footer = footer.child(activate_with_key(submit, cx, |view, window, cx| {
                    view.files_dialog_submit(window, cx);
                }));
            }
        }
        body = body.child(footer);

        let dialog_id = "files-dialog";
        div()
            .id(dialog_id)
            .debug_selector(|| dialog_id.into())
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme::dim_black())
            .child(
                card()
                    .w(px(420.))
                    .max_h(px(520.))
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .p(px(theme::SPACE_MD))
                            .border_b_1()
                            .border_color(theme::border())
                            .flex_none()
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t(title)),
                            )
                            .child(activate_with_key(
                                icon_button("files-dialog-close", "x", "Close", false, 26.)
                                    .track_focus(&self.dialog_focus)
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.files_dialog_cancel(window, cx);
                                    })),
                                cx,
                                |view, window, cx| view.files_dialog_cancel(window, cx),
                            )),
                    )
                    .child(body),
            )
    }

    fn files_field_row(&self, label: &'static str, field: Entity<TextField>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .text_color(theme::text())
                    .child(t(label)),
            )
            .child(field)
    }

    fn files_type_picker(&self, create: bool, cx: &mut Context<Self>) -> Div {
        let selected = if create {
            self.files.create_type
        } else {
            self.files.edit_type
        };
        let mut grid = div().grid().grid_cols(3).gap(px(5.)).w_full();
        for kind in FileType::ALL {
            let active = kind == selected;
            let debug = format!(
                "files-{}-type-{}",
                if create { "create" } else { "edit" },
                kind.as_str()
            );
            grid = grid.child(
                div()
                    .id(debug.clone())
                    .debug_selector(move || debug.clone())
                    .role(Role::RadioButton)
                    .aria_label(t(kind.label()))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(32.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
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
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(t(kind.label()))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        if create {
                            view.files_set_create_type(kind, cx);
                        } else {
                            view.files_set_edit_type(kind, cx);
                        }
                    })),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .text_color(theme::text())
                    .child(t("File type")),
            )
            .child(grid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{Entity, MouseButton, TestAppContext, VisualTestContext};

    fn open_files<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
        docs: &Path,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        files::set_document_dir(profile, docs).unwrap();
        cx.update(crate::bind_keys);
        let profile_dir = profile.to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.navigate_sidebar(crate::Page::Files, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("files-page").is_some());
        (workspace, cx)
    }

    fn click(cx: &mut VisualTestContext, selector: &'static str) {
        let bounds = cx
            .debug_bounds(selector)
            .unwrap_or_else(|| panic!("missing {selector}"));
        cx.simulate_click(bounds.center(), Default::default());
        cx.run_until_parked();
    }

    fn set_text(
        workspace: &Entity<Workspace>,
        cx: &mut VisualTestContext,
        selector: &'static str,
        text: &str,
    ) {
        workspace.update(cx, |view, cx| match selector {
            "create_name" => view
                .files
                .create_name
                .update(cx, |field, cx| field.set_text(text.into(), cx)),
            "create_pgn" => view
                .files
                .create_pgn
                .update(cx, |field, cx| field.set_text(text.into(), cx)),
            "edit_name" => view
                .files
                .edit_name
                .update(cx, |field, cx| field.set_text(text.into(), cx)),
            "search" => view
                .files
                .search
                .update(cx, |field, cx| field.set_text(text.into(), cx)),
            _ => panic!("unknown field"),
        });
        cx.run_until_parked();
    }

    #[gpui::test]
    fn create_never_overwrites_and_duplicate_is_unique(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let existing =
            files::create_file(docs.path(), "existing", FileType::Game, Some("1. e4 *")).unwrap();
        let (workspace, cx) = open_files(cx, profile.path(), docs.path());

        click(cx, "files-create-file");
        assert!(cx.debug_bounds("files-dialog").is_some());
        set_text(&workspace, cx, "create_name", "existing");
        click(cx, "files-dialog-submit");
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "1. e4 *");
        let existing_info: crate::files::FileInfoMetadata =
            serde_json::from_slice(&std::fs::read(docs.path().join("existing.info")).unwrap())
                .unwrap();
        assert_eq!(existing_info.kind, FileType::Game);
        assert!(cx.debug_bounds("files-dialog").is_some());

        // A fresh name succeeds with metadata and PGN text.
        set_text(&workspace, cx, "create_name", "fresh");
        set_text(&workspace, cx, "create_pgn", "1. d4 *");
        click(cx, "files-create-type-repertoire");
        click(cx, "files-dialog-submit");
        assert!(cx.debug_bounds("files-dialog").is_none());
        let fresh = docs.path().join("fresh.pgn");
        assert_eq!(std::fs::read_to_string(&fresh).unwrap(), "1. d4 *");
        let info: crate::files::FileInfoMetadata =
            serde_json::from_slice(&std::fs::read(docs.path().join("fresh.info")).unwrap())
                .unwrap();
        assert_eq!(info.kind, FileType::Repertoire);

        // Duplicate never clobbers existing files and picks a unique name.
        workspace.update(cx, |view, cx| {
            view.files_select_path(fresh.clone(), cx);
        });
        cx.run_until_parked();
        click(cx, "files-duplicate");
        assert_eq!(
            std::fs::read_to_string(docs.path().join("fresh copy.pgn")).unwrap(),
            "1. d4 *"
        );
        workspace.update(cx, |view, cx| {
            view.files_select_path(fresh.clone(), cx);
        });
        cx.run_until_parked();
        click(cx, "files-duplicate");
        assert!(docs.path().join("fresh copy 2.pgn").is_file());
        assert!(docs.path().join("fresh copy 2.info").is_file());
        // New folder refuses existing names.
        std::fs::create_dir(docs.path().join("taken")).unwrap();
        click(cx, "files-create-dir");
        workspace.update(cx, |view, cx| {
            view.files
                .create_dir_name
                .update(cx, |field, cx| field.set_text("taken".into(), cx));
        });
        click(cx, "files-dialog-submit");
        assert!(cx.debug_bounds("files-dialog").is_some());
        click(cx, "files-dialog-cancel");
        assert!(cx.debug_bounds("files-dialog").is_none());
    }

    #[gpui::test]
    fn rename_refuses_collision_and_updates_sidecar(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let one = files::create_file(docs.path(), "one", FileType::Game, Some("1. e4 *")).unwrap();
        let two =
            files::create_file(docs.path(), "two", FileType::Puzzle, Some("1. d4 *")).unwrap();
        let (workspace, cx) = open_files(cx, profile.path(), docs.path());

        workspace.update(cx, |view, cx| {
            view.files_select_path(one.clone(), cx);
        });
        cx.run_until_parked();
        click(cx, "files-edit");
        set_text(&workspace, cx, "edit_name", "two");
        click(cx, "files-dialog-submit");
        assert_eq!(std::fs::read_to_string(&one).unwrap(), "1. e4 *");
        assert_eq!(std::fs::read_to_string(&two).unwrap(), "1. d4 *");
        assert!(cx.debug_bounds("files-dialog").is_some());
        let two_info: crate::files::FileInfoMetadata =
            serde_json::from_slice(&std::fs::read(docs.path().join("two.info")).unwrap()).unwrap();
        assert_eq!(two_info.kind, FileType::Puzzle);

        set_text(&workspace, cx, "edit_name", "renamed");
        click(cx, "files-edit-type-repertoire");
        click(cx, "files-dialog-submit");
        assert!(!one.exists());
        assert!(two.exists());
        let renamed = docs.path().join("renamed.pgn");
        assert_eq!(std::fs::read_to_string(&renamed).unwrap(), "1. e4 *");
        let renamed_info: crate::files::FileInfoMetadata =
            serde_json::from_slice(&std::fs::read(docs.path().join("renamed.info")).unwrap())
                .unwrap();
        assert_eq!(renamed_info.kind, FileType::Repertoire);
        assert!(!docs.path().join("one.info").exists());
    }

    #[gpui::test]
    fn delete_requires_explicit_confirmation(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let doomed =
            files::create_file(docs.path(), "doomed", FileType::Game, Some("1. e4 *")).unwrap();
        let (workspace, cx) = open_files(cx, profile.path(), docs.path());
        workspace.update(cx, |view, cx| {
            view.files_select_path(doomed.clone(), cx);
        });
        cx.run_until_parked();
        click(cx, "files-delete");
        assert!(cx.debug_bounds("files-dialog").is_some());
        assert!(cx.debug_bounds("files-delete-confirm").is_some());
        assert!(doomed.exists());
        click(cx, "files-dialog-cancel");
        assert!(doomed.exists());
        assert!(docs.path().join("doomed.info").exists());

        click(cx, "files-delete");
        click(cx, "files-delete-confirm");
        assert!(!doomed.exists());
        assert!(!docs.path().join("doomed.info").exists());
        assert!(cx.debug_bounds("files-dialog").is_none());
    }

    #[gpui::test]
    fn filter_search_sort_open_and_document_directory(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        files::create_file(docs.path(), "beta", FileType::Game, Some("1. d4 *")).unwrap();
        files::create_file(docs.path(), "alpha", FileType::Puzzle, Some("1. c4 *")).unwrap();
        let openings = files::create_directory(docs.path(), "openings").unwrap();
        files::create_file(&openings, "rep", FileType::Repertoire, Some("1. e4 *")).unwrap();
        let (workspace, cx) = open_files(cx, profile.path(), docs.path());

        let names = |view: &Workspace, cx: &gpui::App| -> Vec<String> {
            view.files_visible_rows(cx)
                .into_iter()
                .map(|(_, entry)| entry.name().to_string())
                .collect()
        };
        workspace.read_with(cx, |view, app| {
            assert_eq!(names(view, app), ["openings", "alpha", "beta"]);
        });

        click(cx, "files-filter-repertoire");
        workspace.read_with(cx, |view, app| {
            assert_eq!(names(view, app), ["openings", "rep"]);
        });
        click(cx, "files-filter-repertoire");
        click(cx, "files-filter-puzzle");
        workspace.read_with(cx, |view, app| {
            assert_eq!(names(view, app), ["alpha"]);
        });
        click(cx, "files-filter-puzzle");

        set_text(&workspace, cx, "search", "beta");
        workspace.read_with(cx, |view, app| {
            assert_eq!(names(view, app), ["beta"]);
        });
        set_text(&workspace, cx, "search", "");
        workspace.read_with(cx, |view, app| {
            assert_eq!(names(view, app), ["openings", "alpha", "beta"]);
        });

        // Open the selected game in a new tab with the keyboard.
        let beta = docs.path().join("beta.pgn");
        workspace.update(cx, |view, cx| {
            view.files_select_path(beta, cx);
        });
        cx.run_until_parked();
        click(cx, "file-row-2");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.page == crate::Page::Board);
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
        });

        // Changing the document directory persists to directories.json.
        let other = tempfile::tempdir().unwrap();
        workspace.update(cx, |view, cx| {
            view.files_set_document_dir(other.path().to_path_buf(), cx);
        });
        cx.run_until_parked();
        assert_eq!(files::document_dir(Some(profile.path())), other.path());
        workspace.read_with(cx, |view, app| {
            assert!(view.files_visible_rows(app).is_empty());
        });
    }
    #[gpui::test]
    fn files_dialog_focus_order_and_escape_restore_opener(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_files(cx, profile.path(), docs.path());
        workspace.update_in(cx, |view, window, cx| {
            view.files
                .search
                .update(cx, |field, cx| field.focus(window, cx));
        });
        cx.run_until_parked();
        let workspace_focus = workspace.read_with(cx, |view, _| view.focus.clone());
        let dir_field_handle = workspace.read_with(cx, |view, app| {
            gpui::Focusable::focus_handle(view.files.create_dir_name.read(app), app)
        });
        let dialog_handle = workspace.read_with(cx, |view, _| view.dialog_focus.clone());
        click(cx, "files-create-dir");
        assert!(cx.debug_bounds("files-dialog").is_some());
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(dialog_handle.clone()),
            "dialog opens on its close control"
        );
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(dir_field_handle.clone()),
            "Tab enters the first form field"
        );
        // Escape from the focused field closes the dialog and restores the
        // search field that opened it.
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        assert!(cx.debug_bounds("files-dialog").is_none());
        let restored = cx
            .update(|window, app| window.focused(app))
            .expect("focus restored");
        assert_ne!(restored, dialog_handle);
        assert_ne!(restored, dir_field_handle);
        assert_ne!(restored, workspace_focus);

        // Global Escape from a non-text dialog control also closes and
        // restores rather than falling back to the workspace handle.
        click(cx, "files-create-dir");
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(dialog_handle.clone())
        );
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        assert!(cx.debug_bounds("files-dialog").is_none());
        let restored_again = cx
            .update(|window, app| window.focused(app))
            .expect("focus restored");
        assert_ne!(restored_again, dialog_handle);
        assert_ne!(restored_again, workspace_focus);
    }

    #[gpui::test]
    fn drag_moves_between_directories_and_conflicts_never_overwrite(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let archive = files::create_directory(docs.path(), "archive").unwrap();
        let study = files::create_file(docs.path(), "study", FileType::Repertoire, Some("1. e4 *"))
            .unwrap();
        let (workspace, cx) = open_files(cx, profile.path(), docs.path());
        cx.run_until_parked();
        // Rows sort directories first: file-row-0 archive, file-row-1 study.
        let from = cx.debug_bounds("file-row-1").unwrap().center();
        let to = cx.debug_bounds("file-row-0").unwrap().center();
        cx.simulate_mouse_down(from, MouseButton::Left, Default::default());
        cx.simulate_mouse_move(
            from + gpui::point(px(10.), px(0.)),
            MouseButton::Left,
            Default::default(),
        );
        cx.simulate_mouse_move(to, MouseButton::Left, Default::default());
        cx.simulate_mouse_up(to, MouseButton::Left, Default::default());
        cx.run_until_parked();
        let moved = archive.join("study.pgn");
        assert!(moved.is_file(), "drag should move the PGN into archive");
        assert!(archive.join("study.info").is_file());
        assert!(!study.exists());
        assert!(!docs.path().join("study.info").exists());
        workspace.read_with(cx, |view, _| {
            assert!(!view.toasts.is_empty(), "move should raise a toast");
        });

        // Conflict: archive already has a different file with the same name.
        let _root_clash =
            files::create_file(docs.path(), "clash", FileType::Game, Some("1. d4 *")).unwrap();
        let target_clash =
            files::create_file(&archive, "clash", FileType::Game, Some("1. c4 *")).unwrap();
        workspace.update(cx, |view, cx| view.files_refresh(cx));
        cx.run_until_parked();
        // Rows: archive (0), archive/clash (1), archive/study (2), root clash (3).
        let from = cx.debug_bounds("file-row-3").unwrap().center();
        let to = cx.debug_bounds("file-row-0").unwrap().center();
        cx.simulate_mouse_down(from, MouseButton::Left, Default::default());
        cx.simulate_mouse_move(
            from + gpui::point(px(10.), px(0.)),
            MouseButton::Left,
            Default::default(),
        );
        cx.simulate_mouse_move(to, MouseButton::Left, Default::default());
        cx.simulate_mouse_up(to, MouseButton::Left, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("files-dialog").is_some());
        assert_eq!(std::fs::read_to_string(&target_clash).unwrap(), "1. c4 *");
        assert!(docs.path().join("clash.pgn").is_file());
        workspace.read_with(cx, |view, app| {
            assert_eq!(view.files.edit_name.read(app).text(), "clash copy");
        });
        // The suggested free name shows no error; entering a colliding name
        // shows the validation error live.
        assert!(cx.debug_bounds("files-move-error").is_none());
        workspace.update(cx, |view, cx| {
            view.files
                .edit_name
                .update(cx, |field, cx| field.set_text("clash".into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("files-move-error").is_some());
        workspace.update(cx, |view, cx| {
            view.files
                .edit_name
                .update(cx, |field, cx| field.set_text("clash copy".into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("files-move-error").is_none());
        click(cx, "files-dialog-cancel");
        assert!(docs.path().join("clash.pgn").is_file());
        assert_eq!(std::fs::read_to_string(&target_clash).unwrap(), "1. c4 *");

        // Repeating and confirming moves under the suggested free name.
        let from = cx.debug_bounds("file-row-3").unwrap().center();
        let to = cx.debug_bounds("file-row-0").unwrap().center();
        cx.simulate_mouse_down(from, MouseButton::Left, Default::default());
        cx.simulate_mouse_move(
            from + gpui::point(px(10.), px(0.)),
            MouseButton::Left,
            Default::default(),
        );
        cx.simulate_mouse_move(to, MouseButton::Left, Default::default());
        cx.simulate_mouse_up(to, MouseButton::Left, Default::default());
        cx.run_until_parked();
        click(cx, "files-dialog-submit");
        assert!(cx.debug_bounds("files-dialog").is_none());
        assert!(!docs.path().join("clash.pgn").exists());
        assert_eq!(std::fs::read_to_string(&target_clash).unwrap(), "1. c4 *");
        assert_eq!(
            std::fs::read_to_string(archive.join("clash copy.pgn")).unwrap(),
            "1. d4 *"
        );
    }
}

//! Puzzles page: DuckDB puzzle databases, solving flow and session resume.

use crate::board::{index, parse_square, piece_path, position, square};
use crate::catalog::{self, CatalogPhase, InstallJob};
use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::shapes;
use crate::text_input::TextField;
use crate::theme::{self, PieceSet};
use crate::ui::{activate_with_key, button, card, icon, icon_button, light_button};
use crate::{Document, Workspace};
use ec_accounts::{CancelToken, PuzzleCatalogEntry, puzzle_target_path};
use ec_domain::Tree;
use ec_puzzles::{
    Puzzle, PuzzleDatabase, PuzzleDatabaseInfo, PuzzleFilter, PuzzleOutcome, PuzzleService,
    PuzzleSession,
};
use gpui::{
    Context, Div, Entity, IntoElement, MouseButton, Render, Window, div, img, prelude::*, px,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SETTINGS_FILE: &str = "puzzles.json";
const SESSION_FILE: &str = "puzzle-session.json";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PuzzleSettings {
    #[serde(default)]
    pub(crate) databases: Vec<PathBuf>,
    #[serde(default)]
    pub(crate) selected: Option<PathBuf>,
    #[serde(default = "default_min_rating")]
    pub(crate) min_rating: u16,
    #[serde(default = "default_max_rating")]
    pub(crate) max_rating: u16,
    #[serde(default)]
    pub(crate) theme: Option<String>,
    #[serde(default)]
    pub(crate) hide_rating: bool,
    #[serde(default)]
    pub(crate) progressive: bool,
    #[serde(default)]
    pub(crate) jump_immediately: bool,
    #[serde(default = "default_true")]
    pub(crate) track_time: bool,
}

fn default_min_rating() -> u16 {
    1000
}

fn default_max_rating() -> u16 {
    1500
}

fn default_true() -> bool {
    true
}

impl Default for PuzzleSettings {
    fn default() -> Self {
        Self {
            databases: Vec::new(),
            selected: None,
            min_rating: default_min_rating(),
            max_rating: default_max_rating(),
            theme: None,
            hide_rating: false,
            progressive: false,
            jump_immediately: false,
            track_time: true,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Feedback {
    Correct,
    Incorrect,
    Solution,
}

pub(crate) struct Puzzles {
    service: Arc<PuzzleService>,
    settings: PuzzleSettings,
    dir: Option<PathBuf>,
    databases: Vec<PuzzleDatabaseInfo>,
    themes: Vec<String>,
    themes_missing: bool,
    session: Option<PuzzleSession>,
    line: Vec<String>,
    tree: Tree,
    selected: Option<usize>,
    pub(crate) promotion: Option<String>,
    feedback: Option<Feedback>,
    hint_step: u8,
    solved: bool,
    outcome: Option<PuzzleOutcome>,
    active_themes: Vec<String>,
    pub(crate) deleting: Option<PathBuf>,
    error: String,
    loading: bool,
    generation: u64,
    start: Option<Instant>,
    elapsed_ms: u64,
    settings_open: bool,
    min_field: Entity<TextField>,
    max_field: Entity<TextField>,
    pub(crate) add_open: bool,
    catalog_entries: Vec<PuzzleCatalogEntry>,
    catalog_loading: bool,
    catalog_error: String,
    catalog_generation: u64,
    catalog_cancel: Option<CancelToken>,
    downloads: BTreeMap<usize, InstallJob>,
    download_errors: BTreeMap<usize, String>,
    job_counter: u64,
    pub(crate) piece_anim: Option<crate::pages::board::MoveAnimation>,
    anim_counter: u64,
}

fn text_field(
    cx: &mut Context<Workspace>,
    debug: &'static str,
    aria: &'static str,
    placeholder: &'static str,
    value: &str,
) -> Entity<TextField> {
    cx.new(|cx| {
        let mut field = TextField::new(cx, t(placeholder))
            .with_identity(debug, aria)
            .without_icon();
        field.set_text(value.to_string(), cx);
        field
    })
}

impl Puzzles {
    #[cfg(test)]
    pub(crate) fn settings_ref(&self) -> &PuzzleSettings {
        &self.settings
    }

    pub(crate) fn new(cx: &mut Context<Workspace>) -> Self {
        let min_field = text_field(cx, "puzzles-min", "Minimum rating", "Min", "1000");
        let max_field = text_field(cx, "puzzles-max", "Maximum rating", "Max", "1500");
        Self {
            service: Arc::new(PuzzleService::new()),
            settings: PuzzleSettings::default(),
            dir: None,
            databases: Vec::new(),
            themes: Vec::new(),
            themes_missing: false,
            session: None,
            line: Vec::new(),
            tree: Tree::default(),
            selected: None,
            promotion: None,
            feedback: None,
            hint_step: 0,
            solved: false,
            outcome: None,
            active_themes: Vec::new(),
            deleting: None,
            error: String::new(),
            loading: false,
            generation: 0,
            start: None,
            elapsed_ms: 0,
            settings_open: false,
            min_field,
            max_field,
            add_open: false,
            catalog_entries: Vec::new(),
            catalog_loading: false,
            catalog_error: String::new(),
            catalog_generation: 0,
            catalog_cancel: None,
            downloads: BTreeMap::new(),
            download_errors: BTreeMap::new(),
            job_counter: 0,
            piece_anim: None,
            anim_counter: 0,
        }
    }

    fn current_puzzle(&self) -> Option<&Puzzle> {
        self.session.as_ref().and_then(|session| session.current())
    }

    fn selected_has_no_session(&self) -> bool {
        let Some(selected) = &self.settings.selected else {
            return false;
        };
        if self.session.is_some() {
            return false;
        }
        self.databases
            .iter()
            .any(|database| Path::new(&database.path) == selected.as_path())
    }

    fn is_locked(&self) -> bool {
        self.solved
            || matches!(
                self.feedback,
                Some(Feedback::Incorrect | Feedback::Solution)
            )
    }

    fn save_settings_sync(&mut self) {
        let Some(dir) = &self.dir else {
            return;
        };
        if let Err(error) = std::fs::create_dir_all(dir) {
            self.error = format!("{}: {error}", t("Puzzle storage error"));
            return;
        }
        match serde_json::to_vec_pretty(&self.settings) {
            Ok(bytes) => {
                if let Err(error) = std::fs::write(dir.join(SETTINGS_FILE), bytes) {
                    self.error = format!("{}: {error}", t("Puzzle storage error"));
                }
            }
            Err(error) => {
                self.error = format!("{}: {error}", t("Puzzle storage error"));
            }
        }
    }

    fn save_session_sync(&mut self) {
        let Some(dir) = &self.dir else {
            return;
        };
        let path = dir.join(SESSION_FILE);
        match &self.session {
            Some(session) => {
                if let Err(error) = session.save(&path) {
                    self.error = format!("{}: {error}", t("Puzzle storage error"));
                }
            }
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn reset_board_from_current(&mut self) {
        self.line.clear();
        self.selected = None;
        self.promotion = None;
        self.hint_step = 0;
        self.feedback = None;
        self.solved = false;
        self.active_themes.clear();
        self.elapsed_ms = 0;
        self.start = Some(Instant::now());
        self.piece_anim = None;
        self.tree = Tree::default();
        let Some(puzzle) = self.current_puzzle().cloned() else {
            self.outcome = None;
            return;
        };
        let moves = split_moves(&puzzle);
        let outcome = self
            .session
            .as_ref()
            .and_then(|session| session.outcome_for(puzzle.id));
        self.outcome = outcome;
        if moves.is_empty() {
            return;
        }
        if outcome == Some(PuzzleOutcome::Correct) {
            self.line = moves;
            self.tree = build_tree(&puzzle.fen, &self.line);
            self.solved = true;
            self.feedback = Some(Feedback::Correct);
        } else {
            self.line.push(moves[0].clone());
            self.tree = build_tree(&puzzle.fen, &self.line);
            if outcome == Some(PuzzleOutcome::Incorrect) {
                self.feedback = Some(Feedback::Incorrect);
            }
        }
    }

    fn record_sync(&mut self, outcome: PuzzleOutcome) {
        let elapsed = self
            .start
            .map(|start| start.elapsed().as_millis() as u64)
            .unwrap_or(self.elapsed_ms);
        self.elapsed_ms = elapsed;
        if let Some(session) = &mut self.session
            && let Some(puzzle) = session.current().cloned()
            && session.outcome_for(puzzle.id) != Some(outcome)
        {
            let _ = session.record_result(outcome, Some(elapsed));
        }
        self.outcome = Some(outcome);
        self.save_session_sync();
    }
}

fn split_moves(puzzle: &Puzzle) -> Vec<String> {
    puzzle.moves.split_whitespace().map(str::to_owned).collect()
}

fn build_tree(fen: &str, moves: &[String]) -> Tree {
    let mut tree = Tree::from_fen(fen).unwrap_or_default();
    for mv in moves {
        if tree.play(mv).is_err() {
            break;
        }
    }
    tree
}

fn puzzle_flipped(puzzle: &Puzzle) -> bool {
    let side = puzzle.fen.split_whitespace().nth(1).unwrap_or("w");
    side == "w"
}

fn uci_squares(uci: &str) -> Option<(usize, usize)> {
    if uci.len() < 4 {
        return None;
    }
    Some((parse_square(&uci[0..2])?, parse_square(&uci[2..4])?))
}

fn format_puzzle_time(ms: u64) -> String {
    let total_seconds = ms / 1000;
    let minutes = total_seconds / 60;
    let seconds = total_seconds % 60;
    let tenths = (ms % 1000) / 100;
    if minutes > 0 {
        format!("{minutes}:{seconds:02}.{tenths}")
    } else {
        format!("{seconds}.{tenths}s")
    }
}

fn format_theme_label(theme: &str) -> String {
    let mut spaced = String::new();
    let chars: Vec<char> = theme.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '_' || ch == '-' {
            spaced.push(' ');
            continue;
        }
        if i > 0 {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let camel = prev.is_ascii_lowercase() && ch.is_ascii_uppercase();
            let acronym = prev.is_ascii_uppercase()
                && ch.is_ascii_uppercase()
                && next.is_some_and(|next| next.is_ascii_lowercase());
            let digit_letter = prev.is_ascii_alphabetic() && ch.is_ascii_digit();
            let letter_digit = prev.is_ascii_digit() && ch.is_ascii_alphabetic();
            if camel || acronym || digit_letter || letter_digit {
                spaced.push(' ');
            }
        }
        spaced.push(ch);
    }
    let words: Vec<String> = spaced
        .split_whitespace()
        .map(|word| {
            if word.chars().all(|ch| ch.is_ascii_digit()) {
                word.to_string()
            } else {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => {
                        format!(
                            "{}{}",
                            first.to_ascii_uppercase(),
                            chars.as_str().to_ascii_lowercase()
                        )
                    }
                    None => String::new(),
                }
            }
        })
        .collect();
    if words.is_empty() {
        theme.to_string()
    } else {
        words.join(" ")
    }
}

fn database_title(info: &PuzzleDatabaseInfo) -> String {
    let title = &info.title;
    let lower = title.to_ascii_lowercase();
    if lower.ends_with(".duckdb") {
        title[..title.len() - 7].to_string()
    } else if lower.ends_with(".db3") {
        title[..title.len() - 4].to_string()
    } else {
        title.clone()
    }
}

fn parse_rating(text: &str, fallback: u16) -> u16 {
    text.trim().parse::<u16>().unwrap_or(fallback).min(4000)
}

enum PuzzleTaskError {
    NoPuzzles,
    Legacy,
    Other(String),
}

impl From<ec_puzzles::PuzzleError> for PuzzleTaskError {
    fn from(error: ec_puzzles::PuzzleError) -> Self {
        match error {
            ec_puzzles::PuzzleError::NoPuzzles => Self::NoPuzzles,
            ec_puzzles::PuzzleError::LegacyDatabase => Self::Legacy,
            other => Self::Other(other.to_string()),
        }
    }
}

fn task_error_text(error: PuzzleTaskError) -> String {
    match error {
        PuzzleTaskError::NoPuzzles => t("No puzzles match the current filter.").to_string(),
        PuzzleTaskError::Legacy => {
            t("This puzzle database uses the old SQLite format.").to_string()
        }
        PuzzleTaskError::Other(error) => format!("{}: {error}", t("Puzzle error")),
    }
}

fn task_error_text_owned(error: PuzzleTaskError) -> String {
    task_error_text(error)
}

fn load_themes_for(path: &PathBuf) -> (Vec<String>, bool, String) {
    match PuzzleDatabase::open(path).and_then(|db| db.themes()) {
        Ok(themes) => (themes, false, String::new()),
        Err(error) => {
            let message = error.to_string();
            let lower = message.to_ascii_lowercase();
            let missing = lower.contains("no such table") || lower.contains("themes");
            if missing {
                (Vec::new(), true, String::new())
            } else {
                (Vec::new(), false, message)
            }
        }
    }
}

fn puzzle_tag_themes(db: &PathBuf, puzzle_id: i32) -> Vec<String> {
    PuzzleDatabase::open(db)
        .and_then(|database| database.themes_for_puzzle(puzzle_id))
        .unwrap_or_default()
}

#[derive(Clone, Copy)]
struct PuzzleDragged {
    from: usize,
    piece: char,
    side: gpui::Pixels,
    piece_set: PieceSet,
}

impl Render for PuzzleDragged {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        img(piece_path(self.piece_set, self.piece)).size(self.side)
    }
}

impl Workspace {
    pub(crate) fn load_puzzle_state_from_dir(&mut self, dir: PathBuf, cx: &mut Context<Self>) {
        self.puzzles.dir = Some(dir.clone());
        let settings_path = dir.join(SETTINGS_FILE);
        if let Ok(bytes) = std::fs::read(&settings_path) {
            match serde_json::from_slice::<PuzzleSettings>(&bytes) {
                Ok(settings) => self.puzzles.settings = settings,
                Err(error) => {
                    self.puzzles.error = format!("{}: {error}", t("Puzzle settings invalid"));
                }
            }
        }
        // Discover puzzle databases placed in the configured puzzles directory.
        let scan_dir = crate::files::directory_path(Some(&dir), crate::files::PUZZLES_DIR_KEY);
        if let Ok(entries) = std::fs::read_dir(&scan_dir) {
            let mut paths: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| {
                    path.extension().is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("duckdb") || ext.eq_ignore_ascii_case("db3")
                    })
                })
                .collect();
            paths.sort();
            for path in paths {
                if !self.puzzles.settings.databases.contains(&path) {
                    self.puzzles.settings.databases.push(path);
                }
            }
        }
        let session_path = dir.join(SESSION_FILE);
        if session_path.exists() {
            match PuzzleSession::load(&session_path) {
                Ok(session) => {
                    let db = session.database_path.clone();
                    if self.puzzles.settings.selected.is_none()
                        && self.puzzles.settings.databases.contains(&db)
                    {
                        self.puzzles.settings.selected = Some(db.clone());
                    }
                    if self.puzzles.settings.selected.as_ref() == Some(&db) {
                        self.puzzles.session = Some(session);
                    }
                }
                Err(error) => {
                    self.puzzles.error = format!("{}: {error}", t("Puzzle session invalid"));
                }
            }
        }
        let min = self.puzzles.settings.min_rating.to_string();
        let max = self.puzzles.settings.max_rating.to_string();
        self.puzzles
            .min_field
            .update(cx, |field, cx| field.set_text(min, cx));
        self.puzzles
            .max_field
            .update(cx, |field, cx| field.set_text(max, cx));
        self.puzzles.reset_board_from_current();
        self.refresh_puzzle_catalog(cx);
        self.refresh_puzzle_themes(cx);
        if self.puzzles.session.is_some() {
            self.load_puzzle_active_themes(cx);
        }
        cx.notify();
    }

    fn refresh_puzzle_catalog(&mut self, cx: &mut Context<Self>) {
        let paths = self.puzzles.settings.databases.clone();
        let selected = self.puzzles.settings.selected.clone();
        let task = cx.background_spawn(async move {
            let mut infos = Vec::new();
            for path in &paths {
                match ec_puzzles::database_info(path) {
                    Ok(Some(info)) => infos.push(info),
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
            let themes = selected.as_ref().map(load_themes_for);
            (infos, themes)
        });
        cx.spawn(async move |this, cx| {
            let (infos, themes) = task.await;
            this.update(cx, |view, cx| {
                view.puzzles.databases = infos;
                if let Some((list, missing, message)) = themes {
                    view.puzzles.themes = list;
                    view.puzzles.themes_missing = missing;
                    if !message.is_empty() {
                        view.puzzles.error = format!("{}: {message}", t("Puzzle error"));
                    }
                }
                let should_load = view.puzzles.selected_has_no_session();
                cx.notify();
                if should_load {
                    view.puzzle_next(cx);
                }
            })
            .ok();
        })
        .detach();
    }

    fn refresh_puzzle_themes(&mut self, cx: &mut Context<Self>) {
        let Some(selected) = self.puzzles.settings.selected.clone() else {
            self.puzzles.themes.clear();
            self.puzzles.themes_missing = false;
            return;
        };
        let task =
            cx.background_spawn(async move { (selected.clone(), load_themes_for(&selected)) });
        cx.spawn(async move |this, cx| {
            let (path, (themes, missing, message)) = task.await;
            this.update(cx, |view, cx| {
                if view.puzzles.settings.selected.as_ref() != Some(&path) {
                    return;
                }
                view.puzzles.themes = themes;
                view.puzzles.themes_missing = missing;
                if !message.is_empty() {
                    view.puzzles.error = format!("{}: {message}", t("Puzzle error"));
                } else {
                    view.puzzles.error.clear();
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn load_puzzle_active_themes(&mut self, cx: &mut Context<Self>) {
        let Some(db) = self.puzzles.settings.selected.clone() else {
            return;
        };
        let Some(puzzle) = self.puzzles.current_puzzle().cloned() else {
            self.puzzles.active_themes.clear();
            return;
        };
        let puzzle_id = puzzle.id;
        let task = cx.background_spawn(async move { puzzle_tag_themes(&db, puzzle.id) });
        cx.spawn(async move |this, cx| {
            let themes = task.await;
            this.update(cx, |view, cx| {
                if view.puzzles.current_puzzle().map(|puzzle| puzzle.id) == Some(puzzle_id) {
                    view.puzzles.active_themes = themes;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn puzzles_dir(&self) -> Option<PathBuf> {
        self.puzzles
            .dir
            .as_ref()
            .map(|dir| crate::files::directory_path(Some(dir), crate::files::PUZZLES_DIR_KEY))
    }

    pub(crate) fn puzzle_open_add_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember_dialog_opener(window, cx);
        self.puzzles.add_open = true;
        if self.puzzles.catalog_entries.is_empty() || !self.puzzles.catalog_error.is_empty() {
            self.puzzle_fetch_catalog(cx);
        }
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn puzzle_close_add_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.puzzles.add_open = false;
        if let Some(cancel) = self.puzzles.catalog_cancel.take() {
            cancel.cancel();
        }
        self.puzzles.catalog_generation += 1;
        self.puzzles.catalog_loading = false;
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    fn puzzle_fetch_catalog(&mut self, cx: &mut Context<Self>) {
        if let Some(cancel) = self.puzzles.catalog_cancel.take() {
            cancel.cancel();
        }
        self.puzzles.catalog_generation += 1;
        let generation = self.puzzles.catalog_generation;
        self.puzzles.catalog_loading = true;
        self.puzzles.catalog_error.clear();
        let cancel = CancelToken::new();
        self.puzzles.catalog_cancel = Some(cancel.clone());
        let client = self.catalog.client();
        catalog::spawn_task(
            cx,
            &self.catalog,
            async move { client.fetch_puzzles(&cancel).await },
            move |view, result, cx| {
                if view.puzzles.catalog_generation != generation {
                    return;
                }
                view.puzzles.catalog_loading = false;
                match result {
                    Ok(entries) => {
                        view.puzzles.catalog_entries = entries;
                        view.puzzles.catalog_error.clear();
                    }
                    Err(_) => {
                        view.puzzles.catalog_error =
                            t("Couldn't load the list of downloads").to_string();
                    }
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn puzzle_catalog_retry(&mut self, cx: &mut Context<Self>) {
        self.puzzle_fetch_catalog(cx);
    }

    fn puzzle_catalog_installed(&self, entry: &PuzzleCatalogEntry) -> bool {
        if let Some(dir) = self.puzzles_dir()
            && puzzle_target_path(&dir, &entry.title).exists()
        {
            return true;
        }
        self.puzzles
            .databases
            .iter()
            .any(|database| database_title(database) == entry.title)
    }

    pub(crate) fn puzzle_install_catalog(&mut self, index: usize, cx: &mut Context<Self>) {
        if self.puzzles.downloads.contains_key(&index) {
            return;
        }
        let Some(entry) = self.puzzles.catalog_entries.get(index).cloned() else {
            return;
        };
        let Some(dir) = self.puzzles_dir() else {
            self.puzzles
                .download_errors
                .insert(index, t("Profile directory is unavailable.").to_string());
            cx.notify();
            return;
        };
        if let Err(error) = catalog::ensure_dir(&dir) {
            self.puzzles.download_errors.insert(index, error);
            cx.notify();
            return;
        }
        if puzzle_target_path(&dir, &entry.title).exists() {
            cx.notify();
            return;
        }
        self.puzzles.download_errors.remove(&index);
        self.puzzles.job_counter += 1;
        let generation = self.puzzles.job_counter;
        let cancel = CancelToken::new();
        self.puzzles.downloads.insert(
            index,
            InstallJob {
                phase: CatalogPhase::Downloading { percent: None },
                cancel: cancel.clone(),
                generation,
            },
        );
        let client = self.catalog.client();
        let id = format!("puzzle_db_{index}");
        catalog::spawn_install(
            cx,
            &self.catalog,
            cancel,
            move |sink, token| async move {
                client
                    .install_puzzle(&id, &entry, &dir, &*sink, &ec_accounts::NoopLogSink, &token)
                    .await
            },
            move |view, event| {
                if let Some(job) = view.puzzles.downloads.get_mut(&index)
                    && job.generation == generation
                {
                    catalog::apply_progress(job, &event);
                }
            },
            move |view, result, cx| {
                let matches = view
                    .puzzles
                    .downloads
                    .get(&index)
                    .is_some_and(|job| job.generation == generation);
                if !matches {
                    return;
                }
                view.puzzles.downloads.remove(&index);
                match result {
                    Ok(path) => {
                        view.puzzles.download_errors.remove(&index);
                        view.puzzle_add_database(path, cx);
                    }
                    Err(error) => match catalog::catalog_error_text(&error) {
                        Some(message) => {
                            view.puzzles.download_errors.insert(index, message);
                        }
                        None => {
                            view.puzzles.download_errors.remove(&index);
                        }
                    },
                }
                cx.notify();
            },
        );
        cx.notify();
    }

    pub(crate) fn puzzle_cancel_catalog_install(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(job) = self.puzzles.downloads.remove(&index) {
            job.cancel.cancel();
        }
        self.puzzles.download_errors.remove(&index);
        cx.notify();
    }

    pub(crate) fn puzzle_add_database_picker(&mut self, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("Open puzzle database").into()),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(mut paths))) => {
                    if let Some(path) = paths.pop() {
                        view.puzzle_add_database(path, cx);
                    }
                }
                Ok(Err(error)) => {
                    view.puzzles.error = format!("{}: {}", t("Could not open file picker"), error);
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn puzzle_add_database(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let task = cx.background_spawn(async move {
            match ec_puzzles::database_info(&path) {
                Ok(Some(info)) => Ok(info),
                Ok(None) => Err(PuzzleTaskError::Legacy),
                Err(error) => Err(error.into()),
            }
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            this.update(cx, |view, cx| match result {
                Ok(info) => {
                    let path = PathBuf::from(&info.path);
                    view.puzzles.error.clear();
                    if !view.puzzles.settings.databases.contains(&path) {
                        view.puzzles.settings.databases.push(path.clone());
                    }
                    if let Some(existing) = view
                        .puzzles
                        .databases
                        .iter_mut()
                        .find(|database| database.path == info.path)
                    {
                        *existing = info;
                    } else {
                        view.puzzles.databases.push(info);
                    }
                    view.puzzle_select_database(path, cx);
                }
                Err(error) => {
                    view.puzzles.error = task_error_text(error);
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn puzzle_select_database(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.puzzles.settings.selected = Some(path.clone());
        self.puzzles.themes.clear();
        self.puzzles.themes_missing = false;
        self.puzzles.error.clear();
        let same_db = self
            .puzzles
            .session
            .as_ref()
            .is_some_and(|session| session.database_path == path);
        if !same_db {
            self.puzzles.session = None;
        }
        self.puzzles.save_settings_sync();
        self.refresh_puzzle_themes(cx);
        if self
            .puzzles
            .session
            .as_ref()
            .and_then(|session| session.current())
            .is_some()
        {
            self.puzzles.reset_board_from_current();
            self.puzzles.save_session_sync();
            self.load_puzzle_active_themes(cx);
            cx.notify();
        } else {
            self.puzzle_next(cx);
        }
    }

    pub(crate) fn puzzle_next(&mut self, cx: &mut Context<Self>) {
        let Some(db) = self.puzzles.settings.selected.clone() else {
            self.puzzles.error = t("Select a database").to_string();
            cx.notify();
            return;
        };
        let mut min = parse_rating(
            &self.puzzles.min_field.read(cx).text(),
            self.puzzles.settings.min_rating,
        );
        let mut max = parse_rating(
            &self.puzzles.max_field.read(cx).text(),
            self.puzzles.settings.max_rating,
        );
        if self.puzzles.settings.progressive
            && let Some(rating) = self.puzzles.current_puzzle().map(|puzzle| puzzle.rating)
        {
            min = rating.saturating_add(50).min(4000) as u16;
            max = rating.saturating_add(100).min(4000) as u16;
            self.puzzles
                .min_field
                .update(cx, |field, cx| field.set_text(min.to_string(), cx));
            self.puzzles
                .max_field
                .update(cx, |field, cx| field.set_text(max.to_string(), cx));
        }
        if min > max {
            self.puzzles.error = t("Invalid rating range").to_string();
            cx.notify();
            return;
        }
        self.puzzles.settings.min_rating = min;
        self.puzzles.settings.max_rating = max;
        let theme = self.puzzles.settings.theme.clone();
        let filter = match &theme {
            Some(theme) => PuzzleFilter::new(min, max).with_theme(theme.clone()),
            None => PuzzleFilter::new(min, max),
        };
        let mut session = self
            .puzzles
            .session
            .clone()
            .unwrap_or_else(|| PuzzleSession::new(db.clone(), filter.clone()));
        if session.database_path != db {
            session = PuzzleSession::new(db.clone(), filter.clone());
        } else if session.filter != filter {
            session.filter = filter.clone();
            session.puzzles.clear();
            session.current = 0;
        }
        self.puzzles.generation += 1;
        let generation = self.puzzles.generation;
        self.puzzles.loading = true;
        self.puzzles.error.clear();
        let service = Arc::clone(&self.puzzles.service);
        let task = cx.background_spawn(async move {
            let result = session.advance(&service);
            match result {
                Ok(_) => Ok(session.clone()),
                Err(error) => Err(PuzzleTaskError::from(error)),
            }
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            this.update(cx, |view, cx| {
                if view.puzzles.generation != generation {
                    return;
                }
                view.puzzles.loading = false;
                match result {
                    Ok(session) => {
                        view.puzzles.session = Some(session);
                        view.puzzles.reset_board_from_current();
                        view.puzzles.save_session_sync();
                        view.puzzles.save_settings_sync();
                        view.load_puzzle_active_themes(cx);
                    }
                    Err(error) => {
                        view.puzzles.error = task_error_text_owned(error);
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn puzzle_apply_filters(&mut self, cx: &mut Context<Self>) {
        let min = parse_rating(
            &self.puzzles.min_field.read(cx).text(),
            self.puzzles.settings.min_rating,
        );
        let max = parse_rating(
            &self.puzzles.max_field.read(cx).text(),
            self.puzzles.settings.max_rating,
        );
        if min > max {
            self.puzzles.error = t("Invalid rating range").to_string();
            cx.notify();
            return;
        }
        self.puzzles.settings.min_rating = min;
        self.puzzles.settings.max_rating = max;
        self.puzzles.error.clear();
        self.puzzles.save_settings_sync();
        cx.notify();
    }

    pub(crate) fn puzzle_set_theme(&mut self, theme: Option<String>, cx: &mut Context<Self>) {
        self.puzzles.settings.theme = theme;
        self.puzzles.save_settings_sync();
        cx.notify();
    }

    pub(crate) fn puzzle_toggle_setting(&mut self, key: &str, cx: &mut Context<Self>) {
        match key {
            "hide_rating" => self.puzzles.settings.hide_rating = !self.puzzles.settings.hide_rating,
            "progressive" => self.puzzles.settings.progressive = !self.puzzles.settings.progressive,
            "jump" => {
                self.puzzles.settings.jump_immediately = !self.puzzles.settings.jump_immediately
            }
            "track_time" => self.puzzles.settings.track_time = !self.puzzles.settings.track_time,
            _ => {}
        }
        self.puzzles.save_settings_sync();
        cx.notify();
    }

    pub(crate) fn puzzle_toggle_settings(&mut self, cx: &mut Context<Self>) {
        self.puzzles.settings_open = !self.puzzles.settings_open;
        cx.notify();
    }

    pub(crate) fn puzzle_request_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(selected) = self.puzzles.settings.selected.clone() {
            self.remember_dialog_opener(window, cx);
            self.puzzles.deleting = Some(selected);
            self.focus_dialog_control(window, cx);
            cx.notify();
        }
    }

    pub(crate) fn puzzle_cancel_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.puzzles.deleting = None;
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn puzzle_confirm_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(path) = self.puzzles.deleting.take() else {
            return;
        };
        if let Err(error) = self.puzzles.service.delete_database(&path) {
            self.puzzles.error = format!("{}: {error}", t("Puzzle error"));
            self.restore_dialog_opener(window, cx);
            cx.notify();
            return;
        }
        self.puzzles
            .settings
            .databases
            .retain(|candidate| candidate != &path);
        let path_string = path.to_string_lossy().into_owned();
        self.puzzles
            .databases
            .retain(|database| database.path != path_string);
        if self.puzzles.settings.selected.as_ref() == Some(&path) {
            self.puzzles.settings.selected = None;
            self.puzzles.themes.clear();
            self.puzzles.themes_missing = false;
            self.puzzles.session = None;
            self.puzzles.reset_board_from_current();
            self.puzzles.save_session_sync();
        }
        self.puzzles.save_settings_sync();
        self.puzzles.error.clear();
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn puzzle_select_index(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(session) = &mut self.puzzles.session else {
            return;
        };
        if index >= session.puzzles.len() || index == session.current {
            return;
        }
        session.current = index;
        self.puzzles.reset_board_from_current();
        self.puzzles.save_session_sync();
        self.load_puzzle_active_themes(cx);
        cx.notify();
    }

    pub(crate) fn puzzle_clear_session(&mut self, cx: &mut Context<Self>) {
        self.puzzles.session = None;
        self.puzzles.reset_board_from_current();
        self.puzzles.save_session_sync();
        self.puzzles.error.clear();
        cx.notify();
    }

    pub(crate) fn puzzle_analyze(&mut self, cx: &mut Context<Self>) {
        let Some(puzzle) = self.puzzles.current_puzzle().cloned() else {
            return;
        };
        let moves = split_moves(&puzzle);
        let mut tree = build_tree(&puzzle.fen, &moves);
        tree.set_result("*");
        let mut doc = Document::new(tree, None, 0, None);
        doc.flipped = puzzle_flipped(&puzzle);
        self.add_tab(doc, cx);
    }

    pub(crate) fn puzzle_typed_move(&mut self, input: String, cx: &mut Context<Self>) {
        if self.puzzles.current_puzzle().is_none()
            || self.puzzles.is_locked()
            || self.puzzles.promotion.is_some()
        {
            return;
        }
        let uci = input.trim().to_ascii_lowercase();
        let legal = self.puzzles.tree.legal_moves();
        if legal.contains(&uci) {
            self.puzzle_try_move(uci, cx);
            return;
        }
        if uci.len() == 4 && legal.iter().any(|mv| mv.starts_with(&uci)) {
            self.puzzles.promotion = Some(uci);
            self.puzzles.selected = None;
            cx.notify();
        } else {
            self.puzzles.error = t("Illegal move").to_string();
            cx.notify();
        }
    }

    pub(crate) fn puzzle_choose_promotion(&mut self, piece: char, cx: &mut Context<Self>) {
        let Some(prefix) = self.puzzles.promotion.take() else {
            return;
        };
        let uci = format!("{prefix}{piece}");
        let legal = self.puzzles.tree.legal_moves();
        if legal.contains(&uci) {
            self.puzzle_try_move(uci, cx);
        } else {
            self.puzzles.selected = None;
            cx.notify();
        }
    }

    pub(crate) fn puzzle_cancel_selection(&mut self, cx: &mut Context<Self>) {
        self.puzzles.selected = None;
        self.puzzles.promotion = None;
        cx.notify();
    }

    pub(crate) fn puzzle_toggle_shape(
        &mut self,
        color: char,
        from: usize,
        to: usize,
        cx: &mut Context<Self>,
    ) {
        if self.puzzles.current_puzzle().is_none() {
            return;
        }
        self.puzzles
            .tree
            .toggle_shape(color, &square(from), &square(to));
        cx.notify();
    }

    pub(crate) fn puzzle_clear_shapes(&mut self, cx: &mut Context<Self>) {
        if self.puzzles.current_puzzle().is_none() {
            return;
        }
        self.puzzles.tree.clear_shapes();
        cx.notify();
    }

    fn start_puzzle_animation(
        &mut self,
        before_fen: &str,
        uci: &str,
        after_fen: &str,
        cx: &mut Context<Self>,
    ) {
        let duration_ms =
            crate::pages::board::piece_animation_ms(&self.preferences.piece_animation);
        if duration_ms == 0 {
            self.puzzles.piece_anim = None;
            return;
        }
        let Some((from, to, piece)) = crate::pages::board::move_animation_parts(before_fen, uci)
        else {
            return;
        };
        self.puzzles.anim_counter = self.puzzles.anim_counter.wrapping_add(1);
        let id = self.puzzles.anim_counter;
        self.puzzles.piece_anim = Some(crate::pages::board::MoveAnimation {
            id,
            from,
            to,
            piece,
            fen: after_fen.to_string(),
            duration_ms,
        });
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor.timer(Duration::from_millis(duration_ms)).await;
            this.update(cx, |view, cx| {
                if view
                    .puzzles
                    .piece_anim
                    .as_ref()
                    .is_some_and(|anim| anim.id == id)
                {
                    view.puzzles.piece_anim = None;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn puzzle_click(&mut self, cell: usize, cx: &mut Context<Self>) {
        if self.puzzles.current_puzzle().is_none()
            || self.puzzles.is_locked()
            || self.puzzles.promotion.is_some()
        {
            return;
        }
        let legal = self.puzzles.tree.legal_moves();
        if let Some(from) = self.puzzles.selected.take() {
            if from == cell {
                self.puzzles.selected = None;
                cx.notify();
                return;
            }
            let prefix = format!("{}{}", square(from), square(cell));
            if legal.contains(&prefix) {
                self.puzzle_try_move(prefix, cx);
                return;
            }
            if legal.iter().any(|mv| mv.starts_with(&prefix)) {
                self.puzzles.promotion = Some(prefix);
                cx.notify();
                return;
            }
            if legal.iter().any(|mv| mv.starts_with(&square(cell))) {
                self.puzzles.selected = Some(cell);
            }
            cx.notify();
            return;
        }
        if legal.iter().any(|mv| mv.starts_with(&square(cell))) {
            self.puzzles.selected = Some(cell);
            cx.notify();
        }
    }

    pub(crate) fn puzzle_drop(&mut self, from: usize, to: usize, cx: &mut Context<Self>) {
        if from == to || self.puzzles.is_locked() || self.puzzles.promotion.is_some() {
            return;
        }
        self.puzzles.selected = Some(from);
        self.puzzle_click(to, cx);
    }

    fn puzzle_record_outcome(&mut self, outcome: PuzzleOutcome, cx: &mut Context<Self>) {
        self.puzzles.record_sync(outcome);
        self.load_puzzle_active_themes(cx);
    }

    pub(crate) fn puzzle_try_move(&mut self, uci: String, cx: &mut Context<Self>) {
        let Some(puzzle) = self.puzzles.current_puzzle().cloned() else {
            return;
        };
        if self.puzzles.is_locked() {
            return;
        }
        let moves = split_moves(&puzzle);
        let before_fen = self.puzzles.tree.fen();
        let mut trial = self.puzzles.tree.clone();
        if trial.play(&uci).is_err() {
            self.puzzles.error = t("Illegal move").to_string();
            cx.notify();
            return;
        }
        let played_node = trial.current();
        let played_san = trial.nodes().get(played_node).map(|node| node.san.clone());
        let after_user_fen = trial.fen();
        self.puzzles.error.clear();
        let expected = moves.get(self.puzzles.line.len()).cloned();
        let mut reply_san = None;
        let mut anim_before = before_fen.clone();
        let mut anim_uci = uci.clone();
        if expected.as_deref() == Some(uci.as_str()) {
            self.puzzles.tree = trial;
            self.puzzles.line.push(uci);
            self.puzzles.selected = None;
            self.puzzles.promotion = None;
            self.puzzles.hint_step = 0;
            if self.puzzles.line.len() < moves.len() {
                let reply = moves[self.puzzles.line.len()].clone();
                if self.puzzles.tree.play(&reply).is_ok() {
                    let node = self.puzzles.tree.current();
                    reply_san = self
                        .puzzles
                        .tree
                        .nodes()
                        .get(node)
                        .map(|node| node.san.clone());
                    self.puzzles.line.push(reply);
                    anim_before = after_user_fen;
                    anim_uci = moves[self.puzzles.line.len() - 1].clone();
                }
            }
            if self.puzzles.line.len() >= moves.len() {
                self.puzzles.solved = true;
                self.puzzles.feedback = Some(Feedback::Correct);
                self.puzzle_record_outcome(PuzzleOutcome::Correct, cx);
                if self.puzzles.settings.jump_immediately {
                    if let Some(san) = played_san {
                        self.play_san_sound(&san);
                    }
                    if let Some(san) = reply_san {
                        self.play_san_sound(&san);
                    }
                    self.puzzle_next(cx);
                    return;
                }
            }
        } else {
            self.puzzles.tree = trial;
            self.puzzles.line.push(uci);
            self.puzzles.selected = None;
            self.puzzles.promotion = None;
            self.puzzles.hint_step = 0;
            self.puzzles.feedback = Some(Feedback::Incorrect);
            self.puzzle_record_outcome(PuzzleOutcome::Incorrect, cx);
        }
        let after_fen = self.puzzles.tree.fen();
        self.start_puzzle_animation(&anim_before, &anim_uci, &after_fen, cx);
        if let Some(san) = played_san {
            self.play_san_sound(&san);
        }
        if let Some(san) = reply_san {
            self.play_san_sound(&san);
        }
        cx.notify();
    }

    pub(crate) fn puzzle_hint(&mut self, cx: &mut Context<Self>) {
        let Some(puzzle) = self.puzzles.current_puzzle().cloned() else {
            return;
        };
        if self.puzzles.is_locked() || self.puzzles.solved {
            return;
        }
        let moves = split_moves(&puzzle);
        if self.puzzles.line.len() >= moves.len() {
            return;
        }
        if self.puzzles.outcome.is_none() {
            self.puzzle_record_outcome(PuzzleOutcome::Incorrect, cx);
        }
        self.puzzles.hint_step = match self.puzzles.hint_step {
            0 => 1,
            1 => 2,
            _ => 0,
        };
        cx.notify();
    }

    pub(crate) fn puzzle_show_solution(&mut self, cx: &mut Context<Self>) {
        let Some(puzzle) = self.puzzles.current_puzzle().cloned() else {
            return;
        };
        if self.puzzles.outcome != Some(PuzzleOutcome::Correct) {
            self.puzzle_record_outcome(PuzzleOutcome::Incorrect, cx);
        }
        let moves = split_moves(&puzzle);
        let last_uci = moves.last().cloned();
        let before_last = if moves.len() >= 2 {
            build_tree(&puzzle.fen, &moves[..moves.len() - 1]).fen()
        } else {
            puzzle.fen.clone()
        };
        self.puzzles.line = moves.clone();
        self.puzzles.tree = build_tree(&puzzle.fen, &moves);
        if let Some(uci) = last_uci {
            let after = self.puzzles.tree.fen();
            self.start_puzzle_animation(&before_last, &uci, &after, cx);
        }
        self.puzzles.feedback = Some(Feedback::Solution);
        self.puzzles.solved = false;
        self.puzzles.hint_step = 0;
        self.puzzles.selected = None;
        self.puzzles.promotion = None;
        cx.notify();
    }

    pub(crate) fn puzzle_replay(&mut self, cx: &mut Context<Self>) {
        let Some(puzzle) = self.puzzles.current_puzzle().cloned() else {
            return;
        };
        let moves = split_moves(&puzzle);
        let before_fen = self.puzzles.tree.fen();
        self.puzzles.line.clear();
        self.puzzles.feedback = None;
        self.puzzles.solved = false;
        self.puzzles.hint_step = 0;
        self.puzzles.selected = None;
        self.puzzles.promotion = None;
        self.puzzles.error.clear();
        self.puzzles.elapsed_ms = 0;
        self.puzzles.start = Some(Instant::now());
        if let Some(first) = moves.first() {
            self.puzzles.line.push(first.clone());
        }
        self.puzzles.tree = build_tree(&puzzle.fen, &self.puzzles.line);
        if let Some(first) = moves.first() {
            let after = self.puzzles.tree.fen();
            self.start_puzzle_animation(&before_fen, first, &after, cx);
        }
        if !self.puzzles.line.is_empty() {
            let node = self.puzzles.tree.current();
            if let Some(san) = self
                .puzzles
                .tree
                .nodes()
                .get(node)
                .map(|node| node.san.clone())
            {
                self.play_san_sound(&san);
            }
        }
        cx.notify();
    }

    fn puzzle_add_dialog(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let mut list = div()
            .id("puzzles-add-list")
            .debug_selector(|| "puzzles-add-list".into())
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .content_start();
        if self.puzzles.catalog_loading && self.puzzles.catalog_entries.is_empty() {
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .py(px(24.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(icon("loader", 16., theme::primary_light_text()))
                    .child(t("Loading…")),
            );
        }
        if !self.puzzles.catalog_error.is_empty() {
            list = list.child(catalog::catalog_error_alert(
                cx,
                "puzzles-add",
                self.puzzles.catalog_error.clone(),
                |view, _, cx| view.puzzle_catalog_retry(cx),
            ));
        }
        for (index, entry) in self.puzzles.catalog_entries.iter().enumerate() {
            let installed = self.puzzle_catalog_installed(entry);
            let job = self.puzzles.downloads.get(&index);
            let error = self.puzzles.download_errors.get(&index).cloned();
            let stat = |label: &'static str, value: String| {
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(1.))
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(10.)))
                            .font_weight(theme::WEIGHT_BOLD)
                            .text_color(theme::dimmed())
                            .child(t(label).to_uppercase()),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::text_bright())
                            .child(value),
                    )
            };
            let mut card = div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .p(px(theme::SPACE_MD))
                .min_w_0()
                .rounded(px(theme::RADIUS_MD))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .child(
                    div()
                        .text_size(px(theme::scaled_font(10.)))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(theme::dimmed())
                        .child(t("Database").to_uppercase()),
                )
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(theme::text_bright())
                        .child(entry.title.clone()),
                );
            if !entry.description.is_empty() {
                card = card.child(
                    div()
                        .min_w_0()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(entry.description.clone()),
                );
            }
            card = card
                .child(div().h(px(1.)).w_full().bg(theme::border()))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .min_w_0()
                        .child(stat("Size", catalog::format_bytes(entry.storage_size)))
                        .child(stat("Puzzles", catalog::format_count(entry.puzzle_count))),
                )
                .child(catalog::install_control(
                    cx,
                    format!("puzzle-install-{index}"),
                    format!("puzzles-install-{index}"),
                    installed,
                    job,
                    entry.download_link.is_none(),
                    move |view, _, cx| view.puzzle_install_catalog(index, cx),
                    move |view, _, cx| view.puzzle_cancel_catalog_install(index, cx),
                ));
            if let Some(error) = error {
                card = card.child(
                    div()
                        .min_w_0()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::danger())
                        .child(error),
                );
            }
            list = list.child(card);
        }
        let body = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .child(list);
        catalog::modal_shell(
            "puzzles-add-dialog",
            "Add Database",
            |view, window, cx| view.puzzle_close_add_dialog(window, cx),
            body,
            640.,
            640.,
            &self.dialog_focus,
            cx,
        )
    }

    pub(crate) fn puzzle_page(
        &self,
        content_width: f32,
        content_height: f32,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let node = self.current_layout_node(compact);
        let inner_width = (content_width - 24.).max(1.);
        let sizes = crate::layout::pane_sizes(&node, inner_width, content_height);
        let (left_width, left_height) = sizes
            .get(&crate::layout::PaneId::Left)
            .copied()
            .unwrap_or((inner_width, content_height));
        let width = left_width.min((left_height - 25.).max(140.)).max(220.);
        let puzzles = &self.puzzles;
        let piece_set = self.piece_set();
        let board_image = crate::board_images::background_path(&self.preferences.board_image);
        let board_image_key = self.preferences.board_image.clone();
        let (light, dark) = self.theme.colors();
        let move_highlight = self.preferences.move_highlight;
        let show_dests = self.preferences.show_dests;
        let move_method = self.preferences.move_method.clone();
        let drag_enabled = move_method != "select";
        let click_enabled = move_method != "drag";
        let show_coordinates = self.preferences.show_coordinates.clone();
        let erase_drawables = self.preferences.erase_drawables_on_click;
        let snap_arrows = self.preferences.snap_arrows;
        let symbols = self.notation_symbols();
        let settings = &puzzles.settings;
        let current = puzzles.current_puzzle().cloned();
        let board_fen = if current.is_some() {
            puzzles.tree.fen()
        } else {
            Tree::default().fen()
        };
        let flipped = current.as_ref().map(puzzle_flipped).unwrap_or(false);
        let pieces = position(&board_fen);
        let legal = if current.is_some() && !puzzles.is_locked() {
            puzzles.tree.legal_moves()
        } else {
            Vec::new()
        };
        let check_square = crate::pages::board::checked_king_square(&board_fen, move_highlight);
        let selected = puzzles.selected;
        let user_shapes = if current.is_some() {
            let nodes = puzzles.tree.nodes();
            shapes::read(&nodes[puzzles.tree.current()].comments)
        } else {
            Vec::new()
        };
        let last_move = if move_highlight {
            puzzles.line.last().and_then(|mv| uci_squares(mv))
        } else {
            None
        };
        let hint_move = if let Some(puzzle) = &current {
            if puzzles.hint_step > 0 {
                let moves = split_moves(puzzle);
                moves.get(puzzles.line.len()).and_then(|mv| uci_squares(mv))
            } else {
                None
            }
        } else {
            None
        };
        let side = px(width / 8.);
        let side_px = f32::from(side);
        let turn_to_move = current.as_ref().map(|puzzle| {
            if puzzle.fen.split_whitespace().nth(1) == Some("b") {
                "white"
            } else {
                "black"
            }
        });

        let mut board = div()
            .id("puzzle-board")
            .relative()
            .flex()
            .flex_col()
            .size(px(width))
            .flex_none();
        if let Some(path) = board_image {
            board = board.child(img(path).absolute().inset_0().size_full());
        }
        for rank in 0..8 {
            let mut row = div().flex().h(side);
            for file in 0..8 {
                let i = index(rank * 8 + file, flipped);
                let name = square(i);
                let piece = pieces.get(i).copied().unwrap_or(' ');
                let base = if (rank + file) % 2 == 0 { light } else { dark };
                let is_selected = selected == Some(i);
                let is_last = last_move.is_some_and(|(from, to)| from == i || to == i);
                let is_hint_from = hint_move.is_some_and(|(from, _)| from == i);
                let is_check = check_square == Some(i);
                let highlighted = is_selected || is_last || is_check;
                let color = crate::pages::board::square_highlight_color(
                    base,
                    is_selected,
                    is_last,
                    is_check,
                );
                let target = show_dests
                    && selected.is_some_and(|from| {
                        legal
                            .iter()
                            .any(|mv| mv.starts_with(&(square(from) + &name)))
                    });
                let movable_piece = current.is_some()
                    && !puzzles.is_locked()
                    && puzzles.promotion.is_none()
                    && legal.iter().any(|mv| mv.starts_with(&name));
                let drag = PuzzleDragged {
                    from: i,
                    piece,
                    side,
                    piece_set,
                };
                let square_label = format!("{} {}", t("Square"), name);
                let mut tile = div()
                    .id(("puzzle-square", i))
                    .debug_selector(|| name.clone())
                    .role(gpui::Role::Button)
                    .aria_label(square_label)
                    .tab_index(0)
                    .relative()
                    .size(side)
                    .when(board_image.is_none() || highlighted, |tile| {
                        tile.bg(if board_image.is_some() {
                            gpui::rgb(color).opacity(0.55)
                        } else {
                            gpui::rgb(color)
                        })
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |view, event: &gpui::MouseDownEvent, window, cx| {
                            view.focus.focus(window, cx);
                            view.drawing = Some((
                                i,
                                crate::pages::board::annotation_shape_color(&event.modifiers),
                            ));
                        }),
                    )
                    .on_mouse_up(
                        MouseButton::Right,
                        cx.listener(move |view, _, _, cx| {
                            if let Some((from, color)) = view.drawing.take() {
                                let dest = if snap_arrows {
                                    crate::pages::board::snap_arrow_target(from, i)
                                } else {
                                    i
                                };
                                view.puzzle_toggle_shape(color, from, dest, cx);
                            }
                        }),
                    )
                    .when(movable_piece && drag_enabled, |tile| {
                        tile.on_drag(drag, |drag, _, _, cx| cx.new(|_| *drag))
                    })
                    .on_drop(cx.listener(move |view, drag: &PuzzleDragged, window, cx| {
                        view.focus.focus(window, cx);
                        view.puzzle_drop(drag.from, i, cx);
                    }))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        if erase_drawables {
                            view.puzzle_clear_shapes(cx);
                        }
                        if click_enabled {
                            view.puzzle_click(i, cx);
                        }
                    }));
                tile = crate::pages::board::add_board_coordinates(
                    tile,
                    &show_coordinates,
                    &board_image_key,
                    rank,
                    file,
                    &name,
                );
                if target {
                    tile = tile.child(crate::pages::board::destination_marker(
                        piece, side_px, &name,
                    ));
                }
                if is_check {
                    tile = tile.child(crate::pages::board::check_marker(&name));
                }
                if puzzles.hint_step == 1 && is_hint_from {
                    tile = tile.child(
                        div()
                            .absolute()
                            .inset(px(side_px * 0.08))
                            .rounded_full()
                            .border_3()
                            .border_color(theme::success()),
                    );
                }
                if piece != ' ' {
                    tile = tile.child(img(piece_path(piece_set, piece)).size(px(side_px)));
                }
                row = row.child(tile);
            }
            board = board.child(row);
        }
        let mut all_shapes = user_shapes;
        if puzzles.hint_step == 2
            && let Some((from, to)) = hint_move
        {
            all_shapes.push(shapes::Shape {
                from,
                to,
                color: theme::shape_green(),
            });
        }
        if !all_shapes.is_empty() {
            board = board.child(shapes::arrows(all_shapes, flipped));
        }
        if let Some(anim) = puzzles.piece_anim.as_ref()
            && anim.fen == board_fen
            && anim.duration_ms > 0
        {
            board = board.child(crate::pages::board::piece_animation_overlay(
                anim.id,
                anim.from,
                anim.to,
                anim.piece,
                flipped,
                side,
                side_px,
                piece_set,
                anim.duration_ms,
            ));
        }

        if let Some(prefix) = &puzzles.promotion {
            let _ = prefix;
            let choices = [
                (t("Queen"), 'q', "puzzles-promote-q"),
                (t("Rook"), 'r', "puzzles-promote-r"),
                (t("Bishop"), 'b', "puzzles-promote-b"),
                (t("Knight"), 'n', "puzzles-promote-n"),
            ];
            let mut dialog = div()
                .id("puzzle-promotion")
                .debug_selector(|| "puzzle-promotion".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    card().gap(px(8.)).p(px(theme::SPACE_MD)).child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .child(t("Promote to")),
                    ),
                );
            for (label, piece, debug) in choices {
                dialog = dialog.child(
                    div()
                        .id(debug)
                        .debug_selector(move || debug.into())
                        .role(gpui::Role::Button)
                        .aria_label(label)
                        .tab_index(0)
                        .focus(|s| s.border_1().border_color(theme::focus_ring()))
                        .px(px(12.))
                        .py(px(6.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::surface_hover()))
                        .child(label)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.puzzle_choose_promotion(piece, cx);
                        })),
                );
            }
            board = board.child(dialog);
        }

        let mut board_column = div()
            .flex()
            .flex_col()
            .items_center()
            .h_full()
            .flex_none()
            .w(px(width));
        if let Some(turn) = turn_to_move {
            board_column = board_column.child(
                div()
                    .w_full()
                    .min_h(px(40.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .size(px(16.))
                            .rounded(px(theme::RADIUS_XS))
                            .border_1()
                            .border_color(theme::border())
                            .when(turn == "white", |d| d.bg(gpui::rgb(theme::DARK_0)))
                            .when(turn == "black", |d| d.bg(gpui::rgb(theme::DARK_9))),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_LG)))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .text_color(theme::text())
                            .child(if turn == "white" {
                                t("White to move")
                            } else {
                                t("Black to move")
                            }),
                    ),
            );
        }
        board_column = board_column.child(
            div()
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .min_h_0()
                .w_full()
                .child(board),
        );
        if let Some(feedback) = puzzles.feedback {
            let (label, color, icon_name) = match feedback {
                Feedback::Correct => (t("Correct!"), theme::success(), "circle-check"),
                Feedback::Incorrect => (t("Incorrect"), theme::danger(), "circle-x"),
                Feedback::Solution => (t("Solution"), theme::warning(), "eye"),
            };
            board_column = board_column.child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .mt(px(8.))
                    .px(px(theme::SPACE_SM))
                    .py(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(color.opacity(0.5))
                    .bg(color.opacity(0.12))
                    .text_color(color)
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .child(icon(icon_name, 18., color))
                    .child(label),
            );
        }
        if current.is_none() {
            board_column = board_column.child(
                div()
                    .mt(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("Select a database and load a puzzle.")),
            );
        }

        let mut right = div()
            .id("puzzles-right")
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(8.))
            .overflow_y_scroll()
            .pr(px(4.));

        // Toolbar: database picker, add, delete, settings.
        let mut toolbar = card()
            .gap(px(theme::SPACE_SM))
            .p(px(theme::SPACE_MD))
            .flex_none();
        let mut db_chips = div().flex().flex_wrap().items_center().gap(px(4.));
        for (index, database) in puzzles.databases.iter().enumerate() {
            let path = PathBuf::from(&database.path);
            let active = settings.selected.as_ref() == Some(&path);
            let title = database_title(database);
            let label = format!("{} ({})", title, database.puzzle_count);
            db_chips = db_chips.child(
                div()
                    .id(("puzzle-db", index))
                    .debug_selector(move || format!("puzzles-db-{index}"))
                    .role(gpui::Role::Button)
                    .aria_label(label.clone())
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .px(px(8.))
                    .py(px(4.))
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
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::surface_hover()))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .child(label)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.puzzle_select_database(path.clone(), cx);
                    })),
            );
        }
        if puzzles.databases.is_empty() {
            db_chips = db_chips.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("No puzzle databases yet")),
            );
        }
        toolbar = toolbar.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(icon("puzzle", 20., theme::text()))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .text_color(theme::text_bright())
                                .child(t("Puzzles")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(
                            icon_button("puzzles-delete", "trash", "Delete database", false, 28.)
                                .debug_selector(|| "puzzles-delete".into())
                                .when(settings.selected.is_none(), |d| d.opacity(0.4))
                                .on_click(cx.listener(|view, _, window, cx| {
                                    view.puzzle_request_delete(window, cx);
                                })),
                        )
                        .child(
                            icon_button(
                                "puzzles-settings",
                                "settings",
                                "Puzzle settings",
                                puzzles.settings_open,
                                28.,
                            )
                            .debug_selector(|| "puzzles-settings-toggle".into())
                            .on_click(cx.listener(
                                |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.puzzle_toggle_settings(cx);
                                },
                            )),
                        ),
                ),
        );
        let mut selector_row = div().flex().items_center().gap(px(6.)).flex_wrap();
        selector_row = selector_row.child(db_chips).child(
            button("Add database…")
                .debug_selector(|| "puzzles-add".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.puzzle_open_add_dialog(window, cx);
                })),
        );
        selector_row = selector_row.child(
            button("Add from file…")
                .debug_selector(|| "puzzles-add-file".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.puzzle_add_database_picker(cx);
                })),
        );
        toolbar = toolbar.child(selector_row);
        if !puzzles.error.is_empty() {
            toolbar = toolbar.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(puzzles.error.clone()),
            );
        }
        right = right.child(toolbar);

        // Settings panel.
        if puzzles.settings_open {
            let mut settings_panel = card()
                .gap(px(theme::SPACE_SM))
                .p(px(theme::SPACE_MD))
                .flex_none();
            if puzzles.themes_missing {
                settings_panel = settings_panel.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .p(px(8.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::warning().opacity(0.5))
                        .bg(theme::warning().opacity(0.1))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::warning())
                        .child(icon("alert-triangle", 16., theme::warning()))
                        .child(t("Puzzle database outdated")),
                );
            }
            let rating_row = div()
                .flex()
                .items_end()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .flex_1()
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Min")),
                        )
                        .child(puzzles.min_field.clone()),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .flex_1()
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(t("Max")),
                        )
                        .child(puzzles.max_field.clone()),
                )
                .child(
                    button("Apply")
                        .debug_selector(|| "puzzles-apply-filters".into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.puzzle_apply_filters(cx);
                        })),
                );
            settings_panel = settings_panel.child(rating_row);
            let mut theme_list = div()
                .id("puzzle-themes")
                .flex()
                .flex_wrap()
                .gap(px(4.))
                .max_h(px(110.))
                .overflow_y_scroll();
            let all_active = settings.theme.is_none();
            theme_list = theme_list.child(
                div()
                    .id("puzzle-theme-all")
                    .role(gpui::Role::Button)
                    .aria_label(t("All themes"))
                    .aria_selected(all_active)
                    .tab_index(0)
                    .px(px(8.))
                    .py(px(3.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if all_active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if all_active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .cursor_pointer()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if all_active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .child(t("All themes"))
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.puzzle_set_theme(None, cx);
                    })),
            );
            for (index, theme_name) in puzzles.themes.iter().enumerate() {
                let active = settings.theme.as_deref() == Some(theme_name.as_str());
                let label = format_theme_label(theme_name);
                let value = theme_name.clone();
                theme_list = theme_list.child(
                    div()
                        .id(("puzzle-theme", index))
                        .debug_selector(move || format!("puzzles-theme-{index}"))
                        .role(gpui::Role::Button)
                        .aria_label(label.clone())
                        .aria_selected(active)
                        .tab_index(0)
                        .px(px(8.))
                        .py(px(3.))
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
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::surface_hover()))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(if active {
                            theme::primary_light_text()
                        } else {
                            theme::text()
                        })
                        .child(label)
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.puzzle_set_theme(Some(value.clone()), cx);
                        })),
                );
            }
            settings_panel = settings_panel
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("Theme")),
                )
                .child(theme_list);
            let mut switches = div().flex().flex_wrap().gap(px(12.));
            for (key, label, description, checked) in [
                (
                    "progressive",
                    "Progressive",
                    "Auto-increase difficulty",
                    settings.progressive,
                ),
                (
                    "hide_rating",
                    "Hide Rating",
                    "Hide until solved",
                    settings.hide_rating,
                ),
                (
                    "jump",
                    "Jump to next puzzle immediately",
                    "Auto-advance on solve",
                    settings.jump_immediately,
                ),
                (
                    "track_time",
                    "Track Time",
                    "Show time spent & average time spent",
                    settings.track_time,
                ),
            ] {
                let id = match key {
                    "progressive" => "puzzles-switch-progressive",
                    "hide_rating" => "puzzles-switch-hide",
                    "jump" => "puzzles-switch-jump",
                    _ => "puzzles-switch-time",
                };
                switches = switches.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .min_w(px(210.))
                        .child(
                            crate::ui::switch(id, label, checked)
                                .debug_selector(move || format!("puzzles-switch-{key}"))
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.focus.focus(window, cx);
                                    view.puzzle_toggle_setting(key, cx);
                                })),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(1.))
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                        .text_color(theme::text())
                                        .child(t(label)),
                                )
                                .child(
                                    div()
                                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                        .text_color(theme::dimmed())
                                        .child(t(description)),
                                ),
                        ),
                );
            }
            settings_panel = settings_panel.child(switches);
            right = right.child(settings_panel);
        }

        // Stats.
        let mut won = 0usize;
        let mut lost = 0usize;
        let mut streak = 0usize;
        let mut avg_ms = 0u64;
        let mut avg_count = 0u64;
        if let Some(session) = &puzzles.session {
            for puzzle in &session.puzzles {
                match session.outcome_for(puzzle.id) {
                    Some(PuzzleOutcome::Correct) => won += 1,
                    Some(PuzzleOutcome::Incorrect) => lost += 1,
                    None => {}
                }
            }
            for puzzle in session.puzzles.iter().rev() {
                match session.outcome_for(puzzle.id) {
                    Some(PuzzleOutcome::Correct) => streak += 1,
                    Some(PuzzleOutcome::Incorrect) => break,
                    None => {}
                }
            }
            let mut seen = std::collections::HashSet::new();
            for record in session.records.iter().rev() {
                if seen.insert(record.puzzle_id)
                    && record.outcome == PuzzleOutcome::Correct
                    && let Some(ms) = record.time_spent_ms
                {
                    avg_ms += ms;
                    avg_count += 1;
                }
            }
        }
        let total = won + lost;
        let accuracy = (total > 0).then(|| (won as f32 / total as f32 * 100.).round() as u32);
        let rating_text = match &current {
            Some(puzzle) => {
                if puzzles.outcome.is_none() && settings.hide_rating {
                    "?".to_string()
                } else {
                    puzzle.rating.to_string()
                }
            }
            None => "-".to_string(),
        };
        let elapsed = if puzzles.outcome.is_none() {
            puzzles
                .start
                .map(|start| start.elapsed().as_millis() as u64)
                .unwrap_or(puzzles.elapsed_ms)
        } else {
            puzzles.elapsed_ms
        };
        let mut stats = div().flex().gap(px(6.)).flex_none();
        let stat_card = |label: &'static str, value: String, color: gpui::Rgba| {
            card()
                .flex_1()
                .min_w(px(72.))
                .gap(px(2.))
                .p(px(8.))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t(label)),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(color)
                        .child(value),
                )
        };
        stats = stats.child(stat_card("Rating", rating_text, theme::text_bright()));
        if settings.track_time {
            stats = stats.child(stat_card(
                "Time",
                format_puzzle_time(elapsed),
                theme::text_bright(),
            ));
        }
        stats = stats.child(stat_card(
            "Accuracy",
            accuracy
                .map(|value| format!("{value}%"))
                .unwrap_or_else(|| "-".into()),
            match accuracy {
                Some(value) if value >= 50 => theme::success(),
                Some(_) => theme::warning(),
                None => theme::dimmed(),
            },
        ));
        stats = stats.child(stat_card(
            "Streak",
            streak.to_string(),
            theme::text_bright(),
        ));
        if settings.track_time && avg_count > 0 {
            stats = stats.child(stat_card(
                "Avg Time",
                format!("{:.1}s", avg_ms as f64 / avg_count as f64 / 1000.),
                theme::text_bright(),
            ));
        }
        let mut stats_section = div().flex().flex_col().gap(px(6.)).flex_none().child(stats);
        if !puzzles.active_themes.is_empty() && puzzles.outcome.is_some() {
            let mut tags = div().flex().flex_wrap().gap(px(4.));
            for theme_name in &puzzles.active_themes {
                tags = tags.child(
                    div()
                        .px(px(8.))
                        .py(px(2.))
                        .rounded(px(theme::RADIUS_SM))
                        .bg(theme::primary_light())
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::primary_light_text())
                        .child(format_theme_label(theme_name)),
                );
            }
            stats_section = stats_section.child(tags);
        }
        right = right.child(stats_section);

        // Actions.
        let has_puzzle = current.is_some();
        let mut actions_card = card().gap(px(8.)).p(px(theme::SPACE_SM)).flex_none();
        let mut actions_row = div().flex().items_center().gap(px(6.)).flex_wrap();
        actions_row = actions_row
            .child(
                button("New puzzle")
                    .debug_selector(|| "puzzles-next".into())
                    .when(!has_puzzle || puzzles.loading, |d| d.opacity(0.5))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        if !has_puzzle || view.puzzles.loading {
                            return;
                        }
                        view.focus.focus(window, cx);
                        view.puzzle_next(cx);
                    })),
            )
            .child(
                button("Analyze")
                    .debug_selector(|| "puzzles-analyze".into())
                    .when(!has_puzzle, |d| d.opacity(0.5))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        if !has_puzzle {
                            return;
                        }
                        view.focus.focus(window, cx);
                        view.puzzle_analyze(cx);
                    })),
            )
            .child(
                button("Clear Session")
                    .debug_selector(|| "puzzles-clear".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.puzzle_clear_session(cx);
                    })),
            )
            .child(
                button("Replay")
                    .debug_selector(|| "puzzles-replay".into())
                    .when(!has_puzzle, |d| d.opacity(0.45))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        if !has_puzzle {
                            return;
                        }
                        view.focus.focus(window, cx);
                        view.puzzle_replay(cx);
                    })),
            );
        actions_card = actions_card.child(actions_row);
        let hint_disabled = !has_puzzle
            || puzzles.is_locked()
            || puzzles.solved
            || current
                .as_ref()
                .is_some_and(|puzzle| puzzles.line.len() >= split_moves(puzzle).len());
        let solution_row = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .child(
                div().flex_1().min_w_0().child(
                    light_button("puzzles-hint", "Get a Hint", "Get a Hint")
                        .debug_selector(|| "puzzles-hint".into())
                        .when(hint_disabled, |d| d.opacity(0.45))
                        .on_click(cx.listener(move |view, _, window, cx| {
                            if hint_disabled {
                                return;
                            }
                            view.focus.focus(window, cx);
                            view.puzzle_hint(cx);
                        })),
                ),
            )
            .child(
                div().flex_1().min_w_0().child(
                    light_button("puzzles-solution", "View Solution", "View Solution")
                        .debug_selector(|| "puzzles-solution".into())
                        .when(!has_puzzle, |d| d.opacity(0.45))
                        .on_click(cx.listener(move |view, _, window, cx| {
                            if !has_puzzle {
                                return;
                            }
                            view.focus.focus(window, cx);
                            view.puzzle_show_solution(cx);
                        })),
                ),
            );
        actions_card = actions_card.child(solution_row);
        right = right.child(actions_card);

        // History.
        let mut history_card = card().gap(px(4.)).p(px(theme::SPACE_SM)).flex_none().child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .child(t("History")),
        );
        let mut history = div()
            .id("puzzle-history")
            .debug_selector(|| "puzzle-history".into())
            .flex()
            .flex_col()
            .gap(px(2.))
            .max_h(px(150.))
            .overflow_y_scroll();
        if let Some(session) = &puzzles.session {
            for (index, puzzle) in session.puzzles.iter().enumerate() {
                let outcome = session.outcome_for(puzzle.id);
                let active = index == session.current;
                let icon_name = match outcome {
                    Some(PuzzleOutcome::Correct) => "circle-check",
                    Some(PuzzleOutcome::Incorrect) => "circle-x",
                    None => "flag",
                };
                let icon_color = match outcome {
                    Some(PuzzleOutcome::Correct) => theme::success(),
                    Some(PuzzleOutcome::Incorrect) => theme::danger(),
                    None => theme::dimmed(),
                };
                let label = format!("{} · {}", puzzle.id, puzzle.rating);
                history = history.child(
                    div()
                        .id(("puzzle-history-row", index))
                        .debug_selector(move || format!("puzzles-history-{index}"))
                        .role(gpui::Role::Button)
                        .aria_label(label.clone())
                        .aria_selected(active)
                        .tab_index(0)
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(8.))
                        .py(px(4.))
                        .rounded(px(theme::RADIUS_SM))
                        .cursor_pointer()
                        .when(active, |d| d.bg(theme::primary_light()))
                        .hover(|d| d.bg(theme::surface_hover()))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .child(icon(icon_name, 14., icon_color))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_color(theme::text())
                                .child(label),
                        )
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.puzzle_select_index(index, cx);
                        })),
                );
            }
            if session.puzzles.is_empty() {
                history = history.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("No puzzles yet")),
                );
            }
        } else {
            history = history.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("No puzzles yet")),
            );
        }
        history_card = history_card.child(history);
        let mut bottom = div()
            .id("puzzles-bottom")
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .gap(px(8.))
            .overflow_y_scroll()
            .pr(px(4.));
        bottom = bottom.child(history_card);

        // Notation.
        let tokens = crate::pages::board::inline_moves_with(&puzzles.tree, symbols);
        let mut notation = card().flex_none().gap(px(4.)).p(px(theme::SPACE_SM)).child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .child(t("Moves")),
        );
        let mut move_list = div()
            .id("puzzle-moves")
            .flex()
            .flex_wrap()
            .gap(px(2.))
            .text_size(px(theme::scaled_font(theme::FONT_SM)))
            .text_color(theme::text())
            .symbol_fallback();
        if tokens.is_empty() {
            move_list = move_list.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("No moves yet")),
            );
        }
        for token in tokens {
            move_list = move_list.child(
                div()
                    .when(token.id.is_none(), |d| d.text_color(theme::dimmed()))
                    .child(token.text),
            );
        }
        notation = notation.child(move_list);
        bottom = bottom.child(notation);

        let left = div()
            .flex()
            .flex_col()
            .items_center()
            .size_full()
            .min_h_0()
            .min_w_0()
            .child(board_column)
            .into_any_element();
        let top_right = div()
            .id("puzzles-top-scroll")
            .debug_selector(|| "puzzles-top-scroll".into())
            .flex()
            .flex_col()
            .size_full()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .child(right)
            .into_any_element();
        let bottom_right = div()
            .id("puzzles-bottom-scroll")
            .debug_selector(|| "puzzles-bottom-scroll".into())
            .flex()
            .flex_col()
            .size_full()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .child(bottom)
            .into_any_element();
        let panes = crate::layout::LayoutPanes::new(left, top_right, bottom_right);
        let tree = self.render_layout_tree(&node, compact, panes, cx);
        let mut page = div()
            .id("puzzles-page")
            .debug_selector(|| "puzzles-page".into())
            .relative()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .h_full()
            .px(px(12.))
            .pt(px(8.))
            .child(tree);

        if let Some(path) = &puzzles.deleting {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let dialog = div()
                .id("puzzles-delete-dialog")
                .debug_selector(|| "puzzles-delete-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .child(
                    crate::ui::dialog_card(400.)
                        .gap(px(theme::SPACE_SM))
                        .p(px(theme::SPACE_LG))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(t("Delete Puzzle Database")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .child(t("Are you sure you want to delete this puzzle database?")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(name),
                        )
                        .child(
                            crate::ui::dialog_buttons()
                                .child(activate_with_key(
                                    button("Cancel")
                                        .debug_selector(|| "puzzles-cancel-delete".into())
                                        .track_focus(&self.dialog_focus)
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.puzzle_cancel_delete(window, cx);
                                        })),
                                    cx,
                                    |view, window, cx| view.puzzle_cancel_delete(window, cx),
                                ))
                                .child(activate_with_key(
                                    button("Delete")
                                        .text_color(theme::danger())
                                        .border_color(theme::danger().opacity(0.6))
                                        .debug_selector(|| "puzzles-confirm-delete".into())
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.puzzle_confirm_delete(window, cx);
                                        })),
                                    cx,
                                    |view, window, cx| view.puzzle_confirm_delete(window, cx),
                                )),
                        ),
                );
            page = page.child(dialog);
        }
        if puzzles.add_open {
            page = page.child(self.puzzle_add_dialog(cx));
        }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use crate::bind_keys;
    use crate::catalog::test_support::{MockReply, TestHttp};
    use duckdb::{Connection, params};
    use gpui::{App, Entity, TestAppContext, VisualTestContext};
    use std::path::Path;
    use std::time::Duration;

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

    fn create_puzzle_db(path: &Path) {
        let connection = Connection::open(path).expect("create puzzle db");
        connection
            .execute_batch(
                "CREATE TABLE puzzles (
                    id INTEGER PRIMARY KEY,
                    fen VARCHAR NOT NULL,
                    moves VARCHAR NOT NULL,
                    rating INTEGER NOT NULL,
                    rating_deviation INTEGER NOT NULL,
                    popularity INTEGER NOT NULL,
                    nb_plays INTEGER NOT NULL
                );
                CREATE TABLE themes (
                    id INTEGER PRIMARY KEY,
                    name VARCHAR NOT NULL UNIQUE
                );
                CREATE TABLE puzzle_themes (
                    puzzle_id INTEGER NOT NULL,
                    theme_id INTEGER NOT NULL,
                    PRIMARY KEY (puzzle_id, theme_id)
                );
                BEGIN TRANSACTION;",
            )
            .expect("create schema");
        for (index, name) in ["opening", "endgame", "mate"].iter().enumerate() {
            connection
                .execute(
                    "INSERT INTO themes (id, name) VALUES (?, ?)",
                    params![(index + 1) as i32, *name],
                )
                .expect("insert theme");
        }
        let puzzles = [
            (1, START_FEN, "e2e4 e7e5", 1200, 1, "opening"),
            (2, START_FEN, "d2d4 d7d5", 1600, 2, "endgame"),
            (3, START_FEN, "f2f3 e7e5 g2g4 d8h4", 1800, 3, "mate"),
        ];
        for (id, fen, moves, rating, theme_id, _theme) in puzzles {
            connection
                .execute(
                    "INSERT INTO puzzles (id, fen, moves, rating, rating_deviation, popularity, nb_plays)
                     VALUES (?, ?, ?, ?, ?, ?, ?)",
                    params![id, fen, moves, rating, 60, 90, 100],
                )
                .expect("insert puzzle");
            connection
                .execute(
                    "INSERT INTO puzzle_themes (puzzle_id, theme_id) VALUES (?, ?)",
                    params![id, theme_id],
                )
                .expect("insert puzzle theme");
        }
        connection.execute_batch("COMMIT;").expect("commit");
    }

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
                "timed out waiting for puzzle state"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn theme_labels_and_database_titles() {
        assert_eq!(format_theme_label("mateIn1"), "Mate In 1");
        assert_eq!(format_theme_label("fork_attack"), "Fork Attack");
        assert_eq!(format_theme_label("endgame"), "Endgame");
        let info = PuzzleDatabaseInfo {
            title: "puzzles.duckdb".into(),
            description: String::new(),
            puzzle_count: 3,
            storage_size: 10,
            path: "/tmp/puzzles.duckdb".into(),
        };
        assert_eq!(database_title(&info), "puzzles");
    }

    fn open_puzzle_workspace(
        cx: &mut TestAppContext,
    ) -> (
        Entity<Workspace>,
        tempfile::TempDir,
        tempfile::TempDir,
        &mut VisualTestContext,
    ) {
        cx.update(bind_keys);
        let db_dir = tempfile::tempdir().unwrap();
        let db_path = db_dir.path().join("puzzles.duckdb");
        create_puzzle_db(&db_path);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new(cx);
            view.load_puzzle_state_from_dir(profile_dir, cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.navigate_sidebar(Page::Puzzles, cx);
            view.puzzle_add_database(db_path, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles
                .session
                .as_ref()
                .and_then(|session| session.current())
                .is_some()
                && !view.puzzles.loading
        });
        wait_until(cx, &workspace, |view, _| !view.puzzles.themes.is_empty());
        (workspace, db_dir, profile, cx)
    }

    #[gpui::test]
    fn puzzle_board_preferences_follow_settings(cx: &mut TestAppContext) {
        let (workspace, _db, _profile, cx) = open_puzzle_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.preferences.show_coordinates = "edge".into();
            view.preferences.show_dests = true;
            view.preferences.move_highlight = true;
            view.preferences.move_method = "both".into();
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("coord-file-h8").is_some());
        assert!(cx.debug_bounds("coord-rank-h8").is_some());
        assert!(cx.debug_bounds("coord-file-e4").is_none());
        workspace.update(cx, |view, cx| {
            view.preferences.show_coordinates = "all".into();
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("coord-file-e4").is_some());
        assert!(cx.debug_bounds("coord-rank-e4").is_some());

        // Click selects in both/select modes, drag-only ignores clicks.
        let e7 = cx.debug_bounds("e7").unwrap().center();
        cx.simulate_click(e7, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.puzzles.selected, crate::board::parse_square("e7"));
        });
        assert!(cx.debug_bounds("dest-e5").is_some());
        workspace.update(cx, |view, cx| {
            view.preferences.show_dests = false;
            view.puzzle_cancel_selection(cx);
            view.preferences.move_method = "drag".into();
            cx.notify();
        });
        cx.run_until_parked();
        let e7 = cx.debug_bounds("e7").unwrap().center();
        cx.simulate_click(e7, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(view.puzzles.selected.is_none()));
        workspace.update(cx, |view, cx| {
            view.preferences.move_method = "both".into();
            view.preferences.show_dests = true;
            cx.notify();
        });
        cx.run_until_parked();
        let e7 = cx.debug_bounds("e7").unwrap().center();
        cx.simulate_click(e7, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("dest-e5").is_some());

        // Check highlighting follows move-highlight.
        let check_fen = "4k3/8/8/8/8/8/4r3/4K3 w - - 0 1";
        workspace.update(cx, |view, cx| {
            view.puzzles.tree = Tree::from_fen(check_fen).unwrap();
            view.puzzles.line.clear();
            view.puzzles.selected = None;
            view.preferences.move_highlight = true;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("check-e1").is_some());
        workspace.update(cx, |view, cx| {
            view.preferences.move_highlight = false;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("check-e1").is_none());
    }

    #[gpui::test]
    fn puzzle_board_shapes_snap_erase_and_animation(cx: &mut TestAppContext) {
        let (workspace, _db, _profile, cx) = open_puzzle_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.puzzles.tree =
                Tree::from_fen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1").unwrap();
            view.puzzles.line = vec!["e2e4".into()];
            view.puzzles.selected = None;
            view.puzzles.feedback = None;
            view.puzzles.solved = false;
            view.preferences.snap_arrows = true;
            view.preferences.move_method = "both".into();
            cx.notify();
        });
        cx.run_until_parked();
        let e2 = cx.debug_bounds("e2").unwrap().center();
        let d5 = cx.debug_bounds("d5").unwrap().center();
        cx.simulate_mouse_down(e2, MouseButton::Right, Default::default());
        cx.simulate_mouse_up(d5, MouseButton::Right, Default::default());
        cx.run_until_parked();
        let from = crate::board::parse_square("e2").unwrap();
        let to = crate::board::parse_square("d5").unwrap();
        let snapped = crate::pages::board::snap_arrow_target(from, to);
        workspace.read_with(cx, |view, _| {
            let nodes = view.puzzles.tree.nodes();
            let shapes = shapes::read(&nodes[view.puzzles.tree.current()].comments);
            assert_eq!(shapes.len(), 1);
            assert_eq!((shapes[0].from, shapes[0].to), (from, snapped));
        });

        workspace.update(cx, |view, cx| {
            view.preferences.snap_arrows = false;
            view.puzzle_clear_shapes(cx);
        });
        cx.run_until_parked();
        let e2 = cx.debug_bounds("e2").unwrap().center();
        let d5 = cx.debug_bounds("d5").unwrap().center();
        cx.simulate_mouse_down(e2, MouseButton::Right, Default::default());
        cx.simulate_mouse_up(d5, MouseButton::Right, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            let nodes = view.puzzles.tree.nodes();
            let shapes = shapes::read(&nodes[view.puzzles.tree.current()].comments);
            assert_eq!(shapes.len(), 1);
            assert_eq!((shapes[0].from, shapes[0].to), (from, to));
        });

        workspace.update(cx, |view, cx| {
            view.preferences.erase_drawables_on_click = true;
            cx.notify();
        });
        cx.run_until_parked();
        let a3 = cx.debug_bounds("a3").unwrap().center();
        cx.simulate_click(a3, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            let nodes = view.puzzles.tree.nodes();
            assert!(shapes::read(&nodes[view.puzzles.tree.current()].comments).is_empty());
        });

        // Replay/move animation follows piece_animation; none disables it.
        workspace.update(cx, |view, cx| {
            view.preferences.piece_animation = "fast".into();
            view.puzzle_replay(cx);
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            let anim = view.puzzles.piece_anim.as_ref().expect("puzzle animation");
            assert_eq!(anim.duration_ms, 120);
            assert_eq!((anim.from, anim.to), (from, 36));
        });
        assert!(cx.debug_bounds("piece-animation").is_some());
        workspace.update(cx, |view, cx| {
            view.preferences.piece_animation = "none".into();
            view.puzzle_replay(cx);
            cx.notify();
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(view.puzzles.piece_anim.is_none()));
    }

    #[gpui::test]
    fn filter_solve_correct_incorrect_hint_solution_and_delete(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let db_dir = tempfile::tempdir().unwrap();
        let db_path = db_dir.path().join("puzzles.duckdb");
        create_puzzle_db(&db_path);
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.load_puzzle_state_from_dir(profile.path().to_path_buf(), cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.puzzle_add_database(db_path.clone(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles
                .session
                .as_ref()
                .and_then(|session| session.current())
                .is_some()
                && !view.puzzles.loading
        });
        wait_until(cx, &workspace, |view, _| !view.puzzles.themes.is_empty());
        assert_eq!(
            workspace.read_with(cx, |view, _| view.puzzles.themes.clone()),
            vec!["endgame", "mate", "opening"]
        );
        let first_id = workspace.read_with(cx, |view, _| {
            view.puzzles.current_puzzle().map(|puzzle| puzzle.id)
        });
        assert_eq!(first_id, Some(1));
        // Solve puzzle 1 correctly: opponent plays e2e4, solver replies e7e5.
        workspace.update(cx, |view, cx| {
            // e7 -> e5 (black's reply after the auto-played e2e4).
            view.puzzle_click(12, cx);
            view.puzzle_click(28, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.feedback == Some(Feedback::Correct) && view.puzzles.solved
        });
        assert_eq!(
            workspace.read_with(cx, |view, _| {
                view.puzzles
                    .session
                    .as_ref()
                    .and_then(|session| session.outcome_for(1))
            }),
            Some(PuzzleOutcome::Correct)
        );
        // Filter to the 1600-rated endgame puzzle.
        workspace.update(cx, |view, cx| {
            view.puzzles
                .min_field
                .update(cx, |field, cx| field.set_text("1550".into(), cx));
            view.puzzles
                .max_field
                .update(cx, |field, cx| field.set_text("1650".into(), cx));
            view.puzzle_apply_filters(cx);
            view.puzzle_set_theme(Some("endgame".into()), cx);
            view.puzzle_next(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles
                .current_puzzle()
                .is_some_and(|puzzle| puzzle.id == 2)
                && !view.puzzles.loading
        });
        // Wrong move: e7e6 is legal but not d7d5.
        workspace.update(cx, |view, cx| view.puzzle_try_move("e7e6".into(), cx));
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.feedback == Some(Feedback::Incorrect)
        });
        assert_eq!(
            workspace.read_with(cx, |view, _| {
                view.puzzles
                    .session
                    .as_ref()
                    .and_then(|session| session.outcome_for(2))
            }),
            Some(PuzzleOutcome::Incorrect)
        );
        // Replay and solve correctly.
        workspace.update(cx, |view, cx| {
            view.puzzle_replay(cx);
            assert_eq!(view.puzzles.feedback, None);
            view.puzzle_try_move("d7d5".into(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.feedback == Some(Feedback::Correct) && view.puzzles.solved
        });
        // Filter to the mate puzzle, try hint and solution.
        workspace.update(cx, |view, cx| {
            view.puzzles
                .min_field
                .update(cx, |field, cx| field.set_text("1750".into(), cx));
            view.puzzles
                .max_field
                .update(cx, |field, cx| field.set_text("1850".into(), cx));
            view.puzzle_apply_filters(cx);
            view.puzzle_set_theme(Some("mate".into()), cx);
            view.puzzle_next(cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles
                .current_puzzle()
                .is_some_and(|puzzle| puzzle.id == 3)
                && !view.puzzles.loading
        });
        workspace.update(cx, |view, cx| {
            view.puzzle_hint(cx);
            assert_eq!(view.puzzles.hint_step, 1);
            assert_eq!(view.puzzles.outcome, Some(PuzzleOutcome::Incorrect));
            view.puzzle_replay(cx);
            view.puzzle_show_solution(cx);
            assert_eq!(view.puzzles.feedback, Some(Feedback::Solution));
            assert_eq!(view.puzzles.line.len(), 4);
        });
        // Cancelling the delete dialog keeps the database.
        workspace.update_in(cx, |view, window, cx| {
            view.puzzle_request_delete(window, cx);
            assert!(view.puzzles.deleting.is_some());
            view.puzzle_cancel_delete(window, cx);
        });
        assert!(db_path.exists());
        // Confirming delete removes it from disk and the list.
        workspace.update_in(cx, |view, window, cx| {
            view.puzzle_request_delete(window, cx);
            view.puzzle_confirm_delete(window, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            !view
                .puzzles
                .databases
                .iter()
                .any(|db| db.path == db_path.to_string_lossy())
        });
        assert!(!db_path.exists());
        assert!(workspace.read_with(cx, |view, _| view.puzzles.settings.selected.is_none()));
    }

    #[gpui::test]
    fn puzzle_moves_and_replay_play_sounds(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let db_dir = tempfile::tempdir().unwrap();
        let db_path = db_dir.path().join("puzzles.duckdb");
        create_puzzle_db(&db_path);
        let profile = tempfile::tempdir().unwrap();
        let (player, played, clock) = crate::sound::recording_player();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new(cx);
            view.set_sound(player);
            view.load_puzzle_state_from_dir(profile.path().to_path_buf(), cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.puzzle_add_database(db_path.clone(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles
                .session
                .as_ref()
                .and_then(|session| session.current())
                .is_some()
                && !view.puzzles.loading
        });
        wait_until(cx, &workspace, |view, _| !view.puzzles.themes.is_empty());
        // First puzzle (1200) is selected unless the theme/range excludes it;
        // solve whatever is current and verify the user move plays a sound.
        let before = played.lock().unwrap().len();
        let reply = workspace.read_with(cx, |view, _| {
            let puzzle = view.puzzles.current_puzzle().unwrap();
            split_moves(puzzle)[1].clone()
        });
        clock.advance(Duration::from_millis(100));
        workspace.update(cx, |view, cx| view.puzzle_try_move(reply, cx));
        let after_move = played.lock().unwrap().len();
        assert!(after_move > before, "puzzle move should play a sound");
        // Replay cues the first move.
        clock.advance(Duration::from_millis(100));
        workspace.update(cx, |view, cx| view.puzzle_replay(cx));
        assert!(
            played.lock().unwrap().len() > after_move,
            "replay should cue a sound"
        );
    }

    #[gpui::test]
    fn session_resumes_after_restart(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let db_dir = tempfile::tempdir().unwrap();
        let db_path = db_dir.path().join("puzzles.duckdb");
        create_puzzle_db(&db_path);
        let connection = Connection::open(&db_path).unwrap();
        connection
            .execute(
                "INSERT INTO puzzles (id, fen, moves, rating, rating_deviation, popularity, nb_plays)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![4, START_FEN, "e2e4 e7e5", 1400, 60, 90, 100],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO puzzle_themes (puzzle_id, theme_id) VALUES (?, ?)",
                params![4, 1],
            )
            .unwrap();
        // Windows keeps the file locked while a connection is open.
        drop(connection);
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.load_puzzle_state_from_dir(profile.path().to_path_buf(), cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.puzzle_set_theme(Some("opening".into()), cx);
            view.puzzle_add_database(db_path.clone(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles
                .session
                .as_ref()
                .and_then(|session| session.current())
                .is_some()
                && !view.puzzles.loading
        });
        wait_until(cx, &workspace, |view, _| !view.puzzles.themes.is_empty());
        let solved_id = workspace.read_with(cx, |view, _| {
            view.puzzles
                .current_puzzle()
                .map(|puzzle| puzzle.id)
                .unwrap()
        });
        let expected_reply = match solved_id {
            1 | 4 => "e7e5",
            _ => panic!("unexpected puzzle"),
        };
        workspace.update(cx, |view, cx| {
            view.puzzle_try_move(expected_reply.into(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.solved && view.puzzles.feedback == Some(Feedback::Correct)
        });
        workspace.update(cx, |view, cx| view.puzzle_next(cx));
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.session.as_ref().is_some_and(|session| {
                session.current > 0 && session.current().map(|puzzle| puzzle.id) != Some(solved_id)
            }) && !view.puzzles.loading
        });
        let (saved_db, saved_index, saved_current, saved_filter, saved_theme) = workspace
            .read_with(cx, |view, _| {
                let session = view.puzzles.session.as_ref().unwrap();
                (
                    session.database_path.clone(),
                    session.current,
                    session.current().map(|puzzle| puzzle.id),
                    session.filter.clone(),
                    view.puzzles.settings.theme.clone(),
                )
            });
        assert_eq!(saved_theme.as_deref(), Some("opening"));
        assert_eq!(saved_filter.theme.as_deref(), Some("opening"));
        let second_profile = profile.path().to_path_buf();
        let (workspace2, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.load_puzzle_state_from_dir(second_profile, cx);
            view.focus.focus(window, cx);
            view
        });
        wait_until(cx, &workspace2, |view, _| {
            view.puzzles.session.is_some() && !view.puzzles.databases.is_empty()
        });
        wait_until(cx, &workspace2, |view, _| {
            view.puzzles
                .session
                .as_ref()
                .is_some_and(|session| session.current == saved_index)
        });
        let resumed = workspace2.read_with(cx, |view, _| {
            let session = view.puzzles.session.as_ref().unwrap();
            (
                session.database_path.clone(),
                session.current,
                session.current().map(|puzzle| puzzle.id),
                session.filter.clone(),
                view.puzzles.settings.theme.clone(),
                view.puzzles.settings.min_rating,
                view.puzzles.settings.max_rating,
                session.outcome_for(solved_id),
                view.puzzles.line.len(),
            )
        });
        assert_eq!(resumed.0, saved_db);
        assert_eq!(resumed.1, saved_index);
        assert_eq!(resumed.2, saved_current);
        assert_eq!(resumed.3.theme.as_deref(), Some("opening"));
        assert_eq!(resumed.4.as_deref(), Some("opening"));
        assert_eq!(resumed.5, 1000);
        assert_eq!(resumed.6, 1500);
        assert_eq!(resumed.7, Some(PuzzleOutcome::Correct));
        assert_eq!(resumed.8, 1);
    }

    #[gpui::test]
    fn add_dialog_offline_error_retry_and_catalog_install(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let scratch = tempfile::tempdir().unwrap();
        let source_db = scratch.path().join("source.duckdb");
        create_puzzle_db(&source_db);
        let db_bytes = std::fs::read(&source_db).unwrap();
        let profile = tempfile::tempdir().unwrap();
        let catalog = serde_json::json!([{
            "title": "Catalog Puzzles",
            "description": "Downloaded puzzles",
            "puzzleCount": 3,
            "storageSize": db_bytes.len(),
            "downloadLink": "https://example.test/catalog-puzzles.duckdb"
        }]);
        let http = TestHttp::new(vec![
            MockReply::status(503),
            MockReply::json(catalog),
            MockReply::bytes(db_bytes.clone()),
        ]);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.load_puzzle_state_from_dir(profile.path().to_path_buf(), cx);
            view.set_catalog_test_backend(http.clone(), ec_accounts::NetworkPolicy::none());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Puzzles, cx));
        cx.run_until_parked();
        let add = cx.debug_bounds("puzzles-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.add_open
                && !view.puzzles.catalog_loading
                && view.puzzles.catalog_error == t("Couldn't load the list of downloads")
        });
        assert!(cx.debug_bounds("puzzles-add-retry").is_some());
        let retry = cx.debug_bounds("puzzles-add-retry").unwrap().center();
        cx.simulate_click(retry, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.catalog_entries.len() == 1
                && !view.puzzles.catalog_loading
                && view.puzzles.catalog_error.is_empty()
        });
        assert_eq!(
            http.requests()[0].url,
            "https://www.encroissant.org/puzzle_databases"
        );
        assert_eq!(
            http.requests()[1].url,
            "https://www.encroissant.org/puzzle_databases"
        );
        let install = cx.debug_bounds("puzzles-install-0").unwrap().center();
        cx.simulate_click(install, Default::default());
        cx.run_until_parked();
        let target = profile
            .path()
            .join("puzzles")
            .join("Catalog Puzzles.duckdb");
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.downloads.is_empty()
                && view.puzzles.settings.databases.contains(&target)
                && view
                    .puzzles
                    .databases
                    .iter()
                    .any(|database| database.path == target.to_string_lossy())
        });
        assert!(target.is_file());
        assert_eq!(std::fs::read(&target).unwrap(), db_bytes);
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.puzzles.settings.selected.as_ref(), Some(&target));
            assert!(view.puzzles.error.is_empty());
        });
        // An existing target is treated as installed and never overwritten.
        let before = http.request_count();
        workspace.update(cx, |view, cx| view.puzzle_install_catalog(0, cx));
        cx.run_until_parked();
        assert_eq!(http.request_count(), before);
        workspace.update_in(cx, |view, window, cx| {
            view.puzzle_close_add_dialog(window, cx)
        });
        cx.run_until_parked();
        assert!(!workspace.read_with(cx, |view, _| view.puzzles.add_open));
    }

    #[gpui::test]
    fn cancel_catalog_download_removes_partial_file(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let catalog = serde_json::json!([{
            "title": "Slow Puzzles",
            "description": "Cancel me",
            "puzzleCount": 1,
            "storageSize": 8,
            "downloadLink": "https://example.test/slow.duckdb"
        }]);
        let http = TestHttp::new(vec![
            MockReply::json(catalog),
            MockReply::chunks_delayed(vec![vec![1u8; 4], vec![2u8; 4]], Duration::from_millis(400)),
        ]);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.load_puzzle_state_from_dir(profile.path().to_path_buf(), cx);
            view.set_catalog_test_backend(http.clone(), ec_accounts::NetworkPolicy::none());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.navigate_sidebar(Page::Puzzles, cx));
        cx.run_until_parked();
        let add = cx.debug_bounds("puzzles-add").unwrap().center();
        cx.simulate_click(add, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.catalog_entries.len() == 1 && !view.puzzles.catalog_loading
        });
        let install = cx.debug_bounds("puzzles-install-0").unwrap().center();
        cx.simulate_click(install, Default::default());
        cx.run_until_parked();
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.downloads.get(&0).is_some_and(|job| {
                matches!(
                    job.phase,
                    CatalogPhase::Downloading {
                        percent: Some(percent)
                    } if percent > 0.0 && percent < 100.0
                )
            })
        });
        assert!(cx.debug_bounds("puzzles-install-0-cancel").is_some());
        let cancel = cx
            .debug_bounds("puzzles-install-0-cancel")
            .unwrap()
            .center();
        cx.simulate_click(cancel, Default::default());
        cx.run_until_parked();
        let dir = profile.path().join("puzzles");
        wait_until(cx, &workspace, |view, _| {
            view.puzzles.downloads.is_empty()
                && std::fs::read_dir(&dir)
                    .map(|mut entries| entries.next().is_none())
                    .unwrap_or(true)
        });
        assert!(!dir.join("Slow Puzzles.duckdb").exists());
        assert!(workspace.read_with(cx, |view, _| view.puzzles.download_errors.is_empty()));
    }
    #[gpui::test]
    fn configured_puzzles_directory_is_scanned(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let custom = tempfile::tempdir().unwrap();
        let db = custom.path().join("custom puzzles.duckdb");
        create_puzzle_db(&db);
        crate::files::set_directory(profile.path(), crate::files::PUZZLES_DIR_KEY, custom.path())
            .unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.load_puzzle_state_from_dir(profile_dir.clone(), cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.puzzles.dir.as_deref(), Some(profile.path()));
            assert_eq!(
                view.puzzles.settings.databases,
                vec![db.clone()],
                "custom puzzles directory should be scanned"
            );
            assert_eq!(view.puzzles_dir(), Some(custom.path().to_path_buf()));
        });
    }
    #[gpui::test]
    fn existing_preview_puzzles_json_loads(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let db = profile.path().join("puzzles/legacy.duckdb");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        std::fs::write(
            profile.path().join(SETTINGS_FILE),
            serde_json::json!({
                "databases": [db],
                "selected": db,
                "min_rating": 1200,
                "max_rating": 1800,
                "theme": "fork",
                "hide_rating": true,
                "progressive": true,
                "jump_immediately": true,
                "track_time": false
            })
            .to_string(),
        )
        .unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |_, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.load_puzzle_state_from_dir(profile_dir.clone(), cx);
            view
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            let settings = view.puzzles.settings_ref();
            assert_eq!(settings.databases, vec![db.clone()]);
            assert_eq!(settings.selected, Some(db));
            assert_eq!(settings.min_rating, 1200);
            assert_eq!(settings.max_rating, 1800);
            assert_eq!(settings.theme.as_deref(), Some("fork"));
            assert!(settings.hide_rating);
            assert!(settings.progressive);
            assert!(settings.jump_immediately);
            assert!(!settings.track_time);
        });
    }
}

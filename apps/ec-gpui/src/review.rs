//! Generate-report dialog, background game analysis and report summary panel.
//!
//! Ported from React's `ReportModal`, `ReportPanel` and `addAnalysis` flow:
//! one report per tab runs `ec_services::game_analysis::analyze_game` on an
//! owned Tokio runtime, applies the result to the tree as one undoable edit and
//! leaves the report summary visible in the Analysis panel.

use super::*;
use crate::i18n::text as t;
use crate::pages::engines::EngineProfile;
use crate::preferences::{ReportGoMode, ReportSettings};
use crate::text_input::TextField;
use crate::theme;
use crate::ui::{
    activate_with_key, button_as, checkbox, icon_button, primary_button, segment, segment_group,
    select_option, select_trigger,
};
use ec_domain::{AnalysisStep, ApplyOptions};
use ec_services::game_analysis::{
    AnalysisOptions, AnalysisProgress, CancelToken, EngineOption, FnNoveltyLookup,
    GameAnalysisError, GoMode, MoveAnalysis, analyze_game,
};
use gpui::{Context, Div, Entity, MouseButton, Stateful, Window, div, prelude::*, px};
use shakmaty::fen::Fen;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum AnalysisTab {
    #[default]
    Engines,
    Report,
    Logs,
}

pub(crate) struct ReportDialog {
    pub(crate) engine: String,
    pub(crate) go_mode: ReportGoMode,
    pub(crate) value_field: Entity<TextField>,
    pub(crate) reversed: bool,
    pub(crate) novelty: bool,
    pub(crate) variations: bool,
    pub(crate) engine_menu_open: bool,
    pub(crate) error: String,
}

#[derive(Debug)]
enum ReportFailure {
    Cancelled,
    MissingReferenceDatabase,
    InvalidOption(String),
    Engine(String),
    Io(String),
    Other(String),
}

impl From<GameAnalysisError<String>> for ReportFailure {
    fn from(error: GameAnalysisError<String>) -> Self {
        match error {
            GameAnalysisError::Cancelled => Self::Cancelled,
            GameAnalysisError::MissingReferenceDatabase => Self::MissingReferenceDatabase,
            GameAnalysisError::InvalidOption(message) => Self::InvalidOption(message),
            GameAnalysisError::Engine(message) => Self::Engine(message),
            GameAnalysisError::Io(error) => Self::Io(error.to_string()),
            GameAnalysisError::Progress(error) | GameAnalysisError::Novelty(error) => {
                Self::Other(error)
            }
            GameAnalysisError::InvalidFen(error) => Self::Other(error.to_string()),
            GameAnalysisError::ChessPosition(error) => Self::Other(error.to_string()),
            GameAnalysisError::IllegalUciMove(error) => Self::Other(error.to_string()),
            GameAnalysisError::ParseUciMove(error) => Self::Other(error.to_string()),
        }
    }
}

impl ReportFailure {
    fn translated(&self) -> String {
        match self {
            Self::Cancelled => t("Analysis cancelled").to_string(),
            Self::MissingReferenceDatabase => {
                t("No reference database selected. Select one first in the databases page")
                    .to_string()
            }
            Self::InvalidOption(message) => {
                format!("{}: {message}", t("Invalid engine setting"))
            }
            Self::Engine(message) => format!(
                "{}: {}",
                t("Engine error"),
                translate_engine_detail(message)
            ),
            Self::Io(message) => format!("{}: {message}", t("Engine error")),
            Self::Other(message) => format!("{}: {message}", t("Report failed")),
        }
    }
}

fn translate_engine_detail(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("disconnected") {
        t("Engine disconnected").to_string()
    } else if lower.contains("timed out") {
        t("Engine handshake timed out").to_string()
    } else {
        message.to_string()
    }
}

struct ReportShared {
    progress: f32,
    result: Option<Result<Vec<MoveAnalysis>, ReportFailure>>,
}

pub(crate) struct ReportJob {
    pub(crate) id: u64,
    pub(crate) target: Entity<Document>,
    pub(crate) token: CancelToken,
    /// Main line the engine analyses; the tree may change meanwhile.
    analysed_fens: Vec<String>,
    pub(crate) total: usize,
    pub(crate) done: usize,
    pub(crate) progress: f32,
    pub(crate) show_variations: bool,
    pub(crate) cancelling: bool,
    shared: Arc<Mutex<ReportShared>>,
}

pub(crate) fn engine_key(engine: &EngineProfile) -> String {
    if engine.id.is_empty() {
        format!("path:{}", engine.path.display())
    } else {
        engine.id.clone()
    }
}

fn engine_label(engine: &EngineProfile) -> String {
    if engine.name.is_empty() {
        engine.file_name()
    } else {
        engine.name.clone()
    }
}

fn fen_board(fen: &str) -> [char; 64] {
    let mut board = [' '; 64];
    let placement = fen.split_whitespace().next().unwrap_or("");
    let mut rank = 0usize;
    let mut file = 0usize;
    for ch in placement.chars() {
        if ch == '/' {
            rank += 1;
            file = 0;
            continue;
        }
        if let Some(empty) = ch.to_digit(10) {
            file += empty as usize;
            continue;
        }
        if rank < 8 && file < 8 {
            board[rank * 8 + file] = ch;
            file += 1;
        }
    }
    board
}

fn square_name(index: usize) -> String {
    let file = (b'a' + (index % 8) as u8) as char;
    let rank = (b'8' - (index / 8) as u8) as char;
    format!("{file}{rank}")
}

/// Converts one mainline move into standard UCI by comparing the two FEN
/// boards (including castling, en passant and promotion).
fn mainline_uci_move(before_fen: &str, after_fen: &str) -> Option<String> {
    let before = fen_board(before_fen);
    let after = fen_board(after_fen);
    let white_to_move = before_fen.split_whitespace().nth(1).unwrap_or("w") == "w";
    let is_side = |piece: char| {
        if white_to_move {
            piece.is_ascii_uppercase()
        } else {
            piece.is_ascii_lowercase()
        }
    };
    let king = if white_to_move { 'K' } else { 'k' };
    if let Some(from) = (0..64).find(|&i| before[i] == king && after[i] != king)
        && let Some(to) = (0..64).find(|&i| after[i] == king && before[i] != king && i != from)
        && (to % 8).abs_diff(from % 8) == 2
    {
        return Some(format!("{}{}", square_name(from), square_name(to)));
    }
    let to = (0..64).find(|&i| after[i] != before[i] && is_side(after[i]))?;
    let from = (0..64).find(|&i| i != to && before[i] != after[i] && is_side(before[i]))?;
    let mut mv = format!("{}{}", square_name(from), square_name(to));
    if before[from].eq_ignore_ascii_case(&'p') {
        let last_rank = (white_to_move && to / 8 == 0) || (!white_to_move && to / 8 == 7);
        if last_rank {
            let promotion = after[to].to_ascii_lowercase();
            if matches!(promotion, 'q' | 'r' | 'b' | 'n') {
                mv.push(promotion);
            }
        }
    }
    Some(mv)
}

pub(crate) fn mainline_uci_moves(tree: &Tree) -> Vec<String> {
    let nodes = tree.nodes();
    let mut moves = Vec::new();
    let mut id = 0usize;
    while let Some(&next) = nodes[id].children.first() {
        let Some(mv) = mainline_uci_move(&nodes[id].fen, &nodes[next].fen) else {
            break;
        };
        moves.push(mv);
        id = next;
    }
    moves
}

impl Workspace {
    pub(crate) fn set_analysis_tab(&mut self, tab: AnalysisTab, cx: &mut Context<Self>) {
        self.analysis_tab = tab;
        let doc = self.documents[self.game].clone();
        doc.update(cx, |doc, _| doc.analysis_tab = tab);
        cx.notify();
    }

    pub(super) fn show_report(
        &mut self,
        _: &ShowReport,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window, cx);
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        self.page = Page::Board;
        self.panel_tab = PanelTab::Analysis;
        self.set_analysis_tab(AnalysisTab::Report, cx);
        self.sync_database_panel(cx);
        if self.active_report_job().is_none() {
            self.open_report_dialog(cx);
        }
        self.mark_session_dirty(cx);
        cx.notify();
    }

    pub(crate) fn open_report_dialog(&mut self, cx: &mut Context<Self>) {
        let saved = self.preferences.report.clone();
        let engine = if self
            .engines
            .iter()
            .filter(|candidate| candidate.is_local())
            .any(|candidate| engine_key(candidate) == saved.engine)
        {
            saved.engine.clone()
        } else {
            self.engines
                .iter()
                .find(|candidate| candidate.is_local())
                .map(engine_key)
                .unwrap_or_default()
        };
        let value = saved.go_value.max(1).to_string();
        let value_field = cx.new(|cx| {
            let mut field = TextField::new(cx, "1")
                .with_identity("report-go-value", "Value")
                .without_icon();
            field.set_text(value, cx);
            field
        });
        self.report_dialog = Some(ReportDialog {
            engine,
            go_mode: saved.go_mode,
            value_field,
            reversed: saved.reversed,
            novelty: saved.novelty,
            variations: saved.variations,
            engine_menu_open: false,
            error: String::new(),
        });
        cx.notify();
    }

    pub(crate) fn close_report_dialog(&mut self, cx: &mut Context<Self>) {
        self.report_dialog = None;
        cx.notify();
    }

    pub(crate) fn report_toggle_engine_menu(&mut self, cx: &mut Context<Self>) {
        if let Some(dialog) = self.report_dialog.as_mut() {
            dialog.engine_menu_open = !dialog.engine_menu_open;
        }
        cx.notify();
    }

    pub(crate) fn report_select_engine(&mut self, key: String, cx: &mut Context<Self>) {
        if let Some(dialog) = self.report_dialog.as_mut() {
            dialog.engine = key;
            dialog.engine_menu_open = false;
            dialog.error.clear();
        }
        cx.notify();
    }

    pub(crate) fn report_set_go_mode(&mut self, mode: ReportGoMode, cx: &mut Context<Self>) {
        let Some(dialog) = self.report_dialog.as_mut() else {
            return;
        };
        if dialog.go_mode == mode {
            return;
        }
        dialog.go_mode = mode;
        dialog.error.clear();
        let value = mode.default_value().to_string();
        dialog
            .value_field
            .update(cx, |field, cx| field.set_text(value, cx));
        cx.notify();
    }

    pub(crate) fn report_toggle_reversed(&mut self, cx: &mut Context<Self>) {
        if let Some(dialog) = self.report_dialog.as_mut() {
            dialog.reversed = !dialog.reversed;
        }
        cx.notify();
    }

    pub(crate) fn report_toggle_novelty(&mut self, cx: &mut Context<Self>) {
        if self.report_reference_db().is_none() {
            return;
        }
        if let Some(dialog) = self.report_dialog.as_mut() {
            dialog.novelty = !dialog.novelty;
        }
        cx.notify();
    }

    pub(crate) fn report_toggle_variations(&mut self, cx: &mut Context<Self>) {
        if let Some(dialog) = self.report_dialog.as_mut() {
            dialog.variations = !dialog.variations;
        }
        cx.notify();
    }

    pub(crate) fn report_open_engines(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.report_dialog = None;
        self.navigate_sidebar(Page::Engines, cx);
        self.focus.focus(window, cx);
        cx.notify();
    }

    pub(crate) fn report_reference_db(&self) -> Option<PathBuf> {
        self.databases
            .reference
            .clone()
            .filter(|path| path.is_file())
    }

    pub(crate) fn active_report_job(&self) -> Option<&ReportJob> {
        let target = self.documents.get(self.game)?;
        self.report_jobs.iter().find(|job| &job.target == target)
    }

    fn report_job_index_for(&self, target: &Entity<Document>) -> Option<usize> {
        self.report_jobs
            .iter()
            .position(|job| &job.target == target)
    }

    fn ensure_report_runtime(&mut self) -> Arc<tokio::runtime::Runtime> {
        self.report_runtime
            .get_or_insert_with(|| {
                Arc::new(
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(1)
                        .thread_name("ec-report")
                        .enable_all()
                        .build()
                        .expect("failed to create report runtime"),
                )
            })
            .clone()
    }

    pub(crate) fn start_report(&mut self, cx: &mut Context<Self>) {
        let Some(dialog) = self.report_dialog.as_ref() else {
            return;
        };
        let selected_key = dialog.engine.clone();
        let go_mode_kind = dialog.go_mode;
        let reversed = dialog.reversed;
        let novelty = dialog.novelty;
        let variations = dialog.variations;
        let value_text = dialog.value_field.read(cx).text();
        let Some(engine) = self
            .engines
            .iter()
            .filter(|candidate| candidate.is_local())
            .find(|candidate| engine_key(candidate) == selected_key)
            .or_else(|| self.engines.iter().find(|candidate| candidate.is_local()))
            .cloned()
        else {
            self.set_report_dialog_error(t("Engine is required"), cx);
            return;
        };
        let go_value = match value_text.trim().parse::<u32>() {
            Ok(value) if value >= 1 => value,
            _ => {
                self.set_report_dialog_error(t("Value must be a positive number"), cx);
                return;
            }
        };
        let target = self.documents[self.game].clone();
        if target.read(cx).is_play() {
            return;
        }
        if self.report_job_index_for(&target).is_some() {
            return;
        }
        if !self.remember_note(cx) {
            return;
        }
        let reference_path = self.report_reference_db();
        let annotate_novelties = novelty && reference_path.is_some();
        let (root_fen, moves, analysed_fens) = {
            let tree = self.tree(cx);
            (
                tree.nodes()[0].fen.clone(),
                mainline_uci_moves(tree),
                tree.mainline_fens(),
            )
        };
        let settings = ReportSettings {
            novelty,
            reversed,
            variations,
            go_mode: go_mode_kind,
            go_value,
            engine: engine_key(&engine),
        };
        self.preferences.report = settings;
        self.persist(cx);
        self.report_dialog = None;
        if self
            .report_error
            .as_ref()
            .is_some_and(|(failed, _)| *failed == target)
        {
            self.report_error = None;
        }

        let token = CancelToken::new();
        let shared = Arc::new(Mutex::new(ReportShared {
            progress: 0.0,
            result: None,
        }));
        let job_id = self.report_counter + 1;
        self.report_counter = job_id;
        self.report_jobs.push(ReportJob {
            id: job_id,
            target: target.clone(),
            token: token.clone(),
            total: analysed_fens.len(),
            analysed_fens,
            done: 0,
            progress: 0.0,
            show_variations: variations,
            cancelling: false,
            shared: Arc::clone(&shared),
        });

        let go_mode = match go_mode_kind {
            ReportGoMode::Depth => GoMode::Depth(go_value),
            ReportGoMode::Time => GoMode::Time(go_value),
            ReportGoMode::Nodes => GoMode::Nodes(go_value),
        };
        let uci_options: Vec<EngineOption> = engine
            .uci_options()
            .into_iter()
            .map(|(name, value)| EngineOption { name, value })
            .collect();
        let options = AnalysisOptions {
            fen: root_fen,
            moves,
            annotate_novelties,
            reference_db: reference_path.clone(),
            reversed,
        };
        let engine_path = engine.path.clone();
        let database_service = Arc::clone(&self.databases.service);
        let reference_for_lookup = reference_path.clone();
        let progress_shared = Arc::clone(&shared);
        let result_shared = Arc::clone(&shared);
        let task_token = token.clone();
        let runtime = self.ensure_report_runtime();
        runtime.spawn(async move {
            let lookup = FnNoveltyLookup(move |fen: &Fen| -> Result<bool, String> {
                let Some(reference) = reference_for_lookup.clone() else {
                    return Ok(true);
                };
                let query = ec_db::GameQuery::new().position(ec_db::PositionQueryJs {
                    fen: fen.to_string(),
                    type_: "exact".to_string(),
                });
                let db = database_service.db.clone();
                let (tx, rx) = std::sync::mpsc::channel();
                database_service.runtime.spawn(async move {
                    let result = db
                        .is_position_in_db(reference, query)
                        .await
                        .map_err(|error| error.to_string());
                    let _ = tx.send(result);
                });
                rx.recv()
                    .map_err(|error| format!("reference database lookup failed: {error}"))?
            });
            let progress = move |update: AnalysisProgress| -> Result<(), String> {
                if let Ok(mut state) = progress_shared.lock() {
                    state.progress = update.progress.clamp(0.0, 100.0);
                }
                Ok(())
            };
            let result = analyze_game(
                engine_path,
                go_mode,
                options,
                uci_options,
                task_token,
                progress,
                Some(&lookup),
            )
            .await;
            if let Ok(mut state) = result_shared.lock() {
                state.result = Some(result.map_err(ReportFailure::from));
            }
        });
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            loop {
                executor.timer(Duration::from_millis(30)).await;
                let keep = this.update(cx, |view, cx| view.poll_report(job_id, cx));
                if !matches!(keep, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
        cx.notify();
    }

    fn set_report_dialog_error(&mut self, message: &str, cx: &mut Context<Self>) {
        if let Some(dialog) = self.report_dialog.as_mut() {
            dialog.error = message.to_string();
        }
        cx.notify();
    }

    pub(crate) fn cancel_active_report(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self.documents.get(self.game).cloned() else {
            return;
        };
        let Some(index) = self.report_job_index_for(&target) else {
            return;
        };
        let job = &mut self.report_jobs[index];
        job.token.cancel();
        job.cancelling = true;
        cx.notify();
    }

    pub(crate) fn cancel_report_for(&mut self, target: &Entity<Document>, cx: &mut Context<Self>) {
        if let Some(index) = self.report_job_index_for(target) {
            let job = self.report_jobs.remove(index);
            job.token.cancel();
        }
        if self
            .report_error
            .as_ref()
            .is_some_and(|(failed, _)| failed == target)
        {
            self.report_error = None;
        }
        cx.notify();
    }

    pub(crate) fn cancel_reports(&mut self) {
        for job in self.report_jobs.drain(..) {
            job.token.cancel();
        }
    }

    fn poll_report(&mut self, id: u64, cx: &mut Context<Self>) -> bool {
        let Some(index) = self.report_jobs.iter().position(|job| job.id == id) else {
            return false;
        };
        let (progress, result) = {
            let Ok(mut state) = self.report_jobs[index].shared.lock() else {
                return false;
            };
            (state.progress, state.result.take())
        };
        if let Some(result) = result {
            self.finish_report(id, result, cx);
            return false;
        }
        let job = &mut self.report_jobs[index];
        job.progress = progress;
        job.done = if job.total > 0 {
            (((progress / 100.0) * job.total as f32).round() as usize).min(job.total)
        } else {
            0
        };
        cx.notify();
        true
    }

    fn finish_report(
        &mut self,
        id: u64,
        result: Result<Vec<MoveAnalysis>, ReportFailure>,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.report_jobs.iter().position(|job| job.id == id) else {
            return;
        };
        let job = self.report_jobs.remove(index);
        match result {
            Ok(report) => {
                let steps: Vec<AnalysisStep> = report.iter().map(AnalysisStep::from).collect();
                let target = job.target.clone();
                let mut complete = true;
                let changed = target.update(cx, |doc, _| {
                    let mut changed = false;
                    let _ = doc.edit(|tree| {
                        let matching = tree.matching_analysis(&steps, &job.analysed_fens);
                        complete = matching.len() == steps.len();
                        changed = tree.apply_analysis(
                            matching,
                            ApplyOptions {
                                show_variations: job.show_variations,
                            },
                        );
                        Ok(())
                    });
                    changed
                });
                if changed {
                    if self.documents.get(self.game) == Some(&target) {
                        let page = self.page;
                        self.refresh(true, cx);
                        self.page = page;
                    } else {
                        self.mark_session_dirty(cx);
                    }
                }
                if self
                    .report_error
                    .as_ref()
                    .is_some_and(|(failed, _)| *failed == target)
                {
                    self.report_error = None;
                }
                self.message = if complete {
                    t("Report generated").to_string()
                } else {
                    t("The moves changed during the report. Only the unchanged part was evaluated.")
                        .to_string()
                };
                cx.notify();
            }
            Err(failure) => match failure {
                ReportFailure::Cancelled => {
                    self.message = t("Report cancelled.").to_string();
                    cx.notify();
                }
                failure => {
                    let text = failure.translated();
                    self.report_error = Some((job.target.clone(), text.clone()));
                    self.message = text;
                    cx.notify();
                }
            },
        }
    }

    pub(crate) fn go_to_annotation(&mut self, glyph: &str, white: bool, cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        let Some(nag) = ec_domain::annotation_nag(glyph) else {
            return;
        };
        let tree = self.tree(cx);
        let nodes = tree.nodes();
        let mut mainline = Vec::new();
        let mut id = 0usize;
        loop {
            mainline.push(id);
            let Some(&next) = nodes[id].children.first() else {
                break;
            };
            id = next;
        }
        if mainline.len() <= 1 {
            return;
        }
        let current = tree.current();
        let start = mainline
            .iter()
            .position(|node| *node == current)
            .map(|position| (position + 1) % mainline.len())
            .unwrap_or(0);
        for offset in 0..mainline.len() {
            let candidate = mainline[(start + offset) % mainline.len()];
            if candidate == 0 {
                continue;
            }
            let node = &nodes[candidate];
            let is_white = node.fen.split_whitespace().nth(1) == Some("b");
            if is_white == white && node.nags.contains(&nag) {
                self.navigate(
                    |tree| {
                        tree.select(candidate);
                    },
                    cx,
                );
                return;
            }
        }
    }

    pub(super) fn report_panel(&self, cx: &mut Context<Self>) -> Div {
        let target = self.documents[self.game].clone();
        let active_job = self.report_jobs.iter().find(|job| job.target == target);
        let error = self
            .report_error
            .as_ref()
            .filter(|(failed, _)| *failed == target)
            .map(|(_, message)| message.clone());
        let (has_moves, has_evals) = {
            let doc = target.read(cx);
            let tree = &doc.tree;
            let has_moves = !tree.nodes()[0].children.is_empty();
            let has_evals = tree.nodes().iter().any(|node| {
                ec_domain::report::node_score(node).is_some()
                    || node
                        .starting_comments
                        .iter()
                        .any(|comment| report::eval_from_comment(comment).is_some())
            });
            (has_moves, has_evals)
        };
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full();

        if let Some(job) = active_job {
            let percent = if job.total > 0 {
                job.done as f32 / job.total as f32
            } else {
                0.0
            };
            let label = if job.cancelling {
                t("Cancelling…")
            } else {
                t("Generating report")
            };
            let positions = t("{done} of {total} positions")
                .replace("{done}", &job.done.to_string())
                .replace("{total}", &job.total.to_string());
            let progress_button = div()
                .id("report-progress")
                .debug_selector(|| "report-progress".into())
                .role(gpui::Role::ProgressIndicator)
                .aria_label(t("Generating report"))
                .aria_numeric_value(percent as f64 * 100.0)
                .aria_min_numeric_value(0.)
                .aria_max_numeric_value(100.)
                .relative()
                .flex()
                .items_center()
                .justify_center()
                .w_full()
                .h(px(theme::CONTROL_HEIGHT))
                .rounded(px(theme::RADIUS_SM))
                .bg(theme::primary())
                .overflow_hidden()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::text_bright())
                .child(
                    div().absolute().inset_0().flex().child(
                        div()
                            .h_full()
                            .w(gpui::relative(percent))
                            .bg(theme::primary_hover()),
                    ),
                )
                .child(
                    div()
                        .relative()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(ui::icon("zoom-check", 14., theme::text_bright()))
                        .child(label),
                );
            let cancel = activate_with_key(
                icon_button("report-cancel-run", "x", "Cancel report", false, 32.)
                    .debug_selector(|| "report-cancel-run".into())
                    .when(job.cancelling, |button| button.opacity(0.5)),
                cx,
                |view, _, cx| view.cancel_active_report(cx),
            )
            .on_click(cx.listener(|view, _, _, cx| view.cancel_active_report(cx)));
            panel = panel
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .min_w_0()
                        .w_full()
                        .child(div().flex_1().min_w_0().child(progress_button))
                        .child(cancel),
                )
                .child(
                    div()
                        .debug_selector(|| "report-progress-text".into())
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(positions),
                );
        } else {
            let label = if has_evals {
                t("Report generated")
            } else {
                t("Generate report")
            };
            let generate = div()
                .id("report-generate")
                .debug_selector(|| "report-generate".into())
                .role(gpui::Role::Button)
                .aria_label(t("Generate report"))
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .gap(px(6.))
                .w_full()
                .h(px(theme::CONTROL_HEIGHT))
                .rounded(px(theme::RADIUS_SM))
                .bg(theme::primary())
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::text_bright())
                .cursor_pointer()
                .hover(|style| style.bg(theme::primary_hover()))
                .when(!has_moves, |d| d.opacity(0.6))
                .child(ui::icon("zoom-check", 14., theme::text_bright()))
                .child(label);
            let generate = if has_moves {
                activate_with_key(generate, cx, |view, _, cx| {
                    view.open_report_dialog(cx);
                })
                .on_click(cx.listener(|view, _, _, cx| view.open_report_dialog(cx)))
            } else {
                generate
            };
            panel = panel.child(generate);
        }

        if let Some(error) = error {
            panel = panel.child(
                div()
                    .debug_selector(|| "report-error".into())
                    .flex()
                    .items_start()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.5))
                    .bg(theme::danger().opacity(0.1))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(ui::icon("alert-triangle", 16., theme::danger()))
                    .child(div().flex_1().min_w_0().child(error)),
            );
        }
        let tree = target.read(cx).tree.clone();
        let current = tree.current();
        panel.child(report::panel(
            &tree,
            self.report_mode,
            self.chart_hover,
            self.chart_width,
            current,
            cx,
        ))
    }

    pub(crate) fn report_dialog_overlay(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let dialog = self.report_dialog.as_ref()?;
        let engines: Vec<(String, String)> = self
            .engines
            .iter()
            .filter(|engine| engine.is_local())
            .map(|engine| (engine_key(engine), engine_label(engine)))
            .collect();
        let reference_available = self.report_reference_db().is_some();
        let selected_key = dialog.engine.clone();
        let selected_label = engines
            .iter()
            .find(|(key, _)| key == &selected_key)
            .map(|(_, label)| label.clone())
            .unwrap_or_else(|| t("No engine selected").to_string());
        let value_field = dialog.value_field.clone();

        let close = activate_with_key(
            icon_button("report-dialog-close", "x", "Close", false, 26.)
                .debug_selector(|| "report-dialog-close".into()),
            cx,
            |view, _, cx| view.close_report_dialog(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.close_report_dialog(cx)));

        let cancel = activate_with_key(
            button_as("report-cancel", "Cancel", "Cancel")
                .debug_selector(|| "report-cancel".into()),
            cx,
            |view, _, cx| view.close_report_dialog(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.close_report_dialog(cx)));

        let body = if engines.is_empty() {
            let open_engines = activate_with_key(
                primary_button("report-open-engines", "Open Engines", "Open Engines")
                    .debug_selector(|| "report-open-engines".into())
                    .h(px(theme::scaled_font(32.))),
                cx,
                |view, window, cx| view.report_open_engines(window, cx),
            )
            .on_click(cx.listener(|view, _, window, cx| {
                view.report_open_engines(window, cx);
            }));
            div()
                .debug_selector(|| "report-empty".into())
                .flex()
                .flex_col()
                .gap(px(10.))
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .child(t("No engines saved")),
                )
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("Add an engine to get started")),
                )
                .child(
                    crate::ui::dialog_buttons()
                        .pt(px(4.))
                        .child(cancel)
                        .child(open_engines),
                )
        } else {
            let trigger = activate_with_key(
                select_trigger(
                    "report-engine-select",
                    "Engine",
                    selected_label,
                    dialog.engine_menu_open,
                )
                .debug_selector(|| "report-engine-select".into()),
                cx,
                |view, _, cx| view.report_toggle_engine_menu(cx),
            )
            .on_click(cx.listener(|view, _, _, cx| view.report_toggle_engine_menu(cx)));
            let mut engine_field = div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .child(t("Engine")),
                )
                .child(trigger);
            if dialog.engine_menu_open {
                let mut menu = div()
                    .id("report-engine-menu")
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .min_w_0()
                    .p(px(4.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface_deep())
                    .max_h(px(180.))
                    .overflow_y_scroll();
                for (index, (key, label)) in engines.iter().enumerate() {
                    let selected = key == &selected_key;
                    let key_for_click = key.clone();
                    let option = activate_with_key(
                        select_option(
                            format!("report-engine-option-{index}"),
                            label.clone(),
                            selected,
                        )
                        .debug_selector(move || format!("report-engine-option-{index}")),
                        cx,
                        move |view, _, cx| {
                            view.report_select_engine(key_for_click.clone(), cx);
                        },
                    )
                    .on_click(cx.listener({
                        let key = key.clone();
                        move |view, _, _, cx| view.report_select_engine(key.clone(), cx)
                    }));
                    menu = menu.child(option);
                }
                engine_field = engine_field.child(menu);
            }

            let mut segments = Vec::new();
            for (mode, label, debug) in [
                (ReportGoMode::Depth, "Depth", "report-go-depth"),
                (ReportGoMode::Time, "Time (ms)", "report-go-time"),
                (ReportGoMode::Nodes, "Nodes", "report-go-nodes"),
            ] {
                let seg = segment(debug, label, dialog.go_mode == mode)
                    .debug_selector(move || debug.into());
                let seg = activate_with_key(seg, cx, move |view, _, cx| {
                    view.report_set_go_mode(mode, cx);
                })
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.report_set_go_mode(mode, cx);
                }));
                segments.push(seg);
            }
            let go_row = div()
                .flex()
                .items_center()
                .gap(px(8.))
                .min_w_0()
                .child(segment_group(segments))
                .child(div().w(px(150.)).flex_none().child(value_field));

            let reversed = activate_with_key(
                checkbox("report-reversed", "Reversed analysis", dialog.reversed)
                    .debug_selector(|| "report-reversed".into()),
                cx,
                |view, _, cx| view.report_toggle_reversed(cx),
            )
            .on_click(cx.listener(|view, _, _, cx| view.report_toggle_reversed(cx)));
            let reversed_row = checkbox_row(
                reversed,
                "Reversed analysis",
                "Analyze the game starting from the last move.",
                None,
            );

            let novelty_checked = dialog.novelty && reference_available;
            let mut novelty_box = checkbox("report-novelty", "Annotate Novelties", novelty_checked)
                .debug_selector(|| "report-novelty".into());
            let novelty_extra = if reference_available {
                None
            } else {
                Some(
                    div()
                        .debug_selector(|| "report-novelty-unavailable".into())
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::warning())
                        .child(t(
                            "No reference database selected. Select one first in the databases page",
                        )),
                )
            };
            if reference_available {
                novelty_box = activate_with_key(novelty_box, cx, |view, _, cx| {
                    view.report_toggle_novelty(cx);
                })
                .on_click(cx.listener(|view, _, _, cx| view.report_toggle_novelty(cx)));
            } else {
                novelty_box = novelty_box.opacity(0.5).aria_description(t(
                    "No reference database selected. Select one first in the databases page",
                ));
            }
            let novelty_row = checkbox_row(
                novelty_box,
                "Annotate Novelties",
                "Add a comment to the first position that is not in the reference database.",
                novelty_extra,
            );

            let variations = activate_with_key(
                checkbox("report-variations", "Show variations", dialog.variations)
                    .debug_selector(|| "report-variations".into()),
                cx,
                |view, _, cx| view.report_toggle_variations(cx),
            )
            .on_click(cx.listener(|view, _, _, cx| view.report_toggle_variations(cx)));
            let variations_row = checkbox_row(
                variations,
                "Show variations",
                "Add best continuation lines for mistakes.",
                None,
            );

            let analyze = activate_with_key(
                primary_button("report-analyze", "Analyze", "Generate report")
                    .debug_selector(|| "report-analyze".into())
                    .h(px(theme::scaled_font(32.))),
                cx,
                |view, _, cx| view.start_report(cx),
            )
            .on_click(cx.listener(|view, _, _, cx| view.start_report(cx)));

            let mut body = div()
                .flex()
                .flex_col()
                .gap(px(12.))
                .min_w_0()
                .child(engine_field)
                .child(go_row)
                .child(reversed_row)
                .child(novelty_row)
                .child(variations_row);
            if !dialog.error.is_empty() {
                body = body.child(
                    div()
                        .debug_selector(|| "report-dialog-error".into())
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::danger())
                        .child(dialog.error.clone()),
                );
            }
            body.child(
                crate::ui::dialog_buttons()
                    .pt(px(4.))
                    .child(cancel)
                    .child(analyze),
            )
        };

        Some(
            div()
                .id("report-dialog")
                .debug_selector(|| "report-dialog".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|view, _, _, cx| view.close_report_dialog(cx)),
                )
                .child(
                    crate::ui::dialog_card(520.)
                        .max_h(px(680.))
                        .min_w_0()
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
                                        .child(t("Generate report")),
                                )
                                .child(close),
                        )
                        .child(
                            div()
                                .id("report-dialog-body")
                                .flex()
                                .flex_col()
                                .gap(px(12.))
                                .min_w_0()
                                .overflow_y_scroll()
                                .p(px(theme::SPACE_MD))
                                .child(body),
                        ),
                ),
        )
    }
}

fn checkbox_row(
    control: Stateful<Div>,
    label: &'static str,
    description: &'static str,
    extra: Option<Div>,
) -> Div {
    let mut texts = div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .flex_1()
        .min_w_0()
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
        );
    if let Some(extra) = extra {
        texts = texts.child(extra);
    }
    div()
        .flex()
        .items_start()
        .gap(px(10.))
        .min_w_0()
        .child(div().pt(px(2.)).child(control))
        .child(texts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainline_moves_are_uci_including_castling() {
        let tree = Tree::parse("1. e4 e5 2. Nf3 Nc6 3. Bb5 a6 4. Ba4 Nf6 5. O-O *").unwrap();
        assert_eq!(
            mainline_uci_moves(&tree),
            [
                "e2e4", "e7e5", "g1f3", "b8c6", "f1b5", "a7a6", "b5a4", "g8f6", "e1g1"
            ]
        );
        assert_eq!(tree.mainline_fens().len(), 10);
    }

    #[test]
    fn mainline_moves_handle_promotion_and_en_passant() {
        let tree = Tree::parse("1. e4 d5 2. exd5 c6 3. dxc6 Nf6 4. cxb7 a6 5. bxa8=Q *").unwrap();
        assert_eq!(
            mainline_uci_moves(&tree),
            [
                "e2e4", "d7d5", "e4d5", "c7c6", "d5c6", "g8f6", "c6b7", "a7a6", "b7a8q"
            ]
        );
    }
}

#[cfg(all(test, unix))]
mod flow_tests {
    use super::*;
    use crate::bind_keys;
    use crate::pages::engines::EngineProfile;
    use gpui::{App, Entity, TestAppContext, VisualTestContext};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn report_engine(dir: &Path) -> PathBuf {
        write_script(
            dir,
            "report-engine.sh",
            r#"#!/bin/sh
POS=""
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'id name ReportEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    position*) POS="$cmd" ;;
    go*)
      case "$POS" in
        *"moves e2e4 e7e5"*)
          printf 'info depth 1 nodes 100 nps 1000 multipv 1 score cp 0 wdl 500 450 50 pv d2d4\n'
          printf 'info depth 1 nodes 200 nps 1000 multipv 2 score cp 5 pv d2d4 g8f6\n'
          printf 'bestmove d2d4\n'
          ;;
        *"moves e2e4"*)
          printf 'info depth 1 nodes 100 nps 1000 multipv 1 score cp 500 wdl 900 80 20 pv e7e5\n'
          printf 'info depth 1 nodes 200 nps 1000 multipv 2 score cp 490 pv e7e5 d2d4\n'
          printf 'bestmove e7e5\n'
          ;;
        *)
          printf 'info depth 1 nodes 100 nps 1000 multipv 1 score cp 20 wdl 400 350 250 pv e2e4\n'
          printf 'info depth 1 nodes 200 nps 1000 multipv 2 score cp 10 pv e2e4 d7d5\n'
          printf 'bestmove e2e4\n'
          ;;
      esac
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        )
    }

    fn slow_report_engine(dir: &Path) -> PathBuf {
        write_script(
            dir,
            "slow-report-engine.sh",
            r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'id name SlowReportEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      sleep 1
      printf 'info depth 1 nodes 100 nps 1000 multipv 1 score cp 20 pv e2e4\n'
      printf 'info depth 1 nodes 200 nps 1000 multipv 2 score cp 10 pv e2e4 d7d5\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        )
    }

    fn broken_engine(dir: &Path) -> PathBuf {
        write_script(dir, "broken-report-engine.sh", "#!/bin/sh\nexit 1\n")
    }

    fn seed_engine(view: &mut Workspace, id: &str, name: &str, path: PathBuf) {
        view.engines.push(EngineProfile {
            id: id.to_string(),
            name: name.to_string(),
            path,
            ..Default::default()
        });
    }

    fn wait_until(
        cx: &mut VisualTestContext,
        workspace: &Entity<Workspace>,
        mut check: impl FnMut(&Workspace, &App) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, app| check(view, app)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for report state"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn open_workspace<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        cx.update(bind_keys);
        cx.add_window_view(|window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile.to_path_buf());
            view.focus.focus(window, cx);
            view
        })
    }

    fn click(cx: &mut VisualTestContext, selector: &'static str) {
        let bounds = cx
            .debug_bounds(selector)
            .unwrap_or_else(|| panic!("missing debug selector {selector}"))
            .center();
        cx.simulate_click(bounds, Default::default());
        cx.run_until_parked();
    }

    #[gpui::test]
    fn dialog_defaults_and_empty_state(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let script = report_engine(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            view.play("e4", cx);
            view.play("e5", cx);
        });

        // No configured engines: empty state with a button to the Engines page.
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        assert!(cx.debug_bounds("report-dialog").is_some());
        assert!(cx.debug_bounds("report-empty").is_some());
        workspace.update(cx, |view, _| {
            assert!(view.report_dialog.is_some());
            assert!(view.page == Page::Board);
            assert!(view.panel_tab == PanelTab::Analysis);
            assert!(view.analysis_tab == AnalysisTab::Report);
        });
        click(cx, "report-open-engines");
        workspace.update(cx, |view, _| {
            assert!(view.report_dialog.is_none());
            assert!(view.page == Page::Engines);
        });

        // With engines: the dialog defaults to the first configured engine and
        // the React report defaults.
        workspace.update(cx, |view, cx| {
            seed_engine(view, "first", "First Engine", script.clone());
            seed_engine(view, "second", "Second Engine", script.clone());
            view.navigate_sidebar(Page::Board, cx);
        });
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        assert!(cx.debug_bounds("report-novelty-unavailable").is_some());
        workspace.update(cx, |view, cx| {
            let dialog = view.report_dialog.as_ref().unwrap();
            assert_eq!(dialog.engine, "first");
            assert_eq!(dialog.go_mode, ReportGoMode::Time);
            assert_eq!(dialog.value_field.read(cx).text(), "500");
            assert!(dialog.reversed);
            assert!(dialog.novelty);
            assert!(dialog.variations);
        });
        click(cx, "report-engine-select");
        assert!(cx.debug_bounds("report-engine-option-1").is_some());
        click(cx, "report-engine-option-1");
        workspace.update(cx, |view, cx| {
            let dialog = view.report_dialog.as_ref().unwrap();
            assert_eq!(dialog.engine, "second");
            assert_eq!(dialog.value_field.read(cx).text(), "500");
        });
        click(cx, "report-go-depth");
        workspace.update(cx, |view, cx| {
            let dialog = view.report_dialog.as_ref().unwrap();
            assert_eq!(dialog.go_mode, ReportGoMode::Depth);
            assert_eq!(dialog.value_field.read(cx).text(), "20");
        });
        click(cx, "report-go-nodes");
        workspace.update(cx, |view, cx| {
            let dialog = view.report_dialog.as_ref().unwrap();
            assert_eq!(dialog.go_mode, ReportGoMode::Nodes);
            assert_eq!(dialog.value_field.read(cx).text(), "1000000");
        });
    }

    #[gpui::test]
    fn generate_report_writes_eval_comments_nags_and_summary(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let script = report_engine(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            seed_engine(view, "engine-1", "Report Engine", script);
            view.play("e4", cx);
            view.play("e5", cx);
        });
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        click(cx, "report-analyze");
        wait_until(cx, &workspace, |view, _| {
            view.report_jobs.is_empty() && view.message == t("Report generated")
        });
        workspace.update(cx, |view, cx| {
            let doc = view.documents[0].read(cx);
            let nodes = doc.tree.nodes();
            assert_eq!(nodes.len(), 3);
            assert!(
                nodes[0]
                    .comments
                    .iter()
                    .any(|comment| comment.contains("[%eval +0.20]"))
            );
            assert!(
                nodes[1]
                    .comments
                    .iter()
                    .any(|comment| comment.contains("[%eval -5.00]"))
            );
            assert!(
                nodes[2]
                    .comments
                    .iter()
                    .any(|comment| comment.contains("[%eval 0.00]"))
            );
            assert!(nodes[1].nags.contains(&4));
            assert!(nodes[2].nags.contains(&4));
            assert_eq!(nodes[0].score, Some(ec_domain::ScoreValue::Cp(20.0)));
            assert_eq!(nodes[0].wdl, Some([400, 350, 250]));
            // The script reports from Black's point of view after 1.e4, so
            // the parser inverts the score and WDL to White's perspective.
            assert_eq!(nodes[1].score, Some(ec_domain::ScoreValue::Cp(-500.0)));
            assert_eq!(nodes[1].wdl, Some([20, 80, 900]));
            assert_eq!(nodes[2].score, Some(ec_domain::ScoreValue::Cp(0.0)));
            assert_eq!(nodes[2].wdl, Some([500, 450, 50]));
            assert!(doc.dirty());
            assert!(view.report_error.is_none());
            assert!(view.report_dialog.is_none());
        });
        assert!(cx.debug_bounds("report-accuracy-white").is_some());
        assert!(cx.debug_bounds("report-accuracy-black").is_some());
        assert!(cx.debug_bounds("report-annotation-??-white").is_some());
        assert!(cx.debug_bounds("report-annotation-??-black").is_some());
        assert!(cx.debug_bounds("report-move-0").is_some());
        assert!(cx.debug_bounds("report-move-2").is_some());
        click(cx, "report-mode-wdl");
        assert!(cx.debug_bounds("report-wdl-alert").is_none());
        assert!(cx.debug_bounds("report-chart-hit").is_some());
    }

    #[gpui::test]
    fn cancel_leaves_tree_unchanged(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let script = slow_report_engine(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            seed_engine(view, "slow", "Slow Engine", script);
            view.play("e4", cx);
            view.play("e5", cx);
        });
        let before = workspace.read_with(cx, |view, cx| view.tree(cx).clone());
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        click(cx, "report-analyze");
        wait_until(cx, &workspace, |view, _| !view.report_jobs.is_empty());
        assert!(cx.debug_bounds("report-progress").is_some());
        assert!(cx.debug_bounds("report-progress-text").is_some());
        click(cx, "report-cancel-run");
        wait_until(cx, &workspace, |view, _| view.report_jobs.is_empty());
        workspace.update(cx, |view, cx| {
            assert_eq!(*view.tree(cx), before);
            assert!(view.report_error.is_none());
        });
    }

    #[gpui::test]
    fn moves_changed_during_a_report_keep_foreign_evals_out(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let script = slow_report_engine(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            seed_engine(view, "slow", "Slow Engine", script);
            view.play("e4", cx);
            view.play("e5", cx);
        });
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        click(cx, "report-analyze");
        wait_until(cx, &workspace, |view, _| !view.report_jobs.is_empty());
        workspace.update(cx, |view, cx| {
            view.documents[0].update(cx, |doc, _| {
                doc.replace_tree_undoable(Tree::parse("1. e4 c5 2. Nf3 *").unwrap());
            });
        });
        wait_until(cx, &workspace, |view, _| view.report_jobs.is_empty());
        workspace.update(cx, |view, cx| {
            let evals: Vec<bool> = view
                .tree(cx)
                .nodes()
                .iter()
                .map(|node| ec_domain::report::node_score(node).is_some())
                .collect();
            // The start position was analysed. The scripted engine has no
            // legal line for Black after 1.e4, and 1...c5 was never analysed.
            assert_eq!(evals, [true, false, false, false]);
            assert_eq!(
                view.message,
                t("The moves changed during the report. Only the unchanged part was evaluated.")
            );
        });
    }

    #[gpui::test]
    fn applying_a_new_position_cancels_the_report(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let script = slow_report_engine(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            seed_engine(view, "slow", "Slow Engine", script);
            view.play("e4", cx);
        });
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        click(cx, "report-analyze");
        wait_until(cx, &workspace, |view, _| !view.report_jobs.is_empty());
        workspace.update(cx, |view, cx| {
            let token = view.report_jobs[0].token.clone();
            view.setup_board = crate::setup::Setup::new("4k3/8/8/8/8/8/8/4K2R w K - 0 1");
            view.setup_board.in_place_target = Some(view.documents[0].clone());
            view.setup_apply(cx);
            assert!(token.is_cancelled());
            assert!(view.report_jobs.is_empty());
            assert_eq!(view.tree(cx).nodes().len(), 1);
        });
    }

    #[gpui::test]
    fn engine_failure_shows_translated_error_without_tree_changes(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let script = broken_engine(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            seed_engine(view, "broken", "Broken Engine", script);
            view.play("e4", cx);
        });
        let before = workspace.read_with(cx, |cx_view, cx| cx_view.tree(cx).clone());
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        click(cx, "report-analyze");
        wait_until(cx, &workspace, |view, _| {
            view.report_jobs.is_empty() && view.report_error.is_some()
        });
        workspace.update(cx, |view, cx| {
            let (_, error) = view.report_error.as_ref().unwrap();
            assert!(error.contains("Engine error"), "{error}");
            assert_eq!(*view.tree(cx), before);
            assert!(view.message.contains("Engine error"));
        });
        assert!(cx.debug_bounds("report-error").is_some());
    }

    #[gpui::test]
    fn report_settings_persist_in_profile(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let script = report_engine(scratch.path());
        let (workspace, cx) = open_workspace(cx, profile.path());
        workspace.update(cx, |view, cx| {
            seed_engine(view, "first", "First Engine", script.clone());
            seed_engine(view, "second", "Second Engine", script.clone());
            view.play("e4", cx);
        });
        cx.simulate_keystrokes("f12");
        cx.run_until_parked();
        click(cx, "report-engine-select");
        click(cx, "report-engine-option-1");
        click(cx, "report-go-depth");
        workspace.update(cx, |view, cx| {
            let field = view.report_dialog.as_ref().unwrap().value_field.clone();
            field.update(cx, |field, cx| field.set_text("12".into(), cx));
        });
        click(cx, "report-reversed");
        click(cx, "report-variations");
        click(cx, "report-analyze");
        wait_until(cx, &workspace, |view, _| {
            view.report_jobs.is_empty() && view.message == t("Report generated")
        });
        workspace.update(cx, |view, _| {
            assert_eq!(view.preferences.report.engine, "second");
            assert_eq!(view.preferences.report.go_mode, ReportGoMode::Depth);
            assert_eq!(view.preferences.report.go_value, 12);
            assert!(!view.preferences.report.reversed);
            assert!(!view.preferences.report.variations);
        });
        wait_until(cx, &workspace, |_, _| {
            crate::preferences::load_from_dir(profile.path()).is_ok_and(|prefs| {
                prefs.report.engine == "second"
                    && prefs.report.go_mode == ReportGoMode::Depth
                    && prefs.report.go_value == 12
                    && !prefs.report.reversed
                    && !prefs.report.variations
            })
        });

        // A fresh workspace defaults the dialog to the saved engine/settings.
        let (reloaded, cx2) = open_workspace(cx, profile.path());
        reloaded.update(cx2, |view, cx| {
            seed_engine(view, "first", "First Engine", script.clone());
            seed_engine(view, "second", "Second Engine", script);
            view.play("e4", cx);
        });
        cx2.simulate_keystrokes("f12");
        cx2.run_until_parked();
        reloaded.update(cx2, |view, cx| {
            let dialog = view.report_dialog.as_ref().unwrap();
            assert_eq!(dialog.engine, "second");
            assert_eq!(dialog.go_mode, ReportGoMode::Depth);
            assert_eq!(dialog.value_field.read(cx).text(), "12");
            assert!(!dialog.reversed);
            assert!(!dialog.variations);
        });
    }
}

//! Analysis → Engines panel (React `AnalysisPanel`, `BestMoves`,
//! `BestMovesTable`, `BestMovesToolbar`, `EngineSettingsForm`, `ScoreBubble`,
//! `EngineSelection`, `usePositionAnalysis`, `useEngineSettings` and
//! `src/state/atoms/engineAnalysis.ts`).
//!
//! Multiple saved engines can analyse the active position at once. Engines
//! never start automatically: each tab/engine setting starts disabled and the
//! play/pause control (or "toggle all") starts the engine, mirroring React's
//! `tabEngineSettingsFamily` default. Typed MultiPV lines come from the shared
//! `ec_services::Analysis` stream; raw UCI lines are forwarded to the Logs tab.

use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::logs::LogKind;
use crate::pages::engines::{EngineProfile, EngineSetting, GoMode};
use crate::perf;
use crate::report;
use crate::theme;
use crate::ui::{
    activate_with_key, button, checkbox, icon, icon_button, segment, segment_group, tooltip_owned,
};

use crate::{Page, Workspace};
use ec_accounts::CancelToken;
use ec_domain::{EvalArrow, EvalLine, Tree, build_eval_arrows};
use ec_services::game_analysis::GoMode as ServiceGoMode;
use ec_services::{Analysis, AnalysisEvent, AnalysisLine, AnalysisScore};
use gpui::{
    App, Context, Div, IntoElement, Rgba, SharedString, Stateful, div, prelude::*, px, relative,
    rgb,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Per-tab, per-engine analysis settings (React `tabEngineSettingsFamily`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TabEngineSettings {
    pub enabled: bool,
    pub go: GoMode,
    pub settings: Vec<EngineSetting>,
    pub synced: bool,
}

impl TabEngineSettings {
    pub(crate) fn for_engine(engine: &EngineProfile) -> Self {
        Self {
            enabled: false,
            go: engine.go.clone().unwrap_or(GoMode::Infinite),
            settings: engine.settings.clone(),
            synced: true,
        }
    }

    /// Effective settings: while `synced` is on, follow the saved engine
    /// profile's defaults (React `useEngineSettings` effect).
    pub(crate) fn effective(&self, engine: &EngineProfile) -> Self {
        if self.synced {
            Self {
                enabled: self.enabled,
                go: engine.go.clone().unwrap_or(GoMode::Infinite),
                settings: engine.settings.clone(),
                synced: true,
            }
        } else {
            self.clone()
        }
    }

    pub(crate) fn multi_pv(&self) -> u16 {
        self.settings
            .iter()
            .find(|setting| setting.name == "MultiPV")
            .and_then(|setting| {
                setting.value.as_u64().or_else(|| {
                    setting
                        .value
                        .as_str()
                        .and_then(|text| text.trim().parse::<u64>().ok())
                })
            })
            .unwrap_or(1)
            .clamp(1, 5) as u16
    }

    pub(crate) fn setting_i64(&self, name: &str, default: i64) -> i64 {
        self.settings
            .iter()
            .find(|setting| setting.name == name)
            .and_then(|setting| {
                setting
                    .value
                    .as_i64()
                    .or_else(|| setting.value.as_f64().map(|value| value as i64))
                    .or_else(|| {
                        setting
                            .value
                            .as_str()
                            .and_then(|text| text.trim().parse::<i64>().ok())
                    })
            })
            .unwrap_or(default)
    }

    pub(crate) fn has_setting(&self, name: &str) -> bool {
        self.settings.iter().any(|setting| setting.name == name)
    }

    fn set_setting(&mut self, name: &str, value: serde_json::Value) {
        if let Some(setting) = self
            .settings
            .iter_mut()
            .find(|setting| setting.name == name)
        {
            setting.value = value;
        } else {
            self.settings.push(EngineSetting {
                name: name.to_string(),
                value,
            });
        }
    }

    pub(crate) fn uci_options(&self) -> Vec<(String, String)> {
        self.settings
            .iter()
            .filter_map(|setting| {
                let value = match &setting.value {
                    serde_json::Value::String(text) => text.clone(),
                    serde_json::Value::Bool(flag) => flag.to_string(),
                    serde_json::Value::Number(number) => number.to_string(),
                    _ => return None,
                };
                Some((setting.name.clone(), value))
            })
            .collect()
    }

    fn service_go(&self) -> ServiceGoMode {
        match &self.go {
            GoMode::Depth(depth) => ServiceGoMode::Depth(*depth),
            GoMode::Time(time) => ServiceGoMode::Time(*time),
            GoMode::Nodes(nodes) => ServiceGoMode::Nodes(*nodes),
            GoMode::Infinite => ServiceGoMode::Infinite,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EngineRunStatus {
    Idle,
    Running,
    Finished,
}

pub(crate) struct EngineRun {
    pub key: String,
    pub lines: Vec<AnalysisLine>,
    pub progress: f32,
    pub error: Option<String>,
    /// Non-error empty state such as Lichess cloud "Not in cloud database".
    pub empty_message: Option<String>,
    pub status: EngineRunStatus,
    pub analysis: Option<Analysis>,
    pub started: Option<Instant>,
    pub go: GoMode,
}

pub(crate) const CLOUD_ENGINE_KEY: &str = "lichess-cloud";
const CLOUD_DEBOUNCE_MS: u64 = 120;
const CLOUD_CACHE_LIMIT: usize = 128;

/// Result of one Lichess cloud-eval query for a `(fen, multipv)` key.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum CloudOutcome {
    Lines(Vec<AnalysisLine>),
    NotFound,
}

#[derive(Default)]
pub(crate) struct CloudState {
    pub cache: BTreeMap<(String, u16), CloudOutcome>,
    pub cancels: BTreeMap<String, CancelToken>,
}

/// Built-in Lichess cloud engine profile shown as a card in Analysis →
/// Engines when no saved Lichess Cloud engine exists yet. It is never
/// persisted in `engines.json` and never starts automatically.
pub(crate) fn cloud_engine() -> EngineProfile {
    EngineProfile {
        kind: "lichess".into(),
        id: CLOUD_ENGINE_KEY.into(),
        name: "Lichess Cloud".into(),
        url: "https://lichess.org".into(),
        go: Some(GoMode::Infinite),
        settings: vec![EngineSetting {
            name: "MultiPV".into(),
            value: serde_json::json!(1),
        }],
        loaded: true,
        ..Default::default()
    }
}

/// Convert a Lichess cloud evaluation into the same typed lines a local UCI
/// engine streams. Cloud `cp`/`mate` values are side-to-move relative; the
/// typed lines use the white perspective like [`ec_services::Analysis`].
pub(crate) fn cloud_evaluation_lines(
    fen: &str,
    evaluation: &ec_accounts::CloudEvaluation,
) -> Vec<AnalysisLine> {
    use shakmaty::{CastlingMode, Color, Position, fen::Fen, san::SanPlus, uci::UciMove};
    let Ok(parsed) = fen.parse::<Fen>() else {
        return Vec::new();
    };
    let setup = parsed.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);
    let pos = match setup.position::<shakmaty::Chess>(castling_mode) {
        Ok(pos) => pos,
        Err(error) => match error.ignore_too_much_material() {
            Ok(pos) => pos,
            Err(_) => return Vec::new(),
        },
    };
    let turn = pos.turn();
    let nodes = (evaluation.knodes * 1000.0).max(0.0) as u64;
    let depth = evaluation.depth.max(0.0).round() as u32;
    let mut lines = Vec::new();
    for (index, pv) in evaluation.pvs.iter().enumerate() {
        let (score, moves) = match pv {
            ec_accounts::CloudPv::Cp { cp, moves } => (AnalysisScore::Cp(cp.round() as i32), moves),
            ec_accounts::CloudPv::Mate { mate, moves } => {
                (AnalysisScore::Mate(mate.round() as i32), moves)
            }
        };
        let mut line_pos = pos.clone();
        let mut pv_uci = Vec::new();
        let mut pv_san = Vec::new();
        for token in moves.split_whitespace() {
            let Ok(uci) = token.parse::<UciMove>() else {
                break;
            };
            let Ok(legal) = uci.to_move(&line_pos) else {
                break;
            };
            let san = SanPlus::from_move_and_play_unchecked(&mut line_pos, legal);
            pv_uci.push(uci.to_string());
            pv_san.push(san.to_string());
        }
        if pv_san.is_empty() {
            continue;
        }
        let score = match (turn, score) {
            (Color::Black, AnalysisScore::Cp(value)) => AnalysisScore::Cp(-value),
            (Color::Black, AnalysisScore::Mate(value)) => AnalysisScore::Mate(-value),
            _ => score,
        };
        lines.push(AnalysisLine {
            multipv: (index + 1).min(u16::MAX as usize) as u16,
            score,
            depth,
            seldepth: 0,
            nodes,
            nps: 0,
            pv_uci,
            pv_san,
            win_chance: score.win_chance(),
            wdl: None,
        });
    }
    lines
}

/// Convert ChessDB lines into the same typed lines a local UCI engine
/// streams. ChessDB scores are already normalised to White's perspective by
/// `ec_accounts::get_chessdb_best_moves`.
pub(crate) fn chessdb_lines(lines: &[ec_accounts::ChessDbLine]) -> Vec<AnalysisLine> {
    let mut converted = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if line.san.is_empty() && line.uci.is_empty() {
            continue;
        }
        use ec_accounts::ChessDbScore;
        let score = match line.score {
            ChessDbScore::Cp(value) => AnalysisScore::Cp(value),
            ChessDbScore::Mate(value) => AnalysisScore::Mate(value),
            ChessDbScore::Dtz(value) => AnalysisScore::Cp(value),
        };
        converted.push(AnalysisLine {
            multipv: (index + 1).min(u16::MAX as usize) as u16,
            score,
            depth: line.depth,
            seldepth: 0,
            nodes: 0,
            nps: 0,
            pv_uci: line.uci.clone(),
            pv_san: line.san.clone(),
            win_chance: score.win_chance(),
            wdl: None,
        });
    }
    converted
}

#[cfg(debug_assertions)]
fn cloud_mock_http() -> Option<Arc<dyn ec_accounts::HttpClient>> {
    std::env::var_os("EC_GPUI_EXPLORER_MOCK")
        .filter(|value| !value.is_empty())
        .map(|dir| {
            Arc::new(CloudMockHttp {
                dir: std::path::PathBuf::from(dir),
            }) as Arc<dyn ec_accounts::HttpClient>
        })
}

#[cfg(not(debug_assertions))]
fn cloud_mock_http() -> Option<Arc<dyn ec_accounts::HttpClient>> {
    None
}

/// Debug-only file-backed HTTP double for cloud evaluation, matching the
/// explorer mock (`EC_GPUI_EXPLORER_MOCK=<dir>` with `cloud.json`). A missing
/// file answers 404, which maps to the "not in cloud database" state.
#[cfg(debug_assertions)]
struct CloudMockHttp {
    dir: std::path::PathBuf,
}

#[cfg(debug_assertions)]
#[async_trait::async_trait]
impl ec_accounts::HttpClient for CloudMockHttp {
    async fn send(
        &self,
        request: ec_accounts::HttpRequest,
        cancel: &CancelToken,
    ) -> Result<ec_accounts::HttpResponse, ec_accounts::HttpError> {
        if cancel.is_cancelled() {
            return Err(ec_accounts::HttpError::Cancelled);
        }
        let (status, status_text, body) = std::fs::read(self.dir.join("cloud.json"))
            .map(|body| (200, "OK", body))
            .unwrap_or_else(|_| (404, "Not Found", Vec::new()));
        Ok(ec_accounts::HttpResponse {
            status,
            status_text: status_text.into(),
            url: request.url,
            headers: ec_accounts::HttpHeaders::new().with("Content-Type", "application/json"),
            body,
        })
    }

    async fn stream(
        &self,
        _request: ec_accounts::HttpRequest,
        _cancel: &CancelToken,
    ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
        Err(ec_accounts::HttpError::Transport(
            "stream is not used by the cloud mock".into(),
        ))
    }
}

/// Hover preview of a PV move (React `BoardPopover` preview in `AnalysisRow`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PreviewBoard {
    pub token: String,
    pub fen: String,
    pub last_move: Option<(usize, usize)>,
    pub check: bool,
}

#[derive(Default)]
pub(crate) struct AnalysisPanelState {
    pub show_more_annotations: bool,
    pub selection_open: bool,
    pub tablebase: crate::pages::tablebase::TablebaseState,
    pub runs: Vec<EngineRun>,
    pub tasks: Vec<gpui::Task<()>>,
    pub settings_open: BTreeSet<String>,
    pub expanded_lines: BTreeSet<(String, u16)>,
    pub wdl_display: BTreeSet<String>,
    pub preview: Option<PreviewBoard>,
    pub cloud: CloudState,
    /// Snapshot camera popover with SVG/PNG choices.
    pub export_menu_open: bool,
}

// --- formatting helpers ----------------------------------------------------

pub(crate) fn format_nodes(nodes: u64, decimals: usize) -> String {
    const UNITS: [&str; 5] = ["", "k", "M", "B", "T"];
    let mut value = nodes as f64;
    let mut unit = 0usize;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    format!("{value:.decimals$}{}", UNITS[unit])
}

pub(crate) fn format_bytes(bytes: u64, decimals: usize) -> String {
    const UNITS: [&str; 5] = ["Bytes", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 Bytes".to_string();
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let text = format!("{value:.decimals$}");
    let text = text.trim_end_matches('0').trim_end_matches('.').to_string();
    format!("{text} {}", UNITS[unit])
}

pub(crate) fn engine_label(engine: &EngineProfile) -> String {
    if engine.name.is_empty() {
        engine.file_name()
    } else {
        engine.name.clone()
    }
}

fn initials(name: &str) -> String {
    name.split_whitespace()
        .filter_map(|part| part.chars().next())
        .map(|ch| ch.to_ascii_uppercase())
        .collect()
}

/// Apply a UCI move to a FEN and return the resulting FEN (legal en passant
/// field retained for previews/notation).
pub(crate) fn apply_uci_fen(fen: &str, uci: &str) -> Option<String> {
    use shakmaty::{CastlingMode, EnPassantMode, Position, fen::Fen, uci::UciMove};
    let parsed: Fen = fen.parse().ok()?;
    let castling_mode = CastlingMode::detect(parsed.as_setup());
    let mut pos = parsed
        .into_position::<shakmaty::Chess>(castling_mode)
        .ok()?;
    let uci = UciMove::from_ascii(uci.as_bytes()).ok()?;
    let mv = uci.to_move(&pos).ok()?;
    pos.play_unchecked(mv);
    Some(Fen::from_position(&pos, EnPassantMode::Legal).to_string())
}

/// Format a PV for display according to the notation preference (`symbols`,
/// `letters` or `lan`). `fen` is the position before the first PV move.
#[cfg(test)]
pub(crate) fn format_pv_moves(
    fen: &str,
    pv_uci: &[String],
    pv_san: &[String],
    notation: &str,
) -> Vec<String> {
    format_pv_moves_prefix(fen, pv_uci, pv_san, notation, usize::MAX)
}

/// Formats at most `limit` moves of a PV. The analysis panel only renders the
/// visible prefix (12 moves collapsed, or the detached strip's 8), so parsing
/// and replaying the entire deep PV every frame is unnecessary.
pub(crate) fn format_pv_moves_prefix(
    fen: &str,
    pv_uci: &[String],
    pv_san: &[String],
    notation: &str,
    limit: usize,
) -> Vec<String> {
    let count = pv_uci.len().min(pv_san.len()).min(limit);
    let mut result = Vec::with_capacity(count);
    let mut current = fen.to_string();
    for (index, uci) in pv_uci.iter().take(count).enumerate() {
        let san = pv_san.get(index).map(String::as_str).unwrap_or("");
        result.push(crate::pages::board::format_move_text(
            &current, san, notation,
        ));
        match apply_uci_fen(&current, uci) {
            Some(next) => current = next,
            None => break,
        }
    }
    result
}

/// FEN, last-move squares and check flag after playing `pv_uci[..=index]` from
/// `fen` (used for the hover board preview).
pub(crate) struct PvPreview {
    pub fen: String,
    pub last_move: Option<(usize, usize)>,
    pub check: bool,
}

pub(crate) fn pv_preview_position(fen: &str, pv_uci: &[String], index: usize) -> Option<PvPreview> {
    let mut current = fen.to_string();
    let mut last_move = None;
    for i in 0..=index {
        let uci = pv_uci.get(i)?;
        if uci.len() < 4 {
            return None;
        }
        let from = crate::board::parse_square(&uci[0..2])?;
        let to = crate::board::parse_square(&uci[2..4])?;
        current = apply_uci_fen(&current, uci)?;
        last_move = Some((from, to));
    }
    let (_, check, _) = position_status(&current);
    Some(PvPreview {
        fen: current,
        last_move,
        check,
    })
}

fn half_moves(tree: &Tree) -> usize {
    let root_fen = &tree.nodes()[0].fen;
    let mut parts = root_fen.split_whitespace();
    let _placement = parts.next();
    let turn_black = parts.next() == Some("b");
    let fullmove = root_fen
        .split_whitespace()
        .nth(5)
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1);
    let root_half_moves = (fullmove.saturating_sub(1)) * 2 + usize::from(turn_black);
    // Depth of the current node from the root.
    let current = tree.current();
    if current == 0 {
        return root_half_moves;
    }
    let nodes = tree.nodes();
    let mut stack = vec![(0usize, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if node == current {
            return root_half_moves + depth;
        }
        for &child in &nodes[node].children {
            stack.push((child, depth + 1));
        }
    }
    root_half_moves
}

fn position_status(fen: &str) -> (bool, bool, Option<String>) {
    let parsed: Result<shakmaty::fen::Fen, _> = fen.parse();
    let Ok(parsed) = parsed else {
        return (false, false, Some("Invalid FEN".to_string()));
    };
    let setup = parsed.as_setup().clone();
    let castling_mode = shakmaty::CastlingMode::detect(&setup);
    use shakmaty::Position;
    let position: shakmaty::Chess = match setup.position(castling_mode) {
        Ok(position) => position,
        Err(error) => match error.ignore_too_much_material() {
            Ok(position) => position,
            Err(error) => return (false, false, Some(error.to_string())),
        },
    };
    (position.is_game_over(), position.is_check(), None)
}

pub(crate) fn swap_turn_fen(fen: &str) -> String {
    let mut parts: Vec<&str> = fen.split_whitespace().collect();
    if parts.len() < 2 {
        return fen.to_string();
    }
    parts[1] = if parts[1] == "w" { "b" } else { "w" };
    parts.join(" ")
}

fn step_go_value(go: &GoMode, delta: i64) -> GoMode {
    let step = |value: u32, delta: i64, step: i64, min: u32, max: u32| -> u32 {
        (value as i64 + delta * step).clamp(min as i64, max as i64) as u32
    };
    match go {
        GoMode::Depth(value) => GoMode::Depth(step(*value, delta, 1, 1, 100)),
        GoMode::Time(value) => GoMode::Time(step(*value, delta, 500, 100, 600_000)),
        GoMode::Nodes(value) => GoMode::Nodes(step(*value, delta, 10_000, 1_000, 100_000_000)),
        GoMode::Infinite => GoMode::Infinite,
    }
}

fn engine_progress(run: &EngineRun, now: Instant) -> f32 {
    match &run.go {
        GoMode::Depth(target) => run
            .lines
            .first()
            .map(|line| (line.depth as f32 / (*target).max(1) as f32 * 100.0).clamp(0.0, 100.0))
            .unwrap_or(0.0),
        GoMode::Nodes(target) => run
            .lines
            .first()
            .map(|line| (line.nodes as f32 / (*target).max(1) as f32 * 100.0).clamp(0.0, 100.0))
            .unwrap_or(0.0),
        GoMode::Time(target) => run
            .started
            .map(|started| {
                (now.duration_since(started).as_millis() as f32 / (*target).max(1) as f32 * 100.0)
                    .clamp(0.0, 100.0)
            })
            .unwrap_or(0.0),
        GoMode::Infinite => 0.0,
    }
}

fn max_threads() -> i64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as i64)
        .unwrap_or(4)
        .max(1)
}

fn thread_options(current: i64, max_threads: i64) -> Vec<i64> {
    let mut values = Vec::new();
    let mut value = 1i64;
    while value <= max_threads {
        values.push(value);
        value *= 2;
    }
    if current > 0 && !values.contains(&current) {
        values.push(current);
        values.sort_unstable();
    }
    values
}

// --- engine lifecycle ------------------------------------------------------

impl Workspace {
    fn find_engine_index(&self, key: &str) -> Option<usize> {
        self.engines
            .iter()
            .position(|engine| crate::review::engine_key(engine) == key)
    }

    fn analysis_engine(&self, key: &str) -> Option<EngineProfile> {
        if key == CLOUD_ENGINE_KEY {
            Some(cloud_engine())
        } else {
            self.find_engine_index(key)
                .map(|index| self.engines[index].clone())
        }
    }

    /// Saved loaded engines followed by the built-in Lichess Cloud card when
    /// no saved Lichess Cloud engine exists yet.
    fn loaded_analysis_engines(&self) -> Vec<(usize, EngineProfile)> {
        let mut loaded: Vec<(usize, EngineProfile)> = self
            .engines
            .iter()
            .cloned()
            .enumerate()
            .filter(|(_, engine)| engine.loaded)
            .collect();
        if !self.engines.iter().any(|engine| engine.kind == "lichess") {
            loaded.push((self.engines.len(), cloud_engine()));
        }
        loaded
    }

    pub(crate) fn effective_tab_settings(
        &self,
        engine: &EngineProfile,
        cx: &App,
    ) -> TabEngineSettings {
        let key = crate::review::engine_key(engine);
        let doc = self.documents[self.game].read(cx);
        let stored = doc
            .analysis_engines
            .get(&key)
            .cloned()
            .unwrap_or_else(|| TabEngineSettings::for_engine(engine));
        if key == CLOUD_ENGINE_KEY {
            // The built-in cloud engine has no saved profile to sync with.
            stored
        } else {
            stored.effective(engine)
        }
    }

    pub(crate) fn analysis_cancel_all(&mut self, _cx: &mut Context<Self>) {
        self.analysis_panel.tasks.clear();
        let cancels = std::mem::take(&mut self.analysis_panel.cloud.cancels);
        for (_, cancel) in cancels {
            cancel.cancel();
        }
        for run in &mut self.analysis_panel.runs {
            if let Some(analysis) = run.analysis.take() {
                self.retiring.extend(analysis.cancel());
            }
        }
        self.analysis_panel.runs.clear();
        self.analysis_panel.preview = None;
    }

    pub(crate) fn analysis_shutdown(&mut self) {
        self.analysis_panel.tasks.clear();
        let cancels = std::mem::take(&mut self.analysis_panel.cloud.cancels);
        for (_, cancel) in cancels {
            cancel.cancel();
        }
        for run in self.analysis_panel.runs.drain(..) {
            if let Some(analysis) = run.analysis {
                analysis.shutdown();
            }
        }
    }

    /// Start every enabled engine for the active tab/position. Called from
    /// `analyse` after cancelling previous searches and bumping the generation.
    pub(crate) fn analysis_start_enabled(&mut self, cx: &mut Context<Self>) {
        if self.page != Page::Board {
            return;
        }
        let (fen, enabled, threat, play, new_tab) = {
            let doc = self.documents[self.game].read(cx);
            (
                doc.tree.fen(),
                doc.analysis_enabled,
                doc.threat,
                doc.is_play(),
                doc.new_tab,
            )
        };
        if play || new_tab || !enabled {
            return;
        }
        let (game_over, check, invalid) = position_status(&fen);
        if game_over || invalid.is_some() {
            return;
        }
        let effective_threat = threat && !check;
        let searching_fen = if effective_threat {
            swap_turn_fen(&fen)
        } else {
            fen
        };
        let loaded_local: Vec<(usize, EngineProfile)> = self
            .engines
            .iter()
            .cloned()
            .enumerate()
            .filter(|(_, engine)| engine.loaded && engine.is_local())
            .collect();
        let mut launches = Vec::new();
        for (index, engine) in loaded_local {
            let settings = self.effective_tab_settings(&engine, cx);
            if settings.enabled {
                launches.push((index, engine, settings));
            }
        }
        let mut remote_launches = Vec::new();
        for engine in self
            .engines
            .iter()
            .filter(|engine| engine.loaded && engine.is_remote())
            .cloned()
        {
            let settings = self.effective_tab_settings(&engine, cx);
            if settings.enabled {
                remote_launches.push((engine, settings));
            }
        }
        if !self.engines.iter().any(|engine| engine.kind == "lichess") {
            let cloud = cloud_engine();
            let settings = self.effective_tab_settings(&cloud, cx);
            if settings.enabled {
                remote_launches.push((cloud, settings));
            }
        }
        if launches.is_empty() && remote_launches.is_empty() {
            return;
        }
        let request = (self.game, self.generation);
        let target = self.documents[self.game].clone();
        let executor = cx.background_executor().clone();
        for (_index, engine, settings) in launches {
            let key = crate::review::engine_key(&engine);
            let path = engine.path.clone();
            let options = settings.uci_options();
            let lines = settings.multi_pv();
            let go = settings.go.clone();
            let service_go = settings.service_go();
            let search_fen = searching_fen.clone();
            let log_fen = searching_fen.clone();
            let log_go = service_go.to_uci_string();
            let run_key = key.clone();
            let log_engine = path.clone();
            let log_target = target.clone();
            self.analysis_panel.runs.push(EngineRun {
                key: key.clone(),
                lines: Vec::new(),
                progress: 0.0,
                error: None,
                empty_message: None,
                status: EngineRunStatus::Idle,
                analysis: None,
                started: None,
                go: go.clone(),
            });
            let timer = executor.clone();
            let task = cx.spawn(async move |this, cx| {
                timer.timer(Duration::from_millis(100)).await;
                let started = this.update(cx, |view, cx| {
                    if request != (view.game, view.generation) {
                        return None;
                    }
                    let still_enabled = view
                        .find_engine_index(&run_key)
                        .map(|index| {
                            let engine = view.engines[index].clone();
                            view.effective_tab_settings(&engine, cx).enabled
                        })
                        .unwrap_or(false);
                    if !still_enabled || view.page != Page::Board {
                        return None;
                    }
                    let analysis = Analysis::launch_with_go(
                        path.clone(),
                        search_fen.clone(),
                        lines,
                        options.clone(),
                        service_go.clone(),
                    );
                    view.record_engine_log(
                        log_target.clone(),
                        Some(log_engine.clone()),
                        LogKind::Gui,
                        &format!("position fen {log_fen}"),
                    );
                    view.record_engine_log(
                        log_target.clone(),
                        Some(log_engine.clone()),
                        LogKind::Gui,
                        &log_go,
                    );
                    let run = view
                        .analysis_panel
                        .runs
                        .iter_mut()
                        .find(|run| run.key == run_key)?;
                    run.analysis = Some(analysis);
                    run.status = EngineRunStatus::Running;
                    run.started = Some(Instant::now());
                    cx.notify();
                    Some(run_key.clone())
                });
                let Ok(Some(run_key)) = started else {
                    return;
                };
                loop {
                    let active = this.update(cx, |view, cx| {
                        if request != (view.game, view.generation) {
                            return false;
                        }
                        let started = Instant::now();
                        let event = {
                            let Some(run) = view
                                .analysis_panel
                                .runs
                                .iter_mut()
                                .find(|run| run.key == run_key)
                            else {
                                return false;
                            };
                            let Some(analysis) = run.analysis.as_mut() else {
                                return false;
                            };
                            analysis.next_event()
                        };
                        let applied = event.is_some();
                        let target = view.documents[view.game].clone();
                        let active = match event {
                            None => true,
                            Some(AnalysisEvent::Evaluation { lines, raw }) => {
                                for line in raw {
                                    view.record_engine_log(
                                        target.clone(),
                                        Some(path.clone()),
                                        LogKind::Engine,
                                        &line,
                                    );
                                }
                                let is_primary = view
                                    .analysis_panel
                                    .runs
                                    .first()
                                    .is_some_and(|run| run.key == run_key);
                                let now = Instant::now();
                                let mut primary_text = None;
                                if let Some(run) = view
                                    .analysis_panel
                                    .runs
                                    .iter_mut()
                                    .find(|run| run.key == run_key)
                                {
                                    if !lines.is_empty() {
                                        run.lines = lines;
                                    }
                                    run.progress = engine_progress(run, now);
                                    if is_primary && let Some(first) = run.lines.first() {
                                        primary_text = Some(first.format());
                                    }
                                }
                                if let Some(text) = primary_text {
                                    view.publish(request, text, cx);
                                }
                                perf::note_notify();
                                cx.notify();
                                true
                            }
                            Some(AnalysisEvent::BestMove(mv)) => {
                                view.record_engine_log(
                                    target.clone(),
                                    Some(path.clone()),
                                    LogKind::Engine,
                                    &format!("bestmove {mv}"),
                                );
                                if let Some(run) = view
                                    .analysis_panel
                                    .runs
                                    .iter_mut()
                                    .find(|run| run.key == run_key)
                                {
                                    run.status = EngineRunStatus::Finished;
                                    run.progress = 100.0;
                                    run.analysis = None;
                                }
                                perf::note_notify();
                                cx.notify();
                                false
                            }
                            Some(AnalysisEvent::Error(message)) => {
                                view.record_engine_log(
                                    target.clone(),
                                    Some(path.clone()),
                                    LogKind::Engine,
                                    &message,
                                );
                                if let Some(run) = view
                                    .analysis_panel
                                    .runs
                                    .iter_mut()
                                    .find(|run| run.key == run_key)
                                {
                                    run.error = Some(message);
                                    run.status = EngineRunStatus::Finished;
                                    run.analysis = None;
                                }
                                perf::note_notify();
                                cx.notify();
                                false
                            }
                        };
                        perf::note_engine_update(started.elapsed(), applied);
                        active
                    });
                    if !matches!(active, Ok(true)) {
                        break;
                    }
                    timer.timer(Duration::from_millis(50)).await;
                }
            });
            self.analysis_panel.tasks.push(task);
        }
        for (engine, settings) in remote_launches {
            self.start_cloud_eval(
                engine,
                searching_fen.clone(),
                settings.multi_pv(),
                request,
                cx,
            );
        }
    }

    fn cloud_http(&self) -> Arc<dyn ec_accounts::HttpClient> {
        cloud_mock_http().unwrap_or_else(|| self.fide_http.clone())
    }

    fn apply_cloud_outcome(&mut self, key: &str, outcome: CloudOutcome, cx: &mut Context<Self>) {
        if let Some(run) = self
            .analysis_panel
            .runs
            .iter_mut()
            .find(|run| run.key == key)
        {
            match outcome {
                CloudOutcome::Lines(lines) => {
                    run.lines = lines;
                    run.error = None;
                    run.empty_message = None;
                    run.status = EngineRunStatus::Finished;
                    run.progress = 100.0;
                }
                CloudOutcome::NotFound => {
                    run.lines.clear();
                    run.error = None;
                    run.empty_message = Some(t("Not in cloud database").to_string());
                    run.status = EngineRunStatus::Finished;
                    run.progress = 100.0;
                }
            }
        }
        cx.notify();
    }

    fn start_cloud_eval(
        &mut self,
        engine: EngineProfile,
        fen: String,
        lines: u16,
        request: (usize, u64),
        cx: &mut Context<Self>,
    ) {
        let key = crate::review::engine_key(&engine);
        if let Some(cancel) = self.analysis_panel.cloud.cancels.remove(&key) {
            cancel.cancel();
        }
        let go = engine.go.clone().unwrap_or(GoMode::Infinite);
        self.analysis_panel.runs.push(EngineRun {
            key: key.clone(),
            lines: Vec::new(),
            progress: 0.0,
            error: None,
            empty_message: None,
            status: EngineRunStatus::Running,
            analysis: None,
            started: Some(Instant::now()),
            go,
        });
        let cache_key = (format!("{}:{}", engine.kind, fen), lines);
        if let Some(outcome) = self.analysis_panel.cloud.cache.get(&cache_key).cloned() {
            self.apply_cloud_outcome(&key, outcome, cx);
            return;
        }
        if !self.preferences.network_enabled {
            if let Some(run) = self
                .analysis_panel
                .runs
                .iter_mut()
                .find(|run| run.key == key)
            {
                run.error = Some(t("Network access is disabled in Settings.").to_string());
                run.status = EngineRunStatus::Finished;
            }
            cx.notify();
            return;
        }
        let http = self.cloud_http();
        let agent = ec_accounts::api_user_agent(Some(env!("CARGO_PKG_VERSION")));
        let executor = cx.background_executor().clone();
        let cancel = CancelToken::new();
        self.analysis_panel
            .cloud
            .cancels
            .insert(key.clone(), cancel.clone());
        let task = cx.spawn(async move |this, cx| {
            enum RemoteFetch {
                Lines(Vec<AnalysisLine>),
                NotFound,
            }
            executor
                .timer(Duration::from_millis(CLOUD_DEBOUNCE_MS))
                .await;
            let prepared = this.update(cx, |view, cx| {
                if request != (view.game, view.generation) || !view.preferences.network_enabled {
                    return false;
                }
                let Some(current) = view.analysis_engine(&key) else {
                    return false;
                };
                view.effective_tab_settings(&current, cx).enabled
            });
            if !matches!(prepared, Ok(true)) {
                return;
            }
            let result: Result<RemoteFetch, ec_accounts::AccountsError> =
                if engine.kind == "chessdb" {
                    ec_accounts::get_chessdb_best_moves(http.as_ref(), &agent, &fen, lines, &cancel)
                        .await
                        .map(|moves| {
                            let converted = chessdb_lines(&moves);
                            if converted.is_empty() {
                                RemoteFetch::NotFound
                            } else {
                                RemoteFetch::Lines(converted)
                            }
                        })
                } else {
                    ec_accounts::get_cloud_evaluation(
                        http.as_ref(),
                        &agent,
                        &fen,
                        lines as u32,
                        &cancel,
                    )
                    .await
                    .map(|evaluation| {
                        let converted = cloud_evaluation_lines(&fen, &evaluation);
                        if converted.is_empty() {
                            RemoteFetch::NotFound
                        } else {
                            RemoteFetch::Lines(converted)
                        }
                    })
                };
            this.update(cx, |view, cx| {
                if request != (view.game, view.generation) {
                    return;
                }
                view.analysis_panel.cloud.cancels.remove(&key);
                if !view.preferences.network_enabled {
                    if let Some(run) = view
                        .analysis_panel
                        .runs
                        .iter_mut()
                        .find(|run| run.key == key)
                    {
                        run.error = Some(t("Network access is disabled in Settings.").to_string());
                        run.status = EngineRunStatus::Finished;
                    }
                    cx.notify();
                    return;
                }
                let outcome = match result {
                    Ok(RemoteFetch::Lines(lines)) => CloudOutcome::Lines(lines),
                    Ok(RemoteFetch::NotFound) => CloudOutcome::NotFound,
                    Err(ec_accounts::AccountsError::Cancelled) => return,
                    Err(ec_accounts::AccountsError::Http(ec_accounts::HttpError::Status {
                        status: 404,
                        ..
                    })) => CloudOutcome::NotFound,
                    Err(error) => {
                        if let Some(run) = view
                            .analysis_panel
                            .runs
                            .iter_mut()
                            .find(|run| run.key == key)
                        {
                            run.error = Some(error.to_string());
                            run.status = EngineRunStatus::Finished;
                        }
                        cx.notify();
                        return;
                    }
                };
                if view.analysis_panel.cloud.cache.len() >= CLOUD_CACHE_LIMIT
                    && let Some(oldest) = view.analysis_panel.cloud.cache.keys().next().cloned()
                {
                    view.analysis_panel.cloud.cache.remove(&oldest);
                }
                view.analysis_panel
                    .cloud
                    .cache
                    .insert(cache_key.clone(), outcome.clone());
                view.apply_cloud_outcome(&key, outcome, cx);
            })
            .ok();
        });
        self.analysis_panel.tasks.push(task);
    }

    /// Ordered evaluation arrows for the active board (React
    /// `bestMovesFamily` + `buildEvalArrows`).
    pub(crate) fn analysis_arrows(&self) -> Vec<EvalArrow> {
        let loaded = self.loaded_analysis_engines();
        let mut arrows: BTreeMap<usize, Vec<EvalLine>> = BTreeMap::new();
        for (index, engine) in &loaded {
            let key = crate::review::engine_key(engine);
            let Some(run) = self.analysis_panel.runs.iter().find(|run| run.key == key) else {
                continue;
            };
            let Some(best) = run.lines.first() else {
                continue;
            };
            let lines: Vec<EvalLine> = run
                .lines
                .iter()
                .filter(|line| best.win_chance - line.win_chance < 10.0)
                .map(|line| EvalLine {
                    pv: line.pv_uci.clone(),
                    win_chance: line.win_chance,
                })
                .collect();
            if !lines.is_empty() {
                arrows.insert(*index, lines);
            }
        }
        build_eval_arrows(&arrows, self.preferences.show_consecutive_arrows)
    }

    /// Score of the first loaded engine with lines, for the eval bar.
    pub(crate) fn primary_analysis_score(&self) -> Option<ec_domain::ScoreValue> {
        for (_, engine) in self.loaded_analysis_engines() {
            let key = crate::review::engine_key(&engine);
            if let Some(run) = self.analysis_panel.runs.iter().find(|run| run.key == key)
                && let Some(line) = run.lines.first()
            {
                return Some(line.score.to_domain());
            }
        }
        None
    }

    // --- user actions ------------------------------------------------------

    fn update_analysis_settings(
        &mut self,
        key: &str,
        cx: &mut Context<Self>,
        change: impl FnOnce(&mut TabEngineSettings, &EngineProfile),
    ) {
        let Some(engine) = self.analysis_engine(key) else {
            return;
        };
        let index = self.find_engine_index(key);
        let doc = self.documents[self.game].clone();
        let stored = doc
            .read(cx)
            .analysis_engines
            .get(key)
            .cloned()
            .unwrap_or_else(|| TabEngineSettings::for_engine(&engine));
        let mut settings = if key == CLOUD_ENGINE_KEY {
            stored
        } else {
            stored.effective(&engine)
        };
        change(&mut settings, &engine);
        let synced = settings.synced;
        let enabled = settings.enabled;
        let profile_settings = settings.settings.clone();
        let profile_go = settings.go.clone();
        doc.update(cx, |doc, _| {
            doc.analysis_engines.insert(key.to_string(), settings);
        });
        if synced && let Some(index) = index {
            let profile = &mut self.engines[index];
            profile.settings = profile_settings;
            profile.go = Some(profile_go);
            self.persist_engines();
        }
        if enabled {
            self.analyse(cx);
        }
        cx.notify();
    }

    pub(crate) fn analysis_toggle_engine(&mut self, key: String, cx: &mut Context<Self>) {
        let Some(engine) = self.analysis_engine(&key) else {
            return;
        };
        let is_remote = engine.is_remote();
        let doc = self.documents[self.game].clone();
        let mut settings = doc
            .read(cx)
            .analysis_engines
            .get(&key)
            .cloned()
            .unwrap_or_else(|| TabEngineSettings::for_engine(&engine))
            .effective(&engine);
        settings.enabled = !settings.enabled;
        let enabled = settings.enabled;
        doc.update(cx, |doc, _| {
            doc.analysis_engines.insert(key.clone(), settings);
            if enabled && !is_remote {
                doc.engine = Some(engine.path.clone());
            }
        });
        self.analyse(cx);
        cx.notify();
    }

    pub(crate) fn analysis_toggle_all(&mut self, cx: &mut Context<Self>) {
        let loaded: Vec<(usize, EngineProfile)> = self.loaded_analysis_engines();
        let all_enabled = loaded
            .iter()
            .all(|(_, engine)| self.effective_tab_settings(engine, cx).enabled);
        let target = !all_enabled;
        let doc = self.documents[self.game].clone();
        let mut updates = Vec::new();
        for (_, engine) in &loaded {
            let key = crate::review::engine_key(engine);
            let mut settings = doc
                .read(cx)
                .analysis_engines
                .get(&key)
                .cloned()
                .unwrap_or_else(|| TabEngineSettings::for_engine(engine))
                .effective(engine);
            settings.enabled = target;
            updates.push((key, settings));
        }
        doc.update(cx, |doc, _| {
            for (key, settings) in updates {
                doc.analysis_engines.insert(key, settings);
            }
            if target
                && let Some(local) = loaded
                    .iter()
                    .map(|(_, engine)| engine)
                    .find(|engine| engine.is_local())
            {
                doc.engine = Some(local.path.clone());
            }
        });
        self.analyse(cx);
        cx.notify();
    }

    pub(crate) fn analysis_set_engine_loaded(
        &mut self,
        key: String,
        loaded: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(index) = self.find_engine_index(&key) else {
            return;
        };
        self.engines[index].loaded = loaded;
        self.persist_engines();
        self.analyse(cx);
        cx.notify();
    }

    pub(crate) fn analysis_toggle_threat(&mut self, cx: &mut Context<Self>) {
        let doc = self.documents[self.game].clone();
        doc.update(cx, |doc, _| doc.threat = !doc.threat);
        self.analyse(cx);
        cx.notify();
    }

    pub(crate) fn analysis_toggle_settings(&mut self, key: String, cx: &mut Context<Self>) {
        if !self.analysis_panel.settings_open.remove(&key) {
            self.analysis_panel.settings_open.insert(key);
        }
        cx.notify();
    }

    pub(crate) fn analysis_toggle_selection(&mut self, cx: &mut Context<Self>) {
        self.analysis_panel.selection_open = !self.analysis_panel.selection_open;
        cx.notify();
    }

    pub(crate) fn analysis_toggle_more_annotations(&mut self, cx: &mut Context<Self>) {
        self.analysis_panel.show_more_annotations = !self.analysis_panel.show_more_annotations;
        cx.notify();
    }

    pub(crate) fn analysis_toggle_expand_line(
        &mut self,
        key: String,
        multipv: u16,
        cx: &mut Context<Self>,
    ) {
        let entry = (key, multipv);
        if !self.analysis_panel.expanded_lines.remove(&entry) {
            self.analysis_panel.expanded_lines.insert(entry);
        }
        cx.notify();
    }

    pub(crate) fn analysis_toggle_wdl(&mut self, key: String, cx: &mut Context<Self>) {
        if !self.analysis_panel.wdl_display.remove(&key) {
            self.analysis_panel.wdl_display.insert(key);
        }
        cx.notify();
    }

    pub(crate) fn analysis_toggle_detached(&mut self, key: String, cx: &mut Context<Self>) {
        if self.preferences.detached_engine == key {
            self.preferences.detached_engine.clear();
        } else {
            self.preferences.detached_engine = key;
        }
        self.persist(cx);
        cx.notify();
    }

    pub(crate) fn analysis_clear_detached(&mut self, cx: &mut Context<Self>) {
        self.preferences.detached_engine.clear();
        self.persist(cx);
        cx.notify();
    }

    /// Pinned engine strip shown above the notation panel (React
    /// `DetachedEval`). Renders only while the pinned engine exists and is
    /// loaded.
    pub(crate) fn detached_engine_bar(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let key = self.preferences.detached_engine.clone();
        if key.is_empty() {
            return None;
        }
        let engine = self.analysis_engine(&key)?;
        if !engine.loaded {
            return None;
        }
        let settings = self.effective_tab_settings(&engine, cx);
        let enabled = settings.enabled;
        let (fen, doc_threat) = {
            let tree = self.tree(cx);
            (tree.fen(), self.documents[self.game].read(cx).threat)
        };
        let (game_over, check, _invalid_fen) = position_status(&fen);
        let effective_threat = doc_threat && !check;
        let search_fen = if effective_threat {
            swap_turn_fen(&fen)
        } else {
            fen
        };
        let line = self
            .analysis_panel
            .runs
            .iter()
            .find(|run| run.key == key)
            .and_then(|run| run.lines.first())
            .cloned();
        let notation = self.preferences.notation.clone();
        let line_text = line.as_ref().map(|line| {
            format_pv_moves_prefix(&search_fen, &line.pv_uci, &line.pv_san, &notation, 8).join(" ")
        });
        let toggle_icon = if enabled {
            "player-pause"
        } else {
            "player-play"
        };
        let toggle_label = if enabled {
            t("Pause engine")
        } else {
            t("Start engine")
        };
        let toggle_key = key.clone();
        let toggle = activate_with_key(
            div()
                .id("detached-eval-toggle")
                .debug_selector(|| "detached-eval-toggle".into())
                .role(gpui::Role::Button)
                .aria_label(toggle_label)
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .flex_none()
                .size(px(24.))
                .rounded(px(theme::RADIUS_XS))
                .cursor_pointer()
                .when(enabled, |d| d.bg(theme::primary()))
                .hover(|s| s.bg(theme::surface_hover()))
                .tooltip(tooltip_owned(toggle_label.to_string()))
                .child(icon(
                    toggle_icon,
                    14.,
                    if enabled {
                        theme::text_bright()
                    } else {
                        theme::primary()
                    },
                )),
            cx,
            {
                let key = toggle_key.clone();
                move |view, _, cx| view.analysis_toggle_engine(key.clone(), cx)
            },
        )
        .on_click(
            cx.listener(move |view, _, _, cx| view.analysis_toggle_engine(toggle_key.clone(), cx)),
        );
        let mut left = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .min_w_0()
            .flex_1()
            .child(toggle)
            .child(
                div()
                    .flex_none()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .font_weight(theme::WEIGHT_BOLD)
                    .text_color(theme::text_bright())
                    .child(engine_label(&engine)),
            );
        if let Some(line) = &line {
            left = left
                .child(score_bubble(
                    line.score,
                    None,
                    false,
                    false,
                    "detached-eval-score".to_string(),
                ))
                .child(
                    div()
                        .debug_selector(|| "detached-eval-line".into())
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .symbol_fallback()
                        .child(line_text.unwrap_or_default()),
                );
        } else {
            let placeholder = if game_over { t("Game over") } else { "—" };
            left = left.child(
                div()
                    .debug_selector(|| "detached-eval-line".into())
                    .flex_1()
                    .min_w_0()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(placeholder),
            );
        }
        let unpin = activate_with_key(
            icon_button("detached-eval-unpin", "pin-off", "Unpin engine", false, 24.)
                .debug_selector(|| "detached-eval-unpin".into()),
            cx,
            |view, _, cx| view.analysis_clear_detached(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.analysis_clear_detached(cx)));
        Some(
            div()
                .id("detached-eval")
                .debug_selector(|| "detached-eval".into())
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .w_full()
                .flex_none()
                .px(px(12.))
                .py(px(6.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .child(left)
                .child(unpin),
        )
    }

    pub(crate) fn analysis_hover_pv(
        &mut self,
        token: String,
        fen: String,
        pv_uci: Vec<String>,
        move_index: usize,
        cx: &mut Context<Self>,
    ) {
        if !self.preferences.preview_board_on_hover {
            return;
        }
        let Some(preview) = pv_preview_position(&fen, &pv_uci, move_index) else {
            return;
        };
        self.analysis_panel.preview = Some(PreviewBoard {
            token,
            fen: preview.fen,
            last_move: preview.last_move,
            check: preview.check,
        });
        cx.notify();
    }

    pub(crate) fn analysis_clear_preview(&mut self, token: &str, cx: &mut Context<Self>) {
        if self
            .analysis_panel
            .preview
            .as_ref()
            .is_some_and(|preview| preview.token == token)
        {
            self.analysis_panel.preview = None;
            cx.notify();
        }
    }

    pub(crate) fn analysis_set_go(&mut self, key: String, go: GoMode, cx: &mut Context<Self>) {
        self.update_analysis_settings(&key, cx, |settings, _engine| {
            settings.go = go;
        });
    }

    pub(crate) fn analysis_step_go(&mut self, key: String, delta: i64, cx: &mut Context<Self>) {
        self.update_analysis_settings(&key, cx, |settings, _engine| {
            settings.go = step_go_value(&settings.go, delta);
        });
    }

    pub(crate) fn analysis_set_multi_pv(
        &mut self,
        key: String,
        lines: u16,
        cx: &mut Context<Self>,
    ) {
        let lines = lines.clamp(1, 5);
        self.update_analysis_settings(&key, cx, move |settings, _engine| {
            settings.set_setting("MultiPV", serde_json::Value::from(lines));
        });
    }

    pub(crate) fn analysis_set_setting_i64(
        &mut self,
        key: String,
        name: &'static str,
        value: i64,
        cx: &mut Context<Self>,
    ) {
        let value = if name == "Hash" {
            value.clamp(1, crate::system::max_hash_mb(crate::system::memory_size()))
        } else {
            value
        };
        self.update_analysis_settings(&key, cx, move |settings, _engine| {
            settings.set_setting(name, serde_json::Value::from(value));
        });
    }

    pub(crate) fn analysis_toggle_synced(
        &mut self,
        key: String,
        synced: bool,
        cx: &mut Context<Self>,
    ) {
        self.update_analysis_settings(&key, cx, move |settings, engine| {
            if synced {
                settings.synced = true;
                settings.go = engine.go.clone().unwrap_or(GoMode::Infinite);
                settings.settings = engine.settings.clone();
            } else {
                settings.synced = false;
            }
        });
    }

    pub(crate) fn analysis_kill_engine(&mut self, key: String, cx: &mut Context<Self>) {
        self.update_analysis_settings(&key, cx, |settings, _engine| {
            settings.enabled = false;
        });
        self.analyse(cx);
        cx.notify();
    }

    pub(crate) fn analysis_open_engine_settings(&mut self, key: String, cx: &mut Context<Self>) {
        if let Some(index) = self.find_engine_index(&key) {
            let id = self.engines[index].id.clone();
            self.engine_select(id, cx);
        }
        self.navigate_sidebar(Page::Engines, cx);
    }

    pub(crate) fn analysis_play_pv(
        &mut self,
        pv: Vec<String>,
        up_to: usize,
        cx: &mut Context<Self>,
    ) {
        let (play, threat, fen) = {
            let doc = self.documents[self.game].read(cx);
            (doc.is_play(), doc.threat, doc.tree.fen())
        };
        let (_, in_check, _) = position_status(&fen);
        let effective_threat = threat && !in_check;
        if play || effective_threat || up_to >= pv.len() {
            return;
        }
        if !self.remember_note(cx) {
            return;
        }
        self.analysis_panel.preview = None;
        let mut last_san = String::new();
        self.documents[self.game].update(cx, |doc, _| {
            let _ = doc.edit(|tree| {
                for mv in pv.iter().take(up_to + 1) {
                    if tree.play(mv).is_err() {
                        break;
                    }
                    last_san = tree.nodes()[tree.current()].san.clone();
                }
                Ok(())
            });
        });
        if !last_san.is_empty() {
            let (capture, check) = crate::sound::san_cue(&last_san);
            self.sound.play(capture, check);
        }
        self.refresh(true, cx);
    }
}

// --- rendering -------------------------------------------------------------

fn score_bubble(
    score: AnalysisScore,
    wdl: Option<[u16; 3]>,
    show_wdl: bool,
    size_md: bool,
    debug: String,
) -> Stateful<Div> {
    let scale = theme::font_size_pct() as f32 / 100.0;
    let width = if size_md { 64.0 * scale } else { 56.0 * scale };
    let height = if size_md { 30.0 * scale } else { 26.0 * scale };
    let font = if size_md {
        theme::FONT_MD
    } else {
        theme::FONT_XS
    };
    let id = SharedString::from(format!("score-bubble-{debug}"));
    if show_wdl && let Some([w, d, l]) = wdl {
        let total = (w as f32 + d as f32 + l as f32).max(1.0);
        let section = |value: u16, bg: Rgba, fg: Rgba| {
            let fraction = value as f32 / total;
            let label = if value > 200 {
                format!("{}", value / 10)
            } else {
                String::new()
            };
            div()
                .h_full()
                .w(relative(fraction))
                .flex()
                .items_center()
                .justify_center()
                .overflow_hidden()
                .bg(bg)
                .text_size(px(theme::scaled_font(10.)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(fg)
                .child(label)
        };
        return div()
            .id(id)
            .debug_selector(move || debug.clone())
            .flex()
            .items_center()
            .flex_none()
            .w(px(width))
            .h(px(height))
            .rounded(px(theme::RADIUS_SM))
            .overflow_hidden()
            .border_1()
            .border_color(theme::border())
            .cursor_pointer()
            .child(section(w, rgb(theme::DARK_0), rgb(theme::DARK_9)))
            .child(section(d, rgb(theme::DARK_2), rgb(theme::DARK_9)))
            .child(section(l, rgb(theme::DARK_9), theme::text_bright()));
    }
    let positive = match score {
        AnalysisScore::Cp(cp) => cp >= 0,
        AnalysisScore::Mate(mate) => mate >= 0,
    };
    let (bg, fg) = if positive {
        (rgb(theme::DARK_0), rgb(theme::DARK_9))
    } else {
        (rgb(theme::DARK_9), theme::text_bright())
    };
    div()
        .id(id)
        .debug_selector(move || debug.clone())
        .flex()
        .items_center()
        .justify_center()
        .flex_none()
        .w(px(width))
        .h(px(height))
        .rounded(px(theme::RADIUS_SM))
        .bg(bg)
        .font_family("monospace")
        .font_weight(theme::WEIGHT_BOLD)
        .text_size(px(theme::scaled_font(font)))
        .text_color(fg)
        .child(report::format_score(score.to_domain(), 2))
}

fn progress_bar_colored(fraction: f32, color: Rgba, striped: bool) -> Div {
    let fraction = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        0.0
    };
    div()
        .w_full()
        .h(px(6.))
        .flex_none()
        .rounded_full()
        .bg(theme::switch_off())
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(relative(fraction))
                .rounded_full()
                .bg(if striped { color.opacity(0.45) } else { color }),
        )
}

fn chip_button(id: String, label: String, selected: bool, color: Rgba) -> Stateful<Div> {
    let debug = id.clone();
    div()
        .id(SharedString::from(id))
        .debug_selector(move || debug.clone())
        .role(gpui::Role::Button)
        .aria_label(label.clone())
        .aria_selected(selected)
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .h(px(26.))
        .min_w(px(28.))
        .px(px(8.))
        .rounded(px(theme::RADIUS_XS))
        .cursor_pointer()
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .font_weight(theme::WEIGHT_MEDIUM)
        .text_color(if selected {
            theme::text_bright()
        } else {
            theme::text()
        })
        .when(selected, |d| d.bg(color))
        .when(!selected, |d| {
            d.bg(theme::surface_deep())
                .hover(|s| s.bg(theme::surface_hover()))
        })
        .child(label)
}

fn labeled_row(label: String, control: impl IntoElement) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(8.))
        .min_w_0()
        .w_full()
        .child(
            div()
                .w(px(118.))
                .flex_none()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::text())
                .child(label),
        )
        .child(div().flex_1().min_w_0().child(control))
}

fn section_message(message: String) -> Div {
    div()
        .flex()
        .items_center()
        .justify_center()
        .w_full()
        .py(px(14.))
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .text_color(theme::dimmed())
        .child(message)
}

impl Workspace {
    pub(crate) fn analysis_engines_panel(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let (fen, half_moves, doc_threat) = {
            let tree = self.tree(cx);
            (
                tree.fen(),
                half_moves(tree),
                self.documents[self.game].read(cx).threat,
            )
        };
        let (game_over, check, invalid_fen) = position_status(&fen);
        let effective_threat = doc_threat && !check;
        let loaded: Vec<(usize, EngineProfile)> = self.loaded_analysis_engines();
        let mut panel = div()
            .id("analysis-engines-panel")
            .debug_selector(|| "analysis-engines-panel".into())
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .overflow_y_scroll()
            .p(px(theme::SPACE_SM));
        if crate::pages::tablebase::piece_count(&fen) <= 7 {
            panel = panel.child(self.tablebase_section(&fen, cx));
        }
        if loaded.len() > 1 {
            panel = panel.child(self.analysis_summary_strip(&loaded, cx));
        }
        if loaded.is_empty() {
            panel = panel.child(section_message(t("No engines saved").to_string()));
        }
        for (index, engine) in &loaded {
            panel = panel.child(self.engine_card(
                *index,
                engine,
                &fen,
                half_moves,
                effective_threat,
                game_over,
                invalid_fen.clone(),
                cx,
            ));
        }
        panel = panel.child(self.analysis_bottom_actions(cx));
        panel
    }

    fn analysis_summary_strip(
        &self,
        loaded: &[(usize, EngineProfile)],
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let all_enabled = loaded
            .iter()
            .all(|(_, engine)| self.effective_tab_settings(engine, cx).enabled);
        let toggle_icon = if all_enabled {
            "player-pause"
        } else {
            "chevrons-right"
        };
        let toggle = activate_with_key(
            div()
                .id("analysis-toggle-all")
                .debug_selector(|| "analysis-toggle-all".into())
                .role(gpui::Role::Button)
                .aria_label(t("Toggle all engines"))
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .size(px(30.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .cursor_pointer()
                .hover(|s| s.bg(theme::surface_hover()))
                .child(icon(toggle_icon, 18., theme::text())),
            cx,
            |view, _, cx| view.analysis_toggle_all(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.analysis_toggle_all(cx)));
        let shorten = loaded.len() > 3;
        let mut summaries = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .flex_1()
            .min_w_0()
            .flex_wrap();
        for (index, engine) in loaded {
            let name = engine_label(engine);
            let display = if (shorten && name.len() > 3) || name.len() > 10 {
                format!("{}.", initials(&name))
            } else {
                name.clone()
            };
            let key = crate::review::engine_key(engine);
            let score = self
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == key)
                .and_then(|run| run.lines.first())
                .map(|line| line.score);
            let color = crate::pages::eval_arrows::engine_color(*index);
            let mut summary = div()
                .id(("analysis-summary", *index))
                .debug_selector({
                    let index = *index;
                    move || format!("analysis-summary-{index}")
                })
                .flex()
                .items_center()
                .justify_center()
                .gap(px(6.))
                .px(px(8.))
                .py(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(color)
                        .truncate()
                        .child(display),
                );
            summary = match score {
                Some(score) => summary.child(score_bubble(
                    score,
                    None,
                    false,
                    false,
                    format!("analysis-summary-score-{index}"),
                )),
                None => summary.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::dimmed())
                        .child("???"),
                ),
            };
            summaries = summaries.child(summary);
        }
        div()
            .id("analysis-summary-strip")
            .debug_selector(|| "analysis-summary-strip".into())
            .flex()
            .items_center()
            .gap(px(8.))
            .p(px(8.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .min_w_0()
            .w_full()
            .flex_none()
            .child(toggle)
            .child(summaries)
    }

    #[allow(clippy::too_many_arguments)]
    fn engine_card(
        &self,
        index: usize,
        engine: &EngineProfile,
        fen: &str,
        half_moves: usize,
        effective_threat: bool,
        game_over: bool,
        invalid_fen: Option<String>,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let key = crate::review::engine_key(engine);
        let settings = self.effective_tab_settings(engine, cx);
        let color = crate::pages::eval_arrows::engine_color(index);
        let run = self.analysis_panel.runs.iter().find(|run| run.key == key);
        let best = run.and_then(|run| run.lines.first());
        let progress = if game_over {
            0.0
        } else {
            run.map(|run| run.progress).unwrap_or(0.0)
        };
        let run_error = run.and_then(|run| run.error.clone());
        let has_lines = run.is_some_and(|run| !run.lines.is_empty());

        let toggle_icon = if settings.enabled {
            "player-pause"
        } else {
            "player-play"
        };
        let toggle = activate_with_key(
            div()
                .id(("analysis-toggle", index))
                .debug_selector(move || format!("analysis-toggle-{index}"))
                .role(gpui::Role::Button)
                .aria_label(if settings.enabled {
                    t("Pause engine")
                } else {
                    t("Start engine")
                })
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .flex_none()
                .size(px(30.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(if settings.enabled {
                    color
                } else {
                    theme::border()
                })
                .bg(if settings.enabled {
                    color
                } else {
                    theme::surface()
                })
                .cursor_pointer()
                .hover(|s| s.bg(theme::surface_hover()))
                .tooltip(tooltip_owned(if settings.enabled {
                    t("Pause engine").to_string()
                } else {
                    t("Start engine").to_string()
                }))
                .child(icon(
                    toggle_icon,
                    18.,
                    if settings.enabled {
                        theme::text_bright()
                    } else {
                        color
                    },
                )),
            cx,
            {
                let key = key.clone();
                move |view, _, cx| view.analysis_toggle_engine(key.clone(), cx)
            },
        )
        .on_click(cx.listener({
            let key = key.clone();
            move |view, _, _, cx| view.analysis_toggle_engine(key.clone(), cx)
        }));

        let mut header_left = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .min_w_0()
            .flex_1()
            .child(toggle)
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                    .font_weight(theme::WEIGHT_BOLD)
                    .text_color(theme::text_bright())
                    .truncate()
                    .child(engine_label(engine)),
            );
        if settings.enabled
            && !game_over
            && run_error.is_none()
            && run.is_none_or(|run| {
                run.status != EngineRunStatus::Finished && run.empty_message.is_none()
            })
        {
            if !has_lines {
                header_left = header_left.child(
                    div()
                        .px(px(5.))
                        .py(px(1.))
                        .rounded(px(theme::RADIUS_XS))
                        .bg(theme::surface_deep())
                        .font_family("monospace")
                        .text_size(px(theme::scaled_font(10.)))
                        .text_color(theme::text())
                        .child(t("Loading...")),
                );
            } else if progress < 100.0
                && let Some(best) = best
            {
                header_left = header_left.child(
                    div()
                        .id(SharedString::from(format!("analysis-nps-{index}")))
                        .px(px(5.))
                        .py(px(1.))
                        .rounded(px(theme::RADIUS_XS))
                        .bg(theme::surface_deep())
                        .font_family("monospace")
                        .text_size(px(theme::scaled_font(10.)))
                        .text_color(theme::text())
                        .tooltip(tooltip_owned(
                            t("How fast the engine is running").to_string(),
                        ))
                        .child(format!("{}n/s", format_nodes(u64::from(best.nps), 1))),
                );
            }
        }
        let stats = if !game_over && let Some(best) = best {
            let mut stats = div().flex().items_center().gap(px(12.)).flex_none();
            for (label, value) in [
                (t("Eval"), report::format_score(best.score.to_domain(), 1)),
                ("Depth", best.depth.to_string()),
                ("Nodes", format_nodes(best.nodes, 2)),
            ] {
                stats = stats.child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(10.)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::dimmed())
                                .child(label.to_uppercase()),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(value),
                        ),
                );
            }
            Some(stats)
        } else {
            None
        };
        let doc_threat = self.documents[self.game].read(cx).threat;
        let threat_button = activate_with_key(
            div()
                .id(("analysis-threat", index))
                .debug_selector(move || format!("analysis-threat-{index}"))
                .role(gpui::Role::Button)
                .aria_label(t("Check the opponent's threat"))
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .flex_none()
                .size(px(28.))
                .rounded(px(theme::RADIUS_SM))
                .cursor_pointer()
                .when(doc_threat, |d| d.bg(theme::danger().opacity(0.16)))
                .hover(|s| s.bg(theme::surface_hover()))
                .tooltip(tooltip_owned(t("Check the opponent's threat").to_string()))
                .child(icon(
                    "target-arrow",
                    18.,
                    if doc_threat {
                        theme::danger()
                    } else {
                        theme::text()
                    },
                )),
            cx,
            |view, _, cx| view.analysis_toggle_threat(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.analysis_toggle_threat(cx)));
        let settings_open = self.analysis_panel.settings_open.contains(&key);
        let settings_button = activate_with_key(
            div()
                .id(("analysis-settings-toggle", index))
                .debug_selector(move || format!("analysis-settings-toggle-{index}"))
                .role(gpui::Role::Button)
                .aria_label(t("Engine Settings"))
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .flex_none()
                .size(px(28.))
                .rounded(px(theme::RADIUS_SM))
                .cursor_pointer()
                .when(settings_open, |d| d.bg(theme::primary_light()))
                .hover(|s| s.bg(theme::surface_hover()))
                .tooltip(tooltip_owned(t("Engine Settings").to_string()))
                .child(icon(
                    "settings",
                    18.,
                    if settings_open {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    },
                )),
            cx,
            {
                let key = key.clone();
                move |view, _, cx| view.analysis_toggle_settings(key.clone(), cx)
            },
        )
        .on_click(cx.listener({
            let key = key.clone();
            move |view, _, _, cx| view.analysis_toggle_settings(key.clone(), cx)
        }));
        let is_detached = self.preferences.detached_engine == key;
        let pin_label = if is_detached {
            t("Unpin from notation")
        } else {
            t("Pin above notation")
        };
        let pin_button = activate_with_key(
            div()
                .id(("analysis-pin", index))
                .debug_selector(move || format!("analysis-pin-{index}"))
                .role(gpui::Role::Button)
                .aria_label(pin_label)
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .flex_none()
                .size(px(28.))
                .rounded(px(theme::RADIUS_SM))
                .cursor_pointer()
                .when(is_detached, |d| d.bg(theme::primary_light()))
                .hover(|s| s.bg(theme::surface_hover()))
                .tooltip(tooltip_owned(pin_label.to_string()))
                .child(icon(
                    if is_detached { "pin-off" } else { "pin" },
                    18.,
                    if is_detached {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    },
                )),
            cx,
            {
                let key = key.clone();
                move |view, _, cx| view.analysis_toggle_detached(key.clone(), cx)
            },
        )
        .on_click(cx.listener({
            let key = key.clone();
            move |view, _, _, cx| view.analysis_toggle_detached(key.clone(), cx)
        }));
        let actions = div()
            .flex()
            .items_center()
            .gap(px(2.))
            .flex_none()
            .child(threat_button)
            .child(pin_button)
            .child(settings_button);
        let header = if theme::font_size_pct() > 100 {
            let mut column = div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .min_w_0()
                .w_full()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .min_w_0()
                        .w_full()
                        .child(header_left)
                        .child(actions),
                );
            if let Some(stats) = stats {
                column = column.child(div().flex().justify_end().w_full().child(stats));
            }
            column
        } else {
            let mut row = div()
                .flex()
                .items_center()
                .gap(px(8.))
                .min_w_0()
                .w_full()
                .child(header_left);
            if let Some(stats) = stats {
                row = row.child(stats);
            }
            row.child(actions)
        };

        let mut card = div()
            .id(("analysis-card", index))
            .debug_selector(move || format!("analysis-card-{index}"))
            .flex()
            .flex_col()
            .min_w_0()
            .w_full()
            .flex_none()
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::background())
            .overflow_hidden()
            .child(div().p(px(8.)).min_w_0().w_full().child(header));
        if settings_open {
            if engine.is_remote() {
                card = card.child(self.cloud_settings_form(index, &key, &settings, cx));
            } else {
                card = card.child(self.engine_settings_form(index, &key, engine, &settings, cx));
            }
        }
        card = card.child(progress_bar_colored(
            progress / 100.0,
            color,
            progress < 100.0 && !settings.enabled,
        ));
        card = card.child(self.best_moves_table(
            index,
            &key,
            fen,
            &settings,
            run,
            best,
            has_lines,
            run_error,
            invalid_fen,
            game_over,
            effective_threat,
            half_moves,
            cx,
        ));
        card
    }

    fn cloud_settings_form(
        &self,
        index: usize,
        key: &str,
        settings: &TabEngineSettings,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let lines = settings.multi_pv();
        let mut line_segments = Vec::new();
        for option in 1u16..=5 {
            let debug = format!("analysis-lines-{index}-{option}");
            let seg = segment(SharedString::from(debug.clone()), "1", lines == option)
                .debug_selector({
                    let debug = debug.clone();
                    move || debug.clone()
                })
                .h(px(26.))
                .px(px(8.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .child(option.to_string());
            let seg = activate_with_key(seg, cx, {
                let key = key.to_string();
                move |view, _, cx| view.analysis_set_multi_pv(key.clone(), option, cx)
            })
            .on_click(cx.listener({
                let key = key.to_string();
                move |view, _, _, cx| view.analysis_set_multi_pv(key.clone(), option, cx)
            }));
            line_segments.push(seg);
        }
        div()
            .id(("analysis-settings", index))
            .debug_selector(move || format!("analysis-settings-{index}"))
            .flex()
            .flex_col()
            .gap(px(8.))
            .px(px(28.))
            .pb(px(12.))
            .min_w_0()
            .w_full()
            .child(labeled_row(
                t("Number of lines").to_string(),
                segment_group(line_segments)
                    .h(px(30.))
                    .p(px(2.))
                    .flex_none(),
            ))
    }

    fn engine_settings_form(
        &self,
        index: usize,
        key: &str,
        _engine: &EngineProfile,
        settings: &TabEngineSettings,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let color = crate::pages::eval_arrows::engine_color(index);
        let mut form = div()
            .id(("analysis-settings", index))
            .debug_selector(move || format!("analysis-settings-{index}"))
            .flex()
            .flex_col()
            .gap(px(8.))
            .px(px(28.))
            .pb(px(12.))
            .min_w_0()
            .w_full();

        // Go mode.
        let modes: [(&'static str, GoMode); 4] = [
            ("Infinite", GoMode::Infinite),
            ("Depth", GoMode::Depth(20)),
            ("Time", GoMode::Time(8000)),
            ("Nodes", GoMode::Nodes(1_000_000)),
        ];
        let current_kind = match settings.go {
            GoMode::Infinite => 0,
            GoMode::Depth(_) => 1,
            GoMode::Time(_) => 2,
            GoMode::Nodes(_) => 3,
        };
        let mut mode_segments = Vec::new();
        for (mode_index, (label, go)) in modes.iter().enumerate() {
            let debug = format!("analysis-go-{index}-{}", label.to_lowercase());
            let selected = current_kind == mode_index;
            let seg = segment(SharedString::from(debug.clone()), label, selected)
                .debug_selector({
                    let debug = debug.clone();
                    move || debug.clone()
                })
                .h(px(26.))
                .px(px(8.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)));
            let seg = activate_with_key(seg, cx, {
                let key = key.to_string();
                let go = go.clone();
                move |view, _, cx| view.analysis_set_go(key.clone(), go.clone(), cx)
            })
            .on_click(cx.listener({
                let key = key.to_string();
                let go = go.clone();
                move |view, _, _, cx| view.analysis_set_go(key.clone(), go.clone(), cx)
            }));
            mode_segments.push(seg);
        }
        form = form.child(labeled_row(
            t("Go mode").to_string(),
            segment_group(mode_segments)
                .h(px(30.))
                .p(px(2.))
                .flex_none(),
        ));
        match &settings.go {
            GoMode::Infinite => {}
            GoMode::Depth(value) | GoMode::Time(value) | GoMode::Nodes(value) => {
                let value = *value;
                let display = match &settings.go {
                    GoMode::Time(_) => format!("{value} ms"),
                    _ => value.to_string(),
                };
                let minus = activate_with_key(
                    chip_button(
                        format!("analysis-go-minus-{index}"),
                        "−".to_string(),
                        false,
                        color,
                    ),
                    cx,
                    {
                        let key = key.to_string();
                        move |view, _, cx| view.analysis_step_go(key.clone(), -1, cx)
                    },
                )
                .on_click(cx.listener({
                    let key = key.to_string();
                    move |view, _, _, cx| view.analysis_step_go(key.clone(), -1, cx)
                }));
                let plus = activate_with_key(
                    chip_button(
                        format!("analysis-go-plus-{index}"),
                        "+".to_string(),
                        false,
                        color,
                    ),
                    cx,
                    {
                        let key = key.to_string();
                        move |view, _, cx| view.analysis_step_go(key.clone(), 1, cx)
                    },
                )
                .on_click(cx.listener({
                    let key = key.to_string();
                    move |view, _, _, cx| view.analysis_step_go(key.clone(), 1, cx)
                }));
                let label = match &settings.go {
                    GoMode::Depth(_) => t("Depth"),
                    GoMode::Time(_) => t("Time"),
                    GoMode::Nodes(_) => t("Nodes"),
                    GoMode::Infinite => "",
                };
                form = form.child(labeled_row(
                    label.to_string(),
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(minus)
                        .child(
                            div()
                                .debug_selector(move || format!("analysis-go-value-{index}"))
                                .min_w(px(74.))
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .child(display),
                        )
                        .child(plus),
                ));
            }
        }

        // MultiPV lines (always shown; inserted into settings when missing).
        let lines = settings.multi_pv();
        let mut line_segments = Vec::new();
        for option in 1u16..=5 {
            let debug = format!("analysis-lines-{index}-{option}");
            let seg = segment(SharedString::from(debug.clone()), "1", lines == option)
                .debug_selector({
                    let debug = debug.clone();
                    move || debug.clone()
                })
                .h(px(26.))
                .px(px(8.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .child(option.to_string());
            let seg = activate_with_key(seg, cx, {
                let key = key.to_string();
                move |view, _, cx| view.analysis_set_multi_pv(key.clone(), option, cx)
            })
            .on_click(cx.listener({
                let key = key.to_string();
                move |view, _, _, cx| view.analysis_set_multi_pv(key.clone(), option, cx)
            }));
            line_segments.push(seg);
        }
        form = form.child(labeled_row(
            t("Number of lines").to_string(),
            segment_group(line_segments)
                .h(px(30.))
                .p(px(2.))
                .flex_none(),
        ));

        // Threads (only when the engine exposes the option, like React).
        if settings.has_setting("Threads") {
            let threads = settings.setting_i64("Threads", 1);
            let mut thread_segments = Vec::new();
            for option in thread_options(threads, max_threads()) {
                let debug = format!("analysis-threads-{index}-{option}");
                let seg = segment(SharedString::from(debug.clone()), "1", threads == option)
                    .debug_selector({
                        let debug = debug.clone();
                        move || debug.clone()
                    })
                    .h(px(26.))
                    .px(px(7.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .child(option.to_string());
                let seg = activate_with_key(seg, cx, {
                    let key = key.to_string();
                    move |view, _, cx| {
                        view.analysis_set_setting_i64(key.clone(), "Threads", option, cx)
                    }
                })
                .on_click(cx.listener({
                    let key = key.to_string();
                    move |view, _, _, cx| {
                        view.analysis_set_setting_i64(key.clone(), "Threads", option, cx)
                    }
                }));
                thread_segments.push(seg);
            }
            form = form.child(labeled_row(
                t("Number of threads").to_string(),
                div().flex().items_center().flex_wrap().gap(px(2.)).child(
                    segment_group(thread_segments)
                        .h(px(30.))
                        .p(px(2.))
                        .flex_none(),
                ),
            ));
        }

        // Hash (log2 slider in React; power-of-two stepper here, capped by
        // half the host's physical memory like `HashSlider.tsx`).
        if settings.has_setting("Hash") {
            let max_hash = crate::system::max_hash_mb(crate::system::memory_size());
            let hash = settings.setting_i64("Hash", 16).max(1).min(max_hash);
            let minus = activate_with_key(
                chip_button(
                    format!("analysis-hash-minus-{index}"),
                    "−".to_string(),
                    false,
                    color,
                ),
                cx,
                {
                    let key = key.to_string();
                    move |view, _, cx| {
                        let next = (hash / 2).max(1);
                        view.analysis_set_setting_i64(key.clone(), "Hash", next, cx)
                    }
                },
            )
            .on_click(cx.listener({
                let key = key.to_string();
                move |view, _, _, cx| {
                    let next = (hash / 2).max(1);
                    view.analysis_set_setting_i64(key.clone(), "Hash", next, cx)
                }
            }));
            let plus = activate_with_key(
                chip_button(
                    format!("analysis-hash-plus-{index}"),
                    "+".to_string(),
                    false,
                    color,
                ),
                cx,
                {
                    let key = key.to_string();
                    move |view, _, cx| {
                        let next = (hash.saturating_mul(2)).min(max_hash);
                        view.analysis_set_setting_i64(key.clone(), "Hash", next, cx)
                    }
                },
            )
            .on_click(cx.listener({
                let key = key.to_string();
                move |view, _, _, cx| {
                    let next = (hash.saturating_mul(2)).min(max_hash);
                    view.analysis_set_setting_i64(key.clone(), "Hash", next, cx)
                }
            }));
            form = form.child(labeled_row(
                t("Size of Hash").to_string(),
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(minus)
                    .child(
                        div()
                            .debug_selector(move || format!("analysis-hash-value-{index}"))
                            .min_w(px(74.))
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(format_bytes((hash as u64) * 1024 * 1024, 2)),
                    )
                    .child(plus),
            ));
        }

        let sync_box = activate_with_key(
            checkbox(
                SharedString::from(format!("analysis-sync-{index}")),
                t("Sync globally"),
                settings.synced,
            )
            .debug_selector(move || format!("analysis-sync-{index}")),
            cx,
            {
                let key = key.to_string();
                let synced = settings.synced;
                move |view, _, cx| view.analysis_toggle_synced(key.clone(), !synced, cx)
            },
        )
        .on_click(cx.listener({
            let key = key.to_string();
            let synced = settings.synced;
            move |view, _, _, cx| view.analysis_toggle_synced(key.clone(), !synced, cx)
        }));
        let kill = activate_with_key(
            icon_button(
                SharedString::from(format!("analysis-kill-{index}")),
                "player-stop",
                "Kill engine",
                false,
                28.,
            )
            .debug_selector(move || format!("analysis-kill-{index}")),
            cx,
            {
                let key = key.to_string();
                move |view, _, cx| view.analysis_kill_engine(key.clone(), cx)
            },
        )
        .on_click(cx.listener({
            let key = key.to_string();
            move |view, _, _, cx| view.analysis_kill_engine(key.clone(), cx)
        }));
        let advanced = activate_with_key(
            icon_button(
                SharedString::from(format!("analysis-advanced-{index}")),
                "settings",
                "Advanced settings",
                false,
                28.,
            )
            .debug_selector(move || format!("analysis-advanced-{index}")),
            cx,
            {
                let key = key.to_string();
                move |view, _, cx| view.analysis_open_engine_settings(key.clone(), cx)
            },
        )
        .on_click(cx.listener({
            let key = key.to_string();
            move |view, _, _, cx| view.analysis_open_engine_settings(key.clone(), cx)
        }));
        form = form.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .w_full()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(sync_box)
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .child(t("Sync globally")),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(2.))
                        .child(kill)
                        .child(advanced),
                ),
        );
        form
    }

    fn score_bubble_row(
        &self,
        index: usize,
        key: &str,
        line: &AnalysisLine,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let show_wdl = self.analysis_panel.wdl_display.contains(key);
        let bubble = score_bubble(
            line.score,
            line.wdl,
            show_wdl,
            true,
            format!("analysis-score-{index}-{}", line.multipv),
        );
        if line.wdl.is_some() {
            let toggle_key = key.to_string();
            bubble.cursor_pointer().on_click(
                cx.listener(move |view, _, _, cx| view.analysis_toggle_wdl(toggle_key.clone(), cx)),
            )
        } else {
            bubble
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn best_moves_table(
        &self,
        index: usize,
        key: &str,
        fen: &str,
        settings: &TabEngineSettings,
        run: Option<&EngineRun>,
        best: Option<&AnalysisLine>,
        has_lines: bool,
        run_error: Option<String>,
        invalid_fen: Option<String>,
        game_over: bool,
        effective_threat: bool,
        half_moves: usize,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let mut table = div()
            .id(("analysis-best-moves", index))
            .debug_selector(move || format!("analysis-best-moves-{index}"))
            .flex()
            .flex_col()
            .min_w_0()
            .w_full();
        if let Some(error) = invalid_fen {
            return table.child(section_message(
                t("Invalid position: {error}").replace("{error}", &error),
            ));
        }
        if game_over {
            return table.child(section_message(t("Game is over").to_string()));
        }
        if let Some(error) = run_error {
            let remote = self
                .analysis_engine(key)
                .is_some_and(|engine| engine.is_remote());
            let message = if key == CLOUD_ENGINE_KEY || remote {
                error
            } else {
                format!("{}: {error}", t("Engine error"))
            };
            return table.child(section_message(message));
        }
        if !has_lines {
            if let Some(message) = run.and_then(|run| run.empty_message.clone()) {
                return table.child(section_message(message));
            }
            if settings.enabled {
                for slot in 0..settings.multi_pv() {
                    table = table.child(
                        div()
                            .id(("analysis-skeleton", slot as usize))
                            .debug_selector(move || format!("analysis-skeleton-{index}-{slot}"))
                            .mx(px(8.))
                            .my(px(4.))
                            .h(px(28.))
                            .rounded_full()
                            .bg(theme::surface_hover()),
                    );
                }
            } else {
                table = table.child(section_message(t("Engine isn't enabled").to_string()));
            }
            return table;
        }
        let _ = best;
        let Some(run) = run else {
            return table;
        };
        let lines = run.lines.clone();
        let search_fen = if effective_threat {
            swap_turn_fen(fen)
        } else {
            fen.to_string()
        };
        let notation = self.preferences.notation.clone();
        for line in &lines {
            let expanded = self
                .analysis_panel
                .expanded_lines
                .contains(&(key.to_string(), line.multipv));
            let visible = if expanded {
                line.pv_san.len()
            } else {
                line.pv_san.len().min(12)
            };
            let display_moves =
                format_pv_moves_prefix(&search_fen, &line.pv_uci, &line.pv_san, &notation, visible);
            let mut moves = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(2.))
                .flex_1()
                .min_w_0();
            for move_index in 0..visible {
                let san = display_moves
                    .get(move_index)
                    .cloned()
                    .unwrap_or_else(|| line.pv_san[move_index].clone());
                let total_moves = half_moves + move_index + 1 + usize::from(effective_threat);
                let is_white = total_moves % 2 == 1;
                let move_number = total_moves.div_ceil(2);
                let prefix = if move_index == 0 || is_white {
                    format!("{move_number}{}", if is_white { "." } else { "..." })
                } else {
                    String::new()
                };
                let pv = line.pv_uci.clone();
                let debug = format!("analysis-move-{index}-{}-{move_index}", line.multipv);
                let token_id = format!("analysis-move-{key}-{}-{move_index}", line.multipv);
                let hover_token = token_id.clone();
                let hover_fen = search_fen.clone();
                let hover_pv = line.pv_uci.clone();
                let mut token = div()
                    .id(SharedString::from(token_id))
                    .debug_selector({
                        let debug = debug.clone();
                        move || debug.clone()
                    })
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .px(px(3.))
                    .py(px(2.))
                    .rounded(px(theme::RADIUS_XS))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::move_text())
                    .symbol_fallback()
                    .when(!effective_threat, |d| {
                        d.cursor_pointer().hover(|s| s.bg(theme::surface_hover()))
                    })
                    .on_hover(cx.listener(move |view, hovered: &bool, _, cx| {
                        if *hovered {
                            view.analysis_hover_pv(
                                hover_token.clone(),
                                hover_fen.clone(),
                                hover_pv.clone(),
                                move_index,
                                cx,
                            );
                        } else {
                            view.analysis_clear_preview(&hover_token, cx);
                        }
                    }));
                if !prefix.is_empty() {
                    token = token.child(div().text_color(theme::dimmed()).child(prefix));
                }
                token = token.child(san);
                if !effective_threat {
                    token = token.on_click(cx.listener({
                        let pv = pv.clone();
                        move |view, _, _, cx| view.analysis_play_pv(pv.clone(), move_index, cx)
                    }));
                }
                moves = moves.child(token);
            }
            let row_id = SharedString::from(format!("analysis-row-{key}-{}", line.multipv));
            let mut row = div()
                .id(row_id)
                .debug_selector(move || {
                    let multipv = line.multipv;
                    format!("analysis-row-{index}-{multipv}")
                })
                .flex()
                .items_start()
                .gap(px(8.))
                .px(px(8.))
                .py(px(5.))
                .min_w_0()
                .w_full()
                .border_b_1()
                .border_color(theme::border_subtle())
                .child(self.score_bubble_row(index, key, line, cx))
                .child(moves);
            if line.pv_san.len() > 12 {
                let toggle = activate_with_key(
                    div()
                        .id(SharedString::from(format!(
                            "analysis-expand-{key}-{}",
                            line.multipv
                        )))
                        .debug_selector(move || {
                            let multipv = line.multipv;
                            format!("analysis-expand-{index}-{multipv}")
                        })
                        .role(gpui::Role::Button)
                        .aria_label(t("Show moves"))
                        .tab_index(0)
                        .flex()
                        .items_center()
                        .justify_center()
                        .flex_none()
                        .size(px(24.))
                        .rounded(px(theme::RADIUS_XS))
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::surface_hover()))
                        .child(icon("chevron-down", 16., theme::dimmed())),
                    cx,
                    {
                        let key = key.to_string();
                        let multipv = line.multipv;
                        move |view, _, cx| {
                            view.analysis_toggle_expand_line(key.clone(), multipv, cx)
                        }
                    },
                )
                .on_click(cx.listener({
                    let key = key.to_string();
                    let multipv = line.multipv;
                    move |view, _, _, cx| view.analysis_toggle_expand_line(key.clone(), multipv, cx)
                }));
                row = row.child(toggle);
            }
            table = table.child(row);
        }
        table
    }

    fn analysis_bottom_actions(&self, cx: &mut Context<Self>) -> Div {
        let manage = activate_with_key(
            button("Manage Engines").debug_selector(|| "analysis-manage-engines".into()),
            cx,
            |view, _, cx| view.navigate_sidebar(Page::Engines, cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.navigate_sidebar(Page::Engines, cx)));
        let choose = activate_with_key(
            button("Choose engine…").debug_selector(|| "analysis-choose-engine".into()),
            cx,
            |view, window, cx| view.start(&crate::Start, window, cx),
        )
        .on_click(cx.listener(|view, _, window, cx| {
            view.focus.focus(window, cx);
            view.start(&crate::Start, window, cx);
        }));
        let selection_open = self.analysis_panel.selection_open;
        let selector = activate_with_key(
            icon_button(
                "analysis-engine-selection-toggle",
                "selector",
                "Engine selection",
                selection_open,
                30.,
            )
            .debug_selector(|| "analysis-engine-selection-toggle".into()),
            cx,
            |view, _, cx| view.analysis_toggle_selection(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.analysis_toggle_selection(cx)));
        let choose_control = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .flex_none()
            .child(choose)
            .child(selector);
        let action_buttons = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .w_full()
            .min_w_0()
            .child(manage)
            .child(choose_control);
        let mut actions = div()
            .flex()
            .flex_none()
            .min_w_0()
            .w_full()
            .child(action_buttons);
        if selection_open {
            let mut list = div()
                .id("analysis-engine-selection")
                .debug_selector(|| "analysis-engine-selection".into())
                .flex()
                .flex_col()
                .gap(px(4.))
                .p(px(8.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .min_w_0()
                .w_full();
            if self.engines.is_empty() {
                list = list.child(section_message(t("No engines saved").to_string()));
            }
            for (index, engine) in self.engines.iter().enumerate() {
                let key = crate::review::engine_key(engine);
                let loaded = engine.loaded;
                let row = activate_with_key(
                    div()
                        .id(("analysis-select-engine", index))
                        .debug_selector(move || format!("analysis-select-engine-{index}"))
                        .role(gpui::Role::CheckBox)
                        .aria_label(engine_label(engine))
                        .aria_toggled(if loaded {
                            gpui::Toggled::True
                        } else {
                            gpui::Toggled::False
                        })
                        .tab_index(0)
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .px(px(6.))
                        .py(px(4.))
                        .rounded(px(theme::RADIUS_SM))
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::surface_hover()))
                        .child(checkbox(
                            SharedString::from(format!("analysis-select-checkbox-{index}")),
                            engine_label(engine),
                            loaded,
                        ))
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .truncate()
                                .child(engine_label(engine)),
                        ),
                    cx,
                    {
                        let key = key.clone();
                        move |view, _, cx| view.analysis_set_engine_loaded(key.clone(), !loaded, cx)
                    },
                )
                .on_click(cx.listener({
                    let key = key.clone();
                    move |view, _, _, cx| view.analysis_set_engine_loaded(key.clone(), !loaded, cx)
                }));
                list = list.child(row);
            }
            actions = div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .min_w_0()
                .w_full()
                .flex_none()
                .child(actions)
                .child(list);
        }
        actions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PanelTab;
    use std::path::PathBuf;

    #[test]
    fn formatting_helpers_match_react() {
        assert_eq!(format_nodes(0, 1), "0.0");
        assert_eq!(format_nodes(999, 2), "999.00");
        assert_eq!(format_nodes(1_500, 2), "1.50k");
        assert_eq!(format_nodes(1_234_567, 2), "1.23M");
        assert_eq!(format_nodes(10_400_457_464, 2), "10.40B");
        assert_eq!(format_bytes(0, 2), "0 Bytes");
        assert_eq!(format_bytes(1024, 2), "1 KB");
        assert_eq!(format_bytes(256 * 1024 * 1024, 2), "256 MB");
        assert_eq!(initials("Stockfish 16"), "S1");
        assert_eq!(initials("Stockfish"), "S");
    }

    #[test]
    fn go_mode_stepping_clamps_each_mode() {
        assert_eq!(step_go_value(&GoMode::Depth(20), 1), GoMode::Depth(21));
        assert_eq!(step_go_value(&GoMode::Depth(1), -1), GoMode::Depth(1));
        assert_eq!(step_go_value(&GoMode::Time(8000), 1), GoMode::Time(8500));
        assert_eq!(
            step_go_value(&GoMode::Nodes(1_000_000), -1),
            GoMode::Nodes(990_000)
        );
        assert_eq!(step_go_value(&GoMode::Infinite, 1), GoMode::Infinite);
    }

    #[test]
    fn thread_options_are_powers_of_two_including_current() {
        assert_eq!(thread_options(3, 4), vec![1, 2, 3, 4]);
        assert_eq!(thread_options(4, 4), vec![1, 2, 4]);
        assert_eq!(thread_options(4, 16), vec![1, 2, 4, 8, 16]);
        // A saved value above this machine's core count stays selectable.
        assert_eq!(thread_options(16, 4), vec![1, 2, 4, 16]);
        assert_eq!(
            max_threads(),
            std::thread::available_parallelism().unwrap().get() as i64
        );
    }

    #[test]
    fn swap_turn_fen_flips_side_to_move_only() {
        assert_eq!(
            swap_turn_fen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"),
            "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1"
        );
        assert_eq!(
            swap_turn_fen("8/8/8/8/8/8/4K3/7k b - - 0 7"),
            "8/8/8/8/8/8/4K3/7k w - - 0 7"
        );
    }

    #[test]
    fn half_moves_counts_root_fullmove_and_plies() {
        let mut tree = Tree::default();
        assert_eq!(half_moves(&tree), 0);
        tree.play("e4").unwrap();
        assert_eq!(half_moves(&tree), 1);
        tree.play("e5").unwrap();
        assert_eq!(half_moves(&tree), 2);
        let custom =
            Tree::from_fen("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 7").unwrap();
        assert_eq!(half_moves(&custom), 13);
    }

    #[test]
    fn tab_settings_default_disabled_and_sync_from_engine() {
        let engine = EngineProfile {
            id: "e1".into(),
            name: "Stockfish".into(),
            go: Some(GoMode::Depth(18)),
            settings: vec![
                EngineSetting {
                    name: "MultiPV".into(),
                    value: serde_json::json!(3),
                },
                EngineSetting {
                    name: "Threads".into(),
                    value: serde_json::json!(2),
                },
            ],
            ..Default::default()
        };
        let mut settings = TabEngineSettings::for_engine(&engine);
        assert!(!settings.enabled);
        assert!(settings.synced);
        assert_eq!(settings.multi_pv(), 3);
        assert_eq!(settings.setting_i64("Threads", 1), 2);
        assert_eq!(settings.go, GoMode::Depth(18));
        // Synced settings follow the engine profile's global edits.
        let mut updated = engine.clone();
        updated.settings[0].value = serde_json::json!(1);
        updated.go = Some(GoMode::Time(5000));
        let effective = settings.effective(&updated);
        assert_eq!(effective.multi_pv(), 1);
        assert_eq!(effective.go, GoMode::Time(5000));
        // Unsynced settings keep the tab's own values.
        settings.synced = false;
        settings.set_setting("MultiPV", serde_json::json!(2));
        let effective = settings.effective(&updated);
        assert_eq!(effective.multi_pv(), 2);
        assert_eq!(effective.go, GoMode::Depth(18));
    }

    /// A shell script, so tests using it only run on Unix.
    #[cfg(unix)]
    struct ScriptEngine {
        path: PathBuf,
        _dir: tempfile::TempDir,
    }

    #[cfg(unix)]
    fn scripted_engine() -> ScriptEngine {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engine.sh");
        std::fs::write(
            &path,
            r#"#!/bin/sh
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'id name Scripted\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 3 seldepth 7 multipv 1 score cp 35 wdl 400 350 250 nodes 1200 nps 3000 pv e2e4 e7e5 g1f3\n'
      printf 'info depth 3 seldepth 7 multipv 2 score cp 20 nodes 1000 nps 3000 pv d2d4 d7d5\n'
      printf 'info depth 3 seldepth 7 multipv 3 score cp 10 nodes 900 nps 3000 pv c2c4 e7e5\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        ScriptEngine { path, _dir: dir }
    }

    struct MockCloudHttp {
        requests: std::sync::Mutex<Vec<String>>,
        status: u16,
        body: Vec<u8>,
    }

    impl MockCloudHttp {
        fn new(status: u16, body: &str) -> Arc<Self> {
            Arc::new(Self {
                requests: std::sync::Mutex::new(Vec::new()),
                status,
                body: body.as_bytes().to_vec(),
            })
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn cloud_requests(&self) -> Vec<String> {
            self.requests()
                .into_iter()
                .filter(|url| url.contains("cloud-eval"))
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl ec_accounts::HttpClient for MockCloudHttp {
        async fn send(
            &self,
            request: ec_accounts::HttpRequest,
            cancel: &CancelToken,
        ) -> Result<ec_accounts::HttpResponse, ec_accounts::HttpError> {
            if cancel.is_cancelled() {
                return Err(ec_accounts::HttpError::Cancelled);
            }
            self.requests.lock().unwrap().push(request.url.clone());
            Ok(ec_accounts::HttpResponse {
                status: self.status,
                status_text: if self.status == 200 {
                    "OK"
                } else {
                    "Not Found"
                }
                .into(),
                url: request.url,
                headers: Default::default(),
                body: self.body.clone(),
            })
        }

        async fn stream(
            &self,
            _request: ec_accounts::HttpRequest,
            _cancel: &CancelToken,
        ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
            Err(ec_accounts::HttpError::Transport("unused".into()))
        }
    }

    const CLOUD_BODY: &str = r#"{"fen":"rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1","knodes":42,"depth":30,"pvs":[{"cp":35,"moves":"e2e4 e7e5"},{"mate":3,"moves":"d2d4 d7d5"}]}"#;

    #[test]
    fn cloud_evaluation_converts_lines_and_perspective() {
        let evaluation: ec_accounts::CloudEvaluation = serde_json::from_str(CLOUD_BODY).unwrap();
        let fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        let lines = cloud_evaluation_lines(fen, &evaluation);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].multipv, 1);
        assert_eq!(lines[0].score, AnalysisScore::Cp(35));
        assert_eq!(lines[0].depth, 30);
        assert_eq!(lines[0].nodes, 42_000);
        assert_eq!(lines[0].pv_uci, vec!["e2e4", "e7e5"]);
        assert_eq!(lines[0].pv_san, vec!["e4", "e5"]);
        assert_eq!(lines[1].multipv, 2);
        assert_eq!(lines[1].score, AnalysisScore::Mate(3));
        assert_eq!(lines[1].pv_san, vec!["d4", "d5"]);

        // Cloud scores are side-to-move relative; typed lines are white POV.
        let black_fen = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";
        let black_eval: ec_accounts::CloudEvaluation = serde_json::from_str(
            r#"{"fen":"x","knodes":1,"depth":20,"pvs":[{"cp":40,"moves":"e7e5 c2c4"}]}"#,
        )
        .unwrap();
        let black_lines = cloud_evaluation_lines(black_fen, &black_eval);
        assert_eq!(black_lines[0].score, AnalysisScore::Cp(-40));
        assert_eq!(black_lines[0].pv_san, vec!["e5", "c4"]);
    }

    fn wait_until(
        cx: &mut gpui::TestAppContext,
        workspace: &gpui::Entity<Workspace>,
        check: impl Fn(&Workspace, &gpui::App) -> bool,
    ) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if workspace.read_with(cx, |view, cx| check(view, cx)) {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for test condition"
            );
            // Let real engine worker threads make progress while the test
            // executor's fake clock advances.
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[gpui::test]
    fn engines_do_not_auto_start_until_toggled_and_stream_multipv(cx: &mut gpui::TestAppContext) {
        let script = scripted_engine();
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.engines = vec![EngineProfile {
                id: "scripted".into(),
                name: "Scripted".into(),
                path: script.path.clone(),
                settings: vec![
                    EngineSetting {
                        name: "MultiPV".into(),
                        value: serde_json::json!(3),
                    },
                    EngineSetting {
                        name: "Threads".into(),
                        value: serde_json::json!(1),
                    },
                    EngineSetting {
                        name: "Hash".into(),
                        value: serde_json::json!(16),
                    },
                ],
                loaded: true,
                ..Default::default()
            }];
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        // Selecting/loading an engine must not auto-start it (React default).
        workspace.update(cx, |view, cx| {
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-card-0").is_some());
        assert!(cx.debug_bounds("analysis-toggle-0").is_some());
        assert!(!cx.debug_bounds("analysis-row-0-1").is_some());
        workspace.read_with(cx, |view, _| {
            assert!(view.analysis_panel.runs.is_empty());
        });

        // Toggle the engine on: it starts, streams three MultiPV rows and logs
        // raw UCI info lines.
        let toggle = cx.debug_bounds("analysis-toggle-0").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .first()
                .is_some_and(|run| run.lines.len() == 3)
        });
        workspace.read_with(cx, |view, _cx| {
            let run = &view.analysis_panel.runs[0];
            assert_eq!(run.lines[0].score, AnalysisScore::Cp(35));
            assert_eq!(run.lines[0].depth, 3);
            assert_eq!(run.lines[0].seldepth, 7);
            assert_eq!(run.lines[0].pv_san, vec!["e4", "e5", "Nf3"]);
            assert_eq!(run.lines[0].wdl, Some([400, 350, 250]));
            assert_eq!(run.lines[2].multipv, 3);
            let logs: Vec<&str> = view
                .engine_logs
                .iter()
                .filter(|line| line.kind == LogKind::Engine)
                .map(|line| line.value.as_str())
                .collect();
            assert!(logs.iter().any(|line| line.starts_with("info depth 3")));
        });
        assert!(cx.debug_bounds("analysis-row-0-1").is_some());
        assert!(cx.debug_bounds("analysis-row-0-2").is_some());
        assert!(cx.debug_bounds("analysis-row-0-3").is_some());
        // WDL-capable score bubbles toggle between centipawns and WDL bars.
        let bubble = cx.debug_bounds("analysis-score-0-1").unwrap().center();
        cx.simulate_click(bubble, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(view.analysis_panel.wdl_display.contains("scripted"));
        });
        cx.simulate_click(bubble, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(!view.analysis_panel.wdl_display.contains("scripted"));
        });
        // Hovering a PV move shows the floating preview board; leaving hides it.
        let token = cx.debug_bounds("analysis-move-0-1-1").unwrap().center();
        cx.simulate_mouse_move(token, None, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-preview-board").is_some());
        cx.simulate_mouse_move(gpui::point(px(4.), px(4.)), None, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-preview-board").is_none());
        // Clicking a PV move plays the line up to that move.
        workspace.update(cx, |view, cx| {
            let pv = view.analysis_panel.runs[0].lines[0].pv_uci.clone();
            view.analysis_play_pv(pv, 1, cx);
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.nodes()[tree.current()].san, "e5");
        });

        // Settings form: toggle open, switch go mode to Depth and Lines to 1.
        workspace.update(cx, |view, cx| {
            view.analysis_toggle_settings("scripted".into(), cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-settings-0").is_some());
        assert!(cx.debug_bounds("analysis-lines-0-5").is_some());
        assert!(cx.debug_bounds("analysis-sync-0").is_some());
        let depth = cx.debug_bounds("analysis-go-0-depth").unwrap().center();
        cx.simulate_click(depth, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _cx| {
            let engine = &view.engines[0];
            assert_eq!(engine.go, Some(GoMode::Depth(20)));
        });
        assert!(cx.debug_bounds("analysis-go-value-0").is_some());
    }

    #[cfg(unix)]
    #[gpui::test]
    fn multiple_engines_summary_strip_and_toggle_all(cx: &mut gpui::TestAppContext) {
        let script = scripted_engine();
        let cloud_http = MockCloudHttp::new(200, CLOUD_BODY);
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.fide_http = cloud_http.clone();
            let settings = vec![
                EngineSetting {
                    name: "MultiPV".into(),
                    value: serde_json::json!(1),
                },
                EngineSetting {
                    name: "Threads".into(),
                    value: serde_json::json!(1),
                },
            ];
            view.engines = vec![
                EngineProfile {
                    id: "one".into(),
                    name: "Stockfish One".into(),
                    path: script.path.clone(),
                    settings: settings.clone(),
                    loaded: true,
                    ..Default::default()
                },
                EngineProfile {
                    id: "two".into(),
                    name: "Other Engine".into(),
                    path: script.path.clone(),
                    settings,
                    loaded: true,
                    ..Default::default()
                },
            ];
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.refresh(false, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-summary-strip").is_some());
        assert!(cx.debug_bounds("analysis-summary-0").is_some());
        assert!(cx.debug_bounds("analysis-summary-1").is_some());
        assert!(cx.debug_bounds("analysis-summary-2").is_some());
        assert!(cx.debug_bounds("analysis-card-0").is_some());
        assert!(cx.debug_bounds("analysis-card-1").is_some());
        assert!(cx.debug_bounds("analysis-card-2").is_some());
        workspace.read_with(cx, |view, _| {
            assert!(view.analysis_panel.runs.is_empty());
        });
        let toggle_all = cx.debug_bounds("analysis-toggle-all").unwrap().center();
        cx.simulate_click(toggle_all, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel.runs.len() == 3
                && view
                    .analysis_panel
                    .runs
                    .iter()
                    .all(|run| !run.lines.is_empty())
        });
        assert!(cx.debug_bounds("analysis-summary-score-0").is_some());
        assert!(cx.debug_bounds("analysis-summary-score-1").is_some());
        assert!(cx.debug_bounds("analysis-summary-score-2").is_some());
        // Toggle all again pauses both engines.
        let toggle_all = cx.debug_bounds("analysis-toggle-all").unwrap().center();
        cx.simulate_click(toggle_all, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(view.analysis_panel.runs.is_empty());
        });
    }

    #[cfg(unix)]
    #[gpui::test]
    fn threat_toggle_searches_swapped_position_and_builds_arrows(cx: &mut gpui::TestAppContext) {
        let script = scripted_engine();
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.engines = vec![EngineProfile {
                id: "scripted".into(),
                name: "Scripted".into(),
                path: script.path.clone(),
                settings: vec![EngineSetting {
                    name: "MultiPV".into(),
                    value: serde_json::json!(2),
                }],
                loaded: true,
                ..Default::default()
            }];
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.refresh(false, cx);
            view.analysis_toggle_engine("scripted".into(), cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .first()
                .is_some_and(|run| !run.lines.is_empty())
        });
        workspace.read_with(cx, |view, _| {
            let arrows = view.analysis_arrows();
            assert!(!arrows.is_empty());
            assert_eq!(
                (arrows[0].orig.as_str(), arrows[0].dest.as_str()),
                ("e2", "e4")
            );
            assert!(view.primary_analysis_score().is_some());
        });
        // Threat toggle searches the same board with the opponent to move.
        let threat = cx.debug_bounds("analysis-threat-0").unwrap().center();
        cx.simulate_click(threat, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.engine_logs.iter().any(|line| {
                line.value.contains(
                    "position fen rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1",
                )
            })
        });
        workspace.read_with(cx, |view, cx| {
            assert!(view.documents[view.game].read(cx).threat);
        });
    }

    #[gpui::test]
    fn annotate_panel_full_glyph_set_collapsible_and_sets_nags(cx: &mut gpui::TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.page = Page::Board;
            view.panel_tab = PanelTab::Annotate;
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.play("e4", cx));
        cx.run_until_parked();
        for index in 0..6 {
            let debug: &'static str = Box::leak(format!("annotate-glyph-{index}").into_boxed_str());
            assert!(cx.debug_bounds(debug).is_some());
        }
        assert!(cx.debug_bounds("annotate-glyph-6").is_none());
        assert!(cx.debug_bounds("annotate-glyph-14").is_none());
        let toggle = cx.debug_bounds("annotate-toggle-more").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        cx.run_until_parked();
        for index in 0..25 {
            let debug: &'static str = Box::leak(format!("annotate-glyph-{index}").into_boxed_str());
            assert!(cx.debug_bounds(debug).is_some(), "missing glyph {index}");
        }
        // Basic "!!" (nag 3).
        let brilliant = cx.debug_bounds("annotate-glyph-0").unwrap().center();
        cx.simulate_click(brilliant, Default::default());
        cx.run_until_parked();
        // Advantage "+-" (nag 18).
        let winning = cx.debug_bounds("annotate-glyph-6").unwrap().center();
        cx.simulate_click(winning, Default::default());
        cx.run_until_parked();
        // Extra "N" novelty (nag 146).
        let novelty = cx.debug_bounds("annotate-glyph-14").unwrap().center();
        cx.simulate_click(novelty, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            let tree = view.tree(cx);
            let nags = &tree.nodes()[tree.current()].nags;
            assert!(nags.contains(&3));
            assert!(nags.contains(&18));
            assert!(nags.contains(&146));
        });
        // Clicking the active basic glyph removes it; extra glyphs stay.
        let brilliant = cx.debug_bounds("annotate-glyph-0").unwrap().center();
        cx.simulate_click(brilliant, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            let tree = view.tree(cx);
            let nags = &tree.nodes()[tree.current()].nags;
            assert!(!nags.contains(&3));
            assert!(nags.contains(&18));
            assert!(nags.contains(&146));
        });
    }

    #[test]
    fn pv_moves_format_for_symbols_letters_and_lan() {
        let fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        let pv_uci = vec!["e2e4".to_string(), "e7e5".to_string(), "g1f3".to_string()];
        let pv_san = vec!["e4".to_string(), "e5".to_string(), "Nf3".to_string()];
        assert_eq!(
            format_pv_moves(fen, &pv_uci, &pv_san, "letters"),
            vec!["e4", "e5", "Nf3"]
        );
        assert_eq!(
            format_pv_moves(fen, &pv_uci, &pv_san, "symbols"),
            vec!["e4", "e5", "♘f3"]
        );
        assert_eq!(
            format_pv_moves(fen, &pv_uci, &pv_san, "lan"),
            vec!["e2-e4", "e7-e5", "Ng1-f3"]
        );
    }

    #[test]
    fn pv_preview_position_tracks_last_move_and_check() {
        let fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        let pv = vec!["e2e4".to_string(), "e7e5".to_string()];
        let preview = pv_preview_position(fen, &pv, 1).unwrap();
        assert_eq!(
            preview.last_move,
            Some((
                crate::board::parse_square("e7").unwrap(),
                crate::board::parse_square("e5").unwrap()
            ))
        );
        assert!(!preview.check);
        assert_eq!(
            preview.fen.split_whitespace().nth(1),
            Some("w"),
            "{}",
            preview.fen
        );
        assert!(preview.fen.contains("4P3"));
        assert!(pv_preview_position(fen, &pv, 9).is_none());
    }

    #[gpui::test]
    fn cloud_engine_loads_debounces_caches_and_changes_multipv(cx: &mut gpui::TestAppContext) {
        let http = MockCloudHttp::new(200, CLOUD_BODY);
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.fide_http = http.clone();
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.refresh(false, cx));
        cx.run_until_parked();
        // Built-in card is present but never starts automatically.
        assert!(cx.debug_bounds("analysis-card-0").is_some());
        assert!(cx.debug_bounds("analysis-toggle-0").is_some());
        assert!(http.cloud_requests().is_empty());
        workspace.read_with(cx, |view, _| {
            assert!(view.analysis_panel.runs.is_empty());
        });

        let toggle = cx.debug_bounds("analysis-toggle-0").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .is_some_and(|run| run.lines.len() == 2)
        });
        let requests = http.cloud_requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("cloud-eval"));
        assert!(requests[0].contains("multiPv=1"));
        workspace.read_with(cx, |view, _| {
            let run = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .unwrap();
            assert_eq!(run.lines[0].score, AnalysisScore::Cp(35));
            assert_eq!(run.lines[0].depth, 30);
            assert_eq!(run.lines[0].nodes, 42_000);
            assert_eq!(run.lines[0].pv_san, vec!["e4", "e5"]);
            assert_eq!(run.lines[1].score, AnalysisScore::Mate(3));
        });
        assert!(cx.debug_bounds("analysis-row-0-1").is_some());
        assert!(cx.debug_bounds("analysis-row-0-2").is_some());

        // MultiPV setting updates the request and cache key.
        let settings_toggle = cx
            .debug_bounds("analysis-settings-toggle-0")
            .unwrap()
            .center();
        cx.simulate_click(settings_toggle, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-settings-0").is_some());
        let lines_three = cx.debug_bounds("analysis-lines-0-3").unwrap().center();
        cx.simulate_click(lines_three, Default::default());
        wait_until(cx, &workspace, |_, _| http.cloud_requests().len() == 2);
        assert!(http.cloud_requests()[1].contains("multiPv=3"));

        // Moving away and back reuses the cached response (no new request).
        let initial = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        let other = "8/8/8/8/8/8/4K2k/R7 w - - 0 1";
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(other).unwrap();
            });
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |_, _| http.cloud_requests().len() == 3);
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(initial).unwrap();
            });
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert_eq!(http.cloud_requests().len(), 3);
        workspace.read_with(cx, |view, _| {
            let run = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .unwrap();
            assert_eq!(run.lines.len(), 2);
        });

        // Rapid position changes are debounced: only the final FEN is fetched.
        let third = "8/8/8/8/8/8/4K2k/1R6 w - - 0 1";
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(other).unwrap();
            });
            view.refresh(false, cx);
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(third).unwrap();
            });
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |_, _| http.cloud_requests().len() == 4);
        let requests = http.cloud_requests();
        assert_eq!(requests.len(), 4);
        assert!(requests[3].contains("multiPv=3"));
        assert_ne!(
            requests[3], requests[2],
            "only the final debounced FEN should be requested"
        );
        // The mock's initial-position PV is illegal for the empty board.
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .is_some_and(|run| run.empty_message.is_some())
        });
        assert!(cx.debug_bounds("analysis-row-0-1").is_none());
    }

    #[gpui::test]
    fn cloud_engine_respects_network_gate_and_not_found(cx: &mut gpui::TestAppContext) {
        let http = MockCloudHttp::new(404, "");
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.fide_http = http.clone();
            view.preferences.network_enabled = false;
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.refresh(false, cx));
        cx.run_until_parked();
        let toggle = cx.debug_bounds("analysis-toggle-0").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        cx.run_until_parked();
        assert!(http.requests().is_empty());
        workspace.read_with(cx, |view, _| {
            let run = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .unwrap();
            assert!(
                run.error
                    .as_deref()
                    .unwrap()
                    .contains("Network access is disabled")
            );
            assert!(run.lines.is_empty());
        });

        // Enabling network access retries and surfaces the 404 state.
        workspace.update(cx, |view, cx| {
            view.preferences.network_enabled = true;
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .is_some_and(|run| run.empty_message.as_deref() == Some("Not in cloud database"))
        });
        assert_eq!(http.requests().len(), 1);
        assert!(cx.debug_bounds("analysis-row-0-1").is_none());
        workspace.read_with(cx, |view, _| {
            let run = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .unwrap();
            assert!(run.error.is_none());
            assert_eq!(run.status, EngineRunStatus::Finished);
        });

        // Disabling pauses and clears the run.
        let toggle = cx.debug_bounds("analysis-toggle-0").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(view.analysis_panel.runs.is_empty());
        });
    }

    #[gpui::test]
    fn detached_eval_pins_above_notation_and_persists(cx: &mut gpui::TestAppContext) {
        let http = MockCloudHttp::new(200, CLOUD_BODY);
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.fide_http = http.clone();
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.refresh(false, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("detached-eval").is_none());

        let pin = cx.debug_bounds("analysis-pin-0").unwrap().center();
        cx.simulate_click(pin, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.detached_engine, CLOUD_ENGINE_KEY);
        });
        assert!(cx.debug_bounds("detached-eval").is_some());
        let bar = cx.debug_bounds("detached-eval").unwrap();
        let notation = cx.debug_bounds("move-list").unwrap();
        assert!(bar.origin.y < notation.origin.y);

        // Enabling the pinned engine fills in the best line and score bubble.
        let toggle = cx.debug_bounds("detached-eval-toggle").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == CLOUD_ENGINE_KEY)
                .is_some_and(|run| !run.lines.is_empty())
        });
        assert!(cx.debug_bounds("detached-eval-score").is_some());
        assert!(cx.debug_bounds("detached-eval-line").is_some());

        let unpin = cx.debug_bounds("detached-eval-unpin").unwrap().center();
        cx.simulate_click(unpin, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(view.preferences.detached_engine.is_empty());
        });
        assert!(cx.debug_bounds("detached-eval").is_none());
    }

    struct MockRemoteHttp {
        requests: std::sync::Mutex<Vec<ec_accounts::HttpRequest>>,
    }

    impl MockRemoteHttp {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                requests: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn requests(&self) -> Vec<ec_accounts::HttpRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl ec_accounts::HttpClient for MockRemoteHttp {
        async fn send(
            &self,
            request: ec_accounts::HttpRequest,
            cancel: &CancelToken,
        ) -> Result<ec_accounts::HttpResponse, ec_accounts::HttpError> {
            if cancel.is_cancelled() {
                return Err(ec_accounts::HttpError::Cancelled);
            }
            self.requests.lock().unwrap().push(request.clone());
            let (status, status_text, body) = if request.url.contains("action=queryall") {
                (
                    200,
                    "OK",
                    r#"{"status":"ok","moves":[{"uci":"e2e4","san":"e4","score":35,"rank":1,"note":""},{"uci":"d2d4","san":"d4","score":40,"rank":2,"note":""}]}"#,
                )
            } else if request.url.contains("action=querypv") {
                (
                    200,
                    "OK",
                    r#"{"status":"ok","depth":42,"score":35,"pv":["e2e4","e7e5"],"pvSAN":["e4","e5"]}"#,
                )
            } else if request.url.contains("cloud-eval") {
                (200, "OK", CLOUD_BODY)
            } else {
                (404, "Not Found", "")
            };
            Ok(ec_accounts::HttpResponse {
                status,
                status_text: status_text.into(),
                url: request.url,
                headers: ec_accounts::HttpHeaders::new().with("Content-Type", "application/json"),
                body: body.as_bytes().to_vec(),
            })
        }

        async fn stream(
            &self,
            _request: ec_accounts::HttpRequest,
            _cancel: &CancelToken,
        ) -> Result<ec_accounts::HttpStream, ec_accounts::HttpError> {
            Err(ec_accounts::HttpError::Transport("unused".into()))
        }
    }

    fn remote_engine_profiles() -> Vec<EngineProfile> {
        vec![
            EngineProfile {
                kind: "chessdb".into(),
                id: "cloud-chessdb".into(),
                name: "ChessDB".into(),
                url: "https://chessdb.cn".into(),
                settings: vec![EngineSetting {
                    name: "MultiPV".into(),
                    value: serde_json::json!("1"),
                }],
                loaded: true,
                ..Default::default()
            },
            EngineProfile {
                kind: "lichess".into(),
                id: "cloud-lichess".into(),
                name: "Lichess Cloud".into(),
                url: "https://lichess.org".into(),
                settings: vec![EngineSetting {
                    name: "MultiPV".into(),
                    value: serde_json::json!("1"),
                }],
                loaded: true,
                ..Default::default()
            },
        ]
    }

    fn open_remote_analysis(
        cx: &mut gpui::TestAppContext,
        http: Arc<MockRemoteHttp>,
        network: bool,
    ) -> (
        gpui::Entity<Workspace>,
        &mut gpui::VisualTestContext,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile);
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.fide_http = http;
            view.preferences.network_enabled = network;
            view.engines = remote_engine_profiles();
            view.page = Page::Board;
            view.panel_tab = PanelTab::Analysis;
            view.set_analysis_tab(crate::review::AnalysisTab::Engines, cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.refresh(false, cx));
        cx.run_until_parked();
        (workspace, cx, dir)
    }

    #[gpui::test]
    fn saved_remote_engines_run_in_analysis_without_duplicating_lichess(
        cx: &mut gpui::TestAppContext,
    ) {
        let http = MockRemoteHttp::new();
        let (workspace, cx, _dir) = open_remote_analysis(cx, http.clone(), true);
        // The saved Lichess Cloud replaces the virtual built-in card.
        assert!(cx.debug_bounds("analysis-card-0").is_some());
        assert!(cx.debug_bounds("analysis-card-1").is_some());
        assert!(cx.debug_bounds("analysis-card-2").is_none());
        assert!(cx.debug_bounds("analysis-summary-strip").is_some());
        assert!(http.requests().is_empty());
        workspace.read_with(cx, |view, _| assert!(view.analysis_panel.runs.is_empty()));

        // Start ChessDB explicitly (never auto-start).
        let toggle = cx.debug_bounds("analysis-toggle-0").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-chessdb")
                .is_some_and(|run| run.lines.len() == 1)
        });
        let requests = http.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].url.contains("action=queryall"));
        assert!(requests[0].url.contains("board="));
        assert!(requests[1].url.contains("action=querypv"));
        assert!(requests[1].url.contains("stable=1"));
        for request in &requests {
            let agent = request.headers.get("User-Agent").unwrap_or_default();
            assert!(agent.contains("Tempozug/"), "{agent}");
            assert!(agent.contains("github.com/martinotten/tempozug"));
        }
        workspace.read_with(cx, |view, _| {
            let run = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-chessdb")
                .unwrap();
            assert_eq!(run.lines[0].score, AnalysisScore::Cp(35));
            assert_eq!(run.lines[0].depth, 42);
            assert_eq!(run.lines[0].pv_san, vec!["e4", "e5"]);
            assert_eq!(run.status, EngineRunStatus::Finished);
        });

        // Saved Lichess Cloud reuses the Lichess cloud-eval client.
        let toggle = cx.debug_bounds("analysis-toggle-1").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-lichess")
                .is_some_and(|run| run.lines.len() == 2)
        });
        let requests = http.requests();
        assert_eq!(requests.len(), 3);
        assert!(requests[2].url.contains("cloud-eval"));
        assert!(requests[2].url.contains("multiPv=1"));
        workspace.read_with(cx, |view, _| {
            let run = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-lichess")
                .unwrap();
            assert_eq!(run.lines[0].score, AnalysisScore::Cp(35));
            assert_eq!(run.lines[1].score, AnalysisScore::Mate(3));
            // ChessDB was served from cache when both engines restarted.
            let chessdb = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-chessdb")
                .unwrap();
            assert_eq!(chessdb.lines.len(), 1);
        });

        // Remote engines expose the MultiPV-only settings form.
        let settings = cx
            .debug_bounds("analysis-settings-toggle-0")
            .unwrap()
            .center();
        cx.simulate_click(settings, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("analysis-settings-0").is_some());
        assert!(cx.debug_bounds("analysis-go-0-depth").is_none());
        let lines_two = cx.debug_bounds("analysis-lines-0-2").unwrap().center();
        cx.simulate_click(lines_two, Default::default());
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-chessdb")
                .is_some_and(|run| run.lines.len() == 2)
        });
        workspace.read_with(cx, |view, _| {
            let profile = view
                .engines
                .iter()
                .find(|engine| engine.id == "cloud-chessdb")
                .unwrap();
            assert_eq!(profile.multi_pv(), 2);
        });
        let requests = http.requests();
        assert_eq!(requests.len(), 5);
        assert!(requests[3].url.contains("action=queryall"));
        assert!(requests[4].url.contains("action=querypv"));
    }

    #[gpui::test]
    fn saved_remote_engines_respect_network_gate(cx: &mut gpui::TestAppContext) {
        let http = MockRemoteHttp::new();
        let (workspace, cx, _dir) = open_remote_analysis(cx, http.clone(), false);
        let toggle = cx.debug_bounds("analysis-toggle-0").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        cx.run_until_parked();
        assert!(http.requests().is_empty());
        workspace.read_with(cx, |view, _| {
            let run = view
                .analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-chessdb")
                .unwrap();
            assert!(
                run.error
                    .as_deref()
                    .unwrap()
                    .contains("Network access is disabled")
            );
            assert!(run.lines.is_empty());
        });

        workspace.update(cx, |view, cx| {
            view.preferences.network_enabled = true;
            view.refresh(false, cx);
        });
        wait_until(cx, &workspace, |view, _| {
            view.analysis_panel
                .runs
                .iter()
                .find(|run| run.key == "cloud-chessdb")
                .is_some_and(|run| run.lines.len() == 1)
        });
        assert_eq!(http.requests().len(), 2);
    }
}

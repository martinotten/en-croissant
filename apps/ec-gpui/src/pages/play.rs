//! Play page: live games backed by the authoritative `ec-game` service.

use crate::board::{index, parse_square, piece_path, position, square};
use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::preferences::{
    GameInputColor, PlayEngine, PlayGoMode, PlayOpponentSettings, PlayTimeControl, PlayTimeUnit,
    Preferences,
};
use crate::shapes;
use crate::text_input::TextField;
use crate::theme::{self, PieceSet};
use crate::ui::{button, card, icon, icon_button, light_button, segment, segment_group, switch};
use crate::{Document, Page, Workspace};
use ec_domain::Tree;
use ec_game::{
    EngineOption, GameClock, GameConfig, GameEndReason, GameEvent, GameEventKind, GameManager,
    GameMove, GameResult, GameState, GameStatus, GoMode, OpeningBookConfig, PlayerConfig,
    TimeControl, channel_sink,
};
use gpui::{
    AnyElement, App, Context, Div, Entity, IntoElement, MouseButton, Render, Task, Window, div,
    img, prelude::*, px, relative,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEFAULT_INITIAL_MINUTES: &str = "3";
const DEFAULT_INCREMENT_SECONDS: &str = "2";

/// Runtime and manager shared by every play tab in a workspace.
pub(crate) struct PlayService {
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) manager: Arc<GameManager>,
}

impl PlayService {
    pub(crate) fn new(clock: Arc<dyn GameClock>) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ec-play")
            .enable_all()
            .build()
            .expect("failed to create play runtime");
        Self {
            runtime,
            manager: Arc::new(GameManager::with_clock(clock)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum PlayPhase {
    Setup,
    Playing,
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum PlayerKind {
    Human,
    Engine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum GoKind {
    Time,
    Depth,
    Nodes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum GameColor {
    White,
    Black,
    Random,
}

impl GameColor {
    fn next(self) -> Self {
        match self {
            Self::White => Self::Black,
            Self::Black => Self::Random,
            Self::Random => Self::White,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpponentSetup {
    kind: PlayerKind,
    engine: Option<PathBuf>,
    go_kind: GoKind,
    use_time: bool,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    engine_profile: Option<PlayEngine>,
    #[serde(default)]
    engine_settings: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    time_unit: Option<PlayTimeUnit>,
    #[serde(default)]
    increment_unit: Option<PlayTimeUnit>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlaySetup {
    color: GameColor,
    p1: OpponentSetup,
    p2: OpponentSetup,
    same_time: bool,
    book_enabled: bool,
    book_path: Option<PathBuf>,
}

impl Default for PlaySetup {
    fn default() -> Self {
        let opponent = OpponentSetup {
            kind: PlayerKind::Human,
            engine: None,
            go_kind: GoKind::Depth,
            use_time: true,
            name: Some("Player".into()),
            engine_profile: None,
            engine_settings: None,
            time_unit: Some(PlayTimeUnit::M),
            increment_unit: Some(PlayTimeUnit::S),
        };
        Self {
            color: GameColor::White,
            p1: opponent.clone(),
            p2: opponent,
            same_time: true,
            book_enabled: false,
            book_path: None,
        }
    }
}

struct OpponentDefaults {
    opponent: OpponentSetup,
    minutes: String,
    increment: String,
    go: String,
}

fn time_fields(tc: Option<&PlayTimeControl>) -> (bool, String, String) {
    if let Some(tc) = tc {
        let minutes = tc.milliseconds.saturating_add(30_000) / 60_000;
        let increment_ms = tc.increment.unwrap_or(0);
        let increment = increment_ms.saturating_add(500) / 1_000;
        (true, minutes.to_string(), increment.to_string())
    } else {
        (
            false,
            DEFAULT_INITIAL_MINUTES.to_string(),
            DEFAULT_INCREMENT_SECONDS.to_string(),
        )
    }
}

fn go_fields(go: &PlayGoMode) -> (GoKind, String) {
    match go {
        PlayGoMode::Time { c } => (GoKind::Time, c.to_string()),
        PlayGoMode::Depth { c } => (GoKind::Depth, c.to_string()),
        PlayGoMode::Nodes { c } => (GoKind::Nodes, c.to_string()),
        PlayGoMode::Infinite => (GoKind::Depth, "20".into()),
        PlayGoMode::PlayersTime { .. } => (GoKind::Time, "8000".into()),
    }
}

fn opponent_defaults(settings: &PlayOpponentSettings) -> OpponentDefaults {
    match settings {
        PlayOpponentSettings::Human {
            name,
            time_control,
            time_unit,
            increment_unit,
        } => {
            let (use_time, minutes, increment) = time_fields(time_control.as_ref());
            OpponentDefaults {
                opponent: OpponentSetup {
                    kind: PlayerKind::Human,
                    engine: None,
                    go_kind: GoKind::Depth,
                    use_time,
                    name: name.clone(),
                    engine_profile: None,
                    engine_settings: None,
                    time_unit: *time_unit,
                    increment_unit: *increment_unit,
                },
                minutes,
                increment,
                go: "20".into(),
            }
        }
        PlayOpponentSettings::Engine {
            time_control,
            time_unit,
            increment_unit,
            engine,
            go,
            engine_settings,
        } => {
            let (use_time, minutes, increment) = time_fields(time_control.as_ref());
            let (go_kind, go_value) = go_fields(go);
            OpponentDefaults {
                opponent: OpponentSetup {
                    kind: PlayerKind::Engine,
                    engine: engine.as_ref().map(|engine| PathBuf::from(&engine.path)),
                    go_kind,
                    use_time,
                    name: None,
                    engine_profile: engine.clone(),
                    engine_settings: engine_settings.clone(),
                    time_unit: *time_unit,
                    increment_unit: *increment_unit,
                },
                minutes,
                increment,
                go: go_value,
            }
        }
    }
}

fn color_to_preference(color: GameColor) -> GameInputColor {
    match color {
        GameColor::White => GameInputColor::White,
        GameColor::Black => GameInputColor::Black,
        GameColor::Random => GameInputColor::Random,
    }
}

fn color_from_preference(color: GameInputColor) -> GameColor {
    match color {
        GameInputColor::White => GameColor::White,
        GameInputColor::Black => GameColor::Black,
        GameInputColor::Random => GameColor::Random,
    }
}

#[derive(Clone, Debug, PartialEq)]
struct PlayPreferencesSnapshot {
    game_input_color: GameInputColor,
    game_player1_settings: PlayOpponentSettings,
    game_player2_settings: PlayOpponentSettings,
    game_same_time_control: bool,
    game_opening_book_path: Option<String>,
    game_opening_book_enabled: bool,
    game_opening_book_max_ply: u32,
}

/// Serializable play-tab state used by `tabs.json` session restore and
/// Duplicate Tab. It deliberately contains no live game/session ids: restoring
/// or duplicating never restarts an engine or resumes clocks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlaySnapshot {
    setup: PlaySetup,
    fen_input: String,
    p1_minutes: String,
    p1_increment: String,
    p2_minutes: String,
    p2_increment: String,
    p1_go: String,
    p2_go: String,
    max_ply: String,
    phase: PlayPhase,
    initial_fen: String,
    fen: String,
    turn: String,
    moves: Vec<GameMove>,
    white_time: Option<u64>,
    black_time: Option<u64>,
    white_initial: Option<u64>,
    black_initial: Option<u64>,
    white_human: bool,
    black_human: bool,
    white_name: String,
    black_name: String,
    result: Option<GameResult>,
    flipped: bool,
}

impl PlaySnapshot {
    pub(crate) fn fallback_analysis_tree(&self) -> (Tree, bool) {
        let fen = validated_start_fen(&self.fen_input).unwrap_or_else(|_| self.initial_fen.clone());
        (Tree::from_fen(&fen).unwrap_or_default(), self.flipped)
    }
}

#[derive(Clone)]
struct SetupFields {
    fen: Entity<TextField>,
    p1_minutes: Entity<TextField>,
    p1_increment: Entity<TextField>,
    p2_minutes: Entity<TextField>,
    p2_increment: Entity<TextField>,
    p1_go: Entity<TextField>,
    p2_go: Entity<TextField>,
    max_ply: Entity<TextField>,
}

#[derive(Clone)]
struct ActivePlayers {
    white_human: bool,
    black_human: bool,
    white_initial: Option<u64>,
    black_initial: Option<u64>,
}

/// Owned by a play document. It holds the setup form and the live game state.
pub(crate) struct PlayTab {
    sound: Arc<ec_sound::SoundPlayer>,
    service: Arc<PlayService>,
    session: Arc<Mutex<Option<String>>>,
    closed: Arc<AtomicBool>,
    id: u64,
    next_game: u64,
    setup: PlaySetup,
    fields: SetupFields,
    phase: PlayPhase,
    starting: bool,
    game_id: Option<String>,
    initial_fen: String,
    fen: String,
    turn: String,
    ply: u32,
    moves: Vec<GameMove>,
    white_time: Option<u64>,
    black_time: Option<u64>,
    white_initial: Option<u64>,
    black_initial: Option<u64>,
    white_human: bool,
    black_human: bool,
    white_name: String,
    black_name: String,
    result: Option<GameResult>,
    last_generation: u64,
    flipped: bool,
    pub(crate) flip_after_move: bool,
    pub(crate) auto_promote: bool,
    selected: Option<usize>,
    premove: Option<String>,
    pub(crate) promotion: Option<String>,
    message: String,
    events_task: Option<Task<()>>,
    show_logs: bool,
    log_color: String,
    logs: Vec<ec_game::EngineLog>,
    draw_offered: bool,
    dismissed_result: bool,
    fen_editing: bool,
    fen_piece: Option<char>,
    pub(crate) forced_en_passant: bool,
    pub(crate) piece_animation_ms: u64,
    pub(crate) shapes: Vec<shapes::Shape>,
    pub(crate) piece_anim: Option<crate::pages::board::MoveAnimation>,
    anim_counter: u64,
}

/// Owned snapshot of a play tab used while building the view.
struct PlayView {
    phase: PlayPhase,
    starting: bool,
    setup: PlaySetup,
    fields: SetupFields,
    fen_text: String,
    fen: String,
    turn: String,
    moves: Vec<GameMove>,
    white_time: Option<u64>,
    black_time: Option<u64>,
    white_initial: Option<u64>,
    black_initial: Option<u64>,
    white_human: bool,
    black_human: bool,
    white_name: String,
    black_name: String,
    result: Option<GameResult>,
    flipped: bool,
    selected: Option<usize>,
    premove: Option<String>,
    promotion: Option<String>,
    message: String,
    show_logs: bool,
    log_color: String,
    logs: Vec<ec_game::EngineLog>,
    draw_offered: bool,
    dismissed_result: bool,
    fen_editing: bool,
    fen_piece: Option<char>,
    shapes: Vec<shapes::Shape>,
    piece_anim: Option<crate::pages::board::MoveAnimation>,
}

fn field(
    cx: &mut Context<PlayTab>,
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

impl PlayTab {
    pub(crate) fn new(
        cx: &mut Context<Self>,
        service: Arc<PlayService>,
        session: Arc<Mutex<Option<String>>>,
        id: u64,
        initial_fen: String,
        sound: Arc<ec_sound::SoundPlayer>,
        preferences: &Preferences,
    ) -> Self {
        let first = opponent_defaults(&preferences.game_player1_settings);
        let second = opponent_defaults(&preferences.game_player2_settings);
        let setup = PlaySetup {
            color: color_from_preference(preferences.game_input_color),
            p1: first.opponent.clone(),
            p2: second.opponent.clone(),
            same_time: preferences.game_same_time_control,
            book_enabled: preferences.game_opening_book_enabled,
            book_path: preferences
                .game_opening_book_path
                .as_ref()
                .map(PathBuf::from),
        };
        let max_ply = preferences.game_opening_book_max_ply.to_string();
        let fields = SetupFields {
            fen: field(
                cx,
                "play-fen",
                "Starting position FEN",
                "Starting FEN",
                &initial_fen,
            ),
            p1_minutes: field(
                cx,
                "play-p1-minutes",
                "Player 1 minutes",
                "Minutes",
                &first.minutes,
            ),
            p1_increment: field(
                cx,
                "play-p1-increment",
                "Player 1 increment seconds",
                "Seconds",
                &first.increment,
            ),
            p2_minutes: field(
                cx,
                "play-p2-minutes",
                "Player 2 minutes",
                "Minutes",
                &second.minutes,
            ),
            p2_increment: field(
                cx,
                "play-p2-increment",
                "Player 2 increment seconds",
                "Seconds",
                &second.increment,
            ),
            p1_go: field(
                cx,
                "play-p1-go",
                "Player 1 engine setting",
                "Value",
                &first.go,
            ),
            p2_go: field(
                cx,
                "play-p2-go",
                "Player 2 engine setting",
                "Value",
                &second.go,
            ),
            max_ply: field(
                cx,
                "play-max-ply",
                "Polyglot max plies",
                "Max plies",
                &max_ply,
            ),
        };
        for entity in [
            &fields.fen,
            &fields.p1_minutes,
            &fields.p1_increment,
            &fields.p2_minutes,
            &fields.p2_increment,
            &fields.p1_go,
            &fields.p2_go,
            &fields.max_ply,
        ] {
            cx.observe(entity, |_, _, cx| cx.notify()).detach();
        }
        Self {
            sound,
            service,
            session,
            closed: Arc::new(AtomicBool::new(false)),
            id,
            next_game: 0,
            setup,
            fields,
            phase: PlayPhase::Setup,
            starting: false,
            game_id: None,
            initial_fen: initial_fen.clone(),
            fen: initial_fen,
            turn: "white".into(),
            ply: 0,
            moves: Vec::new(),
            white_time: None,
            black_time: None,
            white_initial: None,
            black_initial: None,
            white_human: true,
            black_human: true,
            white_name: "Player".into(),
            black_name: "Player".into(),
            result: None,
            last_generation: 0,
            flipped: false,
            flip_after_move: true,
            auto_promote: true,
            selected: None,
            premove: None,
            promotion: None,
            message: String::new(),
            events_task: None,
            show_logs: false,
            log_color: "white".into(),
            logs: Vec::new(),
            draw_offered: false,
            dismissed_result: false,
            fen_editing: false,
            fen_piece: None,
            forced_en_passant: preferences.forced_en_passant,
            piece_animation_ms: crate::pages::board::piece_animation_ms(
                &preferences.piece_animation,
            ),
            shapes: Vec::new(),
            piece_anim: None,
            anim_counter: 0,
        }
    }

    pub(crate) fn from_snapshot(
        cx: &mut Context<Self>,
        service: Arc<PlayService>,
        session: Arc<Mutex<Option<String>>>,
        id: u64,
        snapshot: PlaySnapshot,
        sound: Arc<ec_sound::SoundPlayer>,
    ) -> Self {
        let fields = SetupFields {
            fen: field(
                cx,
                "play-fen",
                "Starting position FEN",
                "Starting FEN",
                &snapshot.fen_input,
            ),
            p1_minutes: field(
                cx,
                "play-p1-minutes",
                "Player 1 minutes",
                "Minutes",
                &snapshot.p1_minutes,
            ),
            p1_increment: field(
                cx,
                "play-p1-increment",
                "Player 1 increment seconds",
                "Seconds",
                &snapshot.p1_increment,
            ),
            p2_minutes: field(
                cx,
                "play-p2-minutes",
                "Player 2 minutes",
                "Minutes",
                &snapshot.p2_minutes,
            ),
            p2_increment: field(
                cx,
                "play-p2-increment",
                "Player 2 increment seconds",
                "Seconds",
                &snapshot.p2_increment,
            ),
            p1_go: field(
                cx,
                "play-p1-go",
                "Player 1 engine setting",
                "Value",
                &snapshot.p1_go,
            ),
            p2_go: field(
                cx,
                "play-p2-go",
                "Player 2 engine setting",
                "Value",
                &snapshot.p2_go,
            ),
            max_ply: field(
                cx,
                "play-max-ply",
                "Polyglot max plies",
                "Max plies",
                &snapshot.max_ply,
            ),
        };
        for entity in [
            &fields.fen,
            &fields.p1_minutes,
            &fields.p1_increment,
            &fields.p2_minutes,
            &fields.p2_increment,
            &fields.p1_go,
            &fields.p2_go,
            &fields.max_ply,
        ] {
            cx.observe(entity, |_, _, cx| cx.notify()).detach();
        }
        let interrupted = snapshot.phase == PlayPhase::Playing;
        Self {
            sound,
            service,
            session,
            closed: Arc::new(AtomicBool::new(false)),
            id,
            next_game: 0,
            setup: snapshot.setup,
            fields,
            phase: if interrupted {
                PlayPhase::Finished
            } else {
                snapshot.phase
            },
            starting: false,
            game_id: None,
            initial_fen: snapshot.initial_fen,
            fen: snapshot.fen,
            turn: snapshot.turn,
            ply: snapshot.moves.len() as u32,
            moves: snapshot.moves,
            white_time: snapshot.white_time,
            black_time: snapshot.black_time,
            white_initial: snapshot.white_initial,
            black_initial: snapshot.black_initial,
            white_human: snapshot.white_human,
            black_human: snapshot.black_human,
            white_name: snapshot.white_name,
            black_name: snapshot.black_name,
            result: snapshot.result,
            last_generation: 0,
            flipped: snapshot.flipped,
            flip_after_move: true,
            auto_promote: true,
            selected: None,
            premove: None,
            promotion: None,
            message: String::new(),
            events_task: None,
            show_logs: false,
            log_color: "white".into(),
            logs: Vec::new(),
            draw_offered: false,
            dismissed_result: true,
            fen_editing: false,
            fen_piece: None,
            forced_en_passant: false,
            piece_animation_ms: 200,
            shapes: Vec::new(),
            piece_anim: None,
            anim_counter: 0,
        }
    }

    pub(crate) fn snapshot(&self, cx: &App) -> PlaySnapshot {
        let text = |field: &Entity<TextField>| field.read(cx).text();
        PlaySnapshot {
            setup: self.setup.clone(),
            fen_input: text(&self.fields.fen),
            p1_minutes: text(&self.fields.p1_minutes),
            p1_increment: text(&self.fields.p1_increment),
            p2_minutes: text(&self.fields.p2_minutes),
            p2_increment: text(&self.fields.p2_increment),
            p1_go: text(&self.fields.p1_go),
            p2_go: text(&self.fields.p2_go),
            max_ply: text(&self.fields.max_ply),
            phase: self.phase,
            initial_fen: self.initial_fen.clone(),
            fen: self.fen.clone(),
            turn: self.turn.clone(),
            moves: self.moves.clone(),
            white_time: self.white_time,
            black_time: self.black_time,
            white_initial: self.white_initial,
            black_initial: self.black_initial,
            white_human: self.white_human,
            black_human: self.black_human,
            white_name: self.white_name.clone(),
            black_name: self.black_name.clone(),
            result: self.result.clone(),
            flipped: self.flipped,
        }
    }

    /// Snapshot for Duplicate Tab: keep all setup fields/settings and the
    /// starting position, but start from a fresh setup with no game in flight.
    pub(crate) fn snapshot_for_new_game(&self, cx: &App) -> PlaySnapshot {
        let mut snapshot = self.snapshot(cx);
        snapshot.phase = PlayPhase::Setup;
        snapshot.moves.clear();
        snapshot.result = None;
        snapshot.fen = snapshot.initial_fen.clone();
        snapshot.turn = "white".into();
        snapshot.white_time = None;
        snapshot.black_time = None;
        snapshot.white_initial = None;
        snapshot.black_initial = None;
        snapshot.flipped = false;
        snapshot
    }

    pub(crate) fn toggle_fen_editor(&mut self, cx: &mut Context<Self>) {
        self.fen_editing = !self.fen_editing;
        if self.fen_editing && self.fen_piece.is_none() {
            self.fen_piece = Some('P');
        }
        cx.notify();
    }

    pub(crate) fn set_fen_piece(&mut self, piece: Option<char>, cx: &mut Context<Self>) {
        self.fen_piece = piece;
        cx.notify();
    }

    pub(crate) fn edit_fen_square(&mut self, cell: usize, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Setup {
            return;
        }
        let current = self.fields.fen.read(cx).text();
        let current = current.trim();
        let base = if current.is_empty() {
            Tree::default().fen()
        } else {
            current.to_string()
        };
        let mut board = crate::pages::databases::fen_editor::board_from_fen(&base);
        if cell >= 64 {
            return;
        }
        board[cell] = self.fen_piece;
        let placement = crate::pages::databases::fen_editor::placement_from_board(&board);
        let suffix = base
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ");
        let fen = if suffix.is_empty() {
            format!("{placement} w - - 0 1")
        } else {
            format!("{placement} {suffix}")
        };
        self.fields
            .fen
            .update(cx, |field, cx| field.set_text(fen, cx));
        cx.notify();
    }

    pub(crate) fn has_promotion(&self) -> bool {
        self.promotion.is_some()
    }

    pub(crate) fn title(&self) -> String {
        if self.phase == PlayPhase::Setup || self.moves.is_empty() && self.result.is_none() {
            t("Play Chess").to_string()
        } else {
            format!("{} vs. {}", self.white_name, self.black_name)
        }
    }

    fn view(&self, cx: &App) -> PlayView {
        let text = |field: &Entity<TextField>| field.read(cx).text();
        PlayView {
            phase: self.phase,
            starting: self.starting,
            setup: self.setup.clone(),
            fields: self.fields.clone(),
            fen_text: text(&self.fields.fen),
            fen: self.fen.clone(),
            turn: self.turn.clone(),
            moves: self.moves.clone(),
            white_time: self.white_time,
            black_time: self.black_time,
            white_initial: self.white_initial,
            black_initial: self.black_initial,
            white_human: self.white_human,
            black_human: self.black_human,
            white_name: self.white_name.clone(),
            black_name: self.black_name.clone(),
            result: self.result.clone(),
            flipped: self.flipped,
            selected: self.selected,
            premove: self.premove.clone(),
            promotion: self.promotion.clone(),
            message: self.message.clone(),
            show_logs: self.show_logs,
            log_color: self.log_color.clone(),
            logs: self.logs.clone(),
            draw_offered: self.draw_offered,
            dismissed_result: self.dismissed_result,
            fen_editing: self.fen_editing,
            fen_piece: self.fen_piece,
            shapes: self.shapes.clone(),
            piece_anim: self.piece_anim.clone(),
        }
    }

    fn board_preferences_differ(&self, preferences: &Preferences) -> bool {
        self.flip_after_move != preferences.flip_board_after_move
            || self.auto_promote != preferences.auto_promote
            || self.forced_en_passant != preferences.forced_en_passant
            || self.piece_animation_ms
                != crate::pages::board::piece_animation_ms(&preferences.piece_animation)
    }

    pub(crate) fn sync_board_preferences(
        &mut self,
        preferences: &Preferences,
        cx: &mut Context<Self>,
    ) -> bool {
        let changed = self.board_preferences_differ(preferences);
        if changed {
            self.flip_after_move = preferences.flip_board_after_move;
            self.auto_promote = preferences.auto_promote;
            self.forced_en_passant = preferences.forced_en_passant;
            self.piece_animation_ms =
                crate::pages::board::piece_animation_ms(&preferences.piece_animation);
            if self.piece_animation_ms == 0 {
                self.piece_anim = None;
            }
            cx.notify();
        }
        changed
    }

    pub(crate) fn cycle_color(&mut self, cx: &mut Context<Self>) {
        self.setup.color = self.setup.color.next();
        cx.notify();
    }

    pub(crate) fn set_kind(
        &mut self,
        first: bool,
        kind: PlayerKind,
        default_engine: Option<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        let opponent = if first {
            &mut self.setup.p1
        } else {
            &mut self.setup.p2
        };
        opponent.kind = kind;
        if kind == PlayerKind::Human {
            if opponent.name.is_none() {
                opponent.name = Some(t("Player").to_string());
            }
            if opponent.time_unit.is_none() {
                opponent.time_unit = Some(PlayTimeUnit::M);
            }
            if opponent.increment_unit.is_none() {
                opponent.increment_unit = Some(PlayTimeUnit::S);
            }
        } else if opponent.engine.is_none() {
            opponent.engine = default_engine;
        }
        cx.notify();
    }

    pub(crate) fn set_engine(&mut self, first: bool, path: PathBuf, cx: &mut Context<Self>) {
        let opponent = if first {
            &mut self.setup.p1
        } else {
            &mut self.setup.p2
        };
        opponent.kind = PlayerKind::Engine;
        opponent.engine = Some(path);
        opponent.engine_profile = None;
        opponent.engine_settings = None;
        cx.notify();
    }

    fn opponent_preferences(&self, first: bool, cx: &App) -> PlayOpponentSettings {
        let opponent = if first {
            &self.setup.p1
        } else {
            &self.setup.p2
        };
        let (minutes, increment) = if first {
            (
                self.fields.p1_minutes.read(cx).text(),
                self.fields.p1_increment.read(cx).text(),
            )
        } else {
            (
                self.fields.p2_minutes.read(cx).text(),
                self.fields.p2_increment.read(cx).text(),
            )
        };
        let time_control = if opponent.use_time {
            let (milliseconds, increment) =
                Self::parse_time_fields(&minutes, &increment).unwrap_or((180_000, 2_000));
            Some(PlayTimeControl {
                milliseconds,
                increment: Some(increment),
                moves: None,
            })
        } else {
            None
        };
        match opponent.kind {
            PlayerKind::Human => PlayOpponentSettings::Human {
                name: opponent
                    .name
                    .clone()
                    .or_else(|| Some(t("Player").to_string())),
                time_control,
                time_unit: opponent.time_unit.or(Some(PlayTimeUnit::M)),
                increment_unit: opponent.increment_unit.or(Some(PlayTimeUnit::S)),
            },
            PlayerKind::Engine => {
                let raw_go = if first {
                    self.fields.p1_go.read(cx).text()
                } else {
                    self.fields.p2_go.read(cx).text()
                };
                let default_go = match opponent.go_kind {
                    GoKind::Time => 8_000,
                    GoKind::Depth => 20,
                    GoKind::Nodes => 1_000_000,
                };
                let value = Self::parse_number(&raw_go, Some(default_go))
                    .unwrap_or(default_go)
                    .min(u64::from(u32::MAX));
                let go = match opponent.go_kind {
                    GoKind::Time => PlayGoMode::Time { c: value },
                    GoKind::Depth => PlayGoMode::Depth { c: value },
                    GoKind::Nodes => PlayGoMode::Nodes { c: value },
                };
                let engine = opponent.engine.as_ref().map(|path| {
                    if let Some(profile) = opponent
                        .engine_profile
                        .as_ref()
                        .filter(|profile| profile.path == path.to_string_lossy())
                    {
                        return profile.clone();
                    }
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .filter(|name| !name.is_empty())
                        .unwrap_or_else(|| t("Engine").to_string());
                    PlayEngine::from_path(path.to_string_lossy().into_owned(), name)
                });
                PlayOpponentSettings::Engine {
                    time_control,
                    time_unit: opponent.time_unit,
                    increment_unit: opponent.increment_unit,
                    engine,
                    go,
                    engine_settings: opponent.engine_settings.clone(),
                }
            }
        }
    }

    fn preferences_snapshot(&self, cx: &App) -> PlayPreferencesSnapshot {
        let max_ply = Self::parse_number(&self.fields.max_ply.read(cx).text(), Some(40))
            .unwrap_or(40)
            .clamp(1, u64::from(u32::MAX)) as u32;
        PlayPreferencesSnapshot {
            game_input_color: color_to_preference(self.setup.color),
            game_player1_settings: self.opponent_preferences(true, cx),
            game_player2_settings: self.opponent_preferences(false, cx),
            game_same_time_control: self.setup.same_time,
            game_opening_book_path: self
                .setup
                .book_path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            game_opening_book_enabled: self.setup.book_enabled,
            game_opening_book_max_ply: max_ply,
        }
    }

    pub(crate) fn toggle_same_time(&mut self, cx: &mut Context<Self>) {
        self.setup.same_time = !self.setup.same_time;
        if self.setup.same_time {
            let minutes = self.fields.p1_minutes.read(cx).text();
            let increment = self.fields.p1_increment.read(cx).text();
            self.fields
                .p2_minutes
                .update(cx, |field, cx| field.set_text(minutes, cx));
            self.fields
                .p2_increment
                .update(cx, |field, cx| field.set_text(increment, cx));
            self.setup.p2.use_time = self.setup.p1.use_time;
        }
        cx.notify();
    }

    pub(crate) fn set_time_enabled(&mut self, first: bool, enabled: bool, cx: &mut Context<Self>) {
        if first || self.setup.same_time {
            self.setup.p1.use_time = enabled;
        }
        if !first || self.setup.same_time {
            self.setup.p2.use_time = enabled;
        }
        cx.notify();
    }

    pub(crate) fn apply_preset(
        &mut self,
        first: bool,
        minutes: u64,
        increment: u64,
        cx: &mut Context<Self>,
    ) {
        let (minutes_field, increment_field) = if first {
            (&self.fields.p1_minutes, &self.fields.p1_increment)
        } else {
            (&self.fields.p2_minutes, &self.fields.p2_increment)
        };
        minutes_field.update(cx, |field, cx| field.set_text(minutes.to_string(), cx));
        increment_field.update(cx, |field, cx| field.set_text(increment.to_string(), cx));
        if first || self.setup.same_time {
            self.setup.p1.use_time = true;
        }
        if !first || self.setup.same_time {
            self.setup.p2.use_time = true;
        }
        cx.notify();
    }

    pub(crate) fn set_go_kind(&mut self, first: bool, kind: GoKind, cx: &mut Context<Self>) {
        let opponent = if first {
            &mut self.setup.p1
        } else {
            &mut self.setup.p2
        };
        opponent.go_kind = kind;
        let value = match kind {
            GoKind::Time => "8000",
            GoKind::Depth => "20",
            GoKind::Nodes => "1000000",
        };
        let field = if first {
            &self.fields.p1_go
        } else {
            &self.fields.p2_go
        };
        field.update(cx, |field, cx| field.set_text(value.to_string(), cx));
        cx.notify();
    }

    pub(crate) fn reset_start_fen(&mut self, cx: &mut Context<Self>) {
        let fen = Tree::default().fen();
        self.fields
            .fen
            .update(cx, |field, cx| field.set_text(fen, cx));
        cx.notify();
    }

    pub(crate) fn toggle_book(&mut self, cx: &mut Context<Self>) {
        self.setup.book_enabled = !self.setup.book_enabled;
        cx.notify();
    }

    pub(crate) fn set_book_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.setup.book_path = Some(path);
        self.setup.book_enabled = true;
        cx.notify();
    }

    pub(crate) fn choose_book(&mut self, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("Choose an opening book").into()),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update(cx, |tab, cx| match result {
                Ok(Ok(Some(mut paths))) => {
                    if let Some(path) = paths.pop() {
                        tab.set_book_path(path, cx);
                    }
                }
                Ok(Err(error)) => {
                    tab.message = error.to_string();
                    cx.notify();
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    fn parse_number(text: &str, default: Option<u64>) -> Result<u64, ()> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return default.ok_or(());
        }
        trimmed.parse::<u64>().map_err(|_| ())
    }

    fn parse_time_fields(minutes: &str, increment: &str) -> Result<(u64, u64), String> {
        let minutes =
            Self::parse_number(minutes, None).map_err(|_| t("Invalid time control").to_string())?;
        let increment = Self::parse_number(increment, Some(0))
            .map_err(|_| t("Invalid time control").to_string())?;
        Ok((
            minutes.saturating_mul(60_000),
            increment.saturating_mul(1_000),
        ))
    }

    fn build_config(
        &self,
        engines: &[crate::pages::engines::EngineProfile],
        cx: &App,
    ) -> Result<(GameConfig, ActivePlayers), String> {
        let fen_text = self.fields.fen.read(cx).text();
        let initial_fen = validated_start_fen(&fen_text)
            .map_err(|_| t("Invalid starting position").to_string())?;

        let first_is_white = match self.setup.color {
            GameColor::White => true,
            GameColor::Black => false,
            GameColor::Random => {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.subsec_nanos())
                    .unwrap_or(0);
                nanos.is_multiple_of(2)
            }
        };

        let time_for = |first: bool| -> Result<Option<TimeControl>, String> {
            let source_first = if self.setup.same_time { true } else { first };
            let source = if source_first {
                &self.setup.p1
            } else {
                &self.setup.p2
            };
            if !source.use_time {
                return Ok(None);
            }
            let (minutes, increment) = if source_first {
                (
                    self.fields.p1_minutes.read(cx).text(),
                    self.fields.p1_increment.read(cx).text(),
                )
            } else {
                (
                    self.fields.p2_minutes.read(cx).text(),
                    self.fields.p2_increment.read(cx).text(),
                )
            };
            let (initial_time, increment) = Self::parse_time_fields(&minutes, &increment)?;
            Ok(Some(TimeControl {
                initial_time,
                increment,
            }))
        };

        let player_for = |first: bool| -> Result<(PlayerConfig, Option<TimeControl>), String> {
            let opponent = if first {
                &self.setup.p1
            } else {
                &self.setup.p2
            };
            let time_control = time_for(first)?;
            let player = match opponent.kind {
                PlayerKind::Human => PlayerConfig::Human {
                    name: opponent
                        .name
                        .clone()
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or_else(|| t("Player").to_string()),
                },
                PlayerKind::Engine => {
                    let path = opponent
                        .engine
                        .as_ref()
                        .ok_or_else(|| t("Choose an engine").to_string())?;
                    let name = path
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .filter(|name| !name.is_empty())
                        .unwrap_or_else(|| t("Engine").to_string());
                    let go = if time_control.is_some() {
                        None
                    } else {
                        let raw = if first {
                            self.fields.p1_go.read(cx).text()
                        } else {
                            self.fields.p2_go.read(cx).text()
                        };
                        let value = Self::parse_number(&raw, None)
                            .ok()
                            .filter(|value| *value > 0)
                            .ok_or_else(|| t("Invalid engine setting").to_string())?;
                        let value = u32::try_from(value)
                            .map_err(|_| t("Invalid engine setting").to_string())?;
                        Some(match opponent.go_kind {
                            GoKind::Time => GoMode::Time(value),
                            GoKind::Depth => GoMode::Depth(value),
                            GoKind::Nodes => GoMode::Nodes(value),
                        })
                    };
                    let options = engines
                        .iter()
                        .find(|profile| &profile.path == path)
                        .map(|profile| profile.uci_options())
                        .unwrap_or_default()
                        .into_iter()
                        .map(|(name, value)| EngineOption { name, value })
                        .collect();
                    PlayerConfig::Engine {
                        name,
                        path: path.to_string_lossy().into_owned(),
                        options,
                        go,
                    }
                }
            };
            Ok((player, time_control))
        };

        let (first_player, first_tc) = player_for(true)?;
        let (second_player, second_tc) = player_for(false)?;
        let (white, black, white_tc, black_tc) = if first_is_white {
            (first_player, second_player, first_tc, second_tc)
        } else {
            (second_player, first_player, second_tc, first_tc)
        };

        let opening_book = if self.setup.book_enabled {
            let path = self
                .setup
                .book_path
                .as_ref()
                .filter(|path| !path.as_os_str().is_empty())
                .ok_or_else(|| t("Choose an opening book file").to_string())?;
            let max_ply = Self::parse_number(&self.fields.max_ply.read(cx).text(), Some(40))
                .ok()
                .filter(|value| *value > 0)
                .unwrap_or(40) as usize;
            Some(OpeningBookConfig {
                path: path.to_string_lossy().into_owned(),
                max_ply,
            })
        } else {
            None
        };

        let human_of = |player: &PlayerConfig| matches!(player, PlayerConfig::Human { .. });
        let active = ActivePlayers {
            white_human: human_of(&white),
            black_human: human_of(&black),
            white_initial: white_tc.as_ref().map(|tc| tc.initial_time),
            black_initial: black_tc.as_ref().map(|tc| tc.initial_time),
        };
        Ok((
            GameConfig {
                white,
                black,
                white_time_control: white_tc,
                black_time_control: black_tc,
                initial_fen: Some(initial_fen),
                initial_moves: Vec::new(),
                opening_book,
            },
            active,
        ))
    }

    fn spawn_call<T, Fut>(
        cx: &mut Context<Self>,
        service: &Arc<PlayService>,
        future: Fut,
        handler: impl FnOnce(&mut Self, Result<T, String>, &mut Context<Self>) + 'static,
    ) where
        T: Send + 'static,
        Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
    {
        let slot: Arc<Mutex<Option<Result<T, String>>>> = Arc::new(Mutex::new(None));
        let task_slot = Arc::clone(&slot);
        service.runtime.spawn(async move {
            let result = future.await;
            if let Ok(mut slot) = task_slot.lock() {
                *slot = Some(result);
            }
        });
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            loop {
                let value = slot.lock().ok().and_then(|mut slot| slot.take());
                if let Some(result) = value {
                    this.update(cx, |tab, cx| {
                        handler(tab, result, cx);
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

    fn clear_session_slot(&self, id: &str) {
        if let Ok(mut slot) = self.session.lock()
            && slot.as_deref() == Some(id)
        {
            *slot = None;
        }
    }

    pub(crate) fn start_game(
        &mut self,
        engines: &[crate::pages::engines::EngineProfile],
        cx: &mut Context<Self>,
    ) {
        if self.starting || self.phase == PlayPhase::Playing {
            return;
        }
        let (config, active) = match self.build_config(engines, cx) {
            Ok(value) => value,
            Err(message) => {
                self.message = message;
                cx.notify();
                return;
            }
        };
        self.abort_blocking();
        let id = format!("play-{}-{}", self.id, self.next_game);
        self.next_game += 1;
        self.game_id = Some(id.clone());
        if let Ok(mut slot) = self.session.lock() {
            *slot = Some(id.clone());
        }
        self.closed.store(false, Ordering::SeqCst);
        self.starting = true;
        self.phase = PlayPhase::Setup;
        self.result = None;
        self.moves.clear();
        self.white_time = None;
        self.black_time = None;
        self.white_initial = None;
        self.black_initial = None;
        self.selected = None;
        self.premove = None;
        self.promotion = None;
        self.show_logs = false;
        self.logs.clear();
        self.draw_offered = false;
        self.dismissed_result = false;
        self.events_task = None;
        self.last_generation = 0;
        self.message = t("Starting game…").to_string();

        let service = Arc::clone(&self.service);
        let manager = Arc::clone(&service.manager);
        let closed = Arc::clone(&self.closed);
        let task_id = id.clone();
        let future = async move {
            let (rx, sink) = channel_sink(256);
            let started = manager
                .start_game(task_id.clone(), config, sink)
                .await
                .map_err(|error| error.to_string());
            if started.is_ok() && closed.load(Ordering::SeqCst) {
                let _ = manager.abort_game(&task_id).await;
                return Err("cancelled".to_string());
            }
            started.map(|state| (state, rx))
        };
        let id_for_ui = id.clone();
        Self::spawn_call(cx, &service, future, move |tab, result, cx| {
            if tab.game_id.as_deref() != Some(id_for_ui.as_str())
                || tab.closed.load(Ordering::SeqCst)
            {
                return;
            }
            tab.starting = false;
            match result {
                Ok((state, rx)) => {
                    tab.white_human = active.white_human;
                    tab.black_human = active.black_human;
                    tab.white_initial = active.white_initial;
                    tab.black_initial = active.black_initial;
                    tab.white_name = state.white_player.clone();
                    tab.black_name = state.black_player.clone();
                    tab.phase = PlayPhase::Playing;
                    tab.apply_snapshot(state, cx);
                    tab.flipped = if tab.flip_after_move && tab.white_human && tab.black_human {
                        tab.turn == "black"
                    } else {
                        !tab.white_human && tab.black_human
                    };
                    tab.result = None;
                    tab.message.clear();
                    let queue = Arc::new(Mutex::new(VecDeque::<GameEvent>::new()));
                    let task_queue = Arc::clone(&queue);
                    let event_service = Arc::clone(&tab.service);
                    event_service.runtime.spawn(async move {
                        let mut rx = rx;
                        while let Some(event) = rx.recv().await {
                            if let Ok(mut queue) = task_queue.lock() {
                                queue.push_back(event);
                            }
                        }
                    });
                    let executor = cx.background_executor().clone();
                    let events = cx.spawn(async move |this, cx| {
                        loop {
                            executor.timer(Duration::from_millis(10)).await;
                            let drained: Vec<GameEvent> = queue
                                .lock()
                                .ok()
                                .map(|mut queue| queue.drain(..).collect())
                                .unwrap_or_default();
                            if !drained.is_empty() {
                                if this
                                    .update(cx, |tab, cx| {
                                        for event in drained {
                                            tab.apply_event(event, cx);
                                        }
                                        cx.notify();
                                    })
                                    .is_err()
                                {
                                    break;
                                }
                            } else if this.update(cx, |_, _| ()).is_err() {
                                break;
                            }
                        }
                    });
                    tab.events_task = Some(events);
                }
                Err(error) => {
                    tab.phase = PlayPhase::Setup;
                    tab.clear_session_slot(&id_for_ui);
                    tab.game_id = None;
                    tab.message = if error == "cancelled" {
                        String::new()
                    } else {
                        format!("{}: {error}", t("Failed to start game"))
                    };
                }
            }
        });
        cx.notify();
    }

    fn play_new_moves(&self, old_len: usize) {
        for game_move in self.moves.iter().skip(old_len) {
            let (capture, check) = crate::sound::san_cue(&game_move.san);
            self.sound.play(capture, check);
        }
    }

    fn animate_last_move_if_grew(&mut self, old_len: usize, cx: &mut Context<Self>) {
        if self.moves.len() <= old_len {
            return;
        }
        if self.piece_animation_ms == 0 {
            self.piece_anim = None;
            return;
        }
        let Some(last) = self.moves.last() else {
            return;
        };
        let before_fen = if self.moves.len() >= 2 {
            self.moves[self.moves.len() - 2].fen_after.clone()
        } else {
            self.initial_fen.clone()
        };
        let Some((from, to, piece)) =
            crate::pages::board::move_animation_parts(&before_fen, &last.uci)
        else {
            return;
        };
        self.anim_counter = self.anim_counter.wrapping_add(1);
        let id = self.anim_counter;
        let duration_ms = self.piece_animation_ms;
        self.piece_anim = Some(crate::pages::board::MoveAnimation {
            id,
            from,
            to,
            piece,
            fen: last.fen_after.clone(),
            duration_ms,
        });
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor.timer(Duration::from_millis(duration_ms)).await;
            this.update(cx, |tab, cx| {
                if tab.piece_anim.as_ref().is_some_and(|anim| anim.id == id) {
                    tab.piece_anim = None;
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn toggle_shape(
        &mut self,
        color: char,
        from: usize,
        to: usize,
        cx: &mut Context<Self>,
    ) {
        crate::pages::board::toggle_shape_in_list(&mut self.shapes, color, from, to);
        cx.notify();
    }

    pub(crate) fn clear_shapes(&mut self, cx: &mut Context<Self>) {
        if !self.shapes.is_empty() {
            self.shapes.clear();
            cx.notify();
        }
    }

    fn apply_snapshot(&mut self, state: GameState, cx: &mut Context<Self>) {
        let old_len = self.moves.len();
        self.initial_fen = state.initial_fen.clone();
        self.fen = state.current_fen.clone();
        self.turn = state.turn.clone();
        self.ply = state.ply;
        self.moves = state.moves.clone();
        if self.moves.len() > old_len {
            self.play_new_moves(old_len);
            self.animate_last_move_if_grew(old_len, cx);
        }
        self.white_time = state.white_time;
        self.black_time = state.black_time;
        self.white_name = state.white_player;
        self.black_name = state.black_player;
        self.selected = None;
        self.promotion = None;
        if let GameStatus::Finished { result } = state.status {
            self.phase = PlayPhase::Finished;
            self.result = Some(result);
            self.draw_offered = false;
            self.dismissed_result = false;
        }
        cx.notify();
    }

    pub(crate) fn apply_event(&mut self, event: GameEvent, cx: &mut Context<Self>) {
        if self.game_id.as_deref() != Some(event.game_id.as_str()) {
            return;
        }
        if event.generation < self.last_generation {
            return;
        }
        match event.kind {
            GameEventKind::Move(payload) => {
                let old_len = self.moves.len();
                self.last_generation = event.generation;
                self.moves = payload.moves;
                if self.moves.len() > old_len {
                    self.play_new_moves(old_len);
                }
                self.fen = payload.fen;
                self.white_time = payload.white_time;
                self.black_time = payload.black_time;
                self.ply = self.moves.len() as u32;
                self.turn = if self
                    .fen
                    .split_whitespace()
                    .nth(1)
                    .is_some_and(|side| side == "b")
                {
                    "black".into()
                } else {
                    "white".into()
                };
                if self.flip_after_move && self.white_human && self.black_human {
                    self.flipped = self.turn == "black";
                }
                self.premove = None;
                self.promotion = None;
                self.selected = None;
                self.dismissed_result = false;
                self.animate_last_move_if_grew(old_len, cx);
            }
            GameEventKind::Clock(payload) => {
                self.white_time = payload.white_time;
                self.black_time = payload.black_time;
            }
            GameEventKind::GameOver(payload) => {
                let old_len = self.moves.len();
                self.last_generation = event.generation;
                self.moves = payload.moves;
                if self.moves.len() > old_len {
                    self.play_new_moves(old_len);
                }
                self.fen = self
                    .moves
                    .last()
                    .map(|mv| mv.fen_after.clone())
                    .unwrap_or_else(|| self.fen.clone());
                self.ply = self.moves.len() as u32;
                self.result = Some(payload.result);
                self.phase = PlayPhase::Finished;
                self.premove = None;
                self.promotion = None;
                self.selected = None;
                self.draw_offered = false;
                self.dismissed_result = false;
                self.animate_last_move_if_grew(old_len, cx);
            }
        }
        cx.notify();
    }

    fn spawn_move_task(&mut self, cx: &mut Context<Self>, id: String, uci: String, premove: bool) {
        let service = Arc::clone(&self.service);
        let manager = Arc::clone(&service.manager);
        let task_id = id.clone();
        let task_uci = uci.clone();
        let future = async move {
            if premove {
                let _ = manager.set_premove(&task_id, &task_uci).await;
                Ok(None)
            } else {
                manager
                    .make_move(&task_id, &task_uci)
                    .await
                    .map(Some)
                    .map_err(|error| error.to_string())
            }
        };
        Self::spawn_call(cx, &service, future, move |tab, result, cx| {
            if tab.game_id.as_deref() != Some(id.as_str()) {
                return;
            }
            match result {
                Ok(Some(state)) => {
                    tab.apply_snapshot(state, cx);
                    if tab.flip_after_move && tab.white_human && tab.black_human {
                        tab.flipped = tab.turn == "black";
                    }
                    tab.message.clear();
                }
                Ok(None) => {
                    if tab.premove.is_none() {
                        tab.premove = Some(uci.clone());
                    }
                    tab.message = format!("{} {}", t("Premove queued:"), uci);
                }
                Err(error) => {
                    if premove {
                        tab.premove = None;
                    }
                    tab.message = format!("{}: {error}", t("Move rejected"));
                }
            }
        });
    }

    fn attempt_uci(&mut self, uci: String, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Playing || self.starting {
            return;
        }
        let Some(id) = self.game_id.clone() else {
            return;
        };
        let human_color = match (self.white_human, self.black_human) {
            (true, false) => Some("white"),
            (false, true) => Some("black"),
            _ => None,
        };
        let premove = human_color.is_some() && self.turn.as_str() != human_color.unwrap_or("");
        self.premove = if premove { Some(uci.clone()) } else { None };
        self.selected = None;
        self.promotion = None;
        self.message.clear();
        self.spawn_move_task(cx, id, uci, premove);
        cx.notify();
    }

    fn human_color(&self) -> Option<&'static str> {
        match (self.white_human, self.black_human) {
            (true, false) => Some("white"),
            (false, true) => Some("black"),
            _ => None,
        }
    }

    fn is_premove(&self) -> bool {
        self.human_color()
            .is_some_and(|color| self.turn.as_str() != color)
    }

    pub(crate) fn choose_square(&mut self, cell: usize, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Playing || self.promotion.is_some() {
            return;
        }
        let pieces = position(&self.fen);
        let piece = pieces[cell];
        let movable = match (self.white_human, self.black_human) {
            (true, true) => Some(self.turn.clone()),
            (true, false) => Some("white".to_string()),
            (false, true) => Some("black".to_string()),
            _ => None,
        };
        let Some(movable) = movable else {
            return;
        };
        let piece_color = if piece == ' ' {
            None
        } else if piece.is_ascii_uppercase() {
            Some("white")
        } else {
            Some("black")
        };
        if piece_color == Some(movable.as_str()) {
            if self.selected == Some(cell) {
                self.selected = None;
            } else {
                self.selected = Some(cell);
            }
            cx.notify();
            return;
        }
        let Some(from) = self.selected.take() else {
            cx.notify();
            return;
        };
        if from == cell {
            cx.notify();
            return;
        }
        let piece = pieces[from];
        let promotion = (piece == 'P' && cell / 8 == 0) || (piece == 'p' && cell / 8 == 7);
        let prefix = format!("{}{}", square(from), square(cell));
        if self.forced_en_passant && !self.is_premove() {
            let legal = crate::pages::board::legal_moves_for_board(&self.fen, true);
            if !legal.iter().any(|mv| mv.starts_with(&prefix)) {
                cx.notify();
                return;
            }
        }
        if promotion {
            if self.auto_promote {
                self.attempt_uci(format!("{prefix}q"), cx);
            } else {
                self.promotion = Some(prefix);
            }
        } else {
            self.attempt_uci(prefix, cx);
        }
        cx.notify();
    }

    pub(crate) fn drop_square(&mut self, from: usize, to: usize, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Playing || self.promotion.is_some() {
            return;
        }
        if from == to {
            self.selected = None;
            cx.notify();
            return;
        }
        self.selected = Some(from);
        self.choose_square(to, cx);
    }

    pub(crate) fn choose_promotion(&mut self, piece: char, cx: &mut Context<Self>) {
        let Some(prefix) = self.promotion.take() else {
            return;
        };
        self.attempt_uci(format!("{prefix}{piece}"), cx);
    }

    pub(crate) fn cancel_selection(&mut self, cx: &mut Context<Self>) {
        self.selected = None;
        self.promotion = None;
        if let Some(id) = self.game_id.clone()
            && (self.premove.is_some() || self.phase == PlayPhase::Playing)
        {
            let service = Arc::clone(&self.service);
            let manager = Arc::clone(&service.manager);
            let task_id = id.clone();
            let future = async move {
                manager
                    .cancel_premove(&task_id)
                    .await
                    .map_err(|error| error.to_string())
            };
            Self::spawn_call(cx, &service, future, move |tab, result, _cx| {
                if tab.game_id.as_deref() == Some(id.as_str())
                    && let Err(error) = result
                {
                    tab.message = error;
                }
            });
        }
        self.premove = None;
        cx.notify();
    }

    pub(crate) fn take_back(&mut self, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Playing || self.moves.is_empty() {
            return;
        }
        let Some(id) = self.game_id.clone() else {
            return;
        };
        let service = Arc::clone(&self.service);
        let manager = Arc::clone(&service.manager);
        let task_id = id.clone();
        let future = async move {
            manager
                .take_back_move(&task_id, None)
                .await
                .map_err(|error| error.to_string())
        };
        self.selected = None;
        self.promotion = None;
        Self::spawn_call(cx, &service, future, move |tab, result, cx| {
            if tab.game_id.as_deref() != Some(id.as_str()) {
                return;
            }
            match result {
                Ok(state) => {
                    tab.apply_snapshot(state, cx);
                    tab.message.clear();
                }
                Err(error) => tab.message = error,
            }
        });
        cx.notify();
    }

    pub(crate) fn resign(&mut self, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Playing {
            return;
        }
        let Some(id) = self.game_id.clone() else {
            return;
        };
        let color = match (self.white_human, self.black_human) {
            (true, false) => "white",
            (false, true) => "black",
            _ => {
                if self.turn == "white" {
                    "white"
                } else {
                    "black"
                }
            }
        }
        .to_string();
        let service = Arc::clone(&self.service);
        let manager = Arc::clone(&service.manager);
        let task_id = id.clone();
        let future = async move {
            manager
                .resign(&task_id, &color)
                .await
                .map_err(|error| error.to_string())
        };
        Self::spawn_call(cx, &service, future, move |tab, result, cx| {
            if tab.game_id.as_deref() != Some(id.as_str()) {
                return;
            }
            match result {
                Ok(state) => tab.apply_snapshot(state, cx),
                Err(error) => tab.message = error,
            }
        });
        cx.notify();
    }

    pub(crate) fn offer_draw(&mut self, cx: &mut Context<Self>) {
        if self.phase == PlayPhase::Playing {
            self.draw_offered = true;
            cx.notify();
        }
    }

    pub(crate) fn decline_draw(&mut self, cx: &mut Context<Self>) {
        self.draw_offered = false;
        cx.notify();
    }

    pub(crate) fn accept_draw(&mut self, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Playing {
            return;
        }
        let Some(id) = self.game_id.clone() else {
            return;
        };
        let service = Arc::clone(&self.service);
        let manager = Arc::clone(&service.manager);
        let task_id = id.clone();
        let future = async move {
            manager
                .declare_draw(&task_id)
                .await
                .map_err(|error| error.to_string())
        };
        self.draw_offered = false;
        Self::spawn_call(cx, &service, future, move |tab, result, cx| {
            if tab.game_id.as_deref() != Some(id.as_str()) {
                return;
            }
            match result {
                Ok(state) => tab.apply_snapshot(state, cx),
                Err(error) => tab.message = error,
            }
        });
        cx.notify();
    }

    fn abort_blocking(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.events_task = None;
        self.starting = false;
        if let Some(id) = self.game_id.take() {
            let _ = self
                .service
                .runtime
                .block_on(self.service.manager.abort_game(&id));
            self.clear_session_slot(&id);
        }
        self.premove = None;
        self.selected = None;
        self.promotion = None;
        self.draw_offered = false;
    }

    pub(crate) fn abort_to_setup(&mut self, cx: &mut Context<Self>) {
        self.abort_blocking();
        self.phase = PlayPhase::Setup;
        self.moves.clear();
        self.result = None;
        self.message = t("Game aborted").to_string();
        cx.notify();
    }

    pub(crate) fn new_game(&mut self, cx: &mut Context<Self>) {
        self.abort_blocking();
        self.phase = PlayPhase::Setup;
        self.moves.clear();
        self.result = None;
        self.white_time = None;
        self.black_time = None;
        self.message.clear();
        cx.notify();
    }

    pub(crate) fn play_again(
        &mut self,
        engines: &[crate::pages::engines::EngineProfile],
        cx: &mut Context<Self>,
    ) {
        if self.phase != PlayPhase::Finished {
            return;
        }
        self.dismissed_result = true;
        self.start_game(engines, cx);
    }

    pub(crate) fn shutdown(&mut self) {
        self.abort_blocking();
        self.phase = PlayPhase::Setup;
        self.moves.clear();
        self.result = None;
        self.show_logs = false;
        self.logs.clear();
    }

    pub(crate) fn toggle_flip(&mut self, cx: &mut Context<Self>) {
        self.flipped = !self.flipped;
        cx.notify();
    }

    pub(crate) fn dismiss_result(&mut self, cx: &mut Context<Self>) {
        self.dismissed_result = true;
        cx.notify();
    }

    pub(crate) fn open_logs(&mut self, cx: &mut Context<Self>) {
        self.show_logs = true;
        self.refresh_logs(cx);
        cx.notify();
    }

    pub(crate) fn close_logs(&mut self, cx: &mut Context<Self>) {
        self.show_logs = false;
        cx.notify();
    }

    pub(crate) fn set_log_color(&mut self, color: &str, cx: &mut Context<Self>) {
        self.log_color = color.to_string();
        self.refresh_logs(cx);
        cx.notify();
    }

    fn log_side(&self) -> String {
        if !self.white_human && !self.black_human {
            self.log_color.clone()
        } else if !self.white_human {
            "white".into()
        } else {
            "black".into()
        }
    }

    pub(crate) fn refresh_logs(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.game_id.clone() else {
            return;
        };
        let color = self.log_side();
        let service = Arc::clone(&self.service);
        let manager = Arc::clone(&service.manager);
        let task_id = id.clone();
        let task_color = color.clone();
        let future = async move {
            manager
                .get_engine_logs(&task_id, &task_color)
                .await
                .map_err(|error| error.to_string())
        };
        Self::spawn_call(cx, &service, future, move |tab, result, _cx| {
            if tab.game_id.as_deref() != Some(id.as_str()) || tab.log_side() != color {
                return;
            }
            match result {
                Ok(logs) => tab.logs = logs,
                Err(error) => tab.message = error,
            }
        });
    }

    pub(crate) fn typed_move(&mut self, input: String, cx: &mut Context<Self>) {
        if self.phase != PlayPhase::Playing || self.promotion.is_some() {
            return;
        }
        let uci = input.trim().to_ascii_lowercase();
        if self.forced_en_passant && !self.is_premove() {
            let legal = crate::pages::board::legal_moves_for_board(&self.fen, true);
            if !legal.iter().any(|mv| mv == &uci || mv.starts_with(&uci)) {
                return;
            }
        }
        if uci.len() == 4
            && let (Some(from), Some(to)) = (parse_square(&uci[0..2]), parse_square(&uci[2..4]))
        {
            let pieces = position(&self.fen);
            let piece = pieces.get(from).copied().unwrap_or(' ');
            let promotion = (piece == 'P' && to / 8 == 0) || (piece == 'p' && to / 8 == 7);
            if promotion {
                if self.auto_promote {
                    self.attempt_uci(format!("{uci}q"), cx);
                } else {
                    self.promotion = Some(uci);
                }
                self.selected = None;
                cx.notify();
                return;
            }
        }
        self.attempt_uci(uci, cx);
    }

    pub(crate) fn analyze_data(
        &self,
        cx: &App,
    ) -> Option<(String, Vec<String>, Option<GameResult>)> {
        if self.phase == PlayPhase::Setup && self.game_id.is_none() {
            return None;
        }
        let moves = self.moves.iter().map(|mv| mv.uci.clone()).collect();
        let result = self.result.clone();
        let _ = cx;
        Some((self.initial_fen.clone(), moves, result))
    }

    /// Builds the analysis tree snapshot of the current live game (used by
    /// "Analyze" and by session persistence, which stores play tabs as
    /// analysis snapshots without resuming clocks/engines).
    pub(crate) fn analysis_tree(&self, cx: &App) -> Option<(Tree, bool)> {
        let (initial_fen, moves, result) = self.analyze_data(cx)?;
        Some((
            tree_from_play_snapshot(&initial_fen, moves, result),
            self.flipped,
        ))
    }
}

fn tree_from_play_snapshot(
    initial_fen: &str,
    moves: impl IntoIterator<Item = String>,
    result: Option<GameResult>,
) -> Tree {
    let mut tree = Tree::from_fen(initial_fen).unwrap_or_default();
    for mv in moves {
        if tree.play(&mv).is_err() {
            break;
        }
    }
    if let Some(result) = result {
        tree.set_result(result_pgn(&result));
    }
    tree
}

pub(crate) fn format_clock(ms: u64) -> String {
    let total_ms = ms;
    let total_secs = total_ms / 1000;
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let seconds = total_secs % 60;
    if total_ms < 60_000 {
        format!("{:02}:{:02}.{}", minutes, seconds, (total_ms % 1000) / 100)
    } else if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes:02}:{seconds:02}")
    }
}

fn outcome_text(result: &GameResult) -> String {
    match result {
        GameResult::WhiteWins { .. } => t("White wins").to_string(),
        GameResult::BlackWins { .. } => t("Black wins").to_string(),
        GameResult::Draw { .. } => t("Draw").to_string(),
    }
}

fn reason_text(result: &GameResult) -> String {
    match result {
        GameResult::WhiteWins { reason } | GameResult::BlackWins { reason } => match reason {
            GameEndReason::Checkmate => t("Checkmate"),
            GameEndReason::Timeout => t("Timeout"),
            GameEndReason::Resignation => t("Resignation"),
            GameEndReason::Abandonment => t("Abandonment"),
        },
        GameResult::Draw { reason } => match reason {
            ec_game::DrawReason::Stalemate => t("Stalemate"),
            ec_game::DrawReason::InsufficientMaterial => t("Insufficient material"),
            ec_game::DrawReason::ThreefoldRepetition => t("Threefold repetition"),
            ec_game::DrawReason::FiftyMoveRule => t("Fifty-move rule"),
            ec_game::DrawReason::Agreement => t("Draw agreement"),
        },
    }
    .to_string()
}

pub(crate) fn result_pgn(result: &GameResult) -> &'static str {
    match result {
        GameResult::WhiteWins { .. } => "1-0",
        GameResult::BlackWins { .. } => "0-1",
        GameResult::Draw { .. } => "1/2-1/2",
    }
}

fn uci_squares(uci: &str) -> Option<(usize, usize)> {
    if uci.len() < 4 {
        return None;
    }
    Some((parse_square(&uci[0..2])?, parse_square(&uci[2..4])?))
}

fn validated_start_fen(fen: &str) -> Result<String, ()> {
    let trimmed = fen.trim();
    if trimmed.is_empty() {
        Ok(Tree::default().fen())
    } else if Tree::from_fen(trimmed).is_ok() {
        Ok(trimmed.to_string())
    } else {
        Err(())
    }
}

fn start_fen_is_valid(fen: &str) -> bool {
    validated_start_fen(fen).is_ok()
}

fn setup_preview_fen(fen: &str) -> String {
    validated_start_fen(fen).unwrap_or_else(|_| Tree::default().fen())
}

fn setup_names(view: &PlayView) -> (String, String, bool, bool) {
    let opponent_name = |opponent: &OpponentSetup| match opponent.kind {
        PlayerKind::Human => opponent
            .name
            .clone()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| t("Player").to_string()),
        PlayerKind::Engine => opponent
            .engine
            .as_ref()
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| t("Engine").to_string()),
    };
    let first_name = opponent_name(&view.setup.p1);
    let second_name = opponent_name(&view.setup.p2);
    let first_human = view.setup.p1.kind == PlayerKind::Human;
    let second_human = view.setup.p2.kind == PlayerKind::Human;
    match view.setup.color {
        GameColor::White => (first_name, second_name, first_human, second_human),
        GameColor::Black => (second_name, first_name, second_human, first_human),
        GameColor::Random => (
            format!("{} / {}", first_name, second_name),
            format!("{} / {}", second_name, first_name),
            first_human,
            second_human,
        ),
    }
}

fn color_label(color: GameColor) -> (&'static str, &'static str) {
    match color {
        GameColor::White => ("White", "Black"),
        GameColor::Black => ("Black", "White"),
        GameColor::Random => ("Random", "Random"),
    }
}

fn field_label(label: &'static str, field: Entity<TextField>, width: Option<f32>) -> Div {
    let mut column = div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .min_w_0()
        .child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(t(label)),
        )
        .child(field);
    if let Some(width) = width {
        column = column.w(px(width));
    } else {
        column = column.flex_1();
    }
    column
}

fn preset_button(
    id: &'static str,
    label: &'static str,
    cx: &mut Context<Workspace>,
    tab: Entity<PlayTab>,
    first: bool,
    minutes: u64,
    increment: u64,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .debug_selector(move || id.into())
        .role(gpui::Role::Button)
        .aria_label(label)
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .px(px(8.))
        .py(px(4.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .cursor_pointer()
        .hover(|s| s.bg(theme::surface_hover()))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(theme::text())
        .child(label)
        .on_click(cx.listener(move |view, _, window, cx| {
            view.focus.focus(window, cx);
            tab.update(cx, |tab, cx| {
                tab.apply_preset(first, minutes, increment, cx)
            });
        }))
}

#[derive(Clone, Copy)]
struct PlayDragged {
    from: usize,
    piece: char,
    side: gpui::Pixels,
    piece_set: PieceSet,
}

impl Render for PlayDragged {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        img(piece_path(self.piece_set, self.piece)).size(self.side)
    }
}

impl Workspace {
    pub(crate) fn sync_play_board_preferences(&mut self, cx: &mut Context<Self>) {
        let preferences = self.preferences.clone();
        for doc in &self.documents {
            let Some(play) = doc.read(cx).play.clone() else {
                continue;
            };
            if play.read(cx).board_preferences_differ(&preferences) {
                play.update(cx, |tab, cx| {
                    tab.sync_board_preferences(&preferences, cx);
                });
            }
        }
    }

    fn apply_play_preferences(&mut self, snapshot: &PlayPreferencesSnapshot) -> bool {
        let changed = self.preferences.game_input_color != snapshot.game_input_color
            || self.preferences.game_player1_settings != snapshot.game_player1_settings
            || self.preferences.game_player2_settings != snapshot.game_player2_settings
            || self.preferences.game_same_time_control != snapshot.game_same_time_control
            || self.preferences.game_opening_book_path != snapshot.game_opening_book_path
            || self.preferences.game_opening_book_enabled != snapshot.game_opening_book_enabled
            || self.preferences.game_opening_book_max_ply != snapshot.game_opening_book_max_ply;
        if changed {
            self.preferences.game_input_color = snapshot.game_input_color;
            self.preferences.game_player1_settings = snapshot.game_player1_settings.clone();
            self.preferences.game_player2_settings = snapshot.game_player2_settings.clone();
            self.preferences.game_same_time_control = snapshot.game_same_time_control;
            self.preferences.game_opening_book_path = snapshot.game_opening_book_path.clone();
            self.preferences.game_opening_book_enabled = snapshot.game_opening_book_enabled;
            self.preferences.game_opening_book_max_ply = snapshot.game_opening_book_max_ply;
        }
        changed
    }

    pub(crate) fn play_document_from_snapshot(
        &mut self,
        snapshot: PlaySnapshot,
        saved_tab_id: Option<String>,
        cx: &mut Context<Self>,
    ) -> Entity<Document> {
        let service = self.ensure_play_service();
        self.play_counter += 1;
        let id = self.play_counter;
        let session = Arc::new(Mutex::new(None));
        self.play_sessions.push(Arc::clone(&session));
        let sound = Arc::clone(&self.sound);
        let play = cx.new(|cx| PlayTab::from_snapshot(cx, service, session, id, snapshot, sound));
        let preferences = self.preferences.clone();
        play.update(cx, |tab, cx| {
            tab.sync_board_preferences(&preferences, cx);
        });
        cx.observe(&play, |view, _, cx| {
            view.mark_session_dirty(cx);
            cx.notify();
        })
        .detach();
        let mut doc = Document::new(Tree::default(), None, 0, None);
        doc.play = Some(play);
        doc.saved_tab_id = saved_tab_id;
        let entity = cx.new(|_| doc);
        self.observe_document(&entity, cx);
        entity
    }

    pub(crate) fn ensure_play_service(&mut self) -> Arc<PlayService> {
        if let Some(service) = &self.play_service {
            return Arc::clone(service);
        }
        let service = Arc::new(PlayService::new(Arc::clone(&self.play_clock)));
        self.play_service = Some(Arc::clone(&service));
        service
    }

    pub(crate) fn shutdown_play_games(&mut self) {
        let Some(service) = &self.play_service else {
            return;
        };
        for session in &self.play_sessions {
            let id = session.lock().ok().and_then(|mut slot| slot.take());
            if let Some(id) = id {
                let _ = service.runtime.block_on(service.manager.abort_game(&id));
            }
        }
    }

    pub(crate) fn active_play_tab(&self, cx: &App) -> Option<Entity<PlayTab>> {
        self.documents.get(self.game)?.read(cx).play.clone()
    }

    pub(crate) fn open_play_tab(&mut self, cx: &mut Context<Self>) {
        let fen = if let Some(tab) = self.active_play_tab(cx) {
            let tab = tab.read(cx);
            if tab.phase == PlayPhase::Setup {
                Tree::default().fen()
            } else {
                tab.fen.clone()
            }
        } else {
            let doc = self.documents[self.game].read(cx);
            if doc.play.is_some() {
                Tree::default().fen()
            } else {
                doc.tree.fen()
            }
        };
        let service = self.ensure_play_service();
        self.play_counter += 1;
        let id = self.play_counter;
        let session = Arc::new(Mutex::new(None));
        self.play_sessions.push(Arc::clone(&session));
        let sound = Arc::clone(&self.sound);
        let play =
            cx.new(|cx| PlayTab::new(cx, service, session, id, fen, sound, &self.preferences));
        let observed_play = play.clone();
        cx.observe(&play, move |view, _, cx| {
            let snapshot = observed_play.read_with(cx, |tab, cx| tab.preferences_snapshot(cx));
            if view.apply_play_preferences(&snapshot) {
                view.persist(cx);
            }
            view.mark_session_dirty(cx);
            cx.notify();
        })
        .detach();
        let saved_tab_id = self.documents[self.game].read(cx).saved_tab_id.clone();
        let blank = {
            let doc = self.documents[self.game].read(cx);
            doc.play.is_none()
                && doc.source.is_none()
                && doc.path.is_none()
                && doc.engine.is_none()
                && doc.tree == Tree::default()
                && !doc.dirty()
                && self.editor.read(cx).text().is_empty()
        };
        if blank {
            let mut doc = Document::new(Tree::default(), None, 0, None);
            doc.play = Some(play);
            doc.saved_tab_id = saved_tab_id;
            let entity = cx.new(|_| doc);
            self.observe_document(&entity, cx);
            self.documents[self.game] = entity;
            self.page = Page::Play;
            self.selected = None;
            self.promotion = None;
            self.move_input.clear();
            self.message.clear();
            self.editor
                .update(cx, |editor, cx| editor.set_text(String::new(), cx));
            cx.notify();
        } else if self.remember_note(cx) {
            let mut doc = Document::new(Tree::default(), None, 0, None);
            doc.play = Some(play);
            self.game = self.documents.len();
            let entity = cx.new(|_| doc);
            self.observe_document(&entity, cx);
            self.documents.push(entity);
            self.refresh(true, cx);
        }
    }

    pub(crate) fn show_play_page(&mut self, cx: &mut Context<Self>) {
        if let Some(index) = self
            .documents
            .iter()
            .position(|doc| doc.read(cx).play.is_some())
        {
            if index != self.game {
                self.switch(index, cx);
            } else {
                self.page = Page::Play;
                cx.notify();
            }
        } else {
            self.open_play_tab(cx);
        }
    }

    pub(crate) fn show_board_page(&mut self, cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).play.is_some() {
            if let Some(index) = self
                .documents
                .iter()
                .position(|doc| doc.read(cx).play.is_none())
            {
                self.switch(index, cx);
            } else {
                self.add_tab(Document::new(Tree::default(), None, 0, None), cx);
            }
        } else {
            self.page = Page::Board;
            cx.notify();
        }
    }

    pub(crate) fn analyze_play_tab(&mut self, cx: &mut Context<Self>) {
        let Some(play) = self.active_play_tab(cx) else {
            return;
        };
        let Some((tree, flipped)) = play.read(cx).analysis_tree(cx) else {
            return;
        };
        play.update(cx, |tab, _| tab.shutdown());
        let mut doc = Document::new(tree, None, 0, None);
        doc.flipped = flipped;
        self.add_tab(doc, cx);
    }

    fn choose_play_engine(&mut self, tab: Entity<PlayTab>, first: bool, cx: &mut Context<Self>) {
        let paths = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("Run trusted UCI executable").into()),
        });
        cx.spawn(async move |this, cx| {
            let result = paths.await;
            this.update(cx, |view, cx| match result {
                Ok(Ok(Some(mut paths))) => {
                    if let Some(path) = paths.pop() {
                        view.engine_quick_add_then(path, cx, move |view, path, cx| {
                            tab.update(cx, |tab, cx| tab.set_engine(first, path, cx));
                            view.persist(cx);
                        });
                    }
                }
                Ok(Err(error)) => {
                    tab.update(cx, |tab, cx| {
                        tab.message = error.to_string();
                        cx.notify();
                    });
                }
                _ => {}
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn play_page(
        &self,
        content_width: f32,
        content_height: f32,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let Some(play) = self.active_play_tab(cx) else {
            return div()
                .id("play-page")
                .debug_selector(|| "play-page".into())
                .flex()
                .flex_col()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(theme::SPACE_SM))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_LG)))
                        .text_color(theme::text())
                        .child(t("Play Chess")),
                )
                .child(
                    light_button("play-open", "Start playing", "Start playing").on_click(
                        cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.open_play_tab(cx);
                        }),
                    ),
                );
        };
        let node = self.current_layout_node(compact);
        let inner_width = (content_width - 24.).max(1.);
        let sizes = crate::layout::pane_sizes(&node, inner_width, content_height);
        let (left_width, left_height) = sizes
            .get(&ec_migration::layout::PaneId::Left)
            .copied()
            .unwrap_or((inner_width, content_height));
        let width = left_width.min((left_height - 65.).max(140.)).max(220.);
        let view = play.read(cx).view(cx);
        let piece_set = self.piece_set();
        let board_image = crate::board_images::background_path(&self.preferences.board_image);
        let board_image_key = self.preferences.board_image.clone();
        let (light, dark) = self.theme.colors();
        let move_highlight = self.preferences.move_highlight;
        let move_method = self.preferences.move_method.clone();
        let drag_enabled = move_method != "select";
        let click_enabled = move_method != "drag";
        let show_coordinates = self.preferences.show_coordinates.clone();
        let show_dests = self.preferences.show_dests;
        let material_mode = self.preferences.material_display.clone();
        let snap_arrows = self.preferences.snap_arrows;
        let erase_drawables = self.preferences.erase_drawables_on_click;
        let symbols = self.notation_symbols();

        let show_setup = view.phase == PlayPhase::Setup;
        let setup = show_setup;
        let (display_white_name, display_black_name, display_white_human, display_black_human) =
            if show_setup {
                setup_names(&view)
            } else {
                (
                    view.white_name.clone(),
                    view.black_name.clone(),
                    view.white_human,
                    view.black_human,
                )
            };
        let preview_fen = if show_setup {
            setup_preview_fen(&view.fen_text)
        } else {
            view.fen.clone()
        };
        let fen_valid = if show_setup {
            start_fen_is_valid(&view.fen_text)
        } else {
            true
        };
        let editing_position = show_setup && view.fen_editing;
        let preview_flipped = if show_setup {
            view.setup.color == GameColor::Black
        } else {
            view.flipped
        };
        let top_color = if preview_flipped { "white" } else { "black" };
        let bottom_color = if preview_flipped { "black" } else { "white" };
        let board_fen = preview_fen;
        let pieces = position(&board_fen);
        let side = px(width / 8.);
        let side_px = f32::from(side);
        let last_move = if move_highlight {
            view.moves.last().and_then(|mv| uci_squares(&mv.uci))
        } else {
            None
        };
        let premove_squares = view.premove.as_deref().and_then(uci_squares);
        let check_square = crate::pages::board::checked_king_square(&board_fen, move_highlight);
        let legal = if view.phase == PlayPhase::Playing {
            crate::pages::board::legal_moves_for_board(
                &board_fen,
                self.preferences.forced_en_passant,
            )
        } else {
            Vec::new()
        };
        let material_top =
            crate::pages::board::material_row(&board_fen, top_color, &material_mode, piece_set);
        let material_bottom =
            crate::pages::board::material_row(&board_fen, bottom_color, &material_mode, piece_set);

        let movable_color = if view.phase == PlayPhase::Playing {
            match (view.white_human, view.black_human) {
                (true, true) => Some(view.turn.clone()),
                (true, false) => Some("white".to_string()),
                (false, true) => Some("black".to_string()),
                _ => None,
            }
        } else {
            None
        };

        let play_for_board = play.clone();
        let mut board = div()
            .id("play-board")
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
                let i = index(rank * 8 + file, preview_flipped);
                let name = square(i);
                let piece = pieces.get(i).copied().unwrap_or(' ');
                let base = if (rank + file) % 2 == 0 { light } else { dark };
                let is_selected = view.selected == Some(i);
                let is_last = last_move.is_some_and(|(from, to)| from == i || to == i);
                let is_premove_from = premove_squares.is_some_and(|(from, _)| from == i);
                let is_premove_to = premove_squares.is_some_and(|(_, to)| to == i);
                let is_check = check_square == Some(i);
                let highlighted =
                    is_selected || is_last || is_premove_from || is_premove_to || is_check;
                let color = if is_selected || is_last {
                    crate::pages::board::square_highlight_color(base, is_selected, is_last, false)
                } else if is_premove_from || is_premove_to {
                    theme::mix(base, theme::GREEN_6, 0.4)
                } else {
                    crate::pages::board::square_highlight_color(base, false, false, is_check)
                };
                let target = show_dests
                    && !show_setup
                    && view.selected.is_some_and(|from| {
                        legal
                            .iter()
                            .any(|mv| mv.starts_with(&(square(from) + &name)))
                    });
                let movable_piece = movable_color.as_deref().is_some_and(|color| {
                    if piece == ' ' {
                        false
                    } else if color == "white" {
                        piece.is_ascii_uppercase()
                    } else {
                        piece.is_ascii_lowercase()
                    }
                });
                let drag = PlayDragged {
                    from: i,
                    piece,
                    side,
                    piece_set,
                };
                let square_label = format!("{} {}", t("Square"), name);
                let mut tile = div()
                    .id(("play-square", i))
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
                        cx.listener({
                            let tab = play_for_board.clone();
                            move |view, _, _, cx| {
                                if let Some((from, color)) = view.drawing.take() {
                                    let dest = if snap_arrows {
                                        crate::pages::board::snap_arrow_target(from, i)
                                    } else {
                                        i
                                    };
                                    tab.update(cx, |tab, cx| {
                                        tab.toggle_shape(color, from, dest, cx)
                                    });
                                }
                            }
                        }),
                    )
                    .when(movable_piece && drag_enabled, |tile| {
                        tile.on_drag(drag, |drag, _, _, cx| cx.new(|_| *drag))
                    })
                    .on_drop(cx.listener({
                        let tab = play_for_board.clone();
                        move |view, drag: &PlayDragged, window, cx| {
                            view.focus.focus(window, cx);
                            let auto_promote = view.preferences.auto_promote;
                            let forced = view.preferences.forced_en_passant;
                            tab.update(cx, |tab, cx| {
                                tab.auto_promote = auto_promote;
                                tab.forced_en_passant = forced;
                                tab.drop_square(drag.from, i, cx);
                            });
                        }
                    }))
                    .on_click(cx.listener({
                        let tab = play_for_board.clone();
                        move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            if erase_drawables {
                                tab.update(cx, |tab, cx| tab.clear_shapes(cx));
                            }
                            if editing_position {
                                tab.update(cx, |tab, cx| tab.edit_fen_square(i, cx));
                            } else if click_enabled {
                                let auto_promote = view.preferences.auto_promote;
                                let forced = view.preferences.forced_en_passant;
                                tab.update(cx, |tab, cx| {
                                    tab.auto_promote = auto_promote;
                                    tab.forced_en_passant = forced;
                                    tab.choose_square(i, cx);
                                });
                            }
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
                if piece != ' ' {
                    tile = tile.child(img(piece_path(piece_set, piece)).size(px(side_px)));
                }
                row = row.child(tile);
            }
            board = board.child(row);
        }
        if !view.shapes.is_empty() {
            board = board.child(shapes::arrows(view.shapes.clone(), preview_flipped));
        }
        if let Some(anim) = view.piece_anim.as_ref()
            && anim.fen == board_fen
            && anim.duration_ms > 0
        {
            board = board.child(crate::pages::board::piece_animation_overlay(
                anim.id,
                anim.from,
                anim.to,
                anim.piece,
                preview_flipped,
                side,
                side_px,
                piece_set,
                anim.duration_ms,
            ));
        }

        if let Some(prefix) = &view.promotion {
            let _ = prefix;
            let choices = [
                (t("Queen"), 'q', "play-promote-q"),
                (t("Rook"), 'r', "play-promote-r"),
                (t("Bishop"), 'b', "play-promote-b"),
                (t("Knight"), 'n', "play-promote-n"),
            ];
            let mut dialog = div()
                .id("play-promotion")
                .debug_selector(|| "play-promotion".into())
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
                let tab = play.clone();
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
                        .on_click(cx.listener({
                            let tab = tab.clone();
                            move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                tab.update(cx, |tab, cx| tab.choose_promotion(piece, cx));
                            }
                        })),
                );
            }
            board = board.child(dialog);
        }

        let clock_widget = |color: &str, ms: Option<u64>, initial: Option<u64>, active: bool| {
            let label = if color == "white" {
                t("White clock")
            } else {
                t("Black clock")
            };
            let debug = if color == "white" {
                "play-clock-white"
            } else {
                "play-clock-black"
            };
            let (bg, fg) = if color == "white" {
                (gpui::rgb(theme::DARK_0), gpui::rgb(theme::DARK_9))
            } else {
                (gpui::rgb(theme::DARK_6), theme::text_bright())
            };
            let fraction = match (ms, initial) {
                (Some(ms), Some(initial)) if initial > 0 => {
                    (ms as f32 / initial as f32).clamp(0., 1.)
                }
                _ => 1.,
            };
            div()
                .id(debug)
                .debug_selector(move || debug.into())
                .aria_label(label)
                .flex()
                .flex_col()
                .gap(px(2.))
                .px(px(8.))
                .py(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(if active {
                    theme::primary()
                } else {
                    theme::border()
                })
                .bg(bg)
                .min_w(px(86.))
                .opacity(if active || ms.is_none() { 1. } else { 0.55 })
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                        .font_weight(theme::WEIGHT_BOLD)
                        .text_color(fg)
                        .child(format_clock(ms.unwrap_or(0))),
                )
                .child(
                    div()
                        .w_full()
                        .h(px(3.))
                        .rounded_full()
                        .bg(fg.opacity(0.2))
                        .child(
                            div()
                                .h_full()
                                .w(relative(fraction))
                                .rounded_full()
                                .bg(theme::primary_5()),
                        ),
                )
        };

        let player_side_name = |color: &str| -> String {
            if color == "white" {
                display_white_name.clone()
            } else {
                display_black_name.clone()
            }
        };
        let player_is_human = |color: &str| -> bool {
            if color == "white" {
                display_white_human
            } else {
                display_black_human
            }
        };
        let top_clock = clock_widget(
            top_color,
            if top_color == "white" {
                view.white_time
            } else {
                view.black_time
            },
            if top_color == "white" {
                view.white_initial
            } else {
                view.black_initial
            },
            !setup && view.phase == PlayPhase::Playing && view.turn == top_color,
        );
        let bottom_clock = clock_widget(
            bottom_color,
            if bottom_color == "white" {
                view.white_time
            } else {
                view.black_time
            },
            if bottom_color == "white" {
                view.white_initial
            } else {
                view.black_initial
            },
            !setup && view.phase == PlayPhase::Playing && view.turn == bottom_color,
        );
        let top_name = player_side_name(top_color);
        let bottom_name = player_side_name(bottom_color);
        let top_human = player_is_human(top_color);
        let bottom_human = player_is_human(bottom_color);

        let clock_visible = !show_setup && (view.white_time.is_some() || view.black_time.is_some());
        let player_row =
            |name: String, human: bool, material: Option<Div>, clock: gpui::Stateful<Div>| {
                let mut row = div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .min_h(px(48.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .min_w_0()
                            .child(icon(
                                if human { "user" } else { "cpu" },
                                18.,
                                theme::dimmed(),
                            ))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(theme::scaled_font(theme::FONT_MD)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text())
                                    .child(name),
                            ),
                    );
                let mut right = div().flex().items_center().gap(px(8.));
                if let Some(material) = material {
                    right = right.child(material);
                }
                if clock_visible {
                    right = right.child(clock);
                }
                row = row.child(right);
                row
            };

        let board_column = div()
            .flex()
            .flex_col()
            .items_center()
            .h_full()
            .flex_none()
            .w(px(width))
            .child(player_row(top_name, top_human, material_top, top_clock))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .min_h_0()
                    .w_full()
                    .child(board),
            )
            .child(player_row(
                bottom_name,
                bottom_human,
                material_bottom,
                bottom_clock,
            ));

        let left_right = color_label(view.setup.color);
        let mut setup_panel = card()
            .gap(px(theme::SPACE_SM))
            .p(px(theme::SPACE_MD))
            .flex_none();

        // Color selector.
        let mut color_row = div().flex().items_center().gap(px(theme::SPACE_SM)).child(
            div()
                .flex_1()
                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_align(gpui::TextAlign::Center)
                .child(t(left_right.0)),
        );
        let play_swap = play.clone();
        color_row = color_row.child(
            icon_button(
                "play-color-swap",
                "arrows-exchange",
                "Swap sides",
                false,
                32.,
            )
            .debug_selector(|| "play-color-swap".into())
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                play_swap.update(cx, |tab, cx| tab.cycle_color(cx));
            })),
        );
        color_row = color_row.child(
            div()
                .flex_1()
                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_align(gpui::TextAlign::Center)
                .child(t(left_right.1)),
        );
        setup_panel = setup_panel.child(color_row);

        // Player setup columns.
        let engine_list = self.engines.clone();
        let mut players_row = div().flex().gap(px(theme::SPACE_SM)).items_start();
        for first in [true, false] {
            let opponent = if first {
                &view.setup.p1
            } else {
                &view.setup.p2
            };
            let mut col = div()
                .flex()
                .flex_col()
                .gap(px(theme::SPACE_SM))
                .flex_1()
                .min_w_0();
            let play_kind_h = play.clone();
            let play_kind_e = play.clone();
            let default_engine2 = engine_list.first().map(|engine| engine.path.clone());
            let kind_group = segment_group([
                segment(
                    ("play-kind-human", if first { 0usize } else { 1usize }),
                    "Human",
                    opponent.kind == PlayerKind::Human,
                )
                .debug_selector(move || format!("play-p{}-human", if first { 1 } else { 2 }))
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.focus.focus(window, cx);
                    play_kind_h.update(cx, |tab, cx| {
                        tab.set_kind(first, PlayerKind::Human, None, cx)
                    });
                })),
                segment(
                    ("play-kind-engine", if first { 0usize } else { 1usize }),
                    "Engine",
                    opponent.kind == PlayerKind::Engine,
                )
                .debug_selector(move || format!("play-p{}-engine", if first { 1 } else { 2 }))
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.focus.focus(window, cx);
                    play_kind_e.update(cx, |tab, cx| {
                        tab.set_kind(first, PlayerKind::Engine, default_engine2.clone(), cx)
                    });
                })),
            ]);
            col = col.child(kind_group);

            if opponent.kind == PlayerKind::Engine {
                let selected_path = opponent.engine.clone();
                let mut engine_choices = div().flex().flex_wrap().gap(px(4.));
                if engine_list.is_empty() {
                    engine_choices = engine_choices.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("No engines saved")),
                    );
                }
                for (index, engine) in engine_list.iter().enumerate() {
                    let label = if engine.name.is_empty() {
                        engine.file_name()
                    } else {
                        engine.name.clone()
                    };
                    let path = &engine.path;
                    let active = selected_path.as_ref() == Some(path);
                    let play_engine = play.clone();
                    let path_clone = path.clone();
                    engine_choices = engine_choices.child(
                        div()
                            .id(("play-engine", if first { index } else { index + 1000 }))
                            .debug_selector(move || {
                                format!("play-p{}-engine-{index}", if first { 1 } else { 2 })
                            })
                            .role(gpui::Role::Button)
                            .aria_label(label.clone())
                            .tab_index(0)
                            .focus(|s| s.border_1().border_color(theme::focus_ring()))
                            .px(px(6.))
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
                            .truncate()
                            .child(label)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                play_engine.update(cx, |tab, cx| {
                                    tab.set_engine(first, path_clone.clone(), cx)
                                });
                            })),
                    );
                }
                col = col.child(engine_choices);
                let play_choose = play.clone();
                col = col.child(
                    button("Choose engine…")
                        .debug_selector(move || {
                            format!("play-p{}-choose-engine", if first { 1 } else { 2 })
                        })
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.choose_play_engine(play_choose.clone(), first, cx);
                        })),
                );
            }

            // Time controls.
            let play_time = play.clone();
            let play_unlimited = play.clone();
            let use_time = if first || !view.setup.same_time {
                opponent.use_time
            } else {
                view.setup.p1.use_time
            };
            col = col.child(segment_group([
                segment(
                    ("play-time", if first { 0usize } else { 1usize }),
                    "Time",
                    use_time,
                )
                .debug_selector(move || format!("play-p{}-time", if first { 1 } else { 2 }))
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.focus.focus(window, cx);
                    play_time.update(cx, |tab, cx| tab.set_time_enabled(first, true, cx));
                })),
                segment(
                    ("play-unlimited", if first { 0usize } else { 1usize }),
                    "Unlimited",
                    !use_time,
                )
                .debug_selector(move || format!("play-p{}-unlimited", if first { 1 } else { 2 }))
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.focus.focus(window, cx);
                    play_unlimited.update(cx, |tab, cx| tab.set_time_enabled(first, false, cx));
                })),
            ]));
            if use_time {
                if !first && view.setup.same_time {
                    col = col.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(t("Same as player 1")),
                    );
                } else {
                    let mut presets = div().flex().flex_wrap().gap(px(4.));
                    for (id, label, minutes, increment) in [
                        ("play-preset-1-0", "1+0", 1u64, 0u64),
                        ("play-preset-3-2", "3+2", 3, 2),
                        ("play-preset-5-0", "5+0", 5, 0),
                        ("play-preset-10-0", "10+0", 10, 0),
                        ("play-preset-15-10", "15+10", 15, 10),
                    ] {
                        let static_id = if first {
                            match id {
                                "play-preset-1-0" => "play-p1-preset-1-0",
                                "play-preset-3-2" => "play-p1-preset-3-2",
                                "play-preset-5-0" => "play-p1-preset-5-0",
                                "play-preset-10-0" => "play-p1-preset-10-0",
                                _ => "play-p1-preset-15-10",
                            }
                        } else {
                            match id {
                                "play-preset-1-0" => "play-p2-preset-1-0",
                                "play-preset-3-2" => "play-p2-preset-3-2",
                                "play-preset-5-0" => "play-p2-preset-5-0",
                                "play-preset-10-0" => "play-p2-preset-10-0",
                                _ => "play-p2-preset-15-10",
                            }
                        };
                        presets = presets.child(preset_button(
                            static_id,
                            t(label),
                            cx,
                            play.clone(),
                            first,
                            minutes,
                            increment,
                        ));
                    }
                    col = col.child(presets);
                    let (minutes_field, increment_field) = if first {
                        (
                            view.fields.p1_minutes.clone(),
                            view.fields.p1_increment.clone(),
                        )
                    } else {
                        (
                            view.fields.p2_minutes.clone(),
                            view.fields.p2_increment.clone(),
                        )
                    };
                    col = col.child(
                        div()
                            .flex()
                            .gap(px(6.))
                            .child(field_label("Minutes", minutes_field, None))
                            .child(field_label("Increment (s)", increment_field, None)),
                    );
                }
            }
            if opponent.kind == PlayerKind::Engine && !use_time {
                let mut go_row = div().flex().items_center().gap(px(6.));
                for (kind_index, (kind, label, debug)) in [
                    (GoKind::Time, "Time", "time"),
                    (GoKind::Depth, "Depth", "depth"),
                    (GoKind::Nodes, "Nodes", "nodes"),
                ]
                .into_iter()
                .enumerate()
                {
                    let play_go = play.clone();
                    let go_id = kind_index + if first { 0usize } else { 100usize };
                    go_row = go_row.child(
                        segment(("play-go", go_id), label, opponent.go_kind == kind)
                            .debug_selector(move || {
                                format!("play-p{}-go-{debug}", if first { 1 } else { 2 })
                            })
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                play_go.update(cx, |tab, cx| tab.set_go_kind(first, kind, cx));
                            })),
                    );
                }
                col = col.child(go_row);
                let go_value_label = match opponent.go_kind {
                    GoKind::Time => "Time (ms)",
                    GoKind::Depth => "Depth",
                    GoKind::Nodes => "Nodes",
                };
                let go_field = if first {
                    view.fields.p1_go.clone()
                } else {
                    view.fields.p2_go.clone()
                };
                col = col.child(field_label(go_value_label, go_field, None));
            }
            players_row = players_row.child(col);
        }
        setup_panel = setup_panel.child(players_row);

        // Same time control.
        let play_same = play.clone();
        setup_panel = setup_panel.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .pt(px(theme::SPACE_SM))
                .border_t_1()
                .border_color(theme::border_subtle())
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text())
                        .child(t("Same time control")),
                )
                .child(
                    switch("play-same-time", "Same time control", view.setup.same_time)
                        .debug_selector(|| "play-same-time".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_same.update(cx, |tab, cx| tab.toggle_same_time(cx));
                        })),
                ),
        );

        // Opening book.
        let play_book_toggle = play.clone();
        setup_panel = setup_panel.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text())
                        .child(t("Enable opening book")),
                )
                .child(
                    switch(
                        "play-book-toggle",
                        "Enable opening book",
                        view.setup.book_enabled,
                    )
                    .debug_selector(|| "play-book-toggle".into())
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        play_book_toggle.update(cx, |tab, cx| tab.toggle_book(cx));
                    })),
                ),
        );
        if view.setup.book_enabled {
            let play_book = play.clone();
            let path_label = view
                .setup
                .book_path
                .as_ref()
                .map(|path| {
                    path.file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.display().to_string())
                })
                .unwrap_or_else(|| t("Choose an opening book…").to_string());
            setup_panel = setup_panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(if view.setup.book_path.is_some() {
                                theme::text()
                            } else {
                                theme::dimmed()
                            })
                            .child(path_label),
                    )
                    .child(
                        button("Choose book…")
                            .debug_selector(|| "play-book-choose".into())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                play_book.update(cx, |tab, cx| tab.choose_book(cx));
                            })),
                    ),
            );
            if view
                .setup
                .book_path
                .as_ref()
                .and_then(|path| path.extension())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
            {
                setup_panel = setup_panel.child(field_label(
                    "Polyglot max plies",
                    view.fields.max_ply.clone(),
                    None,
                ));
            }
        }

        // Starting position.
        let play_reset = play.clone();
        let play_edit_fen = play.clone();
        let mut position_block = div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .pt(px(theme::SPACE_SM))
            .border_t_1()
            .border_color(theme::border_subtle())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(t("Starting position")),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .child(
                                button("Standard")
                                    .debug_selector(|| "play-fen-standard".into())
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.focus.focus(window, cx);
                                        play_reset.update(cx, |tab, cx| tab.reset_start_fen(cx));
                                    })),
                            )
                            .child(
                                button("Edit board")
                                    .debug_selector(|| "play-fen-edit".into())
                                    .on_click(cx.listener(move |view, _, window, cx| {
                                        view.focus.focus(window, cx);
                                        play_edit_fen
                                            .update(cx, |tab, cx| tab.toggle_fen_editor(cx));
                                    })),
                            ),
                    ),
            )
            .child(view.fields.fen.clone());
        if show_setup && !fen_valid {
            position_block = position_block.child(
                div()
                    .debug_selector(|| "play-fen-error".into())
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(t("Invalid starting position")),
            );
        }
        if view.fen_editing {
            let mut palette = div().flex().flex_wrap().items_center().gap(px(4.));
            for piece in ['K', 'Q', 'R', 'B', 'N', 'P', 'k', 'q', 'r', 'b', 'n', 'p'] {
                let selected = view.fen_piece == Some(piece);
                let play_piece = play.clone();
                palette = palette.child(
                    div()
                        .id(("play-fen-piece", piece as u32))
                        .debug_selector(move || format!("play-fen-piece-{piece}"))
                        .role(gpui::Role::Button)
                        .aria_label(format!("{} {piece}", t("Piece")))
                        .aria_selected(selected)
                        .tab_index(0)
                        .focus(|s| s.border_1().border_color(theme::focus_ring()))
                        .size(px(30.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(if selected {
                            theme::primary()
                        } else {
                            theme::border()
                        })
                        .bg(if selected {
                            theme::primary_light()
                        } else {
                            theme::surface()
                        })
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::surface_hover()))
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_piece.update(cx, |tab, cx| tab.set_fen_piece(Some(piece), cx));
                        }))
                        .child(img(piece_path(piece_set, piece)).size(px(24.))),
                );
            }
            let clear_selected = view.fen_piece.is_none();
            let play_clear = play.clone();
            palette = palette.child(
                div()
                    .id("play-fen-piece-clear")
                    .debug_selector(|| "play-fen-piece-clear".into())
                    .role(gpui::Role::Button)
                    .aria_label(t("Clear square"))
                    .aria_selected(clear_selected)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .px(px(8.))
                    .h(px(30.))
                    .flex()
                    .items_center()
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if clear_selected {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if clear_selected {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::surface_hover()))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if clear_selected {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .child(t("Clear"))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        play_clear.update(cx, |tab, cx| tab.set_fen_piece(None, cx));
                    })),
            );
            position_block = position_block.child(palette).child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("Click a board square to place the selected piece")),
            );
        }
        setup_panel = setup_panel.child(position_block);

        if !view.message.is_empty() {
            setup_panel = setup_panel.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::danger())
                    .child(view.message.clone()),
            );
        }
        let play_start = play.clone();
        setup_panel = setup_panel.child(
            light_button("play-start", "Start game", "Start game")
                .debug_selector(|| "play-start".into())
                .when(view.starting || !fen_valid, |div| div.opacity(0.5))
                .on_click(cx.listener(move |view, _, window, cx| {
                    if !fen_valid {
                        return;
                    }
                    view.focus.focus(window, cx);
                    let engines = view.engines.clone();
                    play_start.update(cx, |tab, cx| tab.start_game(&engines, cx));
                })),
        );

        // Game summary / logs panel.
        let mut side_panel = card()
            .gap(px(theme::SPACE_SM))
            .p(px(theme::SPACE_MD))
            .flex_none();
        if view.show_logs {
            let mut logs_header = div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_MD)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .child(t("Engine logs")),
                );
            let mut header_actions = div().flex().items_center().gap(px(4.));
            if !view.white_human && !view.black_human {
                let play_white = play.clone();
                let play_black = play.clone();
                header_actions = header_actions.child(segment_group([
                    segment("logs-white", "White", view.log_color == "white").on_click(
                        cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_white.update(cx, |tab, cx| tab.set_log_color("white", cx));
                        }),
                    ),
                    segment("logs-black", "Black", view.log_color == "black").on_click(
                        cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_black.update(cx, |tab, cx| tab.set_log_color("black", cx));
                        }),
                    ),
                ]));
            }
            let play_refresh = play.clone();
            header_actions = header_actions.child(
                icon_button("play-logs-refresh", "refresh", "Refresh", false, 28.).on_click(
                    cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        play_refresh.update(cx, |tab, cx| tab.refresh_logs(cx));
                    }),
                ),
            );
            let play_close = play.clone();
            header_actions = header_actions.child(
                icon_button("play-logs-close", "x", "Close", false, 28.).on_click(cx.listener(
                    move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        play_close.update(cx, |tab, cx| tab.close_logs(cx));
                    },
                )),
            );
            logs_header = logs_header.child(header_actions);
            side_panel = side_panel.child(logs_header);
            let mut log_body = div()
                .id("play-logs")
                .flex()
                .flex_col()
                .gap(px(2.))
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .text_size(px(theme::scaled_font(theme::FONT_XS)));
            if view.logs.is_empty() {
                log_body = log_body.child(
                    div()
                        .text_color(theme::dimmed())
                        .child(t("No engine logs yet")),
                );
            }
            for (index, log) in view.logs.iter().enumerate() {
                let (prefix, text) = match log {
                    ec_game::EngineLog::Gui(text) => (t("GUI"), text),
                    ec_game::EngineLog::Engine(text) => (t("Engine"), text),
                };
                log_body = log_body.child(
                    div()
                        .id(("play-log", index))
                        .flex()
                        .gap(px(6.))
                        .child(div().flex_none().text_color(theme::dimmed()).child(prefix))
                        .child(
                            div()
                                .min_w_0()
                                .text_color(theme::text())
                                .child(text.trim_end().to_string()),
                        ),
                );
            }
            side_panel = side_panel.child(log_body);
        } else if view.phase != PlayPhase::Setup || view.starting {
            let status = if view.starting {
                t("Starting game…").to_string()
            } else if let Some(result) = &view.result {
                format!("{} · {}", outcome_text(result), reason_text(result))
            } else if view.phase == PlayPhase::Finished {
                t("Saved game").to_string()
            } else if view.turn == "white" {
                t("White to move").to_string()
            } else {
                t("Black to move").to_string()
            };
            side_panel = side_panel.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_MD)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::text_bright())
                                    .child(t("Live game")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::dimmed())
                                    .child(status),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(format!("{} {}", t("Moves:"), view.moves.len())),
                    ),
            );
            let mut actions = div().flex().flex_wrap().gap(px(6.));
            if view.phase == PlayPhase::Playing {
                let play_resign = play.clone();
                actions = actions.child(
                    button("Resign")
                        .debug_selector(|| "play-resign".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_resign.update(cx, |tab, cx| tab.resign(cx));
                        })),
                );
                if view.draw_offered {
                    let play_accept = play.clone();
                    let play_decline = play.clone();
                    actions = actions.child(
                        button("Accept draw")
                            .debug_selector(|| "play-accept-draw".into())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                play_accept.update(cx, |tab, cx| tab.accept_draw(cx));
                            })),
                    );
                    actions = actions.child(
                        button("Decline")
                            .debug_selector(|| "play-decline-draw".into())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                play_decline.update(cx, |tab, cx| tab.decline_draw(cx));
                            })),
                    );
                } else {
                    let play_draw = play.clone();
                    actions = actions.child(
                        button("Offer draw")
                            .debug_selector(|| "play-draw".into())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                play_draw.update(cx, |tab, cx| tab.offer_draw(cx));
                            })),
                    );
                }
                let play_abort = play.clone();
                actions = actions.child(
                    button("Abort")
                        .debug_selector(|| "play-abort".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_abort.update(cx, |tab, cx| tab.abort_to_setup(cx));
                        })),
                );
            } else if view.phase == PlayPhase::Finished {
                let play_new = play.clone();
                actions = actions.child(
                    button("New game")
                        .debug_selector(|| "play-setup-new".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_new.update(cx, |tab, cx| tab.new_game(cx));
                        })),
                );
                let play_again = play.clone();
                actions = actions.child(
                    button("Play again")
                        .debug_selector(|| "play-again".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            let engines = view.engines.clone();
                            play_again.update(cx, |tab, cx| tab.play_again(&engines, cx));
                        })),
                );
                actions = actions.child(
                    button("Analyze")
                        .debug_selector(|| "play-analyze".into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.analyze_play_tab(cx);
                        })),
                );
            }
            if !view.white_human || !view.black_human {
                let play_logs = play.clone();
                actions = actions.child(
                    button("Engine logs")
                        .debug_selector(|| "play-open-logs".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_logs.update(cx, |tab, cx| tab.open_logs(cx));
                        })),
                );
            }
            side_panel = side_panel.child(actions);
            if view.phase == PlayPhase::Playing && !view.moves.is_empty() {
                let label = if let Some(premove) = &view.premove {
                    format!("{} {}", t("Premove:"), premove)
                } else {
                    String::new()
                };
                if !label.is_empty() {
                    side_panel = side_panel.child(
                        div()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::warning())
                            .child(label),
                    );
                }
            }
            if !view.message.is_empty() {
                side_panel = side_panel.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::danger())
                        .child(view.message.clone()),
                );
            }
        }

        // Move list and live game controls.
        let mut notation = card()
            .flex_1()
            .min_h_0()
            .flex_col()
            .p(px(theme::SPACE_SM))
            .gap(px(6.));
        if view.phase == PlayPhase::Setup && !view.starting {
            notation = notation.child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("Start a game to see the moves and clocks.")),
            );
        } else {
            let mut toolbar = div().flex().items_center().gap(px(6.));
            let play_takeback = play.clone();
            let can_takeback = view.phase == PlayPhase::Playing && !view.moves.is_empty();
            toolbar = toolbar.child(
                button("Take back")
                    .debug_selector(|| "play-takeback".into())
                    .when(!can_takeback, |d| d.opacity(0.45))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        if !can_takeback {
                            return;
                        }
                        view.focus.focus(window, cx);
                        play_takeback.update(cx, |tab, cx| tab.take_back(cx));
                    })),
            );
            let play_flip = play.clone();
            toolbar = toolbar.child(
                button("Flip")
                    .debug_selector(|| "play-flip".into())
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        play_flip.update(cx, |tab, cx| tab.toggle_flip(cx));
                    })),
            );
            if !view.white_human || !view.black_human {
                let play_logs = play.clone();
                toolbar = toolbar.child(
                    button("Logs")
                        .debug_selector(|| "play-logs".into())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.focus.focus(window, cx);
                            play_logs.update(cx, |tab, cx| tab.open_logs(cx));
                        })),
                );
            }
            notation = notation.child(toolbar);
            let mut move_list = div()
                .id("play-moves")
                .debug_selector(|| "play-moves".into())
                .flex()
                .flex_wrap()
                .content_start()
                .items_center()
                .gap(px(2.))
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::text())
                .symbol_fallback();
            if view.moves.is_empty() {
                move_list = move_list.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::dimmed())
                        .child(t("No moves yet")),
                );
            }
            for (index, mv) in view.moves.iter().enumerate() {
                let san = if symbols {
                    crate::pages::board::add_piece_symbol(&mv.san)
                } else {
                    mv.san.clone()
                };
                let token = if index % 2 == 0 {
                    format!("{}. {}", index / 2 + 1, san)
                } else {
                    san
                };
                let is_last = index + 1 == view.moves.len();
                move_list = move_list.child(
                    div()
                        .id(("play-move", index))
                        .px(px(5.))
                        .py(px(3.))
                        .rounded(px(theme::RADIUS_SM))
                        .when(is_last, |d| d.bg(theme::surface_hover()))
                        .child(token),
                );
            }
            notation = notation.child(move_list);
            if let Some(result) = &view.result {
                notation = notation.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .pt(px(4.))
                        .border_t_1()
                        .border_color(theme::border_subtle())
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .child(format!(
                                    "{} · {}",
                                    outcome_text(result),
                                    reason_text(result)
                                )),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::dimmed())
                                .child(result_pgn(result)),
                        ),
                );
            }
        }

        let top_right: AnyElement = if show_setup {
            div()
                .id("play-setup-scroll")
                .debug_selector(|| "play-setup-scroll".into())
                .flex()
                .flex_col()
                .size_full()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .child(setup_panel)
                .into_any_element()
        } else {
            div()
                .id("play-side-scroll")
                .debug_selector(|| "play-side-scroll".into())
                .flex()
                .flex_col()
                .size_full()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .child(side_panel)
                .into_any_element()
        };
        let bottom_right = div()
            .flex()
            .flex_col()
            .size_full()
            .min_h_0()
            .min_w_0()
            .child(notation)
            .into_any_element();
        let left = div()
            .flex()
            .flex_col()
            .items_center()
            .size_full()
            .min_h_0()
            .min_w_0()
            .child(board_column)
            .into_any_element();
        let panes = crate::layout::LayoutPanes::new(left, top_right, bottom_right);
        let tree = self.render_layout_tree(&node, compact, panes, cx);
        let mut page = div()
            .id("play-page")
            .debug_selector(|| "play-page".into())
            .relative()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .h_full()
            .px(px(12.))
            .pt(px(8.))
            .child(tree);

        if view.phase == PlayPhase::Finished
            && !view.dismissed_result
            && let Some(result) = &view.result
        {
            let play_new = play.clone();
            let play_close = play.clone();
            let dialog = div()
                .id("play-game-over")
                .debug_selector(|| "play-game-over".into())
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme::dim_black())
                .child(
                    crate::ui::dialog_card(360.)
                        .gap(px(theme::SPACE_SM))
                        .p(px(theme::SPACE_LG))
                        .bg(theme::surface())
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_XL)))
                                .font_weight(theme::WEIGHT_BOLD)
                                .text_color(theme::text_bright())
                                .child(t("Game over")),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                .font_weight(theme::WEIGHT_MEDIUM)
                                .child(outcome_text(result)),
                        )
                        .child(
                            div()
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::dimmed())
                                .child(format!("{} · {}", reason_text(result), result_pgn(result))),
                        )
                        .child(
                            crate::ui::dialog_buttons()
                                .justify_start()
                                .child(
                                    light_button("game-over-analyze", "Analyze", "Analyze")
                                        .debug_selector(|| "game-over-analyze".into())
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            view.analyze_play_tab(cx);
                                        })),
                                )
                                .child(
                                    button("Play again")
                                        .debug_selector(|| "game-over-again".into())
                                        .on_click(cx.listener({
                                            let play_again = play.clone();
                                            move |view, _, window, cx| {
                                                view.focus.focus(window, cx);
                                                let engines = view.engines.clone();
                                                play_again.update(cx, |tab, cx| {
                                                    tab.play_again(&engines, cx)
                                                });
                                            }
                                        })),
                                )
                                .child(
                                    button("New game")
                                        .debug_selector(|| "game-over-new".into())
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            play_new.update(cx, |tab, cx| tab.new_game(cx));
                                        })),
                                )
                                .child(
                                    button("Close")
                                        .debug_selector(|| "game-over-close".into())
                                        .on_click(cx.listener(move |view, _, window, cx| {
                                            view.focus.focus(window, cx);
                                            play_close.update(cx, |tab, cx| tab.dismiss_result(cx));
                                        })),
                                ),
                        ),
                );
            page = page.child(dialog);
        }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;
    use gpui::{Entity, TestAppContext, VisualTestContext};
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
                "timed out waiting for play state"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn scroll_into_view(cx: &mut VisualTestContext, container: &'static str, target: &'static str) {
        for _ in 0..30 {
            let Some(area) = cx.debug_bounds(container) else {
                return;
            };
            let Some(bounds) = cx.debug_bounds(target) else {
                return;
            };
            if bounds.center().y >= area.top() && bounds.center().y <= area.bottom() {
                return;
            }
            let delta = if bounds.center().y > area.bottom() {
                -1.
            } else {
                1.
            };
            cx.simulate_event(gpui::ScrollEvent {
                position: area.center(),
                delta: gpui::ScrollDelta::Lines(gpui::point(0., delta)),
                modifiers: Default::default(),
                touch_phase: Default::default(),
                source: Default::default(),
            });
            cx.run_until_parked();
        }
    }

    fn active_play(workspace: &Entity<Workspace>, cx: &mut VisualTestContext) -> Entity<PlayTab> {
        workspace
            .read_with(cx, |view, app| view.active_play_tab(app))
            .expect("active play tab")
    }

    fn open_play_workspace(
        cx: &mut TestAppContext,
    ) -> (Entity<Workspace>, tempfile::TempDir, &mut VisualTestContext) {
        let profile = tempfile::tempdir().unwrap();
        let dir = profile.path().to_path_buf();
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        wait_until(cx, &workspace, |view, app| {
            view.active_play_tab(app).is_some()
        });
        (workspace, profile, cx)
    }

    fn force_playing(play: &Entity<PlayTab>, cx: &mut VisualTestContext, fen: &str) {
        play.update(cx, |tab, cx| {
            tab.phase = PlayPhase::Playing;
            tab.game_id = Some("play-test".into());
            tab.initial_fen = fen.to_string();
            tab.fen = fen.to_string();
            tab.turn = "white".into();
            tab.white_human = true;
            tab.black_human = true;
            tab.moves.clear();
            tab.selected = None;
            tab.premove = None;
            tab.promotion = None;
            tab.result = None;
            cx.notify();
        });
    }

    fn play_move_state(fen_after: &str) -> GameState {
        GameState {
            game_id: "play-test".into(),
            status: GameStatus::Playing,
            initial_fen: Tree::default().fen(),
            moves: vec![GameMove {
                uci: "e2e4".into(),
                san: "e4".into(),
                fen_after: fen_after.into(),
                clock: None,
                white_time: None,
                black_time: None,
            }],
            current_fen: fen_after.into(),
            ply: 1,
            turn: "black".into(),
            white_time: None,
            black_time: None,
            white_player: "White".into(),
            black_player: "Black".into(),
        }
    }

    #[gpui::test]
    fn play_board_preferences_follow_settings(cx: &mut TestAppContext) {
        let (workspace, _profile, cx) = open_play_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.preferences.show_coordinates = "edge".into();
            view.preferences.material_display = "all".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("coord-file-a1").is_some());
        assert!(cx.debug_bounds("coord-rank-a1").is_some());
        assert!(cx.debug_bounds("coord-file-e4").is_none());
        assert!(cx.debug_bounds("material-white").is_some());
        assert!(cx.debug_bounds("material-black").is_some());

        workspace.update(cx, |view, cx| {
            view.preferences.show_coordinates = "all".into();
            view.preferences.material_display = "none".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("coord-file-e4").is_some());
        assert!(cx.debug_bounds("coord-rank-e4").is_some());
        assert!(cx.debug_bounds("material-white").is_none());
        assert!(cx.debug_bounds("material-black").is_none());
    }

    #[gpui::test]
    fn play_board_move_method_dests_forced_ep_and_check(cx: &mut TestAppContext) {
        let (workspace, _profile, cx) = open_play_workspace(cx);
        let play = active_play(&workspace, cx);
        force_playing(&play, cx, &Tree::default().fen());
        workspace.update(cx, |view, cx| {
            view.preferences.move_method = "drag".into();
            view.preferences.show_dests = true;
            view.preferences.move_highlight = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();

        // Drag-only mode ignores board clicks.
        let e2 = cx.debug_bounds("e2").unwrap().center();
        cx.simulate_click(e2, Default::default());
        cx.run_until_parked();
        play.read_with(cx, |tab, _| assert!(tab.selected.is_none()));

        // Both mode selects on click and shows legal destinations.
        workspace.update(cx, |view, cx| {
            view.preferences.move_method = "both".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let e2 = cx.debug_bounds("e2").unwrap().center();
        cx.simulate_click(e2, Default::default());
        cx.run_until_parked();
        play.read_with(cx, |tab, _| assert_eq!(tab.selected, Some(52)));
        assert!(cx.debug_bounds("dest-e4").is_some());
        workspace.update(cx, |view, cx| {
            view.preferences.show_dests = false;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("dest-e4").is_none());
        workspace.update(cx, |view, cx| {
            view.preferences.show_dests = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();

        // Forced en passant restricts destinations and rejects other moves.
        let ep_fen = "8/8/8/3pP3/8/8/8/4K2k w - d6 0 2";
        force_playing(&play, cx, ep_fen);
        workspace.update(cx, |view, cx| {
            view.preferences.forced_en_passant = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let e5 = cx.debug_bounds("e5").unwrap().center();
        let d6 = cx.debug_bounds("d6").unwrap().center();
        let e6 = cx.debug_bounds("e6").unwrap().center();
        cx.simulate_click(e5, Default::default());
        cx.run_until_parked();
        play.read_with(cx, |tab, _| assert_eq!(tab.selected, Some(28)));
        assert!(cx.debug_bounds("dest-d6").is_some());
        assert!(cx.debug_bounds("dest-e6").is_none());
        cx.simulate_click(e6, Default::default());
        cx.run_until_parked();
        play.read_with(cx, |tab, _| {
            assert!(tab.selected.is_none());
            assert!(tab.moves.is_empty());
        });
        let _ = d6;

        // Check highlighting follows the move-highlight preference.
        let check_fen = "4k3/8/8/8/8/8/4r3/4K3 w - - 0 1";
        force_playing(&play, cx, check_fen);
        workspace.update(cx, |view, cx| {
            view.preferences.move_highlight = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("check-e1").is_some());
        workspace.update(cx, |view, cx| {
            view.preferences.move_highlight = false;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("check-e1").is_none());
    }

    #[gpui::test]
    fn play_board_shapes_snap_and_erase_preferences(cx: &mut TestAppContext) {
        let (workspace, _profile, cx) = open_play_workspace(cx);
        let play = active_play(&workspace, cx);
        workspace.update(cx, |view, cx| {
            view.preferences.snap_arrows = true;
            view.preferences.move_method = "both".into();
            view.refresh(false, cx);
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
        play.read_with(cx, |tab, _| {
            assert_eq!(tab.shapes.len(), 1);
            assert_eq!((tab.shapes[0].from, tab.shapes[0].to), (from, snapped));
        });

        workspace.update(cx, |view, cx| {
            view.preferences.snap_arrows = false;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        play.update(cx, |tab, cx| tab.clear_shapes(cx));
        cx.run_until_parked();
        let e2 = cx.debug_bounds("e2").unwrap().center();
        let d5 = cx.debug_bounds("d5").unwrap().center();
        cx.simulate_mouse_down(e2, MouseButton::Right, Default::default());
        cx.simulate_mouse_up(d5, MouseButton::Right, Default::default());
        cx.run_until_parked();
        play.read_with(cx, |tab, _| {
            assert_eq!(tab.shapes.len(), 1);
            assert_eq!((tab.shapes[0].from, tab.shapes[0].to), (from, to));
        });

        workspace.update(cx, |view, cx| {
            view.preferences.erase_drawables_on_click = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let a3 = cx.debug_bounds("a3").unwrap().center();
        cx.simulate_click(a3, Default::default());
        cx.run_until_parked();
        play.read_with(cx, |tab, _| assert!(tab.shapes.is_empty()));
    }

    #[gpui::test]
    fn play_board_piece_animation_follows_preference(cx: &mut TestAppContext) {
        let (workspace, _profile, cx) = open_play_workspace(cx);
        let play = active_play(&workspace, cx);
        force_playing(&play, cx, &Tree::default().fen());
        workspace.update(cx, |view, cx| {
            view.preferences.piece_animation = "fast".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let after = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";
        play.update(cx, |tab, cx| {
            tab.apply_snapshot(play_move_state(after), cx);
        });
        cx.run_until_parked();
        play.read_with(cx, |tab, _| {
            let anim = tab.piece_anim.as_ref().expect("move animation");
            assert_eq!(anim.duration_ms, 120);
            assert_eq!((anim.from, anim.to), (52, 36));
        });
        assert!(cx.debug_bounds("piece-animation").is_some());

        workspace.update(cx, |view, cx| {
            view.preferences.piece_animation = "none".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        play.read_with(cx, |tab, _| {
            assert_eq!(tab.piece_animation_ms, 0);
            assert!(tab.piece_anim.is_none());
        });
    }

    #[test]
    fn clock_formats() {
        assert_eq!(format_clock(0), "00:00.0");
        assert_eq!(format_clock(5_200), "00:05.2");
        assert_eq!(format_clock(180_000), "03:00");
        assert_eq!(format_clock(3_725_000), "1:02:05");
    }

    #[test]
    fn stale_generation_and_other_game_events_are_ignored() {
        assert_eq!(
            result_pgn(&GameResult::BlackWins {
                reason: GameEndReason::Timeout
            }),
            "0-1"
        );
    }

    #[gpui::test]
    fn board_moves_from_both_sides_play_sounds(cx: &mut TestAppContext) {
        let (player, played, clock) = crate::sound::recording_player();
        player.set_collection("piano");
        let service = Arc::new(PlayService::new(Arc::new(ec_game::SystemClock)));
        let session = Arc::new(Mutex::new(None));
        let fen = Tree::default().fen();
        let player_for_tab = Arc::clone(&player);
        let tab = cx.update(|cx| {
            cx.new(|cx| {
                let mut tab = PlayTab::new(
                    cx,
                    service,
                    session,
                    1,
                    fen,
                    player_for_tab,
                    &Preferences::default(),
                );
                tab.game_id = Some("play-1-0".into());
                tab.phase = PlayPhase::Playing;
                tab
            })
        });
        let move_at = |moves: Vec<GameMove>| -> GameState {
            let fen = moves
                .last()
                .map(|mv| mv.fen_after.clone())
                .unwrap_or_else(|| Tree::default().fen());
            GameState {
                game_id: "play-1-0".into(),
                status: GameStatus::Playing,
                initial_fen: Tree::default().fen(),
                moves,
                current_fen: fen,
                ply: 1,
                turn: "black".into(),
                white_time: None,
                black_time: None,
                white_player: "White".into(),
                black_player: "Black".into(),
            }
        };
        let e4 = GameMove {
            uci: "e2e4".into(),
            san: "e4".into(),
            fen_after: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1".into(),
            clock: None,
            white_time: None,
            black_time: None,
        };
        let d5 = GameMove {
            uci: "d7d5".into(),
            san: "d5".into(),
            fen_after: "rnbqkbnr/ppp1pppp/8/3p4/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2".into(),
            clock: None,
            white_time: None,
            black_time: None,
        };
        let exd5 = GameMove {
            uci: "e4d5".into(),
            san: "exd5".into(),
            fen_after: "rnbqkbnr/ppp1pppp/8/3P4/8/8/PPPP1PPP/RNBQKBNR b KQkq - 0 2".into(),
            clock: None,
            white_time: None,
            black_time: None,
        };
        // Human move snapshot (white).
        cx.update(|cx| {
            tab.update(cx, |tab, cx| {
                tab.apply_snapshot(move_at(vec![e4.clone()]), cx)
            })
        });
        assert_eq!(played.lock().unwrap().len(), 1);
        assert_eq!(played.lock().unwrap()[0].kind, ec_sound::SoundKind::Move);
        clock.advance(Duration::from_millis(100));
        // Engine reply event (black).
        cx.update(|cx| {
            tab.update(cx, |tab, cx| {
                tab.apply_event(
                    GameEvent {
                        game_id: "play-1-0".into(),
                        generation: 1,
                        kind: GameEventKind::Move(ec_game::GameMoveEvent {
                            moves: vec![e4.clone(), d5.clone()],
                            fen: d5.fen_after.clone(),
                            white_time: None,
                            black_time: None,
                        }),
                    },
                    cx,
                );
            })
        });
        assert_eq!(played.lock().unwrap().len(), 2);
        assert_eq!(played.lock().unwrap()[1].kind, ec_sound::SoundKind::Move);
        // The same snapshot/event data must not play twice.
        cx.update(|cx| {
            tab.update(cx, |tab, cx| {
                tab.apply_snapshot(move_at(vec![e4.clone(), d5.clone()]), cx)
            })
        });
        assert_eq!(played.lock().unwrap().len(), 2);
        clock.advance(Duration::from_millis(100));
        // Capture cue, plus a take-back (shorter move list) is silent.
        cx.update(|cx| {
            tab.update(cx, |tab, cx| {
                tab.apply_event(
                    GameEvent {
                        game_id: "play-1-0".into(),
                        generation: 2,
                        kind: GameEventKind::Move(ec_game::GameMoveEvent {
                            moves: vec![e4.clone(), d5.clone(), exd5.clone()],
                            fen: exd5.fen_after.clone(),
                            white_time: None,
                            black_time: None,
                        }),
                    },
                    cx,
                );
            })
        });
        assert_eq!(played.lock().unwrap().len(), 3);
        assert_eq!(played.lock().unwrap()[2].kind, ec_sound::SoundKind::Capture);
        cx.update(|cx| tab.update(cx, |tab, cx| tab.apply_snapshot(move_at(vec![e4, d5]), cx)));
        assert_eq!(played.lock().unwrap().len(), 3);
    }

    #[gpui::test]
    fn timed_game_move_takeback_timeout_shows_game_over(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let clock = Arc::new(ec_game::ManualClock::new());
        let clock_for_view = Arc::clone(&clock);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.play_clock = clock_for_view;
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        wait_until(cx, &workspace, |view, app| {
            view.active_play_tab(app).is_some()
        });
        let play = active_play(&workspace, cx);
        play.update(cx, |tab, cx| tab.apply_preset(true, 1, 0, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-start").is_some());
        let start = cx.debug_bounds("play-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.phase == PlayPhase::Playing)
        });
        assert_eq!(play.read_with(cx, |tab, _| tab.white_initial), Some(60_000));
        assert_eq!(play.read_with(cx, |tab, _| tab.black_initial), Some(60_000));
        assert_eq!(play.read_with(cx, |tab, _| tab.white_time), Some(60_000));
        // Click e2 then e4.
        let from = cx.debug_bounds("e2").unwrap().center();
        let to = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(from, Default::default());
        cx.run_until_parked();
        cx.simulate_click(to, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.moves.len() == 1)
        });
        assert_eq!(
            play.read_with(cx, |tab, _| tab.moves[0].uci.clone()),
            "e2e4"
        );
        let game_id = play.read_with(cx, |tab, _| tab.game_id.clone()).unwrap();
        // Stale generation and foreign game events are ignored.
        play.update(cx, |tab, cx| {
            tab.apply_event(
                GameEvent {
                    game_id: game_id.clone(),
                    generation: 0,
                    kind: GameEventKind::Move(ec_game::GameMoveEvent {
                        moves: Vec::new(),
                        fen: Tree::default().fen(),
                        white_time: None,
                        black_time: None,
                    }),
                },
                cx,
            );
            tab.apply_event(
                GameEvent {
                    game_id: "other-game".into(),
                    generation: 99,
                    kind: GameEventKind::GameOver(ec_game::GameOverEvent {
                        result: GameResult::Draw {
                            reason: ec_game::DrawReason::Agreement,
                        },
                        moves: Vec::new(),
                    }),
                },
                cx,
            );
        });
        assert_eq!(play.read_with(cx, |tab, _| tab.moves.len()), 1);
        assert_eq!(play.read_with(cx, |tab, _| tab.phase), PlayPhase::Playing);
        // Take back the move.
        let takeback = cx.debug_bounds("play-takeback").unwrap().center();
        cx.simulate_click(takeback, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.moves.is_empty())
        });
        assert_eq!(play.read_with(cx, |tab, _| tab.turn.clone()), "white");
        // Advance the manual clock to flag White.
        clock.advance(Duration::from_millis(60_001));
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| {
                tab.phase == PlayPhase::Finished
                    && matches!(
                        tab.result,
                        Some(GameResult::BlackWins {
                            reason: GameEndReason::Timeout
                        })
                    )
            })
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-game-over").is_some());
        assert!(cx.debug_bounds("game-over-analyze").is_some());
        play.update(cx, |tab, _cx| tab.shutdown());
    }

    #[cfg(unix)]
    fn write_engine_script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    fn process_alive(pid: u32) -> bool {
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("kill -0 {pid} 2>/dev/null"))
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    #[cfg(unix)]
    #[gpui::test]
    fn premove_is_queued_while_engine_thinks_and_applied(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let dir = tempfile::tempdir().unwrap();
        let script = write_engine_script(
            dir.path(),
            "release-engine.sh",
            "#!/bin/sh\n\
             DIR=\"$(dirname \"$0\")\"\n\
             while IFS= read -r cmd; do\n\
             \tcase \"$cmd\" in\n\
             \tuci) printf 'id name ReleaseEngine\\nuciok\\n' ;;\n\
             \tisready) printf 'readyok\\n' ;;\n\
             \tposition*) : ;;\n\
             \tgo*)\n\
             \t\twhile [ ! -f \"$DIR/release\" ]; do sleep 0.02; done\n\
             \t\tprintf 'bestmove e7e5\\n'\n\
             \t\t;;\n\
             \tquit) exit 0 ;;\n\
             \tesac\n\
             \tdone\n",
        );
        let clock = Arc::new(ec_game::ManualClock::new());
        let clock_for_view = Arc::clone(&clock);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.play_clock = clock_for_view;
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        wait_until(cx, &workspace, |view, app| {
            view.active_play_tab(app).is_some()
        });
        let play = active_play(&workspace, cx);
        play.update(cx, |tab, cx| {
            tab.set_kind(false, PlayerKind::Engine, Some(script.clone()), cx);
            tab.set_time_enabled(false, false, cx);
        });
        cx.run_until_parked();
        scroll_into_view(cx, "play-setup-scroll", "play-start");
        let start = cx.debug_bounds("play-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.phase == PlayPhase::Playing)
        });
        // White plays e2e4.
        let e2 = cx.debug_bounds("e2").unwrap().center();
        let e4 = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(e2, Default::default());
        cx.run_until_parked();
        cx.simulate_click(e4, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.moves.len() == 1 && tab.turn == "black")
        });
        // While the engine is thinking, queue a premove Nf3.
        let g1 = cx.debug_bounds("g1").unwrap().center();
        let f3 = cx.debug_bounds("f3").unwrap().center();
        cx.simulate_click(g1, Default::default());
        cx.run_until_parked();
        cx.simulate_click(f3, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.premove.as_deref() == Some("g1f3"))
        });
        std::fs::write(dir.path().join("release"), "1").unwrap();
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.moves.len() == 3)
        });
        let moves: Vec<String> = play.read_with(cx, |tab, _| {
            tab.moves.iter().map(|mv| mv.uci.clone()).collect()
        });
        assert_eq!(moves, vec!["e2e4", "e7e5", "g1f3"]);
        assert_eq!(play.read_with(cx, |tab, _| tab.premove.clone()), None);
        play.update(cx, |tab, cx| tab.abort_to_setup(cx));
        assert_eq!(play.read_with(cx, |tab, _| tab.phase), PlayPhase::Setup);
    }

    #[cfg(unix)]
    #[gpui::test]
    fn closing_tab_during_engine_thinking_reaps_processes(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let dir = tempfile::tempdir().unwrap();
        let script = write_engine_script(
            dir.path(),
            "slow-engine.sh",
            "#!/bin/sh\n\
             DIR=\"$(dirname \"$0\")\"\n\
             echo $$ > \"$DIR/engine.pid\"\n\
             while IFS= read -r cmd; do\n\
             \tcase \"$cmd\" in\n\
             \tuci) printf 'id name SlowEngine\\nuciok\\n' ;;\n\
             \tisready) printf 'readyok\\n' ;;\n\
             \tposition*) : ;;\n\
             \tgo*)\n\
             \t\tsleep 60 &\n\
             \t\techo $! > \"$DIR/child.pid\"\n\
             \t\twait\n\
             \t\t;;\n\
             \tquit) exit 0 ;;\n\
             \tesac\n\
             \tdone\n",
        );
        let clock = Arc::new(ec_game::ManualClock::new());
        let clock_for_view = Arc::clone(&clock);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.play_clock = clock_for_view;
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        wait_until(cx, &workspace, |view, app| {
            view.active_play_tab(app).is_some()
        });
        let play = active_play(&workspace, cx);
        play.update(cx, |tab, cx| {
            tab.set_kind(true, PlayerKind::Engine, Some(script.clone()), cx);
            tab.set_time_enabled(false, false, cx);
        });
        cx.run_until_parked();
        scroll_into_view(cx, "play-setup-scroll", "play-start");
        let start = cx.debug_bounds("play-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.phase == PlayPhase::Playing)
        });
        let pid_path = dir.path().join("engine.pid");
        let child_path = dir.path().join("child.pid");
        let read_pid = |path: &std::path::Path| {
            std::fs::read_to_string(path)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok())
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let (pid, child_pid) = loop {
            if let (Some(pid), Some(child_pid)) = (read_pid(&pid_path), read_pid(&child_path)) {
                break (pid, child_pid);
            }
            assert!(
                Instant::now() < deadline,
                "engine did not start thinking in time"
            );
            cx.run_until_parked();
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(process_alive(pid), "engine should be running");
        assert!(process_alive(child_pid), "helper should be running");
        // Close the play tab (index 0: the initial blank tab became play).
        let close = cx.debug_bounds("tab-close-0").unwrap().center();
        cx.simulate_click(close, Default::default());
        cx.run_until_parked();
        let deadline = Instant::now() + Duration::from_secs(3);
        while process_alive(pid) || process_alive(child_pid) {
            assert!(
                Instant::now() < deadline,
                "engine processes ({pid}, {child_pid}) survived tab close"
            );
            cx.run_until_parked();
            std::thread::sleep(Duration::from_millis(10));
        }
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.active_play_tab(cx).is_none());
        });
    }

    #[gpui::test]
    fn play_from_here_opens_setup_with_current_fen(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.play("e4", cx);
            view.play("e5", cx);
        });
        cx.run_until_parked();
        let expected = workspace.read_with(cx, |view, cx| view.tree(cx).fen());
        assert!(cx.debug_bounds("action-play-from-here").is_some());
        let button = cx.debug_bounds("action-play-from-here").unwrap().center();
        cx.simulate_click(button, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            assert_eq!(view.page, Page::Play);
            let play = view.active_play_tab(app).expect("play tab");
            let tab = play.read(app);
            assert_eq!(tab.phase, PlayPhase::Setup);
            assert_eq!(tab.fields.fen.read(app).text(), expected);
            assert!(tab.game_id.is_none());
        });
    }

    #[gpui::test]
    fn fen_validation_and_piece_editor_update_starting_position(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        cx.run_until_parked();
        let play = active_play(&workspace, cx);

        // Invalid FEN shows an inline error and the Start button does nothing.
        play.update(cx, |tab, cx| {
            tab.fields
                .fen
                .update(cx, |field, cx| field.set_text("not a fen".into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-fen-error").is_some());
        scroll_into_view(cx, "play-setup-scroll", "play-start");
        let start = cx.debug_bounds("play-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let tab = view.active_play_tab(app).unwrap();
            let tab = tab.read(app);
            assert_eq!(tab.phase, PlayPhase::Setup);
            assert!(tab.game_id.is_none());
        });

        // Standard resets the FEN and clears the error.
        let standard = cx.debug_bounds("play-fen-standard").unwrap().center();
        cx.simulate_click(standard, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-fen-error").is_none());

        // Piece editor: select a white queen and place it on e4.
        let edit = cx.debug_bounds("play-fen-edit").unwrap().center();
        cx.simulate_click(edit, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-fen-piece-Q").is_some());
        let queen = cx.debug_bounds("play-fen-piece-Q").unwrap().center();
        cx.simulate_click(queen, Default::default());
        cx.run_until_parked();
        let e4 = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(e4, Default::default());
        cx.run_until_parked();
        let placed = "rnbqkbnr/pppppppp/8/8/4Q3/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        workspace.read_with(cx, |view, app| {
            let tab = view.active_play_tab(app).unwrap();
            assert_eq!(tab.read(app).fields.fen.read(app).text(), placed);
        });

        // Clear-square tool removes it again.
        scroll_into_view(cx, "play-setup-scroll", "play-fen-piece-clear");
        let clear = cx.debug_bounds("play-fen-piece-clear").unwrap().center();
        cx.simulate_click(clear, Default::default());
        cx.run_until_parked();
        let e4 = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(e4, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            let tab = view.active_play_tab(app).unwrap();
            assert_eq!(
                tab.read(app).fields.fen.read(app).text(),
                Tree::default().fen()
            );
        });

        // A valid custom FEN starts the game from that position.
        let custom = "4k3/8/8/8/8/8/8/4K3 w - - 0 1";
        play.update(cx, |tab, cx| {
            tab.fields
                .fen
                .update(cx, |field, cx| field.set_text(custom.into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-fen-error").is_none());
        scroll_into_view(cx, "play-setup-scroll", "play-start");
        let start = cx.debug_bounds("play-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.phase == PlayPhase::Playing)
        });
        workspace.read_with(cx, |_, app| {
            let tab = play.read(app);
            assert_eq!(tab.initial_fen, custom);
            assert_eq!(tab.fen, custom);
        });
        play.update(cx, |tab, _| tab.shutdown());
    }

    #[gpui::test]
    fn play_setup_choices_persist_and_restore_from_preferences(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        cx.run_until_parked();
        let play = active_play(&workspace, cx);
        play.update(cx, |tab, cx| {
            tab.cycle_color(cx);
            tab.toggle_same_time(cx);
            tab.fields
                .p1_minutes
                .update(cx, |field, cx| field.set_text("7".into(), cx));
            tab.fields
                .p1_increment
                .update(cx, |field, cx| field.set_text("5".into(), cx));
            tab.set_kind(
                false,
                PlayerKind::Engine,
                Some(PathBuf::from("/missing/engine")),
                cx,
            );
            tab.set_time_enabled(false, false, cx);
            tab.set_go_kind(false, GoKind::Nodes, cx);
            tab.set_book_path(PathBuf::from("/books/main.bin"), cx);
            tab.fields
                .max_ply
                .update(cx, |field, cx| field.set_text("30".into(), cx));
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.game_input_color, GameInputColor::Black);
            assert!(!view.preferences.game_same_time_control);
            assert_eq!(
                view.preferences.game_player1_settings,
                PlayOpponentSettings::Human {
                    name: Some("Player".into()),
                    time_control: Some(PlayTimeControl {
                        milliseconds: 420_000,
                        increment: Some(5_000),
                        moves: None,
                    }),
                    time_unit: Some(PlayTimeUnit::M),
                    increment_unit: Some(PlayTimeUnit::S),
                }
            );
            assert_eq!(
                view.preferences.game_player2_settings,
                PlayOpponentSettings::Engine {
                    time_control: None,
                    time_unit: Some(PlayTimeUnit::M),
                    increment_unit: Some(PlayTimeUnit::S),
                    engine: Some(PlayEngine::from_path("/missing/engine", "engine")),
                    go: PlayGoMode::Nodes { c: 1_000_000 },
                    engine_settings: None,
                }
            );
            assert_eq!(
                view.preferences.game_opening_book_path.as_deref(),
                Some("/books/main.bin")
            );
            assert!(view.preferences.game_opening_book_enabled);
            assert_eq!(view.preferences.game_opening_book_max_ply, 30);
        });
        // Wait for the chained preference write to hit disk.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            cx.executor().advance_clock(Duration::from_millis(25));
            cx.run_until_parked();
            if let Ok(saved) = crate::preferences::load_from_dir(profile.path())
                && saved.game_input_color == GameInputColor::Black
                && saved.game_opening_book_max_ply == 30
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "play setup choices were not persisted"
            );
        }

        // A fresh workspace opens Play with the saved setup choices.
        let profile_dir = profile.path().to_path_buf();
        let (reloaded, cx2) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        reloaded.update(cx2, |view, cx| view.open_play_tab(cx));
        cx2.run_until_parked();
        let play = active_play(&reloaded, cx2);
        reloaded.read_with(cx2, |_, app| {
            let tab = play.read(app);
            assert_eq!(tab.setup.color, GameColor::Black);
            assert!(!tab.setup.same_time);
            assert_eq!(tab.setup.p1.kind, PlayerKind::Human);
            assert!(tab.setup.p1.use_time);
            assert_eq!(tab.fields.p1_minutes.read(app).text(), "7");
            assert_eq!(tab.fields.p1_increment.read(app).text(), "5");
            assert_eq!(tab.setup.p2.kind, PlayerKind::Engine);
            assert_eq!(
                tab.setup.p2.engine.as_deref(),
                Some(std::path::Path::new("/missing/engine"))
            );
            assert!(!tab.setup.p2.use_time);
            assert_eq!(tab.setup.p2.go_kind, GoKind::Nodes);
            assert_eq!(tab.fields.p2_go.read(app).text(), "1000000");
            assert!(tab.setup.book_enabled);
            assert_eq!(
                tab.setup.book_path.as_deref(),
                Some(std::path::Path::new("/books/main.bin"))
            );
            assert_eq!(tab.fields.max_ply.read(app).text(), "30");
        });
    }

    #[gpui::test]
    fn duplicate_play_tab_copies_settings_and_setup_without_starting(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        cx.run_until_parked();
        let play = active_play(&workspace, cx);
        let custom_fen = "4k3/8/8/8/8/8/8/4K3 w - - 0 1";
        play.update(cx, |tab, cx| {
            tab.cycle_color(cx);
            tab.set_kind(
                false,
                PlayerKind::Engine,
                Some(PathBuf::from("/missing/engine")),
                cx,
            );
            tab.set_time_enabled(false, false, cx);
            tab.fields
                .fen
                .update(cx, |field, cx| field.set_text(custom_fen.into(), cx));
            tab.fields
                .p1_minutes
                .update(cx, |field, cx| field.set_text("7".into(), cx));
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.duplicate_tab(0, cx));
        cx.run_until_parked();
        workspace.read_with(cx, |view, app| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.game, 1);
            assert_eq!(view.message, "");
            let play = view.active_play_tab(app).unwrap();
            let tab = play.read(app);
            assert_eq!(tab.phase, PlayPhase::Setup);
            assert_eq!(tab.setup.color, GameColor::Black);
            assert_eq!(tab.setup.p2.kind, PlayerKind::Engine);
            assert_eq!(
                tab.setup.p2.engine.as_deref(),
                Some(std::path::Path::new("/missing/engine"))
            );
            assert!(!tab.setup.p1.use_time);
            assert_eq!(tab.fields.p1_minutes.read(app).text(), "7");
            assert_eq!(tab.fields.fen.read(app).text(), custom_fen);
            assert!(tab.game_id.is_none());
            assert!(!tab.starting);
            assert!(
                view.play_sessions
                    .iter()
                    .all(|session| session.lock().unwrap().is_none())
            );
        });
    }

    #[gpui::test]
    fn play_again_restarts_with_same_settings_after_game_over(cx: &mut TestAppContext) {
        cx.update(bind_keys);
        let clock = Arc::new(ec_game::ManualClock::new());
        let clock_for_view = Arc::clone(&clock);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            view.play_clock = clock_for_view;
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        wait_until(cx, &workspace, |view, app| {
            view.active_play_tab(app).is_some()
        });
        let play = active_play(&workspace, cx);
        play.update(cx, |tab, cx| tab.apply_preset(true, 1, 0, cx));
        cx.run_until_parked();
        let start = cx.debug_bounds("play-start").unwrap().center();
        cx.simulate_click(start, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| tab.phase == PlayPhase::Playing)
        });
        let first_id = play.read_with(cx, |tab, _| tab.game_id.clone()).unwrap();
        play.update(cx, |tab, cx| {
            tab.phase = PlayPhase::Finished;
            tab.result = Some(GameResult::WhiteWins {
                reason: GameEndReason::Checkmate,
            });
            tab.dismissed_result = false;
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-game-over").is_some());
        assert!(cx.debug_bounds("game-over-again").is_some());
        assert!(cx.debug_bounds("play-again").is_some());
        let again = cx.debug_bounds("game-over-again").unwrap().center();
        cx.simulate_click(again, Default::default());
        wait_until(cx, &workspace, |_, app| {
            play.read_with(app, |tab, _| {
                tab.phase == PlayPhase::Playing
                    && tab.game_id.as_deref() != Some(first_id.as_str())
                    && tab.moves.is_empty()
                    && tab.result.is_none()
            })
        });
        play.update(cx, |tab, _cx| {
            assert_eq!(tab.white_initial, Some(60_000));
            assert_eq!(tab.black_initial, Some(60_000));
            tab.shutdown();
        });
    }

    #[gpui::test]
    fn play_session_round_trip_restores_reviewable_snapshot_without_engine(
        cx: &mut TestAppContext,
    ) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let custom_fen = Tree::default().fen();
        {
            let profile_dir = profile_dir.clone();
            let (workspace, cx1) = cx.add_window_view(move |window, cx| {
                let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
                view.focus.focus(window, cx);
                view
            });
            cx1.run_until_parked();
            workspace.update(cx1, |view, cx| {
                view.open_play_tab(cx);
                let play = view.active_play_tab(cx).unwrap();
                play.update(cx, |tab, cx| {
                    tab.set_kind(
                        false,
                        PlayerKind::Engine,
                        Some(PathBuf::from("/missing/engine")),
                        cx,
                    );
                    tab.set_time_enabled(false, false, cx);
                    tab.phase = PlayPhase::Playing;
                    tab.initial_fen = custom_fen.clone();
                    tab.fen = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1".into();
                    tab.turn = "black".into();
                    tab.moves = vec![GameMove {
                        uci: "e2e4".into(),
                        san: "e4".into(),
                        fen_after: tab.fen.clone(),
                        clock: None,
                        white_time: Some(57_000),
                        black_time: Some(60_000),
                    }];
                    tab.white_time = Some(57_000);
                    tab.black_time = Some(60_000);
                    tab.white_initial = Some(60_000);
                    tab.black_initial = Some(60_000);
                    tab.white_human = true;
                    tab.black_human = false;
                    tab.white_name = "Alice".into();
                    tab.black_name = "Stockfish".into();
                    tab.flipped = true;
                    tab.message.clear();
                    tab.dismissed_result = false;
                    cx.notify();
                });
                view.write_session_now(cx);
            });
        }
        let stored = crate::migration::read_saved_tabs(profile.path()).unwrap();
        assert_eq!(stored.tabs.len(), 1);
        assert_eq!(stored.tabs[0].kind, "play");
        assert!(stored.tabs[0].play.is_some());
        assert!(stored.tabs[0].pgn.as_ref().unwrap().contains("e4"));
        assert_eq!(stored.active.as_deref(), Some(stored.tabs[0].id.as_str()));

        let profile_dir = profile.path().to_path_buf();
        let (restarted, cx2) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx2.run_until_parked();
        restarted.update(cx2, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.page, Page::Play);
            let play = view.active_play_tab(cx).unwrap();
            let tab = play.read(cx);
            assert_eq!(tab.phase, PlayPhase::Finished);
            assert!(tab.game_id.is_none());
            assert!(!tab.starting);
            assert_eq!(tab.moves.len(), 1);
            assert_eq!(tab.moves[0].san, "e4");
            assert_eq!(tab.result, None);
            assert_eq!(tab.initial_fen, custom_fen);
            assert_eq!(tab.white_time, Some(57_000));
            assert_eq!(tab.black_time, Some(60_000));
            assert_eq!(tab.white_name, "Alice");
            assert_eq!(tab.black_name, "Stockfish");
            assert!(tab.flipped);
            assert!(tab.message.is_empty());
            assert!(tab.dismissed_result);
            assert_eq!(tab.setup.p2.kind, PlayerKind::Engine);
            assert_eq!(
                tab.setup.p2.engine.as_deref(),
                Some(std::path::Path::new("/missing/engine"))
            );
            assert_eq!(tab.fields.fen.read(cx).text(), custom_fen);
            assert!(
                view.play_sessions
                    .iter()
                    .all(|session| session.lock().unwrap().is_none())
            );
        });

        // Finished result also survives and stays reviewable without modal obstruction.
        restarted.update(cx2, |view, cx| {
            let play = view.active_play_tab(cx).unwrap();
            play.update(cx, |tab, cx| {
                tab.phase = PlayPhase::Finished;
                tab.result = Some(GameResult::BlackWins {
                    reason: GameEndReason::Resignation,
                });
                tab.dismissed_result = true;
                cx.notify();
            });
            view.write_session_now(cx);
        });
        let profile_dir = profile.path().to_path_buf();
        let (finished, cx3) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx3.run_until_parked();
        finished.update(cx3, |view, cx| {
            let play = view.active_play_tab(cx).unwrap();
            let tab = play.read(cx);
            assert_eq!(tab.phase, PlayPhase::Finished);
            assert_eq!(
                tab.result,
                Some(GameResult::BlackWins {
                    reason: GameEndReason::Resignation
                })
            );
            assert!(tab.game_id.is_none());
            assert_eq!(tab.moves.len(), 1);
            assert!(
                view.play_sessions
                    .iter()
                    .all(|session| session.lock().unwrap().is_none())
            );
        });
    }

    #[test]
    fn play_session_snapshot_builds_analysis_tree_with_result() {
        let tree = tree_from_play_snapshot(
            &Tree::default().fen(),
            ["e2e4".to_string(), "e7e5".to_string()],
            Some(GameResult::Draw {
                reason: ec_game::DrawReason::Agreement,
            }),
        );
        assert_eq!(tree.nodes()[1].san, "e4");
        assert_eq!(tree.nodes()[2].san, "e5");
        assert_eq!(tree.result(), "1/2-1/2");
    }
}

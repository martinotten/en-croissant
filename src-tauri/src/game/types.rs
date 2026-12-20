use crate::engine::{EngineOption, GoMode};
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri_specta::Event;

pub type GameId = String;

#[derive(Clone, Debug, Serialize, Deserialize, Type)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PlayerConfig {
    Human {
        name: String,
    },
    Engine {
        name: String,
        path: String,
        #[serde(default)]
        options: Vec<EngineOption>,
        go: Option<GoMode>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TimeControl {
    pub initial_time: u64,
    pub increment: u64,
}

#[derive(Clone, Debug, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GameConfig {
    pub white: PlayerConfig,
    pub black: PlayerConfig,
    pub white_time_control: Option<TimeControl>,
    pub black_time_control: Option<TimeControl>,
    pub initial_fen: Option<String>,
    #[serde(default)]
    pub initial_moves: Vec<String>,
    pub opening_book: Option<OpeningBookConfig>,
}

#[derive(Clone, Debug, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct OpeningBookConfig {
    pub path: String,
    #[serde(default = "default_opening_book_max_ply")]
    pub max_ply: usize,
}

pub(crate) fn default_opening_book_max_ply() -> usize {
    40
}

#[derive(Clone, Debug, Serialize, Type, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum GameStatus {
    Playing,
    Finished { result: GameResult },
}

#[derive(Clone, Debug, Serialize, Deserialize, Type, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum GameResult {
    WhiteWins { reason: GameEndReason },
    BlackWins { reason: GameEndReason },
    Draw { reason: DrawReason },
}

#[derive(Clone, Debug, Serialize, Deserialize, Type, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum GameEndReason {
    Checkmate,
    Timeout,
    Resignation,
    Abandonment,
}

#[derive(Clone, Debug, Serialize, Deserialize, Type, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum DrawReason {
    Stalemate,
    InsufficientMaterial,
    ThreefoldRepetition,
    FiftyMoveRule,
    Agreement,
}

#[derive(Clone, Debug, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GameMove {
    pub uci: String,
    pub san: String,
    pub fen_after: String,
    pub clock: Option<u64>,
    pub white_time: Option<u64>,
    pub black_time: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct GameState {
    pub game_id: GameId,
    pub status: GameStatus,
    pub initial_fen: String,
    pub moves: Vec<GameMove>,
    pub current_fen: String,
    pub ply: u32,
    pub turn: String,
    pub white_time: Option<u64>,
    pub black_time: Option<u64>,
    pub white_player: String,
    pub black_player: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Type, Event)]
#[serde(rename_all = "camelCase")]
pub struct GameMoveEvent {
    pub game_id: GameId,
    pub moves: Vec<GameMove>,
    pub fen: String,
    pub white_time: Option<u64>,
    pub black_time: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Type, Event)]
#[serde(rename_all = "camelCase")]
pub struct ClockUpdateEvent {
    pub game_id: GameId,
    pub white_time: Option<u64>,
    pub black_time: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Type, Event)]
#[serde(rename_all = "camelCase")]
pub struct GameOverEvent {
    pub game_id: GameId,
    pub result: GameResult,
    pub moves: Vec<GameMove>,
}

// ---------- conversions to/from the shared `ec-game` types ----------

fn go_mode_to_shared(mode: GoMode) -> ec_game::GoMode {
    match mode {
        GoMode::PlayersTime(time) => ec_game::GoMode::PlayersTime(ec_game::PlayersTime {
            white: time.white,
            black: time.black,
            winc: time.winc,
            binc: time.binc,
        }),
        GoMode::Depth(depth) => ec_game::GoMode::Depth(depth),
        GoMode::Time(time) => ec_game::GoMode::Time(time),
        GoMode::Nodes(nodes) => ec_game::GoMode::Nodes(nodes),
        GoMode::Infinite => ec_game::GoMode::Infinite,
    }
}

impl From<PlayerConfig> for ec_game::PlayerConfig {
    fn from(value: PlayerConfig) -> Self {
        match value {
            PlayerConfig::Human { name } => ec_game::PlayerConfig::Human { name },
            PlayerConfig::Engine {
                name,
                path,
                options,
                go,
            } => ec_game::PlayerConfig::Engine {
                name,
                path,
                options: options
                    .into_iter()
                    .map(|option| ec_game::EngineOption {
                        name: option.name,
                        value: option.value,
                    })
                    .collect(),
                go: go.map(go_mode_to_shared),
            },
        }
    }
}

impl From<TimeControl> for ec_game::TimeControl {
    fn from(value: TimeControl) -> Self {
        Self {
            initial_time: value.initial_time,
            increment: value.increment,
        }
    }
}

impl From<OpeningBookConfig> for ec_game::OpeningBookConfig {
    fn from(value: OpeningBookConfig) -> Self {
        Self {
            path: value.path,
            max_ply: value.max_ply,
        }
    }
}

impl From<GameConfig> for ec_game::GameConfig {
    fn from(value: GameConfig) -> Self {
        Self {
            white: value.white.into(),
            black: value.black.into(),
            white_time_control: value.white_time_control.map(Into::into),
            black_time_control: value.black_time_control.map(Into::into),
            initial_fen: value.initial_fen,
            initial_moves: value.initial_moves,
            opening_book: value.opening_book.map(Into::into),
        }
    }
}

impl From<ec_game::GameEndReason> for GameEndReason {
    fn from(value: ec_game::GameEndReason) -> Self {
        match value {
            ec_game::GameEndReason::Checkmate => Self::Checkmate,
            ec_game::GameEndReason::Timeout => Self::Timeout,
            ec_game::GameEndReason::Resignation => Self::Resignation,
            ec_game::GameEndReason::Abandonment => Self::Abandonment,
        }
    }
}

impl From<ec_game::DrawReason> for DrawReason {
    fn from(value: ec_game::DrawReason) -> Self {
        match value {
            ec_game::DrawReason::Stalemate => Self::Stalemate,
            ec_game::DrawReason::InsufficientMaterial => Self::InsufficientMaterial,
            ec_game::DrawReason::ThreefoldRepetition => Self::ThreefoldRepetition,
            ec_game::DrawReason::FiftyMoveRule => Self::FiftyMoveRule,
            ec_game::DrawReason::Agreement => Self::Agreement,
        }
    }
}

impl From<ec_game::GameResult> for GameResult {
    fn from(value: ec_game::GameResult) -> Self {
        match value {
            ec_game::GameResult::WhiteWins { reason } => Self::WhiteWins {
                reason: reason.into(),
            },
            ec_game::GameResult::BlackWins { reason } => Self::BlackWins {
                reason: reason.into(),
            },
            ec_game::GameResult::Draw { reason } => Self::Draw {
                reason: reason.into(),
            },
        }
    }
}

impl From<ec_game::GameStatus> for GameStatus {
    fn from(value: ec_game::GameStatus) -> Self {
        match value {
            ec_game::GameStatus::Playing => Self::Playing,
            ec_game::GameStatus::Finished { result } => Self::Finished {
                result: result.into(),
            },
        }
    }
}

impl From<ec_game::GameMove> for GameMove {
    fn from(value: ec_game::GameMove) -> Self {
        Self {
            uci: value.uci,
            san: value.san,
            fen_after: value.fen_after,
            clock: value.clock,
            white_time: value.white_time,
            black_time: value.black_time,
        }
    }
}

impl From<ec_game::GameState> for GameState {
    fn from(value: ec_game::GameState) -> Self {
        Self {
            game_id: value.game_id,
            status: value.status.into(),
            initial_fen: value.initial_fen,
            moves: value.moves.into_iter().map(Into::into).collect(),
            current_fen: value.current_fen,
            ply: value.ply,
            turn: value.turn,
            white_time: value.white_time,
            black_time: value.black_time,
            white_player: value.white_player,
            black_player: value.black_player,
        }
    }
}

impl From<ec_game::EngineLog> for crate::engine::EngineLog {
    fn from(value: ec_game::EngineLog) -> Self {
        match value {
            ec_game::EngineLog::Gui(line) => Self::Gui(line),
            ec_game::EngineLog::Engine(line) => Self::Engine(line),
        }
    }
}

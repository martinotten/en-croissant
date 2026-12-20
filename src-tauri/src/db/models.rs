//! Tauri boundary DTOs: query inputs, query results, row models and events.

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub struct Puzzle {
    pub id: i32,
    pub fen: String,
    pub moves: String,
    pub rating: i32,
    pub rating_deviation: i32,
    pub popularity: i32,
    pub nb_plays: i32,
}

#[derive(Default, Debug, Serialize, Deserialize, Clone, Type)]
pub struct Player {
    pub name: Option<String>,
    pub elo: Option<i32>,
}

#[derive(Default, Debug, Serialize, Deserialize, Clone, Type)]
pub struct Event {
    pub name: Option<String>,
    pub games_count: i32,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, Type, Eq, PartialEq, Hash)]
pub enum Outcome {
    #[serde(rename = "1-0")]
    WhiteWin,
    #[serde(rename = "0-1")]
    BlackWin,
    #[serde(rename = "1/2-1/2")]
    Draw,
    #[serde(rename = "*")]
    #[default]
    Unknown,
}

impl FromStr for Outcome {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "1-0" => Ok(Outcome::WhiteWin),
            "0-1" => Ok(Outcome::BlackWin),
            "1/2-1/2" => Ok(Outcome::Draw),
            "*" => Ok(Outcome::Unknown),
            _ => Err(format!("Invalid outcome: {}", s)),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Type)]
pub struct NormalizedGame {
    pub id: i32,
    pub fen: String,
    pub event: String,
    pub site: String,
    #[specta(optional)]
    pub date: Option<String>,
    #[specta(optional)]
    pub time: Option<String>,
    #[specta(optional)]
    pub round: Option<String>,
    pub white: String,
    #[specta(optional)]
    pub white_elo: Option<i32>,
    pub black: String,
    #[specta(optional)]
    pub black_elo: Option<i32>,
    pub result: Outcome,
    #[specta(optional)]
    pub ply_count: Option<i32>,
    pub moves: String,
    #[specta(optional)]
    pub time_control: Option<String>,
    #[specta(optional)]
    pub other: Option<std::collections::HashMap<String, String>>,
}

/// Metadata of one database file, read from DuckDB or from a legacy SQLite
/// source.
#[derive(Serialize, Type)]
pub struct DatabaseInfo {
    pub needs_conversion: bool,
    pub title: String,
    pub description: String,
    pub player_count: i32,
    pub event_count: i32,
    pub game_count: i32,
    pub storage_size: u64,
    pub filename: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Type)]
pub enum Sides {
    BlackWhite,
    WhiteBlack,
    Any,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Type)]
pub enum GameSort {
    #[default]
    #[serde(rename = "id")]
    Id,
    #[serde(rename = "date")]
    Date,
    #[serde(rename = "whiteElo")]
    WhiteElo,
    #[serde(rename = "blackElo")]
    BlackElo,
    #[serde(rename = "averageElo")]
    AverageElo,
    #[serde(rename = "ply_count")]
    PlyCount,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Type)]
pub enum SortDirection {
    #[serde(rename = "asc")]
    Asc,
    #[default]
    #[serde(rename = "desc")]
    Desc,
}

#[derive(Default, Debug, Clone, Deserialize, PartialEq, Eq, Hash, Type)]
#[serde(rename_all = "camelCase")]
pub struct QueryOptions<SortT> {
    pub skip_count: bool,
    #[specta(optional)]
    pub page: Option<i32>,
    #[specta(optional)]
    pub page_size: Option<i32>,
    pub sort: SortT,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq, Hash, Type)]
pub struct GameQuery {
    #[specta(optional)]
    pub options: Option<QueryOptions<GameSort>>,
    #[specta(optional)]
    pub player1: Option<String>,
    #[specta(optional)]
    pub player2: Option<String>,
    #[specta(optional)]
    pub tournament: Option<String>,
    #[specta(optional)]
    pub start_date: Option<String>,
    #[specta(optional)]
    pub end_date: Option<String>,
    #[specta(optional)]
    pub range1: Option<(i32, i32)>,
    #[specta(optional)]
    pub range2: Option<(i32, i32)>,
    #[specta(optional)]
    pub sides: Option<Sides>,
    #[specta(optional)]
    pub outcome: Option<String>,
    #[specta(optional)]
    pub position: Option<PositionQueryJs>,
    #[specta(optional)]
    pub wanted_result: Option<String>,
}

impl GameQuery {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn position(mut self, position: PositionQueryJs) -> Self {
        self.position = Some(position);
        self
    }
}

#[derive(Debug, Clone, Serialize, Type)]
pub struct QueryResponse<T> {
    pub data: T,
    pub count: Option<i32>,
}

#[derive(Debug, Clone, Deserialize, Type)]
pub struct PlayerQuery {
    pub options: QueryOptions<PlayerSort>,
    #[specta(optional)]
    pub name: Option<String>,
    #[specta(optional)]
    pub range: Option<(i32, i32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub enum PlayerSort {
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "elo")]
    Elo,
}

#[derive(Debug, Clone, Serialize, Deserialize, Type)]
pub enum TournamentSort {
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "games_count")]
    GamesCount,
}

#[derive(Debug, Clone, Deserialize, Type)]
pub struct TournamentQuery {
    pub options: QueryOptions<TournamentSort>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Type, Default)]
pub struct PlayerGameInfo {
    pub site_stats_data: Vec<SiteStatsData>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Type)]
#[repr(u8)] // Ensure minimal memory usage (as u8)
pub enum GameOutcome {
    #[default]
    Won = 0,
    Drawn = 1,
    Lost = 2,
}

#[derive(Debug, Clone, Serialize, Type, Default)]
pub struct SiteStatsData {
    pub site: String,
    pub player: String,
    pub data: Vec<StatsData>,
}

#[derive(Debug, Clone, Serialize, Type, Default)]
pub struct StatsData {
    pub date: String,
    pub is_player_white: bool,
    pub player_elo: i32,
    pub result: GameOutcome,
    pub time_control: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Type, tauri_specta::Event)]
pub struct DatabaseProgress {
    pub id: String,
    pub progress: f64,
}

/// Position-search query: an exact FEN or a Scoutfish JSON move query.
#[derive(Debug, Clone, Deserialize, Type, PartialEq, Eq, Hash)]
pub struct PositionQueryJs {
    pub fen: String,
    pub type_: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Type, PartialEq)]
pub struct PositionStats {
    #[serde(rename = "move")]
    pub move_: String,
    pub total: i32,
    pub white: i32,
    pub draw: i32,
    pub black: i32,
}

// ---------- conversions to/from the shared `ec-db` / `ec-puzzles` DTOs ----------

impl From<ec_puzzles::Puzzle> for Puzzle {
    fn from(value: ec_puzzles::Puzzle) -> Self {
        Self {
            id: value.id,
            fen: value.fen,
            moves: value.moves,
            rating: value.rating,
            rating_deviation: value.rating_deviation,
            popularity: value.popularity,
            nb_plays: value.nb_plays,
        }
    }
}

impl From<ec_db::Player> for Player {
    fn from(value: ec_db::Player) -> Self {
        Self {
            name: value.name,
            elo: value.elo,
        }
    }
}

impl From<ec_db::Event> for Event {
    fn from(value: ec_db::Event) -> Self {
        Self {
            name: value.name,
            games_count: value.games_count,
        }
    }
}

impl From<ec_db::Outcome> for Outcome {
    fn from(value: ec_db::Outcome) -> Self {
        match value {
            ec_db::Outcome::WhiteWin => Self::WhiteWin,
            ec_db::Outcome::BlackWin => Self::BlackWin,
            ec_db::Outcome::Draw => Self::Draw,
            ec_db::Outcome::Unknown => Self::Unknown,
        }
    }
}

impl From<ec_db::NormalizedGame> for NormalizedGame {
    fn from(value: ec_db::NormalizedGame) -> Self {
        Self {
            id: value.id,
            fen: value.fen,
            event: value.event,
            site: value.site,
            date: value.date,
            time: value.time,
            round: value.round,
            white: value.white,
            white_elo: value.white_elo,
            black: value.black,
            black_elo: value.black_elo,
            result: value.result.into(),
            ply_count: value.ply_count,
            moves: value.moves,
            time_control: value.time_control,
            other: value.other,
        }
    }
}

impl From<ec_db::DatabaseInfo> for DatabaseInfo {
    fn from(value: ec_db::DatabaseInfo) -> Self {
        Self {
            needs_conversion: value.needs_conversion,
            title: value.title,
            description: value.description,
            player_count: value.player_count,
            event_count: value.event_count,
            game_count: value.game_count,
            storage_size: value.storage_size,
            filename: value.filename,
        }
    }
}

impl From<Sides> for ec_db::Sides {
    fn from(value: Sides) -> Self {
        match value {
            Sides::BlackWhite => Self::BlackWhite,
            Sides::WhiteBlack => Self::WhiteBlack,
            Sides::Any => Self::Any,
        }
    }
}

impl From<GameSort> for ec_db::GameSort {
    fn from(value: GameSort) -> Self {
        match value {
            GameSort::Id => Self::Id,
            GameSort::Date => Self::Date,
            GameSort::WhiteElo => Self::WhiteElo,
            GameSort::BlackElo => Self::BlackElo,
            GameSort::AverageElo => Self::AverageElo,
            GameSort::PlyCount => Self::PlyCount,
        }
    }
}

impl From<PlayerSort> for ec_db::PlayerSort {
    fn from(value: PlayerSort) -> Self {
        match value {
            PlayerSort::Name => Self::Name,
            PlayerSort::Elo => Self::Elo,
        }
    }
}

impl From<TournamentSort> for ec_db::TournamentSort {
    fn from(value: TournamentSort) -> Self {
        match value {
            TournamentSort::Name => Self::Name,
            TournamentSort::GamesCount => Self::GamesCount,
        }
    }
}

impl From<SortDirection> for ec_db::SortDirection {
    fn from(value: SortDirection) -> Self {
        match value {
            SortDirection::Asc => Self::Asc,
            SortDirection::Desc => Self::Desc,
        }
    }
}

fn convert_options<A, B: From<A>>(options: QueryOptions<A>) -> ec_db::QueryOptions<B> {
    ec_db::QueryOptions {
        skip_count: options.skip_count,
        page: options.page,
        page_size: options.page_size,
        sort: options.sort.into(),
        direction: options.direction.into(),
    }
}

impl From<PositionQueryJs> for ec_db::PositionQueryJs {
    fn from(value: PositionQueryJs) -> Self {
        Self {
            fen: value.fen,
            type_: value.type_,
        }
    }
}

impl From<GameQuery> for ec_db::GameQuery {
    fn from(value: GameQuery) -> Self {
        Self {
            options: value.options.map(convert_options),
            player1: value.player1,
            player2: value.player2,
            tournament: value.tournament,
            start_date: value.start_date,
            end_date: value.end_date,
            range1: value.range1,
            range2: value.range2,
            sides: value.sides.map(Into::into),
            outcome: value.outcome,
            position: value.position.map(Into::into),
            wanted_result: value.wanted_result,
        }
    }
}

impl From<PlayerQuery> for ec_db::PlayerQuery {
    fn from(value: PlayerQuery) -> Self {
        Self {
            options: convert_options(value.options),
            name: value.name,
            range: value.range,
        }
    }
}

impl From<TournamentQuery> for ec_db::TournamentQuery {
    fn from(value: TournamentQuery) -> Self {
        Self {
            options: convert_options(value.options),
            name: value.name,
        }
    }
}

impl<T, U: From<T>> From<ec_db::QueryResponse<Vec<T>>> for QueryResponse<Vec<U>> {
    fn from(value: ec_db::QueryResponse<Vec<T>>) -> Self {
        Self {
            data: value.data.into_iter().map(Into::into).collect(),
            count: value.count,
        }
    }
}

impl From<ec_db::DatabaseProgress> for DatabaseProgress {
    fn from(value: ec_db::DatabaseProgress) -> Self {
        Self {
            id: value.id,
            progress: value.progress,
        }
    }
}

impl From<ec_db::PositionStats> for PositionStats {
    fn from(value: ec_db::PositionStats) -> Self {
        Self {
            move_: value.move_,
            total: value.total,
            white: value.white,
            draw: value.draw,
            black: value.black,
        }
    }
}

impl From<ec_db::GameOutcome> for GameOutcome {
    fn from(value: ec_db::GameOutcome) -> Self {
        match value {
            ec_db::GameOutcome::Won => Self::Won,
            ec_db::GameOutcome::Drawn => Self::Drawn,
            ec_db::GameOutcome::Lost => Self::Lost,
        }
    }
}

impl From<ec_db::StatsData> for StatsData {
    fn from(value: ec_db::StatsData) -> Self {
        Self {
            date: value.date,
            is_player_white: value.is_player_white,
            player_elo: value.player_elo,
            result: value.result.into(),
            time_control: value.time_control,
        }
    }
}

impl From<ec_db::SiteStatsData> for SiteStatsData {
    fn from(value: ec_db::SiteStatsData) -> Self {
        Self {
            site: value.site,
            player: value.player,
            data: value.data.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<ec_db::PlayerGameInfo> for PlayerGameInfo {
    fn from(value: ec_db::PlayerGameInfo) -> Self {
        Self {
            site_stats_data: value.site_stats_data.into_iter().map(Into::into).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_serializes_with_chess_notation_rename() {
        assert_eq!(
            serde_json::to_string(&Outcome::WhiteWin).unwrap(),
            "\"1-0\""
        );
        assert_eq!(
            serde_json::to_string(&Outcome::BlackWin).unwrap(),
            "\"0-1\""
        );
        assert_eq!(
            serde_json::to_string(&Outcome::Draw).unwrap(),
            "\"1/2-1/2\""
        );
        assert_eq!(serde_json::to_string(&Outcome::Unknown).unwrap(), "\"*\"");
    }

    #[test]
    fn outcome_deserializes_from_chess_notation() {
        assert_eq!(
            serde_json::from_str::<Outcome>("\"1-0\"").unwrap(),
            Outcome::WhiteWin
        );
        assert_eq!(
            serde_json::from_str::<Outcome>("\"0-1\"").unwrap(),
            Outcome::BlackWin
        );
        assert_eq!(
            serde_json::from_str::<Outcome>("\"1/2-1/2\"").unwrap(),
            Outcome::Draw
        );
        assert_eq!(
            serde_json::from_str::<Outcome>("\"*\"").unwrap(),
            Outcome::Unknown
        );
    }

    #[test]
    fn outcome_from_str_parses_all_known_values() {
        assert_eq!("1-0".parse::<Outcome>().unwrap(), Outcome::WhiteWin);
        assert_eq!("0-1".parse::<Outcome>().unwrap(), Outcome::BlackWin);
        assert_eq!("1/2-1/2".parse::<Outcome>().unwrap(), Outcome::Draw);
        assert_eq!("*".parse::<Outcome>().unwrap(), Outcome::Unknown);
    }

    #[test]
    fn outcome_from_str_rejects_unknown_values() {
        let err = "weird".parse::<Outcome>().unwrap_err();
        assert!(err.contains("weird"));
    }

    #[test]
    fn outcome_default_is_unknown() {
        assert_eq!(Outcome::default(), Outcome::Unknown);
    }

    #[test]
    fn puzzle_round_trips_through_json() {
        let puzzle = Puzzle {
            id: 7,
            fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1".to_string(),
            moves: "e2e4 e7e5".to_string(),
            rating: 1600,
            rating_deviation: 100,
            popularity: 50,
            nb_plays: 12,
        };
        let json = serde_json::to_string(&puzzle).unwrap();
        let back: Puzzle = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, 7);
        assert_eq!(back.fen, puzzle.fen);
        assert_eq!(back.rating, 1600);
        assert_eq!(back.nb_plays, 12);
    }

    #[test]
    fn player_round_trips_with_optional_fields_absent() {
        let player = Player {
            name: None,
            elo: None,
        };
        let json = serde_json::to_string(&player).unwrap();
        let back: Player = serde_json::from_str(&json).unwrap();
        assert_eq!(back.name, None);
        assert_eq!(back.elo, None);
    }

    #[test]
    fn event_round_trips_through_json() {
        let event = Event {
            name: Some("Tata Steel 2024".to_string()),
            games_count: 42,
        };
        let json = serde_json::to_string(&event).unwrap();
        let back: Event = serde_json::from_str(&json).unwrap();
        assert_eq!(back.name, Some("Tata Steel 2024".to_string()));
        assert_eq!(back.games_count, 42);
    }

    #[test]
    fn normalized_game_round_trips_with_optional_fields_absent() {
        let game = NormalizedGame {
            id: 1,
            fen: "8/8/8/8/8/8/8/K6k w - - 0 1".to_string(),
            event: "".to_string(),
            site: "".to_string(),
            date: None,
            time: None,
            round: None,
            white: "alice".to_string(),
            white_elo: None,
            black: "bob".to_string(),
            black_elo: None,
            result: Outcome::Draw,
            ply_count: None,
            moves: "e2e4".to_string(),
            time_control: None,
            other: None,
        };
        let json = serde_json::to_string(&game).unwrap();
        let back: NormalizedGame = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, 1);
        assert_eq!(back.result, Outcome::Draw);
        assert_eq!(back.date, None);
        assert_eq!(back.other, None);
    }

    #[test]
    fn normalized_game_round_trips_with_all_optional_fields_present() {
        let mut other = std::collections::HashMap::new();
        other.insert("opening".to_string(), "Ruy Lopez".to_string());
        let game = NormalizedGame {
            id: 2,
            fen: "8/8/8/8/8/8/8/K6k w - - 0 1".to_string(),
            event: "Candidates".to_string(),
            site: "X1".to_string(),
            date: Some("2024.01.01".to_string()),
            time: Some("12:00".to_string()),
            round: Some("1".to_string()),
            white: "alice".to_string(),
            white_elo: Some(2600),
            black: "bob".to_string(),
            black_elo: Some(2500),
            result: Outcome::WhiteWin,
            ply_count: Some(40),
            moves: "e2e4".to_string(),
            time_control: Some("90+30".to_string()),
            other: Some(other),
        };
        let json = serde_json::to_string(&game).unwrap();
        let back: NormalizedGame = serde_json::from_str(&json).unwrap();
        assert_eq!(back.white_elo, Some(2600));
        assert_eq!(back.ply_count, Some(40));
        assert_eq!(
            back.other.unwrap().get("opening"),
            Some(&"Ruy Lopez".to_string())
        );
    }
}

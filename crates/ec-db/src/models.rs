//! Plain request/response DTOs: query inputs, query results, row models and
//! progress payloads.
//!
//! Serde shapes match the shipping Tauri types (including the camelCase
//! `QueryOptions` fields and chess-notation outcome renames) so shell wrappers
//! can forward them without changing generated bindings.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Puzzle {
    pub id: i32,
    pub fen: String,
    pub moves: String,
    pub rating: i32,
    pub rating_deviation: i32,
    pub popularity: i32,
    pub nb_plays: i32,
}

#[derive(Default, Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Player {
    pub name: Option<String>,
    pub elo: Option<i32>,
}

#[derive(Default, Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Event {
    pub name: Option<String>,
    pub games_count: i32,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, Eq, PartialEq, Hash)]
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

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct NormalizedGame {
    pub id: i32,
    pub fen: String,
    pub event: String,
    pub site: String,
    pub date: Option<String>,
    pub time: Option<String>,
    pub round: Option<String>,
    pub white: String,
    pub white_elo: Option<i32>,
    pub black: String,
    pub black_elo: Option<i32>,
    pub result: Outcome,
    pub ply_count: Option<i32>,
    pub moves: String,
    pub time_control: Option<String>,
    pub other: Option<std::collections::HashMap<String, String>>,
}

/// Metadata of one database file, read from DuckDB or from a legacy SQLite
/// source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum Sides {
    BlackWhite,
    WhiteBlack,
    Any,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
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

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum SortDirection {
    #[serde(rename = "asc")]
    Asc,
    #[default]
    #[serde(rename = "desc")]
    Desc,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct QueryOptions<SortT> {
    pub skip_count: bool,
    pub page: Option<i32>,
    pub page_size: Option<i32>,
    pub sort: SortT,
    pub direction: SortDirection,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct GameQuery {
    pub options: Option<QueryOptions<GameSort>>,
    pub player1: Option<String>,
    pub player2: Option<String>,
    pub tournament: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub range1: Option<(i32, i32)>,
    pub range2: Option<(i32, i32)>,
    pub sides: Option<Sides>,
    pub outcome: Option<String>,
    pub position: Option<PositionQueryJs>,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct QueryResponse<T> {
    pub data: T,
    pub count: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct PlayerQuery {
    pub options: QueryOptions<PlayerSort>,
    pub name: Option<String>,
    pub range: Option<(i32, i32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum PlayerSort {
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "elo")]
    Elo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum TournamentSort {
    #[serde(rename = "name")]
    Name,
    #[serde(rename = "games_count")]
    GamesCount,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct TournamentQuery {
    pub options: QueryOptions<TournamentSort>,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PlayerGameInfo {
    pub site_stats_data: Vec<SiteStatsData>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[repr(u8)] // Ensure minimal memory usage (as u8)
pub enum GameOutcome {
    #[default]
    Won = 0,
    Drawn = 1,
    Lost = 2,
}

impl GameOutcome {
    pub fn from_str(result_str: &str, is_white: bool) -> Option<Self> {
        match result_str {
            "1-0" => Some(if is_white {
                GameOutcome::Won
            } else {
                GameOutcome::Lost
            }),
            "1/2-1/2" => Some(GameOutcome::Drawn),
            "0-1" => Some(if is_white {
                GameOutcome::Lost
            } else {
                GameOutcome::Won
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SiteStatsData {
    pub site: String,
    pub player: String,
    pub data: Vec<StatsData>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct StatsData {
    pub date: String,
    pub is_player_white: bool,
    pub player_elo: i32,
    pub result: GameOutcome,
    pub time_control: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DatabaseProgress {
    pub id: String,
    pub progress: f64,
}

/// Position-search query: an exact FEN or a Scoutfish JSON move query.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct PositionQueryJs {
    pub fen: String,
    pub type_: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PositionStats {
    #[serde(rename = "move")]
    pub move_: String,
    pub total: i32,
    pub white: i32,
    pub draw: i32,
    pub black: i32,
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

    #[test]
    fn query_options_use_camel_case_wire_names() {
        let options = QueryOptions {
            skip_count: true,
            page: Some(2),
            page_size: Some(50),
            sort: GameSort::AverageElo,
            direction: SortDirection::Asc,
        };
        let json = serde_json::to_value(&options).unwrap();
        assert_eq!(json["skipCount"], true);
        assert_eq!(json["page"], 2);
        assert_eq!(json["pageSize"], 50);
        assert_eq!(json["sort"], "averageElo");
        assert_eq!(json["direction"], "asc");
    }

    #[test]
    fn game_query_preserves_snake_case_argument_names() {
        let query = GameQuery {
            start_date: Some("2026.01.01".into()),
            end_date: Some("2026.12.31".into()),
            wanted_result: Some("whitewon".into()),
            ..Default::default()
        };
        let json = serde_json::to_value(&query).unwrap();
        assert_eq!(json["start_date"], "2026.01.01");
        assert_eq!(json["end_date"], "2026.12.31");
        assert_eq!(json["wanted_result"], "whitewon");
    }
}

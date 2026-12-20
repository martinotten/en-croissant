//! Lichess opening explorer, tablebase, FIDE lookup and cloud-evaluation HTTP
//! helpers ported from `src/utils/lichess/api.tsx` and `explorer.ts`.

use std::collections::BTreeMap;

use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::{AccountsError, HttpError};
use crate::headers::api_headers;
use crate::http::{HttpClient, HttpHeaders, HttpRequest};
use crate::secret::AccessToken;

// ---------------------------------------------------------------------------
// Explorer options and query builders
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LichessVariant {
    Standard,
    Chess960,
    Crazyhouse,
    Antichess,
    Atomic,
    Horde,
    KingOfTheHill,
    RacingKings,
    ThreeCheck,
    FromPosition,
}

impl LichessVariant {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Chess960 => "chess960",
            Self::Crazyhouse => "crazyhouse",
            Self::Antichess => "antichess",
            Self::Atomic => "atomic",
            Self::Horde => "horde",
            Self::KingOfTheHill => "kingOfTheHill",
            Self::RacingKings => "racingKings",
            Self::ThreeCheck => "threeCheck",
            Self::FromPosition => "fromPosition",
        }
    }

    pub const ALL: [Self; 10] = [
        Self::Standard,
        Self::Chess960,
        Self::Crazyhouse,
        Self::Antichess,
        Self::Atomic,
        Self::Horde,
        Self::KingOfTheHill,
        Self::RacingKings,
        Self::ThreeCheck,
        Self::FromPosition,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LichessGameSpeed {
    UltraBullet,
    Bullet,
    Blitz,
    Rapid,
    Classical,
    Correspondence,
}

impl LichessGameSpeed {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UltraBullet => "ultraBullet",
            Self::Bullet => "bullet",
            Self::Blitz => "blitz",
            Self::Rapid => "rapid",
            Self::Classical => "classical",
            Self::Correspondence => "correspondence",
        }
    }

    pub const ALL: [Self; 6] = [
        Self::UltraBullet,
        Self::Bullet,
        Self::Blitz,
        Self::Rapid,
        Self::Classical,
        Self::Correspondence,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LichessRating {
    #[serde(rename = "0")]
    R0,
    #[serde(rename = "1000")]
    R1000,
    #[serde(rename = "1200")]
    R1200,
    #[serde(rename = "1400")]
    R1400,
    #[serde(rename = "1600")]
    R1600,
    #[serde(rename = "1800")]
    R1800,
    #[serde(rename = "2000")]
    R2000,
    #[serde(rename = "2200")]
    R2200,
    #[serde(rename = "2500")]
    R2500,
}

impl LichessRating {
    pub const ALL: [Self; 9] = [
        Self::R0,
        Self::R1000,
        Self::R1200,
        Self::R1400,
        Self::R1600,
        Self::R1800,
        Self::R2000,
        Self::R2200,
        Self::R2500,
    ];

    pub fn as_u32(self) -> u32 {
        match self {
            Self::R0 => 0,
            Self::R1000 => 1000,
            Self::R1200 => 1200,
            Self::R1400 => 1400,
            Self::R1600 => 1600,
            Self::R1800 => 1800,
            Self::R2000 => 2000,
            Self::R2200 => 2200,
            Self::R2500 => 2500,
        }
    }

    pub fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::R0),
            1000 => Some(Self::R1000),
            1200 => Some(Self::R1200),
            1400 => Some(Self::R1400),
            1600 => Some(Self::R1600),
            1800 => Some(Self::R1800),
            2000 => Some(Self::R2000),
            2200 => Some(Self::R2200),
            2500 => Some(Self::R2500),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PlayerColor {
    White,
    Black,
}

impl PlayerColor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::White => "white",
            Self::Black => "black",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessGamesOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<LichessVariant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speeds: Option<Vec<LichessGameSpeed>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratings: Option<Vec<LichessRating>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moves: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_games: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_games: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub player: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<PlayerColor>,
}

impl LichessGamesOptions {
    /// Defaults used by the React Database panel (`lichessOptionsAtom`):
    /// ratings 1000–2500 (all buckets except 0), every speed except
    /// `ultraBullet`, and `color: "white"`.
    pub fn react_defaults() -> Self {
        Self {
            variant: None,
            speeds: Some(vec![
                LichessGameSpeed::Bullet,
                LichessGameSpeed::Blitz,
                LichessGameSpeed::Rapid,
                LichessGameSpeed::Classical,
                LichessGameSpeed::Correspondence,
            ]),
            ratings: Some(vec![
                LichessRating::R1000,
                LichessRating::R1200,
                LichessRating::R1400,
                LichessRating::R1600,
                LichessRating::R1800,
                LichessRating::R2000,
                LichessRating::R2200,
                LichessRating::R2500,
            ]),
            since: None,
            until: None,
            moves: None,
            top_games: None,
            recent_games: None,
            player: None,
            color: Some(PlayerColor::White),
        }
    }

    /// Validation equivalent to `lichessGamesOptionsSchema` (color required,
    /// game counts must be non-negative).
    pub fn validate(&self) -> Result<(), AccountsError> {
        if self.color.is_none() {
            return Err(AccountsError::InvalidResponse(
                "color is required".to_string(),
            ));
        }
        for (name, value) in [
            ("moves", self.moves),
            ("topGames", self.top_games),
            ("recentGames", self.recent_games),
        ] {
            if value.is_some_and(|value| value < 0) {
                return Err(AccountsError::InvalidResponse(format!(
                    "{name} must be non-negative"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterGamesOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<NaiveDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moves: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_games: Option<i64>,
}

impl MasterGamesOptions {
    /// Defaults used by the React Database panel (`masterOptionsAtom`): `{}`.
    pub fn react_defaults() -> Self {
        Self::default()
    }

    /// Validation equivalent to `masterOptionsSchema`.
    pub fn validate(&self) -> Result<(), AccountsError> {
        for (name, value) in [("moves", self.moves), ("topGames", self.top_games)] {
            if value.is_some_and(|value| value < 0) {
                return Err(AccountsError::InvalidResponse(format!(
                    "{name} must be non-negative"
                )));
            }
        }
        Ok(())
    }
}

fn format_lichess_date(date: NaiveDate) -> String {
    format!("{:04}-{:02}", date.year(), date.month())
}

fn format_master_date(date: NaiveDate) -> String {
    date.year().to_string()
}

fn format_rating(rating: LichessRating) -> String {
    rating.as_u32().to_string()
}

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

pub fn get_lichess_games_query_params(fen: &str, options: Option<&LichessGamesOptions>) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("fen", fen);
    if let Some(options) = options {
        if options.color.is_some() {
            if let Some(player) = options.player.as_deref() {
                if !player.is_empty() {
                    serializer.append_pair("player", player);
                    if let Some(color) = options.color {
                        serializer.append_pair("color", color.as_str());
                    }
                }
            }
        }
        if let Some(variant) = options.variant {
            serializer.append_pair("variant", variant.as_str());
        }
        if let Some(speeds) = options.speeds.as_ref() {
            if !speeds.is_empty() {
                let joined = speeds
                    .iter()
                    .map(|speed| speed.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                serializer.append_pair("speeds", &joined);
            }
        }
        if let Some(ratings) = options.ratings.as_ref() {
            if !ratings.is_empty() {
                let joined = ratings
                    .iter()
                    .map(|rating| format_rating(*rating))
                    .collect::<Vec<_>>()
                    .join(",");
                serializer.append_pair("ratings", &joined);
            }
        }
        if let Some(since) = options.since {
            serializer.append_pair("since", &format_lichess_date(since));
        }
        if let Some(until) = options.until {
            serializer.append_pair("until", &format_lichess_date(until));
        }
        if let Some(moves) = options.moves {
            if (0..=MAX_SAFE_INTEGER).contains(&moves) {
                serializer.append_pair("moves", &moves.to_string());
            }
        }
        if let Some(top_games) = options.top_games {
            if (0..=4).contains(&top_games) {
                serializer.append_pair("topGames", &top_games.to_string());
            }
        }
        if let Some(recent_games) = options.recent_games {
            if (0..=4).contains(&recent_games) {
                serializer.append_pair("recentGames", &recent_games.to_string());
            }
        }
    }
    serializer.finish()
}

pub fn get_master_games_query_params(fen: &str, options: Option<&MasterGamesOptions>) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("fen", fen);
    if let Some(options) = options {
        if let Some(since) = options.since {
            serializer.append_pair("since", &format_master_date(since));
        }
        if let Some(until) = options.until {
            serializer.append_pair("until", &format_master_date(until));
        }
        if let Some(moves) = options.moves {
            if (0..=MAX_SAFE_INTEGER).contains(&moves) {
                serializer.append_pair("moves", &moves.to_string());
            }
        }
        if let Some(top_games) = options.top_games {
            if (0..=15).contains(&top_games) {
                serializer.append_pair("topGames", &top_games.to_string());
            }
        }
    }
    serializer.finish()
}

// ---------------------------------------------------------------------------
// Response models
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorerOpening {
    #[serde(default)]
    pub eco: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PositionPlayer {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub rating: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PositionGame {
    #[serde(default)]
    pub uci: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub winner: Option<String>,
    #[serde(default)]
    pub speed: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub black: PositionPlayer,
    #[serde(default)]
    pub white: PositionPlayer,
    #[serde(default)]
    pub year: f64,
    #[serde(default)]
    pub month: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PositionMove {
    #[serde(default)]
    pub uci: String,
    #[serde(default)]
    pub san: String,
    #[serde(default)]
    pub average_rating: f64,
    #[serde(default)]
    pub white: f64,
    #[serde(default)]
    pub black: f64,
    #[serde(default)]
    pub draws: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<ExplorerOpening>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PositionData {
    #[serde(default)]
    pub white: f64,
    #[serde(default)]
    pub black: f64,
    #[serde(default)]
    pub draws: f64,
    #[serde(default)]
    pub moves: Vec<PositionMove>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_games: Option<Vec<PositionGame>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_games: Option<Vec<PositionGame>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<ExplorerOpening>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TablebaseCategory {
    Win,
    Unknown,
    MaybeWin,
    CursedWin,
    Draw,
    BlessedLoss,
    MaybeLoss,
    Loss,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TablebaseMove {
    #[serde(default)]
    pub uci: String,
    #[serde(default)]
    pub san: String,
    #[serde(default)]
    pub zeroing: bool,
    #[serde(default)]
    pub checkmate: bool,
    #[serde(default)]
    pub stalemate: bool,
    #[serde(default)]
    pub variant_win: bool,
    #[serde(default)]
    pub variant_loss: bool,
    #[serde(default)]
    pub insufficient_material: bool,
    #[serde(default)]
    pub dtz: i64,
    #[serde(default)]
    pub precise_dtz: i64,
    #[serde(default)]
    pub dtm: i64,
    #[serde(default)]
    pub category: Option<TablebaseCategory>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TablebaseData {
    #[serde(default)]
    pub checkmate: bool,
    #[serde(default)]
    pub stalemate: bool,
    #[serde(default)]
    pub variant_win: bool,
    #[serde(default)]
    pub variant_loss: bool,
    #[serde(default)]
    pub insufficient_material: bool,
    #[serde(default)]
    pub dtz: i64,
    #[serde(default)]
    pub precise_dtz: i64,
    #[serde(default)]
    pub dtm: i64,
    #[serde(default)]
    pub category: Option<TablebaseCategory>,
    #[serde(default)]
    pub moves: Vec<TablebaseMove>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FidePlayer {
    #[serde(default)]
    pub name: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CloudPv {
    Cp { cp: f64, moves: String },
    Mate { mate: f64, moves: String },
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CloudEvaluation {
    #[serde(default)]
    pub fen: String,
    #[serde(default)]
    pub knodes: f64,
    #[serde(default)]
    pub depth: f64,
    #[serde(default)]
    pub pvs: Vec<CloudPv>,
}

// ---------------------------------------------------------------------------
// HTTP calls
// ---------------------------------------------------------------------------

fn token_headers(token: Option<&AccessToken>, user_agent: &str) -> HttpHeaders {
    let extra = match token.filter(|token| !token.is_empty()) {
        Some(token) => {
            HttpHeaders::new().with("Authorization", format!("Bearer {}", token.expose_secret()))
        }
        None => HttpHeaders::new(),
    };
    api_headers(user_agent, extra)
}

pub async fn get_lichess_games(
    http: &dyn HttpClient,
    user_agent: &str,
    fen: &str,
    options: &LichessGamesOptions,
    token: Option<&AccessToken>,
    cancel: &CancelToken,
) -> Result<PositionData, AccountsError> {
    cancel.check()?;
    let path = match options.player.as_deref() {
        Some(player) if !player.is_empty() => "player",
        _ => "lichess",
    };
    let query = get_lichess_games_query_params(fen, Some(options));
    let url = format!("https://explorer.lichess.org/{path}?{query}");
    let request = HttpRequest::get(url).with_headers(token_headers(token, user_agent));
    let response = http.send(request, cancel).await?;
    if !response.ok() {
        return Err(AccountsError::LichessExplorer {
            status: response.status,
            status_text: response.status_text,
        });
    }
    Ok(response.json()?)
}

pub async fn get_master_games(
    http: &dyn HttpClient,
    user_agent: &str,
    fen: &str,
    options: &MasterGamesOptions,
    token: Option<&AccessToken>,
    cancel: &CancelToken,
) -> Result<PositionData, AccountsError> {
    cancel.check()?;
    let query = get_master_games_query_params(fen, Some(options));
    let url = format!("https://explorer.lichess.org/masters?{query}");
    let request = HttpRequest::get(url).with_headers(token_headers(token, user_agent));
    let response = http.send(request, cancel).await?;
    if !response.ok() {
        return Err(AccountsError::MasterExplorer {
            status: response.status,
            status_text: response.status_text,
        });
    }
    Ok(response.json()?)
}

pub async fn get_tablebase_info(
    http: &dyn HttpClient,
    user_agent: &str,
    fen: &str,
    cancel: &CancelToken,
) -> Result<TablebaseData, AccountsError> {
    cancel.check()?;
    let url = format!("https://tablebase.lichess.org/standard?fen={fen}");
    let request = HttpRequest::get(url).with_headers(api_headers(user_agent, HttpHeaders::new()));
    let response = http.send(request, cancel).await?;
    if !response.ok() {
        return Err(AccountsError::Tablebase(fen.to_string()));
    }
    Ok(response.json()?)
}

fn is_js_number(value: &str) -> bool {
    !value.trim().is_empty()
        && value
            .trim()
            .parse::<f64>()
            .map(|number| !number.is_nan())
            .unwrap_or(false)
}

pub async fn get_fide_player(
    http: &dyn HttpClient,
    user_agent: &str,
    query: &str,
    cancel: &CancelToken,
) -> Result<FidePlayer, AccountsError> {
    cancel.check()?;
    let headers = api_headers(
        user_agent,
        HttpHeaders::new().with("Accept", "application/json"),
    );
    let numeric = is_js_number(query);
    let url = if numeric {
        format!("https://lichess.org/api/fide/player/{query}")
    } else {
        format!("https://lichess.org/api/fide/player?q={query}")
    };
    let response = http
        .send(HttpRequest::get(url).with_headers(headers), cancel)
        .await?;
    if !response.ok() {
        return Err(AccountsError::PlayerNotFound);
    }
    if numeric {
        Ok(response.json()?)
    } else {
        let players: Vec<FidePlayer> = response.json()?;
        players
            .into_iter()
            .next()
            .ok_or(AccountsError::PlayerNotFound)
    }
}

pub async fn get_cloud_evaluation(
    http: &dyn HttpClient,
    user_agent: &str,
    fen: &str,
    multipv: u32,
    cancel: &CancelToken,
) -> Result<CloudEvaluation, AccountsError> {
    cancel.check()?;
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("fen", fen);
    serializer.append_pair("multiPv", &multipv.to_string());
    let url = format!("https://lichess.org/api/cloud-eval?{}", serializer.finish());
    let request = HttpRequest::get(url).with_headers(api_headers(user_agent, HttpHeaders::new()));
    let response = http.send(request, cancel).await?;
    if !response.ok() {
        return Err(AccountsError::Http(HttpError::Status {
            status: response.status,
            url: response.url,
        }));
    }
    Ok(response.json()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).unwrap()
    }

    #[test]
    fn options_validate_color_and_non_negative_counts() {
        let options = LichessGamesOptions {
            color: Some(PlayerColor::Black),
            ..Default::default()
        };
        assert!(options.validate().is_ok());
        assert!(LichessGamesOptions::default().validate().is_err());
        assert!(LichessGamesOptions {
            color: Some(PlayerColor::White),
            moves: Some(-1),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(MasterGamesOptions {
            moves: Some(10),
            top_games: Some(4),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(MasterGamesOptions {
            top_games: Some(-1),
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn schema_enums_roundtrip_all_members() {
        for variant in LichessVariant::ALL {
            let json = serde_json::to_string(&variant).unwrap();
            let parsed: LichessVariant = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, variant);
            assert_eq!(parsed.as_str(), json.trim_matches('"'));
        }
        for speed in LichessGameSpeed::ALL {
            let json = serde_json::to_string(&speed).unwrap();
            let parsed: LichessGameSpeed = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, speed);
        }
        for rating in LichessRating::ALL {
            let json = serde_json::to_string(&rating).unwrap();
            let parsed: LichessRating = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, rating);
            assert_eq!(LichessRating::from_u32(rating.as_u32()), Some(rating));
        }
        assert!(serde_json::from_str::<PlayerColor>("\"gray\"").is_err());
        assert!(serde_json::from_str::<PlayerColor>("\"black\"").is_ok());
    }

    #[test]
    fn query_params_match_ts_cases() {
        let options = LichessGamesOptions {
            variant: Some(LichessVariant::Standard),
            speeds: Some(vec![LichessGameSpeed::Blitz]),
            ratings: Some(vec![LichessRating::R1600]),
            since: Some(date(2020, 1, 1)),
            until: Some(date(2021, 2, 1)),
            moves: Some(12),
            top_games: Some(3),
            recent_games: Some(2),
            player: Some("alice".into()),
            color: Some(PlayerColor::White),
        };
        assert_eq!(
            get_lichess_games_query_params("startpos", Some(&options)),
            "fen=startpos&player=alice&color=white&variant=standard&speeds=blitz&ratings=1600&since=2020-01&until=2021-02&moves=12&topGames=3&recentGames=2"
        );
        assert_eq!(
            get_lichess_games_query_params("startpos", None),
            "fen=startpos"
        );
    }

    #[test]
    fn master_query_params_match_ts_cases() {
        assert_eq!(
            get_master_games_query_params("a+b#c", None),
            "fen=a%2Bb%23c"
        );
        let options = MasterGamesOptions {
            since: Some(date(2020, 6, 1)),
            until: Some(date(2021, 8, 1)),
            moves: Some(10),
            top_games: Some(4),
        };
        assert_eq!(
            get_master_games_query_params("startpos", Some(&options)),
            "fen=startpos&since=2020&until=2021&moves=10&topGames=4"
        );
    }
}

//! Plain request/response DTOs with the shipping TypeScript/API wire shapes.

use serde::{Deserialize, Serialize};

use crate::secret::AccessToken;

// ---------------------------------------------------------------------------
// Chess.com account / stats
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChessComPerfLast {
    pub rating: f64,
    pub date: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rd: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChessComPerfRecord {
    pub win: f64,
    pub loss: f64,
    pub draw: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChessComPerf {
    pub last: ChessComPerfLast,
    pub record: ChessComPerfRecord,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ChessComStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chess_daily: Option<ChessComPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chess_rapid: Option<ChessComPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chess_blitz: Option<ChessComPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chess_bullet: Option<ChessComPerf>,
}

/// Entry returned by `getStats` for the ratings panel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChessComStatEntry {
    pub value: f64,
    pub label: String,
}

pub fn get_stats(stats: &ChessComStats) -> Vec<ChessComStatEntry> {
    let mut entries = Vec::new();
    let mut push = |perf: Option<&ChessComPerf>, label: &str| {
        if let Some(perf) = perf {
            entries.push(ChessComStatEntry {
                value: perf.last.rating,
                label: label.to_string(),
            });
        }
    };
    push(stats.chess_bullet.as_ref(), "Bullet");
    push(stats.chess_blitz.as_ref(), "Blitz");
    push(stats.chess_rapid.as_ref(), "Rapid");
    push(stats.chess_daily.as_ref(), "Daily");
    entries
}

// ---------------------------------------------------------------------------
// Lichess account
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessPerf {
    #[serde(default)]
    pub games: u64,
    #[serde(default)]
    pub rating: f64,
    #[serde(default)]
    pub rd: f64,
    #[serde(default)]
    pub prog: f64,
    #[serde(default)]
    pub prov: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LichessStorm {
    #[serde(default)]
    pub runs: u64,
    #[serde(default)]
    pub score: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessPerfs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chess960: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub atomic: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub racing_kings: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ultra_bullet: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blitz: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub king_of_the_hill: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bullet: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correspondence: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horde: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub puzzle: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rapid: Option<LichessPerf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storm: Option<LichessStorm>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessProfile {
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub bio: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub fide_rating: f64,
    #[serde(default)]
    pub uscf_rating: f64,
    #[serde(default)]
    pub ecf_rating: f64,
    #[serde(default)]
    pub links: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessPlayTime {
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub tv: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessCount {
    #[serde(default)]
    pub all: u64,
    #[serde(default)]
    pub rated: u64,
    #[serde(default)]
    pub ai: u64,
    #[serde(default)]
    pub draw: u64,
    #[serde(default)]
    pub draw_h: u64,
    #[serde(default)]
    pub loss: u64,
    #[serde(default)]
    pub loss_h: u64,
    #[serde(default)]
    pub win: u64,
    #[serde(default)]
    pub win_h: u64,
    #[serde(default)]
    pub bookmark: u64,
    #[serde(default)]
    pub playing: u64,
    #[serde(default, rename = "import")]
    pub import: u64,
    #[serde(default)]
    pub me: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessAccount {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perfs: Option<LichessPerfs>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub tos_violation: bool,
    #[serde(default)]
    pub profile: LichessProfile,
    #[serde(default)]
    pub seen_at: i64,
    #[serde(default)]
    pub patron: bool,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub play_time: LichessPlayTime,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub playing: String,
    #[serde(default)]
    pub completion_rate: f64,
    #[serde(default)]
    pub count: LichessCount,
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub followable: bool,
    #[serde(default)]
    pub following: bool,
    #[serde(default)]
    pub blocking: bool,
    #[serde(default)]
    pub follows_you: bool,
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

/// Session shape matching `src/utils/session.ts`. The access token is skipped
/// by serde so snapshots/exports can never leak credentials; persistent tokens
/// live in the credential store.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessSession {
    pub username: String,
    pub account: LichessAccount,
    #[serde(skip, default)]
    pub access_token: Option<AccessToken>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChessComSession {
    pub username: String,
    pub stats: ChessComStats,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lichess: Option<LichessSession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chess_com: Option<ChessComSession>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub player: Option<String>,
    #[serde(default)]
    pub updated_at: i64,
}

// ---------------------------------------------------------------------------
// Lookup / game / archive results
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccountLookupResult<T> {
    Ok {
        account: T,
    },
    NotFound {
        status: u16,
        url: String,
    },
    InvalidResponse {
        status: u16,
        url: String,
        details: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChessComGameType {
    Live,
    Daily,
}

impl ChessComGameType {
    pub fn as_str(self) -> &'static str {
        match self {
            ChessComGameType::Live => "live",
            ChessComGameType::Daily => "daily",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChessComGameResult {
    Ok {
        pgn: String,
    },
    NotFound {
        status: u16,
        url: String,
    },
    InvalidResponse {
        status: u16,
        url: String,
        details: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChessComArchiveGame {
    pub pgn: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChessComArchiveResult {
    Ok {
        games: Vec<ChessComArchiveGame>,
        status: u16,
        url: String,
    },
    InvalidResponse {
        status: u16,
        url: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct LichessAccountInput {
    pub username: Option<String>,
    pub token: Option<AccessToken>,
}

impl LichessAccountInput {
    pub fn username(username: impl Into<String>) -> Self {
        Self {
            username: Some(username.into()),
            token: None,
        }
    }

    pub fn token(token: AccessToken) -> Self {
        Self {
            username: None,
            token: Some(token),
        }
    }

    pub fn with_token(mut self, token: AccessToken) -> Self {
        self.token = Some(token);
        self
    }

    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }
}

/// Report returned by the Chess.com download use case. `pgn` is identical to
/// what was appended to the games file so callers can pass it to `ec-db`
/// without re-reading the file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChessComDownloadReport {
    pub username: String,
    pub path: String,
    pub filtered_archives: Vec<String>,
    pub fetched_archives: Vec<String>,
    pub games_count: usize,
    pub pgn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_archive: Option<String>,
}

/// Report returned by the Lichess download use case.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LichessDownloadReport {
    pub username: String,
    pub url: String,
    pub total_size: Option<u64>,
    pub path: Option<String>,
    /// PGN read back from `path` by [`crate::AccountsService::download_lichess_games`]
    /// so callers can hand it to `ec-db`; `None` for the raw port use case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgn: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chesscom_stats_shape_matches_api_and_get_stats_order() {
        let stats: ChessComStats = serde_json::from_str(
            r#"{
                "chess_blitz": { "last": { "rating": 1800, "date": 1 }, "record": { "win": 1, "loss": 2, "draw": 3 } }
            }"#,
        )
        .unwrap();
        assert_eq!(stats.chess_blitz.as_ref().unwrap().last.rating, 1800.0);
        let entries = get_stats(&ChessComStats {
            chess_bullet: Some(ChessComPerf {
                last: ChessComPerfLast {
                    rating: 3100.0,
                    date: 0.0,
                    rd: None,
                },
                record: ChessComPerfRecord::default(),
            }),
            chess_blitz: Some(ChessComPerf {
                last: ChessComPerfLast {
                    rating: 3000.0,
                    date: 0.0,
                    rd: None,
                },
                record: ChessComPerfRecord::default(),
            }),
            chess_rapid: Some(ChessComPerf {
                last: ChessComPerfLast {
                    rating: 2900.0,
                    date: 0.0,
                    rd: None,
                },
                record: ChessComPerfRecord::default(),
            }),
            chess_daily: Some(ChessComPerf {
                last: ChessComPerfLast {
                    rating: 2500.0,
                    date: 0.0,
                    rd: None,
                },
                record: ChessComPerfRecord::default(),
            }),
        });
        assert_eq!(
            entries,
            vec![
                ChessComStatEntry {
                    value: 3100.0,
                    label: "Bullet".into()
                },
                ChessComStatEntry {
                    value: 3000.0,
                    label: "Blitz".into()
                },
                ChessComStatEntry {
                    value: 2900.0,
                    label: "Rapid".into()
                },
                ChessComStatEntry {
                    value: 2500.0,
                    label: "Daily".into()
                },
            ]
        );
    }

    #[test]
    fn lichess_session_serialization_never_includes_the_token() {
        let token = AccessToken::new("secret-token");
        let session = Session {
            lichess: Some(LichessSession {
                username: "alice".into(),
                account: LichessAccount {
                    id: "alice".into(),
                    username: "alice".into(),
                    ..Default::default()
                },
                access_token: Some(token),
            }),
            chess_com: None,
            player: Some("Alice".into()),
            updated_at: 1,
        };
        let json = serde_json::to_string(&session).unwrap();
        assert!(!json.contains("secret-token"));
        assert!(!json.contains("accessToken"));
        assert!(json.contains("\"username\":\"alice\""));
        assert!(!format!("{session:?}").contains("secret-token"));
    }

    #[test]
    fn account_lookup_result_wire_shape() {
        let ok: AccountLookupResult<ChessComStats> = AccountLookupResult::Ok {
            account: account_min(),
        };
        let ok_json = serde_json::to_value(&ok).unwrap();
        assert_eq!(ok_json["kind"], "ok");
        assert_eq!(ok_json["account"]["chess_blitz"]["last"]["rating"], 1800.0);
        let not_found: AccountLookupResult<ChessComStats> = AccountLookupResult::NotFound {
            status: 404,
            url: "https://api.test/u".into(),
        };
        assert_eq!(
            serde_json::to_value(&not_found).unwrap(),
            serde_json::json!({ "kind": "not_found", "status": 404, "url": "https://api.test/u" })
        );
    }

    fn account_min() -> ChessComStats {
        ChessComStats {
            chess_daily: None,
            chess_rapid: None,
            chess_blitz: Some(ChessComPerf {
                last: ChessComPerfLast {
                    rating: 1800.0,
                    date: 1.0,
                    rd: None,
                },
                record: ChessComPerfRecord {
                    win: 1.0,
                    loss: 2.0,
                    draw: 3.0,
                },
            }),
            chess_bullet: None,
        }
    }
}

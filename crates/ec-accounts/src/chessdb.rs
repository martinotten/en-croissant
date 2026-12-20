//! ChessDB cloud position and best-move queries.
//!
//! Ports the endpoint and response handling from `src/utils/chessdb/api.ts`.
//! Scores returned by ChessDB uses the side-to-move perspective; the public
//! helpers normalise them to White's point of view, matching the React adapter.

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::{AccountsError, HttpError};
use crate::headers::api_headers;
use crate::http::{HttpClient, HttpHeaders, HttpRequest};

/// ChessDB query endpoint.
pub const CHESSDB_ENDPOINT: &str = "https://www.chessdb.cn/cdb.php";

/// Convert a raw ChessDB score into centipawns, mate distance or DTZ value.
///
/// Mirrors `chessDBevalToScore` in `src/utils/chessdb/api.ts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChessDbScore {
    Cp(i32),
    Mate(i32),
    Dtz(i32),
}

impl Default for ChessDbScore {
    fn default() -> Self {
        Self::Cp(0)
    }
}

pub fn chessdb_score(score: i64) -> ChessDbScore {
    let sign = if score > 0 { 1 } else { -1 };
    let magnitude = score.abs();
    if magnitude > 25_000 {
        let mate = ((30_000 - magnitude + 1) / 2) * sign;
        ChessDbScore::Mate(mate as i32)
    } else if magnitude > 20_000 {
        ChessDbScore::Dtz(((25_000 - magnitude) * sign) as i32)
    } else if magnitude > 15_000 {
        ChessDbScore::Dtz(((20_000 - magnitude) * sign) as i32)
    } else {
        ChessDbScore::Cp(score as i32)
    }
}

/// One move returned by ChessDB's `queryall` action.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChessDbPositionMove {
    #[serde(default)]
    pub uci: String,
    #[serde(default)]
    pub san: String,
    /// Score normalised to White's point of view.
    #[serde(default)]
    pub score: i64,
    #[serde(default)]
    pub rank: i64,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub winrate: Option<String>,
}

/// Best-move/PV details returned by ChessDB's `querypv` action.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChessDbBest {
    #[serde(default)]
    pub depth: u32,
    /// Score normalised to White's point of view.
    #[serde(default)]
    pub score: i64,
    #[serde(default)]
    pub pv: Vec<String>,
    #[serde(default, rename = "pvSAN")]
    pub pv_san: Vec<String>,
}

/// A typed ChessDB analysis line ready for display.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChessDbLine {
    pub uci: Vec<String>,
    pub san: Vec<String>,
    /// Score converted from ChessDB's tablebase-aware scale.
    pub score: ChessDbScore,
    #[serde(default)]
    pub depth: u32,
    #[serde(default)]
    pub rank: i64,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub winrate: Option<String>,
}

#[derive(Deserialize)]
struct QueryAllResponse {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    moves: Vec<RawChessDbMove>,
}

#[derive(Deserialize)]
struct RawChessDbMove {
    #[serde(default)]
    uci: String,
    #[serde(default)]
    san: String,
    #[serde(default)]
    score: i64,
    #[serde(default)]
    rank: i64,
    #[serde(default)]
    note: String,
    #[serde(default)]
    winrate: Option<String>,
}

#[derive(Deserialize)]
struct QueryBestResponse {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    depth: u32,
    #[serde(default)]
    score: i64,
    #[serde(default)]
    pv: Vec<String>,
    #[serde(default, rename = "pvSAN")]
    pv_san: Vec<String>,
}

fn query_url(action: &str, fen: &str) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("action", action);
    serializer.append_pair("json", "1");
    if action == "querypv" {
        serializer.append_pair("stable", "1");
    }
    serializer.append_pair("board", fen);
    format!("{CHESSDB_ENDPOINT}?{}", serializer.finish())
}

fn is_black_to_move(fen: &str) -> bool {
    fen.split_whitespace().nth(1) == Some("b")
}

async fn send_json<T: for<'de> Deserialize<'de>>(
    http: &dyn HttpClient,
    user_agent: &str,
    url: String,
    cancel: &CancelToken,
) -> Result<T, AccountsError> {
    cancel.check()?;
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

/// Queries all known moves for `fen` (`action=queryall`).
///
/// Returns an empty list when ChessDB responds with a non-`ok` status.
pub async fn query_chessdb_position(
    http: &dyn HttpClient,
    user_agent: &str,
    fen: &str,
    cancel: &CancelToken,
) -> Result<Vec<ChessDbPositionMove>, AccountsError> {
    let response: QueryAllResponse =
        send_json(http, user_agent, query_url("queryall", fen), cancel).await?;
    if response.status.as_deref() != Some("ok") {
        return Ok(Vec::new());
    }
    let black = is_black_to_move(fen);
    Ok(response
        .moves
        .into_iter()
        .map(|mv| ChessDbPositionMove {
            uci: mv.uci,
            san: mv.san,
            score: if black { -mv.score } else { mv.score },
            rank: mv.rank,
            note: mv.note,
            winrate: mv.winrate,
        })
        .collect())
}

/// Queries ChessDB's best move and principal variation (`action=querypv`).
///
/// Returns `None` when ChessDB responds with a non-`ok` status.
pub async fn query_chessdb_best(
    http: &dyn HttpClient,
    user_agent: &str,
    fen: &str,
    cancel: &CancelToken,
) -> Result<Option<ChessDbBest>, AccountsError> {
    let response: QueryBestResponse =
        send_json(http, user_agent, query_url("querypv", fen), cancel).await?;
    if response.status.as_deref() != Some("ok") {
        return Ok(None);
    }
    let black = is_black_to_move(fen);
    Ok(Some(ChessDbBest {
        depth: response.depth,
        score: if black {
            -response.score
        } else {
            response.score
        },
        pv: response.pv,
        pv_san: response.pv_san,
    }))
}

/// Fetches up to `multipv` ChessDB lines for `fen`.
///
/// The first move's PV is replaced with `querypv`'s principal variation when
/// available, matching the React ChessDB adapter.
pub async fn get_chessdb_best_moves(
    http: &dyn HttpClient,
    user_agent: &str,
    fen: &str,
    multipv: u16,
    cancel: &CancelToken,
) -> Result<Vec<ChessDbLine>, AccountsError> {
    let mut moves = query_chessdb_position(http, user_agent, fen, cancel).await?;
    if moves.is_empty() {
        return Ok(Vec::new());
    }
    let best = query_chessdb_best(http, user_agent, fen, cancel).await?;
    let limit = usize::from(multipv.max(1));
    let mut lines: Vec<ChessDbLine> = Vec::with_capacity(moves.len().min(limit));
    for (index, mv) in moves.drain(..).take(limit).enumerate() {
        let (uci, san, depth) = match &best {
            Some(best) if index == 0 => (best.pv.clone(), best.pv_san.clone(), best.depth),
            _ => (vec![mv.uci], vec![mv.san], 0),
        };
        lines.push(ChessDbLine {
            uci,
            san,
            score: chessdb_score(mv.score),
            depth,
            rank: mv.rank,
            note: mv.note,
            winrate: mv.winrate,
        });
    }
    Ok(lines)
}

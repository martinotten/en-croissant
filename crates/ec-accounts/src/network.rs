//! Network game imports: Lichess/Chess.com game transports, TCN decoding,
//! URL parsing and the `getGameFromUrl` use case.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use shakmaty::san::SanPlus;
use shakmaty::uci::UciMove;
use shakmaty::{Chess, Position};

use crate::cancel::CancelToken;
use crate::error::AccountsError;
use crate::feedback::{
    chess_com_event_url_not_supported, chess_com_fetch_failed, chess_com_invalid_response,
    chess_com_unsupported_url, FeedbackSink,
};
use crate::headers::{header_provider, HeadersFn};
use crate::http::{HttpClient, HttpRequest};
use crate::models::{ChessComGameResult, ChessComGameType};
use crate::ports::LogSink;

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

#[async_trait]
pub trait ChessComGamePort: Send + Sync {
    async fn get_game(
        &self,
        game_id: &str,
        game_type: ChessComGameType,
        cancel: &CancelToken,
    ) -> Result<ChessComGameResult, AccountsError>;
}

#[async_trait]
pub trait LichessGamePort: Send + Sync {
    async fn get_game(&self, game_id: &str, cancel: &CancelToken) -> Result<String, AccountsError>;
}

// ---------------------------------------------------------------------------
// TCN decoding (ported from src/adapters/network-imports/tcn.ts)
// ---------------------------------------------------------------------------

const PIECE_ENCODING: &str =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!?{~}(^)[_]@#$,./&-*++=";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcnPromotion {
    Queen,
    Rook,
    Bishop,
    Knight,
    King,
    Pawn,
}

impl TcnPromotion {
    fn from_char(ch: char) -> Option<Self> {
        match ch {
            'q' => Some(Self::Queen),
            'r' => Some(Self::Rook),
            'b' => Some(Self::Bishop),
            'n' => Some(Self::Knight),
            'k' => Some(Self::King),
            'p' => Some(Self::Pawn),
            _ => None,
        }
    }

    fn as_uci_char(self) -> char {
        match self {
            Self::Queen => 'q',
            Self::Rook => 'r',
            Self::Bishop => 'b',
            Self::Knight => 'n',
            Self::King => 'k',
            Self::Pawn => 'p',
        }
    }
}

/// Decoded TCN move. `from`/`to` are chessops-compatible square indices
/// (`a1 = 0`, `h8 = 63`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcnMove {
    pub from: u8,
    pub to: u8,
    pub promotion: Option<TcnPromotion>,
}

fn piece_index(ch: char) -> Option<i32> {
    if !ch.is_ascii() {
        return None;
    }
    PIECE_ENCODING.find(ch).map(|index| index as i32)
}

fn square_name(index: i32) -> Result<String, AccountsError> {
    if !(0..64).contains(&index) {
        return Err(AccountsError::InvalidTcn(format!(
            "square index out of range: {index}"
        )));
    }
    let file = (b'a' + (index % 8) as u8) as char;
    let rank = (b'1' + (index / 8) as u8) as char;
    Ok(format!("{file}{rank}"))
}

pub fn decode_tcn(move_code: &str) -> Result<TcnMove, AccountsError> {
    let chars: Vec<char> = move_code.chars().collect();
    if chars.len() < 2 {
        return Err(AccountsError::InvalidTcn(format!(
            "move code too short: {move_code:?}"
        )));
    }
    let piece_index1 = piece_index(chars[0]).ok_or_else(|| {
        AccountsError::InvalidTcn(format!("unknown TCN character in {move_code:?}"))
    })?;
    let mut piece_index2 = piece_index(chars[1]).ok_or_else(|| {
        AccountsError::InvalidTcn(format!("unknown TCN character in {move_code:?}"))
    })?;
    let mut promotion = None;

    if piece_index2 > 63 {
        let promo_index = ((piece_index2 - 64) / 3) as usize;
        let promo_char = ['q', 'n', 'r', 'b', 'k', 'p']
            .get(promo_index)
            .copied()
            .ok_or_else(|| {
                AccountsError::InvalidTcn(format!("invalid promotion: {move_code:?}"))
            })?;
        promotion = Some(
            TcnPromotion::from_char(promo_char)
                .ok_or_else(|| AccountsError::InvalidTcn("invalid promotion piece".into()))?,
        );
        let offset = if piece_index1 < 16 { -8 } else { 8 };
        piece_index2 = piece_index1 + offset + ((piece_index2 - 1) % 3) - 1;
    }

    if !(0..64).contains(&piece_index1) || !(0..64).contains(&piece_index2) {
        return Err(AccountsError::InvalidTcn(format!(
            "square index out of range: {move_code:?}"
        )));
    }

    // `pieceEncoding[pieceIndex % 8]` is the file character and
    // `floor(pieceIndex / 8) + 1` is the rank; validate both are legal.
    let _ = square_name(piece_index1)?;
    let _ = square_name(piece_index2)?;

    Ok(TcnMove {
        from: piece_index1 as u8,
        to: piece_index2 as u8,
        promotion,
    })
}

fn tcn_move_uci(mv: TcnMove) -> Result<String, AccountsError> {
    let from = square_name(mv.from as i32)?;
    let to = square_name(mv.to as i32)?;
    Ok(match mv.promotion {
        Some(promotion) => format!("{from}{to}{}", promotion.as_uci_char()),
        None => format!("{from}{to}"),
    })
}

fn escape_header(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn moves_to_pgn(
    move_list: &str,
    headers: &BTreeMap<String, String>,
) -> Result<String, AccountsError> {
    let chars: Vec<char> = move_list.chars().collect();
    let mut position = Chess::default();
    let mut tokens: Vec<String> = Vec::new();
    for (chunk_index, chunk) in chars.chunks(2).enumerate() {
        let code: String = chunk.iter().collect();
        let mv = decode_tcn(&code)?;
        let uci = tcn_move_uci(mv)?;
        let parsed = UciMove::from_ascii(uci.as_bytes())
            .map_err(|error| AccountsError::InvalidTcn(format!("{code}: {error}")))?;
        let chess_move = parsed
            .to_move(&position)
            .map_err(|error| AccountsError::InvalidTcn(format!("{code}: {error}")))?;
        let san = SanPlus::from_move(position.clone(), chess_move);
        position.play_unchecked(chess_move);
        if chunk_index % 2 == 0 {
            tokens.push(format!("{}.", chunk_index / 2 + 1));
        }
        tokens.push(san.to_string());
    }
    tokens.push("*".to_string());

    let mut builder = String::new();
    if !headers.is_empty() {
        for (key, value) in headers {
            builder.push_str(&format!("[{key} \"{}\"]\n", escape_header(value)));
        }
        builder.push('\n');
    }
    builder.push_str(&tokens.join(" "));
    builder.push('\n');
    Ok(builder)
}

// ---------------------------------------------------------------------------
// Chess.com game adapter
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ChessComGameAdapter {
    http: Arc<dyn HttpClient>,
    headers: HeadersFn,
}

impl ChessComGameAdapter {
    pub fn new<F>(http: Arc<dyn HttpClient>, headers: F) -> Self
    where
        F: Fn(crate::http::HttpHeaders) -> crate::http::HttpHeaders + Send + Sync + 'static,
    {
        Self {
            http,
            headers: Arc::new(headers),
        }
    }

    pub fn with_default_headers(http: Arc<dyn HttpClient>, user_agent: impl Into<String>) -> Self {
        Self {
            http,
            headers: header_provider(user_agent),
        }
    }

    pub fn with_provider(http: Arc<dyn HttpClient>, headers: HeadersFn) -> Self {
        Self { http, headers }
    }
}

#[derive(serde::Deserialize)]
struct ChessComGameCallback {
    game: ChessComGameData,
}

#[derive(serde::Deserialize)]
struct ChessComGameData {
    #[serde(rename = "moveList")]
    move_list: String,
    #[serde(rename = "pgnHeaders")]
    pgn_headers: BTreeMap<String, serde_json::Value>,
}

fn invalid_game_response(
    response_status: u16,
    url: String,
    details: impl Into<String>,
) -> ChessComGameResult {
    ChessComGameResult::InvalidResponse {
        status: response_status,
        url,
        details: details.into(),
    }
}

#[async_trait]
impl ChessComGamePort for ChessComGameAdapter {
    async fn get_game(
        &self,
        game_id: &str,
        game_type: ChessComGameType,
        cancel: &CancelToken,
    ) -> Result<ChessComGameResult, AccountsError> {
        let url = format!(
            "https://www.chess.com/callback/{}/game/{game_id}",
            game_type.as_str()
        );
        let headers = (self.headers)(crate::http::HttpHeaders::new());
        let response = self
            .http
            .send(HttpRequest::get(url).with_headers(headers), cancel)
            .await?;
        if !response.ok() {
            return Ok(ChessComGameResult::NotFound {
                status: response.status,
                url: response.url,
            });
        }

        let value: serde_json::Value = response.json()?;
        let parsed = match serde_json::from_value::<ChessComGameCallback>(value) {
            Ok(parsed) => parsed,
            Err(error) => {
                return Ok(invalid_game_response(
                    response.status,
                    response.url,
                    error.to_string(),
                ))
            }
        };

        let mut headers = BTreeMap::new();
        for (key, value) in parsed.game.pgn_headers {
            match value {
                serde_json::Value::String(value) => {
                    headers.insert(key, value);
                }
                serde_json::Value::Number(value) => {
                    headers.insert(key, value.to_string());
                }
                _ => {
                    return Ok(invalid_game_response(
                        response.status,
                        response.url,
                        format!("invalid pgn header value for {key}"),
                    ))
                }
            }
        }

        if parsed.game.move_list.is_empty() {
            return Ok(ChessComGameResult::Ok { pgn: String::new() });
        }
        let pgn = moves_to_pgn(&parsed.game.move_list, &headers)?;
        Ok(ChessComGameResult::Ok { pgn })
    }
}

// ---------------------------------------------------------------------------
// Lichess game adapter
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct LichessGameAdapter {
    http: Arc<dyn HttpClient>,
}

impl LichessGameAdapter {
    pub fn new(http: Arc<dyn HttpClient>) -> Self {
        Self { http }
    }
}

#[async_trait]
impl LichessGamePort for LichessGameAdapter {
    async fn get_game(&self, game_id: &str, cancel: &CancelToken) -> Result<String, AccountsError> {
        let short_id: String = game_id.chars().take(8).collect();
        let url = format!("https://lichess.org/game/export/{short_id}");
        let response = self.http.send(HttpRequest::get(url), cancel).await?;
        if !response.ok() {
            return Err(AccountsError::LichessGameFetch {
                game_id: game_id.to_string(),
                status_text: response.status_text,
            });
        }
        Ok(response.text())
    }
}

// ---------------------------------------------------------------------------
// URL game import
// ---------------------------------------------------------------------------

const EXCLUDED_LICHESS_PATH_PARTS: [&str; 4] = ["game", "export", "white", "black"];

fn parse_chess_com_url(game_url: &str) -> Option<(&'static str, String)> {
    let marker = "/game/";
    let mut search_end = game_url.len();
    while search_end > 0 {
        let found = game_url[..search_end].rfind(marker)?;
        let rest = &game_url[found + marker.len()..];
        let (game_type, rest) = if let Some(rest) = rest.strip_prefix("live/") {
            (ChessComGameType::Live, rest)
        } else if let Some(rest) = rest.strip_prefix("daily/") {
            (ChessComGameType::Daily, rest)
        } else {
            (ChessComGameType::Live, rest)
        };
        let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
        if !digits.is_empty() {
            return Some((game_type.as_str(), digits));
        }
        search_end = found;
    }
    None
}

fn parse_chess_com_game_type(game_type: &str) -> ChessComGameType {
    match game_type {
        "daily" => ChessComGameType::Daily,
        _ => ChessComGameType::Live,
    }
}

pub async fn get_chess_com_game_from_url(
    game_url: &str,
    chess_com: &dyn ChessComGamePort,
    feedback: &dyn FeedbackSink,
    log: &dyn LogSink,
    cancel: &CancelToken,
) -> Result<Option<String>, AccountsError> {
    cancel.check()?;
    let Some((game_type, game_id)) = parse_chess_com_url(game_url) else {
        if game_url.contains("chess.com/events") {
            log.error(&format!("Event URLs are not supported: {game_url}"));
            feedback.fail(None, chess_com_event_url_not_supported());
        } else {
            log.error(&format!("Unsupported Chess.com URL format: {game_url}"));
            feedback.fail(None, chess_com_unsupported_url());
        }
        return Ok(None);
    };

    let result = chess_com
        .get_game(&game_id, parse_chess_com_game_type(game_type), cancel)
        .await?;
    match result {
        ChessComGameResult::Ok { pgn } => Ok(Some(pgn)),
        ChessComGameResult::NotFound { status, url } => {
            log.error(&format!("Failed to fetch Chess.com game: {status} {url}"));
            feedback.fail(None, chess_com_fetch_failed(game_url));
            Ok(None)
        }
        ChessComGameResult::InvalidResponse {
            status,
            url,
            details,
        } => {
            log.error(&format!(
                "Invalid response for Chess.com game: {status} {url}\n{details}"
            ));
            feedback.fail(None, chess_com_invalid_response(game_url));
            Ok(None)
        }
    }
}

pub struct GetGameFromUrlPorts<'a> {
    pub chess_com: &'a dyn ChessComGamePort,
    pub lichess: &'a dyn LichessGamePort,
    pub feedback: &'a dyn FeedbackSink,
    pub log: &'a dyn LogSink,
}

pub async fn get_game_from_url(
    url: &str,
    ports: &GetGameFromUrlPorts<'_>,
    cancel: &CancelToken,
) -> Result<String, AccountsError> {
    if url.contains("chess.com") {
        let pgn =
            get_chess_com_game_from_url(url, ports.chess_com, ports.feedback, ports.log, cancel)
                .await?;
        return pgn.ok_or(AccountsError::ChessComGameFailed);
    }
    if url.contains("lichess.org") {
        let parsed = url::Url::parse(url).map_err(|_| AccountsError::LichessGameInvalidUrl)?;
        let game_id = parsed
            .path()
            .split('/')
            .find(|part| !part.is_empty() && !EXCLUDED_LICHESS_PATH_PARTS.contains(part))
            .ok_or(AccountsError::LichessGameInvalidUrl)?;
        return ports.lichess.get_game(game_id, cancel).await;
    }
    Err(AccountsError::UnsupportedUrl(url.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn square(name: &str) -> u8 {
        let bytes = name.as_bytes();
        let file = bytes[0] - b'a';
        let rank = bytes[1] - b'1';
        file + 8 * rank
    }

    #[test]
    fn decodes_a_quiet_move() {
        assert_eq!(
            decode_tcn("mC").unwrap(),
            TcnMove {
                from: square("e2"),
                to: square("e4"),
                promotion: None,
            }
        );
    }

    #[test]
    fn decodes_a_diagonal_move() {
        assert_eq!(
            decode_tcn("pE").unwrap(),
            TcnMove {
                from: square("h2"),
                to: square("g4"),
                promotion: None,
            }
        );
    }

    #[test]
    fn decodes_a_straight_promotion() {
        assert_eq!(
            decode_tcn("0~").unwrap(),
            TcnMove {
                from: square("e7"),
                to: square("e8"),
                promotion: Some(TcnPromotion::Queen),
            }
        );
    }

    #[test]
    fn reports_the_destination_square_of_a_promotion() {
        let mv = decode_tcn("0~").unwrap();
        assert_eq!(mv.promotion, Some(TcnPromotion::Queen));
        assert_eq!(mv.to, square("e8"));
    }

    #[test]
    fn rejects_unknown_tcn_characters() {
        assert!(decode_tcn("\u{0}").is_err());
        assert!(decode_tcn("m").is_err());
    }

    #[test]
    fn builds_pgn_headers_and_san_moves() {
        let headers = BTreeMap::from([("Event".to_string(), "Sample".to_string())]);
        let pgn = moves_to_pgn("mC0K", &headers).unwrap();
        assert!(pgn.contains("[Event \"Sample\"]"));
        assert!(pgn.contains("1. e4 e5"));
        assert!(pgn.ends_with("*\n"));
    }

    #[test]
    fn parses_chess_com_urls_and_types() {
        assert_eq!(
            parse_chess_com_url("https://www.chess.com/game/live/123"),
            Some(("live", "123".to_string()))
        );
        assert_eq!(
            parse_chess_com_url("https://www.chess.com/game/daily/456"),
            Some(("daily", "456".to_string()))
        );
        assert_eq!(
            parse_chess_com_url("https://lichess.org/chess.com/game/123"),
            Some(("live", "123".to_string()))
        );
        assert_eq!(parse_chess_com_url("https://www.chess.com/events/x"), None);
    }
}

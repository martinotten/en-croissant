//! UI-framework-free accounts, OAuth, credential store and network imports
//! for En Croissant.
//!
//! This crate ports the account and network-import logic that ships in both
//! `src-tauri/src/oauth.rs` / `download_file` and the TypeScript
//! `src/application/accounts/*`, `src/application/network-imports/*`,
//! `src/adapters/network-accounts/*`, `src/adapters/network-imports/*`,
//! `src/adapters/tauri/{accountDownloads,networkHttp,openingLookup}.ts` and
//! `src/utils/{lichess,chess.com}/api.*` modules.
//!
//! It has no dependency on `tauri`, `specta` or `gpui`. Network traffic goes
//! through [`HttpClient`] (production: [`ReqwestHttpClient`]) and tokens are
//! stored through [`CredentialStore`] (production: [`KeyringCredentialStore`],
//! tests: [`InMemoryCredentialStore`]). Secrets are redacted in `Debug` output
//! and never serialized into sessions.

pub mod accounts;
pub mod brand;
pub mod cancel;
pub mod catalog;
pub mod chessdb;
pub mod credentials;
pub mod download;
pub mod error;
pub mod explorer;
pub mod feedback;
pub mod headers;
pub mod http;
pub mod lichess;
pub mod models;
pub mod network;
pub mod oauth;
pub mod opening;
pub mod ports;
pub mod secret;
pub mod service;

pub use accounts::{
    build_lichess_games_url, download_chess_com_games, download_lichess_games,
    lookup_chess_com_account, lookup_lichess_account, ChessComAccountAdapter, ChessComAccountPort,
    ChessComDownloadAdapter, ChessComDownloadDeps, ChessComDownloadPort, FileLichessDownloadPort,
    LichessAccountAdapter, LichessAccountPort,
};
pub use cancel::CancelToken;
pub use catalog::{
    database_target_path, engine_binary_exists, engine_binary_path, engine_catalog_url,
    fetch_database_catalog, fetch_engine_catalog, fetch_puzzle_catalog, install_database,
    install_engine, install_puzzle, is_bmi2_compatible, platform_os, puzzle_target_path,
    CatalogClient, CatalogError, DatabaseCatalogEntry, EngineCatalogEntry, PuzzleCatalogEntry,
    DATABASE_CATALOG_URL, ENGINE_CATALOG_BASE_URL, PUZZLE_CATALOG_URL,
};
pub use chessdb::{
    chessdb_score, get_chessdb_best_moves, query_chessdb_best, query_chessdb_position, ChessDbBest,
    ChessDbLine, ChessDbPositionMove, ChessDbScore, CHESSDB_ENDPOINT,
};
pub use credentials::{
    credential_key, AccountProvider, CredentialStore, InMemoryCredentialStore,
    KeyringCredentialStore,
};
pub use download::{download_file, extract_archive_file, is_archive_url, unzip_file};
pub use error::{AccountsError, HttpError};
pub use explorer::{
    lichess_explorer_url, masters_explorer_url, parse_explorer_response, ExplorerCachePolicy,
    ExplorerClient, ExplorerEndpoint, ExplorerError, ExplorerResponse, LichessExplorerOptions,
    LichessExplorerResponse, MastersExplorerOptions, MastersExplorerResponse, EXPLORER_BASE_URL,
};
pub use feedback::{
    chess_com_account_invalid_response, chess_com_account_not_found,
    chess_com_event_url_not_supported, chess_com_fetch_failed, chess_com_games_not_found,
    chess_com_invalid_response, chess_com_unsupported_url, lichess_account_not_found, FeedbackIcon,
    FeedbackMessage, FeedbackSink, FeedbackText, FeedbackTone, NoopFeedbackSink,
};
pub use headers::{api_headers, api_user_agent, header_provider, HeadersFn, APP_NAME, APP_REPO};
pub use http::{
    ByteStream, HttpClient, HttpHeaders, HttpMethod, HttpRequest, HttpResponse, HttpStream,
    NetworkClient, NetworkPolicy, RateLimitPolicy, ReqwestHttpClient, RetryPolicy,
};
pub use lichess::{
    get_cloud_evaluation, get_fide_player, get_lichess_games, get_lichess_games_query_params,
    get_master_games, get_master_games_query_params, get_tablebase_info, CloudEvaluation, CloudPv,
    ExplorerOpening, FidePlayer, LichessGameSpeed, LichessGamesOptions, LichessRating,
    LichessVariant, MasterGamesOptions, PlayerColor, PositionData, PositionGame, PositionMove,
    PositionPlayer, TablebaseCategory, TablebaseData, TablebaseMove,
};
pub use models::*;
pub use network::{
    decode_tcn, get_chess_com_game_from_url, get_game_from_url, ChessComGameAdapter,
    ChessComGamePort, GetGameFromUrlPorts, LichessGameAdapter, LichessGamePort, TcnMove,
    TcnPromotion,
};
pub use oauth::{
    AuthState, LichessOAuthConfig, PendingLichessAuth, LICHESS_AUTH_URL, LICHESS_CLIENT_ID,
    LICHESS_SCOPE, LICHESS_TOKEN_URL,
};
pub use opening::{get_opening, OpeningLookupPort, OpeningTreeNode};
pub use ports::{
    channel_sink, resolve_account_path, AccountDownloadFilePort, LichessDownloadPort,
    LichessDownloadRequest, LocalAccountFiles, LogSink, NoopLogSink, NoopProgressSink,
    ProgressEvent, ProgressSink,
};
pub use secret::AccessToken;
pub use service::AccountsService;

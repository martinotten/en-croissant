//! Public database service API.
//!
//! `DbService` owns the per-database connection pools and caches. Every method
//! mirrors one shipping Tauri database command and runs its blocking DuckDB
//! work on Tokio's blocking pool so callers (Tauri commands or the GPUI
//! runtime) never block an async reactor or the UI thread.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cancel::CancelToken;
use crate::error::DbError;
use crate::events::DbProgressSink;
use crate::models::{
    DatabaseInfo, Event, GameQuery, NormalizedGame, Player, PlayerGameInfo, PlayerQuery,
    PositionStats, QueryResponse, TournamentQuery,
};
use crate::pool::{remove_duckdb_pool, DbInner};

/// Configuration passed in by the shell. The AIX extension path is resolved
/// by the caller (Tauri from its resources; GPUI from its packaged resources).
/// When `None`, connections open without loading the extension; position
/// search requires it.
#[derive(Debug, Clone, Default)]
pub struct DbConfig {
    pub aixchess_extension_path: Option<PathBuf>,
}

#[derive(Clone)]
pub struct DbService {
    inner: Arc<DbInner>,
}

impl Default for DbService {
    fn default() -> Self {
        Self::new(DbConfig::default())
    }
}

impl DbService {
    pub fn new(config: DbConfig) -> Self {
        Self {
            inner: Arc::new(DbInner::new(config.aixchess_extension_path)),
        }
    }

    pub fn with_extension_path(path: impl Into<PathBuf>) -> Self {
        Self::new(DbConfig {
            aixchess_extension_path: Some(path.into()),
        })
    }

    /// Configures or replaces the AIX extension path. Call before opening
    /// databases that will run position searches.
    pub fn set_aixchess_extension_path(&self, path: impl Into<PathBuf>) {
        self.inner.set_extension_path(Some(path.into()));
    }

    /// Opens `file` with DuckDB's read-only access mode from now on (or
    /// writable again with `false`). Use it for databases another app owns:
    /// every write then fails inside DuckDB and the file is never changed.
    pub fn set_read_only(&self, file: impl AsRef<Path>, read_only: bool) -> Result<(), DbError> {
        self.inner.set_read_only(file.as_ref(), read_only)
    }

    pub fn extension_path(&self) -> Option<PathBuf> {
        self.inner.extension_path().ok().flatten()
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &DbInner {
        &self.inner
    }

    /// Drops the cached connection pool, player catalog and position cache
    /// for one database file. Caches are otherwise invalidated automatically
    /// after writes.
    pub fn clear_caches(&self, file: impl AsRef<Path>) {
        remove_duckdb_pool(&self.inner, file.as_ref());
    }

    /// Drops every cached pool, catalog and position cache.
    pub fn clear_all_caches(&self) {
        self.inner.duckdb_connection_pool.clear();
        self.inner.player_catalogs.clear();
        self.inner.position_caches.clear();
    }

    async fn run_blocking<T, F>(&self, work: F) -> Result<T, DbError>
    where
        T: Send + 'static,
        F: FnOnce(&DbInner) -> Result<T, DbError> + Send + 'static,
    {
        let inner = self.inner.clone();
        match tokio::task::spawn_blocking(move || work(&inner)).await {
            Ok(result) => result,
            Err(error) => {
                Err(std::io::Error::other(format!("database task failed: {error}")).into())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn convert_pgn(
        &self,
        files: Vec<PathBuf>,
        db_path: PathBuf,
        timestamp: Option<i32>,
        title: String,
        description: Option<String>,
        progress: Arc<dyn DbProgressSink>,
        cancel: CancelToken,
    ) -> Result<(), DbError> {
        self.run_blocking(move |inner| {
            crate::import::convert_pgn(
                inner,
                &files,
                &db_path,
                timestamp,
                &title,
                description.as_deref(),
                &*progress,
                &cancel,
            )
        })
        .await
    }

    pub async fn convert_legacy_database(
        &self,
        file: PathBuf,
        dest_file: PathBuf,
        progress: Arc<dyn DbProgressSink>,
        cancel: CancelToken,
    ) -> Result<(), DbError> {
        self.run_blocking(move |_inner| {
            crate::legacy::convert_legacy_database(&file, &dest_file, &*progress, &cancel)
        })
        .await
    }

    pub async fn compact_database(&self, file: PathBuf) -> Result<(), DbError> {
        self.run_blocking(move |inner| crate::maintenance::compact_database(inner, &file))
            .await
    }

    pub async fn edit_db_info(
        &self,
        file: PathBuf,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<(), DbError> {
        self.run_blocking(move |inner| {
            crate::info::edit_db_info(inner, &file, title.as_deref(), description.as_deref())
        })
        .await
    }

    pub async fn get_db_info(&self, file: PathBuf) -> Result<DatabaseInfo, DbError> {
        self.run_blocking(move |inner| crate::info::get_db_info(inner, &file))
            .await
    }

    pub async fn delete_database(&self, file: PathBuf) -> Result<(), DbError> {
        self.run_blocking(move |inner| crate::maintenance::delete_database(inner, &file))
            .await
    }

    pub async fn delete_db_game(&self, file: PathBuf, game_id: i32) -> Result<(), DbError> {
        self.run_blocking(move |inner| crate::games::delete_db_game(inner, &file, game_id))
            .await
    }

    pub async fn write_db_game(
        &self,
        file: PathBuf,
        game_id: i32,
        pgn: String,
    ) -> Result<(), DbError> {
        self.run_blocking(move |inner| crate::games::write_db_game(inner, &file, game_id, &pgn))
            .await
    }

    pub async fn delete_duplicated_games(&self, file: PathBuf) -> Result<(), DbError> {
        self.run_blocking(move |inner| crate::maintenance::delete_duplicated_games(inner, &file))
            .await
    }

    pub async fn delete_empty_games(&self, file: PathBuf) -> Result<(), DbError> {
        self.run_blocking(move |inner| crate::maintenance::delete_empty_games(inner, &file))
            .await
    }

    pub async fn merge_players(
        &self,
        file: PathBuf,
        player1_name: String,
        player2_name: String,
    ) -> Result<(), DbError> {
        self.run_blocking(move |inner| {
            crate::games::merge_players(inner, &file, &player1_name, &player2_name)
        })
        .await
    }

    pub async fn get_games(
        &self,
        file: PathBuf,
        query: GameQuery,
    ) -> Result<QueryResponse<Vec<NormalizedGame>>, DbError> {
        self.run_blocking(move |inner| crate::games::get_games(inner, &file, &query))
            .await
    }

    pub async fn get_players(
        &self,
        file: PathBuf,
        query: PlayerQuery,
    ) -> Result<QueryResponse<Vec<Player>>, DbError> {
        self.run_blocking(move |inner| crate::players::get_players(inner, &file, &query))
            .await
    }

    pub async fn get_tournaments(
        &self,
        file: PathBuf,
        query: TournamentQuery,
    ) -> Result<QueryResponse<Vec<Event>>, DbError> {
        self.run_blocking(move |inner| crate::tournaments::get_tournaments(inner, &file, &query))
            .await
    }

    pub async fn search_position(
        &self,
        file: PathBuf,
        query: GameQuery,
        cancel: CancelToken,
    ) -> Result<(Vec<PositionStats>, Vec<NormalizedGame>), DbError> {
        self.run_blocking(move |inner| {
            crate::search::search_position_inner(inner, &file, &query, &cancel)
        })
        .await
    }

    pub async fn is_position_in_db(
        &self,
        file: PathBuf,
        query: GameQuery,
    ) -> Result<bool, DbError> {
        self.run_blocking(move |inner| crate::search::is_position_in_db_inner(inner, &file, &query))
            .await
    }

    pub async fn get_players_game_info(
        &self,
        file: PathBuf,
        player: String,
        progress: Arc<dyn DbProgressSink>,
    ) -> Result<PlayerGameInfo, DbError> {
        self.run_blocking(move |inner| {
            crate::stats::get_players_game_info(inner, &file, &player, &*progress)
        })
        .await
    }

    pub async fn export_to_pgn(&self, file: PathBuf, dest_file: PathBuf) -> Result<(), DbError> {
        self.run_blocking(move |inner| crate::export::export_to_pgn(inner, &file, &dest_file))
            .await
    }

    pub async fn collection_ids(
        &self,
        file: PathBuf,
        query: GameQuery,
    ) -> Result<Vec<i32>, DbError> {
        self.run_blocking(move |inner| crate::collection::collection_ids(inner, &file, &query))
            .await
    }

    pub async fn export_collection(
        &self,
        file: PathBuf,
        ids: Vec<i32>,
        destination: PathBuf,
    ) -> Result<(), DbError> {
        self.run_blocking(move |inner| {
            crate::collection::export_collection(inner, &file, &ids, &destination)
        })
        .await
    }

    pub async fn copy_collection(
        &self,
        file: PathBuf,
        ids: Vec<i32>,
        destination: PathBuf,
        create: bool,
    ) -> Result<usize, DbError> {
        self.run_blocking(move |inner| {
            crate::collection::copy_collection(inner, &file, &ids, &destination, create)
        })
        .await
    }

    pub async fn delete_collection(&self, file: PathBuf, ids: Vec<i32>) -> Result<usize, DbError> {
        self.run_blocking(move |inner| crate::collection::delete_collection(inner, &file, &ids))
            .await
    }
}

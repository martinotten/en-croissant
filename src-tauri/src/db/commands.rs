//! Database Tauri commands, delegating all work to `ec-db::DbService`.

use std::path::PathBuf;
use std::sync::Arc;

use tauri::Runtime;

use crate::{error::Error, AppState};

use super::models::*;
use super::TauriProgressSink;

fn progress_sink<R: Runtime>(app: tauri::AppHandle<R>) -> Arc<dyn ec_db::DbProgressSink> {
    Arc::new(TauriProgressSink::new(app))
}

#[tauri::command]
#[specta::specta]
pub async fn convert_pgn<R: Runtime>(
    files: Vec<PathBuf>,
    db_path: PathBuf,
    timestamp: Option<i32>,
    app: tauri::AppHandle<R>,
    title: String,
    description: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state
        .db
        .convert_pgn(
            files,
            db_path,
            timestamp,
            title,
            description,
            progress_sink(app),
            ec_db::CancelToken::new(),
        )
        .await?)
}

#[tauri::command]
#[specta::specta]
pub async fn convert_legacy_database<R: Runtime>(
    file: PathBuf,
    dest_file: PathBuf,
    app: tauri::AppHandle<R>,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state
        .db
        .convert_legacy_database(
            file,
            dest_file,
            progress_sink(app),
            ec_db::CancelToken::new(),
        )
        .await?)
}

#[tauri::command]
#[specta::specta]
pub async fn compact_database(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.compact_database(file).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn edit_db_info(
    file: PathBuf,
    title: Option<String>,
    description: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.edit_db_info(file, title, description).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn get_db_info(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<DatabaseInfo, Error> {
    Ok(state.db.get_db_info(file).await?.into())
}

#[tauri::command]
#[specta::specta]
pub async fn delete_database(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.delete_database(file).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_db_game(
    file: PathBuf,
    game_id: i32,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.delete_db_game(file, game_id).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn write_db_game(
    file: PathBuf,
    game_id: i32,
    pgn: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.write_db_game(file, game_id, pgn).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_duplicated_games(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.delete_duplicated_games(file).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_empty_games(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.delete_empty_games(file).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn merge_players(
    file: PathBuf,
    player1_name: String,
    player2_name: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state
        .db
        .merge_players(file, player1_name, player2_name)
        .await?)
}

#[tauri::command]
#[specta::specta]
pub async fn get_games(
    file: PathBuf,
    query: GameQuery,
    state: tauri::State<'_, AppState>,
) -> Result<QueryResponse<Vec<NormalizedGame>>, Error> {
    Ok(state.db.get_games(file, query.into()).await?.into())
}

#[tauri::command]
#[specta::specta]
pub async fn get_players(
    file: PathBuf,
    query: PlayerQuery,
    state: tauri::State<'_, AppState>,
) -> Result<QueryResponse<Vec<Player>>, Error> {
    Ok(state.db.get_players(file, query.into()).await?.into())
}

#[tauri::command]
#[specta::specta]
pub async fn get_tournaments(
    file: PathBuf,
    query: TournamentQuery,
    state: tauri::State<'_, AppState>,
) -> Result<QueryResponse<Vec<Event>>, Error> {
    Ok(state.db.get_tournaments(file, query.into()).await?.into())
}

#[tauri::command]
#[specta::specta]
pub async fn search_position(
    file: PathBuf,
    query: GameQuery,
    _tab_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<(Vec<PositionStats>, Vec<NormalizedGame>), Error> {
    let (stats, games) = state
        .db
        .search_position(file, query.into(), ec_db::CancelToken::new())
        .await?;
    Ok((
        stats.into_iter().map(Into::into).collect(),
        games.into_iter().map(Into::into).collect(),
    ))
}

pub async fn is_position_in_db(
    file: PathBuf,
    query: GameQuery,
    state: tauri::State<'_, AppState>,
) -> Result<bool, Error> {
    Ok(state.db.is_position_in_db(file, query.into()).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn get_players_game_info<R: Runtime>(
    file: PathBuf,
    player: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<PlayerGameInfo, Error> {
    Ok(state
        .db
        .get_players_game_info(file, player, progress_sink(app))
        .await?
        .into())
}

#[tauri::command]
#[specta::specta]
pub async fn export_to_pgn(
    file: PathBuf,
    dest_file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.export_to_pgn(file, dest_file).await?)
}

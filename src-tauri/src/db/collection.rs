//! Selected-game collection Tauri commands.

use std::path::PathBuf;

use crate::{error::Error, AppState};

use super::models::GameQuery;

#[tauri::command]
#[specta::specta]
pub async fn collection_ids(
    file: PathBuf,
    query: GameQuery,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<i32>, Error> {
    Ok(state.db.collection_ids(file, query.into()).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_collection(
    file: PathBuf,
    ids: Vec<i32>,
    state: tauri::State<'_, AppState>,
) -> Result<usize, Error> {
    Ok(state.db.delete_collection(file, ids).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn export_collection(
    file: PathBuf,
    ids: Vec<i32>,
    destination: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.db.export_collection(file, ids, destination).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn copy_collection(
    file: PathBuf,
    ids: Vec<i32>,
    destination: PathBuf,
    create: bool,
    state: tauri::State<'_, AppState>,
) -> Result<usize, Error> {
    Ok(state
        .db
        .copy_collection(file, ids, destination, create)
        .await?)
}

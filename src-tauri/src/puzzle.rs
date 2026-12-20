use std::path::{Path, PathBuf};

use ec_puzzles::{PuzzleDatabase, PuzzleError, PuzzleFilter, PuzzleService};
use once_cell::sync::Lazy;
use serde::Serialize;
use specta::Type;

use crate::{db::Puzzle, error::Error};

static PUZZLE_SERVICE: Lazy<PuzzleService> = Lazy::new(PuzzleService::new);

fn map_puzzle_error(error: PuzzleError) -> Error {
    match error {
        PuzzleError::Io(error) => Error::Io(Box::new(error)),
        PuzzleError::DuckDb(error) => Error::Duckdb(Box::new(error)),
        PuzzleError::NoPuzzles => Error::NoPuzzles,
        PuzzleError::LegacyDatabase => Error::Io(Box::new(std::io::Error::other(
            "This puzzle database uses the old SQLite format. Download the latest DuckDB puzzle database.",
        ))),
        other => Error::Io(Box::new(std::io::Error::other(other.to_string()))),
    }
}

#[tauri::command]
#[specta::specta]
pub fn get_puzzle(
    file: String,
    min_rating: u16,
    max_rating: u16,
    theme: Option<String>,
) -> Result<Puzzle, Error> {
    let filter = match theme {
        Some(theme) => PuzzleFilter::new(min_rating, max_rating).with_theme(theme),
        None => PuzzleFilter::new(min_rating, max_rating),
    };
    PUZZLE_SERVICE
        .next_puzzle(Path::new(&file), &filter)
        .map(Into::into)
        .map_err(map_puzzle_error)
}

#[derive(Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PuzzleDatabaseInfo {
    title: String,
    description: String,
    puzzle_count: i32,
    storage_size: u64,
    path: String,
}

impl From<ec_puzzles::PuzzleDatabaseInfo> for PuzzleDatabaseInfo {
    fn from(value: ec_puzzles::PuzzleDatabaseInfo) -> Self {
        Self {
            title: value.title,
            description: value.description,
            puzzle_count: value.puzzle_count,
            storage_size: value.storage_size,
            path: value.path,
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn get_puzzle_db_info(file: PathBuf) -> Result<Option<PuzzleDatabaseInfo>, Error> {
    ec_puzzles::database_info(&file)
        .map(|info| info.map(Into::into))
        .map_err(map_puzzle_error)
}

#[tauri::command]
#[specta::specta]
pub fn delete_puzzle_database(file: String) -> Result<(), Error> {
    PUZZLE_SERVICE
        .delete_database(Path::new(&file))
        .map_err(map_puzzle_error)
}

#[tauri::command]
#[specta::specta]
pub fn get_puzzle_themes(file: String) -> Result<Vec<String>, Error> {
    PuzzleDatabase::open(Path::new(&file))
        .and_then(|db| db.themes())
        .map_err(map_puzzle_error)
}

#[tauri::command]
#[specta::specta]
pub fn get_themes_for_puzzle(file: String, puzzle_id: i32) -> Result<Vec<String>, Error> {
    PuzzleDatabase::open(Path::new(&file))
        .and_then(|db| db.themes_for_puzzle(puzzle_id))
        .map_err(map_puzzle_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_file(path: &Path) {
        std::fs::write(path, b"SQLite format 3\0legacy puzzle database").unwrap();
    }

    #[tokio::test]
    async fn db_info_ignores_legacy_and_missing_files_without_deleting_them() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy.db");
        legacy_file(&legacy);

        let info = get_puzzle_db_info(legacy.clone()).await.unwrap();
        assert!(info.is_none());
        assert!(
            legacy.exists(),
            "get_puzzle_db_info must not delete legacy files implicitly"
        );

        let missing = dir.path().join("missing.duckdb");
        assert!(get_puzzle_db_info(missing).await.unwrap().is_none());
    }

    #[test]
    fn legacy_database_error_maps_to_the_original_message() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy.db");
        legacy_file(&legacy);

        let error = get_puzzle_themes(legacy.to_string_lossy().into_owned()).unwrap_err();
        assert!(matches!(error, Error::Io(_)));
        assert_eq!(
            error.to_string(),
            "This puzzle database uses the old SQLite format. Download the latest DuckDB puzzle database."
        );
        assert!(legacy.exists());
    }
}

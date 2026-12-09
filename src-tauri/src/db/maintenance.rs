//! Database file lifecycle: deletion, compaction and `games` table cleanups.

use std::{
    fs::{remove_file, OpenOptions},
    path::{Path, PathBuf},
    sync::Arc,
};

use dashmap::mapref::entry::Entry;
use duckdb::Connection;

use crate::{error::Error, AppState};

use super::{
    filters::sql_literal,
    pool::{duckdb_pool_key, get_duckdb_pool, remove_duckdb_pool, DatabaseCacheInvalidation},
};

#[tauri::command]
#[specta::specta]
pub async fn delete_database(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    remove_duckdb_pool(&state, &file);

    let path_str = file.to_str().unwrap();

    remove_file(path_str)?;
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn compact_database(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    compact_database_file(&state, &file)
}

fn compact_database_file(state: &AppState, file: &Path) -> Result<(), Error> {
    let mut entry = state.duckdb_connection_pool.entry(duckdb_pool_key(file));
    if let Entry::Occupied(entry) = &entry {
        if let Some(pool) = entry.get() {
            if Arc::strong_count(pool) != 1
                || pool.state().connections != pool.state().idle_connections
            {
                return Err(std::io::Error::other(
                    "The database is in use. Wait for other database operations to finish and try again.",
                ).into());
            }
        }
    }
    // The guard brackets the compaction: its `new` removes the caches now,
    // its `Drop` removes them again, so caches created mid-compaction die with it.
    let _invalidate = DatabaseCacheInvalidation::new(state, file);
    if let Entry::Occupied(entry) = &mut entry {
        drop(entry.get_mut().take());
    }
    let result = compact_db(file);
    if let Entry::Occupied(entry) = entry {
        entry.remove();
    }
    result
}

pub(super) fn compact_db(file: &Path) -> Result<(), Error> {
    if !file.is_file() {
        return Err(std::io::Error::other("The database file no longer exists.").into());
    }
    let temporary = tempfile::tempdir_in(file.parent().unwrap_or(Path::new(".")))?;
    let compacted = temporary.path().join("compacted.duckdb");
    {
        let db = Connection::open_in_memory()?;
        db.execute_batch(&format!(
            "ATTACH {} AS original;
             ATTACH {} AS compacted;
             COPY FROM DATABASE original TO compacted;
             CHECKPOINT compacted;
             DETACH compacted;
             DETACH original;",
            sql_literal(&file.to_string_lossy()),
            sql_literal(&compacted.to_string_lossy()),
        ))?;
    }
    OpenOptions::new()
        .write(true)
        .open(&compacted)
        .and_then(|db| db.sync_all())
        .map_err(|err| {
            std::io::Error::other(format!("Failed to sync compacted database: {err}"))
        })?;
    std::fs::set_permissions(&compacted, file.metadata()?.permissions()).map_err(|err| {
        std::io::Error::other(format!("Failed to preserve database permissions: {err}"))
    })?;
    tempfile::TempPath::from_path(compacted)
        .persist(file)
        .map_err(|err| {
            std::io::Error::other(format!("Failed to replace database: {}", err.error))
        })?;
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn delete_duplicated_games(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(&state, &file);

    remove_duplicated_games(&db)?;
    Ok(())
}

fn remove_duplicated_games(db: &Connection) -> duckdb::Result<()> {
    db.execute_batch(
        "
        DELETE FROM games
        WHERE id IN (
            SELECT id
            FROM (
                SELECT id,
                    ROW_NUMBER() OVER (
                        PARTITION BY event, site, round, fen, white, black,
                            white_rating, black_rating, white_title, black_title,
                            result, time_control, ply_count, movedata, utc_timestamp, annotations
                        ORDER BY id
                    ) AS row_num
                FROM games
            )
            WHERE row_num > 1
        );
        ",
    )?;

    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn delete_empty_games(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(&state, &file);

    remove_empty_games(&db)?;

    Ok(())
}

fn remove_empty_games(db: &Connection) -> duckdb::Result<()> {
    db.execute(
        "DELETE FROM games WHERE ply_count = 0 AND annotations IS NULL;",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::parse;
    use crate::db::schema::{game_appender, INIT_SCHEMA_SQL};
    use duckdb::Connection;

    #[test]
    fn maintenance_preserves_supported_headers_annotations_and_empty_studies() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(INIT_SCHEMA_SQL).unwrap();
        {
            let mut appender = game_appender(&db).unwrap();
            for input in [
                "1. e4 {First} *",
                "[Unsupported \"ignored\"]\n\n1. e4 {First} *",
                "[TimeControl \"300+3\"]\n\n1. e4 {First} *",
                "1. e4 {Different} *",
                "{Study} *",
                "*",
            ] {
                let game = parse::parse_single_game(input).unwrap();
                appender
                    .append_row(duckdb::appender_params_from_iter(game.database_values()))
                    .unwrap();
            }
            appender.flush().unwrap();
        }
        remove_duplicated_games(&db).unwrap();
        remove_empty_games(&db).unwrap();
        let count: i32 = db
            .query_row("SELECT COUNT(*) FROM games", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 4);
        let empty_annotated: i32 = db
            .query_row(
                "SELECT COUNT(*) FROM games WHERE ply_count = 0 AND annotations IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(empty_annotated, 1);
    }
}

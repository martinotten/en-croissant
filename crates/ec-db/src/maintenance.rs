//! Database file lifecycle: deletion, compaction and `games` table cleanups.

use std::{
    fs::{remove_file, OpenOptions},
    path::Path,
};

use duckdb::Connection;

use crate::error::DbError;

use super::{
    filters::sql_literal,
    pool::{
        get_duckdb_pool, remove_duckdb_pool, with_pool_compaction, DatabaseCacheInvalidation,
        DbInner,
    },
};

fn refuse_read_only(inner: &DbInner, file: &Path) -> Result<(), DbError> {
    if inner.is_read_only(file)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "This database is open read-only and cannot be changed.",
        )
        .into());
    }
    Ok(())
}

pub(crate) fn delete_database(inner: &DbInner, file: &Path) -> Result<(), DbError> {
    refuse_read_only(inner, file)?;
    remove_duckdb_pool(inner, file);
    remove_file(file)?;
    Ok(())
}

pub(crate) fn compact_database(inner: &DbInner, file: &Path) -> Result<(), DbError> {
    refuse_read_only(inner, file)?;
    with_pool_compaction(inner, file, || compact_db(file))
}

pub(super) fn compact_db(file: &Path) -> Result<(), DbError> {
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

pub(crate) fn delete_duplicated_games(inner: &DbInner, file: &Path) -> Result<(), DbError> {
    let db_pool = get_duckdb_pool(inner, file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(inner, file);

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

pub(crate) fn delete_empty_games(inner: &DbInner, file: &Path) -> Result<(), DbError> {
    let db_pool = get_duckdb_pool(inner, file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(inner, file);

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
    use crate::parse;
    use crate::schema::{game_appender, INIT_SCHEMA_SQL};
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

    #[test]
    fn read_only_databases_are_neither_compacted_nor_deleted() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("shared.duckdb");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t (x INTEGER);")
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let inner = DbInner::new(None);
        inner.set_read_only(&path, true).unwrap();
        assert!(compact_database(&inner, &path).is_err());
        assert!(delete_database(&inner, &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

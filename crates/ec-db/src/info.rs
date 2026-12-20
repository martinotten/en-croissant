//! Database metadata: counts, title and description, with a read-only
//! fallback for legacy SQLite sources.

use std::path::Path;

use log::info;

use crate::error::DbError;

use super::{
    legacy,
    models::DatabaseInfo,
    pool::{database_pool, ensure_player_catalog, get_duckdb_pool, player_catalog_cache, DbInner},
    schema::{ensure_db_info_table, read_db_info, write_db_info},
};

pub(crate) fn get_db_info(inner: &DbInner, file: &Path) -> Result<DatabaseInfo, DbError> {
    info!("get_db_info {:?}", file);

    read_database_info(inner, file)
}

pub(super) fn read_database_info(inner: &DbInner, path: &Path) -> Result<DatabaseInfo, DbError> {
    let storage_size = path.metadata()?.len();
    // Metadata queries must reuse DuckDB's handle before attempting a raw read.
    let Some(db_pool) = database_pool(inner, path)? else {
        return legacy::database_info(path);
    };
    let db = db_pool.get()?;

    let event_count = db.query_row("SELECT COUNT(DISTINCT event) FROM games;", [], |row| {
        row.get::<_, i32>(0)
    })?;

    let game_count = db.query_row("SELECT COUNT(*) FROM games;", [], |row| {
        row.get::<_, i32>(0)
    })?;

    let cache = player_catalog_cache(inner, path);
    let mut catalog = cache
        .lock()
        .map_err(|_| std::io::Error::other("player catalog mutex poisoned"))?;
    // `player_count` counts every catalog row, including the 'Unknown' bucket
    // (R-14): by design it disagrees with `get_players`, which filters
    // `name != 'Unknown'` — the count totals distinct names, the list shows
    // the named players.
    let player_count = ensure_player_catalog(&mut catalog, &db)?.query_row(
        "SELECT COUNT(name) FROM ec_player_catalog;",
        [],
        |row| row.get::<_, i32>(0),
    )?;
    drop(catalog);

    let filename = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("database path has no filename"))?
        .to_string_lossy();

    let mut title = filename.to_string();
    let mut description = String::new();

    if let Some(db_title) = read_db_info(&db, "title") {
        title = db_title;
    }

    if let Some(db_description) = read_db_info(&db, "description") {
        description = db_description;
    }

    Ok(DatabaseInfo {
        needs_conversion: false,
        title,
        description,
        player_count,
        game_count,
        event_count,
        storage_size,
        filename: filename.to_string(),
    })
}

pub(crate) fn edit_db_info(
    inner: &DbInner,
    file: &Path,
    title: Option<&str>,
    description: Option<&str>,
) -> Result<(), DbError> {
    let db_pool = get_duckdb_pool(inner, file)?;
    let db = db_pool.get()?;

    ensure_db_info_table(&db)?;

    if let Some(title) = title {
        write_db_info(&db, "title", title)?;
    }

    if let Some(description) = description {
        write_db_info(&db, "description", description)?;
    }

    Ok(())
}

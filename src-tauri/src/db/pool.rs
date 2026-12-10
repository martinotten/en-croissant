//! DuckDB connection-pool lifecycle and the per-database caches that outlive
//! individual connections.
//!
//! One pool per database file, keyed by path in [`AppState`]. Legacy SQLite
//! databases have no pool: they are detected on first access, read directly
//! and never modified.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use dashmap::mapref::entry::Entry;
use duckdb::{AccessMode, Config, Connection, DuckdbConnectionManager};
use log::info;
use r2d2::{CustomizeConnection, Pool};

use crate::{error::Error, AppState};

use super::filters::sql_literal;
use super::search::PositionCache;

#[derive(Debug)]
struct DuckdbConnectionCustomizer {
    extension_path: PathBuf,
}

impl CustomizeConnection<Connection, duckdb::Error> for DuckdbConnectionCustomizer {
    fn on_acquire(&self, connection: &mut Connection) -> Result<(), duckdb::Error> {
        load_aixchess_extension(connection, &self.extension_path)
            .map_err(|err| duckdb::Error::InvalidParameterName(err.to_string()))
    }
}

fn create_duckdb_pool(
    path: &Path,
    extension_path: &Path,
) -> Result<Pool<DuckdbConnectionManager>, Error> {
    let config = Config::default()
        .allow_unsigned_extensions()?
        .access_mode(AccessMode::ReadWrite)?;
    let manager = DuckdbConnectionManager::file_with_flags(path, config)?;
    let pool = Pool::builder()
        .connection_customizer(Box::new(DuckdbConnectionCustomizer {
            extension_path: extension_path.to_path_buf(),
        }))
        .build(manager)?;
    Ok(pool)
}

fn load_aixchess_extension(connection: &Connection, extension_path: &Path) -> Result<(), Error> {
    if !extension_path.exists() {
        return Err(Error::Io(Box::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "aixchess extension not found at: {}",
                extension_path.display()
            ),
        ))));
    }

    let extension_path_str = extension_path.to_string_lossy();
    let load_local_sql = format!("LOAD {};", sql_literal(extension_path_str.as_ref()));
    connection.execute_batch(&load_local_sql)?;
    info!(
        "Loaded local unsigned aixchess extension from: {}",
        extension_path.display()
    );
    Ok(())
}

pub(super) fn duckdb_pool_key(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

pub(super) fn get_duckdb_pool(
    state: &AppState,
    path: &Path,
) -> Result<Arc<Pool<DuckdbConnectionManager>>, Error> {
    database_pool(state, path)?.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "This database uses an older format. Convert it from the Databases page before using it.",
        ).into()
    })
}

/// None identifies a legacy SQLite database; current databases share one pool.
pub(super) fn database_pool(
    state: &AppState,
    path: &Path,
) -> Result<Option<Arc<Pool<DuckdbConnectionManager>>>, Error> {
    get_or_create_database_pool(state, path, || {
        create_duckdb_pool(path, &aixchess_extension_path(state)?)
    })
}

/// Opens (or returns the cached pool for) `path`, creating it via `create` on
/// first access.
///
/// The `None`s are unambiguous because legacy SQLite files are never cached:
/// the `is_sqlite` branch below returns `Ok(None)` without inserting, so a
/// `None` value *in the map* is only ever the "compaction in progress" marker
/// (left by `with_pool_compaction`'s `take()`), and `None` *returned here*
/// always means a legacy file. A future "cache the None" optimization would
/// make the occupied branch report "being compacted" for legacy files too.
pub(super) fn get_or_create_database_pool(
    state: &AppState,
    path: &Path,
    create: impl FnOnce() -> Result<Pool<DuckdbConnectionManager>, Error>,
) -> Result<Option<Arc<Pool<DuckdbConnectionManager>>>, Error> {
    // Hold the entry through detection and creation. A second caller must not
    // probe the file while the first caller opens it: DuckDB's Windows handle
    // can deny that separate read, even within this process.
    match state.duckdb_connection_pool.entry(duckdb_pool_key(path)) {
        Entry::Occupied(entry) => match entry.get() {
            Some(pool) => Ok(Some(pool.clone())),
            None => Err(std::io::Error::other(
                "The database is being compacted. Try again when it finishes.",
            )
            .into()),
        },
        Entry::Vacant(entry) => {
            if path.exists() && super::legacy::is_sqlite(path)? {
                return Ok(None);
            }
            let pool = Arc::new(create()?);
            entry.insert(Some(pool.clone()));
            Ok(Some(pool))
        }
    }
}

pub(super) fn remove_duckdb_pool(state: &AppState, path: &Path) {
    let key = duckdb_pool_key(path);
    state.player_catalogs.remove(&key);
    state.position_caches.remove(&key);
    state.duckdb_connection_pool.remove(&key);
}

/// The aixchess extension path, resolved by the app at startup.
pub(crate) fn aixchess_extension_path(state: &AppState) -> Result<PathBuf, Error> {
    state
        .aixchess_extension_path
        .lock()
        .map_err(|_| std::io::Error::other("aixchess extension path mutex poisoned"))?
        .clone()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "aixchess extension resource path is not initialized",
            )
            .into()
        })
}

pub(crate) fn set_aixchess_extension_path(state: &AppState, path: PathBuf) {
    *state
        .aixchess_extension_path
        .lock()
        .expect("aixchess extension path mutex poisoned") = Some(path);
}

pub(super) fn player_catalog_cache(
    state: &AppState,
    path: &Path,
) -> Arc<Mutex<Option<Connection>>> {
    state
        .player_catalogs
        .entry(duckdb_pool_key(path))
        .or_insert_with(|| Arc::new(Mutex::new(None)))
        .clone()
}

pub(super) fn ensure_player_catalog<'a>(
    cache: &'a mut Option<Connection>,
    source: &Connection,
) -> Result<&'a Connection, Error> {
    let catalog = match cache {
        Some(connection) => connection,
        None => {
            let connection = source.try_clone()?;
            connection.execute_batch(
                "CREATE TEMP TABLE ec_player_catalog AS
                 WITH all_players AS (
                     SELECT white AS name, MAX(white_rating) AS elo FROM games GROUP BY white
                     UNION ALL
                     SELECT black AS name, MAX(black_rating) AS elo FROM games GROUP BY black
                 )
                 SELECT name, MAX(elo) AS elo FROM all_players GROUP BY name;",
            )?;
            cache.insert(connection)
        }
    };
    Ok(catalog)
}

pub(super) fn position_cache(state: &AppState, path: &Path) -> Arc<Mutex<PositionCache>> {
    state
        .position_caches
        .entry(duckdb_pool_key(path))
        .or_insert_with(|| Arc::new(Mutex::new(PositionCache::default())))
        .clone()
}

/// Guards the per-database caches across a write: caches populated during the
/// write are invalidated when the guard is dropped.
pub(super) struct DatabaseCacheInvalidation<'a> {
    state: &'a AppState,
    path: &'a Path,
}

impl<'a> DatabaseCacheInvalidation<'a> {
    pub(super) fn new(state: &'a AppState, path: &'a Path) -> Self {
        state.player_catalogs.remove(&duckdb_pool_key(path));
        state.position_caches.remove(&duckdb_pool_key(path));
        Self { state, path }
    }
}

impl Drop for DatabaseCacheInvalidation<'_> {
    fn drop(&mut self) {
        self.state
            .player_catalogs
            .remove(&duckdb_pool_key(self.path));
        self.state
            .position_caches
            .remove(&duckdb_pool_key(self.path));
    }
}

/// Runs `compact` while holding `path`'s pool entry and bracketing its
/// caches, refusing while the database is in use.
///
/// The invalidation guard removes the caches before compaction and again on
/// drop, so caches created mid-compaction die with it; the occupied entry is
/// left as the "compaction in progress" marker (via `take()`) and removed
/// afterwards.
///
/// Holding the entry keeps DashMap's shard lock for the whole compaction —
/// that is the marker's mechanism, unchanged from the inline version.
pub(super) fn with_pool_compaction(
    state: &AppState,
    path: &Path,
    compact: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let mut entry = state.duckdb_connection_pool.entry(duckdb_pool_key(path));
    if let Entry::Occupied(entry) = &entry {
        if let Some(pool) = entry.get() {
            if Arc::strong_count(pool) != 1
                || pool.state().connections != pool.state().idle_connections
            {
                return Err(std::io::Error::other(
                    "The database is in use. Wait for other database operations to finish and try again.",
                )
                .into());
            }
        }
    }
    // The guard brackets the compaction: its `new` removes the caches now,
    // its `Drop` removes them again, so caches created mid-compaction die with it.
    let _invalidate = DatabaseCacheInvalidation::new(state, path);
    if let Entry::Occupied(entry) = &mut entry {
        drop(entry.get_mut().take());
    }
    let result = compact();
    if let Entry::Occupied(entry) = entry {
        entry.remove();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::testutil::catalog_fixture;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Barrier,
    };

    #[test]
    fn concurrent_database_opens_create_one_pool() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("concurrent.duckdb");
        let state = AppState::default();
        let starts = Barrier::new(8);
        let creations = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    starts.wait();
                    get_or_create_database_pool(&state, &path, || {
                        creations.fetch_add(1, Ordering::SeqCst);
                        Ok(Pool::builder()
                            .max_size(1)
                            .build(DuckdbConnectionManager::file(&path)?)?)
                    })
                    .unwrap()
                    .unwrap()
                    .get()
                    .unwrap()
                    .execute_batch("SELECT 1")
                    .unwrap();
                });
            }
        });
        assert_eq!(creations.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn player_catalog_combines_both_colors_and_reuses_the_snapshot() {
        let source = catalog_fixture();
        let mut cache = None;
        let catalog = ensure_player_catalog(&mut cache, &source).unwrap();
        let players: Vec<(String, i32)> = catalog
            .prepare(
                "SELECT name, elo FROM ec_player_catalog WHERE name != 'Unknown' ORDER BY elo DESC;",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            players,
            vec![
                ("Carlsen".into(), 2882),
                ("Kasparov".into(), 2851),
                ("O'Brien".into(), 2200),
            ]
        );
        // If a warm lookup rebuilt the catalog, it would fail without the source table.
        source.execute_batch("DROP TABLE games;").unwrap();
        let count: i32 = ensure_player_catalog(&mut cache, &source)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM ec_player_catalog;", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 4);
    }

    #[test]
    fn player_catalog_invalidation_refreshes_imports_merges_and_deletions() {
        let source = catalog_fixture();
        let state = AppState::default();
        let path = Path::new("catalog-test.db");
        let cache = player_catalog_cache(&state, path);
        ensure_player_catalog(&mut cache.lock().unwrap(), &source).unwrap();
        {
            let _invalidate = DatabaseCacheInvalidation::new(&state, path);
            source
                .execute_batch(
                    "INSERT INTO games VALUES ('New player', 'Kasparov', 2900, 2800);
                 UPDATE games SET white = 'Merged player' WHERE white = 'Carlsen';
                 DELETE FROM games WHERE black = 'Carlsen';",
                )
                .unwrap();
            // A lookup during the write must also be invalidated when it finishes.
            let during_write = player_catalog_cache(&state, path);
            ensure_player_catalog(&mut during_write.lock().unwrap(), &source).unwrap();
        }
        assert!(!state.player_catalogs.contains_key(&duckdb_pool_key(path)));
        let fresh_cache = player_catalog_cache(&state, path);
        let mut fresh = fresh_cache.lock().unwrap();
        let catalog = ensure_player_catalog(&mut fresh, &source).unwrap();
        let names: Vec<String> = catalog
            .prepare("SELECT name FROM ec_player_catalog WHERE name != 'Unknown' ORDER BY name;")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            names,
            vec!["Kasparov", "Merged player", "New player", "O'Brien"]
        );
    }
}

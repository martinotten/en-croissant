//! Read-only access to Lichess-style DuckDB puzzle databases, a small batch
//! cache matching the Tauri shell's `puzzle.rs`, and resumable practice
//! sessions.

use std::{
    collections::VecDeque,
    fs::remove_file,
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};

use duckdb::{params, AccessMode, Config, Connection};
use serde::{Deserialize, Serialize};

use crate::PuzzleError;

/// Number of puzzles fetched per random batch, matching `src-tauri/src/puzzle.rs`.
pub const PUZZLE_BATCH_SIZE: usize = 20;

/// A puzzle row from the `puzzles` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Puzzle {
    pub id: i32,
    pub fen: String,
    pub moves: String,
    pub rating: i32,
    pub rating_deviation: i32,
    pub popularity: i32,
    pub nb_plays: i32,
}

/// Metadata shown for a puzzle database file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PuzzleDatabaseInfo {
    pub title: String,
    pub description: String,
    pub puzzle_count: i32,
    pub storage_size: u64,
    pub path: String,
}

/// Filters supported by the puzzle query and cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PuzzleFilter {
    pub min_rating: u16,
    pub max_rating: u16,
    pub theme: Option<String>,
}

impl PuzzleFilter {
    pub fn new(min_rating: u16, max_rating: u16) -> Self {
        Self {
            min_rating,
            max_rating,
            theme: None,
        }
    }

    pub fn with_theme(mut self, theme: impl Into<String>) -> Self {
        self.theme = Some(theme.into());
        self
    }
}

fn is_legacy_database(path: &Path) -> Result<bool, std::io::Error> {
    let mut header = [0u8; 16];
    std::fs::File::open(path)?.read_exact(&mut header)?;
    Ok(&header == b"SQLite format 3\0")
}

fn open_database(path: &Path) -> Result<Connection, PuzzleError> {
    if is_legacy_database(path)? {
        return Err(PuzzleError::LegacyDatabase);
    }
    Ok(Connection::open_with_flags(
        path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?)
}

/// A read-only handle to a puzzle database file.
#[derive(Debug)]
pub struct PuzzleDatabase {
    path: PathBuf,
    connection: Connection,
}

impl PuzzleDatabase {
    /// Open an existing DuckDB puzzle database read-only.
    ///
    /// The file must contain the usual `puzzles`, `themes` and `puzzle_themes`
    /// tables. Legacy SQLite puzzle databases are rejected.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PuzzleError> {
        let path = path.as_ref();
        let connection = open_database(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            connection,
        })
    }

    /// Count puzzles and collect file metadata.
    pub fn info(&self) -> Result<PuzzleDatabaseInfo, PuzzleError> {
        let path = &self.path;
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM puzzles", [], |row| row.get(0))?;
        let puzzle_count = i32::try_from(count).map_err(|_| {
            PuzzleError::Session(format!("puzzle count does not fit in i32: {count}"))
        })?;
        let storage_size = path.metadata()?.len();
        let filename = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());

        Ok(PuzzleDatabaseInfo {
            title: filename,
            description: String::new(),
            puzzle_count,
            storage_size,
            path: path.to_string_lossy().into_owned(),
        })
    }

    /// Return all theme names ordered alphabetically.
    ///
    /// Databases without a `themes` table surface DuckDB's catalog error,
    /// matching the shipping frontend's handling of missing theme tables.
    pub fn themes(&self) -> Result<Vec<String>, PuzzleError> {
        let mut statement = self
            .connection
            .prepare("SELECT name FROM themes ORDER BY name")?;
        let rows = statement.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Return the themes attached to one puzzle, ordered alphabetically.
    pub fn themes_for_puzzle(&self, puzzle_id: i32) -> Result<Vec<String>, PuzzleError> {
        let mut statement = self.connection.prepare(
            "SELECT t.name FROM themes t JOIN puzzle_themes pt ON t.id = pt.theme_id
             WHERE pt.puzzle_id = ? ORDER BY t.name",
        )?;
        let rows = statement.query_map([puzzle_id], |row| row.get(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Fetch up to `limit` random puzzles matching the rating range and
    /// optional theme.
    pub fn fetch_puzzles(
        &self,
        filter: &PuzzleFilter,
        limit: usize,
    ) -> Result<Vec<Puzzle>, PuzzleError> {
        let mut query = String::from(
            "SELECT p.id, p.fen, p.moves, p.rating, p.rating_deviation, p.popularity, p.nb_plays
             FROM puzzles p WHERE p.rating BETWEEN ? AND ?",
        );
        if filter.theme.is_some() {
            query.push_str(
                " AND EXISTS (SELECT 1 FROM puzzle_themes pt
                  JOIN themes t ON t.id = pt.theme_id
                  WHERE pt.puzzle_id = p.id AND t.name = ?)",
            );
        }
        query.push_str(" ORDER BY random() LIMIT ?");

        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let min_rating = i32::from(filter.min_rating);
        let max_rating = i32::from(filter.max_rating);
        let mut statement = self.connection.prepare(&query)?;

        let read_puzzle = |row: &duckdb::Row<'_>| -> duckdb::Result<Puzzle> {
            Ok(Puzzle {
                id: row.get(0)?,
                fen: row.get(1)?,
                moves: row.get(2)?,
                rating: row.get(3)?,
                rating_deviation: row.get(4)?,
                popularity: row.get(5)?,
                nb_plays: row.get(6)?,
            })
        };

        let rows = if let Some(theme) = &filter.theme {
            let mapped =
                statement.query_map(params![min_rating, max_rating, theme, limit], read_puzzle)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        } else {
            let mapped =
                statement.query_map(params![min_rating, max_rating, limit], read_puzzle)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };
        Ok(rows)
    }
}

/// Read database metadata without keeping a connection open.
///
/// Returns `Ok(None)` when the file does not exist or is a legacy SQLite
/// database. Unlike the Tauri shell this does not delete legacy files.
pub fn database_info(path: impl AsRef<Path>) -> Result<Option<PuzzleDatabaseInfo>, PuzzleError> {
    let path = path.as_ref();
    match is_legacy_database(path) {
        Ok(true) => return Ok(None),
        Ok(false) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let db = PuzzleDatabase::open(path)?;
    Ok(Some(db.info()?))
}

#[derive(Debug, Default)]
struct PuzzleCache {
    puzzles: VecDeque<Puzzle>,
    file: PathBuf,
    filter: Option<PuzzleFilter>,
}

impl PuzzleCache {
    fn matches(&self, path: &Path, filter: &PuzzleFilter) -> bool {
        !self.puzzles.is_empty() && self.file == path && self.filter.as_ref() == Some(filter)
    }

    fn load(&mut self, path: &Path, filter: &PuzzleFilter) -> Result<(), PuzzleError> {
        self.puzzles.clear();
        self.filter = None;
        let db = PuzzleDatabase::open(path)?;
        let puzzles = db.fetch_puzzles(filter, PUZZLE_BATCH_SIZE)?;
        self.puzzles = puzzles.into();
        self.file = path.to_path_buf();
        self.filter = Some(filter.clone());
        Ok(())
    }

    fn clear(&mut self) {
        self.puzzles.clear();
        self.filter = None;
    }
}

/// Stateful puzzle service: caches a random batch per database and filter,
/// like the shipping Tauri command's global `PUZZLE_CACHE`.
#[derive(Debug, Default)]
pub struct PuzzleService {
    cache: Mutex<PuzzleCache>,
}

impl PuzzleService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the next puzzle from the cached random batch, loading another
    /// batch when the cache is empty or the filter/database changed.
    pub fn next_puzzle(
        &self,
        path: impl AsRef<Path>,
        filter: &PuzzleFilter,
    ) -> Result<Puzzle, PuzzleError> {
        let path = path.as_ref();
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !cache.matches(path, filter) {
            cache.load(path, filter)?;
        }
        cache.puzzles.pop_front().ok_or(PuzzleError::NoPuzzles)
    }

    /// Fetch a fresh random batch without touching the next-puzzle cache.
    /// Sessions use this to persist a queue that can be resumed later.
    pub fn fetch_batch(
        &self,
        path: impl AsRef<Path>,
        filter: &PuzzleFilter,
        limit: usize,
    ) -> Result<Vec<Puzzle>, PuzzleError> {
        let db = PuzzleDatabase::open(path)?;
        db.fetch_puzzles(filter, limit)
    }

    /// Drop any cached batch, for example after the underlying database was
    /// replaced.
    pub fn clear_cache(&self) {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.clear();
    }

    /// Delete a puzzle database file and clear its cache entry if needed.
    pub fn delete_database(&self, path: impl AsRef<Path>) -> Result<(), PuzzleError> {
        let path = path.as_ref();
        match remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.file == path {
            cache.clear();
        }
        Ok(())
    }
}

/// Outcome of a puzzle attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PuzzleOutcome {
    Correct,
    Incorrect,
}

/// One recorded puzzle attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PuzzleRecord {
    pub puzzle_id: i32,
    pub outcome: PuzzleOutcome,
    pub time_spent_ms: Option<u64>,
}

/// A resumable puzzle practice session.
///
/// The fetched queue, the current position and all recorded outcomes are plain
/// serializable data. Load the session file after restarting to continue where
/// the previous session left off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PuzzleSession {
    pub database_path: PathBuf,
    pub filter: PuzzleFilter,
    pub puzzles: Vec<Puzzle>,
    pub current: usize,
    pub records: Vec<PuzzleRecord>,
}

impl PuzzleSession {
    /// Create an empty session targeting a database and filter.
    pub fn new(database_path: impl Into<PathBuf>, filter: PuzzleFilter) -> Self {
        Self {
            database_path: database_path.into(),
            filter,
            puzzles: Vec::new(),
            current: 0,
            records: Vec::new(),
        }
    }

    /// Load a saved session from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, PuzzleError> {
        let bytes = std::fs::read(path)?;
        let session: Self = serde_json::from_slice(&bytes)?;
        if session.puzzles.is_empty() {
            if session.current != 0 {
                return Err(PuzzleError::Session(format!(
                    "current index {} is out of range for an empty queue",
                    session.current
                )));
            }
        } else if session.current >= session.puzzles.len() {
            return Err(PuzzleError::Session(format!(
                "current index {} is out of range for {} puzzles",
                session.current,
                session.puzzles.len()
            )));
        }
        Ok(session)
    }

    /// Load an existing session file or create a new empty session.
    pub fn open_or_new(
        path: impl AsRef<Path>,
        database_path: impl Into<PathBuf>,
        filter: PuzzleFilter,
    ) -> Result<Self, PuzzleError> {
        let path = path.as_ref();
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::new(database_path, filter))
        }
    }

    /// Persist the session as JSON.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), PuzzleError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        std::fs::write(path, bytes)?;
        Ok(())
    }

    /// Current puzzle, if the queue has been populated.
    pub fn current(&self) -> Option<&Puzzle> {
        self.puzzles.get(self.current)
    }

    /// The latest recorded outcome for a puzzle, or `None` if it is still
    /// incomplete.
    pub fn outcome_for(&self, puzzle_id: i32) -> Option<PuzzleOutcome> {
        self.records
            .iter()
            .rev()
            .find(|record| record.puzzle_id == puzzle_id)
            .map(|record| record.outcome)
    }

    /// Record the result of the current puzzle.
    pub fn record_result(
        &mut self,
        outcome: PuzzleOutcome,
        time_spent_ms: Option<u64>,
    ) -> Result<&PuzzleRecord, PuzzleError> {
        let puzzle_id = self.current().ok_or(PuzzleError::NoCurrentPuzzle)?.id;
        self.push_record(puzzle_id, outcome, time_spent_ms)
    }

    /// Record a result for a specific puzzle in this session.
    pub fn record_result_for(
        &mut self,
        puzzle_id: i32,
        outcome: PuzzleOutcome,
        time_spent_ms: Option<u64>,
    ) -> Result<&PuzzleRecord, PuzzleError> {
        if !self.puzzles.iter().any(|puzzle| puzzle.id == puzzle_id) {
            return Err(PuzzleError::UnknownPuzzle(puzzle_id));
        }
        self.push_record(puzzle_id, outcome, time_spent_ms)
    }

    fn push_record(
        &mut self,
        puzzle_id: i32,
        outcome: PuzzleOutcome,
        time_spent_ms: Option<u64>,
    ) -> Result<&PuzzleRecord, PuzzleError> {
        self.records.push(PuzzleRecord {
            puzzle_id,
            outcome,
            time_spent_ms,
        });
        self.records.last().ok_or(PuzzleError::NoCurrentPuzzle)
    }

    /// Move to the next puzzle, fetching and appending a new random batch when
    /// the end of the queue is reached.
    pub fn advance(&mut self, service: &PuzzleService) -> Result<&Puzzle, PuzzleError> {
        if !self.puzzles.is_empty() && self.current + 1 < self.puzzles.len() {
            self.current += 1;
            return self.current().ok_or(PuzzleError::NoPuzzles);
        }

        let batch = service.fetch_batch(&self.database_path, &self.filter, PUZZLE_BATCH_SIZE)?;
        if batch.is_empty() {
            return Err(PuzzleError::NoPuzzles);
        }
        let first_new = self.puzzles.len();
        self.puzzles.extend(batch);
        self.current = first_new;
        self.current().ok_or(PuzzleError::NoPuzzles)
    }
}

//! PGN file import into DuckDB, with 10k-game progress events that carry
//! across a whole multi-file import.

use std::{
    fs::File,
    path::{Path, PathBuf},
    time::Instant,
};

use aix_chess_compression::CompressionLevel as AixCompressionLevel;
use duckdb::Connection;
use tauri::Emitter;

use crate::{error::Error, AppState};

use super::{
    parse::PgnProcessor,
    pool::{get_duckdb_pool, DatabaseCacheInvalidation},
    schema::{ensure_db_info_table, game_appender, write_db_info, INIT_SCHEMA_SQL},
};

#[tauri::command]
#[specta::specta]
pub async fn convert_pgn(
    files: Vec<PathBuf>,
    db_path: PathBuf,
    timestamp: Option<i32>,
    app: tauri::AppHandle,
    title: String,
    description: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    if files.is_empty() {
        return Ok(());
    }

    let db_exists = db_path.exists();

    let db_pool = get_duckdb_pool(&state, &db_path)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(&state, &db_path);

    prepare_pgn_import(&db, db_exists, &title, description.as_deref())?;

    let start = Instant::now();
    let appender = game_appender(&db)?;
    let mut proc = PgnProcessor::new(appender, AixCompressionLevel::Low, true, timestamp);

    let mut emit = |games, elapsed, name| {
        app.emit("convert_progress", (games, elapsed, name))
            .unwrap();
    };
    let mut progress = ImportProgress::new(10_000, &mut emit);

    for file_path in &files {
        import_file(file_path, &mut proc, start, &mut progress)?;
    }

    proc.flush()?;
    db.execute("CHECKPOINT", [])?;

    let total_games = proc.count();
    let elapsed = start.elapsed().as_millis() as u32;
    let _ = app.emit(
        "convert_progress",
        (total_games, elapsed, Option::<String>::None),
    );

    Ok(())
}

/// Creates the `games` and `db_info` tables and stores the title and
/// description for a database that is being created from PGN files.
fn prepare_pgn_import(
    db: &Connection,
    db_exists: bool,
    title: &str,
    description: Option<&str>,
) -> Result<(), Error> {
    if db_exists {
        return Ok(());
    }

    db.execute_batch(INIT_SCHEMA_SQL)?;
    ensure_db_info_table(db)?;
    write_db_info(db, "title", title)?;
    write_db_info(db, "description", description.unwrap_or_default())?;
    Ok(())
}

/// Opens one PGN file, transparently decompressing `.bz2` and `.zst` inputs,
/// and returns the reader together with the display name used in progress events.
fn open_pgn_input(file_path: &Path) -> Result<(Box<dyn std::io::Read>, String), Error> {
    let file = File::open(file_path)?;
    let uncompressed: Box<dyn std::io::Read> = match file_path.extension().and_then(|s| s.to_str())
    {
        Some("bz2") => Box::new(bzip2::read::MultiBzDecoder::new(file)),
        Some("zst") => Box::new(zstd::Decoder::new(file)?),
        _ => Box::new(file),
    };
    let display_name = file_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| file_path.to_string_lossy().into_owned());
    Ok((uncompressed, display_name))
}

/// Tracks the next 10k-game progress boundary across a whole multi-file import.
/// The counter lives here (not per file) so it never restarts at the start of a file.
struct ImportProgress<'a> {
    next: u32,
    step: u32,
    emit: &'a mut dyn FnMut(u32, u32, Option<String>),
}

impl<'a> ImportProgress<'a> {
    fn new(step: u32, emit: &'a mut dyn FnMut(u32, u32, Option<String>)) -> Self {
        Self {
            next: step,
            step,
            emit,
        }
    }

    fn emit_crossed(&mut self, imported_games: u32, elapsed: u32, display_name: &str) {
        while imported_games >= self.next {
            (self.emit)(imported_games, elapsed, Some(display_name.to_string()));
            self.next += self.step;
        }
    }
}

/// Imports every game in one file, emitting progress at each 10k-game boundary.
fn import_file(
    file_path: &Path,
    proc: &mut PgnProcessor,
    start: Instant,
    progress: &mut ImportProgress<'_>,
) -> Result<(), Error> {
    let (uncompressed, display_name) = open_pgn_input(file_path)?;
    let mut reader = pgn_reader::Reader::new(uncompressed);

    loop {
        let games_read = proc.read_batch(&mut reader).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to import '{}': {error}", file_path.display()),
            )
        })?;
        if games_read == 0 {
            break;
        }

        let imported_games = proc.count();
        let elapsed = start.elapsed().as_millis() as u32;
        progress.emit_crossed(imported_games, elapsed, &display_name);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::schema::INIT_SCHEMA_SQL;
    use duckdb::Connection;

    #[test]
    fn open_pgn_input_reads_plain_bz2_and_zst_files() {
        let temp = tempfile::tempdir().unwrap();
        let plain = temp.path().join("game.pgn");
        std::fs::write(&plain, b"[White \"A\"]\n\n1. e4 *").unwrap();
        let (mut reader, name) = open_pgn_input(&plain).unwrap();
        let mut content = String::new();
        std::io::Read::read_to_string(&mut reader, &mut content).unwrap();
        assert_eq!(name, "game.pgn");
        assert!(content.contains("1. e4"));

        let bz2 = temp.path().join("game.pgn.bz2");
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        std::io::Write::write_all(&mut enc, b"[White \"A\"]\n\n1. e4 *").unwrap();
        std::fs::write(&bz2, enc.finish().unwrap()).unwrap();
        let (mut reader, name) = open_pgn_input(&bz2).unwrap();
        let mut content = String::new();
        std::io::Read::read_to_string(&mut reader, &mut content).unwrap();
        assert_eq!(name, "game.pgn.bz2");
        assert!(content.contains("1. e4"));

        let zst = temp.path().join("game.pgn.zst");
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        std::io::Write::write_all(&mut enc, b"[White \"A\"]\n\n1. e4 *").unwrap();
        std::fs::write(&zst, enc.finish().unwrap()).unwrap();
        let (mut reader, name) = open_pgn_input(&zst).unwrap();
        let mut content = String::new();
        std::io::Read::read_to_string(&mut reader, &mut content).unwrap();
        assert_eq!(name, "game.pgn.zst");
        assert!(content.contains("1. e4"));

        assert!(open_pgn_input(&temp.path().join("missing.pgn")).is_err());
    }

    #[test]
    fn import_file_imports_games_and_reports_progress() {
        let temp = tempfile::tempdir().unwrap();
        let pgn = temp.path().join("one.pgn");
        std::fs::write(&pgn, "[White \"A\"]\n\n1. e4 e5 *").unwrap();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(INIT_SCHEMA_SQL).unwrap();
        let mut emitted = 0usize;
        let count;
        {
            let appender = game_appender(&db).unwrap();
            let mut proc = PgnProcessor::new(appender, AixCompressionLevel::Low, true, None);
            let mut emit = |_, _, _| emitted += 1;
            let mut progress = ImportProgress::new(10_000, &mut emit);
            import_file(&pgn, &mut proc, Instant::now(), &mut progress).unwrap();
            proc.flush().unwrap();
            count = proc.count();
        }
        assert_eq!(count, 1);
        // One game: no 10k boundary is crossed, so no progress events fire.
        assert_eq!(emitted, 0);
        let count: i32 = db
            .query_row("SELECT COUNT(*) FROM games", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn import_file_keeps_progress_counter_across_files() {
        let temp = tempfile::tempdir().unwrap();
        let game = "[White \"A\"]\n\n1. e4 *\n\n";
        let mut files = Vec::new();
        for i in 0..2 {
            let path = temp.path().join(format!("{i}.pgn"));
            std::fs::write(&path, game.repeat(3)).unwrap();
            files.push(path);
        }
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(INIT_SCHEMA_SQL).unwrap();
        let mut events = Vec::new();
        {
            let appender = game_appender(&db).unwrap();
            let mut proc = PgnProcessor::new(appender, AixCompressionLevel::Low, true, None);
            let mut emit = |games, _, name| {
                events.push((games, name));
            };
            let mut progress = ImportProgress::new(3, &mut emit);
            for path in &files {
                import_file(path, &mut proc, Instant::now(), &mut progress).unwrap();
            }
            proc.flush().unwrap();
        }
        // Two files of three games each, threshold 3: the counter crosses 3
        // once (end of the first file) and 6 once (end of the second). A
        // counter reset per file would fire threshold 3 again at the end of
        // the second file, duplicating the final event.
        assert_eq!(
            events,
            vec![
                (3, Some("0.pgn".to_string())),
                (6, Some("1.pgn".to_string())),
            ]
        );
    }
}

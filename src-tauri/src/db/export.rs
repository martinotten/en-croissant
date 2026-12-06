//! Whole-database PGN export.

use std::{
    fs::OpenOptions,
    io::{BufWriter, Write},
    path::PathBuf,
};

use crate::{error::Error, AppState};

use super::{annotations, pool::get_duckdb_pool, schema::parse_normalized_game};

/// Formats a stored rating for PGN export, using the PGN convention for
/// unrated games (`-`) instead of the internal sentinel `0`.
fn format_rating_tag(rating: i32) -> String {
    if rating > 0 {
        rating.to_string()
    } else {
        "-".to_owned()
    }
}

pub(super) fn export_game(row: &duckdb::Row) -> duckdb::Result<String> {
    let game = parse_normalized_game(row)?;
    let mut tags = std::collections::BTreeMap::new();
    for (key, value) in [
        ("Event", game.event),
        ("Site", game.site),
        ("Round", game.round.unwrap_or_default()),
        ("White", game.white),
        ("Black", game.black),
        ("Date", game.date.unwrap_or_else(|| "????.??.??".into())),
    ] {
        tags.insert(key.into(), value);
    }
    for (key, value) in [
        ("UTCTime", game.time),
        ("WhiteElo", game.white_elo.map(format_rating_tag)),
        ("BlackElo", game.black_elo.map(format_rating_tag)),
        ("WhiteTitle", row.get("white_title")?),
        ("BlackTitle", row.get("black_title")?),
        ("TimeControl", game.time_control),
        ("PlyCount", game.ply_count.map(|count| count.to_string())),
    ] {
        if let Some(value) = value {
            tags.insert(key.into(), value);
        }
    }
    if let Some(fen) = row.get::<_, Option<String>>("fen")? {
        tags.insert("FEN".into(), fen);
        tags.insert("SetUp".into(), "1".into());
    }
    let result = row
        .get::<_, Option<String>>("result")?
        .unwrap_or_else(|| "*".into());
    tags.insert("Result".into(), result.clone());
    Ok(format!(
        "{}\n{} {}\n\n",
        annotations::write_tags(&tags),
        game.moves,
        result
    ))
}

#[tauri::command]
#[specta::specta]
pub async fn export_to_pgn(
    file: PathBuf,
    dest_file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;

    let output_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dest_file)?;

    let mut writer = BufWriter::new(output_file);
    let mut statement = db.prepare(
        "SELECT id, event, site, round, fen, white, black,
            white_rating, black_rating, white_title, black_title, result, time_control, ply_count,
            strftime(utc_timestamp, '%Y.%m.%d') AS date,
            strftime(utc_timestamp, '%H:%M:%S') AS time,
            movedata, annotations
         FROM games ORDER BY id;",
    )?;
    let rows = statement.query_map([], export_game)?;
    for row in rows {
        writer.write_all(row?.as_bytes())?;
    }
    writer.flush()?;

    Ok(())
}

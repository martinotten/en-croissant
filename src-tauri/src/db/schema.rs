//! Schema of the `games` table: column layout, appenders, the shared row
//! mapper, `db_info` key-value access and the DDL used to initialise a new
//! database.

use duckdb::{params, Appender, Connection, Row};
use shakmaty::fen::Fen;

use crate::error::Error;

use super::annotations;
use super::models::{NormalizedGame, Outcome};

/// DDL applied to every freshly created database.
pub(super) const INIT_SCHEMA_SQL: &str = include_str!("init-database.sql");

/// Columns of the `games` table, in appender order.
pub(super) const GAME_COLUMNS: &[&str] = &[
    "event",
    "site",
    "round",
    "fen",
    "white",
    "black",
    "white_rating",
    "black_rating",
    "white_title",
    "black_title",
    "result",
    "time_control",
    "ply_count",
    "utc_timestamp",
    "movedata",
    "annotations",
];

/// Column projection shared by the game query, the PGN export and the
/// collection export; every reader accesses columns by name.
pub(super) const GAME_SELECT_COLUMNS: &str = "id, event, site, round, fen, white, black, white_rating, black_rating, white_title, black_title, result, time_control, ply_count, strftime(utc_timestamp, '%Y.%m.%d') AS date, strftime(utc_timestamp, '%H:%M:%S') AS time, movedata, annotations";

pub(super) fn game_appender(db: &Connection) -> duckdb::Result<Appender<'_>> {
    db.appender_with_columns("games", GAME_COLUMNS)
}

/// Maps one `games` row to its normalized form. Shared by the game query and
/// the PGN export paths, which both project the same columns and decode the
/// annotation columns the same way.
pub(super) fn parse_normalized_game(row: &Row) -> duckdb::Result<NormalizedGame> {
    let result = match row.get::<_, Option<String>>("result")?.as_deref() {
        Some("1-0") => Outcome::WhiteWin,
        Some("0-1") => Outcome::BlackWin,
        Some("1/2-1/2") => Outcome::Draw,
        _ => Outcome::Unknown,
    };

    let initial_fen = row.get::<_, Option<String>>("fen")?;
    let fen = initial_fen.clone().unwrap_or(Fen::default().to_string());
    let bare_moves =
        annotations::decode_movetext(&row.get::<_, Vec<u8>>("movedata")?, initial_fen.as_deref())
            .map_err(duckdb::Error::InvalidParameterName)?;

    Ok(NormalizedGame {
        id: row.get("id")?,
        event: row.get::<_, Option<String>>("event")?.unwrap_or_default(),
        site: row.get::<_, Option<String>>("site")?.unwrap_or_default(),
        round: row.get("round")?,
        fen,

        white: row.get::<_, Option<String>>("white")?.unwrap_or_default(),
        black: row.get::<_, Option<String>>("black")?.unwrap_or_default(),
        white_elo: row.get("white_rating")?,
        black_elo: row.get("black_rating")?,

        result,

        ply_count: row.get("ply_count")?,
        date: row.get("date")?,
        time: row.get("time")?,
        moves: annotations::restore_movetext(
            &bare_moves,
            row.get::<_, Option<Vec<u8>>>("annotations")?.as_deref(),
        )
        .map_err(duckdb::Error::InvalidParameterName)?,
        time_control: row.get("time_control")?,
        other: Some(
            [
                ("WhiteTitle", row.get::<_, Option<String>>("white_title")?),
                ("BlackTitle", row.get::<_, Option<String>>("black_title")?),
            ]
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value)))
            .collect(),
        ),
    })
}

/// Creates the `games` and `db_info` tables and stores the title and
/// description for a database that is being created from PGN files.
pub(super) fn prepare_pgn_import(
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

/// Creates the `db_info` key-value table when absent.
pub(super) fn ensure_db_info_table(db: &Connection) -> duckdb::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS db_info (
            name VARCHAR PRIMARY KEY,
            value VARCHAR
        );",
    )
}

/// Reads one `db_info` value; a missing table or key yields `None`.
pub(super) fn read_db_info(db: &Connection, key: &str) -> Option<String> {
    db.query_row(
        "SELECT value FROM db_info WHERE name = ? LIMIT 1;",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .ok()
}

/// Replaces one `db_info` value, creating the row when absent.
pub(super) fn write_db_info(db: &Connection, key: &str, value: &str) -> duckdb::Result<()> {
    db.execute("DELETE FROM db_info WHERE name = ?;", params![key])?;
    db.execute(
        "INSERT INTO db_info (name, value) VALUES (?, ?);",
        params![key, value],
    )?;
    Ok(())
}

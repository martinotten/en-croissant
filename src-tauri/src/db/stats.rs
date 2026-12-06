//! Per-player game history grouped by site, reported with progress events.

use std::{collections::HashMap, path::PathBuf};

use duckdb::{params, Connection};
use tauri_specta::Event as TauriSpectaEvent;

use crate::{error::Error, AppState};

use super::{
    models::{DatabaseProgress, GameOutcome, PlayerGameInfo, SiteStatsData, StatsData},
    pool::get_duckdb_pool,
};

fn normalize_site_name(site: &str) -> String {
    if site.starts_with("https://lichess.org/") {
        "Lichess".to_string()
    } else {
        site.to_string()
    }
}

#[tauri::command]
#[specta::specta]
pub async fn get_players_game_info(
    file: PathBuf,
    player: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<PlayerGameInfo, Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;

    read_player_game_info(&db, &player, |progress| {
        let _ = DatabaseProgress {
            id: player.clone(),
            progress,
        }
        .emit(&app);
    })
}

fn read_player_game_info(
    db: &Connection,
    player: &str,
    mut emit_progress: impl FnMut(f64),
) -> Result<PlayerGameInfo, Error> {
    let count_sql = "
        WITH filtered_games AS (
            SELECT
                *,
                white = ? AS is_player_white
            FROM games
            WHERE movedata IS NOT NULL
              AND result IN ('1-0', '0-1', '1/2-1/2')
              AND (white = ? OR black = ?)
        )
        SELECT COUNT(*)
        FROM filtered_games;
    ";

    let total = db.query_row(count_sql, params![player, player, player], |row| {
        row.get::<_, i64>(0)
    })? as usize;

    if total == 0 {
        emit_progress(100.0);
        return Ok(PlayerGameInfo::default());
    }

    let sql = "
        WITH filtered_games AS (
            SELECT
                *,
                white = ? AS is_player_white
            FROM games
            WHERE movedata IS NOT NULL
              AND result IN ('1-0', '0-1', '1/2-1/2')
              AND (white = ? OR black = ?)
        )
        SELECT
            site,
            COALESCE(CASE WHEN is_player_white THEN white ELSE black END, '') AS player,
            COALESCE(strftime(utc_timestamp, '%Y-%m-%d'), '') AS date,
            is_player_white,
            COALESCE(CAST(CASE WHEN is_player_white THEN white_rating ELSE black_rating END AS INTEGER), 0) AS player_elo,
            result AS game_result,
            COALESCE(time_control, '') AS time_control
        FROM filtered_games
        ORDER BY utc_timestamp;
    ";

    let mut statement = db.prepare(sql)?;
    let mut rows = statement.query(params![player, player, player])?;

    let mut grouped: HashMap<(String, String), Vec<StatsData>> = HashMap::new();
    let mut processed = 0usize;

    while let Some(row) = rows.next()? {
        let site = row.get::<_, Option<String>>("site")?.unwrap_or_default();
        let player_name: String = row.get("player")?;
        let date: String = row.get("date")?;
        let is_player_white: bool = row.get("is_player_white")?;
        let player_elo: i32 = row.get("player_elo")?;
        let game_result: String = row.get("game_result")?;
        let time_control: String = row.get("time_control")?;

        let Some(result) = GameOutcome::from_str(game_result.as_str(), is_player_white) else {
            continue;
        };

        let site = normalize_site_name(site.as_str());

        grouped
            .entry((site, player_name))
            .or_default()
            .push(StatsData {
                date,
                is_player_white,
                player_elo,
                result,
                time_control,
            });

        processed += 1;
        if processed.is_multiple_of(1000) || processed == total {
            emit_progress((processed as f64 / total as f64) * 100.0);
        }
    }

    let site_stats_data = grouped
        .into_iter()
        .map(|((site, player), data)| SiteStatsData { site, player, data })
        .collect();

    Ok(PlayerGameInfo { site_stats_data })
}

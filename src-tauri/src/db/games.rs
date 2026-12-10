//! Reads and single-game writes on the `games` table: the paginated game
//! query, game deletion, PGN-based game editing and player merging.

use std::path::PathBuf;

use duckdb::{params, Connection};

use crate::{error::Error, AppState};

use super::{
    filters::{
        build_game_order_clause, build_game_where_clauses, fetch_count, page_offset,
        where_clauses_sql,
    },
    models::{GameQuery, NormalizedGame, QueryResponse},
    pool::{get_duckdb_pool, DatabaseCacheInvalidation},
    schema::{parse_normalized_game, GAME_SELECT_COLUMNS},
};

#[tauri::command]
#[specta::specta]
pub async fn get_games(
    file: PathBuf,
    query: GameQuery,
    state: tauri::State<'_, AppState>,
) -> Result<QueryResponse<Vec<NormalizedGame>>, Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;
    query_games(&db, &query)
}

fn query_games(
    db: &Connection,
    query: &GameQuery,
) -> Result<QueryResponse<Vec<NormalizedGame>>, Error> {
    let query_options = query.options.clone().unwrap_or_default();
    let where_clauses = build_game_where_clauses(query);
    let where_sql = where_clauses_sql(&where_clauses);

    let order_sql = build_game_order_clause(&query_options);

    let pagination_sql = match (query_options.page, query_options.page_size) {
        (None, None) => String::new(),
        (page, page_size) => {
            let (page_size, offset) = page_offset(page, page_size);
            format!("LIMIT {page_size} OFFSET {offset}")
        }
    };

    let data_sql = format!(
        "SELECT {GAME_SELECT_COLUMNS}
        FROM games
        {where_sql}
        {order_sql}
        {pagination_sql};"
    );

    let games = db
        .prepare(&data_sql)?
        .query_map([], parse_normalized_game)?
        .collect::<Result<Vec<_>, _>>()?;

    let count = fetch_count(
        db,
        &format!("SELECT COUNT(*) FROM games {where_sql};"),
        query_options.skip_count,
    )?;

    Ok(QueryResponse { data: games, count })
}

#[tauri::command]
#[specta::specta]
pub async fn delete_db_game(
    file: PathBuf,
    game_id: i32,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(&state, &file);

    db.execute("DELETE FROM games WHERE id = ?;", params![game_id])?;

    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn write_db_game(
    file: PathBuf,
    game_id: i32,
    pgn: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;

    let _invalidate_caches = DatabaseCacheInvalidation::new(&state, &file);
    update_game(&db, game_id, &pgn)
}

pub(super) fn update_game(db: &Connection, game_id: i32, pgn: &str) -> Result<(), Error> {
    let game = super::parse::parse_single_game(pgn)
        .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidData, msg))?;
    let mut values = game.database_values();
    values.push(game_id.into());
    // A single statement atomically replaces the move tree, annotations and
    // headers, preventing annotation anchors or derived metadata going stale.
    let changed = db.execute(
        "UPDATE games SET event = ?, site = ?, round = ?, fen = ?,
            white = ?, black = ?, white_rating = ?, black_rating = ?,
            white_title = ?, black_title = ?, result = ?, time_control = ?,
            ply_count = ?, utc_timestamp = ?, movedata = ?, annotations = ?
         WHERE id = ?;",
        duckdb::params_from_iter(values),
    )?;
    if changed == 0 {
        return Err(Error::GameNotFound(game_id.to_string()));
    }
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn merge_players(
    file: PathBuf,
    player1_name: String,
    player2_name: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(&state, &file);

    merge_player_games(&db, &player1_name, &player2_name)
}

/// Folds `player1` into `player2` across the games table, unless the two
/// names already met: merging such a pair would leave games whose white and
/// black are the same player. This is the guard the id-based merger carried
/// before the Database v2 rewrite dropped it (4438c818 → 29d410eb).
pub(super) fn merge_player_games(
    db: &Connection,
    player1: &str,
    player2: &str,
) -> Result<(), Error> {
    let met: i64 = db.query_row(
        "SELECT COUNT(*) FROM games
         WHERE (white = ? AND black = ?) OR (white = ? AND black = ?);",
        params![player1, player2, player2, player1],
        |row| row.get(0),
    )?;
    if met > 0 {
        return Err(Error::NotDistinctPlayers);
    }

    db.execute(
        "UPDATE games SET white = ? WHERE white = ?;",
        params![player2, player1],
    )?;
    db.execute(
        "UPDATE games SET black = ? WHERE black = ?;",
        params![player2, player1],
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::{GameSort, QueryOptions, Sides, SortDirection};
    use crate::db::testutil::{game_query, games_fixture};

    fn games_options(
        page: Option<i32>,
        page_size: Option<i32>,
        skip_count: bool,
    ) -> QueryOptions<GameSort> {
        QueryOptions {
            skip_count,
            page,
            page_size,
            sort: GameSort::Id,
            direction: SortDirection::Desc,
        }
    }

    #[test]
    fn query_games_filters_sorts_paginates_and_counts() {
        let db = games_fixture();

        let resp = query_games(&db, &game_query()).unwrap();
        assert_eq!(resp.count, Some(3));
        assert_eq!(resp.data.len(), 3);

        // Player filter (WhiteBlack): games with Carlsen as white.
        let mut query = game_query();
        query.sides = Some(Sides::WhiteBlack);
        query.player1 = Some("Carlsen".into());
        let resp = query_games(&db, &query).unwrap();
        assert_eq!(resp.count, Some(2));
        assert!(resp.data.iter().all(|g| g.white == "Carlsen"));

        // Outcome filter.
        let mut query = game_query();
        query.outcome = Some("1-0".into());
        let resp = query_games(&db, &query).unwrap();
        assert_eq!(resp.count, Some(1));
        assert_eq!(resp.data[0].white, "Carlsen");

        // Date range: only the two later games.
        let mut query = game_query();
        query.start_date = Some("2026.02.01".into());
        let resp = query_games(&db, &query).unwrap();
        assert_eq!(resp.count, Some(2));
        assert!(resp
            .data
            .iter()
            .all(|g| g.date.as_deref().unwrap() >= "2026.02.01"));

        // Sort by white elo ascending.
        let mut query = game_query();
        query.options = Some(QueryOptions {
            sort: GameSort::WhiteElo,
            direction: SortDirection::Asc,
            ..games_options(None, None, false)
        });
        let resp = query_games(&db, &query).unwrap();
        let elos: Vec<i32> = resp.data.iter().map(|g| g.white_elo.unwrap()).collect();
        assert_eq!(elos, vec![2800, 2800, 3100]);

        // Pagination and skip_count.
        let mut query = game_query();
        query.options = Some(games_options(Some(2), Some(2), true));
        let resp = query_games(&db, &query).unwrap();
        assert_eq!(resp.count, None);
        assert_eq!(resp.data.len(), 1);
    }

    #[test]
    fn merge_player_games_folds_names_that_never_met() {
        let db = games_fixture();
        // Kasparov and Nakamura share no game in the fixture.
        merge_player_games(&db, "Kasparov", "Nakamura").unwrap();

        let kasparov_left: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM games WHERE white = 'Kasparov' OR black = 'Kasparov';",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kasparov_left, 0);

        // The fixture's one Kasparov game (black side) moved to Nakamura.
        let nakamura_games: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM games WHERE black = 'Nakamura';",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(nakamura_games, 1);
    }

    #[test]
    fn merge_player_games_refuses_players_who_already_met() {
        let db = games_fixture();
        // The fixture's first game is Carlsen (white) vs Kasparov (black),
        // so both merge directions hit the played-against-each-other guard.
        assert!(matches!(
            merge_player_games(&db, "Carlsen", "Kasparov"),
            Err(Error::NotDistinctPlayers)
        ));
        assert!(matches!(
            merge_player_games(&db, "Kasparov", "Carlsen"),
            Err(Error::NotDistinctPlayers)
        ));

        // Nothing was renamed: Carlsen still appears as white in two games.
        let carlsen_games: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM games WHERE white = 'Carlsen';",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(carlsen_games, 2);
    }
}

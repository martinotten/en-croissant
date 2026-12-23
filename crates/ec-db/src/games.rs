//! Reads and single-game writes on the `games` table: the paginated game
//! query, game deletion, PGN-based game editing and player merging.

use std::path::Path;

use duckdb::{params, Connection};

use crate::error::DbError;

use super::{
    filters::{
        build_game_order_clause, build_game_where_clauses, fetch_count, game_sort_expression,
        page_offset, sort_direction_sql, where_clauses_sql,
    },
    models::{GameQuery, GameSort, NormalizedGame, QueryOptions, QueryResponse},
    pool::{get_duckdb_pool, DatabaseCacheInvalidation, DbInner},
    schema::{parse_normalized_game, GAME_SELECT_COLUMNS},
};

pub(crate) fn get_games(
    inner: &DbInner,
    file: &Path,
    query: &GameQuery,
) -> Result<QueryResponse<Vec<NormalizedGame>>, DbError> {
    let db_pool = get_duckdb_pool(inner, file)?;
    let db = db_pool.get()?;
    query_games(&db, query)
}

fn query_games(
    db: &Connection,
    query: &GameQuery,
) -> Result<QueryResponse<Vec<NormalizedGame>>, DbError> {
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

    if query.position.is_some() && !query_options.skip_count && !pagination_sql.is_empty() {
        return query_position_page(db, &query_options, &where_sql, &pagination_sql);
    }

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

    let count = if pagination_sql.is_empty() && !query_options.skip_count {
        // The full result is already loaded; do not filter a second time.
        Some(games.len() as i32)
    } else {
        fetch_count(
            db,
            &format!("SELECT COUNT(*) FROM games {where_sql};"),
            query_options.skip_count,
        )?
    };

    Ok(QueryResponse { data: games, count })
}

/// Loads one page of a position search together with the total. The position
/// filter replays every game, so it runs once and both results share it.
fn query_position_page(
    db: &Connection,
    query_options: &QueryOptions<GameSort>,
    where_sql: &str,
    pagination_sql: &str,
) -> Result<QueryResponse<Vec<NormalizedGame>>, DbError> {
    let sort = game_sort_expression(&query_options.sort);
    let direction = sort_direction_sql(&query_options.direction);
    // The outer join keeps the total when the page itself is empty.
    let sql = format!(
        "WITH matching AS MATERIALIZED (
            SELECT id, {sort} AS sort_key FROM games {where_sql}
        ), page AS (
            SELECT id, sort_key FROM matching
            ORDER BY sort_key {direction}, id DESC {pagination_sql}
        )
        SELECT {GAME_SELECT_COLUMNS}, total
        FROM games JOIN page USING (id)
        RIGHT JOIN (SELECT COUNT(*) AS total FROM matching) ON TRUE
        ORDER BY sort_key {direction}, id DESC;"
    );
    let mut statement = db.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut data = Vec::new();
    let mut total = 0;
    while let Some(row) = rows.next()? {
        total = row.get("total")?;
        if row.get::<_, Option<i32>>("id")?.is_some() {
            data.push(parse_normalized_game(row)?);
        }
    }
    Ok(QueryResponse {
        data,
        count: Some(total),
    })
}

pub(crate) fn delete_db_game(inner: &DbInner, file: &Path, game_id: i32) -> Result<(), DbError> {
    let db_pool = get_duckdb_pool(inner, file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(inner, file);

    db.execute("DELETE FROM games WHERE id = ?;", params![game_id])?;

    Ok(())
}

pub(crate) fn write_db_game(
    inner: &DbInner,
    file: &Path,
    game_id: i32,
    pgn: &str,
) -> Result<(), DbError> {
    let db_pool = get_duckdb_pool(inner, file)?;
    let db = db_pool.get()?;

    let _invalidate_caches = DatabaseCacheInvalidation::new(inner, file);
    update_game(&db, game_id, pgn)
}

pub(super) fn update_game(db: &Connection, game_id: i32, pgn: &str) -> Result<(), DbError> {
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
        return Err(DbError::GameNotFound(game_id.to_string()));
    }
    Ok(())
}

pub(crate) fn merge_players(
    inner: &DbInner,
    file: &Path,
    player1_name: &str,
    player2_name: &str,
) -> Result<(), DbError> {
    let db_pool = get_duckdb_pool(inner, file)?;
    let db = db_pool.get()?;
    let _invalidate_caches = DatabaseCacheInvalidation::new(inner, file);

    merge_player_games(&db, player1_name, player2_name)
}

/// Folds `player1` into `player2` across the games table, unless the two
/// names already met: merging such a pair would leave games whose white and
/// black are the same player. This is the guard the id-based merger carried
/// before the Database v2 rewrite dropped it (4438c818 → 29d410eb).
pub(super) fn merge_player_games(
    db: &Connection,
    player1: &str,
    player2: &str,
) -> Result<(), DbError> {
    let met: i64 = db.query_row(
        "SELECT COUNT(*) FROM games
         WHERE (white = ? AND black = ?) OR (white = ? AND black = ?);",
        params![player1, player2, player2, player1],
        |row| row.get(0),
    )?;
    if met > 0 {
        return Err(DbError::NotDistinctPlayers);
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
    use crate::models::{PositionQueryJs, Sides, SortDirection};
    use crate::testutil::{game_query, games_fixture};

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

    /// Replaces the AIX functions with a macro that counts its calls, so the
    /// test runs without the extension.
    fn position_fixture() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::schema::INIT_SCHEMA_SQL).unwrap();
        db.execute_batch(
            "CREATE SEQUENCE probes;
             CREATE MACRO matches_fen(m, target, start_fen) AS (nextval('probes') > 0);
             INSERT INTO games (event, movedata, white_rating, black_rating)
             VALUES ('A', from_hex('00'), 2200, 2000),
                    ('A', from_hex('00'), 2000, 2200),
                    ('A', from_hex('00'), NULL, 2000),
                    ('B', from_hex('00'), 2500, 2500);",
        )
        .unwrap();
        db
    }

    fn position_page(page: i32, tournament: Option<&str>) -> GameQuery {
        GameQuery {
            position: Some(PositionQueryJs {
                fen: crate::filters::INITIAL_FEN.into(),
                type_: "exact".into(),
            }),
            tournament: tournament.map(Into::into),
            options: Some(QueryOptions {
                sort: GameSort::AverageElo,
                ..games_options(Some(page), Some(2), false)
            }),
            ..Default::default()
        }
    }

    fn ids(response: &QueryResponse<Vec<NormalizedGame>>) -> Vec<i32> {
        response.data.iter().map(|game| game.id).collect()
    }

    #[test]
    fn position_page_checks_each_game_once() {
        let db = position_fixture();
        let page = query_games(&db, &position_page(1, None)).unwrap();
        assert_eq!(page.count, Some(4));
        assert_eq!(ids(&page), [3, 1]);
        let probes: i64 = db
            .query_row("SELECT currval('probes')", [], |row| row.get(0))
            .unwrap();
        assert_eq!(probes, 4);
    }

    #[test]
    fn position_page_keeps_filters_order_and_total() {
        let db = position_fixture();
        // Equal averages fall back to the newest id, across page borders.
        let first = query_games(&db, &position_page(1, Some("A"))).unwrap();
        assert_eq!((first.count, ids(&first)), (Some(3), vec![1, 0]));
        let second = query_games(&db, &position_page(2, Some("A"))).unwrap();
        assert_eq!((second.count, ids(&second)), (Some(3), vec![2]));

        // An empty page still reports the total.
        let beyond = query_games(&db, &position_page(3, Some("A"))).unwrap();
        assert_eq!((beyond.count, ids(&beyond)), (Some(3), vec![]));
        let none = query_games(&db, &position_page(1, Some("missing"))).unwrap();
        assert_eq!((none.count, ids(&none)), (Some(0), vec![]));
    }

    #[test]
    fn position_page_matches_the_unpaged_and_uncounted_queries() {
        let db = position_fixture();
        let mut query = position_page(1, Some("A"));
        query.options.as_mut().unwrap().skip_count = true;
        let uncounted = query_games(&db, &query).unwrap();
        assert_eq!((uncounted.count, ids(&uncounted)), (None, vec![1, 0]));

        query.options = Some(games_options(None, None, false));
        let unpaged = query_games(&db, &query).unwrap();
        assert_eq!((unpaged.count, ids(&unpaged)), (Some(3), vec![2, 1, 0]));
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
            Err(DbError::NotDistinctPlayers)
        ));
        assert!(matches!(
            merge_player_games(&db, "Kasparov", "Carlsen"),
            Err(DbError::NotDistinctPlayers)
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

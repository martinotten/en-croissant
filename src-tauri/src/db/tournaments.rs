//! Tournament (event) list queries with per-event game counts.

use std::path::PathBuf;

use duckdb::Connection;

use crate::{error::Error, AppState};

use super::{
    filters::{fetch_count, name_search_clauses, order_dir, page_offset, where_clauses_sql},
    models::{Event, QueryResponse, TournamentQuery, TournamentSort},
    pool::get_duckdb_pool,
};

#[tauri::command]
#[specta::specta]
pub async fn get_tournaments(
    file: PathBuf,
    query: TournamentQuery,
    state: tauri::State<'_, AppState>,
) -> Result<QueryResponse<Vec<Event>>, Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let db = db_pool.get()?;
    query_tournaments(&db, &query)
}

fn query_tournaments(
    db: &Connection,
    query: &TournamentQuery,
) -> Result<QueryResponse<Vec<Event>>, Error> {
    let mut where_clauses = vec!["name != 'Unknown'".to_string(), "name != ''".to_string()];

    if let Some(name) = query.name.as_deref() {
        where_clauses.extend(name_search_clauses(name));
    }

    let where_sql = where_clauses_sql(&where_clauses);

    let order_col = match query.options.sort {
        TournamentSort::Name => "name",
        TournamentSort::GamesCount => "games_count",
    };
    let order_sql = format!(
        "ORDER BY {order_col} {}",
        order_dir(&query.options.direction)
    );

    let (page_size, offset) = page_offset(query.options.page, query.options.page_size);

    let data_sql = format!(
        "WITH events AS (
            SELECT event AS name, COUNT(*) AS games_count
            FROM games
            GROUP BY event
        )
        SELECT name, games_count
        FROM events
        {where_sql}
        {order_sql}
        LIMIT {page_size} OFFSET {offset};"
    );

    let events = db
        .prepare(&data_sql)?
        .query_map([], |row| {
            Ok(Event {
                name: row.get("name")?,
                games_count: row.get("games_count")?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let count = fetch_count(
        db,
        &format!(
            "WITH events AS (
                SELECT DISTINCT event AS name FROM games
            )
            SELECT COUNT(*) FROM events {where_sql};"
        ),
        query.options.skip_count,
    )?;

    Ok(QueryResponse {
        data: events,
        count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::{QueryOptions, SortDirection};
    use crate::db::testutil::games_fixture;

    #[test]
    fn query_tournaments_lists_events_with_counts() {
        let db = games_fixture();

        let mut query = TournamentQuery {
            options: QueryOptions {
                skip_count: false,
                page: None,
                page_size: None,
                sort: TournamentSort::GamesCount,
                direction: SortDirection::Desc,
            },
            name: None,
        };
        let resp = query_tournaments(&db, &query).unwrap();
        assert_eq!(resp.count, Some(2));
        assert_eq!(resp.data[0].name.as_deref(), Some("Alpha"));
        assert_eq!(resp.data[0].games_count, 2);

        query.name = Some("alph".into());
        let resp = query_tournaments(&db, &query).unwrap();
        assert_eq!(resp.count, Some(1));
        assert_eq!(resp.data[0].name.as_deref(), Some("Alpha"));

        query.name = None;
        query.options.sort = TournamentSort::Name;
        query.options.direction = SortDirection::Asc;
        let resp = query_tournaments(&db, &query).unwrap();
        let names: Vec<&str> = resp
            .data
            .iter()
            .map(|e| e.name.as_deref().unwrap())
            .collect();
        assert_eq!(names, vec!["Alpha", "Beta"]);
    }
}

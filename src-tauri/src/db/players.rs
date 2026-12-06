//! Player list queries over the cached player catalog.

use std::path::PathBuf;

use duckdb::Connection;

use crate::{error::Error, AppState};

use super::{
    filters::{fetch_count, name_search_clauses, order_dir, page_offset, where_clauses_sql},
    models::{Player, PlayerQuery, PlayerSort, QueryResponse},
    pool::{ensure_player_catalog, get_duckdb_pool, player_catalog_cache},
};

#[tauri::command]
#[specta::specta]
pub async fn get_player(
    _file: PathBuf,
    _id: i32,
    _state: tauri::State<'_, AppState>,
) -> Result<Option<Player>, Error> {
    Ok(None)
}

#[tauri::command]
#[specta::specta]
pub async fn get_players(
    file: PathBuf,
    query: PlayerQuery,
    state: tauri::State<'_, AppState>,
) -> Result<QueryResponse<Vec<Player>>, Error> {
    let db_pool = get_duckdb_pool(&state, &file)?;
    let source = db_pool.get()?;
    let cache = player_catalog_cache(&state, &file);
    let mut catalog = cache
        .lock()
        .map_err(|_| std::io::Error::other("player catalog mutex poisoned"))?;
    let db = ensure_player_catalog(&mut catalog, &source)?;
    query_players(db, &query)
}

fn query_players(
    db: &Connection,
    query: &PlayerQuery,
) -> Result<QueryResponse<Vec<Player>>, Error> {
    let mut where_clauses = vec!["name != 'Unknown'".to_string()];

    if let Some(name) = query.name.as_deref() {
        where_clauses.extend(name_search_clauses(name));
    }

    if let Some(range) = query.range {
        where_clauses.push(format!("elo BETWEEN {} AND {}", range.0, range.1));
    }

    let where_sql = where_clauses_sql(&where_clauses);

    let order_col = match query.options.sort {
        PlayerSort::Name => "name",
        PlayerSort::Elo => "elo",
    };
    let order_sql = format!(
        "ORDER BY {order_col} {}",
        order_dir(&query.options.direction)
    );

    let (page_size, offset) = page_offset(query.options.page, query.options.page_size);

    let data_sql = format!(
        "SELECT name, elo
        FROM ec_player_catalog
        {where_sql}
        {order_sql}
        LIMIT {page_size} OFFSET {offset};"
    );

    let players = db
        .prepare(&data_sql)?
        .query_map([], |row| {
            Ok(Player {
                name: row.get("name")?,
                elo: row.get("elo")?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let count = fetch_count(
        db,
        &format!("SELECT COUNT(*) FROM ec_player_catalog {where_sql};"),
        query.options.skip_count,
    )?;

    Ok(QueryResponse {
        data: players,
        count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::models::{PlayerSort, QueryOptions, SortDirection};
    use crate::db::testutil::catalog_fixture;

    #[test]
    fn query_players_filters_sorts_and_paginates() {
        let source = catalog_fixture();
        let mut catalog = None;
        let db = ensure_player_catalog(&mut catalog, &source).unwrap();

        let base_options = |sort: PlayerSort, direction: SortDirection| QueryOptions {
            skip_count: false,
            page: None,
            page_size: None,
            sort,
            direction,
        };

        let query = PlayerQuery {
            options: base_options(PlayerSort::Elo, SortDirection::Desc),
            name: None,
            range: None,
        };
        let resp = query_players(db, &query).unwrap();
        assert_eq!(resp.count, Some(3));
        let names: Vec<&str> = resp
            .data
            .iter()
            .map(|p| p.name.as_deref().unwrap())
            .collect();
        assert_eq!(names, vec!["Carlsen", "Kasparov", "O'Brien"]);

        let query = PlayerQuery {
            options: base_options(PlayerSort::Elo, SortDirection::Desc),
            name: Some("Carlsen".into()),
            range: Some((2800, 2900)),
        };
        let resp = query_players(db, &query).unwrap();
        assert_eq!(resp.count, Some(1));
        let names: Vec<&str> = resp
            .data
            .iter()
            .map(|p| p.name.as_deref().unwrap())
            .collect();
        assert_eq!(names, vec!["Carlsen"]);

        let query = PlayerQuery {
            options: base_options(PlayerSort::Elo, SortDirection::Desc),
            name: None,
            range: Some((2800, 2900)),
        };
        let resp = query_players(db, &query).unwrap();
        assert_eq!(resp.count, Some(2));
        let names: Vec<&str> = resp
            .data
            .iter()
            .map(|p| p.name.as_deref().unwrap())
            .collect();
        assert_eq!(names, vec!["Carlsen", "Kasparov"]);

        let mut query = PlayerQuery {
            options: base_options(PlayerSort::Name, SortDirection::Asc),
            name: None,
            range: None,
        };
        query.options.page = Some(1);
        query.options.page_size = Some(2);
        let resp = query_players(db, &query).unwrap();
        assert_eq!(resp.count, Some(3));
        assert_eq!(resp.data.len(), 2);
        let names: Vec<&str> = resp
            .data
            .iter()
            .map(|p| p.name.as_deref().unwrap())
            .collect();
        assert_eq!(names, vec!["Carlsen", "Kasparov"]);

        query.options.skip_count = true;
        let resp = query_players(db, &query).unwrap();
        assert_eq!(resp.count, None);
    }
}

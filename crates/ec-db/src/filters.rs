//! SQL fragment builders shared by the game, position and collection reads.
//!
//! These functions turn a [`GameQuery`] into SQL fragments (WHERE clauses,
//! ORDER BY, pagination) without touching a connection, so their output is
//! stable and directly testable. Two builders exist on purpose: the game
//! query filters by `query.position` (exact FEN or Scoutfish JSON), while the
//! position search always anchors on an explicit FEN and adds the
//! `wanted_result` filter.

use duckdb::Connection;
use shakmaty::fen::Fen;

use crate::error::DbError;

use super::models::{GameQuery, GameSort, QueryOptions, Sides, SortDirection};

/// Standard starting position, which a null `fen` column stands for.
#[cfg(test)]
pub(super) const INITIAL_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

pub(super) fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub(super) fn name_search_clauses(query: &str) -> Vec<String> {
    query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|term| !term.is_empty())
        .map(|term| {
            format!(
                r"contains(regexp_replace(lower(name), '[^\p{{L}}\p{{N}}]+', ' ', 'g'), lower({}))",
                sql_literal(term)
            )
        })
        .collect()
}

// --- shared clause helpers -----------------------------------------------------

fn push_outcome_clause(query: &GameQuery, clauses: &mut Vec<String>) {
    if let Some(outcome) = query.outcome.as_deref() {
        clauses.push(format!("result = {}", sql_literal(outcome)));
    }
}

fn push_wanted_result_clause(query: &GameQuery, clauses: &mut Vec<String>) {
    if let Some(wanted_result) = query
        .wanted_result
        .as_deref()
        .and_then(map_wanted_result_filter)
    {
        clauses.push(format!("result = {}", sql_literal(wanted_result)));
    }
}

fn push_date_clauses(query: &GameQuery, clauses: &mut Vec<String>) {
    if let Some(start_date) = query.start_date.as_deref() {
        clauses.push(format!(
            "utc_timestamp >= strptime({}, '%Y.%m.%d')",
            sql_literal(start_date)
        ));
    }
    if let Some(end_date) = query.end_date.as_deref() {
        clauses.push(format!(
            "utc_timestamp < strptime({}, '%Y.%m.%d') + INTERVAL 1 DAY",
            sql_literal(end_date)
        ));
    }
}

fn push_tournament_clause(query: &GameQuery, clauses: &mut Vec<String>) {
    if let Some(tournament) = query.tournament.as_deref() {
        clauses.push(format!("event = {}", sql_literal(tournament)));
    }
}

/// player1 and range1 target `first_col`; player2 and range2 target `second_col`.
fn push_colored_clauses(
    query: &GameQuery,
    first_col: &str,
    second_col: &str,
    clauses: &mut Vec<String>,
) {
    if let Some(player1) = query.player1.as_deref() {
        clauses.push(format!("{first_col} = {}", sql_literal(player1)));
    }
    if let Some(player2) = query.player2.as_deref() {
        clauses.push(format!("{second_col} = {}", sql_literal(player2)));
    }
    if let Some(range1) = query.range1 {
        clauses.push(format!(
            "{first_col}_rating BETWEEN {} AND {}",
            range1.0, range1.1
        ));
    }
    if let Some(range2) = query.range2 {
        clauses.push(format!(
            "{second_col}_rating BETWEEN {} AND {}",
            range2.0, range2.1
        ));
    }
}

/// Rating ranges for `Sides::Any`: one clause matching either color, or a
/// single OR clause when both ranges are set.
fn push_any_range_clauses(query: &GameQuery, clauses: &mut Vec<String>) {
    if let (Some(range1), Some(range2)) = (query.range1, query.range2) {
        clauses.push(format!(
            "((white_rating BETWEEN {} AND {}) OR (black_rating BETWEEN {} AND {}) OR (white_rating BETWEEN {} AND {}) OR (black_rating BETWEEN {} AND {}))",
            range1.0, range1.1, range1.0, range1.1,
            range2.0, range2.1, range2.0, range2.1,
        ));
    } else {
        for range in [query.range1, query.range2].into_iter().flatten() {
            clauses.push(format!(
                "((white_rating BETWEEN {} AND {}) OR (black_rating BETWEEN {} AND {}))",
                range.0, range.1, range.0, range.1,
            ));
        }
    }
}

// --- game query clauses -----------------------------------------------------

pub(super) fn build_game_where_clauses(query: &GameQuery) -> Vec<String> {
    let mut clauses = Vec::new();
    push_outcome_clause(query, &mut clauses);
    push_date_clauses(query, &mut clauses);
    push_tournament_clause(query, &mut clauses);
    push_game_sides_clauses(query, &mut clauses);
    push_position_clause(query, &mut clauses);
    clauses
}

fn push_game_sides_clauses(query: &GameQuery, clauses: &mut Vec<String>) {
    match query.sides.as_ref() {
        Some(Sides::WhiteBlack) => push_colored_clauses(query, "white", "black", clauses),
        Some(Sides::BlackWhite) => push_colored_clauses(query, "black", "white", clauses),
        Some(Sides::Any) => {
            for player in [query.player1.as_deref(), query.player2.as_deref()]
                .into_iter()
                .flatten()
            {
                let lit = sql_literal(player);
                clauses.push(format!("(white = {lit} OR black = {lit})"));
            }
            push_any_range_clauses(query, clauses);
        }
        None => {}
    }
}

fn push_position_clause(query: &GameQuery, clauses: &mut Vec<String>) {
    if let Some(position) = query.position.as_ref() {
        if position.type_ == "exact"
            && position.fen.split_whitespace().count() >= 2
            && Fen::from_ascii(position.fen.as_bytes()).is_ok()
        {
            clauses.push(format!(
                "matches_fen(movedata, {}, fen)",
                sql_literal(&position.fen)
            ));
        } else if position.type_ == "scoutfish" {
            // position.fen contains the scoutfish JSON query string
            clauses.push(format!(
                "scoutfish_query(movedata, {}, fen)",
                sql_literal(&position.fen)
            ));
        }
    }
}

// --- position search clauses ---------------------------------------------------

pub(super) fn build_position_where_clauses(
    query: &GameQuery,
    full_fen: Option<&str>,
) -> Vec<String> {
    let mut clauses = Vec::new();
    push_outcome_clause(query, &mut clauses);
    push_wanted_result_clause(query, &mut clauses);
    push_date_clauses(query, &mut clauses);
    push_tournament_clause(query, &mut clauses);
    push_position_search_sides_clauses(query, &mut clauses);
    push_full_fen_clause(full_fen, &mut clauses);
    clauses
}

/// Position search treats a missing `sides` as WhiteBlack and pairs two Any
/// players into one AND clause, because the query anchors on one position.
fn push_position_search_sides_clauses(query: &GameQuery, clauses: &mut Vec<String>) {
    match query.sides.as_ref() {
        Some(Sides::WhiteBlack) => push_colored_clauses(query, "white", "black", clauses),
        Some(Sides::BlackWhite) => push_colored_clauses(query, "black", "white", clauses),
        Some(Sides::Any) => {
            let player1 = query.player1.as_deref();
            let player2 = query.player2.as_deref();

            match (player1, player2) {
                (Some(player1), Some(player2)) => {
                    let p1 = sql_literal(player1);
                    let p2 = sql_literal(player2);
                    clauses.push(format!(
                        "((white = {p1} AND black = {p2}) OR (white = {p2} AND black = {p1}))"
                    ));
                }
                (Some(player1), None) => {
                    let p1 = sql_literal(player1);
                    clauses.push(format!("(white = {p1} OR black = {p1})"));
                }
                (None, Some(player2)) => {
                    let p2 = sql_literal(player2);
                    clauses.push(format!("(white = {p2} OR black = {p2})"));
                }
                (None, None) => {}
            }

            push_any_range_clauses(query, clauses);
        }
        None => push_colored_clauses(query, "white", "black", clauses),
    }
}

fn push_full_fen_clause(full_fen: Option<&str>, clauses: &mut Vec<String>) {
    if let Some(full_fen) = full_fen.filter(|fen| {
        fen.split_whitespace().count() >= 2 && Fen::from_ascii(fen.as_bytes()).is_ok()
    }) {
        // AIX treats a NULL start as the standard position. Supplying that FEN
        // explicitly would make it set up a custom position for every game.
        clauses.push(format!(
            "matches_fen(movedata, {}, fen)",
            sql_literal(full_fen)
        ));
    }
}

fn map_wanted_result_filter(value: &str) -> Option<&'static str> {
    match value {
        "whitewon" => Some("1-0"),
        "blackwon" => Some("0-1"),
        "draw" => Some("1/2-1/2"),
        _ => None,
    }
}

// --- shared read helpers --------------------------------------------------------

pub(super) fn order_dir(direction: &SortDirection) -> &'static str {
    match direction {
        SortDirection::Asc => "ASC",
        SortDirection::Desc => "DESC",
    }
}

pub(super) fn page_offset(page: Option<i32>, page_size: Option<i32>) -> (i64, i64) {
    let size = page_size.unwrap_or(25) as i64;
    let offset = page.map(|p| ((p - 1) as i64) * size).unwrap_or(0);
    (size, offset)
}

pub(super) fn where_clauses_sql(clauses: &[String]) -> String {
    if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    }
}

pub(super) fn fetch_count(
    db: &Connection,
    count_sql: &str,
    skip_count: bool,
) -> Result<Option<i32>, DbError> {
    if skip_count {
        return Ok(None);
    }
    Ok(Some(
        db.query_row(count_sql, [], |row| row.get::<_, i32>(0))?,
    ))
}

pub(super) fn build_game_order_clause(query_options: &QueryOptions<GameSort>) -> String {
    let sort = game_sort_expression(&query_options.sort);
    let direction = sort_direction_sql(&query_options.direction);
    let tie_break = match query_options.sort {
        GameSort::AverageElo => ", id DESC",
        _ => "",
    };
    format!("ORDER BY {sort} {direction}{tie_break}")
}

pub(super) fn game_sort_expression(sort: &GameSort) -> &'static str {
    match sort {
        GameSort::Id => "id",
        GameSort::Date => "utc_timestamp",
        GameSort::WhiteElo => "white_rating",
        GameSort::BlackElo => "black_rating",
        GameSort::AverageElo => {
            "(COALESCE(white_rating::INTEGER, 0) + COALESCE(black_rating::INTEGER, 0)) / 2.0"
        }
        GameSort::PlyCount => "ply_count",
    }
}

pub(super) fn sort_direction_sql(direction: &SortDirection) -> &'static str {
    match direction {
        SortDirection::Asc => "ASC",
        SortDirection::Desc => "DESC",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PositionQueryJs;
    use crate::testutil::game_query;

    #[test]
    fn sql_literal_escapes_single_quotes() {
        assert_eq!(sql_literal("O'Brien"), "'O''Brien'");
        assert_eq!(sql_literal("no quotes"), "'no quotes'");
        assert_eq!(sql_literal(""), "''");
    }

    #[test]
    fn name_search_ignores_word_order_and_punctuation() {
        let db = Connection::open_in_memory().unwrap();
        for (name, query, expected) in [
            ("Carlsen, Magnus", "Magnus Carlsen", true),
            ("Carlsen,Magnus", "  MAGNUS, carlsen. ", true),
            ("Carlsen, M.", "M Carlsen", true),
            ("Carlsen, Magnus", "Magn Carl", true),
            ("Tata Steel-Masters (2024)", "2024 masters tata", true),
            ("Tata Steel-Masters (2024)", "tata/steel", true),
            ("Duda, Jan-Krzysztof", "Krzysztof Jan Duda", true),
            ("O'Brien, Seán", "Seán O'Brien", true),
            ("Carlsen, Magnus", "Magnus Kasparov", false),
            ("Carlsen, M.", "Magnus Carlsen", false),
            ("Tata Steel Masters 2023", "tata 2024", false),
            ("Tata Steel Masters 2024", "tata%masters", true),
            ("Tata Steel Masters 2024", "tata_unknown", false),
        ] {
            let clauses = name_search_clauses(query).join(" AND ");
            let sql = format!(
                "SELECT {clauses} FROM (SELECT {} AS name)",
                sql_literal(name)
            );
            let matches: bool = db.query_row(&sql, [], |row| row.get(0)).unwrap();
            assert_eq!(matches, expected, "query {query:?} against {name:?}");
        }
        assert!(name_search_clauses(" ,.- ").is_empty());
    }

    #[test]
    fn wanted_result_filter_maps_known_values() {
        assert_eq!(map_wanted_result_filter("whitewon"), Some("1-0"));
        assert_eq!(map_wanted_result_filter("blackwon"), Some("0-1"));
        assert_eq!(map_wanted_result_filter("draw"), Some("1/2-1/2"));
        assert_eq!(map_wanted_result_filter("anything-else"), None);
    }

    // --- build_game_where_clauses -------------------------------------------

    #[test]
    fn where_clauses_empty_query_produces_no_clauses() {
        assert!(build_game_where_clauses(&game_query()).is_empty());
    }

    #[test]
    fn where_clauses_cover_outcome_dates_and_tournament() {
        let mut query = game_query();
        query.outcome = Some("1-0".into());
        query.start_date = Some("2026.01.01".into());
        query.end_date = Some("2026.12.31".into());
        query.tournament = Some("Alpha".into());
        assert_eq!(
            build_game_where_clauses(&query),
            vec![
                "result = '1-0'",
                "utc_timestamp >= strptime('2026.01.01', '%Y.%m.%d')",
                "utc_timestamp < strptime('2026.12.31', '%Y.%m.%d') + INTERVAL 1 DAY",
                "event = 'Alpha'",
            ]
        );
    }

    #[test]
    fn where_clauses_map_sides_correctly() {
        let mut query = game_query();
        query.sides = Some(Sides::WhiteBlack);
        query.player1 = Some("Alice".into());
        query.player2 = Some("Bob".into());
        query.range1 = Some((2000, 2500));
        query.range2 = Some((1800, 2300));
        assert_eq!(
            build_game_where_clauses(&query),
            vec![
                "white = 'Alice'",
                "black = 'Bob'",
                "white_rating BETWEEN 2000 AND 2500",
                "black_rating BETWEEN 1800 AND 2300",
            ]
        );

        let mut query = game_query();
        query.sides = Some(Sides::BlackWhite);
        query.player1 = Some("Alice".into());
        query.player2 = Some("Bob".into());
        query.range1 = Some((2000, 2500));
        query.range2 = Some((1800, 2300));
        assert_eq!(
            build_game_where_clauses(&query),
            vec![
                "black = 'Alice'",
                "white = 'Bob'",
                "black_rating BETWEEN 2000 AND 2500",
                "white_rating BETWEEN 1800 AND 2300",
            ]
        );
    }

    #[test]
    fn where_clauses_handle_any_sides_player_and_range_variants() {
        let mut query = game_query();
        query.sides = Some(Sides::Any);
        query.player1 = Some("Alice".into());
        query.player2 = Some("Bob".into());
        query.range1 = Some((2000, 2500));
        query.range2 = Some((1800, 2300));
        assert_eq!(
            build_game_where_clauses(&query),
            vec![
                "(white = 'Alice' OR black = 'Alice')",
                "(white = 'Bob' OR black = 'Bob')",
                "((white_rating BETWEEN 2000 AND 2500) OR (black_rating BETWEEN 2000 AND 2500) OR (white_rating BETWEEN 1800 AND 2300) OR (black_rating BETWEEN 1800 AND 2300))",
            ]
        );

        let mut query = game_query();
        query.sides = Some(Sides::Any);
        query.range1 = Some((2000, 2500));
        assert_eq!(
            build_game_where_clauses(&query),
            vec!["((white_rating BETWEEN 2000 AND 2500) OR (black_rating BETWEEN 2000 AND 2500))"]
        );

        let mut query = game_query();
        query.sides = Some(Sides::Any);
        query.range2 = Some((1800, 2300));
        assert_eq!(
            build_game_where_clauses(&query),
            vec!["((white_rating BETWEEN 1800 AND 2300) OR (black_rating BETWEEN 1800 AND 2300))"]
        );
    }

    #[test]
    fn where_clauses_position_type_and_fen_validation() {
        let valid_fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

        let mut query = game_query();
        query.position = Some(PositionQueryJs {
            fen: valid_fen.into(),
            type_: "exact".into(),
        });
        assert_eq!(
            build_game_where_clauses(&query),
            vec![format!("matches_fen(movedata, '{valid_fen}', fen)")]
        );

        // Fewer than two whitespace-separated fields: ignored.
        let mut query = game_query();
        query.position = Some(PositionQueryJs {
            fen: "not-a-fen".into(),
            type_: "exact".into(),
        });
        assert!(build_game_where_clauses(&query).is_empty());

        // Two fields but invalid FEN: ignored.
        let mut query = game_query();
        query.position = Some(PositionQueryJs {
            fen: "abc def".into(),
            type_: "exact".into(),
        });
        assert!(build_game_where_clauses(&query).is_empty());

        // Unknown position type: ignored.
        let mut query = game_query();
        query.position = Some(PositionQueryJs {
            fen: valid_fen.into(),
            type_: "unknown".into(),
        });
        assert!(build_game_where_clauses(&query).is_empty());

        let mut query = game_query();
        query.position = Some(PositionQueryJs {
            fen: "{\"moves\":[]}".into(),
            type_: "scoutfish".into(),
        });
        assert_eq!(
            build_game_where_clauses(&query),
            vec!["scoutfish_query(movedata, '{\"moves\":[]}', fen)"]
        );
    }

    // --- build_position_where_clauses ------------------------------------------

    #[test]
    fn position_clauses_empty_query_yields_nothing() {
        assert!(build_position_where_clauses(&GameQuery::default(), None).is_empty());
    }

    #[test]
    fn position_clauses_cover_outcome_wanted_result_dates_and_tournament() {
        let query = GameQuery {
            outcome: Some("1-0".to_string()),
            wanted_result: Some("whitewon".to_string()),
            start_date: Some("2024.01.01".to_string()),
            end_date: Some("2024.12.31".to_string()),
            tournament: Some("Tata Steel".to_string()),
            ..Default::default()
        };
        let clauses = build_position_where_clauses(&query, None);
        assert!(clauses.contains(&"result = '1-0'".to_string()));
        assert!(clauses.contains(&"result = '1-0'".to_string()));
        assert!(clauses
            .iter()
            .any(|c| c.contains("utc_timestamp >= strptime('2024.01.01'")));
        assert!(clauses
            .iter()
            .any(|c| c.contains("utc_timestamp < strptime('2024.12.31'")));
        assert!(clauses.contains(&"event = 'Tata Steel'".to_string()));
    }

    #[test]
    fn position_clauses_white_black_sides_use_white_and_black_columns() {
        let query = GameQuery {
            sides: Some(Sides::WhiteBlack),
            player1: Some("Alice".to_string()),
            player2: Some("Bob".to_string()),
            range1: Some((2000, 2500)),
            range2: Some((1500, 2200)),
            ..Default::default()
        };
        let clauses = build_position_where_clauses(&query, None);
        assert!(clauses.contains(&"white = 'Alice'".to_string()));
        assert!(clauses.contains(&"black = 'Bob'".to_string()));
        assert!(clauses.contains(&"white_rating BETWEEN 2000 AND 2500".to_string()));
        assert!(clauses.contains(&"black_rating BETWEEN 1500 AND 2200".to_string()));
    }

    #[test]
    fn position_clauses_black_white_sides_swap_columns() {
        let query = GameQuery {
            sides: Some(Sides::BlackWhite),
            player1: Some("Alice".to_string()),
            player2: Some("Bob".to_string()),
            range1: Some((2000, 2500)),
            range2: Some((1500, 2200)),
            ..Default::default()
        };
        let clauses = build_position_where_clauses(&query, None);
        assert!(clauses.contains(&"black = 'Alice'".to_string()));
        assert!(clauses.contains(&"white = 'Bob'".to_string()));
        assert!(clauses.contains(&"black_rating BETWEEN 2000 AND 2500".to_string()));
        assert!(clauses.contains(&"white_rating BETWEEN 1500 AND 2200".to_string()));
    }

    #[test]
    fn position_clauses_any_sides_match_either_color() {
        let query = GameQuery {
            sides: Some(Sides::Any),
            player1: Some("Alice".to_string()),
            player2: Some("Bob".to_string()),
            ..Default::default()
        };
        let clauses = build_position_where_clauses(&query, None);
        assert_eq!(
            clauses,
            vec![
                "((white = 'Alice' AND black = 'Bob') OR (white = 'Bob' AND black = 'Alice'))"
                    .to_string()
            ]
        );

        let only_first = GameQuery {
            sides: Some(Sides::Any),
            player1: Some("Alice".to_string()),
            ..Default::default()
        };
        assert_eq!(
            build_position_where_clauses(&only_first, None),
            vec!["(white = 'Alice' OR black = 'Alice')".to_string()]
        );

        let only_second = GameQuery {
            sides: Some(Sides::Any),
            player2: Some("Bob".to_string()),
            ..Default::default()
        };
        assert_eq!(
            build_position_where_clauses(&only_second, None),
            vec!["(white = 'Bob' OR black = 'Bob')".to_string()]
        );

        let neither = GameQuery {
            sides: Some(Sides::Any),
            ..Default::default()
        };
        assert!(build_position_where_clauses(&neither, None).is_empty());
    }

    #[test]
    fn position_clauses_any_sides_ranges_match_either_color() {
        let query = GameQuery {
            sides: Some(Sides::Any),
            range1: Some((2000, 2500)),
            range2: Some((1500, 2200)),
            ..Default::default()
        };
        let clauses = build_position_where_clauses(&query, None);
        assert_eq!(
            clauses,
            vec![
                "((white_rating BETWEEN 2000 AND 2500) OR (black_rating BETWEEN 2000 AND 2500) OR (white_rating BETWEEN 1500 AND 2200) OR (black_rating BETWEEN 1500 AND 2200))".to_string()
            ]
        );

        let only_first = GameQuery {
            sides: Some(Sides::Any),
            range1: Some((2000, 2500)),
            ..Default::default()
        };
        assert_eq!(
            build_position_where_clauses(&only_first, None),
            vec![
                "((white_rating BETWEEN 2000 AND 2500) OR (black_rating BETWEEN 2000 AND 2500))"
                    .to_string()
            ]
        );

        let only_second = GameQuery {
            sides: Some(Sides::Any),
            range2: Some((1500, 2200)),
            ..Default::default()
        };
        assert_eq!(
            build_position_where_clauses(&only_second, None),
            vec![
                "((white_rating BETWEEN 1500 AND 2200) OR (black_rating BETWEEN 1500 AND 2200))"
                    .to_string()
            ]
        );
    }

    #[test]
    fn position_clauses_without_sides_use_white_and_black_columns() {
        let query = GameQuery {
            player1: Some("Alice".to_string()),
            player2: Some("Bob".to_string()),
            range1: Some((2000, 2500)),
            range2: Some((1500, 2200)),
            ..Default::default()
        };
        let clauses = build_position_where_clauses(&query, None);
        assert_eq!(
            clauses,
            vec![
                "white = 'Alice'".to_string(),
                "black = 'Bob'".to_string(),
                "white_rating BETWEEN 2000 AND 2500".to_string(),
                "black_rating BETWEEN 1500 AND 2200".to_string(),
            ]
        );
    }

    #[test]
    fn position_clauses_add_matches_fen_for_valid_full_fen() {
        let clauses = build_position_where_clauses(&GameQuery::default(), Some(INITIAL_FEN));
        assert_eq!(
            clauses,
            vec![format!("matches_fen(movedata, '{INITIAL_FEN}', fen)")]
        );

        assert!(build_position_where_clauses(&GameQuery::default(), Some("garbage")).is_empty());
        assert!(build_position_where_clauses(&GameQuery::default(), Some("too few")).is_empty());
    }

    // --- snapshots -------------------------------------------------------------
    //
    // These pin the exact clause order and wording of both builders when many
    // filters combine; the SQL strings feed generated queries directly, so any
    // refactor must keep them byte-identical.

    const SNAPSHOT_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

    #[test]
    fn game_clauses_snapshot_full_filter_set() {
        let mut query = game_query();
        query.outcome = Some("1-0".into());
        query.start_date = Some("2026.01.01".into());
        query.end_date = Some("2026.12.31".into());
        query.tournament = Some("Alpha".into());
        query.sides = Some(Sides::Any);
        query.player1 = Some("Alice".into());
        query.range1 = Some((2000, 2500));
        query.range2 = Some((1800, 2300));
        query.position = Some(PositionQueryJs {
            fen: SNAPSHOT_FEN.into(),
            type_: "exact".into(),
        });
        let position_clause = format!("matches_fen(movedata, '{SNAPSHOT_FEN}', fen)");
        assert_eq!(
            build_game_where_clauses(&query),
            vec![
                "result = '1-0'",
                "utc_timestamp >= strptime('2026.01.01', '%Y.%m.%d')",
                "utc_timestamp < strptime('2026.12.31', '%Y.%m.%d') + INTERVAL 1 DAY",
                "event = 'Alpha'",
                "(white = 'Alice' OR black = 'Alice')",
                "((white_rating BETWEEN 2000 AND 2500) OR (black_rating BETWEEN 2000 AND 2500) OR (white_rating BETWEEN 1800 AND 2300) OR (black_rating BETWEEN 1800 AND 2300))",
                position_clause.as_str(),
            ]
        );
    }

    #[test]
    fn position_clauses_snapshot_full_filter_set() {
        let query = GameQuery {
            outcome: Some("1-0".into()),
            wanted_result: Some("draw".into()),
            start_date: Some("2024.01.01".into()),
            end_date: Some("2024.12.31".into()),
            tournament: Some("Tata Steel".into()),
            sides: Some(Sides::Any),
            player1: Some("Alice".into()),
            player2: Some("Bob".into()),
            range1: Some((2000, 2500)),
            ..Default::default()
        };
        let fen_clause = format!("matches_fen(movedata, '{INITIAL_FEN}', fen)");
        assert_eq!(
            build_position_where_clauses(&query, Some(INITIAL_FEN)),
            vec![
                "result = '1-0'",
                "result = '1/2-1/2'",
                "utc_timestamp >= strptime('2024.01.01', '%Y.%m.%d')",
                "utc_timestamp < strptime('2024.12.31', '%Y.%m.%d') + INTERVAL 1 DAY",
                "event = 'Tata Steel'",
                "((white = 'Alice' AND black = 'Bob') OR (white = 'Bob' AND black = 'Alice'))",
                "((white_rating BETWEEN 2000 AND 2500) OR (black_rating BETWEEN 2000 AND 2500))",
                fen_clause.as_str(),
            ]
        );
    }
}

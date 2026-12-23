use shakmaty::{
    fen::{Epd, Fen},
    san::SanPlus,
    uci::UciMove,
    CastlingMode, Chess, EnPassantMode,
};
use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    sync::{Mutex, MutexGuard},
};

use duckdb::Connection;

use crate::cancel::CancelToken;
use crate::error::DbError;
use crate::models::*;

use super::filters::{build_position_where_clauses, sql_literal, where_clauses_sql};
use super::pool::{get_duckdb_pool, position_cache, DbInner};

const POSITION_CACHE_CAPACITY: usize = 4096;

/// Position statistics of one database.
///
/// Searches run one at a time: `searching` is held for the whole query, so a
/// superseded search that is still waiting can be cancelled before it costs
/// anything. `stats` is only held for a lookup or an insert, so known
/// positions are answered while another position is being searched.
#[derive(Default)]
pub(crate) struct PositionCache {
    searching: Mutex<()>,
    stats: Mutex<StatsCache>,
}

impl PositionCache {
    fn get(&self, key: &str) -> Result<Option<Vec<PositionStats>>, DbError> {
        Ok(lock(&self.stats)?.entries.get(key).cloned())
    }

    /// Computes `stats` on a cache miss and records it.
    ///
    /// Key granularity (R-15): the key is the position's EPD plus the literal
    /// `where_sql`, which is finer than everything the computed stats depend
    /// on except the FEN's halfmove/fullmove clocks — the query embeds the
    /// full FEN in `next_move_at_fen`, which ignores the clock fields. Two
    /// queries differing only in clocks therefore share one entry, harmless
    /// today; if `next_move_at_fen` ever became clock-sensitive, the cache
    /// would silently return wrong stats.
    fn get_or_compute(
        &self,
        key: String,
        cancel: &CancelToken,
        compute: impl FnOnce() -> Result<Vec<PositionStats>, DbError>,
    ) -> Result<Vec<PositionStats>, DbError> {
        if let Some(stats) = self.get(&key)? {
            return Ok(stats);
        }
        let _searching = lock(&self.searching)?;
        cancel.check()?;
        // The search we waited for may have been for this very position.
        if let Some(stats) = self.get(&key)? {
            return Ok(stats);
        }
        let stats = compute()?;
        lock(&self.stats)?.insert(key, stats.clone());
        Ok(stats)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, DbError> {
    Ok(mutex
        .lock()
        .map_err(|_| std::io::Error::other("position cache mutex poisoned"))?)
}

/// Invariant (R-15): `entries` and `order` must be mutated together — every
/// write funnels through `insert` so the two structures stay in sync.
#[derive(Default)]
struct StatsCache {
    entries: HashMap<String, Vec<PositionStats>>,
    order: VecDeque<String>,
}

impl StatsCache {
    fn insert(&mut self, key: String, stats: Vec<PositionStats>) {
        if self.entries.insert(key.clone(), stats).is_some() {
            return;
        }
        self.order.push_back(key);
        if self.entries.len() > POSITION_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
    }
}

fn position_cache_key(position: &Chess, where_sql: &str) -> String {
    format!(
        "{}|{}",
        Epd::from_position(position, EnPassantMode::Legal),
        where_sql
    )
}

fn reference_position(fen: &str) -> Result<Chess, DbError> {
    let setup = Fen::from_ascii(fen.as_bytes())?.into_setup();
    let castling_mode = CastlingMode::detect(&setup);
    Ok(setup.position(castling_mode)?)
}

fn uci_to_san(uci_move: &str, position: &Chess) -> String {
    if uci_move == "*" {
        return uci_move.to_string();
    }

    let Ok(uci) = UciMove::from_ascii(uci_move.as_bytes()) else {
        return uci_move.to_string();
    };

    let Ok(chess_move) = uci.to_move(position) else {
        return uci_move.to_string();
    };

    SanPlus::from_move(position.clone(), chess_move).to_string()
}

pub(crate) fn search_position_inner(
    inner: &DbInner,
    file: &Path,
    query: &GameQuery,
    cancel: &CancelToken,
) -> Result<(Vec<PositionStats>, Vec<NormalizedGame>), DbError> {
    cancel.check()?;
    let Some(position_query) = query.position.clone() else {
        return Ok((vec![], vec![]));
    };

    if position_query.type_ != "exact" {
        return Ok((vec![], vec![]));
    }

    let reference_position = reference_position(&position_query.fen)?;

    let db_pool = get_duckdb_pool(inner, file)?;
    // Bounded staleness (R-13, by design): the cache `Arc` is cloned here.
    // A `DatabaseCacheInvalidation` that runs while this search is in flight
    // removes the map entry but cannot cancel this clone, so this one search
    // may compute and store into a cache that is already detached. The next
    // lookup creates a fresh cache, so staleness never outlives the in-flight
    // call.
    let cache = position_cache(inner, file);

    let where_sql = where_clauses_sql(&build_position_where_clauses(query, None));

    let matching_positions = format!(
        "SELECT result, next_move_at_fen(movedata, {}, fen) AS next_move FROM games {where_sql}",
        sql_literal(&position_query.fen),
    );

    let key = position_cache_key(&reference_position, &where_sql);
    let openings = cache.get_or_compute(key, cancel, || {
        let db = db_pool.get()?;
        let openings = query_position_stats(&db, &matching_positions)?
            .into_iter()
            .map(|mut stat| {
                stat.move_ = uci_to_san(&stat.move_, &reference_position);
                stat
            })
            .collect();
        cancel.check()?;
        Ok(openings)
    })?;

    Ok((openings, vec![]))
}

fn query_position_stats(
    db: &Connection,
    matching_positions: &str,
) -> Result<Vec<PositionStats>, DbError> {
    // Materializing this narrow projection lets DuckDB drop NULL moves without
    // evaluating next_move_at_fen a second time for every matching game.
    let sql = format!(
        "WITH matching_positions AS MATERIALIZED ({matching_positions})
        SELECT next_move,
            COUNT(*) AS total_games,
            SUM(CASE WHEN result = '1-0' THEN 1 ELSE 0 END) AS white_wins,
            SUM(CASE WHEN result = '0-1' THEN 1 ELSE 0 END) AS black_wins,
            SUM(CASE WHEN result = '1/2-1/2' THEN 1 ELSE 0 END) AS draws
        FROM matching_positions
        WHERE next_move IS NOT NULL
        GROUP BY next_move
        ORDER BY total_games DESC;"
    );
    let openings = db
        .prepare(&sql)?
        .query_map([], |row| {
            Ok(PositionStats {
                move_: row.get("next_move")?,
                total: row.get("total_games")?,
                white: row.get("white_wins")?,
                draw: row.get("draws")?,
                black: row.get("black_wins")?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(openings)
}

pub(crate) fn is_position_in_db_inner(
    inner: &DbInner,
    file: &Path,
    query: &GameQuery,
) -> Result<bool, DbError> {
    let Some(position_query) = query.position.clone() else {
        return Ok(false);
    };

    if position_query.type_ != "exact" {
        return Ok(false);
    }

    let position = reference_position(&position_query.fen)?;
    let db_pool = get_duckdb_pool(inner, file)?;

    // A finished position search already knows the answer.
    let filters = where_clauses_sql(&build_position_where_clauses(query, None));
    let key = position_cache_key(&position, &filters);
    if let Some(stats) = position_cache(inner, file).get(&key)? {
        return Ok(!stats.is_empty());
    }

    let db = db_pool.get()?;
    let where_sql = where_clauses_sql(&build_position_where_clauses(
        query,
        Some(&position_query.fen),
    ));

    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM games {where_clause} LIMIT 1);",
        where_clause = where_sql,
    );

    let exists = db.query_row(&sql, [], |row| row.get::<_, bool>(0))?;
    Ok(exists)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filters::INITIAL_FEN;
    use crate::models::PositionQueryJs;
    use shakmaty::FromSetup;

    fn initial_fen() -> String {
        INITIAL_FEN.to_string()
    }

    fn stats(move_: &str, total: i32, white: i32, draw: i32, black: i32) -> PositionStats {
        PositionStats {
            move_: move_.to_string(),
            total,
            white,
            draw,
            black,
        }
    }

    fn query_with_position(fen: &str, type_: &str) -> GameQuery {
        GameQuery {
            position: Some(PositionQueryJs {
                fen: fen.to_string(),
                type_: type_.to_string(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn uci_to_san_passes_through_star_and_unparsable_input() {
        assert_eq!(uci_to_san("*", &Chess::default()), "*");
        assert_eq!(uci_to_san("not-a-move", &Chess::default()), "not-a-move");
    }

    #[test]
    fn uci_to_san_converts_legal_moves() {
        let position = Chess::default();
        assert_eq!(uci_to_san("e2e4", &position), "e4");
        assert_eq!(uci_to_san("g1f3", &position), "Nf3");

        let after_e4 = Chess::from_setup(
            Fen::from_ascii(
                "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq e3 0 1".as_bytes(),
            )
            .unwrap()
            .into_setup(),
            CastlingMode::Chess960,
        )
        .unwrap();
        assert_eq!(uci_to_san("e7e5", &after_e4), "e5");
    }

    #[test]
    fn uci_to_san_passes_through_unplayable_moves() {
        // e2e5 is not a legal chess move from the initial position.
        assert_eq!(uci_to_san("e2e5", &Chess::default()), "e2e5");
    }

    #[test]
    fn position_cache_key_depends_on_position_and_where_sql() {
        let position = Chess::default();
        let a = position_cache_key(&position, "WHERE result = '1-0'");
        let b = position_cache_key(&position, "WHERE result = '0-1'");
        assert_ne!(a, b);
        assert_eq!(a, position_cache_key(&position, "WHERE result = '1-0'"));
    }

    #[test]
    fn position_cache_reuses_computed_stats() {
        let cache = PositionCache::default();
        let cancel = CancelToken::new();
        let computed = cache
            .get_or_compute("key".to_string(), &cancel, || {
                Ok(vec![stats("e4", 1, 1, 0, 0)])
            })
            .unwrap();
        assert_eq!(computed, vec![stats("e4", 1, 1, 0, 0)]);

        let cached = cache
            .get_or_compute("key".to_string(), &cancel, || panic!("computed twice"))
            .unwrap();
        assert_eq!(cached, computed);
    }

    #[test]
    fn position_cache_retries_after_a_failed_search() {
        let cache = PositionCache::default();
        let cancel = CancelToken::new();
        assert!(cache
            .get_or_compute("key".to_string(), &cancel, || Err(DbError::Cancelled))
            .is_err());
        assert_eq!(cache.get("key").unwrap(), None);
        cache
            .get_or_compute("key".to_string(), &cancel, || Ok(vec![]))
            .unwrap();
        assert_eq!(cache.get("key").unwrap(), Some(vec![]));
    }

    #[test]
    fn position_cache_evicts_oldest_entry_at_capacity() {
        let mut cache = StatsCache::default();
        for i in 0..POSITION_CACHE_CAPACITY {
            cache.insert(format!("key-{i}"), vec![]);
        }
        assert_eq!(cache.entries.len(), POSITION_CACHE_CAPACITY);
        assert!(cache.entries.contains_key("key-0"));

        cache.insert("new-key".to_string(), vec![]);
        assert_eq!(cache.entries.len(), POSITION_CACHE_CAPACITY);
        assert_eq!(cache.order.len(), POSITION_CACHE_CAPACITY);
        assert!(!cache.entries.contains_key("key-0"));
        assert!(cache.entries.contains_key("new-key"));
    }

    #[test]
    fn known_positions_are_answered_during_another_search() {
        let cache = PositionCache::default();
        let cancel = CancelToken::new();
        lock(&cache.stats)
            .unwrap()
            .insert("known".to_string(), vec![stats("e4", 1, 1, 0, 0)]);
        cache
            .get_or_compute("slow".to_string(), &cancel, || {
                let known = cache
                    .get_or_compute("known".to_string(), &cancel, || panic!("not cached"))
                    .unwrap();
                assert_eq!(known.len(), 1);
                Ok(vec![])
            })
            .unwrap();
    }

    #[test]
    fn cancelled_search_never_starts_after_waiting() {
        let cache = PositionCache::default();
        let cancel = CancelToken::new();
        std::thread::scope(|scope| {
            let searching = lock(&cache.searching).unwrap();
            let waiting = scope.spawn(|| {
                cache.get_or_compute("key".to_string(), &cancel, || panic!("must not run"))
            });
            cancel.cancel();
            drop(searching);
            assert!(matches!(waiting.join().unwrap(), Err(DbError::Cancelled)));
        });
    }

    #[test]
    fn query_position_stats_aggregates_matches() {
        let db = Connection::open_in_memory().unwrap();
        let matching = "SELECT result, next_move FROM (
                SELECT '1-0' AS result, 'e2e4' AS next_move
                UNION ALL
                SELECT '1/2-1/2', 'e2e4'
                UNION ALL
                SELECT '0-1', 'd2d4'
                UNION ALL
                SELECT '1-0', NULL) t";
        let stats = query_position_stats(&db, matching).unwrap();
        assert_eq!(stats.len(), 2);
        let e4 = stats.iter().find(|s| s.move_ == "e2e4").unwrap();
        assert_eq!(e4.total, 2);
        assert_eq!(e4.white, 1);
        assert_eq!(e4.draw, 1);
        assert_eq!(e4.black, 0);
        let d4 = stats.iter().find(|s| s.move_ == "d2d4").unwrap();
        assert_eq!(d4.total, 1);
        assert_eq!(d4.black, 1);
    }

    #[test]
    fn search_position_inner_without_position_returns_empty() {
        let inner = DbInner::new(None);
        let (stats, games) = search_position_inner(
            &inner,
            Path::new("unused.duckdb"),
            &GameQuery::default(),
            &CancelToken::new(),
        )
        .unwrap();
        assert!(stats.is_empty());
        assert!(games.is_empty());
    }

    #[test]
    fn search_position_inner_rejects_non_exact_position_type() {
        let inner = DbInner::new(None);
        let (stats, games) = search_position_inner(
            &inner,
            Path::new("unused.duckdb"),
            &query_with_position(initial_fen().as_str(), "fuzzy"),
            &CancelToken::new(),
        )
        .unwrap();
        assert!(stats.is_empty());
        assert!(games.is_empty());
    }

    #[test]
    fn search_position_inner_rejects_invalid_fen() {
        let inner = DbInner::new(None);
        let result = search_position_inner(
            &inner,
            Path::new("unused.duckdb"),
            &query_with_position("not a fen", "exact"),
            &CancelToken::new(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn search_position_respects_cancellation_before_opening_database() {
        let inner = DbInner::new(None);
        let cancel = CancelToken::new();
        cancel.cancel();
        let result = search_position_inner(
            &inner,
            Path::new("unused.duckdb"),
            &query_with_position(INITIAL_FEN, "exact"),
            &cancel,
        );
        assert!(matches!(result, Err(DbError::Cancelled)));
    }

    #[test]
    fn is_position_in_db_inner_without_position_returns_false() {
        let inner = DbInner::new(None);
        assert!(!is_position_in_db_inner(
            &inner,
            Path::new("unused.duckdb"),
            &GameQuery::default(),
        )
        .unwrap());
    }

    #[test]
    fn is_position_in_db_inner_rejects_non_exact_position_type() {
        let inner = DbInner::new(None);
        assert!(!is_position_in_db_inner(
            &inner,
            Path::new("unused.duckdb"),
            &query_with_position(initial_fen().as_str(), "fuzzy"),
        )
        .unwrap());
    }

    #[test]
    fn is_position_in_db_inner_rejects_invalid_fen() {
        let inner = DbInner::new(None);
        assert!(is_position_in_db_inner(
            &inner,
            Path::new("unused.duckdb"),
            &query_with_position("not a fen", "exact"),
        )
        .is_err());
    }

    #[test]
    fn is_position_in_db_inner_uses_a_finished_search() {
        // No database exists here, so only the cache can answer.
        let inner = DbInner::new(None);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("empty.duckdb");
        let cache = position_cache(&inner, &path);
        let query = query_with_position(INITIAL_FEN, "exact");
        let key = position_cache_key(&Chess::default(), "");
        lock(&cache.stats)
            .unwrap()
            .insert(key.clone(), vec![stats("e4", 1, 1, 0, 0)]);
        assert!(is_position_in_db_inner(&inner, &path, &query).unwrap());

        lock(&cache.stats).unwrap().insert(key, vec![]);
        assert!(!is_position_in_db_inner(&inner, &path, &query).unwrap());

        // Other filters are another question, and `games` does not exist.
        let filtered = GameQuery {
            outcome: Some("1-0".into()),
            ..query
        };
        assert!(is_position_in_db_inner(&inner, &path, &filtered).is_err());
    }

    /// Both searches must agree for standard and custom starts, for the
    /// final position of a game and for positions no game reached.
    #[test]
    fn position_searches_agree_with_each_other() {
        let Some(extension) =
            crate::testutil::loadable_aixchess_extension("position_searches_agree_with_each_other")
        else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("games.duckdb");
        let inner = DbInner::new(Some(extension.clone()));
        const CUSTOM: &str = "4k3/8/8/8/8/8/4P3/4K3 w - - 0 1";
        {
            let pool = get_duckdb_pool(&inner, &path).unwrap();
            let db = pool.get().unwrap();
            db.execute_batch(include_str!("init-database.sql")).unwrap();
            let mut appender = crate::schema::game_appender(&db).unwrap();
            for pgn in [
                "[Result \"1-0\"]\n\n1. e4 e5 2. Nf3 1-0".to_string(),
                "[Result \"0-1\"]\n\n1. d4 d5 0-1".to_string(),
                format!("[SetUp \"1\"]\n[FEN \"{CUSTOM}\"]\n[Result \"*\"]\n\n1. e4 *"),
            ] {
                let game = crate::parse::parse_single_game(&pgn).unwrap();
                appender
                    .append_row(duckdb::appender_params_from_iter(game.database_values()))
                    .unwrap();
            }
            appender.flush().unwrap();
        }
        for (fen, expected) in [
            (INITIAL_FEN, 2),
            // Final position of the first game.
            (
                "rnbqkbnr/pppp1ppp/8/4p3/4P3/5N2/PPPP1PPP/RNBQKB1R b KQkq - 1 2",
                1,
            ),
            (CUSTOM, 1),
            ("4k3/8/8/8/4P3/8/8/4K3 b - - 0 1", 1),
            (
                "rnbqkbnr/pppppppp/8/8/2P5/8/PP1PPPPP/RNBQKBNR b KQkq - 0 1",
                0,
            ),
        ] {
            let query = GameQuery {
                options: Some(QueryOptions {
                    page: Some(1),
                    page_size: Some(1),
                    ..Default::default()
                }),
                ..query_with_position(fen, "exact")
            };
            // Uncached first, then answered from the finished search.
            assert_eq!(
                is_position_in_db_inner(&inner, &path, &query).unwrap(),
                expected > 0,
                "{fen}"
            );
            let (stats, _) =
                search_position_inner(&inner, &path, &query, &CancelToken::new()).unwrap();
            assert_eq!(
                stats.iter().map(|s| s.total).sum::<i32>(),
                expected,
                "{fen}"
            );
            assert_eq!(
                is_position_in_db_inner(&inner, &path, &query).unwrap(),
                expected > 0,
                "{fen}"
            );
            let page = crate::games::get_games(&inner, &path, &query).unwrap();
            assert_eq!(page.count, Some(expected), "{fen}");
            assert_eq!(page.data.len(), expected.min(1) as usize, "{fen}");
        }
    }

    #[test]
    fn search_position_inner_finds_next_moves() {
        let Some(extension) =
            crate::testutil::loadable_aixchess_extension("search_position_inner_finds_next_moves")
        else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("games.duckdb");
        let inner = DbInner::new(Some(extension));

        {
            let pool = get_duckdb_pool(&inner, &path).unwrap();
            let db = pool.get().unwrap();
            db.execute_batch(include_str!("init-database.sql")).unwrap();
            let game = crate::parse::parse_single_game(
                "[Event \"Test\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1/2-1/2\"]\n\n1. e4 e5 2. Nf3 Nc6 1/2-1/2",
            )
            .unwrap();
            let mut appender = crate::schema::game_appender(&db).unwrap();
            appender
                .append_row(duckdb::appender_params_from_iter(game.database_values()))
                .unwrap();
            appender.flush().unwrap();
        }

        let query = query_with_position(INITIAL_FEN, "exact");
        let (stats, _) = search_position_inner(&inner, &path, &query, &CancelToken::new()).unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].move_, "e4");
        assert_eq!(stats[0].total, 1);
        assert_eq!(stats[0].draw, 1);

        assert!(
            is_position_in_db_inner(&inner, &path, &query_with_position(INITIAL_FEN, "exact"))
                .unwrap()
        );
    }
}

#[cfg(test)]
mod command_tests {
    use super::*;
    use crate::filters::INITIAL_FEN;
    use crate::service::DbService;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn query_with_position(fen: &str, type_: &str) -> GameQuery {
        GameQuery {
            position: Some(PositionQueryJs {
                fen: fen.to_string(),
                type_: type_.to_string(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn position_cache_returns_the_same_arc_per_path() {
        let inner = DbInner::new(None);
        let path = PathBuf::from("cache-identity.duckdb");
        let first = position_cache(&inner, &path);
        let second = position_cache(&inner, &path);
        assert!(Arc::ptr_eq(&first, &second));

        let other = position_cache(&inner, &PathBuf::from("other.duckdb"));
        assert!(!Arc::ptr_eq(&first, &other));
    }

    fn temp_db_with_game(service: &DbService) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("games.duckdb");
        {
            let pool = get_duckdb_pool(service.inner(), &path).unwrap();
            let db = pool.get().unwrap();
            db.execute_batch(include_str!("init-database.sql")).unwrap();
            let game = crate::parse::parse_single_game(
                "[Event \"Test\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n[Result \"1/2-1/2\"]\n\n1. e4 e5 2. Nf3 Nc6 1/2-1/2",
            )
            .unwrap();
            let mut appender = crate::schema::game_appender(&db).unwrap();
            appender
                .append_row(duckdb::appender_params_from_iter(game.database_values()))
                .unwrap();
            appender.flush().unwrap();
        }
        (directory, path)
    }

    #[tokio::test]
    async fn search_position_command_matches_inner_result() {
        let Some(extension) = crate::testutil::loadable_aixchess_extension(
            "search_position_command_matches_inner_result",
        ) else {
            return;
        };
        let service = DbService::with_extension_path(extension);
        let (_directory, path) = temp_db_with_game(&service);
        let query = query_with_position(INITIAL_FEN, "exact");
        let (command_stats, _) = service
            .search_position(path.clone(), query.clone(), CancelToken::new())
            .await
            .unwrap();
        let (inner_stats, _) =
            search_position_inner(service.inner(), &path, &query, &CancelToken::new()).unwrap();
        assert_eq!(command_stats.len(), inner_stats.len());
        assert_eq!(command_stats[0].move_, "e4");
        assert_eq!(command_stats[0].total, 1);
    }

    #[tokio::test]
    async fn is_position_in_db_command_returns_false_without_position() {
        let service = DbService::default();
        let in_db = service
            .is_position_in_db(PathBuf::from("unused.duckdb"), GameQuery::default())
            .await
            .unwrap();
        assert!(!in_db);
    }

    #[tokio::test]
    async fn is_position_in_db_command_matches_inner_result() {
        let Some(extension) = crate::testutil::loadable_aixchess_extension(
            "is_position_in_db_command_matches_inner_result",
        ) else {
            return;
        };
        let service = DbService::with_extension_path(extension);
        let (_directory, path) = temp_db_with_game(&service);
        let query = query_with_position(INITIAL_FEN, "exact");
        let command_result = service
            .is_position_in_db(path.clone(), query.clone())
            .await
            .unwrap();
        let inner_result = is_position_in_db_inner(service.inner(), &path, &query).unwrap();
        assert_eq!(command_result, inner_result);
        assert!(command_result);
    }

    #[tokio::test]
    async fn reference_db_helper_builds_searchable_database() {
        let Some(extension) = crate::testutil::loadable_aixchess_extension(
            "reference_db_helper_builds_searchable_database",
        ) else {
            return;
        };
        let service = DbService::with_extension_path(extension);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("reference.duckdb");
        crate::testutil::reference_db(&service, &path);
        let query = query_with_position(INITIAL_FEN, "exact");
        assert!(service.is_position_in_db(path, query).await.unwrap());
    }
}

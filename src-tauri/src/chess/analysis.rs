use std::{future::Future, path::PathBuf, pin::Pin};

use ec_services::game_analysis::{
    self, AnalysisOptions as SharedAnalysisOptions, AnalysisProgress, BestMoves as SharedBestMoves,
    CancelToken, EngineOption as SharedEngineOption, GameAnalysisError, GoMode as SharedGoMode,
    MoveAnalysis as SharedMoveAnalysis, NoveltyLookup, PlayersTime,
};
use shakmaty::fen::Fen;

use crate::{
    db::{is_position_in_db, GameQuery, PositionQueryJs},
    engine::{EngineOption, GoMode},
    error::Error,
    progress::update_progress,
    AppState,
};

use super::types::{AnalysisOptions, BestMoves, MoveAnalysis};

impl From<GoMode> for SharedGoMode {
    fn from(value: GoMode) -> Self {
        match value {
            GoMode::PlayersTime(time) => SharedGoMode::PlayersTime(PlayersTime {
                white: time.white,
                black: time.black,
                winc: time.winc,
                binc: time.binc,
            }),
            GoMode::Depth(depth) => SharedGoMode::Depth(depth),
            GoMode::Time(time) => SharedGoMode::Time(time),
            GoMode::Nodes(nodes) => SharedGoMode::Nodes(nodes),
            GoMode::Infinite => SharedGoMode::Infinite,
        }
    }
}

impl From<EngineOption> for SharedEngineOption {
    fn from(value: EngineOption) -> Self {
        Self {
            name: value.name,
            value: value.value,
        }
    }
}

impl From<SharedBestMoves> for BestMoves {
    fn from(value: SharedBestMoves) -> Self {
        Self {
            nodes: value.nodes,
            depth: value.depth,
            score: value.score,
            uci_moves: value.uci_moves,
            san_moves: value.san_moves,
            multipv: value.multipv,
            nps: value.nps,
        }
    }
}

impl From<SharedMoveAnalysis> for MoveAnalysis {
    fn from(value: SharedMoveAnalysis) -> Self {
        Self {
            best: value.best.into_iter().map(BestMoves::from).collect(),
            novelty: value.novelty,
            is_sacrifice: value.is_sacrifice,
        }
    }
}

struct TauriNovelty<'a> {
    state: tauri::State<'a, AppState>,
    reference: PathBuf,
}

impl NoveltyLookup<Error> for TauriNovelty<'_> {
    fn is_position_in_db<'a>(
        &'a self,
        fen: &'a Fen,
    ) -> Pin<Box<dyn Future<Output = Result<bool, Error>> + Send + 'a>> {
        let reference = self.reference.clone();
        let query = GameQuery::new().position(PositionQueryJs {
            fen: fen.to_string(),
            type_: "exact".to_string(),
        });
        let state = self.state.clone();
        Box::pin(async move { is_position_in_db(reference, query, state).await })
    }
}

fn map_game_analysis_error(error: GameAnalysisError<Error>) -> Error {
    match error {
        GameAnalysisError::InvalidFen(error) => Error::Fen(Box::new(error)),
        GameAnalysisError::ChessPosition(error) => Error::ChessPosition(error),
        GameAnalysisError::IllegalUciMove(error) => Error::IllegalUciMove(error),
        GameAnalysisError::ParseUciMove(error) => Error::ParseUciMove(error),
        GameAnalysisError::Io(error) => Error::Io(Box::new(error)),
        GameAnalysisError::Engine(message) => {
            if message.to_ascii_lowercase().contains("disconnected") {
                Error::EngineDisconnected
            } else {
                Error::Engine(message)
            }
        }
        GameAnalysisError::InvalidOption(message) => Error::InvalidEngineOption(message),
        GameAnalysisError::Cancelled => Error::AnalysisCancelled,
        GameAnalysisError::MissingReferenceDatabase => Error::MissingReferenceDatabase,
        GameAnalysisError::Progress(error) | GameAnalysisError::Novelty(error) => error,
    }
}

#[tauri::command]
#[specta::specta]
pub async fn cancel_analysis(id: String, state: tauri::State<'_, AppState>) -> Result<(), Error> {
    state.engine_registry.request_cancel(&id);
    Ok(())
}

#[tauri::command]
#[specta::specta]
#[allow(
    clippy::too_many_arguments,
    reason = "a tauri command takes one argument per wire field, plus the injected app and state"
)]
pub async fn analyze_game<R: tauri::Runtime>(
    id: String,
    engine: String,
    go_mode: GoMode,
    options: AnalysisOptions,
    uci_options: Vec<EngineOption>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<Vec<MoveAnalysis>, Error> {
    let cancel = CancelToken::new();
    state
        .engine_registry
        .insert_cancel_flag(id.clone(), cancel.flag());

    // The registry entry must not outlive the analysis: when this block
    // completes, every exit path — cancellation, spawn, FEN, engine I/O and
    // novelty-lookup errors, and success — removes the flag exactly once.
    // The removal is ownership-checked, so an overlapping same-id run that
    // replaced this flag keeps its own entry.
    let result = async {
        let shared_options = SharedAnalysisOptions {
            fen: options.fen.clone(),
            moves: options.moves.clone(),
            annotate_novelties: options.annotate_novelties,
            reference_db: options.reference_db.clone(),
            reversed: options.reversed,
        };
        let shared_uci_options = uci_options
            .into_iter()
            .map(SharedEngineOption::from)
            .collect();
        let novelty = options.reference_db.as_ref().map(|reference| TauriNovelty {
            state: state.clone(),
            reference: reference.clone(),
        });
        let progress = |update: AnalysisProgress| {
            update_progress(
                &state.progress_state,
                &app,
                id.clone(),
                update.progress,
                update.finished,
            )
        };
        let analysis = game_analysis::analyze_game(
            PathBuf::from(&engine),
            go_mode.into(),
            shared_options,
            shared_uci_options,
            cancel.clone(),
            progress,
            novelty.as_ref(),
        )
        .await
        .map_err(map_game_analysis_error)?;
        Ok(analysis.into_iter().map(MoveAnalysis::from).collect())
    }
    .await;

    // Remove only this run's entry: an overlapping same-id run that replaced
    // the flag keeps its own until it exits.
    state
        .engine_registry
        .remove_cancel_flag_if(&id, &cancel.flag());
    result
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use tauri::Manager;

    use super::*;
    use crate::{
        chess::testutil::{
            analysis_engine_script, engine_log_containing, mock_app, slow_analysis_engine_script,
        },
        db::reference_db,
        engine::EngineOption,
    };

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    // 1.e4 e5 2.Qh5 Nc6 3.Qxf7?? — the last position hangs the queen.
    const QUEEN_LINE: [&str; 5] = ["e2e4", "e7e5", "d1h5", "b8c6", "h5f7"];

    fn s(moves: &[&str]) -> Vec<String> {
        moves.iter().map(|m| m.to_string()).collect()
    }

    fn analysis_options(
        fen: &str,
        moves: &[&str],
        annotate: bool,
        reference: Option<PathBuf>,
        reversed: bool,
    ) -> AnalysisOptions {
        AnalysisOptions {
            fen: fen.to_string(),
            moves: s(moves),
            annotate_novelties: annotate,
            reference_db: reference,
            reversed,
        }
    }

    async fn analyze(
        app: &tauri::App<tauri::test::MockRuntime>,
        engine: &str,
        go_mode: GoMode,
        options: AnalysisOptions,
    ) -> Result<Vec<MoveAnalysis>, Error> {
        analyze_with_uci_options(app, engine, go_mode, options, Vec::new()).await
    }

    async fn analyze_with_uci_options(
        app: &tauri::App<tauri::test::MockRuntime>,
        engine: &str,
        go_mode: GoMode,
        options: AnalysisOptions,
        uci_options: Vec<EngineOption>,
    ) -> Result<Vec<MoveAnalysis>, Error> {
        analyze_game(
            "a1".to_string(),
            engine.to_string(),
            go_mode,
            options,
            uci_options,
            app.state(),
            app.handle().clone(),
        )
        .await
    }

    #[tokio::test]
    async fn cancel_analysis_stores_the_flag_and_tolerates_missing_ids() {
        let app = mock_app();
        let state = app.state::<crate::AppState>();
        let flag = Arc::new(AtomicBool::new(false));
        state
            .engine_registry
            .insert_cancel_flag("a1".to_string(), flag.clone());

        cancel_analysis("a1".to_string(), state.clone())
            .await
            .unwrap();
        assert!(flag.load(Ordering::SeqCst));

        // an unknown id is a no-op, not an error
        cancel_analysis("missing".to_string(), state).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_covers_every_position_and_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = analysis_engine_script(dir.path());
        let app = mock_app();

        // pass an existing MultiPV option plus a foreign one: the analysis
        // must overwrite MultiPV's value with 2 (the else branch of the
        // option adjustment) and forward the non-MultiPV entry unchanged
        let result = analyze_with_uci_options(
            &app,
            script.to_str().unwrap(),
            GoMode::Depth(1),
            analysis_options(START_FEN, &["e2e4"], false, None, false),
            vec![
                EngineOption {
                    name: "MultiPV".to_string(),
                    value: "5".to_string(),
                },
                EngineOption {
                    name: "Hash".to_string(),
                    value: "128".to_string(),
                },
            ],
        )
        .await
        .unwrap();

        // the option adjustment reached the engine: MultiPV forced to 2,
        // Hash passed through untouched
        engine_log_containing(&log, "setoption name MultiPV value 2").await;
        engine_log_containing(&log, "setoption name Hash value 128").await;

        // one analysis per position: the start position and after 1.e4
        assert_eq!(result.len(), 2);
        // the engine's `pv e2e4` is legal only from the start position, so
        // only the first analysis collects lines
        assert!(!result[0].best.is_empty());
        assert!(result[1].best.is_empty());
        assert!(!result[0].is_sacrifice && !result[1].is_sacrifice);

        // progress finished and the cancel flag was cleaned up
        let state = app.state::<crate::AppState>();
        let progress = state.progress_state.get("a1").unwrap();
        assert_eq!(progress.progress, 100.0);
        assert!(progress.finished);
        assert!(!state.engine_registry.has_cancel_flag("a1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_reversed_searches_the_positions_backwards() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = analysis_engine_script(dir.path());
        let app = mock_app();

        let result = analyze(
            &app,
            script.to_str().unwrap(),
            GoMode::Depth(1),
            analysis_options(START_FEN, &QUEEN_LINE, false, None, true),
        )
        .await
        .unwrap();
        assert_eq!(result.len(), 6);
        // the double reversal (fens + analysis) keeps the results in natural
        // order: only the last position (3.Qxf7??) is the sacrifice
        assert!(result[5].is_sacrifice);
        assert!(!result[0].is_sacrifice);

        // ... but the search itself ran backwards: the queen-hanging
        // position was sent to the engine first.
        let queen_prefix = "moves e2e4 e7e5 d1h5 b8c6 h5f7";
        let log = engine_log_containing(&log, queen_prefix).await;
        let first = log
            .lines()
            .position(|l| l.starts_with("position fen"))
            .unwrap();
        assert!(log.lines().nth(first).unwrap().contains(queen_prefix));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_requires_a_reference_database_for_novelty_annotation() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = analysis_engine_script(dir.path());
        let app = mock_app();

        let err = analyze(
            &app,
            script.to_str().unwrap(),
            GoMode::Depth(1),
            analysis_options(START_FEN, &[], true, None, false),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::MissingReferenceDatabase));
        // the novelty-lookup error still removes the registry entry
        assert!(!app
            .state::<crate::AppState>()
            .engine_registry
            .has_cancel_flag("a1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_annotates_novelty_against_the_reference_db() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = analysis_engine_script(dir.path());
        let app = mock_app();
        let db_path = dir.path().join("ref.duckdb");
        reference_db(&app.state::<crate::AppState>(), &db_path).await;

        // The bundled AIX extension is platform-specific; skip cleanly when
        // the host DuckDB cannot load it.
        let probe = is_position_in_db(
            db_path.clone(),
            GameQuery::new().position(PositionQueryJs {
                fen: START_FEN.to_string(),
                type_: "exact".to_string(),
            }),
            app.state(),
        )
        .await;
        if let Err(error) = probe {
            eprintln!(
                "SKIP analyze_game_annotates_novelty_against_the_reference_db: \
                 AIX extension cannot be loaded on this host ({error})"
            );
            return;
        }

        let result = analyze(
            &app,
            script.to_str().unwrap(),
            GoMode::Depth(1),
            analysis_options(START_FEN, &["d2d4"], true, Some(db_path), false),
        )
        .await
        .unwrap();

        assert_eq!(result.len(), 2);
        // the start position is in the reference game (1. e4 e5 ...), so it
        // is not a novelty; 1.d4 is not, so it is
        assert!(!result[0].novelty);
        assert!(result[1].novelty);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_returns_cancelled_when_the_flag_is_set() {
        let dir = tempfile::tempdir().unwrap();
        // the slow script delays every `go` answer by a second, so the
        // cancel lands while the first position is still being searched
        let (script, _log) = slow_analysis_engine_script(dir.path());
        let app = mock_app();
        let handle = app.handle().clone();
        let engine = script.to_str().unwrap().to_string();

        let task = tokio::spawn(async move {
            let state = handle.state::<crate::AppState>();
            analyze_game(
                "a1".to_string(),
                engine,
                GoMode::Depth(1),
                analysis_options(START_FEN, &["e2e4"], false, None, false),
                Vec::new(),
                state,
                handle.clone(),
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(300)).await;
        let state = app.state::<crate::AppState>();
        cancel_analysis("a1".to_string(), state).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("analyze_game did not end within 10s")
            .unwrap();
        assert!(matches!(result, Err(Error::AnalysisCancelled)));

        // cancellation removes the flag
        let state = app.state::<crate::AppState>();
        assert!(!state.engine_registry.has_cancel_flag("a1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_honours_a_cancel_during_the_final_search() {
        let dir = tempfile::tempdir().unwrap();
        // one position only: the cancel lands during the single search, so
        // only the post-search check can honour it
        let (script, log) = slow_analysis_engine_script(dir.path());
        let app = mock_app();
        let engine = script.to_str().unwrap().to_string();
        let handle = app.handle().clone();

        let task = tokio::spawn(async move {
            let state = handle.state::<crate::AppState>();
            analyze_game(
                "a1".to_string(),
                engine,
                GoMode::Depth(1),
                analysis_options(START_FEN, &[], false, None, false),
                Vec::new(),
                state,
                handle.clone(),
            )
            .await
        });

        // cancel once the engine has actually received the single `go` — the
        // slow script answers it a second later, so the cancel lands inside
        // the search regardless of CI timing
        let _ = engine_log_containing(&log, "go depth 1").await;
        let state = app.state::<crate::AppState>();
        cancel_analysis("a1".to_string(), state).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("analyze_game did not end within 10s")
            .unwrap();
        assert!(matches!(result, Err(Error::AnalysisCancelled)));
        assert!(!app
            .state::<crate::AppState>()
            .engine_registry
            .has_cancel_flag("a1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_replacement_run_stays_cancellable_after_an_older_one_exits() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = slow_analysis_engine_script(dir.path());
        let app = mock_app();
        let engine = script.to_str().unwrap().to_string();
        let handle = app.handle().clone();

        // run A analyses a single position (~1s with the slow script)
        let mut run_a = tokio::spawn({
            let (engine, handle) = (engine.clone(), handle.clone());
            async move {
                let state = handle.state::<crate::AppState>();
                analyze_game(
                    "a1".to_string(),
                    engine,
                    GoMode::Depth(1),
                    analysis_options(START_FEN, &[], false, None, false),
                    Vec::new(),
                    state,
                    handle.clone(),
                )
                .await
            }
        });

        // overlap B only once A's engine search has actually started
        let _ = engine_log_containing(&log, "go depth 1").await;

        // run B replaces A's registry slot before A settles
        let run_b = tokio::spawn(async move {
            let state = handle.state::<crate::AppState>();
            analyze_game(
                "a1".to_string(),
                engine,
                GoMode::Depth(1),
                analysis_options(START_FEN, &["e2e4"], false, None, false),
                Vec::new(),
                state,
                handle.clone(),
            )
            .await
        });

        // B reaches its own `go` while A still runs: the registry insert
        // precedes the engine work, so B's flag is installed before A exits —
        // the overlap is observed, not inferred
        let deadline = Duration::from_secs(10);
        let started = Instant::now();
        loop {
            let content = tokio::fs::read_to_string(&log).await.unwrap_or_default();
            if content.matches("go depth 1").count() >= 2 {
                break;
            }
            if started.elapsed() > deadline {
                panic!("run B never reached its go command; last log:\n{content}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // A exits on its own while B keeps running; A's ownership-checked
        // removal must keep B's entry
        let a = tokio::time::timeout(Duration::from_secs(10), &mut run_a)
            .await
            .expect("run A did not end within 10s")
            .unwrap();
        assert!(a.is_ok(), "the replaced run still completes: {:?}", a.err());

        let state = app.state::<crate::AppState>();
        assert!(state.engine_registry.has_cancel_flag("a1"));

        cancel_analysis("a1".to_string(), state).await.unwrap();

        let b = tokio::time::timeout(Duration::from_secs(10), run_b)
            .await
            .expect("run B did not end within 10s")
            .unwrap();
        assert!(matches!(b, Err(Error::AnalysisCancelled)));

        let state = app.state::<crate::AppState>();
        assert!(!state.engine_registry.has_cancel_flag("a1"));
    }

    #[tokio::test]
    async fn analyze_game_propagates_engine_spawn_errors() {
        let app = mock_app();
        let err = analyze(
            &app,
            "/nonexistent/engine",
            GoMode::Infinite,
            analysis_options(START_FEN, &[], false, None, false),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)));
        // the spawn failure still removes the registry entry
        assert!(!app
            .state::<crate::AppState>()
            .engine_registry
            .has_cancel_flag("a1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_errors_on_an_unparsable_fen() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = analysis_engine_script(dir.path());
        let app = mock_app();

        let err = analyze(
            &app,
            script.to_str().unwrap(),
            GoMode::Infinite,
            analysis_options("not-a-fen", &[], false, None, false),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Fen(_)));
        // the FEN error still removes the registry entry
        assert!(!app
            .state::<crate::AppState>()
            .engine_registry
            .has_cancel_flag("a1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn analyze_game_errors_on_an_unplayable_move() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = analysis_engine_script(dir.path());
        let app = mock_app();

        let err = analyze(
            &app,
            script.to_str().unwrap(),
            GoMode::Infinite,
            analysis_options(START_FEN, &["e2e9"], false, None, false),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::ParseUciMove(_)));
        // the unplayable move still removes the registry entry
        assert!(!app
            .state::<crate::AppState>()
            .engine_registry
            .has_cancel_flag("a1"));
    }

    /// The phase-1 shared service is linked into the Tauri binary and works
    /// against the same scripted engine, without changing Tauri's bindings or
    /// the existing multi-position analysis command.
    #[cfg(unix)]
    #[test]
    fn shared_ec_services_analysis_streams_updates_and_terminates() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = analysis_engine_script(dir.path());
        let mut analysis = ec_services::Analysis::start(script, START_FEN.to_string()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut lines = Vec::new();
        loop {
            while let Some(event) = analysis.try_recv() {
                lines.push(event.expect("scripted engine should not fail"));
            }
            if lines.iter().any(|line| line.starts_with("bestmove")) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "shared analysis timed out; got {lines:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // Keep the latest primary line at the deepest completed depth.
        assert!(
            lines.ends_with(&["+0.34 e4".into(), "bestmove e2e4".into()]),
            "{lines:?}"
        );
        analysis.shutdown();
    }
}

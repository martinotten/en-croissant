use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use shakmaty::{fen::Fen, uci::UciMove, CastlingMode, Chess, EnPassantMode, Position};
use vampirc_uci::{parse_one, UciMessage};

use crate::{
    db::{is_position_in_db, GameQuery, PositionQueryJs},
    engine::{EngineOption, GoMode},
    error::Error,
    progress::update_progress,
    AppState,
};

use super::{
    eval::naive_eval,
    process::EngineProcess,
    types::{AnalysisOptions, EngineOptions, MoveAnalysis},
    uci::parse_uci_attrs,
};

/// Expand `fen` + `moves` into the list of positions to analyse:
/// `(position fen, move prefix leading to it, sacrifice flag)`.
///
/// The first entry is the starting position itself (empty move prefix).
/// A position is only appended while the game is not over, and its flag is
/// set when the naive evaluation drops by more than 100 centipawns because
/// of the last move — i.e. the mover just hung material.
fn build_analysis_fens(
    fen: &Fen,
    moves: &[String],
) -> Result<Vec<(Fen, Vec<String>, bool)>, Error> {
    let setup = fen.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);

    let mut chess: Chess = setup.position(castling_mode)?;
    let mut fens: Vec<(Fen, Vec<String>, bool)> = vec![(fen.clone(), vec![], false)];

    moves
        .iter()
        .enumerate()
        .try_for_each(|(i, m)| -> Result<(), Error> {
            let uci = UciMove::from_ascii(m.as_bytes())?;
            let m = uci.to_move(&chess)?;
            let previous_pos = chess.clone();
            chess.play_unchecked(m);
            let current_pos = chess.clone();
            if !chess.is_game_over() {
                let prev_eval = naive_eval(&previous_pos);
                let cur_eval = -naive_eval(&current_pos);
                fens.push((
                    Fen::from_position(&current_pos, EnPassantMode::Legal),
                    moves.iter().take(i + 1).cloned().collect(),
                    prev_eval > cur_eval + 100,
                ));
            }
            Ok(())
        })?;

    Ok(fens)
}

#[tauri::command]
#[specta::specta]
pub async fn cancel_analysis(id: String, state: tauri::State<'_, AppState>) -> Result<(), Error> {
    state.engine_registry.request_cancel(&id);
    Ok(())
}

#[tauri::command]
#[specta::specta]
pub async fn analyze_game<R: tauri::Runtime>(
    id: String,
    engine: String,
    go_mode: GoMode,
    options: AnalysisOptions,
    uci_options: Vec<EngineOption>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle<R>,
) -> Result<Vec<MoveAnalysis>, Error> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    state
        .engine_registry
        .insert_cancel_flag(id.clone(), cancel_flag.clone());

    // The registry entry must not outlive the analysis: when this block
    // completes, every exit path — cancellation, spawn, FEN, engine I/O and
    // novelty-lookup errors, and success — removes the flag exactly once.
    // The removal is ownership-checked, so an overlapping same-id run that
    // replaced this flag keeps its own entry. A dropped outer future (task
    // abort) skips the cleanup, and cancellation is only honoured between
    // searches and before the final processing.
    let result = async {
        let path = PathBuf::from(&engine);
        let mut analysis: Vec<MoveAnalysis> = Vec::new();

        let (mut proc, mut reader) = EngineProcess::new(path).await?;

        let fen = Fen::from_ascii(options.fen.as_bytes())?;
        let mut fens = build_analysis_fens(&fen, &options.moves)?;

        if options.reversed {
            fens.reverse();
        }

        let mut novelty_found = false;

        for (i, (_, moves, _)) in fens.iter().enumerate() {
            if cancel_flag.load(Ordering::SeqCst) {
                proc.kill().await?;
                return Err(Error::AnalysisCancelled);
            }

            update_progress(
                &state.progress_state,
                &app,
                id.clone(),
                (i as f32 / fens.len() as f32) * 100.0,
                false,
            )?;

            let mut extra_options = uci_options.clone();
            if !extra_options.iter().any(|x| x.name == "MultiPV") {
                extra_options.push(EngineOption {
                    name: "MultiPV".to_string(),
                    value: "2".to_string(),
                });
            } else {
                extra_options.iter_mut().for_each(|x| {
                    if x.name == "MultiPV" {
                        x.value = "2".to_string();
                    }
                });
            }

            proc.set_options(EngineOptions {
                fen: options.fen.clone(),
                moves: moves.clone(),
                extra_options,
            })
            .await?;

            proc.go(&go_mode).await?;

            let mut current_analysis = MoveAnalysis::default();
            while let Ok(Some(line)) = reader.next_line().await {
                match parse_one(&line) {
                    UciMessage::Info(attrs) => {
                        if let Ok(best_moves) =
                            parse_uci_attrs(attrs, &proc.options.fen.parse()?, moves)
                        {
                            let multipv = best_moves.multipv;
                            let cur_depth = best_moves.depth;
                            if multipv as usize == proc.best_moves.len() + 1 {
                                proc.best_moves.push(best_moves);
                                if multipv == proc.real_multipv {
                                    if proc.best_moves.iter().all(|x| x.depth == cur_depth)
                                        && cur_depth >= proc.last_depth
                                    {
                                        current_analysis.best = proc.best_moves.clone();
                                        proc.last_depth = cur_depth;
                                    }
                                    assert_eq!(proc.best_moves.len(), proc.real_multipv as usize);
                                    proc.best_moves.clear();
                                }
                            }
                        }
                    }
                    UciMessage::BestMove { .. } => {
                        break;
                    }
                    _ => {}
                }
            }
            analysis.push(current_analysis);
        }

        // Cancellation is cooperative between searches: honour a cancel that
        // landed during the final search instead of returning success.
        if cancel_flag.load(Ordering::SeqCst) {
            proc.kill().await?;
            return Err(Error::AnalysisCancelled);
        }

        if options.reversed {
            analysis.reverse();
            fens.reverse();
        }

        for (i, analysis) in analysis.iter_mut().enumerate() {
            let fen = &fens[i].0;
            // let query = PositionQuery::exact_from_fen(&fen.to_string())?;
            let query = PositionQueryJs {
                fen: fen.to_string(),
                type_: "exact".to_string(),
            };

            analysis.is_sacrifice = fens[i].2;
            if options.annotate_novelties && !novelty_found {
                if let Some(reference) = options.reference_db.clone() {
                    analysis.novelty = !is_position_in_db(
                        reference,
                        GameQuery::new().position(query.clone()).clone(),
                        state.clone(),
                    )
                    .await?;
                    if analysis.novelty {
                        novelty_found = true;
                    }
                } else {
                    return Err(Error::MissingReferenceDatabase);
                }
            }
        }
        update_progress(&state.progress_state, &app, id.clone(), 100.0, true)?;
        Ok(analysis)
    }
    .await;

    // Remove only this run's entry: an overlapping same-id run that replaced
    // the flag keeps its own until it exits.
    state
        .engine_registry
        .remove_cancel_flag_if(&id, &cancel_flag);
    result
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use shakmaty::fen::Fen;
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

    #[test]
    fn build_analysis_fens_without_moves_yields_only_the_start_position() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let fens = build_analysis_fens(&fen, &[]).unwrap();
        assert_eq!(fens.len(), 1);
        assert_eq!(fens[0].0, fen);
        assert!(fens[0].1.is_empty());
        assert!(!fens[0].2);
    }

    #[test]
    fn build_analysis_fens_accumulates_move_prefixes() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let moves = s(&["e2e4", "e7e5"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        // start + one position per played move
        assert_eq!(fens.len(), 3);
        assert!(fens[0].1.is_empty());
        assert_eq!(fens[1].1, s(&["e2e4"]));
        assert_eq!(fens[2].1, s(&["e2e4", "e7e5"]));
        assert_eq!(
            fens[1].0.to_string(),
            "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1"
        );
        assert_eq!(
            fens[2].0.to_string(),
            "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2"
        );
    }

    #[test]
    fn build_analysis_fens_flags_the_hanging_queen() {
        // 1.e4 e5 2.Qh5 Nc6 3.Qxf7?? — the queen lands next to the black
        // king and is simply taken, so the last position is a sacrifice.
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let moves = s(&["e2e4", "e7e5", "d1h5", "b8c6", "h5f7"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        assert_eq!(fens.len(), 6);
        assert!(!fens[0].2 && !fens[1].2 && !fens[2].2 && !fens[3].2 && !fens[4].2);
        assert!(fens[5].2, "Qxf7 hangs the queen to ...Kxf7");
    }

    #[test]
    fn build_analysis_fens_stops_before_the_mating_move() {
        // Fool's mate: 1.f3 e5 2.g4 Qh4#. The position after Qh4# is
        // game-over and therefore not appended.
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let moves = s(&["f2f3", "e7e5", "g2g4", "d8h4"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        assert_eq!(fens.len(), 4);
        assert_eq!(fens[3].1, s(&["f2f3", "e7e5", "g2g4"]));
    }

    #[test]
    fn build_analysis_fens_errors_on_an_unplayable_move() {
        let fen: Fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
            .parse()
            .unwrap();
        let result = build_analysis_fens(&fen, &s(&["e2e9"]));
        assert!(result.is_err());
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

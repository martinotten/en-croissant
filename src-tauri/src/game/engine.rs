use std::{path::PathBuf, sync::Arc};

use log::{error, info};
use shakmaty::{CastlingMode, Color, Position};
use tauri::{AppHandle, Runtime};
use tauri_specta::Event;
use tokio::{
    sync::{watch, Mutex, RwLock},
    time::{interval, Duration},
};

use crate::{
    engine::{BaseEngine, EngineOption, GoMode, PlayersTime},
    error::Error,
};

use super::book::try_polyglot_book_move;
use super::controller::GameController;
use super::types::*;

/// Spawn a UCI engine binary, hand it the user-configured options (the
/// `UCI_Chess960` entry is filtered out because the castling mode derived
/// from the FEN always wins), and append the detected Chess960 setting.
pub(crate) async fn spawn_configured_engine(
    path: &str,
    options: &[EngineOption],
    castling_mode: CastlingMode,
) -> Result<BaseEngine, Error> {
    let mut engine = BaseEngine::spawn(PathBuf::from(path)).await?;
    engine.init_uci().await?;
    for opt in options {
        if opt.name == "UCI_Chess960" {
            continue;
        }
        engine.set_option(&opt.name, &opt.value).await?;
    }
    let chess960 = if castling_mode.is_chess960() {
        "true"
    } else {
        "false"
    };
    engine.set_option("UCI_Chess960", chess960).await?;
    Ok(engine)
}

fn spawn_engine_task<R: Runtime>(
    game_id: &GameId,
    controller: &Arc<RwLock<GameController>>,
    app: &AppHandle<R>,
) -> tokio::task::JoinHandle<Result<(), Error>> {
    let game_id_clone = game_id.clone();
    let controller_clone = controller.clone();
    let app_clone = app.clone();
    tokio::spawn(
        async move { request_engine_move(&game_id_clone, &controller_clone, &app_clone).await },
    )
}

/// True when the engine may claim this turn: the game is in progress, it is
/// the engine's move, nothing is being thought about, and no task is in flight.
fn engine_turn_is_claimable(
    ctrl: &GameController,
    engine_task: &Option<tokio::task::JoinHandle<Result<(), Error>>>,
) -> bool {
    ctrl.status == GameStatus::Playing
        && ctrl.is_engine_turn()
        && !ctrl.engine_thinking
        && engine_task.is_none()
}

async fn maybe_start_engine(
    controller: &Arc<RwLock<GameController>>,
    engine_task: &Option<tokio::task::JoinHandle<Result<(), Error>>>,
) -> bool {
    let mut ctrl = controller.write().await;
    if engine_turn_is_claimable(&ctrl, engine_task) {
        ctrl.engine_thinking = true;
        true
    } else {
        false
    }
}

/// Clear the engine claim, end the game by abandonment for the side that is
/// to move, and publish the result. Used when the engine task fails or is
/// cancelled mid-think.
async fn abandon_game<R: Runtime>(
    controller: &Arc<RwLock<GameController>>,
    game_id: &GameId,
    app: &AppHandle<R>,
) {
    let mut ctrl = controller.write().await;
    ctrl.engine_thinking = false;
    let result = if ctrl.position.turn() == Color::White {
        GameResult::BlackWins {
            reason: GameEndReason::Abandonment,
        }
    } else {
        GameResult::WhiteWins {
            reason: GameEndReason::Abandonment,
        }
    };
    ctrl.end_game(result.clone());
    let _ = GameOverEvent {
        game_id: game_id.clone(),
        result,
        moves: ctrl.moves.clone(),
    }
    .emit(app);
}

/// One clock tick: detect a timeout (ending the game and publishing the
/// result) or emit the current times. Returns `true` when the game is over
/// and the loop should stop.
async fn tick_clock<R: Runtime>(
    controller: &Arc<RwLock<GameController>>,
    game_id: &GameId,
    app: &AppHandle<R>,
) -> bool {
    let mut ctrl = controller.write().await;

    if ctrl.status != GameStatus::Playing {
        return true;
    }

    if let Some(result) = ctrl.check_timeout() {
        ctrl.end_game(result.clone());
        let _ = GameOverEvent {
            game_id: game_id.clone(),
            result,
            moves: ctrl.moves.clone(),
        }
        .emit(app);
        return true;
    }

    let (white_time, black_time) = ctrl.get_current_times();
    let _ = ClockUpdateEvent {
        game_id: game_id.clone(),
        white_time,
        black_time,
    }
    .emit(app);

    false
}

/// Quit both engine processes when the game loop ends.
async fn shutdown_engines(controller: &Arc<RwLock<GameController>>) {
    let ctrl = controller.read().await;
    if let Some(engine) = &ctrl.white_engine {
        let _ = engine.lock().await.quit().await;
    }
    if let Some(engine) = &ctrl.black_engine {
        let _ = engine.lock().await.quit().await;
    }
}

/// Awaits the in-flight engine task, if any; pends forever when there is
/// none, so the `select!` keeps listening on the other channels.
async fn await_engine_task(
    task: &mut Option<tokio::task::JoinHandle<Result<(), Error>>>,
) -> Option<Result<Result<(), Error>, tokio::task::JoinError>> {
    match task {
        Some(task) => Some(task.await),
        None => {
            std::future::pending::<Option<Result<Result<(), Error>, tokio::task::JoinError>>>()
                .await
        }
    }
}

pub(crate) async fn game_loop<R: Runtime>(
    game_id: GameId,
    controller: Arc<RwLock<GameController>>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut move_notify_rx: tokio::sync::mpsc::Receiver<()>,
    app: AppHandle<R>,
) {
    let mut clock_interval = interval(Duration::from_millis(100));
    let mut engine_task: Option<tokio::task::JoinHandle<Result<(), Error>>> = None;

    if maybe_start_engine(&controller, &engine_task).await {
        engine_task = Some(spawn_engine_task(&game_id, &controller, &app));
    }

    loop {
        tokio::select! {
            biased;

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Game {} shutting down", game_id);
                    if let Some(task) = engine_task.take() {
                        task.abort();
                    }
                    break;
                }
            }

            result = await_engine_task(&mut engine_task) => {
                engine_task = None;

                match result {
                    Some(Ok(Ok(()))) => {
                        if maybe_start_engine(&controller, &engine_task).await {
                            engine_task = Some(spawn_engine_task(&game_id, &controller, &app));
                        }
                    }
                    Some(Ok(Err(e))) => {
                        error!("Engine move error: {:?}", e);
                        abandon_game(&controller, &game_id, &app).await;
                        break;
                    }
                    Some(Err(_join_error)) => {
                        abandon_game(&controller, &game_id, &app).await;
                        break;
                    }
                    None => unreachable!(),
                }
            }

            _ = move_notify_rx.recv() => {
                if engine_task.is_none() && maybe_start_engine(&controller, &engine_task).await {
                    engine_task = Some(spawn_engine_task(&game_id, &controller, &app));
                }
            }

            _ = clock_interval.tick() => {
                if tick_clock(&controller, &game_id, &app).await {
                    break;
                }
            }
        }
    }

    if let Some(task) = engine_task.take() {
        task.abort();
    }

    shutdown_engines(&controller).await;

    info!("Game loop ended for {}", game_id);
}

/// The data the engine task needs, snapshotted under one read lock: which
/// engine to ask, how to ask it, and the generation the answer must still
/// apply to.
struct EngineRequest {
    engine: Arc<Mutex<BaseEngine>>,
    go_mode: GoMode,
    initial_fen: String,
    moves: Vec<String>,
    generation: u64,
}

async fn collect_engine_request(
    controller: &Arc<RwLock<GameController>>,
) -> Result<Option<EngineRequest>, Error> {
    let ctrl = controller.read().await;

    if ctrl.status != GameStatus::Playing {
        return Ok(None);
    }

    let turn = ctrl.position.turn();
    let (engine_arc, player_config) = if turn == Color::White {
        (ctrl.white_engine.clone(), ctrl.config.white.clone())
    } else {
        (ctrl.black_engine.clone(), ctrl.config.black.clone())
    };

    let engine = match engine_arc {
        Some(e) => e,
        None => return Err(Error::EngineNotInitialized),
    };

    let go = match player_config {
        PlayerConfig::Engine { go, .. } => go,
        _ => return Err(Error::NotEngineTurn),
    };

    let initial_fen = ctrl.initial_fen.clone();
    let moves: Vec<String> = ctrl.moves.iter().map(|m| m.uci.clone()).collect();
    let (white_time, black_time) = ctrl.get_current_times();

    let current_time = if turn == Color::White {
        white_time
    } else {
        black_time
    };

    let go_mode = if current_time.is_some() {
        let (winc, binc) = ctrl
            .clock
            .as_ref()
            .map(|c| (c.white_increment as u32, c.black_increment as u32))
            .unwrap_or((0, 0));

        let wt = white_time.unwrap_or(u64::MAX) as u32;
        let bt = black_time.unwrap_or(u64::MAX) as u32;
        GoMode::PlayersTime(PlayersTime::new(wt, bt, winc, binc))
    } else {
        go.unwrap_or(GoMode::Depth(20))
    };

    Ok(Some(EngineRequest {
        engine,
        go_mode,
        initial_fen,
        moves,
        generation: ctrl.generation,
    }))
}

/// Apply a move and publish the `GameMoveEvent`, plus the `GameOverEvent` if
/// the move ended the game.
fn apply_move_and_emit<R: Runtime>(
    ctrl: &mut GameController,
    game_id: &str,
    uci: &str,
    app: &AppHandle<R>,
) -> Result<(), Error> {
    let game_move = ctrl.apply_move(uci)?;
    let (white_time, black_time) = ctrl.get_current_times();

    GameMoveEvent {
        game_id: game_id.to_string(),
        moves: ctrl.moves.clone(),
        fen: game_move.fen_after,
        white_time,
        black_time,
    }
    .emit(app)?;

    if let GameStatus::Finished { result } = &ctrl.status {
        GameOverEvent {
            game_id: game_id.to_string(),
            result: result.clone(),
            moves: ctrl.moves.clone(),
        }
        .emit(app)?;
    }

    Ok(())
}

/// Try a polyglot book move first (only for engine turns with a loaded
/// book). Returns `true` when the request is handled — either a book move
/// was applied, or the game moved on in the meantime.
async fn try_apply_book_move<R: Runtime>(
    game_id: &str,
    controller: &Arc<RwLock<GameController>>,
    app: &AppHandle<R>,
) -> Result<bool, Error> {
    let (book_uci, generation) = {
        let ctrl = controller.read().await;
        (try_polyglot_book_move(&ctrl), ctrl.generation)
    };
    let Some(book_uci) = book_uci else {
        return Ok(false);
    };

    let mut ctrl = controller.write().await;
    ctrl.engine_thinking = false;

    if ctrl.status != GameStatus::Playing || ctrl.generation != generation {
        return Ok(true);
    }

    apply_move_and_emit(&mut ctrl, game_id, &book_uci, app).map(|_| true)
}

/// True when an engine reply captured under `request` still applies: the
/// game is in progress and nothing has moved or been taken back since the
/// request was snapshotted. The generation, not the turn: an even-ply
/// take-back restores the turn the request was made for, so a turn check
/// would wrongly apply the stale reply (R-46/R-47).
fn engine_reply_is_current(ctrl: &GameController, request: &EngineRequest) -> bool {
    ctrl.status == GameStatus::Playing && ctrl.generation == request.generation
}

async fn request_engine_move<R: Runtime>(
    game_id: &str,
    controller: &Arc<RwLock<GameController>>,
    app: &AppHandle<R>,
) -> Result<(), Error> {
    if try_apply_book_move(game_id, controller, app).await? {
        return Ok(());
    }

    let Some(request) = collect_engine_request(controller).await? else {
        return Ok(());
    };

    let best_move = {
        let mut engine = request.engine.lock().await;
        engine
            .set_position(&request.initial_fen, &request.moves)
            .await?;
        engine.go(&request.go_mode).await?;
        engine.wait_for_bestmove().await?
    };

    let mut ctrl = controller.write().await;
    ctrl.engine_thinking = false;

    if !engine_reply_is_current(&ctrl, &request) {
        return Ok(());
    }

    apply_move_and_emit(&mut ctrl, game_id, &best_move, app)
}

#[cfg(test)]
mod tests {
    use polyglot_book_rs::PolyglotBook;

    use super::*;
    use crate::game::testutil::*;

    #[tokio::test]
    async fn maybe_start_engine_gates_on_game_state() {
        let no_task: Option<tokio::task::JoinHandle<Result<(), Error>>> = None;

        // human-vs-human: not an engine turn
        let hvh = Arc::new(RwLock::new(controller(hvh_config())));
        assert!(!maybe_start_engine(&hvh, &no_task).await);

        // engine to move, game playing, engine idle, no task in flight:
        // claims the turn
        let engine_turn = Arc::new(RwLock::new(controller(GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        })));
        assert!(maybe_start_engine(&engine_turn, &no_task).await);

        // second call: the engine is already thinking
        assert!(!maybe_start_engine(&engine_turn, &no_task).await);

        // a task is already in flight: no new claim
        let idle = Arc::new(RwLock::new(controller(GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        })));
        let task = tokio::spawn(async { Ok::<(), Error>(()) });
        assert!(!maybe_start_engine(&idle, &Some(task)).await);

        // finished game: no engine moves
        let finished = {
            let mut ctrl = controller(GameConfig {
                white: engine("Stockfish"),
                ..hvh_config()
            });
            ctrl.end_game(GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            });
            Arc::new(RwLock::new(ctrl))
        };
        assert!(!maybe_start_engine(&finished, &no_task).await);
    }

    #[tokio::test]
    async fn request_engine_move_applies_book_move() {
        let (tmp, path) = startpos_e4_book();
        let app = mock_app();
        let handle = app.handle().clone();

        let controller = Arc::new(RwLock::new(controller(hvh_config())));
        {
            let mut ctrl = controller.write().await;
            ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
            ctrl.polyglot_max_ply = 40;
            // pre-set so the assertion below actually proves the book path
            // clears the flag (a fresh controller starts with it false)
            ctrl.engine_thinking = true;
        }

        request_engine_move("g1", &controller, &handle)
            .await
            .unwrap();

        let ctrl = controller.read().await;
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.moves[0].san, "e4");
        assert!(!ctrl.engine_thinking);
        drop(ctrl);
        drop(tmp);
    }

    #[tokio::test]
    async fn request_engine_move_skips_book_move_when_game_finished() {
        let (tmp, path) = startpos_e4_book();
        let app = mock_app();
        let handle = app.handle().clone();

        // finished game whose position still has a book move available
        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(hvh_config());
            ctrl.end_game(GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            });
            ctrl
        }));
        {
            let mut ctrl = controller.write().await;
            ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
            ctrl.polyglot_max_ply = 40;
        }

        // the `status != Playing` guard must short-circuit before the book
        // move is attempted: Ok(()) and no move applied. A `&&` mutation of
        // the guard would fall through to apply_move and surface
        // GameNotInProgress instead.
        request_engine_move("g1", &controller, &handle)
            .await
            .unwrap();

        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        drop(ctrl);
        drop(tmp);
    }

    /// The book path's re-check: the book move is consulted under one read
    /// lock and applied under a second. An even-ply take-back in between
    /// restores the position — and with it the turn — the book move was
    /// chosen for, so a turn re-check would apply the stale move; the
    /// generation rejects it (R-46).
    ///
    /// The test stands in for the concurrent take-back between the two lock
    /// acquisitions. tokio's RwLock is write-preferring FIFO: the book task's
    /// read request queues behind the test's held write lock, the take-back
    /// task's write request queues behind the book task's read — so the order
    /// snapshot → take-back → re-check is deterministic.
    #[tokio::test]
    async fn book_move_is_discarded_after_an_even_ply_take_back() {
        let (tmp, path) = startpos_e4_book();
        let app = mock_app();
        let handle = app.handle().clone();

        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(hvh_config());
            ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
            ctrl.polyglot_max_ply = 40;
            ctrl
        }));

        let guard = controller.write().await;
        let book_controller = controller.clone();
        let book_handle = handle.clone();
        let book =
            tokio::spawn(
                async move { try_apply_book_move("g1", &book_controller, &book_handle).await },
            );
        // let the book path's read request queue behind the held write lock
        tokio::task::yield_now().await;
        let take_back_controller = controller.clone();
        let take_back = tokio::spawn(async move {
            let mut ctrl = take_back_controller.write().await;
            // 1.e4 1...e5 then truncate to zero: the start position is back —
            // the turn with it — while the generation moves on
            ctrl.apply_move("e2e4").unwrap();
            ctrl.apply_move("e7e5").unwrap();
            ctrl.take_back_move(Some(0)).unwrap();
        });
        drop(guard);

        let handled = book.await.unwrap().unwrap();
        take_back.await.unwrap();

        // the book move was found but discarded: nothing applied, and the
        // position is exactly the one the snapshot saw
        assert!(handled, "the book path reports the request as handled");
        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        assert_eq!(ctrl.position.turn(), Color::White);
        drop(ctrl);
        drop(app);
        drop(tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_configured_engine_filters_and_sets_chess960() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let options = vec![
            EngineOption {
                name: "UCI_Chess960".to_string(),
                value: "true".to_string(),
            },
            EngineOption {
                name: "OwnBook".to_string(),
                value: "on".to_string(),
            },
        ];

        let engine =
            spawn_configured_engine(script.to_str().unwrap(), &options, CastlingMode::Standard)
                .await
                .unwrap();
        // poll before dropping: the script consumes the piped commands on its
        // own schedule, and BaseEngine's drop kills it
        let log = engine_log_containing(&log, "setoption name UCI_Chess960 value false").await;
        drop(engine);

        // the config's UCI_Chess960 entry is filtered out, the detected castling
        // mode sets it exactly once, and the other options pass through
        assert!(log.lines().any(|l| l == "setoption name OwnBook value on"));
        let chess960: Vec<&str> = log
            .lines()
            .filter(|l| l.starts_with("setoption name UCI_Chess960"))
            .collect();
        assert_eq!(chess960, vec!["setoption name UCI_Chess960 value false"]);

        let dir960 = tempfile::tempdir().unwrap();
        let (script960, log960) = fake_engine_script(dir960.path());
        let engine960 =
            spawn_configured_engine(script960.to_str().unwrap(), &[], CastlingMode::Chess960)
                .await
                .unwrap();
        let log960 = engine_log_containing(&log960, "setoption name UCI_Chess960 value true").await;
        drop(engine960);

        assert!(log960
            .lines()
            .any(|l| l == "setoption name UCI_Chess960 value true"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_applies_engine_bestmove() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let app = mock_app();
        let handle = app.handle().clone();

        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(GameConfig {
                white: engine_at("Fake", &script),
                ..hvh_config()
            });
            ctrl.white_engine = Some(Arc::new(Mutex::new(
                spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                    .await
                    .unwrap(),
            )));
            ctrl
        }));

        request_engine_move("g1", &controller, &handle)
            .await
            .unwrap();

        let ctrl = controller.read().await;
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.moves[0].san, "e4");
        assert!(!ctrl.engine_thinking);
        drop(ctrl);

        // no clocks configured: the engine is asked with the default depth mode
        let log = engine_log_containing(&log, "go depth 20").await;
        assert!(log.lines().any(|l| l.starts_with("position fen ")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_uses_clock_time_for_go_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let app = mock_app();
        let handle = app.handle().clone();

        let mut config = hvh_config();
        config.white = engine_at("Fake", &script);
        config.white_time_control = Some(tc(600_000, 0));
        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(config);
            ctrl.white_engine = Some(Arc::new(Mutex::new(
                spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                    .await
                    .unwrap(),
            )));
            ctrl
        }));

        request_engine_move("g1", &controller, &handle)
            .await
            .unwrap();

        // the side to move has a clock: the go command carries wtime/btime
        let log = engine_log_containing(&log, "go ").await;
        assert!(log
            .lines()
            .any(|l| l.starts_with("go wtime ") && l.contains("winc 0 binc 0")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_skips_engine_when_game_finished() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let app = mock_app();
        let handle = app.handle().clone();

        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(GameConfig {
                white: engine_at("Fake", &script),
                ..hvh_config()
            });
            ctrl.white_engine = Some(Arc::new(Mutex::new(
                spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                    .await
                    .unwrap(),
            )));
            ctrl.end_game(GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            });
            ctrl
        }));

        request_engine_move("g1", &controller, &handle)
            .await
            .unwrap();

        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        drop(ctrl);

        // the spawn-time handshake happened, but no position/go followed
        let log = engine_log(&log).await;
        assert!(log.lines().any(|l| l == "uci"));
        assert!(!log.lines().any(|l| l.starts_with("position ")));
        assert!(!log.lines().any(|l| l.starts_with("go ")));
    }

    #[tokio::test]
    async fn request_engine_move_requires_an_engine() {
        let app = mock_app();
        let handle = app.handle().clone();

        // engine config but no engine process was ever spawned
        let config = GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        };
        let controller = Arc::new(RwLock::new(controller(config)));

        let err = request_engine_move("g1", &controller, &handle)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::EngineNotInitialized));
    }

    /// An in-flight engine reply is discarded after an even-ply take-back:
    /// 1.e4 1...e5 followed by a truncate-to-zero restores the start
    /// position — White is to move exactly as when the request was made, so
    /// the old turn re-check would have applied the reply; the generation
    /// does not survive the take-back (R-46/R-47).
    #[cfg(unix)]
    #[tokio::test]
    async fn engine_reply_is_discarded_after_an_even_ply_take_back() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = fake_engine_script(dir.path());

        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(GameConfig {
                white: engine_at("Fake", &script),
                ..hvh_config()
            });
            ctrl.white_engine = Some(Arc::new(Mutex::new(
                spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                    .await
                    .unwrap(),
            )));
            ctrl
        }));

        let request = collect_engine_request(&controller).await.unwrap().unwrap();
        // control: nothing has happened since the snapshot — the reply applies
        {
            let ctrl = controller.read().await;
            assert!(engine_reply_is_current(&ctrl, &request));
        }

        {
            let mut ctrl = controller.write().await;
            ctrl.apply_move("e2e4").unwrap();
            ctrl.apply_move("e7e5").unwrap();
            ctrl.take_back_move(Some(0)).unwrap();
        }

        let ctrl = controller.read().await;
        assert_eq!(ctrl.position.turn(), Color::White);
        assert!(!engine_reply_is_current(&ctrl, &request));
        drop(ctrl);
        drop(dir);
    }
    /// An engine script that dies when it reads `position`: the engine task
    /// fails, and game_loop must end the game by abandonment for the side
    /// that was to move (white here, so black wins).
    #[cfg(unix)]
    #[tokio::test]
    async fn game_loop_abandons_when_engine_task_fails() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("flaky-engine.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             while read -r cmd; do\n\
             \tcase \"$cmd\" in\n\
             \tuci) printf 'id name Flaky\\nuciok\\n' ;;\n\
             \tisready) printf 'readyok\\n' ;;\n\
             \tposition*) exit 0 ;;\n\
             \tesac\n\
             done\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut config = hvh_config();
        config.white = engine_at("Flaky", &script);
        let mut ctrl = controller(config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        ctrl.shutdown_tx = Some(shutdown_tx);
        let (move_tx, move_rx) = tokio::sync::mpsc::channel(1);
        ctrl.move_notify_tx = Some(move_tx);
        ctrl.white_engine = Some(Arc::new(Mutex::new(
            spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                .await
                .unwrap(),
        )));
        let controller = Arc::new(RwLock::new(ctrl));
        let app = mock_app();

        let loop_handle = tokio::spawn(game_loop(
            "g1".to_string(),
            controller.clone(),
            shutdown_rx,
            move_rx,
            app.handle().clone(),
        ));
        // bounded wait: a regression that keeps game_loop alive must fail the
        // test, not hang the suite (matches the timeout style in manager.rs)
        tokio::time::timeout(Duration::from_secs(10), loop_handle)
            .await
            .expect("game_loop did not end within 10s")
            .unwrap();

        let ctrl = controller.read().await;
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Abandonment
                }
            }
        );
        assert!(!ctrl.engine_thinking);
        drop(ctrl);
        drop(app);
        drop(dir);
    }

    /// With a healthy engine, game_loop applies its move and, on the shutdown
    /// signal, quits the engines before ending.
    #[cfg(unix)]
    #[tokio::test]
    async fn game_loop_stops_engines_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let app = mock_app();

        let mut config = hvh_config();
        config.white = engine_at("Fake", &script);
        let mut ctrl = controller(config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        ctrl.shutdown_tx = Some(shutdown_tx.clone());
        let (move_tx, move_rx) = tokio::sync::mpsc::channel(1);
        ctrl.move_notify_tx = Some(move_tx);
        ctrl.white_engine = Some(Arc::new(Mutex::new(
            spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                .await
                .unwrap(),
        )));
        let controller = Arc::new(RwLock::new(ctrl));

        let loop_handle = tokio::spawn(game_loop(
            "g1".to_string(),
            controller.clone(),
            shutdown_rx,
            move_rx,
            app.handle().clone(),
        ));

        // let the engine's first move land, then ask the loop to stop
        for _ in 0..40 {
            if controller.read().await.moves.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        shutdown_tx.send(true).unwrap();
        // bounded wait: see game_loop_abandons_when_engine_task_fails
        tokio::time::timeout(Duration::from_secs(10), loop_handle)
            .await
            .expect("game_loop did not end within 10s")
            .unwrap();

        let ctrl = controller.read().await;
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.status, GameStatus::Playing);
        drop(ctrl);

        let log = engine_log_containing(&log, "quit").await;
        assert!(log.lines().any(|l| l == "quit"));
        drop(app);
        drop(dir);
    }
}

use std::{fmt::Display, path::PathBuf, process::Stdio, sync::Arc, time::Duration};

use log::{error, info};
use serde::{Deserialize, Serialize};
use shakmaty::{CastlingMode, Color, Position};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{watch, Mutex, RwLock},
    time::interval,
};
use vampirc_uci::UciMessage;

use crate::{
    book::try_polyglot_book_move,
    controller::GameController,
    error::GameError,
    events::{GameEvent, GameEventKind, GameEventSink},
    types::*,
    uci::normalize_uci_moves_for_fen,
};

#[cfg(target_os = "windows")]
pub const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value", rename_all = "camelCase")]
pub enum EngineLog {
    Gui(String),
    Engine(String),
}

type EngineReader = Lines<BufReader<ChildStdout>>;

pub struct UciEngine {
    stdin: ChildStdin,
    reader: EngineReader,
    child: Child,
    logs: Vec<EngineLog>,
    reaped: bool,
}

impl UciEngine {
    pub async fn spawn(path: PathBuf) -> Result<Self, GameError> {
        let mut command = Command::new(&path);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                command.current_dir(parent);
            }
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        #[cfg(target_os = "windows")]
        command.creation_flags(CREATE_NO_WINDOW);

        let mut child = command.spawn()?;

        let Some(stdin) = child.stdin.take() else {
            kill_process_tree(&mut child);
            let _ = child.wait().await;
            return Err(GameError::NoStdin);
        };
        let Some(stdout) = child.stdout.take() else {
            kill_process_tree(&mut child);
            let _ = child.wait().await;
            return Err(GameError::NoStdout);
        };
        let reader = BufReader::new(stdout).lines();

        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut stderr_reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = stderr_reader.next_line().await {
                    info!("Engine stderr: {}", line);
                }
            });
        }

        Ok(Self {
            stdin,
            reader,
            child,
            logs: Vec::new(),
            reaped: false,
        })
    }

    pub fn get_logs(&self) -> Vec<EngineLog> {
        self.logs.clone()
    }

    fn log_gui(&mut self, cmd: &str) {
        self.logs.push(EngineLog::Gui(format!("{}\n", cmd)));
    }

    pub async fn init_uci(&mut self) -> Result<(), GameError> {
        self.send("uci").await?;
        self.wait_for("uciok").await?;
        self.send("isready").await?;
        self.wait_for("readyok").await?;
        Ok(())
    }

    pub async fn send(&mut self, cmd: &str) -> Result<(), GameError> {
        self.log_gui(cmd);
        let msg = format!("{}\n", cmd);
        self.stdin.write_all(msg.as_bytes()).await?;
        self.stdin.flush().await?;
        Ok(())
    }

    pub async fn wait_for(&mut self, expected: &str) -> Result<(), GameError> {
        loop {
            let line = self.reader.next_line().await?;
            let Some(line) = line else {
                return Err(GameError::EngineDisconnected);
            };
            self.logs.push(EngineLog::Engine(line.clone()));
            if line.starts_with(expected) {
                return Ok(());
            }
        }
    }

    pub async fn set_option<T: Display>(&mut self, name: &str, value: T) -> Result<(), GameError> {
        let cmd = format!("setoption name {} value {}", name, value);
        self.send(&cmd).await
    }

    pub async fn set_position(&mut self, fen: &str, moves: &[String]) -> Result<(), GameError> {
        let normalized_moves = normalize_uci_moves_for_fen(fen, moves)?;
        let cmd = if moves.is_empty() {
            format!("position fen {}", fen)
        } else {
            format!("position fen {} moves {}", fen, normalized_moves.join(" "))
        };
        self.send(&cmd).await
    }

    pub async fn go(&mut self, mode: &GoMode) -> Result<(), GameError> {
        let cmd = mode.to_uci_string();
        self.send(&cmd).await
    }

    pub async fn wait_for_bestmove(&mut self) -> Result<String, GameError> {
        while let Some(line) = self.reader.next_line().await? {
            self.logs.push(EngineLog::Engine(line.clone()));
            if let UciMessage::BestMove { best_move, .. } = vampirc_uci::parse_one(&line) {
                return Ok(best_move.to_string());
            }
        }
        Err(GameError::EngineDisconnected)
    }

    /// Ask the engine to quit, then kill its process group and reap it if it
    /// does not exit promptly. Idempotent.
    pub async fn shutdown(&mut self) {
        if self.reaped {
            return;
        }
        let _ = self.send("quit").await;
        let exited = tokio::time::timeout(Duration::from_millis(150), self.child.wait())
            .await
            .is_ok();
        if !exited {
            kill_process_tree(&mut self.child);
            let _ = self.child.wait().await;
        }
        self.reaped = true;
    }
}

impl Drop for UciEngine {
    fn drop(&mut self) {
        if !self.reaped {
            kill_process_tree(&mut self.child);
        }
    }
}

fn kill_process_tree(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: the child is spawned as its own process-group leader, so a
        // negative pid signals only that engine and any helpers it spawned.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    let _ = child.start_kill();
}

/// Spawn a UCI engine binary, hand it the user-configured options (the
/// `UCI_Chess960` entry is filtered out because the castling mode derived
/// from the FEN always wins), and append the detected Chess960 setting.
pub(crate) async fn spawn_configured_engine(
    path: &str,
    options: &[EngineOption],
    castling_mode: CastlingMode,
) -> Result<UciEngine, GameError> {
    let mut engine = UciEngine::spawn(PathBuf::from(path)).await?;
    match tokio::time::timeout(Duration::from_secs(10), engine.init_uci()).await {
        Ok(result) => {
            if let Err(error) = result {
                engine.shutdown().await;
                return Err(error);
            }
        }
        Err(_) => {
            engine.shutdown().await;
            return Err(GameError::EngineHandshakeTimeout);
        }
    }
    for opt in options {
        if opt.name == "UCI_Chess960" {
            continue;
        }
        if let Err(error) = engine.set_option(&opt.name, &opt.value).await {
            engine.shutdown().await;
            return Err(error);
        }
    }
    let chess960 = if castling_mode.is_chess960() {
        "true"
    } else {
        "false"
    };
    if let Err(error) = engine.set_option("UCI_Chess960", chess960).await {
        engine.shutdown().await;
        return Err(error);
    }
    Ok(engine)
}

fn spawn_engine_task(
    game_id: &GameId,
    controller: &Arc<RwLock<GameController>>,
    sink: &Arc<dyn GameEventSink>,
) -> tokio::task::JoinHandle<Result<(), GameError>> {
    let game_id_clone = game_id.clone();
    let controller_clone = controller.clone();
    let sink_clone = sink.clone();
    tokio::spawn(async move {
        request_engine_move(&game_id_clone, &controller_clone, sink_clone.as_ref()).await
    })
}

/// True when the engine may claim this turn: the game is in progress, it is
/// the engine's move, nothing is being thought about, and no task is in flight.
fn engine_turn_is_claimable(
    ctrl: &GameController,
    engine_task: &Option<tokio::task::JoinHandle<Result<(), GameError>>>,
) -> bool {
    ctrl.status == GameStatus::Playing
        && ctrl.is_engine_turn()
        && !ctrl.engine_thinking
        && engine_task.is_none()
}

async fn maybe_start_engine(
    controller: &Arc<RwLock<GameController>>,
    engine_task: &Option<tokio::task::JoinHandle<Result<(), GameError>>>,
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
async fn abandon_game(
    controller: &Arc<RwLock<GameController>>,
    game_id: &GameId,
    sink: &dyn GameEventSink,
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
    sink.emit(GameEvent {
        game_id: game_id.clone(),
        generation: ctrl.generation,
        kind: GameEventKind::GameOver(GameOverEvent {
            result,
            moves: ctrl.moves.clone(),
        }),
    });
}

/// One clock tick: detect a timeout (ending the game and publishing the
/// result) or emit the current times. Returns `true` when the game is over
/// and the loop should stop.
pub(crate) async fn tick_clock(
    controller: &Arc<RwLock<GameController>>,
    game_id: &GameId,
    sink: &dyn GameEventSink,
) -> bool {
    let mut ctrl = controller.write().await;

    if ctrl.status != GameStatus::Playing {
        return true;
    }

    if let Some(result) = ctrl.check_timeout() {
        ctrl.end_game(result.clone());
        sink.emit(GameEvent {
            game_id: game_id.clone(),
            generation: ctrl.generation,
            kind: GameEventKind::GameOver(GameOverEvent {
                result,
                moves: ctrl.moves.clone(),
            }),
        });
        return true;
    }

    let (white_time, black_time) = ctrl.get_current_times();
    sink.emit(GameEvent {
        game_id: game_id.clone(),
        generation: ctrl.generation,
        kind: GameEventKind::Clock(ClockUpdateEvent {
            white_time,
            black_time,
        }),
    });

    false
}

/// Quit and reap both engine processes when the game loop ends.
async fn shutdown_engines(controller: &Arc<RwLock<GameController>>) {
    let (white, black) = {
        let ctrl = controller.read().await;
        (ctrl.white_engine.clone(), ctrl.black_engine.clone())
    };
    if let Some(engine) = white {
        engine.lock().await.shutdown().await;
    }
    if let Some(engine) = black {
        engine.lock().await.shutdown().await;
    }
}

/// Awaits the in-flight engine task, if any; pends forever when there is
/// none, so the `select!` keeps listening on the other channels.
async fn await_engine_task(
    task: &mut Option<tokio::task::JoinHandle<Result<(), GameError>>>,
) -> Option<Result<Result<(), GameError>, tokio::task::JoinError>> {
    match task {
        Some(task) => Some(task.await),
        None => {
            std::future::pending::<Option<Result<Result<(), GameError>, tokio::task::JoinError>>>()
                .await
        }
    }
}

pub(crate) async fn game_loop(
    game_id: GameId,
    controller: Arc<RwLock<GameController>>,
    sink: Arc<dyn GameEventSink>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut move_notify_rx: tokio::sync::mpsc::Receiver<()>,
) {
    let mut clock_interval = interval(Duration::from_millis(100));
    let mut engine_task: Option<tokio::task::JoinHandle<Result<(), GameError>>> = None;

    if maybe_start_engine(&controller, &engine_task).await {
        engine_task = Some(spawn_engine_task(&game_id, &controller, &sink));
    }

    loop {
        tokio::select! {
            biased;

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Game {} shutting down", game_id);
                    if let Some(task) = engine_task.take() {
                        task.abort();
                        let _ = task.await;
                    }
                    break;
                }
            }

            result = await_engine_task(&mut engine_task) => {
                engine_task = None;

                match result {
                    Some(Ok(Ok(()))) => {
                        if maybe_start_engine(&controller, &engine_task).await {
                            engine_task = Some(spawn_engine_task(&game_id, &controller, &sink));
                        }
                    }
                    Some(Ok(Err(e))) => {
                        error!("Engine move error: {:?}", e);
                        abandon_game(&controller, &game_id, sink.as_ref()).await;
                        break;
                    }
                    Some(Err(_join_error)) => {
                        abandon_game(&controller, &game_id, sink.as_ref()).await;
                        break;
                    }
                    None => unreachable!(),
                }
            }

            _ = move_notify_rx.recv() => {
                if engine_task.is_none() && maybe_start_engine(&controller, &engine_task).await {
                    engine_task = Some(spawn_engine_task(&game_id, &controller, &sink));
                }
            }

            _ = clock_interval.tick() => {
                if tick_clock(&controller, &game_id, sink.as_ref()).await {
                    break;
                }
            }
        }
    }

    if let Some(task) = engine_task.take() {
        task.abort();
        let _ = task.await;
    }

    shutdown_engines(&controller).await;

    info!("Game loop ended for {}", game_id);
}

/// The data the engine task needs, snapshotted under one read lock: which
/// engine to ask, how to ask it, and the generation the answer must still
/// apply to.
struct EngineRequest {
    engine: Arc<Mutex<UciEngine>>,
    go_mode: GoMode,
    initial_fen: String,
    moves: Vec<String>,
    generation: u64,
}

async fn collect_engine_request(
    controller: &Arc<RwLock<GameController>>,
) -> Result<Option<EngineRequest>, GameError> {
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
        None => return Err(GameError::EngineNotInitialized),
    };

    let go = match player_config {
        PlayerConfig::Engine { go, .. } => go,
        _ => return Err(GameError::NotEngineTurn),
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

/// Apply a move and publish the `Move` event, plus `GameOver` if the move (or
/// a queued premove) ended the game.
fn apply_move_and_emit(
    ctrl: &mut GameController,
    game_id: &str,
    uci: &str,
    sink: &dyn GameEventSink,
) -> Result<(), GameError> {
    let _ = ctrl.apply_move_with_premove_events(uci, game_id, sink)?;

    if let GameStatus::Finished { result } = &ctrl.status {
        sink.emit(GameEvent {
            game_id: game_id.to_string(),
            generation: ctrl.generation,
            kind: GameEventKind::GameOver(GameOverEvent {
                result: result.clone(),
                moves: ctrl.moves.clone(),
            }),
        });
    }

    Ok(())
}

/// Try a polyglot book move first (only for engine turns with a loaded
/// book). Returns `true` when the request is handled — either a book move
/// was applied, or the game moved on in the meantime.
async fn try_apply_book_move(
    game_id: &str,
    controller: &Arc<RwLock<GameController>>,
    sink: &dyn GameEventSink,
) -> Result<bool, GameError> {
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

    apply_move_and_emit(&mut ctrl, game_id, &book_uci, sink).map(|_| true)
}

/// True when an engine reply captured under `request` still applies: the
/// game is in progress and nothing has moved or been taken back since the
/// request was snapshotted. The generation, not the turn: an even-ply
/// take-back restores the turn the request was made for, so a turn check
/// would wrongly apply the stale reply (R-46/R-47).
fn engine_reply_is_current(ctrl: &GameController, request: &EngineRequest) -> bool {
    ctrl.status == GameStatus::Playing && ctrl.generation == request.generation
}

pub(crate) async fn request_engine_move(
    game_id: &str,
    controller: &Arc<RwLock<GameController>>,
    sink: &dyn GameEventSink,
) -> Result<(), GameError> {
    if try_apply_book_move(game_id, controller, sink).await? {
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

    apply_move_and_emit(&mut ctrl, game_id, &best_move, sink)
}

#[cfg(test)]
mod tests {
    use polyglot_book_rs::PolyglotBook;

    use super::*;
    use crate::{events::NoopEventSink, testutil::*};

    #[tokio::test]
    async fn engine_log_serializes_to_the_webview_wire_format() {
        let logs = vec![
            EngineLog::Gui("uci\n".to_string()),
            EngineLog::Engine("uciok\n".to_string()),
        ];
        let json = serde_json::to_string(&logs).unwrap();
        assert_eq!(
            json,
            r#"[{"type":"gui","value":"uci\n"},{"type":"engine","value":"uciok\n"}]"#
        );
    }

    #[tokio::test]
    async fn maybe_start_engine_gates_on_game_state() {
        let no_task: Option<tokio::task::JoinHandle<Result<(), GameError>>> = None;

        let hvh = Arc::new(RwLock::new(controller(hvh_config())));
        assert!(!maybe_start_engine(&hvh, &no_task).await);

        let engine_turn = Arc::new(RwLock::new(controller(GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        })));
        assert!(maybe_start_engine(&engine_turn, &no_task).await);

        assert!(!maybe_start_engine(&engine_turn, &no_task).await);

        let idle = Arc::new(RwLock::new(controller(GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        })));
        let task = tokio::spawn(async { Ok::<(), GameError>(()) });
        assert!(!maybe_start_engine(&idle, &Some(task)).await);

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

        let controller = Arc::new(RwLock::new(controller(hvh_config())));
        {
            let mut ctrl = controller.write().await;
            ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
            ctrl.polyglot_max_ply = 40;
            ctrl.engine_thinking = true;
        }

        request_engine_move("g1", &controller, &NoopEventSink)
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

        request_engine_move("g1", &controller, &NoopEventSink)
            .await
            .unwrap();

        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        drop(ctrl);
        drop(tmp);
    }

    #[tokio::test]
    async fn book_move_is_discarded_after_an_even_ply_take_back() {
        let (tmp, path) = startpos_e4_book();

        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(hvh_config());
            ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
            ctrl.polyglot_max_ply = 40;
            ctrl
        }));

        let guard = controller.write().await;
        let book_controller = controller.clone();
        let book = tokio::spawn(async move {
            try_apply_book_move("g1", &book_controller, &NoopEventSink).await
        });
        tokio::task::yield_now().await;
        let take_back_controller = controller.clone();
        let take_back = tokio::spawn(async move {
            let mut ctrl = take_back_controller.write().await;
            ctrl.apply_move("e2e4").unwrap();
            ctrl.apply_move("e7e5").unwrap();
            ctrl.take_back_move(Some(0)).unwrap();
        });
        drop(guard);

        let handled = book.await.unwrap().unwrap();
        take_back.await.unwrap();

        assert!(handled, "the book path reports the request as handled");
        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        assert_eq!(ctrl.position.turn(), Color::White);
        drop(ctrl);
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

        let mut engine =
            spawn_configured_engine(script.to_str().unwrap(), &options, CastlingMode::Standard)
                .await
                .unwrap();
        let log = engine_log_containing(&log, "setoption name UCI_Chess960 value false").await;
        engine.shutdown().await;

        assert!(log.lines().any(|l| l == "setoption name OwnBook value on"));
        let chess960: Vec<&str> = log
            .lines()
            .filter(|l| l.starts_with("setoption name UCI_Chess960"))
            .collect();
        assert_eq!(chess960, vec!["setoption name UCI_Chess960 value false"]);

        let dir960 = tempfile::tempdir().unwrap();
        let (script960, log960) = fake_engine_script(dir960.path());
        let mut engine960 =
            spawn_configured_engine(script960.to_str().unwrap(), &[], CastlingMode::Chess960)
                .await
                .unwrap();
        let log960 = engine_log_containing(&log960, "setoption name UCI_Chess960 value true").await;
        engine960.shutdown().await;

        assert!(log960
            .lines()
            .any(|l| l == "setoption name UCI_Chess960 value true"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_applies_engine_bestmove() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());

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

        request_engine_move("g1", &controller, &NoopEventSink)
            .await
            .unwrap();

        let ctrl = controller.read().await;
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.moves[0].san, "e4");
        assert!(!ctrl.engine_thinking);
        drop(ctrl);

        let log = engine_log_containing(&log, "go depth 20").await;
        assert!(log.lines().any(|l| l.starts_with("position fen ")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_uses_clock_time_for_go_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());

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

        request_engine_move("g1", &controller, &NoopEventSink)
            .await
            .unwrap();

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

        request_engine_move("g1", &controller, &NoopEventSink)
            .await
            .unwrap();

        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        drop(ctrl);

        let log = engine_log_containing(&log, "uci").await;
        assert!(log.lines().any(|l| l == "uci"));
        assert!(!log.lines().any(|l| l.starts_with("position ")));
        assert!(!log.lines().any(|l| l.starts_with("go ")));
    }

    #[tokio::test]
    async fn request_engine_move_requires_an_engine() {
        let config = GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        };
        let controller = Arc::new(RwLock::new(controller(config)));

        let err = request_engine_move("g1", &controller, &NoopEventSink)
            .await
            .unwrap_err();
        assert!(matches!(err, GameError::EngineNotInitialized));
    }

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

    #[cfg(unix)]
    #[tokio::test]
    async fn game_loop_abandons_when_engine_task_fails() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("flaky-engine.sh");
        write_script(
            &script,
            "#!/bin/sh\n\
             while read -r cmd; do\n\
             \tcase \"$cmd\" in\n\
             \tuci) printf 'id name Flaky\\nuciok\\n' ;;\n\
             \tisready) printf 'readyok\\n' ;;\n\
             \tgo*) exit 0 ;;\n\
             \tesac\n\
             \tdone\n",
        );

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
        let sink: Arc<dyn GameEventSink> = Arc::new(NoopEventSink);

        let loop_handle = tokio::spawn(game_loop(
            "g1".to_string(),
            controller.clone(),
            sink,
            shutdown_rx,
            move_rx,
        ));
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
        drop(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sending_to_an_exited_engine_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = fake_engine_script(dir.path());
        let mut engine = UciEngine::spawn(script).await.unwrap();
        engine.send("quit").await.unwrap();
        engine.child.wait().await.unwrap();
        assert!(engine.send("isready").await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn game_loop_stops_engines_on_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());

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
        let sink: Arc<dyn GameEventSink> = Arc::new(NoopEventSink);

        let loop_handle = tokio::spawn(game_loop(
            "g1".to_string(),
            controller.clone(),
            sink,
            shutdown_rx,
            move_rx,
        ));

        for _ in 0..40 {
            if controller.read().await.moves.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        shutdown_tx.send(true).unwrap();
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
        drop(dir);
    }
}

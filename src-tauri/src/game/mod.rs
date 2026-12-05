use std::sync::Arc;

use dashmap::DashMap;
use log::info;
use shakmaty::{fen::Fen, CastlingMode, EnPassantMode};
use tauri::{AppHandle, Runtime};
use tauri_specta::Event;
use tokio::{
    sync::{watch, Mutex, RwLock},
    time::Duration,
};

use crate::{
    engine::EngineLog,
    error::Error,
};

mod book;
mod controller;
mod engine;
#[cfg(test)]
mod testutil;
mod types;

pub use types::*;
pub(crate) use book::{apply_opening_book, try_polyglot_book_move, OpeningBookResult};
pub(crate) use controller::GameController;
pub(crate) use engine::{game_loop, spawn_configured_engine};



pub struct GameManager {
    games: DashMap<GameId, Arc<RwLock<GameController>>>,
}

impl GameManager {
    pub fn new() -> Self {
        Self {
            games: DashMap::new(),
        }
    }

    pub async fn start_game<R: Runtime>(
        &self,
        game_id: GameId,
        config: GameConfig,
        app: AppHandle<R>,
    ) -> Result<GameState, Error> {
        if let Some((_, old_game)) = self.games.remove(&game_id) {
            let mut game = old_game.write().await;
            if let Some(tx) = game.shutdown_tx.take() {
                let _ = tx.send(true);
            }
        }

        let OpeningBookResult {
            config,
            polyglot_book,
            polyglot_max_ply,
        } = apply_opening_book(config)?;
        let castling_mode = CastlingMode::detect(
            config
                .clone()
                .initial_fen
                .unwrap_or_default()
                .parse::<Fen>()
                .unwrap_or_default()
                .as_setup(),
        );

        let mut controller = GameController::new(game_id.clone(), config.clone())?;
        controller.polyglot_book = polyglot_book;
        controller.polyglot_max_ply = polyglot_max_ply;

        if let PlayerConfig::Engine {
            path,
            options,
            ..
        } = &config.white
        {
            let engine = spawn_configured_engine(path, options, castling_mode).await?;
            controller.white_engine = Some(Arc::new(Mutex::new(engine)));
        }

        if let PlayerConfig::Engine {
            path,
            options,
            ..
        } = &config.black
        {
            let engine = spawn_configured_engine(path, options, castling_mode).await?;
            controller.black_engine = Some(Arc::new(Mutex::new(engine)));
        }

        controller.reset_clock();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        controller.shutdown_tx = Some(shutdown_tx);

        let (move_notify_tx, move_notify_rx) = tokio::sync::mpsc::channel(1);
        controller.move_notify_tx = Some(move_notify_tx);

        let state = controller.get_state();
        let controller = Arc::new(RwLock::new(controller));
        self.games.insert(game_id.clone(), controller.clone());

        tokio::spawn(game_loop(
            game_id,
            controller,
            shutdown_rx,
            move_notify_rx,
            app,
        ));

        Ok(state)
    }

    pub async fn get_game_state(&self, game_id: &str) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;
        let controller = game.read().await;
        Ok(controller.get_state())
    }

    pub async fn make_move<R: Runtime>(
        &self,
        game_id: &str,
        uci: &str,
        app: &AppHandle<R>,
    ) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let mut controller = game.write().await;

        if controller.is_engine_turn() {
            return Err(Error::NotHumanTurn);
        }

        let game_move = controller.apply_move(uci)?;
        let (white_time, black_time) = controller.get_current_times();

        GameMoveEvent {
            game_id: game_id.to_string(),
            moves: controller.moves.clone(),
            fen: game_move.fen_after,
            white_time,
            black_time,
        }
        .emit(app)?;

        if let GameStatus::Finished { result } = &controller.status {
            GameOverEvent {
                game_id: game_id.to_string(),
                result: result.clone(),
                moves: controller.moves.clone(),
            }
            .emit(app)?;
        } else if let Some(tx) = &controller.move_notify_tx {
            let _ = tx.try_send(());
        }

        Ok(controller.get_state())
    }

    pub async fn take_back_move<R: Runtime>(
        &self,
        game_id: &str,
        ply: Option<usize>,
        app: &AppHandle<R>,
    ) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let mut controller = game.write().await;

        controller.take_back_move(ply)?;

        let (white_time, black_time) = controller.get_current_times();
        let fen = Fen::from_position(&controller.position, EnPassantMode::Legal).to_string();

        GameMoveEvent {
            game_id: game_id.to_string(),
            moves: controller.moves.clone(),
            fen,
            white_time,
            black_time,
        }
        .emit(app)?;

        if let GameStatus::Finished { result } = &controller.status {
            GameOverEvent {
                game_id: game_id.to_string(),
                result: result.clone(),
                moves: controller.moves.clone(),
            }
            .emit(app)?;
        } else if controller.is_engine_turn() {
            if let Some(tx) = &controller.move_notify_tx {
                let _ = tx.try_send(());
            }
        }

        Ok(controller.get_state())
    }

    pub async fn resign<R: Runtime>(
        &self,
        game_id: &str,
        color: &str,
        app: &AppHandle<R>,
    ) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let mut controller = game.write().await;

        let result = match color {
            "white" => GameResult::BlackWins {
                reason: GameEndReason::Resignation,
            },
            "black" => GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            },
            _ => return Err(Error::InvalidColor(color.to_string())),
        };

        controller.end_game(result.clone());

        GameOverEvent {
            game_id: game_id.to_string(),
            result,
            moves: controller.moves.clone(),
        }
        .emit(app)?;

        Ok(controller.get_state())
    }

    pub async fn abort_game(&self, game_id: &str) -> Result<(), Error> {
        if let Some((_, game)) = self.games.remove(game_id) {
            let mut controller = game.write().await;
            if let Some(tx) = controller.shutdown_tx.take() {
                let _ = tx.send(true);
            }

            if let Some(engine) = &controller.white_engine {
                let mut proc = engine.lock().await;
                let _ = proc.quit().await;
            }
            if let Some(engine) = &controller.black_engine {
                let mut proc = engine.lock().await;
                let _ = proc.quit().await;
            }
        }
        Ok(())
    }

    pub async fn get_engine_logs(
        &self,
        game_id: &str,
        color: &str,
    ) -> Result<Vec<EngineLog>, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let controller = game.read().await;

        let engine = match color {
            "white" => &controller.white_engine,
            "black" => &controller.black_engine,
            _ => return Err(Error::InvalidColor(color.to_string())),
        };

        if let Some(engine_arc) = engine {
            let engine = engine_arc.lock().await;
            Ok(engine.get_logs())
        } else {
            Ok(Vec::new())
        }
    }
}

impl Default for GameManager {
    fn default() -> Self {
        Self::new()
    }
}

#[tauri::command]
#[specta::specta]
pub async fn start_game(
    game_id: String,
    config: GameConfig,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    info!("Starting game with ID {}", game_id);
    state.game_manager.start_game(game_id, config, app).await
}

#[tauri::command]
#[specta::specta]
pub async fn get_game_state(
    game_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state.game_manager.get_game_state(&game_id).await
}

#[tauri::command]
#[specta::specta]
pub async fn make_game_move(
    game_id: String,
    uci: String,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state.game_manager.make_move(&game_id, &uci, &app).await
}

#[tauri::command]
#[specta::specta]
pub async fn take_back_game_move(
    game_id: String,
    ply: Option<u32>,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state
        .game_manager
        .take_back_move(&game_id, ply.map(|ply| ply as usize), &app)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn resign_game(
    game_id: String,
    color: String,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state.game_manager.resign(&game_id, &color, &app).await
}

#[tauri::command]
#[specta::specta]
pub async fn abort_game(
    game_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<(), Error> {
    state.game_manager.abort_game(&game_id).await
}

#[tauri::command]
#[specta::specta]
pub async fn get_game_engine_logs(
    game_id: String,
    color: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<EngineLog>, Error> {
    state.game_manager.get_engine_logs(&game_id, &color).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;
    use tauri::Manager;

    use super::*;
    use crate::game::testutil::*;


    #[tokio::test]
    async fn abort_game_command_removes_game() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        app.state::<crate::AppState>()
            .game_manager
            .start_game("g1".to_string(), hvh_config(), handle)
            .await
            .unwrap();

        abort_game("g1".to_string(), app.state()).await.unwrap();

        let err = get_game_state("g1".to_string(), app.state()).await.unwrap_err();
        assert!(matches!(err, Error::GameNotFound(id) if id == "g1"));
    }

    #[tokio::test]
    async fn get_game_engine_logs_command_propagates_errors() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        app.state::<crate::AppState>()
            .game_manager
            .start_game("g1".to_string(), hvh_config(), handle)
            .await
            .unwrap();

        // human-vs-human game: no engines, but the lookup must succeed
        assert!(
            get_game_engine_logs("g1".to_string(), "white".to_string(), app.state())
                .await
                .unwrap()
                .is_empty()
        );

        // an invalid color must error, not silently return an empty log list
        let err = get_game_engine_logs("g1".to_string(), "red".to_string(), app.state())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidColor(c) if c == "red"));

        // an unknown game must error
        let err = get_game_engine_logs("nope".to_string(), "white".to_string(), app.state())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::GameNotFound(_)));
    }

    // ---------- GameManager (no Tauri runtime needed) ----------

    #[test]
    fn game_manager_starts_empty() {
        assert_eq!(GameManager::new().games.len(), 0);
        assert_eq!(GameManager::default().games.len(), 0);
    }

    #[tokio::test]
    async fn get_game_state_unknown_game_errors() {
        let manager = GameManager::new();
        let err = manager.get_game_state("nope").await.unwrap_err();
        assert!(matches!(err, Error::GameNotFound(id) if id == "nope"));
    }

    #[tokio::test]
    async fn get_game_state_returns_stored_controller() {
        let manager = GameManager::new();
        manager.games.insert(
            "g1".to_string(),
            Arc::new(RwLock::new(controller(hvh_config()))),
        );
        let state = manager.get_game_state("g1").await.unwrap();
        assert_eq!(state.game_id, "test-game");
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
    }

    #[tokio::test]
    async fn get_engine_logs_empty_for_human_players() {
        let manager = GameManager::new();
        manager.games.insert(
            "g1".to_string(),
            Arc::new(RwLock::new(controller(hvh_config()))),
        );
        assert!(manager.get_engine_logs("g1", "white").await.unwrap().is_empty());
        assert!(manager.get_engine_logs("g1", "black").await.unwrap().is_empty());
        let err = manager.get_engine_logs("g1", "red").await.unwrap_err();
        assert!(matches!(err, Error::InvalidColor(c) if c == "red"));
    }

    // ---------- GameManager with mock Tauri app ----------

    #[tokio::test]
    async fn integration_start_game_and_make_move_emit_game_move_event() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        let state = manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
        assert_eq!(state.status, GameStatus::Playing);
        assert_eq!(state.initial_fen, START_FEN);

        let captured: Arc<StdMutex<Vec<GameMoveEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameMoveEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.make_move("g1", "e2e4", &handle).await.unwrap();
        assert_eq!(state.ply, 1);
        assert_eq!(state.turn, "black");
        assert_eq!(state.current_fen, AFTER_E4_FEN);

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].game_id, "g1");
        assert_eq!(captured[0].moves.len(), 1);
        assert_eq!(captured[0].moves[0].san, "e4");
        assert_eq!(captured[0].fen, AFTER_E4_FEN);
    }

    #[tokio::test]
    async fn integration_fools_mate_emits_game_over_event() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameOverEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        for uci in FOOLS_MATE {
            manager.make_move("g1", uci, &handle).await.unwrap();
        }

        let state = manager.get_game_state("g1").await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Checkmate
                }
            }
        );

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].result,
            GameResult::BlackWins {
                reason: GameEndReason::Checkmate
            }
        );
        assert_eq!(captured[0].moves.len(), 4);
    }

    #[tokio::test]
    async fn integration_take_back_move_emits_event() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        manager.make_move("g1", "e2e4", &handle).await.unwrap();

        let captured: Arc<StdMutex<Vec<GameMoveEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameMoveEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.take_back_move("g1", None, &handle).await.unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.current_fen, START_FEN);

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(captured[0].moves.is_empty());
        assert_eq!(captured[0].fen, START_FEN);
    }

    #[tokio::test]
    async fn integration_resign_ends_game_and_emits_game_over() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameOverEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.resign("g1", "white", &handle).await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Resignation
                }
            }
        );

        let err = manager.resign("g1", "red", &handle).await.unwrap_err();
        assert!(matches!(err, Error::InvalidColor(c) if c == "red"));

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].result,
            GameResult::BlackWins {
                reason: GameEndReason::Resignation
            }
        );
    }

    #[tokio::test]
    async fn integration_resign_black_ends_with_white_wins() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameOverEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.resign("g1", "black", &handle).await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::WhiteWins {
                    reason: GameEndReason::Resignation
                }
            }
        );

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].result,
            GameResult::WhiteWins {
                reason: GameEndReason::Resignation
            }
        );
    }

    #[tokio::test]
    async fn integration_make_move_rejected_on_engine_turn() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        // engine config without spawning: insert the controller directly
        let config = GameConfig {
            white: engine("Stockfish"),
            black: human("Human"),
            ..hvh_config()
        };
        manager.games.insert(
            "g1".to_string(),
            Arc::new(RwLock::new(GameController::new("g1".to_string(), config).unwrap())),
        );

        let err = manager.make_move("g1", "e2e4", &handle).await.unwrap_err();
        assert!(matches!(err, Error::NotHumanTurn));
    }

    #[tokio::test]
    async fn integration_abort_game_removes_game() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        // keep a receiver on the old controller's shutdown channel so the test
        // observes the game loop actually being signaled to stop
        let old_controller = manager.games.get("g1").unwrap().clone();
        let mut shutdown_rx = {
            let ctrl = old_controller.read().await;
            ctrl.shutdown_tx
                .as_ref()
                .expect("shutdown channel should be installed")
                .subscribe()
        };

        assert!(manager.abort_game("g1").await.is_ok());

        tokio::time::timeout(Duration::from_secs(2), shutdown_rx.changed())
            .await
            .expect("abort did not signal shutdown within 2s")
            .expect("shutdown receiver failed");
        assert!(*shutdown_rx.borrow());

        let err = manager.get_game_state("g1").await.unwrap_err();
        assert!(matches!(err, Error::GameNotFound(id) if id == "g1"));
    }

    #[tokio::test]
    async fn integration_clock_updates_are_emitted() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(600_000, 0));
        manager
            .start_game("g1".to_string(), config, handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<ClockUpdateEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            ClockUpdateEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        // the game loop ticks every 100ms; give it several ticks
        tokio::time::sleep(Duration::from_millis(500)).await;

        let captured = captured.lock().unwrap();
        assert!(!captured.is_empty(), "expected clock update events");
        assert!(captured[0].white_time.is_some());
        assert!(captured[0].black_time.is_some());
    }

    #[tokio::test]
    async fn integration_start_game_replaces_existing_game() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        manager.make_move("g1", "e2e4", &handle).await.unwrap();

        // keep a receiver on the replaced controller's shutdown channel
        let old_controller = manager.games.get("g1").unwrap().clone();
        let mut shutdown_rx = {
            let ctrl = old_controller.read().await;
            ctrl.shutdown_tx
                .as_ref()
                .expect("shutdown channel should be installed")
                .subscribe()
        };

        // starting the same id again replaces (and shuts down) the old game
        let state = manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.current_fen, START_FEN);

        // the replaced game's loop must have been signaled to stop
        tokio::time::timeout(Duration::from_secs(2), shutdown_rx.changed())
            .await
            .expect("replacement did not signal shutdown within 2s")
            .expect("shutdown receiver failed");
        assert!(*shutdown_rx.borrow());
    }
}

use std::sync::Arc;

use dashmap::DashMap;
use shakmaty::{fen::Fen, CastlingMode, EnPassantMode};
use tokio::sync::{watch, Mutex, RwLock};

use crate::{
    book::apply_opening_book,
    clock::{GameClock, SystemClock},
    controller::GameController,
    engine::{game_loop, spawn_configured_engine, tick_clock, EngineLog},
    error::GameError,
    events::{GameEvent, GameEventKind, GameEventSink},
    types::*,
};

struct GameEntry {
    controller: Arc<RwLock<GameController>>,
    sink: Arc<dyn GameEventSink>,
    shutdown_tx: watch::Sender<bool>,
    loop_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl GameEntry {
    /// Signal the game loop, wait for it to stop and for its engines to be
    /// quit/killed/reaped.
    async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let mut task = self.loop_task.lock().await;
        if let Some(handle) = task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for GameEntry {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub struct GameManager {
    games: DashMap<GameId, Arc<GameEntry>>,
    clock: Arc<dyn GameClock>,
}

impl GameManager {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Create a manager whose controllers read time from `clock`. Used by
    /// tests and deterministic embeddings.
    pub fn with_clock(clock: Arc<dyn GameClock>) -> Self {
        Self {
            games: DashMap::new(),
            clock,
        }
    }

    fn get_entry(&self, game_id: &str) -> Result<Arc<GameEntry>, GameError> {
        self.games
            .get(game_id)
            .map(|entry| Arc::clone(entry.value()))
            .ok_or_else(|| GameError::GameNotFound(game_id.to_string()))
    }

    pub async fn start_game(
        &self,
        game_id: GameId,
        config: GameConfig,
        sink: Arc<dyn GameEventSink>,
    ) -> Result<GameState, GameError> {
        if let Some((_, old_game)) = self.games.remove(&game_id) {
            old_game.shutdown().await;
        }

        let crate::book::OpeningBookResult {
            config,
            polyglot_book,
            polyglot_max_ply,
        } = apply_opening_book(config)?;
        let castling_mode = CastlingMode::detect(
            config
                .initial_fen
                .clone()
                .unwrap_or_default()
                .parse::<Fen>()
                .unwrap_or_default()
                .as_setup(),
        );

        let mut controller =
            GameController::new_with_clock(game_id.clone(), config.clone(), self.clock.clone())?;
        controller.polyglot_book = polyglot_book;
        controller.polyglot_max_ply = polyglot_max_ply;

        if let PlayerConfig::Engine { path, options, .. } = &config.white {
            let engine = spawn_configured_engine(path, options, castling_mode).await?;
            controller.white_engine = Some(Arc::new(Mutex::new(engine)));
        }

        if let PlayerConfig::Engine { path, options, .. } = &config.black {
            match spawn_configured_engine(path, options, castling_mode).await {
                Ok(engine) => controller.black_engine = Some(Arc::new(Mutex::new(engine))),
                Err(error) => {
                    if let Some(white) = controller.white_engine.take() {
                        white.lock().await.shutdown().await;
                    }
                    return Err(error);
                }
            }
        }

        controller.reset_clock();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        controller.shutdown_tx = Some(shutdown_tx.clone());

        let (move_notify_tx, move_notify_rx) = tokio::sync::mpsc::channel(1);
        controller.move_notify_tx = Some(move_notify_tx);

        let state = controller.get_state();
        let controller = Arc::new(RwLock::new(controller));

        let loop_task = tokio::spawn(game_loop(
            game_id.clone(),
            controller.clone(),
            sink.clone(),
            shutdown_rx,
            move_notify_rx,
        ));

        let entry = Arc::new(GameEntry {
            controller,
            sink,
            shutdown_tx,
            loop_task: Mutex::new(Some(loop_task)),
        });
        self.games.insert(game_id, entry);

        Ok(state)
    }

    pub async fn get_game_state(&self, game_id: &str) -> Result<GameState, GameError> {
        let entry = self.get_entry(game_id)?;
        let controller = entry.controller.read().await;
        Ok(controller.get_state())
    }

    pub async fn make_move(&self, game_id: &str, uci: &str) -> Result<GameState, GameError> {
        let entry = self.get_entry(game_id)?;
        let mut controller = entry.controller.write().await;

        if controller.is_engine_turn() {
            return Err(GameError::NotHumanTurn);
        }

        controller.apply_move_with_premove_events(uci, game_id, entry.sink.as_ref())?;

        if let GameStatus::Finished { result } = &controller.status {
            entry.sink.emit(GameEvent {
                game_id: game_id.to_string(),
                generation: controller.generation,
                kind: GameEventKind::GameOver(GameOverEvent {
                    result: result.clone(),
                    moves: controller.moves.clone(),
                }),
            });
        } else if let Some(tx) = &controller.move_notify_tx {
            let _ = tx.try_send(());
        }

        Ok(controller.get_state())
    }

    pub async fn take_back_move(
        &self,
        game_id: &str,
        ply: Option<usize>,
    ) -> Result<GameState, GameError> {
        let entry = self.get_entry(game_id)?;
        let mut controller = entry.controller.write().await;

        controller.take_back_move(ply)?;

        let (white_time, black_time) = controller.get_current_times();
        let fen = Fen::from_position(&controller.position, EnPassantMode::Legal).to_string();

        entry.sink.emit(GameEvent {
            game_id: game_id.to_string(),
            generation: controller.generation,
            kind: GameEventKind::Move(GameMoveEvent {
                moves: controller.moves.clone(),
                fen,
                white_time,
                black_time,
            }),
        });

        if let GameStatus::Finished { result } = &controller.status {
            entry.sink.emit(GameEvent {
                game_id: game_id.to_string(),
                generation: controller.generation,
                kind: GameEventKind::GameOver(GameOverEvent {
                    result: result.clone(),
                    moves: controller.moves.clone(),
                }),
            });
        } else if controller.is_engine_turn() {
            if let Some(tx) = &controller.move_notify_tx {
                let _ = tx.try_send(());
            }
        }

        Ok(controller.get_state())
    }

    pub async fn resign(&self, game_id: &str, color: &str) -> Result<GameState, GameError> {
        let entry = self.get_entry(game_id)?;
        let mut controller = entry.controller.write().await;

        let result = match color {
            "white" => GameResult::BlackWins {
                reason: GameEndReason::Resignation,
            },
            "black" => GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            },
            _ => return Err(GameError::InvalidColor(color.to_string())),
        };

        controller.end_game(result.clone());

        entry.sink.emit(GameEvent {
            game_id: game_id.to_string(),
            generation: controller.generation,
            kind: GameEventKind::GameOver(GameOverEvent {
                result,
                moves: controller.moves.clone(),
            }),
        });

        Ok(controller.get_state())
    }

    /// End the game by draw agreement and publish the result.
    pub async fn declare_draw(&self, game_id: &str) -> Result<GameState, GameError> {
        let entry = self.get_entry(game_id)?;
        let mut controller = entry.controller.write().await;

        let result = GameResult::Draw {
            reason: DrawReason::Agreement,
        };
        controller.end_game(result.clone());

        entry.sink.emit(GameEvent {
            game_id: game_id.to_string(),
            generation: controller.generation,
            kind: GameEventKind::GameOver(GameOverEvent {
                result,
                moves: controller.moves.clone(),
            }),
        });

        Ok(controller.get_state())
    }

    /// Queue a move for the side that is *not* to move; it is attempted
    /// immediately after the opponent's next move and discarded if illegal.
    pub async fn set_premove(&self, game_id: &str, uci: &str) -> Result<GameState, GameError> {
        let entry = self.get_entry(game_id)?;
        let mut controller = entry.controller.write().await;
        controller.set_premove(uci)?;
        Ok(controller.get_state())
    }

    pub async fn cancel_premove(&self, game_id: &str) -> Result<GameState, GameError> {
        let entry = self.get_entry(game_id)?;
        let mut controller = entry.controller.write().await;
        controller.cancel_premove();
        Ok(controller.get_state())
    }

    pub async fn abort_game(&self, game_id: &str) -> Result<(), GameError> {
        if let Some((_, game)) = self.games.remove(game_id) {
            game.shutdown().await;
        }
        Ok(())
    }

    pub async fn get_engine_logs(
        &self,
        game_id: &str,
        color: &str,
    ) -> Result<Vec<EngineLog>, GameError> {
        let entry = self.get_entry(game_id)?;
        let controller = entry.controller.read().await;

        let engine = match color {
            "white" => &controller.white_engine,
            "black" => &controller.black_engine,
            _ => return Err(GameError::InvalidColor(color.to_string())),
        };

        if let Some(engine_arc) = engine {
            let engine = engine_arc.lock().await;
            Ok(engine.get_logs())
        } else {
            Ok(Vec::new())
        }
    }

    /// Run one explicit clock check for a game, emitting a clock update or a
    /// timeout `GameOver` event. The background loop calls this every 100 ms;
    /// it is exposed so callers with an injected clock can tick deterministically
    /// and so tests need no sleeps. Returns `true` when the game has ended.
    pub async fn tick_clock(&self, game_id: &str) -> Result<bool, GameError> {
        let entry = self.get_entry(game_id)?;
        let id = game_id.to_string();
        Ok(tick_clock(&entry.controller, &id, entry.sink.as_ref()).await)
    }
}

impl Default for GameManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::mpsc;

    use super::*;
    use crate::{
        clock::ManualClock,
        events::{channel_sink, NoopEventSink},
        testutil::*,
    };

    fn drain_events(rx: &mut mpsc::Receiver<GameEvent>) -> Vec<GameEvent> {
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        events
    }

    fn insert_controller(manager: &GameManager, id: &str, ctrl: GameController) {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let entry = Arc::new(GameEntry {
            controller: Arc::new(RwLock::new(ctrl)),
            sink: Arc::new(NoopEventSink),
            shutdown_tx,
            loop_task: Mutex::new(None),
        });
        manager.games.insert(id.to_string(), entry);
    }

    #[test]
    fn game_manager_starts_empty() {
        assert_eq!(GameManager::new().games.len(), 0);
        assert_eq!(GameManager::default().games.len(), 0);
    }

    #[tokio::test]
    async fn get_game_state_unknown_game_errors() {
        let manager = GameManager::new();
        let err = manager.get_game_state("nope").await.unwrap_err();
        assert!(matches!(err, GameError::GameNotFound(id) if id == "nope"));
    }

    #[tokio::test]
    async fn get_game_state_returns_stored_controller() {
        let manager = GameManager::new();
        insert_controller(&manager, "g1", controller(hvh_config()));
        let state = manager.get_game_state("g1").await.unwrap();
        assert_eq!(state.game_id, "test-game");
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
    }

    #[tokio::test]
    async fn get_engine_logs_empty_for_human_players() {
        let manager = GameManager::new();
        insert_controller(&manager, "g1", controller(hvh_config()));
        assert!(manager
            .get_engine_logs("g1", "white")
            .await
            .unwrap()
            .is_empty());
        assert!(manager
            .get_engine_logs("g1", "black")
            .await
            .unwrap()
            .is_empty());
        let err = manager.get_engine_logs("g1", "red").await.unwrap_err();
        assert!(matches!(err, GameError::InvalidColor(c) if c == "red"));
    }

    #[tokio::test]
    async fn start_game_and_make_move_emit_game_move_event() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();

        let state = manager
            .start_game("g1".to_string(), hvh_config(), sink.clone())
            .await
            .unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
        assert_eq!(state.status, GameStatus::Playing);
        assert_eq!(state.initial_fen, START_FEN);

        let state = manager.make_move("g1", "e2e4").await.unwrap();
        assert_eq!(state.ply, 1);
        assert_eq!(state.turn, "black");
        assert_eq!(state.current_fen, AFTER_E4_FEN);

        let events = drain_events(&mut rx);
        let moves: Vec<&GameEvent> = events
            .iter()
            .filter(|event| matches!(event.kind, GameEventKind::Move(_)))
            .collect();
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].game_id, "g1");
        assert_eq!(moves[0].generation, 1);
        let GameEventKind::Move(payload) = &moves[0].kind else {
            unreachable!()
        };
        assert_eq!(payload.moves.len(), 1);
        assert_eq!(payload.moves[0].san, "e4");
        assert_eq!(payload.fen, AFTER_E4_FEN);
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn fools_mate_emits_game_over_event() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();

        for uci in FOOLS_MATE {
            manager.make_move("g1", uci).await.unwrap();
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

        let events = drain_events(&mut rx);
        let over: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.kind {
                GameEventKind::GameOver(payload) => Some((event, payload)),
                _ => None,
            })
            .collect();
        assert_eq!(over.len(), 1);
        assert_eq!(
            over[0].1.result,
            GameResult::BlackWins {
                reason: GameEndReason::Checkmate
            }
        );
        assert_eq!(over[0].1.moves.len(), 4);
        assert_eq!(over[0].0.generation, 4);
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn take_back_move_emits_event() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();
        manager.make_move("g1", "e2e4").await.unwrap();
        drain_events(&mut rx);

        let state = manager.take_back_move("g1", None).await.unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.current_fen, START_FEN);

        let events = drain_events(&mut rx);
        let moves: Vec<_> = events
            .iter()
            .filter(|event| matches!(event.kind, GameEventKind::Move(_)))
            .collect();
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].generation, 2);
        let GameEventKind::Move(payload) = &moves[0].kind else {
            unreachable!()
        };
        assert!(payload.moves.is_empty());
        assert_eq!(payload.fen, START_FEN);
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn resign_ends_game_and_emits_game_over() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();

        let state = manager.resign("g1", "white").await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Resignation
                }
            }
        );

        let err = manager.resign("g1", "red").await.unwrap_err();
        assert!(matches!(err, GameError::InvalidColor(c) if c == "red"));

        let events = drain_events(&mut rx);
        let over: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.kind {
                GameEventKind::GameOver(payload) => Some(payload),
                _ => None,
            })
            .collect();
        assert_eq!(over.len(), 1);
        assert_eq!(
            over[0].result,
            GameResult::BlackWins {
                reason: GameEndReason::Resignation
            }
        );
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn resign_black_ends_with_white_wins() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();

        let state = manager.resign("g1", "black").await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::WhiteWins {
                    reason: GameEndReason::Resignation
                }
            }
        );

        let events = drain_events(&mut rx);
        assert!(events.iter().any(|event| matches!(
            &event.kind,
            GameEventKind::GameOver(payload)
                if payload.result
                    == GameResult::WhiteWins {
                        reason: GameEndReason::Resignation
                    }
        )));
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn declare_draw_ends_game_with_agreement() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();
        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();

        let state = manager.declare_draw("g1").await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::Agreement
                }
            }
        );
        let events = drain_events(&mut rx);
        assert!(events.iter().any(|event| matches!(
            &event.kind,
            GameEventKind::GameOver(payload)
                if payload.result
                    == GameResult::Draw {
                        reason: DrawReason::Agreement
                    }
        )));
        assert!(matches!(
            manager.make_move("g1", "e2e4").await,
            Err(GameError::GameNotInProgress)
        ));
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn make_move_rejected_on_engine_turn() {
        let manager = GameManager::new();
        let config = GameConfig {
            white: engine("Stockfish"),
            black: human("Human"),
            ..hvh_config()
        };
        insert_controller(&manager, "g1", controller(config));

        let err = manager.make_move("g1", "e2e4").await.unwrap_err();
        assert!(matches!(err, GameError::NotHumanTurn));
    }

    #[tokio::test]
    async fn abort_game_removes_game_and_signals_shutdown() {
        let (_rx, sink) = channel_sink(64);
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();

        let old_controller = manager.games.get("g1").unwrap().controller.clone();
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
        assert!(matches!(err, GameError::GameNotFound(id) if id == "g1"));
    }

    #[tokio::test]
    async fn clock_updates_are_emitted_with_manual_clock() {
        let clock = Arc::new(ManualClock::new());
        let manager = GameManager::with_clock(clock.clone());
        let (mut rx, sink) = channel_sink(64);

        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(600_000, 0));
        manager
            .start_game("g1".to_string(), config, sink)
            .await
            .unwrap();

        clock.advance(Duration::from_millis(250));
        let over = manager.tick_clock("g1").await.unwrap();
        assert!(!over);

        let events = drain_events(&mut rx);
        assert!(events.iter().any(|event| {
            matches!(
                &event.kind,
                GameEventKind::Clock(payload)
                    if payload.white_time == Some(599_750)
                        && payload.black_time == Some(600_000)
            ) && event.game_id == "g1"
                && event.generation == 0
        }));
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn timed_game_reaches_timeout() {
        let clock = Arc::new(ManualClock::new());
        let manager = GameManager::with_clock(clock.clone());
        let (mut rx, sink) = channel_sink(64);

        let mut config = hvh_config();
        config.white_time_control = Some(tc(1_000, 0));
        config.black_time_control = Some(tc(1_000, 0));
        manager
            .start_game("g1".to_string(), config, sink)
            .await
            .unwrap();

        clock.advance(Duration::from_millis(1_000));
        assert!(manager.tick_clock("g1").await.unwrap());

        let state = manager.get_game_state("g1").await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Timeout
                }
            }
        );
        assert_eq!(state.white_time, Some(0));

        let events = drain_events(&mut rx);
        let over: Vec<_> = events
            .iter()
            .filter(|event| matches!(event.kind, GameEventKind::GameOver(_)))
            .collect();
        assert_eq!(over.len(), 1);
        assert_eq!(over[0].generation, 0);
        let GameEventKind::GameOver(payload) = &over[0].kind else {
            unreachable!()
        };
        assert_eq!(
            payload.result,
            GameResult::BlackWins {
                reason: GameEndReason::Timeout
            }
        );
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn premove_is_applied_after_opponent_move() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();
        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();

        // Black queues a premove while White is to move.
        manager.set_premove("g1", "e7e5").await.unwrap();
        let state = manager.make_move("g1", "e2e4").await.unwrap();
        assert_eq!(state.ply, 2);
        assert_eq!(state.moves[0].uci, "e2e4");
        assert_eq!(state.moves[1].uci, "e7e5");
        assert_eq!(state.turn, "white");
        assert_eq!(state.current_fen, AFTER_E4_E5_FEN);

        let events = drain_events(&mut rx);
        let moves: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.kind {
                GameEventKind::Move(payload) => Some((event, payload)),
                _ => None,
            })
            .collect();
        assert_eq!(moves.len(), 2);
        assert_eq!(moves[0].0.generation, 1);
        assert_eq!(moves[0].1.moves.len(), 1);
        assert_eq!(moves[1].0.generation, 2);
        assert_eq!(moves[1].1.moves.len(), 2);
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn illegal_premove_is_discarded_and_cancelled_premove_is_not_played() {
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();
        manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();

        manager.set_premove("g1", "d7d4").await.unwrap();
        let state = manager.make_move("g1", "e2e4").await.unwrap();
        assert_eq!(state.ply, 1);
        assert_eq!(state.turn, "black");
        let events = drain_events(&mut rx);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event.kind, GameEventKind::Move(_)))
                .count(),
            1
        );

        manager.set_premove("g1", "d2d4").await.unwrap();
        manager.cancel_premove("g1").await.unwrap();
        let state = manager.make_move("g1", "e7e5").await.unwrap();
        assert_eq!(state.ply, 2);
        manager.abort_game("g1").await.unwrap();
    }

    #[tokio::test]
    async fn start_game_replaces_existing_game() {
        let (_rx, sink) = channel_sink(64);
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), sink.clone())
            .await
            .unwrap();
        manager.make_move("g1", "e2e4").await.unwrap();

        let old_controller = manager.games.get("g1").unwrap().controller.clone();
        let mut shutdown_rx = {
            let ctrl = old_controller.read().await;
            ctrl.shutdown_tx
                .as_ref()
                .expect("shutdown channel should be installed")
                .subscribe()
        };

        let state = manager
            .start_game("g1".to_string(), hvh_config(), sink)
            .await
            .unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.current_fen, START_FEN);

        tokio::time::timeout(Duration::from_secs(2), shutdown_rx.changed())
            .await
            .expect("replacement did not signal shutdown within 2s")
            .expect("shutdown receiver failed");
        assert!(*shutdown_rx.borrow());
        manager.abort_game("g1").await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn abort_during_engine_thinking_reaps_engine_processes() {
        use std::{fs, os::unix::fs::PermissionsExt, time::Instant};

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("slow-engine.sh");
        fs::write(
            &script,
            "#!/bin/sh\n\
             DIR=\"$(dirname \"$0\")\"\n\
             echo $$ > \"$DIR/engine.pid\"\n\
             while IFS= read -r cmd; do\n\
             \tcase \"$cmd\" in\n\
             \tuci) printf 'id name SlowEngine\\nuciok\\n' ;;\n\
             \tisready) printf 'readyok\\n' ;;\n\
             \tposition*) : ;;\n\
             \tgo*)\n\
             \t\tsleep 60 &\n\
             \t\techo $! > \"$DIR/child.pid\"\n\
             \t\twait\n\
             \t\t;;\n\
             \tquit) exit 0 ;;\n\
             \tesac\n\
             \tdone\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut config = hvh_config();
        config.white = engine_at("Slow", &script);
        let (_rx, sink) = channel_sink(64);
        let manager = GameManager::new();
        manager
            .start_game("g1".to_string(), config, sink)
            .await
            .unwrap();

        let pid_path = dir.path().join("engine.pid");
        let child_pid_path = dir.path().join("child.pid");
        let read_pid = |path: &std::path::Path| {
            fs::read_to_string(path)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok())
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let (pid, child_pid) = loop {
            if let (Some(pid), Some(child_pid)) = (read_pid(&pid_path), read_pid(&child_pid_path)) {
                break (pid, child_pid);
            }
            assert!(
                Instant::now() < deadline,
                "slow engine did not write its pid files"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert!(process_alive(pid), "engine should be running before abort");
        assert!(process_alive(child_pid), "helper should be running");

        let started = Instant::now();
        manager.abort_game("g1").await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "abort took {:?}",
            started.elapsed()
        );
        assert!(matches!(
            manager.get_game_state("g1").await,
            Err(GameError::GameNotFound(_))
        ));

        let deadline = Instant::now() + Duration::from_secs(5);
        while process_alive(pid) || process_alive(child_pid) {
            assert!(
                Instant::now() < deadline,
                "engine processes ({pid}, {child_pid}) survived abort"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(unix)]
    fn process_alive(pid: u32) -> bool {
        // SAFETY: signal 0 only probes whether the pid exists.
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }

    #[cfg(not(unix))]
    fn process_alive(_pid: u32) -> bool {
        false
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_game_plays_reply_and_emits_events() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = fake_engine_script(dir.path());

        let mut config = hvh_config();
        config.white = engine_at("Fake", &script);
        let (mut rx, sink) = channel_sink(64);
        let manager = GameManager::new();
        manager
            .start_game("g1".to_string(), config, sink)
            .await
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let state = manager.get_game_state("g1").await.unwrap();
            if state.ply == 1 {
                assert_eq!(state.moves[0].uci, "e2e4");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "engine did not move in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let events = drain_events(&mut rx);
        assert!(events.iter().any(|event| matches!(
            &event.kind,
            GameEventKind::Move(payload) if payload.moves.len() == 1
        )));
        manager.abort_game("g1").await.unwrap();
    }
}

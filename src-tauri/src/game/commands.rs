use std::sync::Arc;

use log::info;
use tauri::{AppHandle, Runtime};
use tauri_specta::Event;

use crate::{engine::EngineLog, error::Error, AppState};

use super::types::*;

/// Bridges the shared `ec-game` event stream onto the existing Tauri events.
pub(crate) struct TauriEventSink<R: Runtime> {
    app: AppHandle<R>,
}

impl<R: Runtime> TauriEventSink<R> {
    pub(crate) fn new(app: AppHandle<R>) -> Self {
        Self { app }
    }
}

impl<R: Runtime> ec_game::GameEventSink for TauriEventSink<R> {
    fn emit(&self, event: ec_game::GameEvent) {
        let game_id = event.game_id;
        match event.kind {
            ec_game::GameEventKind::Move(payload) => {
                let payload = GameMoveEvent {
                    game_id,
                    moves: payload.moves.into_iter().map(Into::into).collect(),
                    fen: payload.fen,
                    white_time: payload.white_time,
                    black_time: payload.black_time,
                };
                if let Err(error) = payload.emit(&self.app) {
                    log::error!("Failed to emit game move event: {error}");
                }
            }
            ec_game::GameEventKind::Clock(payload) => {
                let payload = ClockUpdateEvent {
                    game_id,
                    white_time: payload.white_time,
                    black_time: payload.black_time,
                };
                if let Err(error) = payload.emit(&self.app) {
                    log::error!("Failed to emit clock update event: {error}");
                }
            }
            ec_game::GameEventKind::GameOver(payload) => {
                let payload = GameOverEvent {
                    game_id,
                    result: payload.result.into(),
                    moves: payload.moves.into_iter().map(Into::into).collect(),
                };
                if let Err(error) = payload.emit(&self.app) {
                    log::error!("Failed to emit game over event: {error}");
                }
            }
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn start_game<R: Runtime>(
    game_id: String,
    config: GameConfig,
    app: AppHandle<R>,
    state: tauri::State<'_, AppState>,
) -> Result<GameState, Error> {
    info!("Starting game with ID {}", game_id);
    let sink = Arc::new(TauriEventSink::new(app));
    Ok(state
        .game_manager
        .start_game(game_id, config.into(), sink)
        .await?
        .into())
}

#[tauri::command]
#[specta::specta]
pub async fn get_game_state(
    game_id: String,
    state: tauri::State<'_, AppState>,
) -> Result<GameState, Error> {
    Ok(state.game_manager.get_game_state(&game_id).await?.into())
}

#[tauri::command]
#[specta::specta]
pub async fn make_game_move(
    game_id: String,
    uci: String,
    state: tauri::State<'_, AppState>,
) -> Result<GameState, Error> {
    Ok(state.game_manager.make_move(&game_id, &uci).await?.into())
}

#[tauri::command]
#[specta::specta]
pub async fn take_back_game_move(
    game_id: String,
    ply: Option<u32>,
    state: tauri::State<'_, AppState>,
) -> Result<GameState, Error> {
    Ok(state
        .game_manager
        .take_back_move(&game_id, ply.map(|ply| ply as usize))
        .await?
        .into())
}

#[tauri::command]
#[specta::specta]
pub async fn resign_game(
    game_id: String,
    color: String,
    state: tauri::State<'_, AppState>,
) -> Result<GameState, Error> {
    Ok(state.game_manager.resign(&game_id, &color).await?.into())
}

#[tauri::command]
#[specta::specta]
pub async fn abort_game(game_id: String, state: tauri::State<'_, AppState>) -> Result<(), Error> {
    Ok(state.game_manager.abort_game(&game_id).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn get_game_engine_logs(
    game_id: String,
    color: String,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<EngineLog>, Error> {
    Ok(state
        .game_manager
        .get_engine_logs(&game_id, &color)
        .await?
        .into_iter()
        .map(Into::into)
        .collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use tauri::Manager;

    use super::*;

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    const AFTER_E4_FEN: &str = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";

    fn hvh_config() -> GameConfig {
        GameConfig {
            white: PlayerConfig::Human {
                name: "White".to_string(),
            },
            black: PlayerConfig::Human {
                name: "Black".to_string(),
            },
            white_time_control: None,
            black_time_control: None,
            initial_fen: None,
            initial_moves: Vec::new(),
            opening_book: None,
        }
    }

    fn mock_app_with_state() -> tauri::App<tauri::test::MockRuntime> {
        let specta_builder = tauri_specta::Builder::<tauri::test::MockRuntime>::new().events(
            tauri_specta::collect_events![GameMoveEvent, ClockUpdateEvent, GameOverEvent],
        );
        let app = tauri::test::mock_builder()
            .manage(crate::AppState::default())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        specta_builder.mount_events(app.handle());
        app
    }

    #[tokio::test]
    async fn abort_game_command_removes_game() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        start_game("g1".to_string(), hvh_config(), handle, app.state())
            .await
            .unwrap();

        abort_game("g1".to_string(), app.state()).await.unwrap();

        let err = get_game_state("g1".to_string(), app.state())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::GameNotFound(id) if id == "g1"));
    }

    #[tokio::test]
    async fn get_game_engine_logs_command_propagates_errors() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        start_game("g1".to_string(), hvh_config(), handle, app.state())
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

    #[tokio::test]
    async fn make_game_move_command_emits_game_move_event_with_game_id() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        let state = start_game("g1".to_string(), hvh_config(), handle.clone(), app.state())
            .await
            .unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
        assert_eq!(state.initial_fen, START_FEN);

        let captured: Arc<StdMutex<Vec<GameMoveEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink = captured.clone();
        GameMoveEvent::listen_any(&handle, move |event| {
            sink.lock().unwrap().push(event.payload);
        });

        let state = make_game_move("g1".to_string(), "e2e4".to_string(), app.state())
            .await
            .unwrap();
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
    async fn resign_command_emits_game_over_event_with_game_id() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        start_game("g1".to_string(), hvh_config(), handle.clone(), app.state())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink = captured.clone();
        GameOverEvent::listen_any(&handle, move |event| {
            sink.lock().unwrap().push(event.payload);
        });

        let state = resign_game("g1".to_string(), "white".to_string(), app.state())
            .await
            .unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Resignation
                }
            }
        );

        let err = resign_game("g1".to_string(), "red".to_string(), app.state())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidColor(c) if c == "red"));

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].game_id, "g1");
        assert_eq!(
            captured[0].result,
            GameResult::BlackWins {
                reason: GameEndReason::Resignation
            }
        );
    }

    #[test]
    fn event_sink_maps_all_shared_event_kinds_to_tauri_payloads() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();

        let moves: Arc<StdMutex<Vec<GameMoveEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink = moves.clone();
        GameMoveEvent::listen_any(&handle, move |event| {
            sink.lock().unwrap().push(event.payload);
        });
        let clocks: Arc<StdMutex<Vec<ClockUpdateEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink = clocks.clone();
        ClockUpdateEvent::listen_any(&handle, move |event| {
            sink.lock().unwrap().push(event.payload);
        });
        let overs: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        let sink = overs.clone();
        GameOverEvent::listen_any(&handle, move |event| {
            sink.lock().unwrap().push(event.payload);
        });

        let sink = TauriEventSink::new(handle);
        let game_move = ec_game::GameMove {
            uci: "e2e4".to_string(),
            san: "e4".to_string(),
            fen_after: AFTER_E4_FEN.to_string(),
            clock: None,
            white_time: Some(1000),
            black_time: Some(2000),
        };
        ec_game::GameEventSink::emit(
            &sink,
            ec_game::GameEvent {
                game_id: "g1".to_string(),
                generation: 1,
                kind: ec_game::GameEventKind::Move(ec_game::GameMoveEvent {
                    moves: vec![game_move.clone()],
                    fen: AFTER_E4_FEN.to_string(),
                    white_time: Some(1000),
                    black_time: Some(2000),
                }),
            },
        );
        ec_game::GameEventSink::emit(
            &sink,
            ec_game::GameEvent {
                game_id: "g1".to_string(),
                generation: 1,
                kind: ec_game::GameEventKind::Clock(ec_game::ClockUpdateEvent {
                    white_time: Some(900),
                    black_time: Some(1900),
                }),
            },
        );
        ec_game::GameEventSink::emit(
            &sink,
            ec_game::GameEvent {
                game_id: "g1".to_string(),
                generation: 2,
                kind: ec_game::GameEventKind::GameOver(ec_game::GameOverEvent {
                    result: ec_game::GameResult::WhiteWins {
                        reason: ec_game::GameEndReason::Checkmate,
                    },
                    moves: vec![game_move],
                }),
            },
        );

        let moves = moves.lock().unwrap();
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].game_id, "g1");
        assert_eq!(moves[0].fen, AFTER_E4_FEN);
        assert_eq!(moves[0].moves[0].san, "e4");
        assert_eq!(moves[0].white_time, Some(1000));

        let clocks = clocks.lock().unwrap();
        assert_eq!(clocks.len(), 1);
        assert_eq!(clocks[0].game_id, "g1");
        assert_eq!(clocks[0].white_time, Some(900));
        assert_eq!(clocks[0].black_time, Some(1900));

        let overs = overs.lock().unwrap();
        assert_eq!(overs.len(), 1);
        assert_eq!(overs[0].game_id, "g1");
        assert_eq!(
            overs[0].result,
            GameResult::WhiteWins {
                reason: GameEndReason::Checkmate
            }
        );
        assert_eq!(overs[0].moves.len(), 1);
    }
}

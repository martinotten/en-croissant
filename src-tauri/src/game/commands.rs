use log::info;

use tauri::AppHandle;

use crate::{engine::EngineLog, error::Error};

use super::types::*;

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

        let err = get_game_state("g1".to_string(), app.state())
            .await
            .unwrap_err();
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
}

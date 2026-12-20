use std::path::PathBuf;

use crate::{error::Error, AppState};

#[tauri::command]
#[specta::specta]
pub async fn count_pgn_games(
    file: PathBuf,
    state: tauri::State<'_, AppState>,
) -> Result<i32, Error> {
    Ok(state.pgn_service.count_pgn_games(file).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn read_games(
    file: PathBuf,
    start: i32,
    end: i32,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<String>, Error> {
    Ok(state.pgn_service.read_games(file, start, end).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_game(
    file: PathBuf,
    n: i32,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.pgn_service.delete_game(file, n).await?)
}

#[tauri::command]
#[specta::specta]
pub async fn write_game(
    file_path: String,
    n: i32,
    pgn: String,
    state: tauri::State<'_, AppState>,
) -> Result<(), Error> {
    Ok(state.pgn_service.write_game(file_path, n, pgn).await?)
}

#[cfg(test)]
mod tests {
    use tauri::Manager;

    use super::*;

    #[tokio::test]
    async fn pgn_commands_count_read_write_and_delete_games() {
        let app = tauri::test::mock_app();
        app.manage(AppState::default());
        let state = app.state::<AppState>();

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("games.pgn");
        std::fs::write(
            &path,
            "[White \"A\"]\n\n1. e4 *\n\n[White \"B\"]\n\n1. d4 *\n\n",
        )
        .unwrap();

        assert_eq!(
            count_pgn_games(path.clone(), state.clone()).await.unwrap(),
            2
        );
        let first = read_games(path.clone(), 0, 0, state.clone()).await.unwrap();
        assert_eq!(first.len(), 1);
        assert!(first[0].contains("White \"A\""));

        write_game(
            path.to_string_lossy().into_owned(),
            1,
            "[White \"Edited\"]\n\n1. c4 *\n\n".to_string(),
            state.clone(),
        )
        .await
        .unwrap();
        let second = read_games(path.clone(), 1, 1, state.clone()).await.unwrap();
        assert!(second[0].contains("Edited"));

        delete_game(path.clone(), 0, state).await.unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(!content.contains("White \"A\""));
        assert!(content.contains("Edited"));
    }
}

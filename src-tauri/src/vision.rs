use ec_services::vision::recognize;
use tauri::Manager;

#[tauri::command]
#[specta::specta]
pub async fn recognize_chess_image(app: tauri::AppHandle, path: String) -> Result<String, String> {
    let model = app
        .path()
        .resolve(
            "vision/chessq-lite-v4.safetensors",
            tauri::path::BaseDirectory::Resource,
        )
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || recognize(&path, &model))
        .await
        .map_err(|e| format!("Image recognition task failed: {e}"))?
}

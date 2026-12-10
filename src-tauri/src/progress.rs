use dashmap::DashMap;
use serde::Serialize;
use specta::Type;
use tauri_specta::Event;

use crate::error::Error;

#[derive(Clone, Debug, Serialize, Type)]
pub struct ProgressItem {
    pub id: String,
    pub progress: f32,
    pub finished: bool,
}

#[derive(Clone, Debug, Serialize, Type, Event)]
pub struct ProgressEvent {
    pub id: String,
    pub progress: f32,
    pub finished: bool,
}

pub type ProgressStore = DashMap<String, ProgressItem>;

pub fn update_progress<R: tauri::Runtime>(
    store: &ProgressStore,
    app: &tauri::AppHandle<R>,
    id: String,
    progress: f32,
    finished: bool,
) -> Result<(), Error> {
    let item = ProgressItem {
        id: id.clone(),
        progress,
        finished,
    };

    store.insert(id.clone(), item.clone());

    ProgressEvent {
        id: item.id,
        progress: item.progress,
        finished: item.finished,
    }
    .emit(app)?;

    Ok(())
}

#[tauri::command]
#[specta::specta]
pub fn get_progress(id: String, state: tauri::State<'_, crate::AppState>) -> Option<ProgressItem> {
    state.progress_state.get(&id).map(|v| v.clone())
}

#[tauri::command]
#[specta::specta]
pub fn clear_progress(id: String, state: tauri::State<'_, crate::AppState>) {
    state.progress_state.remove(&id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::Manager;

    fn mock_app_with_events() -> tauri::App<tauri::test::MockRuntime> {
        let app = tauri::test::mock_app();
        let builder = tauri_specta::Builder::<tauri::test::MockRuntime>::new()
            .events(tauri_specta::collect_events![ProgressEvent]);
        builder.mount_events(app.handle());
        app
    }

    #[test]
    fn update_progress_inserts_item_into_store() {
        let app = mock_app_with_events();
        let store = ProgressStore::default();
        update_progress(&store, app.handle(), "task-1".to_string(), 50.0, false).unwrap();
        let item = store.get("task-1").unwrap().clone();
        assert_eq!(item.id, "task-1");
        assert_eq!(item.progress, 50.0);
        assert!(!item.finished);
    }

    #[test]
    fn update_progress_overwrites_existing_item() {
        let app = mock_app_with_events();
        let store = ProgressStore::default();
        update_progress(&store, app.handle(), "task-1".to_string(), 10.0, false).unwrap();
        update_progress(&store, app.handle(), "task-1".to_string(), 90.0, true).unwrap();
        let item = store.get("task-1").unwrap().clone();
        assert_eq!(item.progress, 90.0);
        assert!(item.finished);
    }

    #[test]
    fn get_progress_returns_stored_item() {
        let app = mock_app_with_events();
        app.manage(crate::AppState::default());
        let state = app.state::<crate::AppState>();
        state.progress_state.insert(
            "task-1".to_string(),
            ProgressItem {
                id: "task-1".to_string(),
                progress: 42.0,
                finished: false,
            },
        );
        let item = get_progress("task-1".to_string(), state).unwrap();
        assert_eq!(item.progress, 42.0);
    }

    #[test]
    fn get_progress_returns_none_for_unknown_id() {
        let app = mock_app_with_events();
        app.manage(crate::AppState::default());
        let state = app.state::<crate::AppState>();
        assert!(get_progress("missing".to_string(), state).is_none());
    }

    #[test]
    fn clear_progress_removes_item() {
        let app = mock_app_with_events();
        app.manage(crate::AppState::default());
        let state = app.state::<crate::AppState>();
        state.progress_state.insert(
            "task-1".to_string(),
            ProgressItem {
                id: "task-1".to_string(),
                progress: 1.0,
                finished: false,
            },
        );
        clear_progress("task-1".to_string(), state.clone());
        assert!(state.progress_state.get("task-1").is_none());
    }

    #[test]
    fn progress_event_serializes_to_expected_shape() {
        let event = ProgressEvent {
            id: "t".to_string(),
            progress: 1.5,
            finished: true,
        };
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "id": "t", "progress": 1.5, "finished": true })
        );
    }
}

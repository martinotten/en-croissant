//! In-memory progress store ported from `src-tauri/src/progress.rs`.
//!
//! The store keeps the latest item per id and forwards updates through a
//! [`DbProgressSink`] as `ProgressEvent`s.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::events::{DbProgressEvent, DbProgressSink};
use crate::DbError;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ProgressItem {
    pub id: String,
    pub progress: f32,
    pub finished: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ProgressEvent {
    pub id: String,
    pub progress: f32,
    pub finished: bool,
}

pub type ProgressStore = DashMap<String, ProgressItem>;

pub fn update_progress(
    store: &ProgressStore,
    sink: &dyn DbProgressSink,
    id: String,
    progress: f32,
    finished: bool,
) -> Result<(), DbError> {
    let item = ProgressItem {
        id: id.clone(),
        progress,
        finished,
    };
    store.insert(id, item.clone());
    sink.emit(DbProgressEvent::Progress(ProgressEvent {
        id: item.id,
        progress: item.progress,
        finished: item.finished,
    }));
    Ok(())
}

pub fn get_progress(store: &ProgressStore, id: &str) -> Option<ProgressItem> {
    store.get(id).map(|entry| entry.clone())
}

pub fn clear_progress(store: &ProgressStore, id: &str) {
    store.remove(id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingSink {
        events: Mutex<Vec<DbProgressEvent>>,
    }

    impl DbProgressSink for RecordingSink {
        fn emit(&self, event: DbProgressEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    #[test]
    fn update_progress_inserts_item_into_store() {
        let store = ProgressStore::default();
        let sink = RecordingSink::default();
        update_progress(&store, &sink, "task-1".to_string(), 50.0, false).unwrap();
        let item = store.get("task-1").unwrap().clone();
        assert_eq!(item.id, "task-1");
        assert_eq!(item.progress, 50.0);
        assert!(!item.finished);
        assert_eq!(
            sink.events.lock().unwrap().as_slice(),
            &[DbProgressEvent::Progress(ProgressEvent {
                id: "task-1".into(),
                progress: 50.0,
                finished: false,
            })]
        );
    }

    #[test]
    fn update_progress_overwrites_existing_item() {
        let store = ProgressStore::default();
        let sink = RecordingSink::default();
        update_progress(&store, &sink, "task-1".to_string(), 10.0, false).unwrap();
        update_progress(&store, &sink, "task-1".to_string(), 90.0, true).unwrap();
        let item = store.get("task-1").unwrap().clone();
        assert_eq!(item.progress, 90.0);
        assert!(item.finished);
        assert_eq!(sink.events.lock().unwrap().len(), 2);
    }

    #[test]
    fn get_progress_returns_stored_item() {
        let store = ProgressStore::default();
        store.insert(
            "task-1".to_string(),
            ProgressItem {
                id: "task-1".to_string(),
                progress: 42.0,
                finished: false,
            },
        );
        let item = get_progress(&store, "task-1").unwrap();
        assert_eq!(item.progress, 42.0);
    }

    #[test]
    fn get_progress_returns_none_for_unknown_id() {
        let store = ProgressStore::default();
        assert!(get_progress(&store, "missing").is_none());
    }

    #[test]
    fn clear_progress_removes_item() {
        let store = ProgressStore::default();
        store.insert(
            "task-1".to_string(),
            ProgressItem {
                id: "task-1".to_string(),
                progress: 1.0,
                finished: false,
            },
        );
        clear_progress(&store, "task-1");
        assert!(store.get("task-1").is_none());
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

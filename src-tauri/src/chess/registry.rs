//! The engine-session registry.
//!
//! One process per `(tab, engine)` key and one cancellation flag per analysis
//! run. Commands reach both through this facade instead of touching two maps
//! on [`crate::AppState`] — the same boundary `db/pool.rs` draws for the
//! databases.
//!
//! Mutation always happens through the inner mutex of a process (or the flag
//! itself), so callers get a cloned [`Arc`] rather than a map guard: it stays
//! valid across `await` points, and the registry keeps ownership of its keys.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use dashmap::DashMap;
use tokio::sync::Mutex;

use crate::error::Error;

use super::process::EngineProcess;

/// A session is one engine running in one tab.
pub(crate) type EngineKey = (String, String);

/// The engine processes and analysis cancellation flags of one app run.
#[derive(Default)]
pub struct EngineRegistry {
    processes: DashMap<EngineKey, Arc<Mutex<EngineProcess>>>,
    cancel_flags: DashMap<String, Arc<AtomicBool>>,
}

impl EngineRegistry {
    /// The session for `key`, if one is running.
    pub(crate) fn process(&self, key: &EngineKey) -> Option<Arc<Mutex<EngineProcess>>> {
        self.processes.get(key).map(|entry| entry.value().clone())
    }

    pub(crate) fn contains(&self, key: &EngineKey) -> bool {
        self.processes.contains_key(key)
    }

    pub(crate) fn insert(&self, key: EngineKey, process: Arc<Mutex<EngineProcess>>) {
        self.processes.insert(key, process);
    }

    pub(crate) fn remove(&self, key: &EngineKey) {
        self.processes.remove(key);
    }

    /// Kills every session of the tabs whose name starts with `tab`, removing
    /// each from the registry once it stopped. A failed kill keeps its entry.
    pub(crate) async fn kill_tab(&self, tab: &str) -> Result<(), Error> {
        let keys: Vec<EngineKey> = self
            .processes
            .iter()
            .filter(|entry| entry.key().0.starts_with(tab))
            .map(|entry| entry.key().clone())
            .collect();
        for key in keys {
            if let Some(process) = self.process(&key) {
                process.lock().await.kill().await?;
            }
            self.remove(&key);
        }
        Ok(())
    }

    /// Kills every engine that is not mid-command; used on app exit.
    pub(crate) fn shutdown_all(&self) {
        for entry in self.processes.iter() {
            if let Ok(mut process) = entry.value().try_lock() {
                process.kill_sync();
            }
        }
    }

    /// Flags the analysis run `id` for cancellation, if it is still running.
    pub(crate) fn request_cancel(&self, id: &str) {
        if let Some(flag) = self.cancel_flags.get(id) {
            flag.store(true, Ordering::SeqCst);
        }
    }

    pub(crate) fn insert_cancel_flag(&self, id: String, flag: Arc<AtomicBool>) {
        self.cancel_flags.insert(id, flag);
    }

    /// Removes the flag only if it is still the one `flag` names, so an
    /// overlapping same-id run keeps its own entry.
    pub(crate) fn remove_cancel_flag_if(&self, id: &str, flag: &Arc<AtomicBool>) {
        self.cancel_flags
            .remove_if(id, |_, stored| Arc::ptr_eq(stored, flag));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.processes.len()
    }

    #[cfg(test)]
    pub(crate) fn has_cancel_flag(&self, id: &str) -> bool {
        self.cancel_flags.contains_key(id)
    }

    /// Test helper: no session running and no cancellation flag left over, so
    /// a fixture is in its pristine state.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.processes.is_empty() && self.cancel_flags.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tab-prefix kill tolerates a session that vanished between key
    /// collection and lookup (the pre-registry code unwrapped).
    #[cfg(unix)]
    #[tokio::test]
    async fn kill_tab_skips_a_session_that_disappeared() {
        let dir = tempfile::tempdir().unwrap();
        let (script, _log) = crate::chess::testutil::analysis_engine_script(dir.path());
        let (process, _reader) = EngineProcess::new(script).await.unwrap();
        let registry = EngineRegistry::default();
        let key = ("tab".to_string(), "engine".to_string());
        registry.insert(key.clone(), Arc::new(Mutex::new(process)));
        registry.remove(&key);

        registry.kill_tab("tab").await.unwrap();
        assert!(registry.is_empty());
    }

    /// Cancelling an id that is not running (or already finished) is a no-op.
    #[test]
    fn cancelling_an_unknown_id_does_nothing() {
        let registry = EngineRegistry::default();
        registry.request_cancel("gone");
        registry.remove_cancel_flag_if("gone", &Arc::new(AtomicBool::new(false)));
        assert!(registry.is_empty());
    }
}

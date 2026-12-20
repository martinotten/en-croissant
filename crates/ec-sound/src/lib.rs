//! UI-framework-free move sound selection and playback for En Croissant.
//!
//! This is a direct port of `src/utils/sound.ts` and
//! `src/state/atoms/preferences/sound.ts`:
//!
//! - collections live in `sound/<collection>/`;
//! - `capture` selects `Capture`, otherwise `Move`; non-`standard` collections
//!   use `Check` when the move gives check;
//! - at most one sound plays per 75 ms;
//! - volume is `0.0..=1.0` (default `0.8`) and the default collection is
//!   `standard`;
//! - decoded audio is cached per `(collection, kind)`.
//!
//! Playback uses rodio with pure-Rust Symphonia MP3 decoding on a dedicated
//! thread that owns the output stream. If no audio device is available the
//! player logs once and becomes a silent no-op, so headless/CI callers never
//! panic or see errors.

mod backend;
mod clock;
mod decode;
mod selection;

pub use backend::{PlayRequest, RodioSink, SoundSink};
pub use clock::{ManualClock, SoundClock, SystemClock};
pub use decode::{decode_mp3, DecodedAudio};
pub use selection::{
    collections, resolve_kind, select_kind, SoundCollection, SoundKind, COLLECTIONS,
};

use selection::sound_file;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// Default collection when no preference has been stored.
pub const DEFAULT_COLLECTION: &str = "standard";
/// Default volume when no preference has been stored.
pub const DEFAULT_VOLUME: f32 = 0.8;
/// Minimum interval between two sounds.
pub const THROTTLE_INTERVAL: Duration = Duration::from_millis(75);

/// Resolves the directory containing sound collections.
///
/// Lookup order, matching `apps/ec-gpui/src/resources.rs`:
///
/// 1. `EC_SOUND_DIR` environment variable;
/// 2. `sound/` beside the current executable (Windows and local builds);
/// 3. `../Resources/sound` relative to the executable (macOS app bundle);
/// 4. `../lib/ec-gpui/sound` relative to the executable (Linux deb and
///    AppImage, where the executable is `usr/bin/ec-gpui`);
/// 5. `$APPDIR/usr/lib/ec-gpui/sound` when running from an AppImage;
/// 6. the repository `sound/` directory for local builds.
///
/// A candidate is accepted only if it is an existing directory.
pub fn resolve_sound_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::var_os("EC_SOUND_DIR") {
        if !dir.is_empty() {
            candidates.push(PathBuf::from(dir));
        }
    }
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        candidates.push(exe_dir.join("sound"));
        #[cfg(target_os = "macos")]
        candidates.push(exe_dir.join("../Resources/sound"));
        #[cfg(target_os = "linux")]
        {
            candidates.push(exe_dir.join("../lib/ec-gpui/sound"));
            if let Some(appdir) = std::env::var_os("APPDIR") {
                if !appdir.is_empty() {
                    candidates.push(PathBuf::from(appdir).join("usr/lib/ec-gpui/sound"));
                }
            }
        }
    }
    candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sound"));
    candidates.into_iter().find(|dir| dir.is_dir())
}

#[derive(Clone)]
struct CacheEntry {
    kind: SoundKind,
    audio: Arc<DecodedAudio>,
}

struct PlayerState {
    collection: String,
    volume: f32,
    last_played: Option<Instant>,
    cache: HashMap<(String, SoundKind), Option<CacheEntry>>,
}

/// Move sound player matching the shipping app's behaviour.
///
/// Safe to share behind an `Arc`: settings, throttle and cache are guarded by
/// a mutex, and actual audio playback happens on [`RodioSink`]'s thread.
pub struct SoundPlayer {
    sound_dir: PathBuf,
    sink: Arc<dyn SoundSink>,
    clock: Arc<dyn SoundClock>,
    state: Mutex<PlayerState>,
}

impl std::fmt::Debug for SoundPlayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoundPlayer")
            .field("sound_dir", &self.sound_dir)
            .field("collection", &self.collection())
            .field("volume", &self.volume())
            .finish()
    }
}

impl SoundPlayer {
    /// Creates a player with the rodio backend and wall clock.
    pub fn new(sound_dir: impl Into<PathBuf>) -> Self {
        Self::with_parts(sound_dir, Arc::new(RodioSink::new()), Arc::new(SystemClock))
    }

    /// Creates a player with injected sink and clock (used by tests and
    /// deterministic embedders).
    pub fn with_parts(
        sound_dir: impl Into<PathBuf>,
        sink: Arc<dyn SoundSink>,
        clock: Arc<dyn SoundClock>,
    ) -> Self {
        Self {
            sound_dir: sound_dir.into(),
            sink,
            clock,
            state: Mutex::new(PlayerState {
                collection: DEFAULT_COLLECTION.to_owned(),
                volume: DEFAULT_VOLUME,
                last_played: None,
                cache: HashMap::new(),
            }),
        }
    }

    pub fn sound_dir(&self) -> &Path {
        &self.sound_dir
    }

    pub fn collection(&self) -> String {
        self.lock().collection.clone()
    }

    pub fn volume(&self) -> f32 {
        self.lock().volume
    }

    /// Sets the active collection id. Empty values reset to `standard`.
    pub fn set_collection(&self, collection: impl Into<String>) {
        let collection = collection.into();
        self.lock().collection = if collection.trim().is_empty() {
            DEFAULT_COLLECTION.to_owned()
        } else {
            collection
        };
    }

    /// Sets the playback volume, clamped to `0.0..=1.0`. Non-finite values
    /// reset to the default volume.
    pub fn set_volume(&self, volume: f32) {
        self.lock().volume = if volume.is_finite() {
            volume.clamp(0.0, 1.0)
        } else {
            DEFAULT_VOLUME
        };
    }

    /// Plays the sound for a move, matching `playSound(capture, check)`.
    ///
    /// Returns `true` when a decoded sound was dispatched to the sink. The
    /// 75 ms throttle is consumed even when no sound file is found, matching
    /// the shipping app setting `lastTime` before resolving resources.
    pub fn play(&self, capture: bool, check: bool) -> bool {
        let mut state = self.lock();
        let now = self.clock.now();
        if let Some(last) = state.last_played {
            if now.saturating_duration_since(last) < THROTTLE_INTERVAL {
                return false;
            }
        }
        state.last_played = Some(now);

        let collection = state.collection.clone();
        let volume = state.volume;
        let Some((kind, audio)) = Self::load_audio(
            &self.sound_dir,
            &mut state.cache,
            &collection,
            capture,
            check,
        ) else {
            return false;
        };
        drop(state);

        self.sink.play(PlayRequest {
            collection,
            kind,
            volume,
            audio,
        });
        true
    }

    fn load_audio(
        sound_dir: &Path,
        cache: &mut HashMap<(String, SoundKind), Option<CacheEntry>>,
        collection: &str,
        capture: bool,
        check: bool,
    ) -> Option<(SoundKind, Arc<DecodedAudio>)> {
        let requested = select_kind(collection, capture, check);
        let Some(kind) = resolve_kind(sound_dir, collection, capture, check) else {
            log::debug!(
                "Move sound unavailable: collection `{collection}`, kind `{}`",
                requested.as_str()
            );
            return None;
        };

        let key = (collection.to_owned(), kind);
        if let Some(entry) = cache.get(&key) {
            return entry
                .as_ref()
                .map(|entry| (entry.kind, entry.audio.clone()));
        }

        let path = sound_file(sound_dir, collection, kind);
        let entry = match decode_mp3(&path) {
            Ok(audio) => Some(CacheEntry {
                kind,
                audio: Arc::new(audio),
            }),
            Err(err) => {
                log::warn!("Failed to decode move sound: {err}");
                None
            }
        };
        let result = entry
            .as_ref()
            .map(|entry| (entry.kind, entry.audio.clone()));
        cache.insert(key, entry);
        result
    }

    fn lock(&self) -> MutexGuard<'_, PlayerState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_sound_dir_is_found() {
        let dir = resolve_sound_dir().expect("bundled sound directory should resolve");
        assert!(dir.join("standard").join("Move.mp3").is_file());
    }
}

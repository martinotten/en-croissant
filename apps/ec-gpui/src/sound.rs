//! One app-wide move-sound player wired into the GPUI workspace.
//!
//! The packaged `sound/` directory is resolved through the shared resource
//! resolver (`src/resources.rs`). A missing directory leaves a silent player;
//! playback errors never surface to the UI.

use crate::preferences::Preferences;
use ec_sound::SoundPlayer;
#[cfg(test)]
use ec_sound::SoundSink;
use std::path::PathBuf;
use std::sync::Arc;

/// Returns `(capture, check)` cues from a SAN move, matching the shipping
/// app's `san.includes("x")` / `san.includes("+")` calls.
pub(crate) fn san_cue(san: &str) -> (bool, bool) {
    (san.contains('x'), san.contains('+'))
}

/// Applies persisted sound preferences to the shared player.
pub(crate) fn apply_preferences(player: &SoundPlayer, preferences: &Preferences) {
    player.set_collection(preferences.sound_collection.clone());
    player.set_volume(preferences.sound_volume);
}

/// Creates the workspace-wide player from the resolved resource directory.
pub(crate) fn player_from_preferences(preferences: &Preferences) -> Arc<SoundPlayer> {
    let dir = crate::resources::sound_dir().unwrap_or_else(|| {
        eprintln!("Bundled sound directory not found; move sounds are disabled.");
        PathBuf::from("sound")
    });
    let player = create_player(dir);
    apply_preferences(&player, preferences);
    Arc::new(player)
}

#[cfg(not(test))]
fn create_player(dir: PathBuf) -> SoundPlayer {
    SoundPlayer::new(dir)
}

#[cfg(test)]
struct SilentSink;

#[cfg(test)]
impl SoundSink for SilentSink {
    fn play(&self, _request: ec_sound::PlayRequest) {}
}

/// Test helper: a player backed by a recording sink and manual clock.
#[cfg(test)]
pub(crate) fn recording_player() -> (
    Arc<SoundPlayer>,
    Arc<std::sync::Mutex<Vec<ec_sound::PlayRequest>>>,
    Arc<ec_sound::ManualClock>,
) {
    struct RecordingSink(Arc<std::sync::Mutex<Vec<ec_sound::PlayRequest>>>);
    impl SoundSink for RecordingSink {
        fn play(&self, request: ec_sound::PlayRequest) {
            if let Ok(mut played) = self.0.lock() {
                played.push(request);
            }
        }
    }
    let dir = crate::resources::sound_dir()
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sound"));
    let played = Arc::new(std::sync::Mutex::new(Vec::new()));
    let clock = Arc::new(ec_sound::ManualClock::new());
    let player = SoundPlayer::with_parts(
        dir,
        Arc::new(RecordingSink(Arc::clone(&played))),
        clock.clone(),
    );
    (Arc::new(player), played, clock)
}

#[cfg(test)]
fn create_player(dir: PathBuf) -> SoundPlayer {
    SoundPlayer::with_parts(dir, Arc::new(SilentSink), Arc::new(ec_sound::SystemClock))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn san_cues_match_react_includes_checks() {
        assert_eq!(san_cue("e4"), (false, false));
        assert_eq!(san_cue("exd5"), (true, false));
        assert_eq!(san_cue("Qh5+"), (false, true));
        assert_eq!(san_cue("Qxd7+"), (true, true));
        assert_eq!(san_cue("Qh5#"), (false, false));
        assert_eq!(san_cue("O-O"), (false, false));
    }

    #[test]
    fn recording_player_captures_requests_and_throttles() {
        let (player, played, clock) = recording_player();
        player.set_collection("piano");
        assert!(player.play(true, false));
        assert_eq!(played.lock().unwrap().len(), 1);
        {
            let played_guard = played.lock().unwrap();
            let request = &played_guard[0];
            assert_eq!(request.collection, "piano");
            assert_eq!(request.kind, ec_sound::SoundKind::Capture);
            assert_eq!(request.volume, 0.8);
        }
        // 75 ms throttle.
        assert!(!player.play(false, false));
        assert_eq!(played.lock().unwrap().len(), 1);
        clock.advance(std::time::Duration::from_millis(100));
        assert!(player.play(false, false));
        assert_eq!(played.lock().unwrap().len(), 2);
    }
}

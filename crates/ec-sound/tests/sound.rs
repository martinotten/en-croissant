use ec_sound::{
    collections, decode_mp3, resolve_kind, ManualClock, MoveCue, PlayRequest, SoundClock,
    SoundKind, SoundPlayer, SoundSink,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

fn bundled_sound_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sound")
}

#[derive(Default)]
struct RecordingSink {
    requests: Mutex<Vec<PlayRequest>>,
}

impl RecordingSink {
    fn requests(&self) -> Vec<PlayRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl SoundSink for RecordingSink {
    fn play(&self, request: PlayRequest) {
        self.requests.lock().unwrap().push(request);
    }
}

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new() -> Self {
        // The clock alone is too coarse on macOS: two parallel tests got the same
        // folder, and the first one to finish deleted it.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let unique = format!(
            "ec-sound-test-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn copy_file(&self, collection: &str, source_collection: &str, file: &str) {
        fs::create_dir_all(self.path.join(collection)).unwrap();
        fs::copy(
            bundled_sound_dir().join(source_collection).join(file),
            self.path.join(collection).join(file),
        )
        .unwrap();
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn player(tmp: &TestTempDir) -> (Arc<SoundPlayer>, Arc<RecordingSink>, Arc<ManualClock>) {
    let sink = Arc::new(RecordingSink::default());
    let clock = Arc::new(ManualClock::new());
    let player = Arc::new(SoundPlayer::with_parts(
        tmp.path(),
        sink.clone(),
        clock.clone(),
    ));
    (player, sink, clock)
}

fn cue(san: &str) -> MoveCue {
    MoveCue::from_san(san)
}

#[test]
fn kind_names_match_the_file_names() {
    for kind in [
        SoundKind::Move,
        SoundKind::Capture,
        SoundKind::Check,
        SoundKind::Castles,
        SoundKind::Checkmate,
    ] {
        assert_eq!(format!("{}.mp3", kind.as_str()), kind.file_name());
    }
}

#[test]
fn bundled_collections_play_the_best_available_sound() {
    use SoundKind::{Capture, Castles, Check, Move};
    // (SAN, standard, lisp, every other collection)
    let table = [
        ("e4", Move, Move, Move),
        ("exd5", Capture, Capture, Capture),
        ("Qh5+", Move, Check, Check),
        ("Qxd7+", Capture, Check, Check),
        ("Qh5#", Move, Check, Check),
        ("Qxf7#", Capture, Check, Check),
        ("O-O", Move, Castles, Move),
        ("O-O-O+", Move, Castles, Check),
        ("O-O#", Move, Check, Check),
    ];
    let root = bundled_sound_dir();
    for collection in collections() {
        for (san, standard, lisp, other) in table {
            let expected = match collection.id {
                "standard" => standard,
                "lisp" => lisp,
                _ => other,
            };
            assert_eq!(
                resolve_kind(&root, collection.id, cue(san)),
                Some(expected),
                "collection={} san={san}",
                collection.id
            );
        }
    }
}

#[test]
fn checkmate_file_wins_when_a_collection_has_one() {
    let tmp = TestTempDir::new();
    tmp.copy_file("themed", "standard", "Move.mp3");
    fs::copy(
        tmp.path().join("themed/Move.mp3"),
        tmp.path().join("themed/Checkmate.mp3"),
    )
    .unwrap();
    assert_eq!(
        resolve_kind(tmp.path(), "themed", cue("Qh5#")),
        Some(SoundKind::Checkmate)
    );
}

#[test]
fn collection_list_matches_react_labels_and_sound_dirs() {
    let ids_and_labels: Vec<(&str, &str)> = collections()
        .iter()
        .map(|collection| (collection.id, collection.label))
        .collect();
    assert_eq!(
        ids_and_labels,
        vec![
            ("futuristic", "Futuristic"),
            ("lisp", "Lisp"),
            ("nes", "NES"),
            ("piano", "Piano"),
            ("robot", "Robot"),
            ("sfx", "SFX"),
            ("standard", "Standard"),
            ("woodland", "WoodLand"),
        ]
    );

    let root = bundled_sound_dir();
    for collection in collections() {
        let dir = root.join(collection.id);
        assert!(
            dir.join("Move.mp3").is_file(),
            "{} missing Move.mp3",
            collection.id
        );
        assert!(
            dir.join("Capture.mp3").is_file(),
            "{} missing Capture.mp3",
            collection.id
        );
    }
    assert!(!root.join("standard").join("Check.mp3").exists());
    for collection in collections().iter().filter(|c| c.id != "standard") {
        assert!(
            root.join(collection.id).join("Check.mp3").is_file(),
            "{} missing Check.mp3",
            collection.id
        );
    }
}

#[test]
fn resolve_kind_uses_bundled_files() {
    let root = bundled_sound_dir();
    for collection in collections() {
        let check_expected = if collection.id == "standard" {
            SoundKind::Move
        } else {
            SoundKind::Check
        };
        assert_eq!(
            resolve_kind(&root, collection.id, cue("Qh5+")),
            Some(check_expected)
        );
        assert_eq!(
            resolve_kind(&root, collection.id, cue("exd5")),
            Some(SoundKind::Capture)
        );
        assert_eq!(
            resolve_kind(&root, collection.id, cue("e4")),
            Some(SoundKind::Move)
        );
    }
}

#[test]
fn resolve_kind_falls_back_when_check_file_is_missing() {
    let tmp = TestTempDir::new();
    tmp.copy_file("themed", "standard", "Move.mp3");
    tmp.copy_file("themed", "standard", "Capture.mp3");

    assert_eq!(
        resolve_kind(tmp.path(), "themed", cue("Qh5+")),
        Some(SoundKind::Move)
    );
    assert_eq!(
        resolve_kind(tmp.path(), "themed", cue("Qxd7+")),
        Some(SoundKind::Capture)
    );

    tmp.copy_file("themed", "futuristic", "Check.mp3");
    assert_eq!(
        resolve_kind(tmp.path(), "themed", cue("Qh5+")),
        Some(SoundKind::Check)
    );
    assert_eq!(
        resolve_kind(tmp.path(), "themed", cue("Qxd7+")),
        Some(SoundKind::Check)
    );
}

#[test]
fn defaults_and_settings_clamping() {
    let tmp = TestTempDir::new();
    let (player, _, _) = player(&tmp);
    assert_eq!(player.collection(), "standard");
    assert_eq!(player.volume(), 0.8);

    player.set_volume(2.0);
    assert_eq!(player.volume(), 1.0);
    player.set_volume(-1.0);
    assert_eq!(player.volume(), 0.0);
    player.set_volume(f32::NAN);
    assert_eq!(player.volume(), 0.8);
    player.set_volume(0.5);
    assert_eq!(player.volume(), 0.5);

    player.set_collection("piano");
    assert_eq!(player.collection(), "piano");
    player.set_collection("  ");
    assert_eq!(player.collection(), "standard");
}

#[test]
fn throttle_allows_at_most_one_sound_per_75ms() {
    let tmp = TestTempDir::new();
    tmp.copy_file("standard", "standard", "Move.mp3");
    let (player, sink, clock) = player(&tmp);

    assert!(player.play(cue("e4")));
    assert_eq!(sink.requests().len(), 1);

    clock.advance(Duration::from_millis(74));
    assert!(!player.play(cue("e4")));
    assert_eq!(sink.requests().len(), 1);

    clock.advance(Duration::from_millis(1));
    assert!(player.play(cue("e4")));
    assert_eq!(sink.requests().len(), 2);

    clock.advance(Duration::from_millis(10));
    assert!(!player.play(cue("e4")));
    assert_eq!(sink.requests().len(), 2);
}

#[test]
fn missing_file_fallback_dispatches_fallback_kind() {
    let tmp = TestTempDir::new();
    tmp.copy_file("themed", "standard", "Move.mp3");
    tmp.copy_file("themed", "standard", "Capture.mp3");
    let (player, sink, clock) = player(&tmp);
    player.set_collection("themed");

    assert!(player.play(cue("Qh5+")));
    let requests = sink.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].collection, "themed");
    assert_eq!(requests[0].kind, SoundKind::Move);

    clock.advance(Duration::from_millis(75));
    assert!(player.play(cue("Qxd7+")));
    let requests = sink.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].kind, SoundKind::Capture);
}

#[test]
fn absent_sound_is_silent_and_consumes_throttle() {
    let tmp = TestTempDir::new();
    let (player, sink, clock) = player(&tmp);
    assert!(!player.play(cue("e4")));
    assert!(sink.requests().is_empty());

    // Even once a file appears the throttle window from the failed attempt
    // still applies, matching the shipping app.
    tmp.copy_file("standard", "standard", "Move.mp3");
    clock.advance(Duration::from_millis(10));
    assert!(!player.play(cue("e4")));
    assert!(sink.requests().is_empty());

    clock.advance(Duration::from_millis(65));
    assert!(player.play(cue("e4")));
    assert_eq!(sink.requests().len(), 1);
}

#[test]
fn audio_is_decoded_once_per_collection_and_kind() {
    let tmp = TestTempDir::new();
    tmp.copy_file("themed", "standard", "Move.mp3");
    tmp.copy_file("themed", "standard", "Capture.mp3");
    let (player, sink, clock) = player(&tmp);
    player.set_collection("themed");

    assert!(player.play(cue("e4")));
    clock.advance(Duration::from_millis(75));
    assert!(player.play(cue("e4")));

    // Check missing -> Move fallback reuses the cached Move decode.
    clock.advance(Duration::from_millis(75));
    assert!(player.play(cue("Qh5+")));

    // Capture decodes independently.
    clock.advance(Duration::from_millis(75));
    assert!(player.play(cue("exd5")));

    let requests = sink.requests();
    assert_eq!(requests.len(), 4);
    assert!(Arc::ptr_eq(&requests[0].audio, &requests[1].audio));
    assert!(Arc::ptr_eq(&requests[0].audio, &requests[2].audio));
    assert!(!Arc::ptr_eq(&requests[0].audio, &requests[3].audio));
}

#[test]
fn volume_is_passed_to_sink() {
    let tmp = TestTempDir::new();
    tmp.copy_file("standard", "standard", "Move.mp3");
    let (player, sink, _) = player(&tmp);
    player.set_volume(0.35);
    assert!(player.play(cue("e4")));
    let requests = sink.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].collection, "standard");
    assert_eq!(requests[0].kind, SoundKind::Move);
    assert_eq!(requests[0].volume, 0.35);
}

#[test]
fn every_bundled_mp3_decodes() {
    let root = bundled_sound_dir();
    let mut decoded = 0;
    for collection in fs::read_dir(&root).unwrap() {
        let collection = collection.unwrap();
        if !collection.file_type().unwrap().is_dir() {
            continue;
        }
        for file in fs::read_dir(collection.path()).unwrap() {
            let file = file.unwrap();
            let path = file.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("mp3") {
                continue;
            }
            let audio = decode_mp3(&path).unwrap_or_else(|err| panic!("{err}"));
            assert!(
                !audio.samples.is_empty(),
                "{} decoded empty",
                path.display()
            );
            assert!(audio.sample_rate.get() > 0);
            assert!(audio.channels.get() > 0);
            decoded += 1;
        }
    }
    assert!(
        decoded >= 23,
        "expected all bundled mp3 files, decoded {decoded}"
    );
}

#[test]
fn clock_trait_is_object_safe() {
    let clock = ManualClock::new();
    let start = clock.now();
    clock.advance(Duration::from_millis(5));
    let now: &dyn SoundClock = &clock;
    assert!(now.now() > start);
}

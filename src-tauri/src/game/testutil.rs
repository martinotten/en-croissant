//! Shared test fixtures for the game modules (see GAME-MODULE-SPLIT.md).
use std::{
    fs::File,
    io::Write,
    sync::Arc,
    time::{Duration, Instant},
};

use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use super::controller::GameController;
use super::types::*;

pub(crate) const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
// NOTE: the game renders FENs with EnPassantMode::Legal, so the ep square
// only appears when an en-passant capture is actually legal. After 1.e4
// black has no pawn that can capture on e3, hence "-".
pub(crate) const AFTER_E4_FEN: &str = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";
pub(crate) const AFTER_E4_E5_FEN: &str = "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2";

// ---------- helpers ----------

pub(crate) fn human(name: &str) -> PlayerConfig {
    PlayerConfig::Human {
        name: name.to_string(),
    }
}

pub(crate) fn engine(name: &str) -> PlayerConfig {
    PlayerConfig::Engine {
        name: name.to_string(),
        path: "/nonexistent/engine".to_string(),
        options: Vec::new(),
        go: None,
    }
}

#[cfg(unix)]
pub(crate) fn engine_at(name: &str, path: &std::path::Path) -> PlayerConfig {
    PlayerConfig::Engine {
        name: name.to_string(),
        path: path.to_string_lossy().into_owned(),
        options: Vec::new(),
        go: None,
    }
}

/// A minimal UCI engine as a `/bin/sh` script: logs every command it
/// receives into `engine.log` beside itself, answers `uci`/`isready`, and
/// always replies `bestmove e2e4` to a `go`.
#[cfg(unix)]
pub(crate) fn fake_engine_script(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    let script = dir.join("fake-engine.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         LOG=\"$(dirname \"$0\")/engine.log\"\n\
         while read -r cmd; do\n\
         \tprintf '%s\\n' \"$cmd\" >> \"$LOG\"\n\
         \tcase \"$cmd\" in\n\
         \tuci) printf 'id name FakeEngine\\nuciok\\n' ;;\n\
         \tisready) printf 'readyok\\n' ;;\n\
         \tgo*) printf 'bestmove e2e4\\n' ;;\n\
         \tquit) exit 0 ;;\n\
         \tesac\n\
         done\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    (script, dir.join("engine.log"))
}

/// Reads the engine log, retrying briefly: a command is written to the
/// pipe before the script appends it, so the newest line may lag.
#[cfg(unix)]
pub(crate) async fn engine_log(log: &std::path::Path) -> String {
    for _ in 0..40 {
        if let Ok(content) = tokio::fs::read_to_string(log).await {
            return content;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("engine log {} was never created", log.display());
}

#[cfg(unix)]
pub(crate) async fn engine_log_containing(log: &std::path::Path, needle: &str) -> String {
    let mut last = String::new();
    for _ in 0..40 {
        if let Ok(content) = tokio::fs::read_to_string(log).await {
            if content.contains(needle) {
                return content;
            }
            last = content;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("engine log never contained {needle:?}; last content:\n{last}")
}

pub(crate) fn tc(initial_time: u64, increment: u64) -> TimeControl {
    TimeControl {
        initial_time,
        increment,
    }
}

pub(crate) fn hvh_config() -> GameConfig {
    GameConfig {
        white: human("White"),
        black: human("Black"),
        white_time_control: None,
        black_time_control: None,
        initial_fen: None,
        initial_moves: Vec::new(),
        opening_book: None,
    }
}

pub(crate) fn controller(config: GameConfig) -> GameController {
    GameController::new("test-game".to_string(), config).unwrap()
}

/// Push the clock's last tick far into the past so that the elapsed time
/// definitely exceeds `secs`. Combined with the saturating subtractions in
/// the clock code, this makes clock assertions exact without sleeping.
pub(crate) fn tick_in_past(ctrl: &mut GameController, secs: u64) {
    ctrl.clock
        .as_mut()
        .expect("controller should have a clock")
        .last_tick = Instant::now()
        .checked_sub(Duration::from_secs(secs))
        .unwrap();
}

pub(crate) fn write_zip(path: &str, files: &[(&str, &[u8])]) {
    let file = File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    for (name, content) in files {
        writer.start_file(*name, SimpleFileOptions::default()).unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap();
}

/// The 16-byte big-endian polyglot record (key u64, move u16, weight u16,
/// 4 padding bytes) for: start position -> e2e4, encoded as (12 << 6) | 28.
pub(crate) fn startpos_e4_record() -> Vec<u8> {
    use polyglot_book_rs::polyglot_hash_from_fen;

    let key = polyglot_hash_from_fen(START_FEN).unwrap();
    let move_data: u16 = (12 << 6) | 28; // e2 -> e4
    let weight: u16 = 3;
    let mut record = Vec::new();
    record.extend_from_slice(&key.to_be_bytes());
    record.extend_from_slice(&move_data.to_be_bytes());
    record.extend_from_slice(&weight.to_be_bytes());
    record.extend_from_slice(&[0u8; 4]);
    record
}

/// A temp file with the given extension, kept alive by the caller.
pub(crate) fn temp_book(suffix: &str) -> (tempfile::NamedTempFile, String) {
    let tmp = tempfile::Builder::new().suffix(suffix).tempfile().unwrap();
    let path = tmp.path().to_str().unwrap().to_string();
    (tmp, path)
}

pub(crate) fn config_with_book(path: &str, white: PlayerConfig, black: PlayerConfig) -> GameConfig {
    GameConfig {
        white,
        black,
        opening_book: Some(OpeningBookConfig {
            path: path.to_string(),
            max_ply: 40,
        }),
        ..hvh_config()
    }
}

/// Mock Tauri app with the game events mounted into the tauri-specta
/// registry (required for `Event::emit` to resolve event names).
pub(crate) fn mock_app() -> tauri::App<MockRuntime> {
    let specta_builder = tauri_specta::Builder::<MockRuntime>::new()
        .events(tauri_specta::collect_events![
            GameMoveEvent,
            ClockUpdateEvent,
            GameOverEvent
        ]);
    let app = mock_builder()
        .build(mock_context(noop_assets()))
        .unwrap();
    specta_builder.mount_events(app.handle());
    app
}

/// An `AppState` for command tests that only need `game_manager`.
/// `AppState::default()` initializes OAuth, which binds a loopback socket
/// (unavailable in restricted test environments), so every field is set
/// explicitly and the `AuthState` is built without opening a socket.
pub(crate) fn game_manager_app_state() -> crate::AppState {
    use oauth2::{
        basic::BasicClient, AuthUrl, ClientId, CsrfToken, PkceCodeChallenge,
        PkceCodeVerifier, RedirectUrl, TokenUrl,
    };
    use std::net::SocketAddr;

    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    // `new` exists on the pristine EndpointNotSet shape; each setter
    // transitions one marker, ending at HasAuthUrl + HasTokenUrl set
    let client = BasicClient::new(ClientId::new("org.encroissant.app".to_string()))
        .set_auth_uri(AuthUrl::new("https://lichess.org/oauth".to_string()).unwrap())
        .set_token_uri(TokenUrl::new("https://lichess.org/api/token".to_string()).unwrap())
        .set_redirect_uri(RedirectUrl::new("http://127.0.0.1/callback".to_string()).unwrap());

    crate::AppState {
        duckdb_connection_pool: Default::default(),
        player_catalogs: Default::default(),
        aixchess_extension_path: Default::default(),
        position_caches: Default::default(),
        pgn_offsets: Default::default(),
        engine_processes: Default::default(),
        analysis_cancel_flags: Default::default(),
        auth: crate::oauth::AuthState {
            csrf_token: CsrfToken::new_random(),
            pkce: Arc::new((
                challenge,
                PkceCodeVerifier::secret(&verifier).to_string(),
            )),
            client: Arc::new(client),
            // parsing performs no syscall; nothing ever binds this address
            socket_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        },
        game_manager: Default::default(),
        progress_state: Default::default(),
    }
}

/// Mock app with `AppState` managed, for exercising the `#[tauri::command]`
/// wrappers that take no `AppHandle` argument.
pub(crate) fn mock_app_with_state() -> tauri::App<MockRuntime> {
    let specta_builder = tauri_specta::Builder::<MockRuntime>::new()
        .events(tauri_specta::collect_events![
            GameMoveEvent,
            ClockUpdateEvent,
            GameOverEvent
        ]);
    let app = mock_builder()
        .manage(game_manager_app_state())
        .build(mock_context(noop_assets()))
        .unwrap();
    specta_builder.mount_events(app.handle());
    app
}

/// A temp .bin file holding the startpos -> e2e4 polyglot book entry.
pub(crate) fn startpos_e4_book() -> (tempfile::NamedTempFile, String) {
    let (tmp, path) = temp_book(".bin");
    File::create(&path)
        .unwrap()
        .write_all(&startpos_e4_record())
        .unwrap();
    (tmp, path)
}

pub(crate) const FOOLS_MATE: [&str; 4] = ["f2f3", "e7e5", "g2g4", "d8h4"];

pub(crate) fn play_fools_mate(ctrl: &mut GameController) {
    for uci in FOOLS_MATE {
        ctrl.apply_move(uci).unwrap();
    }
}

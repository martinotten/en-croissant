//! Shared test fixtures for the ec-game modules.
#![cfg(test)]
use std::{fs::File, io::Write, sync::Arc, time::Duration};

use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use crate::{clock::ManualClock, controller::GameController, types::*};

pub(crate) const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
// The game renders FENs with EnPassantMode::Legal, so the ep square only
// appears when an en-passant capture is actually legal.
pub(crate) const AFTER_E4_FEN: &str = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";
pub(crate) const AFTER_E4_E5_FEN: &str =
    "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2";

pub(crate) const FOOLS_MATE: [&str; 4] = ["f2f3", "e7e5", "g2g4", "d8h4"];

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
    GameController::new_with_clock(
        "test-game".to_string(),
        config,
        Arc::new(ManualClock::new()),
    )
    .unwrap()
}

/// Advance the injected manual clock of a controller created by `controller`.
pub(crate) fn advance_clock(ctrl: &GameController, secs: u64) {
    let clock = ctrl
        .clock_source
        .as_any()
        .downcast_ref::<ManualClock>()
        .expect("test controller should use a ManualClock");
    clock.advance(Duration::from_secs(secs));
}

pub(crate) fn play_fools_mate(ctrl: &mut GameController) {
    for uci in FOOLS_MATE {
        ctrl.apply_move(uci).unwrap();
    }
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

pub(crate) fn write_zip(path: &str, files: &[(&str, &[u8])]) {
    let file = File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    for (name, content) in files {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap();
}

/// The 16-byte big-endian polyglot record (key u64, move u16, weight u16,
/// 4 padding bytes) for: start position -> e2e4, encoded as (12 << 6) | 28.
pub(crate) fn startpos_e4_record() -> Vec<u8> {
    use polyglot_book_rs::polyglot_hash_from_fen;

    let key = polyglot_hash_from_fen(START_FEN).unwrap();
    let move_data: u16 = (12 << 6) | 28;
    let weight: u16 = 3;
    let mut record = Vec::new();
    record.extend_from_slice(&key.to_be_bytes());
    record.extend_from_slice(&move_data.to_be_bytes());
    record.extend_from_slice(&weight.to_be_bytes());
    record.extend_from_slice(&[0u8; 4]);
    record
}

pub(crate) fn temp_book(suffix: &str) -> (tempfile::NamedTempFile, String) {
    let tmp = tempfile::Builder::new().suffix(suffix).tempfile().unwrap();
    let path = tmp.path().to_str().unwrap().to_string();
    (tmp, path)
}

pub(crate) fn startpos_e4_book() -> (tempfile::NamedTempFile, String) {
    let (tmp, path) = temp_book(".bin");
    File::create(&path)
        .unwrap()
        .write_all(&startpos_e4_record())
        .unwrap();
    (tmp, path)
}

/// Writes an executable script.
///
/// A child process does the writing. If this process opened the file itself, a
/// process started by a parallel test could inherit the open handle, and running
/// the script would fail with "Text file busy" (ETXTBSY) on Linux.
#[cfg(unix)]
pub(crate) fn write_script(path: &std::path::Path, body: &str) {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut writer = Command::new("/bin/sh")
        .args(["-c", r#"cat > "$0" && chmod 755 "$0""#])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // Dropping the handle ends the script's input.
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
}

/// A minimal UCI engine as a `/bin/sh` script: logs every command it
/// receives into `engine.log` beside itself, answers `uci`/`isready`, and
/// always replies `bestmove e2e4` to a `go`.
#[cfg(unix)]
pub(crate) fn fake_engine_script(
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let script = dir.join("fake-engine.sh");
    write_script(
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
         \tdone\n",
    );
    (script, dir.join("engine.log"))
}

/// Reads the engine log, retrying briefly: a command is written to the pipe
/// before the script appends it, so the newest line may lag.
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

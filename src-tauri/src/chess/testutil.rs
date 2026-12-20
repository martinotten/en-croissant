use std::path::{Path, PathBuf};
use std::time::Duration;

use shakmaty::{fen::Fen, CastlingMode, Chess, FromSetup};

/// Reads the engine log, retrying briefly: a command is written to the
/// pipe before the script appends it, so the newest line may lag.
#[cfg(unix)]
pub(super) async fn engine_log(log: &Path) -> String {
    for _ in 0..40 {
        if let Ok(content) = tokio::fs::read_to_string(log).await {
            return content;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("engine log {} was never created", log.display());
}

/// Like [`engine_log`], but waits until the log contains `needle`.
#[cfg(unix)]
pub(super) async fn engine_log_containing(log: &Path, needle: &str) -> String {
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

/// Build a `Chess` position from a FEN string, always through the Chess960
/// castling mode (the setup carries the castling rights, so this matches how
/// the engine itself interprets the position).
pub(super) fn pos(fen: &str) -> Chess {
    let fen: Fen = fen.parse().unwrap();
    Chess::from_setup(fen.into_setup(), CastlingMode::Chess960).unwrap()
}

/// Mock Tauri app with an `AppState` managed, the chess events mounted and
/// every chess command registered for IPC — the command tests call the
/// functions directly, the IPC test exercises the tauri wrappers.
pub(super) fn mock_app() -> tauri::App<tauri::test::MockRuntime> {
    let app = tauri::test::mock_builder()
        .manage(crate::AppState::default())
        .invoke_handler(tauri::generate_handler![
            super::analysis::analyze_game,
            super::analysis::cancel_analysis,
            super::commands::get_best_moves,
            super::commands::get_engine_config,
            super::commands::get_engine_logs,
            super::commands::kill_engine,
            super::commands::kill_engines,
            super::commands::stop_engine,
        ])
        .build(tauri::test::mock_context(tauri::test::noop_assets()))
        .unwrap();
    tauri_specta::Builder::<tauri::test::MockRuntime>::new()
        .events(tauri_specta::collect_events![
            super::types::BestMovesPayload,
            crate::progress::ProgressEvent
        ])
        .mount_events(app.handle());
    app
}

/// The info/bestmove block every fake `go` answer prints. Two complete
/// MultiPV batches (depth 1 and 2) so `real_multipv = 2` completes, an
/// out-of-order `multipv 2` line (skipped: the batch expects 1), a
/// lowerbound line (skipped by the caller), an illegal-pv line (parse
/// error -> `warn!`), four more depth-2 batches (the 5/second emit rate
/// limiter passes the first five batch emits and suppresses the sixth), a
/// stale depth-1 batch after them (shallower than the last one, skipped
/// without emitting) and a pv-less line (`NoMovesFound`). `e2e4` is only
/// legal from the start position, which is what the per-position
/// assertions rely on.
#[cfg(unix)]
const INFO_LINES: [&str; 20] = [
    // a stray non-Info line: covers the `_ => {}` arm of both search loops
    "readyok",
    // out of order: multipv 2 arrives while the batch is empty
    "info depth 1 nodes 90 nps 900 multipv 2 score cp 15 pv e2e4 d7d5",
    "info depth 1 nodes 100 nps 1000 multipv 1 score cp 20 pv e2e4",
    "info depth 1 nodes 200 nps 1000 multipv 2 score cp 10 pv e2e4 d7d5",
    "info depth 1 nodes 50 nps 500 multipv 1 score cp 5 lowerbound pv e2e4",
    "info depth 1 nodes 60 nps 600 multipv 1 score cp 6 pv e1g3",
    "info depth 2 nodes 300 nps 1000 multipv 1 score cp 30 pv e2e4",
    "info depth 2 nodes 400 nps 1000 multipv 2 score cp 25 pv e2e4 d7d5",
    // four further depth-2 batches: equal depth still passes the
    // `cur_depth >= last_depth` gate, so batches 3-6 emit — and the
    // rate limiter (5/second) suppresses the sixth
    "info depth 2 nodes 310 nps 1000 multipv 1 score cp 31 pv e2e4",
    "info depth 2 nodes 410 nps 1000 multipv 2 score cp 26 pv e2e4 d7d5",
    "info depth 2 nodes 320 nps 1000 multipv 1 score cp 32 pv e2e4",
    "info depth 2 nodes 420 nps 1000 multipv 2 score cp 27 pv e2e4 d7d5",
    "info depth 2 nodes 330 nps 1000 multipv 1 score cp 33 pv e2e4",
    "info depth 2 nodes 430 nps 1000 multipv 2 score cp 28 pv e2e4 d7d5",
    "info depth 2 nodes 340 nps 1000 multipv 1 score cp 34 pv e2e4",
    "info depth 2 nodes 440 nps 1000 multipv 2 score cp 29 pv e2e4 d7d5",
    // a stale depth-1 batch after the depth-2 ones: shallower than the
    // last completed batch, so it completes without emitting
    "info depth 1 nodes 110 nps 1000 multipv 1 score cp 21 pv e2e4",
    "info depth 1 nodes 210 nps 1000 multipv 2 score cp 11 pv e2e4 d7d5",
    // a pv-less line: `NoMovesFound`, ignored
    "info depth 2 nodes 9 nps 90 multipv 1 score cp 7",
    "bestmove e2e4",
];

#[cfg(unix)]
fn info_block() -> String {
    INFO_LINES
        .iter()
        .map(|line| format!("\t\tprintf '{line}\\n'\n"))
        .collect()
}

#[cfg(unix)]
fn write_engine_script(path: &Path, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.with_file_name("engine.log")
}

/// A UCI engine script whose `go` case is `go_body`, used by the fixtures
/// below. Logs every command to `engine.log` beside itself.
#[cfg(unix)]
fn script_with_go_case(dir: &Path, name: &str, go_body: &str) -> (PathBuf, PathBuf) {
    let script = dir.join(format!("{name}.sh"));
    let body = format!(
        "#!/bin/sh\n\
         LOG=\"$(dirname \"$0\")/engine.log\"\n\
         while read -r cmd; do\n\
         \tprintf '%s\\n' \"$cmd\" >> \"$LOG\"\n\
         \tcase \"$cmd\" in\n\
         \tuci) printf 'id name FakeEngine\\nuciok\\n' ;;\n\
         \tisready) printf 'readyok\\n' ;;\n\
         \tgo*)\n{go}\n\
         \tesac\n\
         \tdone\n",
        go = go_body,
    );
    let log = write_engine_script(&script, &body);
    (script, log)
}

/// Search engine for `get_best_moves`: answers `go` with the info block and
/// `bestmove e2e4`, then exits — the EOF ends the command's read loop and
/// the process is cleaned up.
#[cfg(unix)]
pub(super) fn search_engine_script(dir: &Path) -> (PathBuf, PathBuf) {
    script_with_go_case(
        dir,
        "search-engine",
        &format!("{}\n\t\texit 0\n\t\t;;", info_block()),
    )
}

/// Analysis engine for `analyze_game`: same answers, but stays alive until
/// `quit` so the single process can serve every position of the analysis.
#[cfg(unix)]
pub(super) fn analysis_engine_script(dir: &Path) -> (PathBuf, PathBuf) {
    script_with_go_case(dir, "analysis-engine", &format!("{}\n\t\t;;", info_block()))
}

/// Same, but the `go` answer is delayed by a second so a concurrent
/// `cancel_analysis` lands while the first position is being searched.
#[cfg(unix)]
pub(super) fn slow_analysis_engine_script(dir: &Path) -> (PathBuf, PathBuf) {
    script_with_go_case(
        dir,
        "slow-analysis-engine",
        &format!("\t\tsleep 1\n{}\n\t\t;;", info_block()),
    )
}

/// Config engine for `get_engine_config`: announces an id and one option,
/// then `uciok`.
#[cfg(unix)]
pub(super) fn config_engine_script(dir: &Path) -> (PathBuf, PathBuf) {
    let script = dir.join("config-engine.sh");
    let body = "#!/bin/sh\n\
         LOG=\"$(dirname \"$0\")/engine.log\"\n\
         while read -r cmd; do\n\
         \tprintf '%s\\n' \"$cmd\" >> \"$LOG\"\n\
         \tcase \"$cmd\" in\n\
         \tuci) printf 'id name FakeEngine 1.0\\noption name Hash type spin default 16 min 4 max 1024\\nuciok\\n' ;;\n\
         \tisready) printf 'readyok\\n' ;;\n\
         \tquit) exit 0 ;;\n\
         \tesac\n\
         \tdone\n";
    let log = write_engine_script(&script, body);
    (script, log)
}

#![cfg(unix)]

use std::{
    convert::Infallible,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ec_services::game_analysis::{
    analyze_game, AnalysisOptions, AnalysisProgress, CancelToken, EngineOption, FnNoveltyLookup,
    GameAnalysisError, GoMode, NoveltyLookup,
};
use shakmaty::fen::Fen;
use tempfile::TempDir;

const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
const QUEEN_LINE: [&str; 5] = ["e2e4", "e7e5", "d1h5", "b8c6", "h5f7"];

fn s(moves: &[&str]) -> Vec<String> {
    moves.iter().map(|m| m.to_string()).collect()
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn analysis_engine(dir: &Path) -> (PathBuf, PathBuf) {
    let path = script(
        dir,
        "analysis-engine.sh",
        r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'id name FakeEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 1 nodes 100 nps 1000 multipv 1 score cp 20 wdl 400 350 250 pv e2e4\n'
      printf 'info depth 1 nodes 200 nps 1000 multipv 2 score cp 10 pv e2e4 d7d5\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
    );
    let log = dir.join("engine.log");
    (path, log)
}

fn slow_analysis_engine(dir: &Path) -> (PathBuf, PathBuf) {
    let path = script(
        dir,
        "slow-analysis-engine.sh",
        r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'id name FakeEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      sleep 1
      printf 'info depth 1 nodes 100 nps 1000 multipv 1 score cp 20 pv e2e4\n'
      printf 'info depth 1 nodes 200 nps 1000 multipv 2 score cp 10 pv e2e4 d7d5\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) exit 0 ;;
  esac
done
"#,
    );
    let log = dir.join("engine.log");
    (path, log)
}

async fn engine_log_containing(log: &Path, needle: &str) -> String {
    let mut last = String::new();
    for _ in 0..100 {
        if let Ok(content) = tokio::fs::read_to_string(log).await {
            if content.contains(needle) {
                return content;
            }
            last = content;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("engine log never contained {needle:?}; last content:\n{last}");
}

fn options(moves: &[&str], annotate_novelties: bool, reversed: bool) -> AnalysisOptions {
    AnalysisOptions {
        fen: START_FEN.to_string(),
        moves: s(moves),
        annotate_novelties,
        reference_db: annotate_novelties.then(|| PathBuf::from("unused.duckdb")),
        reversed,
    }
}

async fn run_report(
    engine: PathBuf,
    go_mode: GoMode,
    options: AnalysisOptions,
    uci_options: Vec<EngineOption>,
) -> Result<Vec<ec_services::game_analysis::MoveAnalysis>, GameAnalysisError<Infallible>> {
    let progress = |_: AnalysisProgress| Ok::<(), Infallible>(());
    analyze_game::<FnNoveltyLookup<fn(&Fen) -> Result<bool, Infallible>>, _, Infallible>(
        engine,
        go_mode,
        options,
        uci_options,
        CancelToken::new(),
        progress,
        None,
    )
    .await
}

#[tokio::test]
async fn covers_every_position_forces_multipv_and_finishes_progress() {
    let dir = TempDir::new().unwrap();
    let (engine, log) = analysis_engine(dir.path());
    let updates = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&updates);
    let progress = move |update: AnalysisProgress| {
        sink.lock().unwrap().push(update);
        Ok::<(), Infallible>(())
    };

    let result = analyze_game::<FnNoveltyLookup<fn(&Fen) -> Result<bool, Infallible>>, _, _>(
        engine,
        GoMode::Depth(1),
        options(&["e2e4"], false, false),
        vec![
            EngineOption {
                name: "MultiPV".to_string(),
                value: "5".to_string(),
            },
            EngineOption {
                name: "Hash".to_string(),
                value: "128".to_string(),
            },
        ],
        CancelToken::new(),
        progress,
        None,
    )
    .await
    .unwrap();

    let log_text = engine_log_containing(&log, "setoption name MultiPV value 2").await;
    assert!(
        log_text.contains("setoption name Hash value 128"),
        "{log_text}"
    );
    assert_eq!(result.len(), 2);
    assert!(!result[0].best.is_empty());
    assert_eq!(result[0].best[0].score.wdl, Some((400, 350, 250)));
    assert!(result[1].best.is_empty());
    assert!(!result[0].is_sacrifice && !result[1].is_sacrifice);

    let updates = updates.lock().unwrap();
    assert_eq!(updates.len(), 3);
    assert_eq!(
        updates[0],
        AnalysisProgress {
            progress: 0.0,
            finished: false
        }
    );
    assert_eq!(
        updates[1],
        AnalysisProgress {
            progress: 50.0,
            finished: false
        }
    );
    assert_eq!(
        updates[2],
        AnalysisProgress {
            progress: 100.0,
            finished: true
        }
    );
}

#[tokio::test]
async fn reversed_searches_backwards_but_returns_natural_order() {
    let dir = TempDir::new().unwrap();
    let (engine, log) = analysis_engine(dir.path());
    let result = run_report(
        engine,
        GoMode::Depth(1),
        options(&QUEEN_LINE, false, true),
        Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(result.len(), 6);
    assert!(result[5].is_sacrifice);
    assert!(!result[0].is_sacrifice);

    let queen_prefix = "moves e2e4 e7e5 d1h5 b8c6 h5f7";
    let log_text = engine_log_containing(&log, queen_prefix).await;
    let first_position = log_text
        .lines()
        .find(|line| line.starts_with("position fen"))
        .unwrap();
    assert!(first_position.contains(queen_prefix), "{first_position}");
}

#[tokio::test]
async fn requires_a_reference_lookup_for_novelty_annotation() {
    let dir = TempDir::new().unwrap();
    let (engine, _log) = analysis_engine(dir.path());
    let err = run_report(
        engine,
        GoMode::Depth(1),
        options(&[], true, false),
        Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GameAnalysisError::MissingReferenceDatabase));
}

#[tokio::test]
async fn annotates_only_the_first_novelty_and_stops_looking_up() {
    let dir = TempDir::new().unwrap();
    let (engine, _log) = analysis_engine(dir.path());
    let queried = Arc::new(Mutex::new(Vec::<String>::new()));
    let queried_by_lookup = Arc::clone(&queried);
    let lookup = FnNoveltyLookup(move |fen: &Fen| {
        let text = fen.to_string();
        queried_by_lookup.lock().unwrap().push(text.clone());
        // Start position is in the reference database; after 1.e4 is novel.
        let in_db = text == START_FEN;
        Ok::<bool, Infallible>(in_db)
    });
    let progress = |_: AnalysisProgress| Ok::<(), Infallible>(());
    let result = analyze_game::<_, _, Infallible>(
        engine,
        GoMode::Depth(1),
        options(&["e2e4", "e7e5"], true, false),
        Vec::new(),
        CancelToken::new(),
        progress,
        Some(&lookup),
    )
    .await
    .unwrap();
    assert_eq!(result.len(), 3);
    assert!(!result[0].novelty);
    assert!(result[1].novelty);
    assert!(!result[2].novelty);
    assert_eq!(queried.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn propagates_novelty_lookup_errors() {
    let dir = TempDir::new().unwrap();
    let (engine, _log) = analysis_engine(dir.path());
    let lookup = FnNoveltyLookup(|_fen: &Fen| -> Result<bool, &'static str> { Err("db down") });
    let progress = |_: AnalysisProgress| Ok::<(), &'static str>(());
    let err = analyze_game::<_, _, &'static str>(
        engine,
        GoMode::Depth(1),
        options(&[], true, false),
        Vec::new(),
        CancelToken::new(),
        progress,
        Some(&lookup),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GameAnalysisError::Novelty("db down")));
}

#[tokio::test]
async fn propagates_progress_errors() {
    let dir = TempDir::new().unwrap();
    let (engine, _log) = analysis_engine(dir.path());
    let progress = |_: AnalysisProgress| Err::<(), &'static str>("progress failed");
    let err =
        analyze_game::<FnNoveltyLookup<fn(&Fen) -> Result<bool, &'static str>>, _, &'static str>(
            engine,
            GoMode::Depth(1),
            options(&[], false, false),
            Vec::new(),
            CancelToken::new(),
            progress,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        GameAnalysisError::Progress("progress failed")
    ));
}

#[tokio::test]
async fn rejects_options_that_inject_commands_before_spawning() {
    let dir = TempDir::new().unwrap();
    let ran = dir.path().join("ran");
    let engine = script(
        dir.path(),
        "ran-engine.sh",
        &format!("#!/bin/sh\ntouch \"{}\"\n", ran.display()),
    );
    let err = run_report(
        engine,
        GoMode::Depth(1),
        options(&[], false, false),
        vec![EngineOption {
            name: "Hash".to_string(),
            value: "16\ngo infinite".to_string(),
        }],
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GameAnalysisError::InvalidOption(_)));
    assert!(!ran.exists());

    let err = run_report(
        dir.path().join("does-not-matter"),
        GoMode::Depth(1),
        options(&[], false, false),
        vec![EngineOption {
            name: "   ".to_string(),
            value: "1".to_string(),
        }],
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GameAnalysisError::InvalidOption(_)));
}

#[tokio::test]
async fn returns_cancelled_when_cancelled_between_searches() {
    let dir = TempDir::new().unwrap();
    let (engine, _log) = slow_analysis_engine(dir.path());
    let cancel = CancelToken::new();
    let cancel_task = cancel.clone();
    let progress = |_: AnalysisProgress| Ok::<(), Infallible>(());
    let task = tokio::spawn(async move {
        analyze_game::<FnNoveltyLookup<fn(&Fen) -> Result<bool, Infallible>>, _, Infallible>(
            engine,
            GoMode::Depth(1),
            options(&["e2e4"], false, false),
            Vec::new(),
            cancel_task,
            progress,
            None,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("analysis did not end within 10s")
        .unwrap();
    assert!(matches!(result, Err(GameAnalysisError::Cancelled)));
}

#[tokio::test]
async fn honours_a_cancel_during_the_final_search() {
    let dir = TempDir::new().unwrap();
    let (engine, log) = slow_analysis_engine(dir.path());
    let cancel = CancelToken::new();
    let cancel_task = cancel.clone();
    let progress = |_: AnalysisProgress| Ok::<(), Infallible>(());
    let task = tokio::spawn(async move {
        analyze_game::<FnNoveltyLookup<fn(&Fen) -> Result<bool, Infallible>>, _, Infallible>(
            engine,
            GoMode::Depth(1),
            options(&[], false, false),
            Vec::new(),
            cancel_task,
            progress,
            None,
        )
        .await
    });
    let _ = engine_log_containing(&log, "go depth 1").await;
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("analysis did not end within 10s")
        .unwrap();
    assert!(matches!(result, Err(GameAnalysisError::Cancelled)));
}

#[tokio::test]
async fn cancel_interrupts_a_running_search() {
    let dir = TempDir::new().unwrap();
    let engine = script(
        dir.path(),
        "endless-engine.sh",
        r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*) sleep 30 ;;
    quit) exit 0 ;;
  esac
done
"#,
    );
    let cancel = CancelToken::new();
    let cancel_task = cancel.clone();
    let task = tokio::spawn(async move {
        analyze_game::<FnNoveltyLookup<fn(&Fen) -> Result<bool, Infallible>>, _, Infallible>(
            engine,
            GoMode::Depth(1),
            options(&["e2e4"], false, false),
            Vec::new(),
            cancel_task,
            |_: AnalysisProgress| Ok(()),
            None,
        )
        .await
    });
    engine_log_containing(&dir.path().join("engine.log"), "go depth 1").await;
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("cancel waited for the running search")
        .unwrap();
    assert!(matches!(result, Err(GameAnalysisError::Cancelled)));
}

#[tokio::test]
async fn propagates_spawn_fen_and_move_errors() {
    let err = run_report(
        PathBuf::from("/nonexistent/engine"),
        GoMode::Infinite,
        options(&[], false, false),
        Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GameAnalysisError::Io(_)));

    let dir = TempDir::new().unwrap();
    let (engine, _log) = analysis_engine(dir.path());
    let mut bad_fen = options(&[], false, false);
    bad_fen.fen = "not-a-fen".to_string();
    let err = run_report(engine.clone(), GoMode::Infinite, bad_fen, Vec::new())
        .await
        .unwrap_err();
    assert!(matches!(err, GameAnalysisError::InvalidFen(_)));

    let err = run_report(
        engine,
        GoMode::Infinite,
        options(&["e2e9"], false, false),
        Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, GameAnalysisError::ParseUciMove(_)));
}

struct CountingLookup {
    queried: Arc<Mutex<usize>>,
}

impl NoveltyLookup<Infallible> for CountingLookup {
    fn is_position_in_db<'a>(
        &'a self,
        _fen: &'a Fen,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, Infallible>> + Send + 'a>>
    {
        *self.queried.lock().unwrap() += 1;
        Box::pin(std::future::ready(Ok(true)))
    }
}

#[tokio::test]
async fn supports_custom_async_novelty_lookup_trait_impls() {
    let dir = TempDir::new().unwrap();
    let (engine, _log) = analysis_engine(dir.path());
    let queried = Arc::new(Mutex::new(0));
    let lookup = CountingLookup {
        queried: Arc::clone(&queried),
    };
    let progress = |_: AnalysisProgress| Ok::<(), Infallible>(());
    let result = analyze_game(
        engine,
        GoMode::Depth(1),
        options(&["e2e4"], true, false),
        Vec::new(),
        CancelToken::new(),
        progress,
        Some(&lookup),
    )
    .await
    .unwrap();
    assert_eq!(result.len(), 2);
    assert!(!result[0].novelty);
    assert!(!result[1].novelty);
    assert_eq!(*queried.lock().unwrap(), 2);
}

#[tokio::test]
async fn finishes_quickly_after_cancel_without_leaving_engine_running() {
    let dir = TempDir::new().unwrap();
    let (engine, log) = slow_analysis_engine(dir.path());
    let cancel = CancelToken::new();
    let cancel_task = cancel.clone();
    let progress = |_: AnalysisProgress| Ok::<(), Infallible>(());
    let task = tokio::spawn(async move {
        analyze_game::<FnNoveltyLookup<fn(&Fen) -> Result<bool, Infallible>>, _, Infallible>(
            engine,
            GoMode::Depth(1),
            options(&[], false, false),
            Vec::new(),
            cancel_task,
            progress,
            None,
        )
        .await
    });
    let _ = engine_log_containing(&log, "go depth 1").await;
    let started = Instant::now();
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(GameAnalysisError::Cancelled)));
    assert!(started.elapsed() < Duration::from_secs(3));
}

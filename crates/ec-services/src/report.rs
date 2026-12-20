//! Non-blocking bounded-depth evaluation of a list of positions.
//!
//! [`Report::launch`] starts one background worker owning a single UCI engine
//! process. Every requested position yields exactly one result, in order,
//! including terminal positions (checkmate/stalemate/insufficient material),
//! which are scored directly without searching. Dropping a [`Report`] cancels
//! startup or search and tears down/reaps the engine off the caller's thread;
//! [`Report::cancel`] returns the worker handle for callers that want to join.

use std::{
    fmt,
    path::PathBuf,
    process::Stdio,
    sync::{
        mpsc::{self, Receiver, Sender},
        Arc, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use shakmaty::{fen::Fen, CastlingMode, Chess, Color, KnownOutcome, Outcome, Position};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::watch,
};
use vampirc_uci::{
    parse_one,
    uci::{Score, ScoreValue},
    UciInfoAttribute, UciMessage,
};

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const SEARCH_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(150);

/// A background batch evaluation of positions with one UCI process.
pub struct Report {
    results: Arc<ReportMailbox>,
    cancel: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Report").finish_non_exhaustive()
    }
}

struct ReportMailbox {
    receiver: Mutex<Receiver<Result<(String, f32), String>>>,
}

impl ReportMailbox {
    fn new(receiver: Receiver<Result<(String, f32), String>>) -> Self {
        Self {
            receiver: Mutex::new(receiver),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Receiver<Result<(String, f32), String>>> {
        self.receiver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn try_recv(&self) -> Option<Result<(String, f32), String>> {
        match self.lock().try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => None,
        }
    }
}

impl Report {
    /// Launch a bounded-depth evaluation of `positions` without waiting for the
    /// engine handshake.
    ///
    /// Results arrive in input order through [`try_recv`](Self::try_recv) as
    /// `(fen, white_perspective_pawns)`. Mate scores are reported as `+100.0`
    /// or `-100.0`. Startup, invalid-FEN and engine errors arrive as
    /// `Err(String)`.
    pub fn launch(engine: PathBuf, positions: Vec<String>, depth: u8) -> Self {
        let (tx, rx) = mpsc::channel();
        let mailbox = Arc::new(ReportMailbox::new(rx));
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let worker = thread::Builder::new()
            .name("ec-report".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = tx.send(Err(format!(
                            "engine error: failed to start runtime: {error}"
                        )));
                        return;
                    }
                };
                runtime.block_on(run_worker(engine, positions, depth, cancel_rx, tx));
            });

        match worker {
            Ok(thread) => Self {
                results: mailbox,
                cancel: cancel_tx,
                thread: Some(thread),
            },
            Err(error) => {
                let (tx, rx) = mpsc::channel();
                let _ = tx.send(Err(format!(
                    "engine error: failed to spawn report worker: {error}"
                )));
                Self {
                    results: Arc::new(ReportMailbox::new(rx)),
                    cancel: cancel_tx,
                    thread: None,
                }
            }
        }
    }

    /// Drain the next position result without blocking.
    pub fn try_recv(&mut self) -> Option<Result<(String, f32), String>> {
        self.results.try_recv()
    }

    /// Begin cancellation while retaining a handle to join during shutdown.
    pub fn cancel(mut self) -> Option<JoinHandle<()>> {
        self.cancel.send_replace(true);
        self.thread.take()
    }
}

impl Drop for Report {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        // The detached worker owns and reaps its child after cancellation.
    }
}

enum Task {
    Invalid {
        error: String,
    },
    Terminal {
        fen: String,
        score: f32,
    },
    Search {
        fen: String,
        position: Chess,
        chess960: bool,
    },
}

enum SetupEnd {
    Ready,
    Cancelled,
    Failed(String),
}

enum SearchEnd {
    Cancelled,
    Scored(f32),
    Failed(String),
}

fn parse_position(fen: &str) -> Result<(Chess, bool), String> {
    let parsed: Fen = fen
        .parse()
        .map_err(|error: shakmaty::fen::ParseFenError| format!("invalid FEN: {error}"))?;
    let setup = parsed.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);
    let position = match setup.position(castling_mode) {
        Ok(position) => position,
        Err(error) => error
            .ignore_too_much_material()
            .map_err(|error| format!("invalid FEN: {error}"))?,
    };
    Ok((position, castling_mode.is_chess960()))
}

fn terminal_score(position: &Chess) -> Option<f32> {
    match position.outcome() {
        Outcome::Known(KnownOutcome::Decisive { winner }) => Some(if winner == Color::White {
            100.0
        } else {
            -100.0
        }),
        Outcome::Known(KnownOutcome::Draw) => Some(0.0),
        Outcome::Unknown => None,
    }
}

fn score_to_pawns(score: &Score, turn: Color) -> f32 {
    match score.value {
        ScoreValue::Cp(cp) => {
            let cp = if turn == Color::Black { -cp } else { cp };
            cp as f32 / 100.0
        }
        ScoreValue::Mate(mate) => {
            if mate == 0 {
                return 0.0;
            }
            let sign = if mate > 0 { 100.0 } else { -100.0 };
            if turn == Color::Black {
                -sign
            } else {
                sign
            }
        }
    }
}

fn build_tasks(positions: &[String]) -> Vec<Task> {
    positions
        .iter()
        .map(|fen| match parse_position(fen) {
            Err(error) => Task::Invalid { error },
            Ok((position, chess960)) => match terminal_score(&position) {
                Some(score) => Task::Terminal {
                    fen: fen.clone(),
                    score,
                },
                None => Task::Search {
                    fen: fen.clone(),
                    position,
                    chess960,
                },
            },
        })
        .collect()
}

async fn send_line(stdin: &mut ChildStdin, line: &str) -> Result<(), String> {
    let mut command = String::with_capacity(line.len() + 1);
    command.push_str(line);
    command.push('\n');
    stdin
        .write_all(command.as_bytes())
        .await
        .map_err(|error| format!("engine error: failed to write to engine: {error}"))?;
    stdin
        .flush()
        .await
        .map_err(|error| format!("engine error: failed to flush engine input: {error}"))
}

async fn wait_for(
    reader: &mut Lines<BufReader<ChildStdout>>,
    expected: &str,
) -> Result<(), String> {
    loop {
        match reader.next_line().await {
            Ok(Some(line)) if line.trim().starts_with(expected) => return Ok(()),
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(format!(
                    "engine error: engine disconnected before {expected}"
                ));
            }
            Err(error) => {
                return Err(format!(
                    "engine error: failed to read engine output: {error}"
                ));
            }
        }
    }
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    let _ = cancel.changed().await;
}

async fn shut_down(child: &mut Child, stdin: &mut ChildStdin) {
    let _ = send_line(stdin, "quit").await;
    if tokio::time::timeout(SHUTDOWN_TIMEOUT, child.wait())
        .await
        .is_err()
    {
        kill_process_tree(child);
        let _ = child.wait().await;
    }
}

fn kill_process_tree(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: the child was spawned as its own process-group leader
        // (process_group(0)), so a negative pid signals only that engine and
        // any helper processes it spawned. Errors are ignored: the process
        // may already have exited.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    let _ = child.start_kill();
}

async fn kill_and_reap(child: &mut Child) {
    kill_process_tree(child);
    let _ = child.wait().await;
}

async fn run_worker(
    engine: PathBuf,
    positions: Vec<String>,
    depth: u8,
    mut cancel: watch::Receiver<bool>,
    tx: Sender<Result<(String, f32), String>>,
) {
    let tasks = build_tasks(&positions);
    let needs_engine = tasks.iter().any(|task| matches!(task, Task::Search { .. }));
    if !needs_engine {
        for task in tasks {
            let result = match task {
                Task::Invalid { error } => Err(error),
                Task::Terminal { fen, score } => Ok((fen, score)),
                Task::Search { .. } => unreachable!(),
            };
            let _ = tx.send(result);
        }
        return;
    }

    if *cancel.borrow() {
        return;
    }

    let chess960 = tasks
        .iter()
        .any(|task| matches!(task, Task::Search { chess960: true, .. }));

    let mut command = Command::new(&engine);
    if let Some(parent) = engine.parent() {
        if !parent.as_os_str().is_empty() {
            command.current_dir(parent);
        }
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    #[cfg(target_os = "windows")]
    command.creation_flags(0x08000000);

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(source) => {
            let _ = tx.send(Err(format!(
                "failed to start engine {}: {source}",
                engine.display()
            )));
            return;
        }
    };

    let Some(mut stdin) = child.stdin.take() else {
        kill_and_reap(&mut child).await;
        let _ = tx.send(Err("engine error: engine stdin was not piped".to_string()));
        return;
    };
    let Some(stdout) = child.stdout.take() else {
        kill_and_reap(&mut child).await;
        let _ = tx.send(Err("engine error: engine stdout was not piped".to_string()));
        return;
    };
    let mut reader = BufReader::new(stdout).lines();

    let setup_end = {
        let setup = async {
            send_line(&mut stdin, "uci").await?;
            wait_for(&mut reader, "uciok").await?;
            let chess960 = if chess960 { "true" } else { "false" };
            send_line(
                &mut stdin,
                &format!("setoption name UCI_Chess960 value {chess960}"),
            )
            .await?;
            send_line(&mut stdin, "isready").await?;
            wait_for(&mut reader, "readyok").await?;
            Ok::<(), String>(())
        };
        tokio::pin!(setup);
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel) => SetupEnd::Cancelled,
            _ = tokio::time::sleep(SETUP_TIMEOUT) =>
                SetupEnd::Failed("engine error: UCI handshake timed out".to_string()),
            result = &mut setup => match result {
                Ok(()) => SetupEnd::Ready,
                Err(error) => SetupEnd::Failed(error),
            },
        }
    };

    match setup_end {
        SetupEnd::Cancelled => {
            kill_and_reap(&mut child).await;
            return;
        }
        SetupEnd::Failed(error) => {
            kill_and_reap(&mut child).await;
            let _ = tx.send(Err(error));
            return;
        }
        SetupEnd::Ready => {}
    }

    for task in tasks {
        match task {
            Task::Invalid { error } => {
                let _ = tx.send(Err(error));
            }
            Task::Terminal { fen, score } => {
                let _ = tx.send(Ok((fen, score)));
            }
            Task::Search { fen, position, .. } => {
                if *cancel.borrow() {
                    kill_and_reap(&mut child).await;
                    return;
                }
                let position_command = format!("position fen {fen}");
                let search = async {
                    send_line(&mut stdin, &position_command).await?;
                    send_line(&mut stdin, &format!("go depth {depth}")).await?;
                    let turn = position.turn();
                    let mut best: Option<(u32, Score)> = None;
                    loop {
                        match reader.next_line().await {
                            Ok(Some(line)) => match parse_one(&line) {
                                UciMessage::Info(attrs) => {
                                    let mut info_depth = None;
                                    let mut info_multipv = 1u16;
                                    let mut info_score = None;
                                    for attr in attrs {
                                        match attr {
                                            UciInfoAttribute::Depth(value) => {
                                                info_depth = Some(value);
                                            }
                                            UciInfoAttribute::MultiPv(value) => {
                                                info_multipv = value;
                                            }
                                            UciInfoAttribute::Score(score) => {
                                                if score.lower_bound != Some(true)
                                                    && score.upper_bound != Some(true)
                                                {
                                                    info_score = Some(score);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    if info_multipv <= 1 {
                                        if let Some(score) = info_score {
                                            let depth = info_depth.unwrap_or(0);
                                            let replace = match &best {
                                                None => true,
                                                Some((previous_depth, _)) => {
                                                    depth >= *previous_depth
                                                }
                                            };
                                            if replace {
                                                best = Some((depth, score));
                                            }
                                        }
                                    }
                                }
                                UciMessage::BestMove { .. } => break,
                                _ => {}
                            },
                            Ok(None) => {
                                return Err(
                                    "engine error: engine disconnected before reporting bestmove"
                                        .to_string(),
                                );
                            }
                            Err(error) => {
                                return Err(format!(
                                    "engine error: failed to read engine output: {error}"
                                ));
                            }
                        }
                    }
                    let Some((_, score)) = best else {
                        return Err("engine error: engine did not report a score".to_string());
                    };
                    Ok::<f32, String>(score_to_pawns(&score, turn))
                };
                tokio::pin!(search);
                let search_end = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel) => SearchEnd::Cancelled,
                    _ = tokio::time::sleep(SEARCH_TIMEOUT) =>
                        SearchEnd::Failed(format!(
                            "engine error: search timed out at depth {depth}"
                        )),
                    result = &mut search => match result {
                        Ok(score) => SearchEnd::Scored(score),
                        Err(error) => SearchEnd::Failed(error),
                    },
                };
                match search_end {
                    SearchEnd::Cancelled => {
                        kill_and_reap(&mut child).await;
                        return;
                    }
                    SearchEnd::Failed(error) => {
                        kill_and_reap(&mut child).await;
                        let _ = tx.send(Err(error));
                        return;
                    }
                    SearchEnd::Scored(score) => {
                        let _ = tx.send(Ok((fen, score)));
                    }
                }
            }
        }
    }

    if *cancel.borrow() {
        kill_and_reap(&mut child).await;
        return;
    }
    shut_down(&mut child, &mut stdin).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    mod scripted {
        use super::*;
        use std::{
            fs, os::unix::fs::PermissionsExt, path::Path, process::Stdio, thread::sleep,
            time::Instant,
        };
        use tempfile::TempDir;

        const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        const AFTER_E4_FEN: &str = "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1";
        const BLACK_MATED_FEN: &str = "7k/6Q1/6K1/8/8/8/8/8 b - - 0 1";
        const WHITE_MATED_FEN: &str = "8/8/8/8/8/6k1/6q1/7K w - - 0 1";
        const STALEMATE_FEN: &str = "7k/5Q2/6K1/8/8/8/8/8 b - - 0 1";

        fn script(dir: &Path, body: &str) -> PathBuf {
            let path = dir.join("engine.sh");
            fs::write(&path, body).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
            path
        }

        fn drain_until<F>(
            report: &mut Report,
            timeout: Duration,
            done: F,
        ) -> Vec<Result<(String, f32), String>>
        where
            F: Fn(&[Result<(String, f32), String>]) -> bool,
        {
            let deadline = Instant::now() + timeout;
            let mut results = Vec::new();
            loop {
                while let Some(result) = report.try_recv() {
                    results.push(result);
                    if done(&results) {
                        return results;
                    }
                }
                if Instant::now() >= deadline {
                    panic!("timed out waiting for report results: {results:?}");
                }
                sleep(Duration::from_millis(10));
            }
        }

        fn process_alive(pid: u32) -> bool {
            std::process::Command::new("kill")
                .arg("-0")
                .arg(pid.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        }

        fn wait_for_done(dir: &Path) {
            let done = dir.join("done");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !done.exists() {
                assert!(Instant::now() < deadline, "engine did not shut down");
                sleep(Duration::from_millis(10));
            }
        }

        #[test]
        fn evaluates_positions_with_one_process_in_white_perspective() {
            let dir = TempDir::new().unwrap();
            let engine = script(
                dir.path(),
                r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
n=0
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'id name ScriptedEngine\nuciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      n=$((n + 1))
      case "$n" in
        1) printf 'info depth 1 score cp 10 pv e2e4\ninfo depth 3 score cp 25 pv e2e4\n' ;;
        2) printf 'info depth 3 score cp 35 pv e7e5\n' ;;
        3) printf 'info depth 3 score mate 4 pv e2e4\n' ;;
      esac
      printf 'bestmove e2e4\n'
      ;;
    quit) : > "$(dirname "$0")/done"; exit 0 ;;
  esac
done
"#,
            );

            let positions = vec![
                START_FEN.to_string(),
                AFTER_E4_FEN.to_string(),
                "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 1".to_string(),
            ];

            let mut report = Report::launch(engine, positions.clone(), 3);
            let results = drain_until(&mut report, Duration::from_secs(5), |results| {
                results.len() == positions.len()
            });
            assert_eq!(
                results,
                vec![
                    Ok((positions[0].clone(), 0.25)),
                    Ok((positions[1].clone(), -0.35)),
                    Ok((positions[2].clone(), 100.0)),
                ]
            );
            assert!(report.try_recv().is_none());
            wait_for_done(dir.path());

            let log = fs::read_to_string(dir.path().join("engine.log")).unwrap();
            let lines: Vec<&str> = log.lines().collect();
            assert_eq!(lines.iter().filter(|line| **line == "uci").count(), 1);
            assert_eq!(
                lines
                    .iter()
                    .filter(|line| line.starts_with("position fen "))
                    .count(),
                positions.len()
            );
            assert!(lines.contains(&"go depth 3"), "{log}");
            assert!(lines.contains(&"setoption name UCI_Chess960 value false"));
            assert!(lines.contains(&"quit"), "{log}");
        }

        #[test]
        fn includes_terminal_positions_without_searching_them() {
            let dir = TempDir::new().unwrap();
            let engine = script(
                dir.path(),
                r#"#!/bin/sh
LOG="$(dirname "$0")/engine.log"
while IFS= read -r cmd; do
  printf '%s\n' "$cmd" >> "$LOG"
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      printf 'info depth 2 score cp 0 pv e2e4\n'
      printf 'bestmove e2e4\n'
      ;;
    quit) : > "$(dirname "$0")/done"; exit 0 ;;
  esac
done
"#,
            );

            let positions = vec![
                BLACK_MATED_FEN.to_string(),
                WHITE_MATED_FEN.to_string(),
                STALEMATE_FEN.to_string(),
                START_FEN.to_string(),
            ];
            let mut report = Report::launch(engine, positions.clone(), 2);
            let results = drain_until(&mut report, Duration::from_secs(5), |results| {
                results.len() == positions.len()
            });
            assert_eq!(results[0], Ok((BLACK_MATED_FEN.to_string(), 100.0)));
            assert_eq!(results[1], Ok((WHITE_MATED_FEN.to_string(), -100.0)));
            assert_eq!(results[2], Ok((STALEMATE_FEN.to_string(), 0.0)));
            assert_eq!(results[3], Ok((START_FEN.to_string(), 0.0)));
            wait_for_done(dir.path());

            let log = fs::read_to_string(dir.path().join("engine.log")).unwrap();
            let positions_sent: Vec<&str> = log
                .lines()
                .filter(|line| line.starts_with("position fen "))
                .collect();
            assert_eq!(positions_sent, vec![format!("position fen {START_FEN}")]);
        }

        #[test]
        fn invalid_fen_and_missing_engine_are_reported() {
            let mut report = Report::launch(
                PathBuf::from("/nonexistent/engine"),
                vec!["not a fen".to_string()],
                2,
            );
            let results = drain_until(&mut report, Duration::from_secs(5), |results| {
                results.iter().any(|result| result.is_err())
            });
            assert!(results[0].as_ref().unwrap_err().contains("invalid FEN"));

            let mut report = Report::launch(
                PathBuf::from("/nonexistent/engine"),
                vec![START_FEN.to_string()],
                2,
            );
            let results = drain_until(&mut report, Duration::from_secs(5), |results| {
                results.iter().any(|result| result.is_err())
            });
            assert!(results[0]
                .as_ref()
                .unwrap_err()
                .contains("failed to start engine"));
        }

        #[test]
        fn cancel_stops_a_running_search_and_reaps_the_process_tree() {
            let dir = TempDir::new().unwrap();
            let engine = script(
                dir.path(),
                r#"#!/bin/sh
echo $$ > "$(dirname "$0")/engine.pid"
while IFS= read -r cmd; do
  case "$cmd" in
    uci) printf 'uciok\n' ;;
    isready) printf 'readyok\n' ;;
    go*)
      sleep 60 &
      echo $! > "$(dirname "$0")/child.pid"
      wait
      ;;
    quit) exit 0 ;;
  esac
done
"#,
            );

            let report = Report::launch(engine, vec![START_FEN.to_string()], 4);
            let pid_path = dir.path().join("engine.pid");
            let child_pid_path = dir.path().join("child.pid");
            let deadline = Instant::now() + Duration::from_secs(5);
            let read_pid = |path: &Path| fs::read_to_string(path).ok()?.trim().parse::<u32>().ok();
            let (pid, child_pid) = loop {
                if let (Some(pid), Some(child_pid)) =
                    (read_pid(&pid_path), read_pid(&child_pid_path))
                {
                    break (pid, child_pid);
                }
                assert!(Instant::now() < deadline, "engine did not start searching");
                sleep(Duration::from_millis(10));
            };

            let started = Instant::now();
            report.cancel().unwrap().join().unwrap();
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "cancel join took {:?}",
                started.elapsed()
            );
            assert!(!process_alive(pid), "engine pid {pid} survived cancel");
            assert!(
                !process_alive(child_pid),
                "engine child pid {child_pid} survived cancel"
            );
        }

        #[test]
        fn drop_cancels_during_startup_and_reaps_the_engine() {
            let dir = TempDir::new().unwrap();
            let engine = script(
                dir.path(),
                r#"#!/bin/sh
echo $$ > "$(dirname "$0")/engine.pid"
while IFS= read -r cmd; do
  case "$cmd" in
    uci) sleep 60 ;;
  esac
done
"#,
            );

            let report = Report::launch(engine, vec![START_FEN.to_string()], 2);
            let pid_path = dir.path().join("engine.pid");
            let deadline = Instant::now() + Duration::from_secs(5);
            let pid = loop {
                if let Ok(text) = fs::read_to_string(&pid_path) {
                    if let Ok(pid) = text.trim().parse::<u32>() {
                        break pid;
                    }
                }
                assert!(Instant::now() < deadline, "engine did not write its pid");
                sleep(Duration::from_millis(10));
            };

            let started = Instant::now();
            drop(report);
            assert!(started.elapsed() < Duration::from_secs(1));
            let deadline = Instant::now() + Duration::from_secs(5);
            while process_alive(pid) {
                assert!(Instant::now() < deadline, "startup engine was not reaped");
                sleep(Duration::from_millis(10));
            }
        }
    }
}

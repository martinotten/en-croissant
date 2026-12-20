//! Shared, non-blocking UCI analysis stream used by desktop shells.
//!
//! [`Analysis::launch`] returns immediately with a cancellation/join guard;
//! startup and runtime errors are delivered through the same non-blocking
//! receiver as search updates. Intermediate evaluations are coalesced into a
//! bounded mailbox (newest update plus terminal/error), while terminal events
//! and errors keep their order after the last update. Dropping an [`Analysis`]
//! cancels the search and tears down/reaps the engine off the caller's thread;
//! [`Analysis::shutdown`] joins that cleanup for application shutdown.

use std::{
    fmt,
    path::PathBuf,
    process::Stdio,
    sync::{
        mpsc::{self, SyncSender},
        Arc, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use shakmaty::{fen::Fen, CastlingMode, Chess};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::watch,
};
use vampirc_uci::{parse_one, UciMessage};

use crate::game_analysis::GoMode;
use crate::uci::{parse_uci_attrs_from_position, AnalysisLine};

/// Failure reported while starting an analysis session.
#[derive(Debug)]
pub enum AnalysisError {
    /// The supplied FEN could not be parsed into a legal chess position.
    InvalidFen(String),
    /// The engine executable could not be spawned.
    Spawn {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The engine could not be initialized or stopped speaking UCI.
    Engine(String),
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFen(error) => write!(f, "invalid FEN: {error}"),
            Self::Spawn { path, source } => {
                write!(f, "failed to start engine {}: {source}", path.display())
            }
            Self::Engine(message) => write!(f, "engine error: {message}"),
        }
    }
}

impl std::error::Error for AnalysisError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Events delivered by an [`Analysis`] stream.
#[derive(Debug, PartialEq)]
pub enum AnalysisEvent {
    /// Coalesced MultiPV snapshot. `lines` holds the current typed lines in
    /// MultiPV order (empty until the first `info ... pv` line parses); `raw`
    /// holds the raw UCI lines received since the previous event for the Logs
    /// view.
    Evaluation {
        lines: Vec<AnalysisLine>,
        raw: Vec<String>,
    },
    /// The engine's terminal `bestmove` move (UCI).
    BestMove(String),
    /// Startup, handshake, disconnect or runtime engine failure.
    Error(String),
}

#[derive(Default)]
struct Mailbox {
    state: Mutex<MailboxState>,
}

#[derive(Default)]
struct MailboxState {
    /// The newest typed MultiPV snapshot.
    latest_lines: Vec<AnalysisLine>,
    /// Raw UCI info lines accumulated since the last delivered event, bounded
    /// so a slow consumer cannot grow memory without bound.
    raw: Vec<String>,
    /// Whether an update (lines and/or raw lines) is waiting to be delivered.
    pending: bool,
    /// The terminal `bestmove` line or an error. Kept after the last update so
    /// draining returns the newest evaluation first, then the terminal/error.
    terminal: Option<Result<String, String>>,
}

impl Mailbox {
    fn lock(&self) -> MutexGuard<'_, MailboxState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn push_raw(&self, line: String) {
        let mut state = self.lock();
        if state.raw.len() >= 256 {
            state.raw.drain(..128);
        }
        state.raw.push(line);
        state.pending = true;
    }

    fn push_lines(&self, lines: Vec<AnalysisLine>) {
        let mut state = self.lock();
        state.latest_lines = lines;
        state.pending = true;
    }

    #[cfg(test)]
    fn push_update(&self, lines: Vec<AnalysisLine>, raw: Vec<String>) {
        let mut state = self.lock();
        state.latest_lines = lines;
        state.raw.extend(raw);
        state.pending = true;
    }

    fn finish(&self, result: Result<String, String>) {
        self.lock().terminal = Some(result);
    }

    fn next_event(&self) -> Option<AnalysisEvent> {
        let mut state = self.lock();
        if state.pending {
            state.pending = false;
            return Some(AnalysisEvent::Evaluation {
                lines: state.latest_lines.clone(),
                raw: std::mem::take(&mut state.raw),
            });
        }
        state.terminal.take().map(|event| match event {
            Ok(mv) => AnalysisEvent::BestMove(mv),
            Err(error) => AnalysisEvent::Error(error),
        })
    }
}

/// A running UCI analysis owned by the caller (for example a GPUI view).
///
/// Use [`Analysis::launch`] for a non-blocking start whose startup errors
/// arrive through [`Analysis::try_recv`], or [`Analysis::start`] when the
/// caller wants to await the handshake and receive startup errors directly.
pub struct Analysis {
    mailbox: Arc<Mailbox>,
    cancel: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
}

impl fmt::Debug for Analysis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Analysis").finish_non_exhaustive()
    }
}

impl Analysis {
    /// Start an infinite analysis of `fen` with `engine` synchronously.
    ///
    /// Startup failures (bad FEN, missing executable, failed UCI handshake)
    /// are returned directly. Search updates arrive through
    /// [`try_recv`](Self::try_recv).
    pub fn start(engine: PathBuf, fen: String) -> Result<Self, AnalysisError> {
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let mut analysis = Self::spawn_worker(
            engine,
            fen,
            None,
            Vec::new(),
            GoMode::Infinite,
            Some(ready_tx),
        )?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(analysis),
            Ok(Err(error)) => {
                analysis.cancel_and_join();
                Err(error)
            }
            Err(_) => {
                analysis.cancel_and_join();
                Err(AnalysisError::Engine(
                    "analysis worker stopped during startup".to_string(),
                ))
            }
        }
    }

    /// Launch an infinite analysis without waiting for the engine handshake.
    ///
    /// Returns immediately with the cancellation/join guard. Bad FENs, spawn
    /// failures and handshake/disconnect errors all arrive through
    /// [`try_recv`](Self::try_recv) as `Err(String)`. Dropping the returned
    /// guard cancels startup/search and reaps the engine off the caller's
    /// thread.
    pub fn launch(engine: PathBuf, fen: String) -> Self {
        Self::spawn_worker(engine, fen, None, Vec::new(), GoMode::Infinite, None)
            .unwrap_or_else(Self::failed)
    }

    /// Launch a non-blocking multi-PV analysis with between 1 and 5 lines.
    ///
    /// Each `Evaluation` event carries the current ordered typed lines (line 1
    /// first) plus the raw UCI lines received since the previous event. Invalid
    /// `lines` values and startup failures are delivered through
    /// [`try_recv`](Self::try_recv) / [`next_event`](Self::next_event).
    pub fn launch_multi(engine: PathBuf, fen: String, lines: u16) -> Self {
        if !(1..=5).contains(&lines) {
            return Self::failed(AnalysisError::Engine(format!(
                "MultiPV lines must be between 1 and 5 (got {lines})"
            )));
        }
        Self::launch_configured(engine, fen, lines, Vec::new())
    }

    /// Like [`launch_multi`](Self::launch_multi), but first sends the user's
    /// saved engine options (`setoption name <name> value <value>`), such as
    /// `Threads` or `Hash`. `MultiPV` and `UCI_Chess960` stay controlled by
    /// `lines` and the position. Names or values containing a line break are
    /// rejected because they would inject further UCI commands.
    pub fn launch_configured(
        engine: PathBuf,
        fen: String,
        lines: u16,
        options: Vec<(String, String)>,
    ) -> Self {
        Self::launch_with_go(engine, fen, lines, options, GoMode::Infinite)
    }

    /// Like [`launch_configured`](Self::launch_configured), but searches with
    /// a finite or infinite [`GoMode`] instead of always `go infinite`.
    pub fn launch_with_go(
        engine: PathBuf,
        fen: String,
        lines: u16,
        options: Vec<(String, String)>,
        go: GoMode,
    ) -> Self {
        if !(1..=5).contains(&lines) {
            return Self::failed(AnalysisError::Engine(format!(
                "MultiPV lines must be between 1 and 5 (got {lines})"
            )));
        }
        let mut sent = Vec::with_capacity(options.len());
        for (name, value) in options {
            if [&name, &value]
                .iter()
                .any(|text| text.contains(['\n', '\r']))
                || name.trim().is_empty()
            {
                return Self::failed(AnalysisError::Engine(format!(
                    "invalid engine option {name:?}"
                )));
            }
            if name.eq_ignore_ascii_case("MultiPV") || name.eq_ignore_ascii_case("UCI_Chess960") {
                continue;
            }
            sent.push((name, value));
        }
        Self::spawn_worker(engine, fen, Some(lines), sent, go, None).unwrap_or_else(Self::failed)
    }

    /// Drain the next event without blocking.
    ///
    /// An `Ok` string is either the newest coalesced score/PV update (for
    /// example `+0.35 e4 e5 Nf3 Nc6`) or the terminal line `bestmove e2e4`.
    /// An `Err` string reports a startup/handshake/runtime engine failure.
    /// Once the session ends or the engine disconnects, `None` is returned.
    pub fn try_recv(&mut self) -> Option<Result<String, String>> {
        self.next_event().map(|event| match event {
            AnalysisEvent::Evaluation { lines, raw } => Ok(if lines.is_empty() {
                raw.last().cloned().unwrap_or_default()
            } else {
                lines
                    .iter()
                    .map(AnalysisLine::format)
                    .collect::<Vec<_>>()
                    .join("\n")
            }),
            AnalysisEvent::BestMove(mv) => Ok(format!("bestmove {mv}")),
            AnalysisEvent::Error(error) => Err(error),
        })
    }

    pub fn next_event(&mut self) -> Option<AnalysisEvent> {
        self.mailbox.next_event()
    }

    /// Begin cancellation while retaining a handle to join during shutdown.
    pub fn cancel(mut self) -> Option<JoinHandle<()>> {
        self.cancel.send_replace(true);
        self.thread.take()
    }

    /// Cancel the search and wait for the worker to reap the engine.
    ///
    /// Intended for application shutdown, where waiting for cleanup is desired;
    /// normal UI teardown can just drop the value.
    pub fn shutdown(mut self) {
        self.cancel_and_join();
    }

    fn failed(error: AnalysisError) -> Self {
        let mailbox = Arc::new(Mailbox::default());
        mailbox.finish(Err(error.to_string()));
        let (cancel, _) = watch::channel(false);
        Self {
            mailbox,
            cancel,
            thread: None,
        }
    }

    fn spawn_worker(
        engine: PathBuf,
        fen: String,
        multipv: Option<u16>,
        options: Vec<(String, String)>,
        go: GoMode,
        ready: Option<SyncSender<Result<(), AnalysisError>>>,
    ) -> Result<Self, AnalysisError> {
        let mailbox = Arc::new(Mailbox::default());
        let worker_mailbox = Arc::clone(&mailbox);
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let worker = thread::Builder::new()
            .name("ec-analysis".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let message = format!("failed to start runtime: {error}");
                        if let Some(ready) = &ready {
                            let _ = ready.send(Err(AnalysisError::Engine(message.clone())));
                        }
                        worker_mailbox.finish(Err(format!("engine error: {message}")));
                        return;
                    }
                };
                runtime.block_on(run_worker(
                    engine,
                    fen,
                    multipv,
                    options,
                    go,
                    cancel_rx,
                    ready,
                    worker_mailbox,
                ));
            })
            .map_err(|error| {
                AnalysisError::Engine(format!("failed to spawn analysis worker: {error}"))
            })?;

        Ok(Self {
            mailbox,
            cancel: cancel_tx,
            thread: Some(worker),
        })
    }

    fn cancel_and_join(&mut self) {
        self.cancel.send_replace(true);
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for Analysis {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
        // The detached worker owns and reaps its child after cancellation.
    }
}

enum SetupEnd {
    Ready,
    Cancelled,
    Failed(AnalysisError),
}

enum StreamEnd {
    Cancelled,
    BestMove(String),
    Disconnected,
    ReadError(String),
}

fn parse_position(fen: &str) -> Result<(Chess, bool), AnalysisError> {
    let parsed: Fen = fen.parse().map_err(|error: shakmaty::fen::ParseFenError| {
        AnalysisError::InvalidFen(error.to_string())
    })?;
    let setup = parsed.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);
    let position = match setup.position(castling_mode) {
        Ok(position) => position,
        Err(error) => error
            .ignore_too_much_material()
            .map_err(|error| AnalysisError::InvalidFen(error.to_string()))?,
    };
    Ok((position, castling_mode.is_chess960()))
}

async fn send_line(stdin: &mut ChildStdin, line: &str) -> Result<(), AnalysisError> {
    let mut command = String::with_capacity(line.len() + 1);
    command.push_str(line);
    command.push('\n');
    stdin
        .write_all(command.as_bytes())
        .await
        .map_err(|error| AnalysisError::Engine(format!("failed to write to engine: {error}")))?;
    stdin
        .flush()
        .await
        .map_err(|error| AnalysisError::Engine(format!("failed to flush engine input: {error}")))
}

async fn wait_for(
    reader: &mut Lines<BufReader<ChildStdout>>,
    expected: &str,
) -> Result<(), AnalysisError> {
    loop {
        match reader.next_line().await {
            Ok(Some(line)) if line.trim().starts_with(expected) => return Ok(()),
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(AnalysisError::Engine(format!(
                    "engine disconnected before {expected}"
                )));
            }
            Err(error) => {
                return Err(AnalysisError::Engine(format!(
                    "failed to read engine output: {error}"
                )));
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
    if tokio::time::timeout(Duration::from_millis(150), child.wait())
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

fn report_start_error(
    ready: &Option<SyncSender<Result<(), AnalysisError>>>,
    mailbox: &Mailbox,
    error: AnalysisError,
) {
    let message = error.to_string();
    if let Some(ready) = ready {
        let _ = ready.send(Err(error));
    }
    mailbox.finish(Err(message));
}

#[allow(clippy::too_many_arguments)]
async fn run_worker(
    engine: PathBuf,
    fen: String,
    multipv: Option<u16>,
    options: Vec<(String, String)>,
    go: GoMode,
    mut cancel: watch::Receiver<bool>,
    ready: Option<SyncSender<Result<(), AnalysisError>>>,
    mailbox: Arc<Mailbox>,
) {
    let (position, chess960) = match parse_position(&fen) {
        Ok(position) => position,
        Err(error) => {
            report_start_error(&ready, &mailbox, error);
            return;
        }
    };

    if *cancel.borrow() {
        if let Some(ready) = &ready {
            let _ = ready.send(Err(AnalysisError::Engine(
                "analysis cancelled during startup".to_string(),
            )));
        }
        return;
    }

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
            report_start_error(
                &ready,
                &mailbox,
                AnalysisError::Spawn {
                    path: engine,
                    source,
                },
            );
            return;
        }
    };

    let Some(mut stdin) = child.stdin.take() else {
        kill_process_tree(&mut child);
        let _ = child.wait().await;
        report_start_error(
            &ready,
            &mailbox,
            AnalysisError::Engine("engine stdin was not piped".to_string()),
        );
        return;
    };
    let Some(stdout) = child.stdout.take() else {
        kill_process_tree(&mut child);
        let _ = child.wait().await;
        report_start_error(
            &ready,
            &mailbox,
            AnalysisError::Engine("engine stdout was not piped".to_string()),
        );
        return;
    };
    let mut reader = BufReader::new(stdout).lines();

    let setup_end = {
        let setup = async {
            send_line(&mut stdin, "uci").await?;
            wait_for(&mut reader, "uciok").await?;
            for (name, value) in &options {
                send_line(&mut stdin, &format!("setoption name {name} value {value}")).await?;
            }
            let chess960 = if chess960 { "true" } else { "false" };
            send_line(
                &mut stdin,
                &format!("setoption name UCI_Chess960 value {chess960}"),
            )
            .await?;
            if let Some(lines) = multipv {
                send_line(&mut stdin, &format!("setoption name MultiPV value {lines}")).await?;
            }
            send_line(&mut stdin, "isready").await?;
            wait_for(&mut reader, "readyok").await?;
            send_line(&mut stdin, &format!("position fen {fen}")).await?;
            send_line(&mut stdin, &go.to_uci_string()).await?;
            Ok::<(), AnalysisError>(())
        };
        tokio::pin!(setup);
        tokio::select! {
            biased;
            _ = wait_cancelled(&mut cancel) => SetupEnd::Cancelled,
            _ = tokio::time::sleep(Duration::from_secs(10)) =>
                SetupEnd::Failed(AnalysisError::Engine("UCI handshake timed out".into())),
            result = &mut setup => match result {
                Ok(()) => SetupEnd::Ready,
                Err(error) => SetupEnd::Failed(error),
            },
        }
    };

    match setup_end {
        SetupEnd::Cancelled => {
            if let Some(ready) = &ready {
                let _ = ready.send(Err(AnalysisError::Engine(
                    "analysis cancelled during startup".to_string(),
                )));
            }
            kill_process_tree(&mut child);
            let _ = child.wait().await;
            return;
        }
        SetupEnd::Failed(error) => {
            kill_process_tree(&mut child);
            let _ = child.wait().await;
            report_start_error(&ready, &mailbox, error);
            return;
        }
        SetupEnd::Ready => {}
    }

    if let Some(ready) = &ready {
        if ready.send(Ok(())).is_err() {
            kill_process_tree(&mut child);
            let _ = child.wait().await;
            return;
        }
    }

    let lines = multipv.unwrap_or(1);
    match stream_engine(&mut reader, &position, lines, &mut cancel, &mailbox).await {
        StreamEnd::Cancelled => {
            kill_process_tree(&mut child);
            let _ = child.wait().await;
        }
        StreamEnd::BestMove(best_move) => {
            mailbox.finish(Ok(best_move));
            shut_down(&mut child, &mut stdin).await;
        }
        StreamEnd::Disconnected => {
            mailbox.finish(Err(
                "engine disconnected before reporting bestmove".to_string()
            ));
            kill_process_tree(&mut child);
            let _ = child.wait().await;
        }
        StreamEnd::ReadError(message) => {
            mailbox.finish(Err(message));
            kill_process_tree(&mut child);
            let _ = child.wait().await;
        }
    }
}

async fn stream_engine(
    reader: &mut Lines<BufReader<ChildStdout>>,
    position: &Chess,
    lines: u16,
    cancel: &mut watch::Receiver<bool>,
    mailbox: &Mailbox,
) -> StreamEnd {
    let mut best_lines: Vec<Option<(u32, AnalysisLine)>> = vec![None; usize::from(lines)];
    loop {
        if *cancel.borrow() {
            return StreamEnd::Cancelled;
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                let _ = changed;
                return StreamEnd::Cancelled;
            }
            line = reader.next_line() => {
                match line {
                    Ok(Some(line)) => match parse_one(&line) {
                        UciMessage::Info(attrs) => {
                            mailbox.push_raw(line.clone());
                            if let Ok(info) =
                                parse_uci_attrs_from_position(attrs, position.clone())
                            {
                                if let Some(index) = info
                                    .multipv
                                    .checked_sub(1)
                                    .map(usize::from)
                                    .filter(|index| *index < best_lines.len())
                                {
                                    let slot = &mut best_lines[index];
                                    let previous_depth =
                                        slot.as_ref().map_or(0, |(depth, _)| *depth);
                                    if info.depth >= previous_depth {
                                        if let Some(parsed) = AnalysisLine::from_parsed(&info) {
                                            *slot = Some((info.depth, parsed));
                                            if let Some(update) = join_lines(&best_lines) {
                                                mailbox.push_lines(update);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        UciMessage::BestMove { best_move, .. } => {
                            return StreamEnd::BestMove(best_move.to_string());
                        }
                        _ => {}
                    },
                    Ok(None) => return StreamEnd::Disconnected,
                    Err(error) => {
                        return StreamEnd::ReadError(format!("failed to read engine output: {error}"));
                    }
                }
            }
        }
    }
}

fn join_lines(lines: &[Option<(u32, AnalysisLine)>]) -> Option<Vec<AnalysisLine>> {
    let ordered: Vec<AnalysisLine> = lines
        .iter()
        .filter_map(|line| line.as_ref().map(|(_, line)| line.clone()))
        .collect();
    if ordered.is_empty() {
        None
    } else {
        Some(ordered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(multipv: u16, cp: i32, depth: u32, san: &str) -> AnalysisLine {
        let score = crate::uci::AnalysisScore::Cp(cp);
        AnalysisLine {
            multipv,
            score,
            depth,
            seldepth: depth + 2,
            nodes: 1000,
            nps: 500,
            pv_uci: vec!["e2e4".into()],
            pv_san: vec![san.into()],
            win_chance: score.win_chance(),
            wdl: None,
        }
    }

    #[test]
    fn mailbox_coalesces_updates_but_keeps_the_terminal_result() {
        let mailbox = Mailbox::default();
        mailbox.push_update(
            vec![line(1, 10, 1, "e4")],
            vec!["info depth 1 score cp 10 pv e2e4".into()],
        );
        mailbox.push_update(
            vec![line(1, 35, 2, "e4")],
            vec!["info depth 2 score cp 35 pv e2e4".into()],
        );
        mailbox.finish(Ok("e2e4".to_string()));

        assert_eq!(
            mailbox.next_event(),
            Some(AnalysisEvent::Evaluation {
                lines: vec![line(1, 35, 2, "e4")],
                raw: vec![
                    "info depth 1 score cp 10 pv e2e4".into(),
                    "info depth 2 score cp 35 pv e2e4".into(),
                ],
            })
        );
        assert_eq!(
            mailbox.next_event(),
            Some(AnalysisEvent::BestMove("e2e4".to_string()))
        );
        assert_eq!(mailbox.next_event(), None);
    }

    #[test]
    fn mailbox_preserves_error_after_latest_update() {
        let mailbox = Mailbox::default();
        mailbox.push_update(
            vec![line(1, 10, 1, "e4")],
            vec!["info depth 1 score cp 10 pv e2e4".into()],
        );
        mailbox.finish(Err("engine disconnected".to_string()));

        assert_eq!(
            mailbox.next_event(),
            Some(AnalysisEvent::Evaluation {
                lines: vec![line(1, 10, 1, "e4")],
                raw: vec!["info depth 1 score cp 10 pv e2e4".into()],
            })
        );
        assert_eq!(
            mailbox.next_event(),
            Some(AnalysisEvent::Error("engine disconnected".to_string()))
        );
        assert_eq!(mailbox.next_event(), None);
    }

    #[test]
    fn mailbox_delivers_raw_only_updates_with_the_latest_lines() {
        let mailbox = Mailbox::default();
        mailbox.push_lines(vec![line(1, 10, 1, "e4")]);
        assert_eq!(
            mailbox.next_event(),
            Some(AnalysisEvent::Evaluation {
                lines: vec![line(1, 10, 1, "e4")],
                raw: Vec::new(),
            })
        );
        mailbox.push_raw("info depth 2 currmove e2e4".into());
        assert_eq!(
            mailbox.next_event(),
            Some(AnalysisEvent::Evaluation {
                lines: vec![line(1, 10, 1, "e4")],
                raw: vec!["info depth 2 currmove e2e4".into()],
            })
        );
    }
}

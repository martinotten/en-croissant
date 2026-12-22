//! Shared game analysis report ("Generate report") used by desktop shells.
//!
//! The service runs one UCI engine over every position of a game's main line,
//! collecting a MultiPV-2 analysis for each position, flagging sacrifices with
//! the naive evaluator, optionally annotating the first novelty against an
//! injected reference lookup, reporting progress and honouring cooperative
//! cancellation.
//!
//! It has no Tauri/Specta or database dependency: callers inject the novelty
//! lookup through [`NoveltyLookup`] (or [`FnNoveltyLookup`]) and receive
//! progress through a typed callback.

use std::{
    fmt,
    future::Future,
    path::PathBuf,
    pin::Pin,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use ec_domain::{AnalysisMove as TreeAnalysisMove, AnalysisStep, ScoreValue};
use serde::{Deserialize, Serialize};
use shakmaty::{
    fen::Fen, uci::UciMove, ByColor, CastlingMode, Chess, Color, EnPassantMode, Position, Role,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
};
use vampirc_uci::{
    parse_one,
    uci::{Score, ScoreValue as UciScoreValue},
    UciMessage,
};

use crate::uci::{parse_uci_attrs, ParsedInfo};

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(150);
/// How often a running search checks its [`CancelToken`]. The token wraps a
/// plain flag that shells may set directly, so there is nothing to await.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Cooperative cancellation token shared by report callers and workers.
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a token backed by an existing flag (for example a shell
    /// registry's cancellation entry).
    pub fn from_flag(flag: Arc<AtomicBool>) -> Self {
        Self { flag }
    }

    /// The underlying flag, useful for registries that already store
    /// `Arc<AtomicBool>`.
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }

    /// Requests cancellation. Idempotent and callable from any thread.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Resolves once cancellation was requested.
    async fn cancelled(&self) {
        while !self.is_cancelled() {
            tokio::time::sleep(CANCEL_POLL_INTERVAL).await;
        }
    }
}

/// Engine option sent with `setoption name <name> value <value>`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineOption {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlayersTime {
    pub white: u32,
    pub black: u32,
    pub winc: u32,
    pub binc: u32,
}

impl PlayersTime {
    pub fn new(white: u32, black: u32, winc: u32, binc: u32) -> Self {
        Self {
            white,
            black,
            winc,
            binc,
        }
    }
}

/// Search limits for one position.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "t", content = "c")]
pub enum GoMode {
    PlayersTime(PlayersTime),
    Depth(u32),
    Time(u32),
    Nodes(u32),
    Infinite,
}

impl GoMode {
    pub fn to_uci_string(&self) -> String {
        match self {
            GoMode::Depth(depth) => format!("go depth {depth}"),
            GoMode::Time(time) => format!("go movetime {time}"),
            GoMode::Nodes(nodes) => format!("go nodes {nodes}"),
            GoMode::PlayersTime(time) => format!(
                "go wtime {} btime {} winc {} binc {}",
                time.white, time.black, time.winc, time.binc
            ),
            GoMode::Infinite => "go infinite".to_string(),
        }
    }
}

/// One engine line for a position.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BestMoves {
    pub nodes: u32,
    pub depth: u32,
    pub score: Score,
    pub uci_moves: Vec<String>,
    pub san_moves: Vec<String>,
    pub multipv: u16,
    pub nps: u32,
}

impl BestMoves {
    fn from_parsed(parsed: ParsedInfo) -> Self {
        Self {
            nodes: parsed.nodes,
            depth: parsed.depth,
            score: parsed.score,
            uci_moves: parsed.uci_moves,
            san_moves: parsed.san_moves,
            multipv: parsed.multipv,
            nps: parsed.nps,
        }
    }
}

/// Analysis result for one main-line position.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MoveAnalysis {
    pub best: Vec<BestMoves>,
    pub novelty: bool,
    pub is_sacrifice: bool,
}

/// Input options for a game report. `reference_db` is kept for wire parity
/// with the Tauri DTO; the actual lookup is injected into [`analyze_game`].
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisOptions {
    pub fen: String,
    pub moves: Vec<String>,
    pub annotate_novelties: bool,
    pub reference_db: Option<PathBuf>,
    pub reversed: bool,
}

/// Progress notification delivered before each position and once when done.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AnalysisProgress {
    pub progress: f32,
    pub finished: bool,
}

/// Failure while running a game report.
#[derive(Debug)]
pub enum GameAnalysisError<E = std::convert::Infallible> {
    InvalidFen(shakmaty::fen::ParseFenError),
    ChessPosition(Box<shakmaty::PositionError<Chess>>),
    IllegalUciMove(Box<shakmaty::uci::IllegalUciMoveError>),
    ParseUciMove(Box<shakmaty::uci::ParseUciMoveError>),
    Io(std::io::Error),
    Engine(String),
    InvalidOption(String),
    Cancelled,
    MissingReferenceDatabase,
    Progress(E),
    Novelty(E),
}

impl<E: fmt::Display> fmt::Display for GameAnalysisError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFen(error) => write!(f, "{error}"),
            Self::ChessPosition(error) => write!(f, "{error}"),
            Self::IllegalUciMove(error) => write!(f, "{error}"),
            Self::ParseUciMove(error) => write!(f, "{error}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Engine(message) => write!(f, "Engine error: {message}"),
            Self::InvalidOption(message) => write!(f, "invalid engine option: {message}"),
            Self::Cancelled => write!(f, "Analysis cancelled"),
            Self::MissingReferenceDatabase => write!(f, "Missing reference database"),
            Self::Progress(error) => write!(f, "{error}"),
            Self::Novelty(error) => write!(f, "{error}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for GameAnalysisError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidFen(error) => Some(error),
            Self::ChessPosition(error) => Some(error.as_ref()),
            Self::IllegalUciMove(error) => Some(error.as_ref()),
            Self::ParseUciMove(error) => Some(error.as_ref()),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl<E> From<std::io::Error> for GameAnalysisError<E> {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl<E> From<shakmaty::PositionError<Chess>> for GameAnalysisError<E> {
    fn from(value: shakmaty::PositionError<Chess>) -> Self {
        Self::ChessPosition(Box::new(value))
    }
}

impl<E> From<shakmaty::uci::IllegalUciMoveError> for GameAnalysisError<E> {
    fn from(value: shakmaty::uci::IllegalUciMoveError) -> Self {
        Self::IllegalUciMove(Box::new(value))
    }
}

impl<E> From<shakmaty::uci::ParseUciMoveError> for GameAnalysisError<E> {
    fn from(value: shakmaty::uci::ParseUciMoveError) -> Self {
        Self::ParseUciMove(Box::new(value))
    }
}

impl<E> From<shakmaty::fen::ParseFenError> for GameAnalysisError<E> {
    fn from(value: shakmaty::fen::ParseFenError) -> Self {
        Self::InvalidFen(value)
    }
}

/// Async novelty lookup injected by the shell. `is_position_in_db` returns
/// whether the position exists in the reference database; the service marks
/// the first position for which it returns `false` as the novelty.
pub trait NoveltyLookup<E>: Send + Sync {
    fn is_position_in_db<'a>(
        &'a self,
        fen: &'a Fen,
    ) -> Pin<Box<dyn Future<Output = Result<bool, E>> + Send + 'a>>;
}

/// Adapter for a synchronous `Fn(&Fen) -> Result<bool, E>` novelty lookup.
pub struct FnNoveltyLookup<F>(pub F);

impl<F, E> NoveltyLookup<E> for FnNoveltyLookup<F>
where
    F: Fn(&Fen) -> Result<bool, E> + Send + Sync,
    E: Send + 'static,
{
    fn is_position_in_db<'a>(
        &'a self,
        fen: &'a Fen,
    ) -> Pin<Box<dyn Future<Output = Result<bool, E>> + Send + 'a>> {
        Box::pin(std::future::ready((self.0)(fen)))
    }
}

fn lift_infallible<E>(error: GameAnalysisError<std::convert::Infallible>) -> GameAnalysisError<E> {
    match error {
        GameAnalysisError::InvalidFen(error) => GameAnalysisError::InvalidFen(error),
        GameAnalysisError::ChessPosition(error) => GameAnalysisError::ChessPosition(error),
        GameAnalysisError::IllegalUciMove(error) => GameAnalysisError::IllegalUciMove(error),
        GameAnalysisError::ParseUciMove(error) => GameAnalysisError::ParseUciMove(error),
        GameAnalysisError::Io(error) => GameAnalysisError::Io(error),
        GameAnalysisError::Engine(message) => GameAnalysisError::Engine(message),
        GameAnalysisError::InvalidOption(message) => GameAnalysisError::InvalidOption(message),
        GameAnalysisError::Cancelled => GameAnalysisError::Cancelled,
        GameAnalysisError::MissingReferenceDatabase => GameAnalysisError::MissingReferenceDatabase,
        GameAnalysisError::Progress(never) | GameAnalysisError::Novelty(never) => match never {},
    }
}

fn piece_value(role: Role) -> i32 {
    match role {
        Role::Pawn => 90,
        Role::Knight => 300,
        Role::Bishop => 300,
        Role::Rook => 500,
        Role::Queen => 1000,
        _ => 0,
    }
}

fn count_material(position: &Chess) -> i32 {
    if position.is_checkmate() {
        return -10000;
    }
    let material: ByColor<i32> = position.board().material().map(|pieces| {
        pieces.pawn as i32 * piece_value(Role::Pawn)
            + pieces.knight as i32 * piece_value(Role::Knight)
            + pieces.bishop as i32 * piece_value(Role::Bishop)
            + pieces.rook as i32 * piece_value(Role::Rook)
            + pieces.queen as i32 * piece_value(Role::Queen)
    });
    if position.turn() == Color::White {
        material.white - material.black
    } else {
        material.black - material.white
    }
}

fn qsearch(position: &Chess, mut alpha: i32, beta: i32) -> i32 {
    let stand_pat = count_material(position);

    if stand_pat >= beta {
        return beta;
    }
    if alpha < stand_pat {
        alpha = stand_pat;
    }
    let legal_moves = position.legal_moves();
    let mut captures: Vec<_> = legal_moves.iter().filter(|mv| mv.is_capture()).collect();

    captures.sort_by(|a, b| {
        let a_value = piece_value(a.capture().unwrap());
        let b_value = piece_value(b.capture().unwrap());
        b_value.cmp(&a_value)
    });

    for capture in captures {
        let mut new_position = position.clone();
        new_position.play_unchecked(*capture);
        let score = -qsearch(&new_position, -beta, -alpha);
        if score >= beta {
            return beta;
        }
        if score > alpha {
            alpha = score;
        }
    }

    alpha
}

/// Naive material + quiescence evaluator used to flag sacrifices.
pub fn naive_eval(pos: &Chess) -> i32 {
    pos.legal_moves()
        .iter()
        .map(|mv| {
            let mut new_position = pos.clone();
            new_position.play_unchecked(*mv);
            -qsearch(&new_position, i32::MIN, i32::MAX)
        })
        .max()
        .unwrap_or(i32::MIN)
}

/// One expanded analysis position: `(fen, move prefix, sacrifice flag)`.
pub type AnalysisPosition = (Fen, Vec<String>, bool);

/// Expanded positions to analyse.
pub type AnalysisFens = Vec<AnalysisPosition>;

/// Error type for helpers that have no external (progress/novelty) callback.
pub type InfallibleAnalysisError = GameAnalysisError<std::convert::Infallible>;

/// Expand `fen` + `moves` into the list of positions to analyse:
/// `(position fen, move prefix leading to it, sacrifice flag)`.
///
/// The first entry is the starting position itself (empty move prefix).
/// A position is only appended while the game is not over, and its flag is
/// set when the naive evaluation drops by more than 100 centipawns because
/// of the last move — i.e. the mover just hung material.
pub fn build_analysis_fens(
    fen: &Fen,
    moves: &[String],
) -> Result<AnalysisFens, InfallibleAnalysisError> {
    let setup = fen.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);

    let mut chess: Chess = setup
        .position(castling_mode)
        .map_err(|error| GameAnalysisError::ChessPosition(Box::new(error)))?;
    let mut fens: AnalysisFens = vec![(fen.clone(), vec![], false)];

    moves
        .iter()
        .enumerate()
        .try_for_each(|(i, mv)| -> Result<(), InfallibleAnalysisError> {
            let uci = UciMove::from_ascii(mv.as_bytes())
                .map_err(|error| GameAnalysisError::ParseUciMove(Box::new(error)))?;
            let mv = uci
                .to_move(&chess)
                .map_err(|error| GameAnalysisError::IllegalUciMove(Box::new(error)))?;
            let previous_pos = chess.clone();
            chess.play_unchecked(mv);
            let current_pos = chess.clone();
            if !chess.is_game_over() {
                let prev_eval = naive_eval(&previous_pos);
                let cur_eval = -naive_eval(&current_pos);
                fens.push((
                    Fen::from_position(&current_pos, EnPassantMode::Legal),
                    moves.iter().take(i + 1).cloned().collect(),
                    prev_eval > cur_eval + 100,
                ));
            }
            Ok(())
        })?;

    Ok(fens)
}

/// Run a game report over `options` with `engine`.
///
/// `progress` is called before each position (`finished = false`) and once at
/// the end (`progress = 100.0, finished = true`). `novelty` must be supplied
/// when `options.annotate_novelties` is true; otherwise the first lookup
/// position yields [`GameAnalysisError::MissingReferenceDatabase`].
pub async fn analyze_game<L, P, E>(
    engine: PathBuf,
    go_mode: GoMode,
    options: AnalysisOptions,
    uci_options: Vec<EngineOption>,
    cancel: CancelToken,
    progress: P,
    novelty: Option<&L>,
) -> Result<Vec<MoveAnalysis>, GameAnalysisError<E>>
where
    L: NoveltyLookup<E>,
    P: Fn(AnalysisProgress) -> Result<(), E>,
{
    for option in &uci_options {
        if option.name.trim().is_empty()
            || option.name.contains(['\n', '\r'])
            || option.value.contains(['\n', '\r'])
        {
            return Err(GameAnalysisError::InvalidOption(format!(
                "{:?}",
                option.name
            )));
        }
    }

    let fen: Fen = options.fen.parse().map_err(GameAnalysisError::InvalidFen)?;
    let mut fens = build_analysis_fens(&fen, &options.moves).map_err(lift_infallible)?;
    if options.reversed {
        fens.reverse();
    }

    let mut extra_options = uci_options;
    if !extra_options.iter().any(|option| option.name == "MultiPV") {
        extra_options.push(EngineOption {
            name: "MultiPV".to_string(),
            value: "2".to_string(),
        });
    } else {
        for option in &mut extra_options {
            if option.name == "MultiPV" {
                option.value = "2".to_string();
            }
        }
    }

    let mut session = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(GameAnalysisError::Cancelled),
        session = EngineSession::new(engine) => session?,
    };
    let search_result: Result<Vec<MoveAnalysis>, GameAnalysisError<E>> = async {
        let mut analysis = Vec::new();
        for (i, (_, moves, _)) in fens.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(GameAnalysisError::Cancelled);
            }
            progress(AnalysisProgress {
                progress: (i as f32 / fens.len() as f32) * 100.0,
                finished: false,
            })
            .map_err(GameAnalysisError::Progress)?;

            session
                .set_options(&options.fen, moves, &extra_options)
                .await?;
            session.go(&go_mode).await?;

            let mut current_analysis = MoveAnalysis::default();
            loop {
                // `Lines::next_line` is cancel safe, and the engine is shut
                // down below, so an abandoned search needs no `stop`.
                let line = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(GameAnalysisError::Cancelled),
                    line = session.reader.next_line() => line,
                };
                let Ok(Some(line)) = line else {
                    break;
                };
                match parse_one(&line) {
                    UciMessage::Info(attrs) => {
                        if let Ok(best_moves) = parse_uci_attrs(attrs, &fen, moves) {
                            let multipv = best_moves.multipv;
                            let cur_depth = best_moves.depth;
                            if multipv as usize == session.best_moves.len() + 1 {
                                session.best_moves.push(BestMoves::from_parsed(best_moves));
                                if multipv == session.real_multipv {
                                    if session
                                        .best_moves
                                        .iter()
                                        .all(|line| line.depth == cur_depth)
                                        && cur_depth >= session.last_depth
                                    {
                                        current_analysis.best = session.best_moves.clone();
                                        session.last_depth = cur_depth;
                                    }
                                    assert_eq!(
                                        session.best_moves.len(),
                                        session.real_multipv as usize
                                    );
                                    session.best_moves.clear();
                                }
                            }
                        }
                    }
                    UciMessage::BestMove { .. } => break,
                    _ => {}
                }
            }
            analysis.push(current_analysis);
        }

        // Honour a cancel that landed after the final search's last line
        // instead of returning success.
        if cancel.is_cancelled() {
            return Err(GameAnalysisError::Cancelled);
        }
        Ok(analysis)
    }
    .await;
    session.shutdown().await;
    let mut analysis = search_result?;

    if options.reversed {
        analysis.reverse();
        fens.reverse();
    }

    let mut novelty_found = false;
    for (i, entry) in analysis.iter_mut().enumerate() {
        entry.is_sacrifice = fens[i].2;
        if options.annotate_novelties && !novelty_found {
            let Some(lookup) = novelty else {
                return Err(GameAnalysisError::MissingReferenceDatabase);
            };
            let in_db = lookup
                .is_position_in_db(&fens[i].0)
                .await
                .map_err(GameAnalysisError::Novelty)?;
            entry.novelty = !in_db;
            if entry.novelty {
                novelty_found = true;
            }
        }
    }

    progress(AnalysisProgress {
        progress: 100.0,
        finished: true,
    })
    .map_err(GameAnalysisError::Progress)?;

    Ok(analysis)
}

/// Convert one service report step into the UI-free tree annotation input.
impl From<&MoveAnalysis> for AnalysisStep {
    fn from(value: &MoveAnalysis) -> Self {
        Self {
            best: value.best.iter().map(TreeAnalysisMove::from).collect(),
            novelty: value.novelty,
            is_sacrifice: value.is_sacrifice,
        }
    }
}

impl From<&BestMoves> for TreeAnalysisMove {
    fn from(value: &BestMoves) -> Self {
        let score = match value.score.value {
            UciScoreValue::Cp(cp) => ScoreValue::Cp(cp as f64),
            UciScoreValue::Mate(mate) => ScoreValue::Mate(mate),
        };
        Self {
            score,
            wdl: value.score.wdl.map(|(w, d, l)| {
                [
                    w.clamp(0, 1000) as u16,
                    d.clamp(0, 1000) as u16,
                    l.clamp(0, 1000) as u16,
                ]
            }),
            uci_moves: value.uci_moves.clone(),
            san_moves: value.san_moves.clone(),
        }
    }
}

fn parse_fen_and_apply_moves<E>(
    fen: &str,
    moves: &[String],
) -> Result<(Chess, CastlingMode), GameAnalysisError<E>> {
    let parsed: Fen = fen.parse().map_err(GameAnalysisError::InvalidFen)?;
    let setup = parsed.as_setup().clone();
    let castling_mode = CastlingMode::detect(&setup);
    let mut position = match setup.position(castling_mode) {
        Ok(position) => position,
        Err(error) => error
            .ignore_too_much_material()
            .map_err(|error| GameAnalysisError::ChessPosition(Box::new(error)))?,
    };
    for mv in moves {
        let uci = UciMove::from_ascii(mv.as_bytes())
            .map_err(|error| GameAnalysisError::ParseUciMove(Box::new(error)))?;
        let legal = uci
            .to_move(&position)
            .map_err(|error| GameAnalysisError::IllegalUciMove(Box::new(error)))?;
        position.play_unchecked(legal);
    }
    Ok((position, castling_mode))
}

fn normalize_uci_moves_for_fen<E>(
    fen: &str,
    moves: &[String],
    castling_mode: CastlingMode,
) -> Result<Vec<String>, GameAnalysisError<E>> {
    let parsed: Fen = fen.parse().map_err(GameAnalysisError::InvalidFen)?;
    let setup = parsed.as_setup().clone();
    let mut position = match setup.position(castling_mode) {
        Ok(position) => position,
        Err(error) => error
            .ignore_too_much_material()
            .map_err(|error| GameAnalysisError::ChessPosition(Box::new(error)))?,
    };
    let mut normalized_moves = Vec::with_capacity(moves.len());
    for mv in moves {
        let uci = UciMove::from_ascii(mv.as_bytes())
            .map_err(|error| GameAnalysisError::ParseUciMove(Box::new(error)))?;
        let legal = uci
            .to_move(&position)
            .map_err(|error| GameAnalysisError::IllegalUciMove(Box::new(error)))?;
        normalized_moves.push(UciMove::from_move(legal, castling_mode).to_string());
        position.play_unchecked(legal);
    }
    Ok(normalized_moves)
}

struct EngineSession {
    child: Child,
    stdin: ChildStdin,
    reader: Lines<BufReader<ChildStdout>>,
    sent_options: Vec<EngineOption>,
    current_fen: String,
    current_moves: Vec<String>,
    real_multipv: u16,
    last_depth: u32,
    best_moves: Vec<BestMoves>,
}

impl EngineSession {
    async fn new<E>(engine: PathBuf) -> Result<Self, GameAnalysisError<E>> {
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

        let mut child = command.spawn().map_err(GameAnalysisError::Io)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| GameAnalysisError::Engine("No stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| GameAnalysisError::Engine("No stdout".to_string()))?;
        let reader = BufReader::new(stdout).lines();
        let mut session = Self {
            child,
            stdin,
            reader,
            sent_options: Vec::new(),
            current_fen: String::new(),
            current_moves: Vec::new(),
            real_multipv: 0,
            last_depth: 0,
            best_moves: Vec::new(),
        };
        session.handshake().await?;
        Ok(session)
    }

    async fn handshake<E>(&mut self) -> Result<(), GameAnalysisError<E>> {
        let setup = async {
            send_line(&mut self.stdin, "uci").await?;
            wait_for(&mut self.reader, "uciok").await?;
            send_line(&mut self.stdin, "isready").await?;
            wait_for(&mut self.reader, "readyok").await?;
            Ok::<(), GameAnalysisError<E>>(())
        };
        tokio::pin!(setup);
        match tokio::time::timeout(SETUP_TIMEOUT, &mut setup).await {
            Ok(result) => result,
            Err(_) => Err(GameAnalysisError::Engine(
                "UCI handshake timed out".to_string(),
            )),
        }
    }

    async fn set_options<E>(
        &mut self,
        fen: &str,
        moves: &[String],
        extra_options: &[EngineOption],
    ) -> Result<(), GameAnalysisError<E>> {
        let fen_changed = fen != self.current_fen;
        let (position, castling_mode) = parse_fen_and_apply_moves(fen, moves)?;
        if fen_changed {
            send_line(
                &mut self.stdin,
                &format!(
                    "setoption name UCI_Chess960 value {}",
                    castling_mode.is_chess960()
                ),
            )
            .await?;
        }

        let multipv = extra_options
            .iter()
            .find(|option| option.name == "MultiPV")
            .map(|option| option.value.parse().unwrap_or(1))
            .unwrap_or(1);
        self.real_multipv = multipv.min(position.legal_moves().len() as u16);

        for option in extra_options {
            if !self.sent_options.contains(option) && option.name != "UCI_Chess960" {
                send_line(
                    &mut self.stdin,
                    &format!("setoption name {} value {}", option.name, option.value),
                )
                .await?;
            }
        }

        if fen_changed || moves != self.current_moves.as_slice() {
            let normalized = normalize_uci_moves_for_fen(fen, moves, castling_mode)?;
            let command = if moves.is_empty() {
                format!("position fen {fen}")
            } else {
                format!("position fen {fen} moves {}", normalized.join(" "))
            };
            send_line(&mut self.stdin, &command).await?;
        }

        self.current_fen = fen.to_string();
        self.current_moves = moves.to_vec();
        self.sent_options = extra_options.to_vec();
        self.last_depth = 0;
        self.best_moves.clear();
        Ok(())
    }

    async fn go<E>(&mut self, mode: &GoMode) -> Result<(), GameAnalysisError<E>> {
        send_line(&mut self.stdin, &mode.to_uci_string()).await
    }

    async fn shutdown(mut self) {
        let _ = send_line::<std::convert::Infallible>(&mut self.stdin, "quit").await;
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, self.child.wait())
            .await
            .is_err()
        {
            kill_process_tree(&mut self.child);
            let _ = self.child.wait().await;
        }
    }
}

impl Drop for EngineSession {
    fn drop(&mut self) {
        kill_process_tree(&mut self.child);
    }
}

async fn send_line<E>(stdin: &mut ChildStdin, line: &str) -> Result<(), GameAnalysisError<E>> {
    let mut command = String::with_capacity(line.len() + 1);
    command.push_str(line);
    command.push('\n');
    stdin.write_all(command.as_bytes()).await?;
    stdin.flush().await?;
    Ok(())
}

async fn wait_for<E>(
    reader: &mut Lines<BufReader<ChildStdout>>,
    expected: &str,
) -> Result<(), GameAnalysisError<E>> {
    loop {
        match reader.next_line().await {
            Ok(Some(line)) if line.trim().starts_with(expected) => return Ok(()),
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(GameAnalysisError::Engine(format!(
                    "Engine disconnected before {expected}"
                )));
            }
            Err(error) => return Err(GameAnalysisError::Io(error)),
        }
    }
}

fn kill_process_tree(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: the child is spawned as its own process-group leader
        // (process_group(0)), so a negative pid signals only that engine and
        // any helper processes it spawned.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    let _ = child.start_kill();
}

#[cfg(test)]
mod tests {
    use super::*;
    use shakmaty::FromSetup;

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

    fn s(moves: &[&str]) -> Vec<String> {
        moves.iter().map(|m| m.to_string()).collect()
    }

    fn pos(fen: &str) -> Chess {
        let fen: Fen = fen.parse().unwrap();
        Chess::from_setup(fen.into_setup(), CastlingMode::Chess960).unwrap()
    }

    #[test]
    fn build_analysis_fens_without_moves_yields_only_the_start_position() {
        let fen: Fen = START_FEN.parse().unwrap();
        let fens = build_analysis_fens(&fen, &[]).unwrap();
        assert_eq!(fens.len(), 1);
        assert_eq!(fens[0].0, fen);
        assert!(fens[0].1.is_empty());
        assert!(!fens[0].2);
    }

    #[test]
    fn build_analysis_fens_accumulates_move_prefixes() {
        let fen: Fen = START_FEN.parse().unwrap();
        let moves = s(&["e2e4", "e7e5"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        assert_eq!(fens.len(), 3);
        assert!(fens[0].1.is_empty());
        assert_eq!(fens[1].1, s(&["e2e4"]));
        assert_eq!(fens[2].1, s(&["e2e4", "e7e5"]));
        assert_eq!(
            fens[1].0.to_string(),
            "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1"
        );
        assert_eq!(
            fens[2].0.to_string(),
            "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2"
        );
    }

    #[test]
    fn build_analysis_fens_flags_the_hanging_queen() {
        let fen: Fen = START_FEN.parse().unwrap();
        let moves = s(&["e2e4", "e7e5", "d1h5", "b8c6", "h5f7"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        assert_eq!(fens.len(), 6);
        assert!(!fens[0].2 && !fens[1].2 && !fens[2].2 && !fens[3].2 && !fens[4].2);
        assert!(fens[5].2, "Qxf7 hangs the queen to ...Kxf7");
    }

    #[test]
    fn build_analysis_fens_stops_before_the_mating_move() {
        let fen: Fen = START_FEN.parse().unwrap();
        let moves = s(&["f2f3", "e7e5", "g2g4", "d8h4"]);
        let fens = build_analysis_fens(&fen, &moves).unwrap();
        assert_eq!(fens.len(), 4);
        assert_eq!(fens[3].1, s(&["f2f3", "e7e5", "g2g4"]));
    }

    #[test]
    fn build_analysis_fens_errors_on_an_unplayable_move() {
        let fen: Fen = START_FEN.parse().unwrap();
        let result = build_analysis_fens(&fen, &s(&["e2e9"]));
        assert!(result.is_err());
    }

    #[test]
    fn eval_start_pos() {
        assert_eq!(naive_eval(&Chess::default()), 0);
    }

    #[test]
    fn eval_scandi() {
        let position = pos("rnbqkbnr/ppp1pppp/8/3p4/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2");
        assert_eq!(naive_eval(&position), 0);
    }

    #[test]
    fn eval_hanging_pawn() {
        let position = pos("r1bqkbnr/ppp1pppp/2n5/1B1p4/4P3/5N2/PPPP1PPP/RNBQK2R b KQkq - 3 3");
        assert_eq!(naive_eval(&position), 90);
    }

    #[test]
    fn eval_complex_center() {
        let position = pos("r1bqkbnr/ppp2ppp/2n5/1B1pp3/4P3/5N2/PPPP1PPP/RNBQK2R w KQkq - 0 4");
        assert_eq!(naive_eval(&position), 90);
    }

    #[test]
    fn eval_in_check() {
        let position = pos("r1bqkbnr/ppp2ppp/2B5/3pp3/4P3/5N2/PPPP1PPP/RNBQK2R b KQkq - 0 4");
        assert_eq!(naive_eval(&position), -90);
    }

    #[test]
    fn eval_rook_stack() {
        let position = pos("rnrq4/8/8/1R6/1R6/1R5K/1Q6/7k w - - 0 1");
        assert_eq!(naive_eval(&position), 10000);
    }

    #[test]
    fn eval_rook_stack2() {
        let position = pos("rnrq4/8/8/1R6/1Q6/1R5K/1R6/7k w - - 0 1");
        assert_eq!(naive_eval(&position), 10000);
    }

    #[test]
    fn eval_opera_game1() {
        let position = pos("4kb1r/p2rqppp/5n2/1B2p1B1/4P3/1Q6/PPP2PPP/2K4R w k - 0 14");
        assert_eq!(naive_eval(&position), -120);
    }

    #[test]
    fn eval_opera_game2() {
        let position = pos("4kb1r/p2rqppp/5n2/1B2p1B1/4P3/1Q6/PPP2PPP/2KR4 b k - 1 14");
        assert_eq!(naive_eval(&position), 20);
    }

    #[test]
    fn piece_value_maps_all_roles() {
        assert_eq!(piece_value(Role::Pawn), 90);
        assert_eq!(piece_value(Role::Knight), 300);
        assert_eq!(piece_value(Role::Bishop), 300);
        assert_eq!(piece_value(Role::Rook), 500);
        assert_eq!(piece_value(Role::Queen), 1000);
        assert_eq!(piece_value(Role::King), 0);
    }

    #[test]
    fn count_material_start_pos_is_zero() {
        assert_eq!(count_material(&Chess::default()), 0);
    }

    #[test]
    fn count_material_checkmate_returns_minus_10000() {
        let position = pos("rnb1kbnr/pppp1ppp/8/4p3/6Pq/5P2/PPPPP2P/RNBQKBNR w KQkq - 1 3");
        assert_eq!(count_material(&position), -10000);
    }

    #[test]
    fn qsearch_start_pos_is_zero() {
        assert_eq!(qsearch(&Chess::default(), i32::MIN, i32::MAX), 0);
    }

    #[test]
    fn qsearch_with_alpha_equal_to_stand_pat() {
        let position = pos("rnbqkbnr/ppp1pppp/8/3p4/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2");
        let material = count_material(&position);
        let result = qsearch(&position, material, i32::MAX);
        assert_eq!(result, material);
    }

    #[test]
    fn qsearch_with_score_equal_to_alpha_keeps_alpha() {
        let position = pos("rnbqkbnr/ppp1pppp/8/3p4/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2");
        let stand_pat = count_material(&position);
        let result = qsearch(&position, stand_pat, i32::MAX);
        assert_eq!(result, stand_pat);
    }

    #[test]
    fn dto_types_serialize_with_camel_case_fields() {
        let analysis = MoveAnalysis {
            best: vec![BestMoves {
                nodes: 10,
                depth: 2,
                score: Score {
                    value: UciScoreValue::Cp(35),
                    wdl: None,
                    lower_bound: None,
                    upper_bound: None,
                },
                uci_moves: vec!["e2e4".to_string()],
                san_moves: vec!["e4".to_string()],
                multipv: 1,
                nps: 100,
            }],
            novelty: true,
            is_sacrifice: true,
        };
        let json = serde_json::to_value(&analysis).unwrap();
        assert_eq!(json["novelty"], true);
        assert_eq!(json["isSacrifice"], true);
        assert_eq!(json["best"][0]["uciMoves"][0], "e2e4");
        assert_eq!(json["best"][0]["sanMoves"][0], "e4");

        let options = AnalysisOptions {
            fen: START_FEN.to_string(),
            moves: vec!["e2e4".to_string()],
            annotate_novelties: true,
            reference_db: Some(PathBuf::from("/tmp/ref.duckdb")),
            reversed: true,
        };
        let json = serde_json::to_value(&options).unwrap();
        assert_eq!(json["annotateNovelties"], true);
        assert_eq!(json["referenceDb"], "/tmp/ref.duckdb");
        assert_eq!(json["reversed"], true);

        assert_eq!(
            serde_json::to_value(GoMode::Depth(20)).unwrap(),
            serde_json::json!({ "t": "Depth", "c": 20 })
        );
        assert_eq!(
            serde_json::to_value(GoMode::Infinite).unwrap(),
            serde_json::json!({ "t": "Infinite" })
        );
        assert_eq!(
            serde_json::to_value(EngineOption {
                name: "Hash".to_string(),
                value: "128".to_string()
            })
            .unwrap(),
            serde_json::json!({ "name": "Hash", "value": "128" })
        );
        assert_eq!(GoMode::Time(500).to_uci_string(), "go movetime 500");
        assert_eq!(GoMode::Nodes(100).to_uci_string(), "go nodes 100");
        assert_eq!(
            GoMode::PlayersTime(PlayersTime::new(1, 2, 3, 4)).to_uci_string(),
            "go wtime 1 btime 2 winc 3 binc 4"
        );
    }

    #[test]
    fn move_analysis_converts_to_tree_analysis_step() {
        let analysis = MoveAnalysis {
            best: vec![BestMoves {
                nodes: 1,
                depth: 1,
                score: Score {
                    value: UciScoreValue::Mate(-3),
                    wdl: Some((400, 350, 250)),
                    lower_bound: None,
                    upper_bound: None,
                },
                uci_moves: vec!["e2e4".to_string()],
                san_moves: vec!["e4".to_string()],
                multipv: 1,
                nps: 1,
            }],
            novelty: true,
            is_sacrifice: true,
        };
        let step = AnalysisStep::from(&analysis);
        assert_eq!(step.best.len(), 1);
        assert_eq!(step.best[0].score, ScoreValue::Mate(-3));
        assert_eq!(step.best[0].wdl, Some([400, 350, 250]));
        assert_eq!(step.best[0].uci_moves, vec!["e2e4".to_string()]);
        assert_eq!(step.best[0].san_moves, vec!["e4".to_string()]);
        assert!(step.novelty);
        assert!(step.is_sacrifice);
    }
}

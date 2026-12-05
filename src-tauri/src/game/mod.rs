use std::{
    fs::File,
    io::{BufRead, BufReader, Cursor, Read, Write},
    ops::ControlFlow,
    path::PathBuf,
    sync::Arc,
};

use dashmap::DashMap;
use log::{error, info};
use pgn_reader::{RawTag, Reader, Visitor};
use polyglot_book_rs::PolyglotBook;
use rand::{seq::IteratorRandom, Rng};
use shakmaty::{
    fen::Fen, san::SanPlus, uci::UciMove, CastlingMode, Chess, Color, EnPassantMode, Position,
};
use tauri::{AppHandle, Runtime};
use tauri_specta::Event;
use tokio::{
    sync::{watch, Mutex, RwLock},
    time::{interval, Duration},
};

use crate::{
    engine::{parse_fen_to_position, BaseEngine, EngineLog, EngineOption, GoMode, PlayersTime},
    error::Error,
};

mod controller;
#[cfg(test)]
mod testutil;
mod types;

pub use types::*;
pub(crate) use controller::GameController;


pub struct GameManager {
    games: DashMap<GameId, Arc<RwLock<GameController>>>,
}

impl GameManager {
    pub fn new() -> Self {
        Self {
            games: DashMap::new(),
        }
    }

    pub async fn start_game<R: Runtime>(
        &self,
        game_id: GameId,
        config: GameConfig,
        app: AppHandle<R>,
    ) -> Result<GameState, Error> {
        if let Some((_, old_game)) = self.games.remove(&game_id) {
            let mut game = old_game.write().await;
            if let Some(tx) = game.shutdown_tx.take() {
                let _ = tx.send(true);
            }
        }

        let OpeningBookResult {
            config,
            polyglot_book,
            polyglot_max_ply,
        } = apply_opening_book(config)?;
        let castling_mode = CastlingMode::detect(
            config
                .clone()
                .initial_fen
                .unwrap_or_default()
                .parse::<Fen>()
                .unwrap_or_default()
                .as_setup(),
        );

        let mut controller = GameController::new(game_id.clone(), config.clone())?;
        controller.polyglot_book = polyglot_book;
        controller.polyglot_max_ply = polyglot_max_ply;

        if let PlayerConfig::Engine {
            path,
            options,
            ..
        } = &config.white
        {
            let engine = spawn_configured_engine(path, options, castling_mode).await?;
            controller.white_engine = Some(Arc::new(Mutex::new(engine)));
        }

        if let PlayerConfig::Engine {
            path,
            options,
            ..
        } = &config.black
        {
            let engine = spawn_configured_engine(path, options, castling_mode).await?;
            controller.black_engine = Some(Arc::new(Mutex::new(engine)));
        }

        controller.reset_clock();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        controller.shutdown_tx = Some(shutdown_tx);

        let (move_notify_tx, move_notify_rx) = tokio::sync::mpsc::channel(1);
        controller.move_notify_tx = Some(move_notify_tx);

        let state = controller.get_state();
        let controller = Arc::new(RwLock::new(controller));
        self.games.insert(game_id.clone(), controller.clone());

        tokio::spawn(game_loop(
            game_id,
            controller,
            shutdown_rx,
            move_notify_rx,
            app,
        ));

        Ok(state)
    }

    pub async fn get_game_state(&self, game_id: &str) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;
        let controller = game.read().await;
        Ok(controller.get_state())
    }

    pub async fn make_move<R: Runtime>(
        &self,
        game_id: &str,
        uci: &str,
        app: &AppHandle<R>,
    ) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let mut controller = game.write().await;

        if controller.is_engine_turn() {
            return Err(Error::NotHumanTurn);
        }

        let game_move = controller.apply_move(uci)?;
        let (white_time, black_time) = controller.get_current_times();

        GameMoveEvent {
            game_id: game_id.to_string(),
            moves: controller.moves.clone(),
            fen: game_move.fen_after,
            white_time,
            black_time,
        }
        .emit(app)?;

        if let GameStatus::Finished { result } = &controller.status {
            GameOverEvent {
                game_id: game_id.to_string(),
                result: result.clone(),
                moves: controller.moves.clone(),
            }
            .emit(app)?;
        } else if let Some(tx) = &controller.move_notify_tx {
            let _ = tx.try_send(());
        }

        Ok(controller.get_state())
    }

    pub async fn take_back_move<R: Runtime>(
        &self,
        game_id: &str,
        ply: Option<usize>,
        app: &AppHandle<R>,
    ) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let mut controller = game.write().await;

        controller.take_back_move(ply)?;

        let (white_time, black_time) = controller.get_current_times();
        let fen = Fen::from_position(&controller.position, EnPassantMode::Legal).to_string();

        GameMoveEvent {
            game_id: game_id.to_string(),
            moves: controller.moves.clone(),
            fen,
            white_time,
            black_time,
        }
        .emit(app)?;

        if let GameStatus::Finished { result } = &controller.status {
            GameOverEvent {
                game_id: game_id.to_string(),
                result: result.clone(),
                moves: controller.moves.clone(),
            }
            .emit(app)?;
        } else if controller.is_engine_turn() {
            if let Some(tx) = &controller.move_notify_tx {
                let _ = tx.try_send(());
            }
        }

        Ok(controller.get_state())
    }

    pub async fn resign<R: Runtime>(
        &self,
        game_id: &str,
        color: &str,
        app: &AppHandle<R>,
    ) -> Result<GameState, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let mut controller = game.write().await;

        let result = match color {
            "white" => GameResult::BlackWins {
                reason: GameEndReason::Resignation,
            },
            "black" => GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            },
            _ => return Err(Error::InvalidColor(color.to_string())),
        };

        controller.end_game(result.clone());

        GameOverEvent {
            game_id: game_id.to_string(),
            result,
            moves: controller.moves.clone(),
        }
        .emit(app)?;

        Ok(controller.get_state())
    }

    pub async fn abort_game(&self, game_id: &str) -> Result<(), Error> {
        if let Some((_, game)) = self.games.remove(game_id) {
            let mut controller = game.write().await;
            if let Some(tx) = controller.shutdown_tx.take() {
                let _ = tx.send(true);
            }

            if let Some(engine) = &controller.white_engine {
                let mut proc = engine.lock().await;
                let _ = proc.quit().await;
            }
            if let Some(engine) = &controller.black_engine {
                let mut proc = engine.lock().await;
                let _ = proc.quit().await;
            }
        }
        Ok(())
    }

    pub async fn get_engine_logs(
        &self,
        game_id: &str,
        color: &str,
    ) -> Result<Vec<EngineLog>, Error> {
        let game = self
            .games
            .get(game_id)
            .ok_or_else(|| Error::GameNotFound(game_id.to_string()))?;

        let controller = game.read().await;

        let engine = match color {
            "white" => &controller.white_engine,
            "black" => &controller.black_engine,
            _ => return Err(Error::InvalidColor(color.to_string())),
        };

        if let Some(engine_arc) = engine {
            let engine = engine_arc.lock().await;
            Ok(engine.get_logs())
        } else {
            Ok(Vec::new())
        }
    }
}

impl Default for GameManager {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug)]
struct OpeningBookSelection {
    initial_fen: String,
    initial_moves: Vec<String>,
}

struct OpeningBookResult {
    config: GameConfig,
    polyglot_book: Option<PolyglotBook>,
    polyglot_max_ply: usize,
}

fn select_random_epd_entry(reader: impl BufRead) -> Result<OpeningBookSelection, Error> {
    let mut rng = rand::thread_rng();

    let selected_line = reader
        .lines()
        .map_while(Result::ok)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .choose(&mut rng)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Opening book EPD has no entries",
            )
        })?;

    Ok(OpeningBookSelection {
        initial_fen: selected_line,
        initial_moves: Vec::new(),
    })
}

struct OpeningBookPgnVisitor {
    selected: Option<OpeningBookSelection>,
    seen: usize,
    current_position: Chess,
    initial_position: Chess,
    castling_mode: CastlingMode,
    initial_fen: Option<String>,
    moves: Vec<String>,
    skip: bool,
}

impl OpeningBookPgnVisitor {
    fn new() -> Self {
        let start = Chess::default();
        Self {
            selected: None,
            seen: 0,
            current_position: start.clone(),
            initial_position: start,
            castling_mode: CastlingMode::Standard,
            initial_fen: None,
            moves: Vec::new(),
            skip: false,
        }
    }
}

impl Visitor for OpeningBookPgnVisitor {
    type Tags = ();
    type Movetext = ();
    type Output = Option<OpeningBookSelection>;

    fn begin_tags(&mut self) -> ControlFlow<Self::Output, Self::Tags> {
        let start = Chess::default();
        self.current_position = start.clone();
        self.initial_position = start;
        self.castling_mode = CastlingMode::Standard;
        self.initial_fen = None;
        self.moves.clear();
        self.skip = false;
        ControlFlow::Continue(())
    }

    fn tag(
        &mut self,
        _tags: &mut Self::Tags,
        key: &[u8],
        value: RawTag<'_>,
    ) -> ControlFlow<Self::Output> {
        if key == b"FEN" {
            let fen_text = value.decode_utf8_lossy().into_owned();
            match parse_fen_to_position(&fen_text) {
                Ok(position) => {
                    let parsed_fen: Fen = match fen_text.parse() {
                        Ok(fen) => fen,
                        Err(_) => {
                            self.skip = true;
                            return ControlFlow::Continue(());
                        }
                    };
                    self.current_position = position.clone();
                    self.initial_position = position;
                    self.castling_mode = CastlingMode::detect(parsed_fen.as_setup());
                    self.initial_fen = Some(fen_text);
                }
                Err(_) => {
                    self.skip = true;
                }
            }
        }

        ControlFlow::Continue(())
    }

    fn begin_movetext(&mut self, _tags: Self::Tags) -> ControlFlow<Self::Output, Self::Movetext> {
        ControlFlow::Continue(())
    }

    fn san(&mut self, _movetext: &mut Self::Movetext, san: SanPlus) -> ControlFlow<Self::Output> {
        if self.skip {
            return ControlFlow::Continue(());
        }

        let mv = match san.san.to_move(&self.current_position) {
            Ok(mv) => mv,
            Err(_) => {
                self.skip = true;
                return ControlFlow::Continue(());
            }
        };

        let uci = UciMove::from_move(mv, self.castling_mode).to_string();
        self.moves.push(uci);
        self.current_position.play_unchecked(mv);
        ControlFlow::Continue(())
    }

    fn end_game(&mut self, _movetext: Self::Movetext) -> Self::Output {
        if self.skip || self.moves.is_empty() {
            return None;
        }

        let initial_fen = self.initial_fen.clone().unwrap_or_else(|| {
            Fen::from_position(&self.initial_position, EnPassantMode::Legal).to_string()
        });

        let candidate = OpeningBookSelection {
            initial_fen,
            initial_moves: self.moves.clone(),
        };

        self.seen += 1;
        let mut rng = rand::thread_rng();
        if rng.gen_range(0..self.seen) == 0 {
            self.selected = Some(candidate.clone());
        }

        Some(candidate)
    }
}

fn select_random_pgn_entry(input: impl Read) -> Result<OpeningBookSelection, Error> {
    let mut reader = Reader::new(input);
    let mut visitor = OpeningBookPgnVisitor::new();

    while reader.read_game(&mut visitor)?.is_some() {}

    visitor.selected.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Opening book PGN has no valid games",
        )
        .into()
    })
}

fn read_zip_inner(path: &str) -> Result<(String, Vec<u8>), Error> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(BufReader::new(file))?;
    if archive.len() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Opening book zip must contain exactly one file",
        )
        .into());
    }
    let mut inner = archive.by_index(0)?;
    let name = inner.name()?.into_owned();
    let mut buf = Vec::new();
    inner.read_to_end(&mut buf)?;
    Ok((name, buf))
}

fn opening_book_ext(name: &str) -> Option<&str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".epd") {
        Some("epd")
    } else if lower.ends_with(".pgn") {
        Some("pgn")
    } else if lower.ends_with(".bin") {
        Some("bin")
    } else {
        None
    }
}

fn normalize_polyglot_uci(uci: &str) -> String {
    match uci {
        "e1h1" => "e1g1".to_string(),
        "e1a1" => "e1c1".to_string(),
        "e8h8" => "e8g8".to_string(),
        "e8a8" => "e8c8".to_string(),
        _ => uci.to_string(),
    }
}

fn choose_weighted_index(weights: &[u16], rng: &mut impl Rng) -> usize {
    let total: u64 = weights.iter().map(|w| *w as u64).sum();
    if total == 0 {
        return rng.gen_range(0..weights.len());
    }

    let mut target = rng.gen_range(0..total);
    for (index, weight) in weights.iter().enumerate() {
        let weight = *weight as u64;
        if target < weight {
            return index;
        }
        target -= weight;
    }

    weights.len().saturating_sub(1)
}

enum BookAction {
    Selection(OpeningBookSelection),
    Polyglot(PolyglotBook),
    Skip,
}

/// `PolyglotBook::load` needs a real path, so zip-embedded `.bin` books are
/// spilled to a temporary file that dies with this scope.
fn load_polyglot_bytes(data: Vec<u8>) -> Result<PolyglotBook, Error> {
    let mut temp = tempfile::NamedTempFile::new()?;
    temp.write_all(&data)?;
    temp.flush()?;
    let temp_path = temp.path().to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Temporary Polyglot book path is not valid UTF-8",
        )
    })?;
    Ok(PolyglotBook::load(temp_path)?)
}

fn select_book_action(
    ext: Option<String>,
    path: &str,
    is_human_vs_human: bool,
) -> Result<BookAction, Error> {
    match ext.as_deref() {
        Some("epd") => Ok(BookAction::Selection(select_random_epd_entry(
            BufReader::new(File::open(path)?),
        )?)),
        Some("pgn") => Ok(BookAction::Selection(select_random_pgn_entry(File::open(path)?)?)),
        Some("bin") => {
            if is_human_vs_human {
                Ok(BookAction::Skip)
            } else {
                Ok(BookAction::Polyglot(PolyglotBook::load(path)?))
            }
        }
        Some("zip") => {
            let (inner_name, data) = read_zip_inner(path)?;
            match opening_book_ext(&inner_name) {
                Some("epd") => Ok(BookAction::Selection(select_random_epd_entry(BufReader::new(
                    Cursor::new(data),
                ))?)),
                Some("pgn") => {
                    Ok(BookAction::Selection(select_random_pgn_entry(Cursor::new(data))?))
                }
                Some("bin") => {
                    if is_human_vs_human {
                        Ok(BookAction::Skip)
                    } else {
                        Ok(BookAction::Polyglot(load_polyglot_bytes(data)?))
                    }
                }
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Zip must contain a .pgn, .epd, or .bin file",
                )
                .into()),
            }
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Unsupported opening book format. Use .pgn, .epd, .bin, or .zip",
        )
        .into()),
    }
}

fn apply_opening_book(config: GameConfig) -> Result<OpeningBookResult, Error> {
    let Some(opening_book) = &config.opening_book else {
        return Ok(OpeningBookResult {
            config,
            polyglot_book: None,
            polyglot_max_ply: 0,
        });
    };

    let path = &opening_book.path;
    let max_ply = opening_book.max_ply.max(1);
    let ext = PathBuf::from(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());

    let is_human_vs_human = matches!(
        (&config.white, &config.black),
        (PlayerConfig::Human { .. }, PlayerConfig::Human { .. })
    );

    match select_book_action(ext, path, is_human_vs_human)? {
        BookAction::Selection(selection) => {
            let mut next = config;
            next.initial_fen = Some(selection.initial_fen);
            next.initial_moves = selection.initial_moves;
            Ok(OpeningBookResult {
                config: next,
                polyglot_book: None,
                polyglot_max_ply: 0,
            })
        }
        BookAction::Polyglot(book) => Ok(OpeningBookResult {
            config,
            polyglot_book: Some(book),
            polyglot_max_ply: max_ply,
        }),
        BookAction::Skip => Ok(OpeningBookResult {
            config,
            polyglot_book: None,
            polyglot_max_ply: 0,
        }),
    }
}

/// Spawn a UCI engine binary, hand it the user-configured options (the
/// `UCI_Chess960` entry is filtered out because the castling mode derived
/// from the FEN always wins), and append the detected Chess960 setting.
async fn spawn_configured_engine(
    path: &str,
    options: &[EngineOption],
    castling_mode: CastlingMode,
) -> Result<BaseEngine, Error> {
    let mut engine = BaseEngine::spawn(PathBuf::from(path)).await?;
    engine.init_uci().await?;
    for opt in options {
        if opt.name == "UCI_Chess960" {
            continue;
        }
        engine.set_option(&opt.name, &opt.value).await?;
    }
    let chess960 = if castling_mode.is_chess960() {
        "true"
    } else {
        "false"
    };
    engine.set_option("UCI_Chess960", chess960).await?;
    Ok(engine)
}

fn spawn_engine_task<R: Runtime>(
    game_id: &GameId,
    controller: &Arc<RwLock<GameController>>,
    app: &AppHandle<R>,
) -> tokio::task::JoinHandle<Result<(), Error>> {
    let game_id_clone = game_id.clone();
    let controller_clone = controller.clone();
    let app_clone = app.clone();
    tokio::spawn(
        async move { request_engine_move(&game_id_clone, &controller_clone, &app_clone).await },
    )
}

/// True when the engine may claim this turn: the game is in progress, it is
/// the engine's move, nothing is being thought about, and no task is in flight.
fn engine_turn_is_claimable(
    ctrl: &GameController,
    engine_task: &Option<tokio::task::JoinHandle<Result<(), Error>>>,
) -> bool {
    ctrl.status == GameStatus::Playing
        && ctrl.is_engine_turn()
        && !ctrl.engine_thinking
        && engine_task.is_none()
}

async fn maybe_start_engine(
    controller: &Arc<RwLock<GameController>>,
    engine_task: &Option<tokio::task::JoinHandle<Result<(), Error>>>,
) -> bool {
    let mut ctrl = controller.write().await;
    if engine_turn_is_claimable(&ctrl, engine_task) {
        ctrl.engine_thinking = true;
        true
    } else {
        false
    }
}

/// Clear the engine claim, end the game by abandonment for the side that is
/// to move, and publish the result. Used when the engine task fails or is
/// cancelled mid-think.
async fn abandon_game<R: Runtime>(
    controller: &Arc<RwLock<GameController>>,
    game_id: &GameId,
    app: &AppHandle<R>,
) {
    let mut ctrl = controller.write().await;
    ctrl.engine_thinking = false;
    let result = if ctrl.position.turn() == Color::White {
        GameResult::BlackWins {
            reason: GameEndReason::Abandonment,
        }
    } else {
        GameResult::WhiteWins {
            reason: GameEndReason::Abandonment,
        }
    };
    ctrl.end_game(result.clone());
    let _ = GameOverEvent {
        game_id: game_id.clone(),
        result,
        moves: ctrl.moves.clone(),
    }
    .emit(app);
}

/// One clock tick: detect a timeout (ending the game and publishing the
/// result) or emit the current times. Returns `true` when the game is over
/// and the loop should stop.
async fn tick_clock<R: Runtime>(
    controller: &Arc<RwLock<GameController>>,
    game_id: &GameId,
    app: &AppHandle<R>,
) -> bool {
    let mut ctrl = controller.write().await;

    if ctrl.status != GameStatus::Playing {
        return true;
    }

    if let Some(result) = ctrl.check_timeout() {
        ctrl.end_game(result.clone());
        let _ = GameOverEvent {
            game_id: game_id.clone(),
            result,
            moves: ctrl.moves.clone(),
        }
        .emit(app);
        return true;
    }

    let (white_time, black_time) = ctrl.get_current_times();
    let _ = ClockUpdateEvent {
        game_id: game_id.clone(),
        white_time,
        black_time,
    }
    .emit(app);

    false
}

/// Quit both engine processes when the game loop ends.
async fn shutdown_engines(controller: &Arc<RwLock<GameController>>) {
    let ctrl = controller.read().await;
    if let Some(engine) = &ctrl.white_engine {
        let _ = engine.lock().await.quit().await;
    }
    if let Some(engine) = &ctrl.black_engine {
        let _ = engine.lock().await.quit().await;
    }
}

/// Awaits the in-flight engine task, if any; pends forever when there is
/// none, so the `select!` keeps listening on the other channels.
async fn await_engine_task(
    task: &mut Option<tokio::task::JoinHandle<Result<(), Error>>>,
) -> Option<Result<Result<(), Error>, tokio::task::JoinError>> {
    match task {
        Some(task) => Some(task.await),
        None => std::future::pending::<
            Option<Result<Result<(), Error>, tokio::task::JoinError>>,
        >()
        .await,
    }
}

async fn game_loop<R: Runtime>(
    game_id: GameId,
    controller: Arc<RwLock<GameController>>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut move_notify_rx: tokio::sync::mpsc::Receiver<()>,
    app: AppHandle<R>,
) {
    let mut clock_interval = interval(Duration::from_millis(100));
    let mut engine_task: Option<tokio::task::JoinHandle<Result<(), Error>>> = None;

    if maybe_start_engine(&controller, &engine_task).await {
        engine_task = Some(spawn_engine_task(&game_id, &controller, &app));
    }

    loop {
        tokio::select! {
            biased;

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Game {} shutting down", game_id);
                    if let Some(task) = engine_task.take() {
                        task.abort();
                    }
                    break;
                }
            }

            result = await_engine_task(&mut engine_task) => {
                engine_task = None;

                match result {
                    Some(Ok(Ok(()))) => {
                        if maybe_start_engine(&controller, &engine_task).await {
                            engine_task = Some(spawn_engine_task(&game_id, &controller, &app));
                        }
                    }
                    Some(Ok(Err(e))) => {
                        error!("Engine move error: {:?}", e);
                        abandon_game(&controller, &game_id, &app).await;
                        break;
                    }
                    Some(Err(_join_error)) => {
                        abandon_game(&controller, &game_id, &app).await;
                        break;
                    }
                    None => unreachable!(),
                }
            }

            _ = move_notify_rx.recv() => {
                if engine_task.is_none() && maybe_start_engine(&controller, &engine_task).await {
                    engine_task = Some(spawn_engine_task(&game_id, &controller, &app));
                }
            }

            _ = clock_interval.tick() => {
                if tick_clock(&controller, &game_id, &app).await {
                    break;
                }
            }
        }
    }

    if let Some(task) = engine_task.take() {
        task.abort();
    }

    shutdown_engines(&controller).await;

    info!("Game loop ended for {}", game_id);
}

fn try_polyglot_book_move(controller: &GameController) -> Option<String> {
    let book = controller.polyglot_book.as_ref()?;

    if controller.moves.len() >= controller.polyglot_max_ply {
        return None;
    }

    let fen = Fen::from_position(&controller.position, EnPassantMode::Legal).to_string();
    let entries = book.get_all_moves_from_fen(&fen);

    if entries.is_empty() {
        return None;
    }

    let mut rng = rand::thread_rng();
    let legal_moves = entries
        .into_iter()
        .filter_map(|entry| {
            let uci = normalize_polyglot_uci(&entry.move_string);
            let parsed = UciMove::from_ascii(uci.as_bytes()).ok()?;
            parsed.to_move(&controller.position).ok()?;
            Some((uci, entry.weight))
        })
        .collect::<Vec<_>>();

    if legal_moves.is_empty() {
        return None;
    }

    let weights = legal_moves.iter().map(|(_, w)| *w).collect::<Vec<_>>();
    let selected = choose_weighted_index(&weights, &mut rng);
    Some(legal_moves[selected].0.clone())
}

/// The data the engine task needs, snapshotted under one read lock: which
/// engine to ask, how to ask it, and the position/turn the answer must still
/// apply to.
struct EngineRequest {
    engine: Arc<Mutex<BaseEngine>>,
    go_mode: GoMode,
    initial_fen: String,
    moves: Vec<String>,
    turn: Color,
}

async fn collect_engine_request(
    controller: &Arc<RwLock<GameController>>,
) -> Result<Option<EngineRequest>, Error> {
    let ctrl = controller.read().await;

    if ctrl.status != GameStatus::Playing {
        return Ok(None);
    }

    let turn = ctrl.position.turn();
    let (engine_arc, player_config) = if turn == Color::White {
        (ctrl.white_engine.clone(), ctrl.config.white.clone())
    } else {
        (ctrl.black_engine.clone(), ctrl.config.black.clone())
    };

    let engine = match engine_arc {
        Some(e) => e,
        None => return Err(Error::EngineNotInitialized),
    };

    let go = match player_config {
        PlayerConfig::Engine { go, .. } => go,
        _ => return Err(Error::NotEngineTurn),
    };

    let initial_fen = ctrl.initial_fen.clone();
    let moves: Vec<String> = ctrl.moves.iter().map(|m| m.uci.clone()).collect();
    let (white_time, black_time) = ctrl.get_current_times();

    let current_time = if turn == Color::White {
        white_time
    } else {
        black_time
    };

    let go_mode = if current_time.is_some() {
        let (winc, binc) = ctrl
            .clock
            .as_ref()
            .map(|c| (c.white_increment as u32, c.black_increment as u32))
            .unwrap_or((0, 0));

        let wt = white_time.unwrap_or(u64::MAX) as u32;
        let bt = black_time.unwrap_or(u64::MAX) as u32;
        GoMode::PlayersTime(PlayersTime::new(wt, bt, winc, binc))
    } else {
        go.unwrap_or(GoMode::Depth(20))
    };

    Ok(Some(EngineRequest {
        engine,
        go_mode,
        initial_fen,
        moves,
        turn,
    }))
}

/// Apply a move and publish the `GameMoveEvent`, plus the `GameOverEvent` if
/// the move ended the game.
fn apply_move_and_emit<R: Runtime>(
    ctrl: &mut GameController,
    game_id: &str,
    uci: &str,
    app: &AppHandle<R>,
) -> Result<(), Error> {
    let game_move = ctrl.apply_move(uci)?;
    let (white_time, black_time) = ctrl.get_current_times();

    GameMoveEvent {
        game_id: game_id.to_string(),
        moves: ctrl.moves.clone(),
        fen: game_move.fen_after,
        white_time,
        black_time,
    }
    .emit(app)?;

    if let GameStatus::Finished { result } = &ctrl.status {
        GameOverEvent {
            game_id: game_id.to_string(),
            result: result.clone(),
            moves: ctrl.moves.clone(),
        }
        .emit(app)?;
    }

    Ok(())
}

/// Try a polyglot book move first (only for engine turns with a loaded
/// book). Returns `true` when the request is handled — either a book move
/// was applied, or the game moved on in the meantime.
async fn try_apply_book_move<R: Runtime>(
    game_id: &str,
    controller: &Arc<RwLock<GameController>>,
    app: &AppHandle<R>,
) -> Result<bool, Error> {
    let (book_uci, turn) = {
        let ctrl = controller.read().await;
        (try_polyglot_book_move(&ctrl), ctrl.position.turn())
    };
    let Some(book_uci) = book_uci else {
        return Ok(false);
    };

    let mut ctrl = controller.write().await;
    ctrl.engine_thinking = false;

    if ctrl.status != GameStatus::Playing || ctrl.position.turn() != turn {
        return Ok(true);
    }

    apply_move_and_emit(&mut ctrl, game_id, &book_uci, app).map(|_| true)
}

async fn request_engine_move<R: Runtime>(
    game_id: &str,
    controller: &Arc<RwLock<GameController>>,
    app: &AppHandle<R>,
) -> Result<(), Error> {
    if try_apply_book_move(game_id, controller, app).await? {
        return Ok(());
    }

    let Some(request) = collect_engine_request(controller).await? else {
        return Ok(());
    };

    let best_move = {
        let mut engine = request.engine.lock().await;
        engine.set_position(&request.initial_fen, &request.moves).await?;
        engine.go(&request.go_mode).await?;
        engine.wait_for_bestmove().await?
    };

    let mut ctrl = controller.write().await;
    ctrl.engine_thinking = false;

    if ctrl.status != GameStatus::Playing {
        return Ok(());
    }

    if ctrl.position.turn() != request.turn {
        return Ok(());
    }

    apply_move_and_emit(&mut ctrl, game_id, &best_move, app)
}

#[tauri::command]
#[specta::specta]
pub async fn start_game(
    game_id: String,
    config: GameConfig,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    info!("Starting game with ID {}", game_id);
    state.game_manager.start_game(game_id, config, app).await
}

#[tauri::command]
#[specta::specta]
pub async fn get_game_state(
    game_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state.game_manager.get_game_state(&game_id).await
}

#[tauri::command]
#[specta::specta]
pub async fn make_game_move(
    game_id: String,
    uci: String,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state.game_manager.make_move(&game_id, &uci, &app).await
}

#[tauri::command]
#[specta::specta]
pub async fn take_back_game_move(
    game_id: String,
    ply: Option<u32>,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state
        .game_manager
        .take_back_move(&game_id, ply.map(|ply| ply as usize), &app)
        .await
}

#[tauri::command]
#[specta::specta]
pub async fn resign_game(
    game_id: String,
    color: String,
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
) -> Result<GameState, Error> {
    state.game_manager.resign(&game_id, &color, &app).await
}

#[tauri::command]
#[specta::specta]
pub async fn abort_game(
    game_id: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<(), Error> {
    state.game_manager.abort_game(&game_id).await
}

#[tauri::command]
#[specta::specta]
pub async fn get_game_engine_logs(
    game_id: String,
    color: String,
    state: tauri::State<'_, crate::AppState>,
) -> Result<Vec<EngineLog>, Error> {
    state.game_manager.get_engine_logs(&game_id, &color).await
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::sync::Mutex as StdMutex;
    use tauri::Manager;

    use super::*;
    use crate::game::testutil::*;


    // ---------- pure helpers ----------

    #[test]
    fn opening_book_ext_recognizes_known_formats() {
        assert_eq!(opening_book_ext("book.epd"), Some("epd"));
        assert_eq!(opening_book_ext("BOOK.PGN"), Some("pgn"));
        assert_eq!(opening_book_ext("book.bin"), Some("bin"));
        assert_eq!(opening_book_ext("book.txt"), None);
        assert_eq!(opening_book_ext("book"), None);
    }

    #[test]
    fn default_opening_book_max_ply_is_40() {
        assert_eq!(default_opening_book_max_ply(), 40);
    }

    #[test]
    fn normalize_polyglot_uci_maps_king_castles() {
        assert_eq!(normalize_polyglot_uci("e1h1"), "e1g1");
        assert_eq!(normalize_polyglot_uci("e1a1"), "e1c1");
        assert_eq!(normalize_polyglot_uci("e8h8"), "e8g8");
        assert_eq!(normalize_polyglot_uci("e8a8"), "e8c8");
        assert_eq!(normalize_polyglot_uci("e2e4"), "e2e4");
    }

    #[test]
    fn choose_weighted_index_picks_single_nonzero_weight() {
        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..10 {
            assert_eq!(choose_weighted_index(&[0, 5, 0], &mut rng), 1);
            assert_eq!(choose_weighted_index(&[1, 0, 0], &mut rng), 0);
            assert_eq!(choose_weighted_index(&[0, 0, 2], &mut rng), 2);
        }
    }

    #[test]
    fn choose_weighted_index_falls_back_to_uniform_for_zero_weights() {
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..50 {
            let index = choose_weighted_index(&[0, 0, 0], &mut rng);
            assert!(index < 3);
        }
    }

    #[test]
    fn choose_weighted_index_respects_distribution() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut counts = [0usize; 2];
        for _ in 0..1_000 {
            counts[choose_weighted_index(&[3, 1], &mut rng)] += 1;
        }
        assert!(counts[1] > 0, "light move should be picked sometimes");
        assert!(counts[0] > counts[1], "heavy move should be picked more");
    }

    #[test]
    fn choose_weighted_index_visits_intermediate_weights() {
        // [10, 1, 1]: the middle weight is selectable with probability 1/12
        // per draw. A `target += weight` mutation would make index 1
        // unreachable (the running target only grows), so this seeded run
        // deterministically distinguishes the two.
        let mut rng = StdRng::seed_from_u64(42);
        let mut seen = [false; 3];
        for _ in 0..2_000 {
            seen[choose_weighted_index(&[10, 1, 1], &mut rng)] = true;
        }
        assert!(seen[0], "heavy index should be picked");
        assert!(seen[1], "middle index should be picked");
        assert!(seen[2], "light index should be picked");
    }

    // ---------- opening book readers ----------

    #[test]
    fn select_random_epd_entry_picks_one_of_the_lines() {
        let fen_b = "rnbqkbnr/pp1ppppp/8/2p5/4P3/8/PPPP1PPP/RNBQKBNR w KQkq c6 0 2";
        let input = format!("{}\n\n{}\n", START_FEN, fen_b);
        for _ in 0..20 {
            let selection =
                select_random_epd_entry(Cursor::new(input.as_bytes())).unwrap();
            assert!(selection.initial_fen == START_FEN || selection.initial_fen == fen_b);
            assert!(selection.initial_moves.is_empty());
        }
    }

    #[test]
    fn select_random_epd_entry_fails_on_empty_input() {
        assert!(select_random_epd_entry(Cursor::new("".as_bytes())).is_err());
        assert!(select_random_epd_entry(Cursor::new("\n  \n".as_bytes())).is_err());
    }

    #[test]
    fn select_random_pgn_entry_parses_moves_to_uci() {
        let pgn = "[Event \"Test\"]\n\n1. e4 e5 2. Nf3 Nc6 1-0\n";
        let selection = select_random_pgn_entry(Cursor::new(pgn.as_bytes())).unwrap();
        assert_eq!(selection.initial_fen, START_FEN);
        assert_eq!(
            selection.initial_moves,
            vec!["e2e4", "e7e5", "g1f3", "b8c6"]
        );
    }

    #[test]
    fn select_random_pgn_entry_honors_fen_tag() {
        // black-to-move FEN: if the tag were ignored, the reader would fall
        // back to the default start position where this move text is illegal
        let pgn = format!("[FEN \"{}\"]\n\n1... e5 1-0\n", AFTER_E4_FEN);
        let selection = select_random_pgn_entry(Cursor::new(pgn.as_bytes())).unwrap();
        assert_eq!(selection.initial_fen, AFTER_E4_FEN);
        assert_eq!(selection.initial_moves, vec!["e7e5"]);
    }

    #[test]
    fn select_random_pgn_entry_skips_games_with_invalid_san() {
        let pgn = "[Event \"bad\"]\n\n1. Zz9 1-0\n";
        assert!(select_random_pgn_entry(Cursor::new(pgn.as_bytes())).is_err());
    }

    #[test]
    fn select_random_pgn_entry_fails_without_valid_games() {
        assert!(select_random_pgn_entry(Cursor::new("".as_bytes())).is_err());
        let tags_only = "[Event \"x\"]\n\n";
        assert!(select_random_pgn_entry(Cursor::new(tags_only.as_bytes())).is_err());
    }

    #[test]
    fn select_random_pgn_entry_picks_one_of_multiple_games() {
        let pgn = "[Event \"a\"]\n\n1. e4 e5 1-0\n\n[Event \"b\"]\n\n1. d4 d5 1/2-1/2\n";
        let selection = select_random_pgn_entry(Cursor::new(pgn.as_bytes())).unwrap();
        assert!(
            selection.initial_moves == vec!["e2e4", "e7e5"]
                || selection.initial_moves == vec!["d2d4", "d7d5"],
            "unexpected selection: {:?}",
            selection.initial_moves
        );
    }

    // ---------- zip / opening book application ----------

    #[test]
    fn read_zip_inner_reads_single_file() {
        let (tmp, path) = temp_book(".zip");
        write_zip(&path, &[("book.epd", START_FEN.as_bytes())]);
        let (name, data) = read_zip_inner(&path).unwrap();
        assert_eq!(name, "book.epd");
        assert_eq!(String::from_utf8(data).unwrap(), START_FEN);
        drop(tmp);
    }

    #[test]
    fn read_zip_inner_rejects_multiple_files() {
        let (tmp, path) = temp_book(".zip");
        write_zip(&path, &[("a.epd", START_FEN.as_bytes()), ("b.epd", START_FEN.as_bytes())]);
        assert!(read_zip_inner(&path).is_err());
        drop(tmp);
    }

    #[test]
    fn read_zip_inner_fails_for_missing_file() {
        assert!(read_zip_inner("/nonexistent/book.zip").is_err());
    }

    #[test]
    fn read_zip_inner_fails_for_non_zip() {
        let (tmp, path) = temp_book(".zip");
        File::create(&path).unwrap().write_all(b"plain text").unwrap();
        assert!(read_zip_inner(&path).is_err());
        drop(tmp);
    }

    #[test]
    fn apply_opening_book_passes_through_without_book() {
        let result = apply_opening_book(hvh_config()).unwrap();
        assert!(result.config.opening_book.is_none());
        assert!(result.polyglot_book.is_none());
        assert_eq!(result.polyglot_max_ply, 0);
    }

    #[test]
    fn apply_opening_book_epd_sets_initial_fen() {
        let (tmp, path) = temp_book(".epd");
        File::create(&path)
            .unwrap()
            .write_all(START_FEN.as_bytes())
            .unwrap();
        let config = config_with_book(&path, human("White"), human("Black"));
        let result = apply_opening_book(config).unwrap();
        assert_eq!(result.config.initial_fen.as_deref(), Some(START_FEN));
        assert!(result.config.initial_moves.is_empty());
        assert!(result.polyglot_book.is_none());
        drop(tmp);
    }

    #[test]
    fn apply_opening_book_pgn_sets_fen_and_moves() {
        let (tmp, path) = temp_book(".pgn");
        let pgn = "[Event \"Test\"]\n\n1. e4 e5 1-0\n";
        File::create(&path).unwrap().write_all(pgn.as_bytes()).unwrap();
        let config = config_with_book(&path, human("White"), human("Black"));
        let result = apply_opening_book(config).unwrap();
        assert_eq!(result.config.initial_fen.as_deref(), Some(START_FEN));
        assert_eq!(result.config.initial_moves, vec!["e2e4", "e7e5"]);
        drop(tmp);
    }

    #[test]
    fn apply_opening_book_bin_skipped_for_human_vs_human() {
        // the file is never opened for human-vs-human, so a missing path is fine
        let config = config_with_book("/nonexistent/book.bin", human("White"), human("Black"));
        let result = apply_opening_book(config).unwrap();
        assert!(result.polyglot_book.is_none());
        assert_eq!(result.polyglot_max_ply, 0);
        assert!(result.config.initial_fen.is_none());
    }

    #[test]
    fn apply_opening_book_bin_errors_when_file_cannot_be_read() {
        // PolyglotBook::load tolerates arbitrary bytes, so exercise the error
        // path with an unreadable file (engine player -> book is actually loaded)
        let config = config_with_book("/nonexistent/book.bin", human("White"), engine("Stockfish"));
        assert!(apply_opening_book(config).is_err());
    }

    #[test]
    fn apply_opening_book_rejects_unsupported_extension() {
        let config = config_with_book("book.txt", human("White"), human("Black"));
        assert!(apply_opening_book(config).is_err());
    }

    #[test]
    fn apply_opening_book_reads_epd_from_zip() {
        let (tmp, path) = temp_book(".zip");
        write_zip(&path, &[("inner.epd", START_FEN.as_bytes())]);
        let config = config_with_book(&path, human("White"), human("Black"));
        let result = apply_opening_book(config).unwrap();
        assert_eq!(result.config.initial_fen.as_deref(), Some(START_FEN));
        drop(tmp);
    }

    #[test]
    fn apply_opening_book_reads_pgn_from_zip() {
        let (tmp, path) = temp_book(".zip");
        let pgn = "[Event \"Test\"]\n\n1. e4 e5 1-0\n";
        write_zip(&path, &[("inner.pgn", pgn.as_bytes())]);
        let config = config_with_book(&path, human("White"), human("Black"));
        let result = apply_opening_book(config).unwrap();
        assert_eq!(result.config.initial_fen.as_deref(), Some(START_FEN));
        assert_eq!(result.config.initial_moves, vec!["e2e4", "e7e5"]);
        drop(tmp);
    }

    #[test]
    fn apply_opening_book_reads_bin_from_zip() {
        // the real e2e4 record inside the zip: the book data must survive the
        // zip -> temp file -> load round trip, not just load as an empty book
        let (tmp, path) = temp_book(".zip");
        write_zip(&path, &[("inner.bin", &startpos_e4_record())]);
        let config = config_with_book(&path, human("White"), engine("Stockfish"));
        let result = apply_opening_book(config).unwrap();

        let book = result.polyglot_book.expect("book loaded from zip");
        assert_eq!(book.entry_count(), 1);

        let mut ctrl = controller(hvh_config());
        ctrl.polyglot_book = Some(book);
        ctrl.polyglot_max_ply = result.polyglot_max_ply;
        assert_eq!(try_polyglot_book_move(&ctrl), Some("e2e4".to_string()));
        drop(tmp);
    }

    #[test]
    fn apply_opening_book_rejects_zip_without_book_file() {
        let (tmp, path) = temp_book(".zip");
        write_zip(&path, &[("readme.txt", "hello".as_bytes())]);
        let config = config_with_book(&path, human("White"), human("Black"));
        assert!(apply_opening_book(config).is_err());
        drop(tmp);
    }

    #[test]
    fn try_polyglot_book_move_without_book_returns_none() {
        let ctrl = controller(hvh_config());
        assert!(try_polyglot_book_move(&ctrl).is_none());
    }

    #[test]
    fn try_polyglot_book_move_selects_entry_for_position() {
        let (tmp, path) = startpos_e4_book();
        let book = PolyglotBook::load(&path).unwrap();
        assert_eq!(book.entry_count(), 1);

        let mut ctrl = controller(hvh_config());
        ctrl.polyglot_book = Some(book);
        ctrl.polyglot_max_ply = 40;

        assert_eq!(try_polyglot_book_move(&ctrl), Some("e2e4".to_string()));

        // beyond the book's max ply the book is not consulted
        let mut ctrl = controller(hvh_config());
        ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
        ctrl.polyglot_max_ply = 0;
        assert!(try_polyglot_book_move(&ctrl).is_none());
        drop(tmp);
    }

    #[tokio::test]
    async fn maybe_start_engine_gates_on_game_state() {
        let no_task: Option<tokio::task::JoinHandle<Result<(), Error>>> = None;

        // human-vs-human: not an engine turn
        let hvh = Arc::new(RwLock::new(controller(hvh_config())));
        assert!(!maybe_start_engine(&hvh, &no_task).await);

        // engine to move, game playing, engine idle, no task in flight:
        // claims the turn
        let engine_turn = Arc::new(RwLock::new(controller(GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        })));
        assert!(maybe_start_engine(&engine_turn, &no_task).await);

        // second call: the engine is already thinking
        assert!(!maybe_start_engine(&engine_turn, &no_task).await);

        // a task is already in flight: no new claim
        let idle = Arc::new(RwLock::new(controller(GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        })));
        let task = tokio::spawn(async { Ok::<(), Error>(()) });
        assert!(!maybe_start_engine(&idle, &Some(task)).await);

        // finished game: no engine moves
        let finished = {
            let mut ctrl = controller(GameConfig {
                white: engine("Stockfish"),
                ..hvh_config()
            });
            ctrl.end_game(GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            });
            Arc::new(RwLock::new(ctrl))
        };
        assert!(!maybe_start_engine(&finished, &no_task).await);
    }

    #[tokio::test]
    async fn request_engine_move_applies_book_move() {
        let (tmp, path) = startpos_e4_book();
        let app = mock_app();
        let handle = app.handle().clone();

        let controller = Arc::new(RwLock::new(controller(hvh_config())));
        {
            let mut ctrl = controller.write().await;
            ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
            ctrl.polyglot_max_ply = 40;
            // pre-set so the assertion below actually proves the book path
            // clears the flag (a fresh controller starts with it false)
            ctrl.engine_thinking = true;
        }

        request_engine_move("g1", &controller, &handle).await.unwrap();

        let ctrl = controller.read().await;
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.moves[0].san, "e4");
        assert!(!ctrl.engine_thinking);
        drop(ctrl);
        drop(tmp);
    }

    #[tokio::test]
    async fn request_engine_move_skips_book_move_when_game_finished() {
        let (tmp, path) = startpos_e4_book();
        let app = mock_app();
        let handle = app.handle().clone();

        // finished game whose position still has a book move available
        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(hvh_config());
            ctrl.end_game(GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            });
            ctrl
        }));
        {
            let mut ctrl = controller.write().await;
            ctrl.polyglot_book = Some(PolyglotBook::load(&path).unwrap());
            ctrl.polyglot_max_ply = 40;
        }

        // the `status != Playing` guard must short-circuit before the book
        // move is attempted: Ok(()) and no move applied. A `&&` mutation of
        // the guard would fall through to apply_move and surface
        // GameNotInProgress instead.
        request_engine_move("g1", &controller, &handle).await.unwrap();

        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        drop(ctrl);
        drop(tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_configured_engine_filters_and_sets_chess960() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let options = vec![
            EngineOption {
                name: "UCI_Chess960".to_string(),
                value: "true".to_string(),
            },
            EngineOption {
                name: "OwnBook".to_string(),
                value: "on".to_string(),
            },
        ];

        let engine =
            spawn_configured_engine(script.to_str().unwrap(), &options, CastlingMode::Standard)
                .await
                .unwrap();
        // poll before dropping: the script consumes the piped commands on its
        // own schedule, and BaseEngine's drop kills it
        let log = engine_log_containing(&log, "setoption name UCI_Chess960 value false").await;
        drop(engine);

        // the config's UCI_Chess960 entry is filtered out, the detected castling
        // mode sets it exactly once, and the other options pass through
        assert!(log
            .lines()
            .any(|l| l == "setoption name OwnBook value on"));
        let chess960: Vec<&str> = log
            .lines()
            .filter(|l| l.starts_with("setoption name UCI_Chess960"))
            .collect();
        assert_eq!(chess960, vec!["setoption name UCI_Chess960 value false"]);

        let dir960 = tempfile::tempdir().unwrap();
        let (script960, log960) = fake_engine_script(dir960.path());
        let engine960 =
            spawn_configured_engine(script960.to_str().unwrap(), &[], CastlingMode::Chess960)
                .await
                .unwrap();
        let log960 =
            engine_log_containing(&log960, "setoption name UCI_Chess960 value true").await;
        drop(engine960);

        assert!(log960
            .lines()
            .any(|l| l == "setoption name UCI_Chess960 value true"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_applies_engine_bestmove() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let app = mock_app();
        let handle = app.handle().clone();

        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(GameConfig {
                white: engine_at("Fake", &script),
                ..hvh_config()
            });
            ctrl.white_engine = Some(Arc::new(Mutex::new(
                spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                    .await
                    .unwrap(),
            )));
            ctrl
        }));

        request_engine_move("g1", &controller, &handle).await.unwrap();

        let ctrl = controller.read().await;
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.moves[0].san, "e4");
        assert!(!ctrl.engine_thinking);
        drop(ctrl);

        // no clocks configured: the engine is asked with the default depth mode
        let log = engine_log_containing(&log, "go depth 20").await;
        assert!(log.lines().any(|l| l.starts_with("position fen ")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_uses_clock_time_for_go_mode() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let app = mock_app();
        let handle = app.handle().clone();

        let mut config = hvh_config();
        config.white = engine_at("Fake", &script);
        config.white_time_control = Some(tc(600_000, 0));
        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(config);
            ctrl.white_engine = Some(Arc::new(Mutex::new(
                spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                    .await
                    .unwrap(),
            )));
            ctrl
        }));

        request_engine_move("g1", &controller, &handle).await.unwrap();

        // the side to move has a clock: the go command carries wtime/btime
        let log = engine_log_containing(&log, "go ").await;
        assert!(log
            .lines()
            .any(|l| l.starts_with("go wtime ") && l.contains("winc 0 binc 0")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn request_engine_move_skips_engine_when_game_finished() {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = fake_engine_script(dir.path());
        let app = mock_app();
        let handle = app.handle().clone();

        let controller = Arc::new(RwLock::new({
            let mut ctrl = controller(GameConfig {
                white: engine_at("Fake", &script),
                ..hvh_config()
            });
            ctrl.white_engine = Some(Arc::new(Mutex::new(
                spawn_configured_engine(script.to_str().unwrap(), &[], CastlingMode::Standard)
                    .await
                    .unwrap(),
            )));
            ctrl.end_game(GameResult::WhiteWins {
                reason: GameEndReason::Resignation,
            });
            ctrl
        }));

        request_engine_move("g1", &controller, &handle).await.unwrap();

        let ctrl = controller.read().await;
        assert!(ctrl.moves.is_empty());
        drop(ctrl);

        // the spawn-time handshake happened, but no position/go followed
        let log = engine_log(&log).await;
        assert!(log.lines().any(|l| l == "uci"));
        assert!(!log.lines().any(|l| l.starts_with("position ")));
        assert!(!log.lines().any(|l| l.starts_with("go ")));
    }

    #[tokio::test]
    async fn request_engine_move_requires_an_engine() {
        let app = mock_app();
        let handle = app.handle().clone();

        // engine config but no engine process was ever spawned
        let config = GameConfig {
            white: engine("Stockfish"),
            ..hvh_config()
        };
        let controller = Arc::new(RwLock::new(controller(config)));

        let err = request_engine_move("g1", &controller, &handle)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::EngineNotInitialized));
    }

    #[tokio::test]
    async fn abort_game_command_removes_game() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        app.state::<crate::AppState>()
            .game_manager
            .start_game("g1".to_string(), hvh_config(), handle)
            .await
            .unwrap();

        abort_game("g1".to_string(), app.state()).await.unwrap();

        let err = get_game_state("g1".to_string(), app.state()).await.unwrap_err();
        assert!(matches!(err, Error::GameNotFound(id) if id == "g1"));
    }

    #[tokio::test]
    async fn get_game_engine_logs_command_propagates_errors() {
        let app = mock_app_with_state();
        let handle = app.handle().clone();
        app.state::<crate::AppState>()
            .game_manager
            .start_game("g1".to_string(), hvh_config(), handle)
            .await
            .unwrap();

        // human-vs-human game: no engines, but the lookup must succeed
        assert!(
            get_game_engine_logs("g1".to_string(), "white".to_string(), app.state())
                .await
                .unwrap()
                .is_empty()
        );

        // an invalid color must error, not silently return an empty log list
        let err = get_game_engine_logs("g1".to_string(), "red".to_string(), app.state())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidColor(c) if c == "red"));

        // an unknown game must error
        let err = get_game_engine_logs("nope".to_string(), "white".to_string(), app.state())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::GameNotFound(_)));
    }

    // ---------- GameManager (no Tauri runtime needed) ----------

    #[test]
    fn game_manager_starts_empty() {
        assert_eq!(GameManager::new().games.len(), 0);
        assert_eq!(GameManager::default().games.len(), 0);
    }

    #[tokio::test]
    async fn get_game_state_unknown_game_errors() {
        let manager = GameManager::new();
        let err = manager.get_game_state("nope").await.unwrap_err();
        assert!(matches!(err, Error::GameNotFound(id) if id == "nope"));
    }

    #[tokio::test]
    async fn get_game_state_returns_stored_controller() {
        let manager = GameManager::new();
        manager.games.insert(
            "g1".to_string(),
            Arc::new(RwLock::new(controller(hvh_config()))),
        );
        let state = manager.get_game_state("g1").await.unwrap();
        assert_eq!(state.game_id, "test-game");
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
    }

    #[tokio::test]
    async fn get_engine_logs_empty_for_human_players() {
        let manager = GameManager::new();
        manager.games.insert(
            "g1".to_string(),
            Arc::new(RwLock::new(controller(hvh_config()))),
        );
        assert!(manager.get_engine_logs("g1", "white").await.unwrap().is_empty());
        assert!(manager.get_engine_logs("g1", "black").await.unwrap().is_empty());
        let err = manager.get_engine_logs("g1", "red").await.unwrap_err();
        assert!(matches!(err, Error::InvalidColor(c) if c == "red"));
    }

    // ---------- GameManager with mock Tauri app ----------

    #[tokio::test]
    async fn integration_start_game_and_make_move_emit_game_move_event() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        let state = manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
        assert_eq!(state.status, GameStatus::Playing);
        assert_eq!(state.initial_fen, START_FEN);

        let captured: Arc<StdMutex<Vec<GameMoveEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameMoveEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.make_move("g1", "e2e4", &handle).await.unwrap();
        assert_eq!(state.ply, 1);
        assert_eq!(state.turn, "black");
        assert_eq!(state.current_fen, AFTER_E4_FEN);

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].game_id, "g1");
        assert_eq!(captured[0].moves.len(), 1);
        assert_eq!(captured[0].moves[0].san, "e4");
        assert_eq!(captured[0].fen, AFTER_E4_FEN);
    }

    #[tokio::test]
    async fn integration_fools_mate_emits_game_over_event() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameOverEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        for uci in FOOLS_MATE {
            manager.make_move("g1", uci, &handle).await.unwrap();
        }

        let state = manager.get_game_state("g1").await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Checkmate
                }
            }
        );

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].result,
            GameResult::BlackWins {
                reason: GameEndReason::Checkmate
            }
        );
        assert_eq!(captured[0].moves.len(), 4);
    }

    #[tokio::test]
    async fn integration_take_back_move_emits_event() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        manager.make_move("g1", "e2e4", &handle).await.unwrap();

        let captured: Arc<StdMutex<Vec<GameMoveEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameMoveEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.take_back_move("g1", None, &handle).await.unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.current_fen, START_FEN);

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(captured[0].moves.is_empty());
        assert_eq!(captured[0].fen, START_FEN);
    }

    #[tokio::test]
    async fn integration_resign_ends_game_and_emits_game_over() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameOverEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.resign("g1", "white", &handle).await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Resignation
                }
            }
        );

        let err = manager.resign("g1", "red", &handle).await.unwrap_err();
        assert!(matches!(err, Error::InvalidColor(c) if c == "red"));

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].result,
            GameResult::BlackWins {
                reason: GameEndReason::Resignation
            }
        );
    }

    #[tokio::test]
    async fn integration_resign_black_ends_with_white_wins() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<GameOverEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            GameOverEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        let state = manager.resign("g1", "black", &handle).await.unwrap();
        assert_eq!(
            state.status,
            GameStatus::Finished {
                result: GameResult::WhiteWins {
                    reason: GameEndReason::Resignation
                }
            }
        );

        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0].result,
            GameResult::WhiteWins {
                reason: GameEndReason::Resignation
            }
        );
    }

    #[tokio::test]
    async fn integration_make_move_rejected_on_engine_turn() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        // engine config without spawning: insert the controller directly
        let config = GameConfig {
            white: engine("Stockfish"),
            black: human("Human"),
            ..hvh_config()
        };
        manager.games.insert(
            "g1".to_string(),
            Arc::new(RwLock::new(GameController::new("g1".to_string(), config).unwrap())),
        );

        let err = manager.make_move("g1", "e2e4", &handle).await.unwrap_err();
        assert!(matches!(err, Error::NotHumanTurn));
    }

    #[tokio::test]
    async fn integration_abort_game_removes_game() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();

        // keep a receiver on the old controller's shutdown channel so the test
        // observes the game loop actually being signaled to stop
        let old_controller = manager.games.get("g1").unwrap().clone();
        let mut shutdown_rx = {
            let ctrl = old_controller.read().await;
            ctrl.shutdown_tx
                .as_ref()
                .expect("shutdown channel should be installed")
                .subscribe()
        };

        assert!(manager.abort_game("g1").await.is_ok());

        tokio::time::timeout(Duration::from_secs(2), shutdown_rx.changed())
            .await
            .expect("abort did not signal shutdown within 2s")
            .expect("shutdown receiver failed");
        assert!(*shutdown_rx.borrow());

        let err = manager.get_game_state("g1").await.unwrap_err();
        assert!(matches!(err, Error::GameNotFound(id) if id == "g1"));
    }

    #[tokio::test]
    async fn integration_clock_updates_are_emitted() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(600_000, 0));
        manager
            .start_game("g1".to_string(), config, handle.clone())
            .await
            .unwrap();

        let captured: Arc<StdMutex<Vec<ClockUpdateEvent>>> = Arc::new(StdMutex::new(Vec::new()));
        {
            let sink = captured.clone();
            ClockUpdateEvent::listen_any(&handle, move |event| {
                sink.lock().unwrap().push(event.payload);
            });
        }

        // the game loop ticks every 100ms; give it several ticks
        tokio::time::sleep(Duration::from_millis(500)).await;

        let captured = captured.lock().unwrap();
        assert!(!captured.is_empty(), "expected clock update events");
        assert!(captured[0].white_time.is_some());
        assert!(captured[0].black_time.is_some());
    }

    #[tokio::test]
    async fn integration_start_game_replaces_existing_game() {
        let app = mock_app();
        let handle = app.handle().clone();
        let manager = GameManager::new();

        manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        manager.make_move("g1", "e2e4", &handle).await.unwrap();

        // keep a receiver on the replaced controller's shutdown channel
        let old_controller = manager.games.get("g1").unwrap().clone();
        let mut shutdown_rx = {
            let ctrl = old_controller.read().await;
            ctrl.shutdown_tx
                .as_ref()
                .expect("shutdown channel should be installed")
                .subscribe()
        };

        // starting the same id again replaces (and shuts down) the old game
        let state = manager
            .start_game("g1".to_string(), hvh_config(), handle.clone())
            .await
            .unwrap();
        assert_eq!(state.ply, 0);
        assert_eq!(state.current_fen, START_FEN);

        // the replaced game's loop must have been signaled to stop
        tokio::time::timeout(Duration::from_secs(2), shutdown_rx.changed())
            .await
            .expect("replacement did not signal shutdown within 2s")
            .expect("shutdown receiver failed");
        assert!(*shutdown_rx.borrow());
    }
}

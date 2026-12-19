use std::{
    fs::File,
    io::{BufRead, BufReader, Cursor, Read, Write},
    ops::ControlFlow,
    path::PathBuf,
};

use pgn_reader::{RawTag, Reader, Visitor};
use polyglot_book_rs::PolyglotBook;
use rand::{seq::IteratorRandom, Rng};
use shakmaty::{
    fen::Fen, san::SanPlus, uci::UciMove, CastlingMode, Chess, EnPassantMode, Position,
};

use crate::{engine::parse_fen_to_position, error::Error};

use super::controller::GameController;
use super::types::*;

#[derive(Clone, Debug)]
struct OpeningBookSelection {
    initial_fen: String,
    initial_moves: Vec<String>,
}

pub(crate) struct OpeningBookResult {
    pub(crate) config: GameConfig,
    pub(crate) polyglot_book: Option<PolyglotBook>,
    pub(crate) polyglot_max_ply: usize,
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
        Some("pgn") => Ok(BookAction::Selection(select_random_pgn_entry(File::open(
            path,
        )?)?)),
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
                Some("epd") => Ok(BookAction::Selection(select_random_epd_entry(
                    BufReader::new(Cursor::new(data)),
                )?)),
                Some("pgn") => Ok(BookAction::Selection(select_random_pgn_entry(
                    Cursor::new(data),
                )?)),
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

pub(crate) fn apply_opening_book(config: GameConfig) -> Result<OpeningBookResult, Error> {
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

pub(crate) fn try_polyglot_book_move(controller: &GameController) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::SeedableRng;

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
            let selection = select_random_epd_entry(Cursor::new(input.as_bytes())).unwrap();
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
        write_zip(
            &path,
            &[
                ("a.epd", START_FEN.as_bytes()),
                ("b.epd", START_FEN.as_bytes()),
            ],
        );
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
        File::create(&path)
            .unwrap()
            .write_all(b"plain text")
            .unwrap();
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
        File::create(&path)
            .unwrap()
            .write_all(pgn.as_bytes())
            .unwrap();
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
}

use std::{fmt::Display, path::PathBuf, time::Instant};

use shakmaty::{fen::Fen, CastlingMode, Position};

use crate::{
    engine::{parse_fen_and_apply_moves, BaseEngine, EngineReader, GoMode},
    error::Error,
};

use super::types::{BestMoves, EngineOptions};

pub struct EngineProcess {
    pub(super) base: BaseEngine,
    pub(super) last_depth: u32,
    pub(super) best_moves: Vec<BestMoves>,
    pub(super) last_best_moves: Vec<BestMoves>,
    pub(super) last_progress: f32,
    pub(super) options: EngineOptions,
    pub(super) go_mode: GoMode,
    pub(super) running: bool,
    pub(super) real_multipv: u16,
    pub(super) start: Instant,
    /// The search the running reader loop is emitting for (R-30). Updated on
    /// every re-search of the reused process, so the loop — which lives in
    /// the first `get_best_moves` call — echoes the current request's id.
    pub(super) search_id: u32,
}

impl EngineProcess {
    pub(super) async fn new(path: PathBuf) -> Result<(Self, EngineReader), Error> {
        let mut base = BaseEngine::spawn(path).await?;
        base.init_uci().await?;
        let reader = base.take_reader().ok_or(Error::EngineDisconnected)?;

        Ok((
            Self {
                base,
                last_depth: 0,
                best_moves: Vec::new(),
                last_best_moves: Vec::new(),
                last_progress: 0.0,
                options: EngineOptions::default(),
                real_multipv: 0,
                go_mode: GoMode::Infinite,
                running: false,
                start: Instant::now(),
                search_id: 0,
            },
            reader,
        ))
    }

    async fn set_option<T>(&mut self, name: &str, value: T) -> Result<(), Error>
    where
        T: Display,
    {
        self.base.set_option(name, value).await
    }

    pub(super) async fn set_options(&mut self, options: EngineOptions) -> Result<(), Error> {
        let fen_changed = options.fen != self.options.fen;
        let fen: Fen = options.fen.parse()?;
        let setup = fen.as_setup();
        let castling_mode = CastlingMode::detect(setup);
        let pos = parse_fen_and_apply_moves(&options.fen, &options.moves)?;

        if fen_changed {
            if castling_mode.is_chess960() {
                self.set_option("UCI_Chess960", "true").await?;
            } else {
                self.set_option("UCI_Chess960", "false").await?;
            }
        }

        let multipv = options
            .extra_options
            .iter()
            .find(|x| x.name == "MultiPV")
            .map(|x| x.value.parse().unwrap_or(1))
            .unwrap_or(1);

        self.real_multipv = multipv.min(pos.legal_moves().len() as u16);

        for option in &options.extra_options {
            if !self.options.extra_options.contains(option) && option.name != "UCI_Chess960" {
                self.set_option(&option.name, &option.value).await?;
            }
        }

        if fen_changed || options.moves != self.options.moves {
            self.set_position(&options.fen, &options.moves).await?;
        }
        self.last_depth = 0;
        self.options = options.clone();
        self.best_moves.clear();
        self.last_best_moves.clear();
        self.last_progress = 0.0;
        Ok(())
    }

    async fn set_position(&mut self, fen: &str, moves: &[String]) -> Result<(), Error> {
        self.base.set_position(fen, moves).await?;
        self.options.fen = fen.to_string();
        self.options.moves = moves.to_owned();
        Ok(())
    }

    pub(super) async fn go(&mut self, mode: &GoMode) -> Result<(), Error> {
        self.go_mode = mode.clone();
        self.base.go(mode).await?;
        self.running = true;
        self.start = Instant::now();
        Ok(())
    }

    pub(super) async fn stop(&mut self) -> Result<(), Error> {
        self.base.stop().await?;
        self.running = false;
        Ok(())
    }

    pub(super) async fn kill(&mut self) -> Result<(), Error> {
        self.base.quit().await?;
        self.running = false;
        Ok(())
    }

    pub fn kill_sync(&mut self) {
        self.base.kill_sync();
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{
        chess::testutil::{analysis_engine_script, app_state, mock_app},
        engine::{EngineLog, EngineOption},
        game::{engine_log, engine_log_containing},
    };

    const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    // King on d1 (not e1): CastlingMode::detect reports Chess960.
    const FEN960: &str = "rbnkqbnr/pppppppp/8/8/8/8/PPPPPPPP/RBNKQBNR w KQkq - 0 1";

    fn options(fen: &str, moves: &[&str], extra: Vec<EngineOption>) -> EngineOptions {
        EngineOptions {
            fen: fen.to_string(),
            moves: moves.iter().map(|m| m.to_string()).collect(),
            extra_options: extra,
        }
    }

    fn engine_option(name: &str, value: &str) -> EngineOption {
        EngineOption {
            name: name.to_string(),
            value: value.to_string(),
        }
    }

    #[cfg(unix)]
    async fn spawned() -> (
        tempfile::TempDir,
        EngineProcess,
        EngineReader,
        std::path::PathBuf,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (script, log) = analysis_engine_script(dir.path());
        let (process, reader) = EngineProcess::new(script).await.unwrap();
        (dir, process, reader, log)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_process_starts_with_fresh_state_and_a_completed_uci_handshake() {
        let (_dir, process, _reader, _log) = spawned().await;
        assert!(!process.running);
        assert!(matches!(process.go_mode, GoMode::Infinite));
        assert_eq!(process.last_depth, 0);
        assert_eq!(process.last_progress, 0.0);
        assert!(process.best_moves.is_empty());
        assert!(process.last_best_moves.is_empty());
        assert_eq!(process.real_multipv, 0);
        assert_eq!(process.search_id, 0);
        assert!(process.options.fen.is_empty());

        let logs = process.base.get_logs();
        assert!(logs
            .iter()
            .any(|l| matches!(l, EngineLog::Gui(g) if g == "uci\n")));
        assert!(logs
            .iter()
            .any(|l| matches!(l, EngineLog::Engine(e) if e == "uciok")));
        assert!(logs
            .iter()
            .any(|l| matches!(l, EngineLog::Engine(e) if e == "readyok")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn set_options_sends_the_chess960_flag_matching_the_detected_mode() {
        let (_dir, mut process, _reader, log) = spawned().await;

        process
            .set_options(options(FEN960, &[], vec![]))
            .await
            .unwrap();
        engine_log_containing(&log, "setoption name UCI_Chess960 value true").await;

        // identical options again: the fen did not change, so the flag is
        // not re-sent. Force ordering with a third call whose line we wait
        // for, so a stray re-send could not arrive late.
        process
            .set_options(options(FEN960, &[], vec![]))
            .await
            .unwrap();
        process
            .set_options(options(START_FEN, &[], vec![]))
            .await
            .unwrap();
        engine_log_containing(&log, "setoption name UCI_Chess960 value false").await;
        let log = engine_log(&log).await;
        assert_eq!(
            log.matches("setoption name UCI_Chess960 value true")
                .count(),
            1,
            "the 960 flag must be sent once per fen change, not per set_options call"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn set_options_forwards_only_new_extra_options() {
        let (_dir, mut process, _reader, log) = spawned().await;

        process
            .set_options(options(
                START_FEN,
                &[],
                vec![engine_option("OwnBook", "on")],
            ))
            .await
            .unwrap();
        engine_log_containing(&log, "setoption name OwnBook value on").await;

        // OwnBook is already known: only Threads may be forwarded.
        process
            .set_options(options(
                START_FEN,
                &[],
                vec![
                    engine_option("OwnBook", "on"),
                    engine_option("Threads", "4"),
                ],
            ))
            .await
            .unwrap();
        engine_log_containing(&log, "setoption name Threads value 4").await;

        let log = engine_log(&log).await;
        assert_eq!(log.matches("setoption name OwnBook").count(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn set_options_skips_extra_options_named_uci_chess960() {
        let (_dir, mut process, _reader, log) = spawned().await;

        // The fen change sends the detected flag; a verbatim UCI_Chess960
        // entry in extra_options must not produce a second setoption line.
        process
            .set_options(options(
                FEN960,
                &[],
                vec![engine_option("UCI_Chess960", "true")],
            ))
            .await
            .unwrap();
        engine_log_containing(&log, "setoption name UCI_Chess960 value true").await;
        let log = engine_log(&log).await;
        assert_eq!(log.matches("setoption name UCI_Chess960").count(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn set_options_derives_real_multipv_from_the_option() {
        let (_dir, mut process, _reader, _log) = spawned().await;

        // The start position has 20 legal moves: MultiPV=3 is accepted.
        process
            .set_options(options(START_FEN, &[], vec![engine_option("MultiPV", "3")]))
            .await
            .unwrap();
        assert_eq!(process.real_multipv, 3);

        // An unparsable value falls back to 1.
        process
            .set_options(options(
                START_FEN,
                &[],
                vec![engine_option("MultiPV", "abc")],
            ))
            .await
            .unwrap();
        assert_eq!(process.real_multipv, 1);

        // Without the option the default is 1.
        process
            .set_options(options(START_FEN, &[], vec![]))
            .await
            .unwrap();
        assert_eq!(process.real_multipv, 1);

        // A value above the legal move count is capped.
        process
            .set_options(options(
                START_FEN,
                &[],
                vec![engine_option("MultiPV", "100")],
            ))
            .await
            .unwrap();
        assert_eq!(process.real_multipv, 20);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn set_options_resets_search_state_and_resends_position_only_on_change() {
        let (_dir, mut process, _reader, log) = spawned().await;

        process
            .set_options(options(START_FEN, &["e2e4"], vec![]))
            .await
            .unwrap();
        engine_log_containing(
            &log,
            "position fen rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1 moves e2e4",
        )
        .await;

        // Dirty the cached search state.
        process.last_depth = 7;
        process.last_progress = 42.0;
        process.best_moves.push(BestMoves::default());
        process.last_best_moves.push(BestMoves::default());

        // Identical fen + moves: no position resend, caches cleared.
        process
            .set_options(options(START_FEN, &["e2e4"], vec![]))
            .await
            .unwrap();
        assert_eq!(process.last_depth, 0);
        assert_eq!(process.last_progress, 0.0);
        assert!(process.best_moves.is_empty());
        assert!(process.last_best_moves.is_empty());
        assert_eq!(process.options.fen, START_FEN);
        assert_eq!(process.options.moves, vec!["e2e4".to_string()]);

        // A changed move list triggers the resend. Wait for its line so the
        // count below is deterministic.
        process
            .set_options(options(START_FEN, &["e2e4", "e7e5"], vec![]))
            .await
            .unwrap();
        engine_log_containing(&log, "moves e2e4 e7e5").await;
        let log = engine_log(&log).await;
        assert_eq!(log.matches("position fen").count(), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn go_stop_and_kill_drive_the_running_flag_and_the_engine_log() {
        let (_dir, mut process, _reader, log) = spawned().await;

        process.go(&GoMode::Depth(3)).await.unwrap();
        assert!(process.running);
        assert!(matches!(process.go_mode, GoMode::Depth(3)));
        engine_log_containing(&log, "go depth 3").await;

        process.stop().await.unwrap();
        assert!(!process.running);
        engine_log_containing(&log, "\nstop\n").await;

        process.kill().await.unwrap();
        assert!(!process.running);
        engine_log_containing(&log, "\nquit\n").await;

        process.kill_sync();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn set_position_updates_the_cached_options() {
        let (_dir, mut process, _reader, log) = spawned().await;
        // black to move after 1.e4, so e7e5 is the legal follow-up
        process
            .set_position(
                "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
                &["e7e5".to_string()],
            )
            .await
            .unwrap();
        assert_eq!(
            process.options.fen,
            "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1"
        );
        assert_eq!(process.options.moves, vec!["e7e5".to_string()]);
        engine_log_containing(&log, "moves e7e5").await;
    }

    #[tokio::test]
    async fn engine_process_new_propagates_spawn_errors() {
        let result = EngineProcess::new(PathBuf::from("/nonexistent/engine")).await;
        assert!(matches!(result, Err(Error::Io(_))));
    }

    #[test]
    fn app_state_fixture_keeps_the_engine_registry_and_progress_store_usable() {
        // sanity: the shared AppState fixture the command tests rely on
        let state = app_state();
        assert!(state.engine_processes.is_empty());
        assert!(state.analysis_cancel_flags.is_empty());
        let _app = mock_app();
    }
}

use std::{collections::HashMap, sync::Arc, time::Instant};

use polyglot_book_rs::PolyglotBook;
use shakmaty::{fen::Fen, san::SanPlus, uci::UciMove, Chess, Color, EnPassantMode, Position};
use tokio::sync::{mpsc, watch, Mutex};

use crate::{
    clock::GameClock,
    engine::UciEngine,
    error::GameError,
    events::{GameEvent, GameEventKind, GameEventSink},
    types::*,
    uci::parse_fen_to_position,
};

pub(crate) struct ClockState {
    pub(crate) white_time: Option<u64>,
    pub(crate) black_time: Option<u64>,
    pub(crate) white_increment: u64,
    pub(crate) black_increment: u64,
    pub(crate) last_tick: Instant,
}

struct Premove {
    color: Color,
    uci: String,
}

pub(crate) struct GameController {
    game_id: GameId,
    pub(crate) config: GameConfig,
    pub(crate) initial_fen: String,
    pub(crate) moves: Vec<GameMove>,
    pub(crate) position: Chess,
    position_history: HashMap<String, u32>,
    /// Versions the position: every applied move and take-back bumps it, so
    /// an engine reply captured under an older generation is stale even when
    /// the turn survived — an even-ply take-back restores the turn (R-46/R-47).
    pub(crate) generation: u64,
    pub(crate) status: GameStatus,
    pub(crate) clock: Option<ClockState>,
    pub(crate) clock_source: Arc<dyn GameClock>,
    pub(crate) white_engine: Option<Arc<Mutex<UciEngine>>>,
    pub(crate) black_engine: Option<Arc<Mutex<UciEngine>>>,
    pub(crate) shutdown_tx: Option<watch::Sender<bool>>,
    pub(crate) move_notify_tx: Option<mpsc::Sender<()>>,
    pub(crate) engine_thinking: bool,
    pub(crate) polyglot_book: Option<PolyglotBook>,
    pub(crate) polyglot_max_ply: usize,
    premove: Option<Premove>,
}

impl GameController {
    #[cfg(test)]
    pub(crate) fn new(game_id: GameId, config: GameConfig) -> Result<Self, GameError> {
        Self::new_with_clock(game_id, config, Arc::new(crate::clock::SystemClock))
    }

    pub(crate) fn new_with_clock(
        game_id: GameId,
        config: GameConfig,
        clock_source: Arc<dyn GameClock>,
    ) -> Result<Self, GameError> {
        let initial_fen = config.initial_fen.clone().unwrap_or_else(|| {
            "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1".to_string()
        });

        let position = parse_fen_to_position(&initial_fen)?;
        let now = clock_source.now();

        let clock = if config.white_time_control.is_some() || config.black_time_control.is_some() {
            Some(ClockState {
                white_time: config.white_time_control.as_ref().map(|tc| tc.initial_time),
                black_time: config.black_time_control.as_ref().map(|tc| tc.initial_time),
                white_increment: config
                    .white_time_control
                    .as_ref()
                    .map(|tc| tc.increment)
                    .unwrap_or(0),
                black_increment: config
                    .black_time_control
                    .as_ref()
                    .map(|tc| tc.increment)
                    .unwrap_or(0),
                last_tick: now,
            })
        } else {
            None
        };

        let mut position_history = HashMap::new();
        let initial_key = Self::position_key(&position);
        position_history.insert(initial_key, 1);

        let initial_moves = config.initial_moves.clone();

        let mut controller = Self {
            game_id,
            config,
            initial_fen,
            moves: Vec::new(),
            position,
            position_history,
            generation: 0,
            status: GameStatus::Playing,
            clock,
            clock_source,
            white_engine: None,
            black_engine: None,
            shutdown_tx: None,
            move_notify_tx: None,
            engine_thinking: false,
            polyglot_book: None,
            polyglot_max_ply: 0,
            premove: None,
        };

        for uci_str in &initial_moves {
            controller.apply_move_no_clock(uci_str)?;
        }

        Ok(controller)
    }

    pub(crate) fn get_state(&self) -> GameState {
        let turn = if self.position.turn() == Color::White {
            "white"
        } else {
            "black"
        };

        let (white_time, black_time) = self.get_current_times();

        let white_player = match &self.config.white {
            PlayerConfig::Human { name } => name.clone(),
            PlayerConfig::Engine { name, .. } => name.clone(),
        };

        let black_player = match &self.config.black {
            PlayerConfig::Human { name } => name.clone(),
            PlayerConfig::Engine { name, .. } => name.clone(),
        };

        GameState {
            game_id: self.game_id.clone(),
            status: self.status.clone(),
            initial_fen: self.initial_fen.clone(),
            moves: self.moves.clone(),
            current_fen: Fen::from_position(&self.position, EnPassantMode::Legal).to_string(),
            ply: self.moves.len() as u32,
            turn: turn.to_string(),
            white_time,
            black_time,
            white_player,
            black_player,
        }
    }

    fn position_key(position: &Chess) -> String {
        let fen = Fen::from_position(position, EnPassantMode::Legal).to_string();
        fen.split_whitespace().take(4).collect::<Vec<_>>().join(" ")
    }

    fn current_turn_player(&self) -> &PlayerConfig {
        if self.position.turn() == Color::White {
            &self.config.white
        } else {
            &self.config.black
        }
    }

    pub(crate) fn is_engine_turn(&self) -> bool {
        matches!(self.current_turn_player(), PlayerConfig::Engine { .. })
    }

    fn elapsed_ms(now: Instant, last_tick: Instant) -> u64 {
        now.saturating_duration_since(last_tick).as_millis() as u64
    }

    pub(crate) fn apply_move(&mut self, uci_str: &str) -> Result<GameMove, GameError> {
        if self.status != GameStatus::Playing {
            return Err(GameError::GameNotInProgress);
        }

        let uci = UciMove::from_ascii(uci_str.as_bytes())?;
        let mv = uci.to_move(&self.position)?;

        let san = SanPlus::from_move_and_play_unchecked(&mut self.position.clone(), mv);

        let clock = self.clock.as_ref().and_then(|c| {
            if self.position.turn() == Color::White {
                c.white_time
            } else {
                c.black_time
            }
        });

        self.position.play_unchecked(mv);

        let pos_key = Self::position_key(&self.position);
        *self.position_history.entry(pos_key).or_insert(0) += 1;

        if let Some(ref mut clock_state) = self.clock {
            let now = self.clock_source.now();
            let elapsed = Self::elapsed_ms(now, clock_state.last_tick);

            if self.position.turn() == Color::Black {
                if let Some(ref mut wt) = clock_state.white_time {
                    *wt = wt.saturating_sub(elapsed);
                    *wt += clock_state.white_increment;
                }
            } else if let Some(ref mut bt) = clock_state.black_time {
                *bt = bt.saturating_sub(elapsed);
                *bt += clock_state.black_increment;
            }

            clock_state.last_tick = now;
        }

        let (white_time, black_time) = self
            .clock
            .as_ref()
            .map(|c| (c.white_time, c.black_time))
            .unwrap_or((None, None));

        let fen_after = Fen::from_position(&self.position, EnPassantMode::Legal).to_string();

        let game_move = GameMove {
            uci: uci_str.to_string(),
            san: san.to_string(),
            fen_after,
            clock,
            white_time,
            black_time,
        };

        self.moves.push(game_move.clone());
        self.generation += 1;
        self.check_game_end();

        Ok(game_move)
    }

    fn apply_move_no_clock(&mut self, uci_str: &str) -> Result<GameMove, GameError> {
        let uci = UciMove::from_ascii(uci_str.as_bytes())?;
        let mv = uci.to_move(&self.position)?;

        let san = SanPlus::from_move_and_play_unchecked(&mut self.position.clone(), mv);
        self.position.play_unchecked(mv);

        let pos_key = Self::position_key(&self.position);
        *self.position_history.entry(pos_key).or_insert(0) += 1;

        let (white_time, black_time) = self
            .clock
            .as_ref()
            .map(|c| (c.white_time, c.black_time))
            .unwrap_or((None, None));

        let fen_after = Fen::from_position(&self.position, EnPassantMode::Legal).to_string();

        let game_move = GameMove {
            uci: uci_str.to_string(),
            san: san.to_string(),
            fen_after,
            clock: None,
            white_time,
            black_time,
        };

        self.moves.push(game_move.clone());
        self.check_game_end();

        Ok(game_move)
    }

    fn apply_move_and_emit(
        &mut self,
        uci_str: &str,
        game_id: &str,
        sink: &dyn GameEventSink,
    ) -> Result<GameMove, GameError> {
        let game_move = self.apply_move(uci_str)?;
        let (white_time, black_time) = self.get_current_times();
        sink.emit(GameEvent {
            game_id: game_id.to_string(),
            generation: self.generation,
            kind: GameEventKind::Move(GameMoveEvent {
                moves: self.moves.clone(),
                fen: game_move.fen_after.clone(),
                white_time,
                black_time,
            }),
        });
        Ok(game_move)
    }

    /// Apply a move and, if its opponent had queued a premove for the side
    /// that is now to move, apply that premove too. An illegal premove is
    /// silently discarded (the position is unchanged); each applied move
    /// emits its own `Move` event with its own generation.
    pub(crate) fn apply_move_with_premove_events(
        &mut self,
        uci_str: &str,
        game_id: &str,
        sink: &dyn GameEventSink,
    ) -> Result<GameMove, GameError> {
        let game_move = self.apply_move_and_emit(uci_str, game_id, sink)?;
        self.try_apply_premove(game_id, sink);
        Ok(game_move)
    }

    fn try_apply_premove(&mut self, game_id: &str, sink: &dyn GameEventSink) {
        if self.status != GameStatus::Playing {
            self.premove = None;
            return;
        }
        let Some(premove) = self.premove.take() else {
            return;
        };
        if premove.color != self.position.turn() {
            return;
        }
        let _ = self.apply_move_and_emit(&premove.uci, game_id, sink);
    }

    pub(crate) fn set_premove(&mut self, uci: &str) -> Result<(), GameError> {
        if self.status != GameStatus::Playing {
            return Err(GameError::GameNotInProgress);
        }
        // Validate syntax only: the move may only become legal after the
        // opponent's reply, and is checked again when it is played.
        UciMove::from_ascii(uci.as_bytes())?;
        self.premove = Some(Premove {
            color: !self.position.turn(),
            uci: uci.to_string(),
        });
        Ok(())
    }

    pub(crate) fn cancel_premove(&mut self) {
        self.premove = None;
    }

    #[cfg(test)]
    pub(crate) fn premove_uci(&self) -> Option<&str> {
        self.premove.as_ref().map(|premove| premove.uci.as_str())
    }

    pub(crate) fn take_back_move(&mut self, ply: Option<usize>) -> Result<(), GameError> {
        if self.moves.is_empty() {
            return Err(GameError::NoMovesFound);
        }

        if let Some(ply) = ply {
            if ply >= self.moves.len() {
                return Err(GameError::NoMovesFound);
            }
            self.moves.truncate(ply);
        } else {
            let human_color = match (&self.config.white, &self.config.black) {
                (PlayerConfig::Human { .. }, PlayerConfig::Engine { .. }) => Some(Color::White),
                (PlayerConfig::Engine { .. }, PlayerConfig::Human { .. }) => Some(Color::Black),
                _ => None,
            };
            let should_pop_two = human_color
                .map(|c| self.position.turn() == c)
                .unwrap_or(false);
            self.moves.pop();
            if should_pop_two {
                self.moves.pop();
            }
        }

        self.status = GameStatus::Playing;
        self.engine_thinking = false;
        self.premove = None;
        self.generation += 1;
        self.rebuild_position_from_moves()?;
        self.check_game_end();
        Ok(())
    }

    fn rebuild_position_from_moves(&mut self) -> Result<(), GameError> {
        self.position = parse_fen_to_position(&self.initial_fen)?;

        self.position_history.clear();
        let initial_key = Self::position_key(&self.position);
        self.position_history.insert(initial_key, 1);

        for m in &self.moves {
            let uci = UciMove::from_ascii(m.uci.as_bytes())?;
            let mv = uci.to_move(&self.position)?;
            self.position.play_unchecked(mv);
            let pos_key = Self::position_key(&self.position);
            *self.position_history.entry(pos_key).or_insert(0) += 1;
        }

        if let Some(ref mut clock) = self.clock {
            clock.white_time = self
                .config
                .white_time_control
                .as_ref()
                .map(|tc| tc.initial_time);
            clock.black_time = self
                .config
                .black_time_control
                .as_ref()
                .map(|tc| tc.initial_time);

            if let Some(last_move) = self.moves.last() {
                if last_move.white_time.is_some() || last_move.black_time.is_some() {
                    clock.white_time = last_move.white_time;
                    clock.black_time = last_move.black_time;
                }
            }

            clock.last_tick = self.clock_source.now();
        }

        Ok(())
    }

    fn check_game_end(&mut self) {
        if self.position.is_checkmate() {
            let result = if self.position.turn() == Color::White {
                GameResult::BlackWins {
                    reason: GameEndReason::Checkmate,
                }
            } else {
                GameResult::WhiteWins {
                    reason: GameEndReason::Checkmate,
                }
            };
            self.status = GameStatus::Finished { result };
            return;
        }

        if self.position.is_stalemate() {
            self.status = GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::Stalemate,
                },
            };
            return;
        }

        if self.position.is_insufficient_material() {
            self.status = GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::InsufficientMaterial,
                },
            };
            return;
        }

        if self.position.halfmoves() >= 100 {
            self.status = GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::FiftyMoveRule,
                },
            };
            return;
        }

        let pos_key = Self::position_key(&self.position);
        if let Some(&count) = self.position_history.get(&pos_key) {
            if count >= 3 {
                self.status = GameStatus::Finished {
                    result: GameResult::Draw {
                        reason: DrawReason::ThreefoldRepetition,
                    },
                };
            }
        }
    }

    pub(crate) fn check_timeout(&mut self) -> Option<GameResult> {
        let clock = self.clock.as_ref()?;
        let elapsed = Self::elapsed_ms(self.clock_source.now(), clock.last_tick);

        let (side_time, winner) = if self.position.turn() == Color::White {
            (
                clock.white_time,
                GameResult::BlackWins {
                    reason: GameEndReason::Timeout,
                },
            )
        } else {
            (
                clock.black_time,
                GameResult::WhiteWins {
                    reason: GameEndReason::Timeout,
                },
            )
        };

        if side_time.is_some_and(|t| t.saturating_sub(elapsed) == 0) {
            Some(winner)
        } else {
            None
        }
    }

    pub(crate) fn get_current_times(&self) -> (Option<u64>, Option<u64>) {
        if let Some(ref clock) = self.clock {
            let elapsed = Self::elapsed_ms(self.clock_source.now(), clock.last_tick);

            let white_time = if self.position.turn() == Color::White {
                clock.white_time.map(|t| t.saturating_sub(elapsed))
            } else {
                clock.white_time
            };

            let black_time = if self.position.turn() == Color::Black {
                clock.black_time.map(|t| t.saturating_sub(elapsed))
            } else {
                clock.black_time
            };

            (white_time, black_time)
        } else {
            (None, None)
        }
    }

    pub(crate) fn end_game(&mut self, result: GameResult) {
        self.status = GameStatus::Finished { result };
        self.premove = None;
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }

    pub(crate) fn reset_clock(&mut self) {
        let now = self.clock_source.now();
        if let Some(ref mut clock) = self.clock {
            clock.last_tick = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    #[test]
    fn new_uses_standard_startpos_by_default() {
        let ctrl = controller(hvh_config());
        assert_eq!(ctrl.initial_fen, START_FEN);
        assert!(ctrl.moves.is_empty());
        assert_eq!(ctrl.position_history.len(), 1);
        assert_eq!(
            ctrl.position_history[&GameController::position_key(&ctrl.position)],
            1
        );

        let state = ctrl.get_state();
        assert_eq!(state.game_id, "test-game");
        assert_eq!(state.status, GameStatus::Playing);
        assert_eq!(state.initial_fen, START_FEN);
        assert_eq!(state.current_fen, START_FEN);
        assert_eq!(state.ply, 0);
        assert_eq!(state.turn, "white");
        assert_eq!(state.white_player, "White");
        assert_eq!(state.black_player, "Black");
        assert_eq!(state.white_time, None);
        assert_eq!(state.black_time, None);
    }

    #[test]
    fn new_accepts_custom_initial_fen() {
        let mut config = hvh_config();
        config.initial_fen = Some(AFTER_E4_FEN.to_string());
        let ctrl = controller(config);
        assert_eq!(ctrl.initial_fen, AFTER_E4_FEN);
        assert_eq!(ctrl.get_state().current_fen, AFTER_E4_FEN);
        assert_eq!(ctrl.get_state().turn, "black");
    }

    #[test]
    fn new_rejects_invalid_fen() {
        let mut config = hvh_config();
        config.initial_fen = Some("not a fen".to_string());
        let Err(err) = GameController::new("g".to_string(), config) else {
            panic!("expected an error for an invalid FEN");
        };
        assert!(matches!(err, GameError::Fen(_)));
    }

    #[test]
    fn new_applies_initial_moves() {
        let mut config = hvh_config();
        config.initial_moves = vec!["e2e4".to_string(), "e7e5".to_string()];
        let ctrl = controller(config);
        assert_eq!(ctrl.moves.len(), 2);
        assert_eq!(ctrl.moves[0].san, "e4");
        assert_eq!(ctrl.moves[1].san, "e5");
        assert_eq!(ctrl.moves[0].clock, None);
        assert_eq!(ctrl.moves[1].clock, None);
        assert_eq!(ctrl.get_state().current_fen, AFTER_E4_E5_FEN);
        assert_eq!(ctrl.get_state().turn, "white");
        assert_eq!(ctrl.position_history.len(), 3);
    }

    #[test]
    fn new_rejects_invalid_initial_move() {
        let mut config = hvh_config();
        config.initial_moves = vec!["e2e5".to_string()];
        let Err(err) = GameController::new("g".to_string(), config) else {
            panic!("expected an error for an invalid initial move");
        };
        assert!(matches!(err, GameError::IllegalUciMove(_)));
    }

    #[test]
    fn initial_moves_track_repeated_positions() {
        let mut config = hvh_config();
        config.initial_moves = vec![
            "g1f3".to_string(),
            "g8f6".to_string(),
            "f3g1".to_string(),
            "f6g8".to_string(),
        ];
        let ctrl = controller(config);
        let start_key = GameController::position_key(&parse_fen_to_position(START_FEN).unwrap());
        assert_eq!(ctrl.position_history[&start_key], 2);
    }

    #[test]
    fn new_creates_clock_only_when_time_control_set() {
        assert!(controller(hvh_config()).clock.is_none());

        let mut config = hvh_config();
        config.white_time_control = Some(tc(60_000, 100));
        let ctrl = controller(config);
        let clock = ctrl.clock.as_ref().unwrap();
        assert_eq!(clock.white_time, Some(60_000));
        assert_eq!(clock.black_time, None);
        assert_eq!(clock.white_increment, 100);
        assert_eq!(clock.black_increment, 0);

        let mut config = hvh_config();
        config.white_time_control = Some(tc(60_000, 100));
        config.black_time_control = Some(tc(30_000, 50));
        let ctrl = controller(config);
        let clock = ctrl.clock.as_ref().unwrap();
        assert_eq!(clock.white_time, Some(60_000));
        assert_eq!(clock.black_time, Some(30_000));
        assert_eq!(clock.white_increment, 100);
        assert_eq!(clock.black_increment, 50);
    }

    #[test]
    fn position_key_strips_halfmove_and_fullmove() {
        let position = parse_fen_to_position(AFTER_E4_FEN).unwrap();
        assert_eq!(
            GameController::position_key(&position),
            "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq -"
        );
    }

    #[test]
    fn get_state_tracks_position_players_and_turn() {
        let config = GameConfig {
            white: engine("Stockfish"),
            black: engine("Leela"),
            ..hvh_config()
        };
        let mut ctrl = controller(config);
        ctrl.apply_move("e2e4").unwrap();

        let state = ctrl.get_state();
        assert_eq!(state.white_player, "Stockfish");
        assert_eq!(state.black_player, "Leela");
        assert_eq!(state.ply, 1);
        assert_eq!(state.turn, "black");
        assert_eq!(state.current_fen, AFTER_E4_FEN);
        assert_eq!(state.moves.len(), 1);
        assert_eq!(state.status, GameStatus::Playing);
    }

    #[test]
    fn apply_move_records_uci_san_and_fen() {
        let mut ctrl = controller(hvh_config());
        let game_move = ctrl.apply_move("e2e4").unwrap();
        assert_eq!(game_move.uci, "e2e4");
        assert_eq!(game_move.san, "e4");
        assert_eq!(game_move.fen_after, AFTER_E4_FEN);
        assert_eq!(game_move.clock, None);
        assert_eq!(game_move.white_time, None);
        assert_eq!(game_move.black_time, None);
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.get_state().current_fen, AFTER_E4_FEN);
    }

    #[test]
    fn apply_move_rejects_malformed_uci() {
        let mut ctrl = controller(hvh_config());
        let err = ctrl.apply_move("zz99").unwrap_err();
        assert!(matches!(err, GameError::ParseUciMove(_)));
        assert!(ctrl.moves.is_empty());
    }

    #[test]
    fn apply_move_rejects_illegal_move_without_mutating_state() {
        let mut ctrl = controller(hvh_config());
        let err = ctrl.apply_move("e2e5").unwrap_err();
        assert!(matches!(err, GameError::IllegalUciMove(_)));
        assert!(ctrl.moves.is_empty());
        assert_eq!(ctrl.get_state().current_fen, START_FEN);
        assert_eq!(ctrl.status, GameStatus::Playing);
    }

    #[test]
    fn apply_move_records_promotion_with_check() {
        let mut config = hvh_config();
        config.initial_fen = Some("4k3/2P5/8/8/8/8/8/4K3 w - - 0 1".to_string());
        let mut ctrl = controller(config);
        let game_move = ctrl.apply_move("c7c8q").unwrap();
        assert_eq!(game_move.san, "c8=Q+");
        assert_eq!(game_move.fen_after, "2Q1k3/8/8/8/8/8/8/4K3 b - - 0 1");
    }

    #[test]
    fn apply_move_fools_mate_ends_game_with_black_wins() {
        let mut ctrl = controller(hvh_config());
        play_fools_mate(&mut ctrl);
        assert_eq!(ctrl.moves[3].san, "Qh4#");
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::BlackWins {
                    reason: GameEndReason::Checkmate
                }
            }
        );
    }

    #[test]
    fn apply_move_rejects_moves_after_game_finished() {
        let mut ctrl = controller(hvh_config());
        play_fools_mate(&mut ctrl);
        let err = ctrl.apply_move("a2a4").unwrap_err();
        assert!(matches!(err, GameError::GameNotInProgress));
        assert_eq!(ctrl.moves.len(), 4);
    }

    #[test]
    fn apply_move_charges_mover_and_adds_increment() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(5_000, 200));
        config.black_time_control = Some(tc(600_000, 0));
        let mut ctrl = controller(config);
        advance_clock(&ctrl, 10);

        let game_move = ctrl.apply_move("e2e4").unwrap();
        assert_eq!(game_move.clock, Some(5_000));
        assert_eq!(game_move.white_time, Some(200));
        assert_eq!(game_move.black_time, Some(600_000));

        let clock = ctrl.clock.as_ref().unwrap();
        assert_eq!(clock.white_time, Some(200));
        assert_eq!(clock.black_time, Some(600_000));
    }

    #[test]
    fn apply_move_charges_each_side_on_respective_moves() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(5_000, 0));
        config.black_time_control = Some(tc(300, 50));
        let mut ctrl = controller(config);

        advance_clock(&ctrl, 10);
        let white_move = ctrl.apply_move("e2e4").unwrap();
        assert_eq!(white_move.clock, Some(5_000));
        assert_eq!(white_move.white_time, Some(0));

        advance_clock(&ctrl, 10);
        let black_move = ctrl.apply_move("e7e5").unwrap();
        assert_eq!(black_move.clock, Some(300));
        assert_eq!(black_move.black_time, Some(50));
        assert_eq!(black_move.white_time, Some(0));
    }

    #[test]
    fn initial_moves_do_not_consume_clock() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(600_000, 0));
        config.initial_moves = vec!["e2e4".to_string()];
        let ctrl = controller(config);

        assert_eq!(ctrl.moves[0].clock, None);
        assert_eq!(ctrl.moves[0].white_time, Some(600_000));
        assert_eq!(ctrl.moves[0].black_time, Some(600_000));
        let clock = ctrl.clock.as_ref().unwrap();
        assert_eq!(clock.white_time, Some(600_000));
        assert_eq!(clock.black_time, Some(600_000));
    }

    #[test]
    fn check_timeout_detects_side_to_move_running_out() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(100, 0));
        config.black_time_control = Some(tc(600_000, 0));
        let ctrl = controller(config);
        advance_clock(&ctrl, 1);
        let mut ctrl = ctrl;

        assert_eq!(
            ctrl.check_timeout(),
            Some(GameResult::BlackWins {
                reason: GameEndReason::Timeout
            })
        );
    }

    #[test]
    fn check_timeout_detects_black_timeout_after_white_moved() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(100, 0));
        let mut ctrl = controller(config);
        ctrl.apply_move("e2e4").unwrap();
        advance_clock(&ctrl, 1);

        assert_eq!(
            ctrl.check_timeout(),
            Some(GameResult::WhiteWins {
                reason: GameEndReason::Timeout
            })
        );
    }

    #[test]
    fn check_timeout_none_without_clock_or_with_time_left() {
        let mut ctrl = controller(hvh_config());
        assert_eq!(ctrl.check_timeout(), None);

        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(600_000, 0));
        let mut ctrl = controller(config);
        assert_eq!(ctrl.check_timeout(), None);
    }

    #[test]
    fn get_current_times_deducts_elapsed_from_side_to_move() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(1_000, 0));
        config.black_time_control = Some(tc(1_000, 0));
        let ctrl = controller(config);
        advance_clock(&ctrl, 2);

        assert_eq!(ctrl.get_current_times(), (Some(0), Some(1_000)));

        let mut plain = hvh_config();
        plain.white_time_control = None;
        assert_eq!(controller(plain).get_current_times(), (None, None));
    }

    #[test]
    fn reset_clock_refreshes_last_tick() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        let mut ctrl = controller(config);
        advance_clock(&ctrl, 10);
        let before = ctrl.clock_source.now();
        ctrl.reset_clock();
        let after = ctrl.clock_source.now();
        let last_tick = ctrl.clock.as_ref().unwrap().last_tick;
        assert!(before <= last_tick && last_tick <= after);
        assert_eq!(last_tick, before);
    }

    #[test]
    fn end_game_sets_status_and_signals_shutdown() {
        let mut ctrl = controller(hvh_config());
        let (tx, rx) = watch::channel(false);
        ctrl.shutdown_tx = Some(tx);

        ctrl.end_game(GameResult::WhiteWins {
            reason: GameEndReason::Resignation,
        });

        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::WhiteWins {
                    reason: GameEndReason::Resignation
                }
            }
        );
        assert!(*rx.borrow());
        assert!(ctrl.shutdown_tx.is_none());
    }

    #[test]
    fn check_game_end_detects_stalemate() {
        let mut config = hvh_config();
        config.initial_fen = Some("8/8/8/8/8/1QK5/8/k7 b - - 0 1".to_string());
        let mut ctrl = controller(config);
        assert_eq!(ctrl.status, GameStatus::Playing);
        ctrl.check_game_end();
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::Stalemate
                }
            }
        );
    }

    #[test]
    fn check_game_end_detects_insufficient_material() {
        let mut config = hvh_config();
        config.initial_fen = Some("8/8/8/8/8/8/8/K6k w - - 0 1".to_string());
        let mut ctrl = controller(config);
        ctrl.check_game_end();
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::InsufficientMaterial
                }
            }
        );
    }

    #[test]
    fn check_game_end_detects_fifty_move_rule() {
        let mut config = hvh_config();
        config.initial_fen = Some("4k3/8/8/8/8/8/8/4KR2 w - - 99 1".to_string());
        let mut ctrl = controller(config);
        ctrl.apply_move("f1f2").unwrap();
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::FiftyMoveRule
                }
            }
        );
    }

    #[test]
    fn check_game_end_detects_threefold_repetition() {
        let mut ctrl = controller(hvh_config());
        for uci in ["g1f3", "g8f6", "f3g1", "f6g8"] {
            ctrl.apply_move(uci).unwrap();
        }
        assert_eq!(ctrl.status, GameStatus::Playing);
        assert_eq!(ctrl.moves.len(), 4);

        for uci in ["g1f3", "g8f6", "f3g1", "f6g8"] {
            ctrl.apply_move(uci).unwrap();
        }
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::ThreefoldRepetition
                }
            }
        );

        ctrl.take_back_move(None).unwrap();
        assert_eq!(ctrl.status, GameStatus::Playing);
        assert_eq!(ctrl.moves.len(), 7);
        let start_key = GameController::position_key(&parse_fen_to_position(START_FEN).unwrap());
        assert_eq!(ctrl.position_history[&start_key], 2);
    }

    #[test]
    fn threefold_across_initial_moves_and_takeback() {
        let mut config = hvh_config();
        config.initial_moves = vec![
            "g1f3".to_string(),
            "g8f6".to_string(),
            "f3g1".to_string(),
            "f6g8".to_string(),
        ];
        let mut ctrl = controller(config);
        assert_eq!(ctrl.status, GameStatus::Playing);

        for uci in ["g1f3", "g8f6", "f3g1", "f6g8"] {
            ctrl.apply_move(uci).unwrap();
        }
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::ThreefoldRepetition
                }
            }
        );

        ctrl.take_back_move(None).unwrap();
        assert_eq!(ctrl.status, GameStatus::Playing);
        ctrl.apply_move("f6g8").unwrap();
        assert_eq!(
            ctrl.status,
            GameStatus::Finished {
                result: GameResult::Draw {
                    reason: DrawReason::ThreefoldRepetition
                }
            }
        );
    }

    #[test]
    fn take_back_move_fails_without_moves() {
        let mut ctrl = controller(hvh_config());
        assert!(matches!(
            ctrl.take_back_move(None),
            Err(GameError::NoMovesFound)
        ));
    }

    #[test]
    fn take_back_move_rejects_ply_beyond_history() {
        let mut ctrl = controller(hvh_config());
        ctrl.apply_move("e2e4").unwrap();
        ctrl.apply_move("e7e5").unwrap();
        assert!(matches!(
            ctrl.take_back_move(Some(2)),
            Err(GameError::NoMovesFound)
        ));
        assert!(matches!(
            ctrl.take_back_move(Some(9)),
            Err(GameError::NoMovesFound)
        ));
        assert_eq!(ctrl.moves.len(), 2);
    }

    #[test]
    fn take_back_move_truncates_to_ply() {
        let mut ctrl = controller(hvh_config());
        ctrl.apply_move("e2e4").unwrap();
        ctrl.apply_move("e7e5").unwrap();
        ctrl.engine_thinking = true;
        ctrl.take_back_move(Some(1)).unwrap();
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.get_state().turn, "black");
        assert_eq!(ctrl.get_state().current_fen, AFTER_E4_FEN);
        assert_eq!(ctrl.status, GameStatus::Playing);
        assert!(!ctrl.engine_thinking);
    }

    #[test]
    fn take_back_move_human_vs_human_pops_one() {
        let mut ctrl = controller(hvh_config());
        ctrl.apply_move("e2e4").unwrap();
        ctrl.apply_move("e7e5").unwrap();
        ctrl.take_back_move(None).unwrap();
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
    }

    #[test]
    fn take_back_move_vs_engine_pops_two_on_human_turn() {
        let config = GameConfig {
            white: human("White"),
            black: engine("Stockfish"),
            ..hvh_config()
        };
        let mut ctrl = controller(config);
        ctrl.apply_move("e2e4").unwrap();
        ctrl.apply_move("e7e5").unwrap();
        ctrl.take_back_move(None).unwrap();
        assert!(ctrl.moves.is_empty());
        assert_eq!(ctrl.get_state().current_fen, START_FEN);
    }

    #[test]
    fn take_back_move_vs_engine_pops_one_on_engine_turn() {
        let config = GameConfig {
            white: human("White"),
            black: engine("Stockfish"),
            ..hvh_config()
        };
        let mut ctrl = controller(config);
        ctrl.apply_move("e2e4").unwrap();
        ctrl.take_back_move(None).unwrap();
        assert!(ctrl.moves.is_empty());
    }

    #[test]
    fn take_back_move_vs_engine_pops_two_when_black_is_human() {
        let config = GameConfig {
            white: engine("Stockfish"),
            black: human("Human"),
            ..hvh_config()
        };
        let mut ctrl = controller(config);
        ctrl.apply_move("e2e4").unwrap();
        ctrl.apply_move("e7e5").unwrap();
        ctrl.apply_move("g1f3").unwrap();
        ctrl.take_back_move(None).unwrap();
        assert_eq!(ctrl.moves.len(), 1);
        assert_eq!(ctrl.moves[0].uci, "e2e4");
        assert_eq!(ctrl.get_state().turn, "black");
    }

    #[test]
    fn take_back_move_reopens_finished_game() {
        let mut ctrl = controller(hvh_config());
        play_fools_mate(&mut ctrl);
        assert_ne!(ctrl.status, GameStatus::Playing);

        ctrl.take_back_move(None).unwrap();
        assert_eq!(ctrl.status, GameStatus::Playing);
        assert_eq!(ctrl.moves.len(), 3);
        assert_eq!(ctrl.get_state().turn, "black");
    }

    #[test]
    fn take_back_move_restores_clock_from_last_recorded_move() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(600_000, 0));
        let mut ctrl = controller(config);
        let first = ctrl.apply_move("e2e4").unwrap();
        ctrl.apply_move("e7e5").unwrap();

        ctrl.take_back_move(Some(1)).unwrap();

        let clock = ctrl.clock.as_ref().unwrap();
        assert_eq!(clock.white_time, first.white_time);
        assert_eq!(clock.black_time, first.black_time);
    }

    #[test]
    fn take_back_move_restores_partial_clock() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        let mut ctrl = controller(config);

        advance_clock(&ctrl, 10);
        let first = ctrl.apply_move("e2e4").unwrap();
        advance_clock(&ctrl, 10);
        ctrl.apply_move("e7e5").unwrap();

        let recorded = first.white_time.expect("white clock should be recorded");
        assert_eq!(recorded, 590_000);

        ctrl.take_back_move(Some(1)).unwrap();

        let clock = ctrl.clock.as_ref().unwrap();
        assert_eq!(clock.white_time, first.white_time);
        assert_eq!(clock.black_time, None);
    }

    #[test]
    fn take_back_move_resets_clock_to_initial_when_history_empty() {
        let mut config = hvh_config();
        config.white_time_control = Some(tc(600_000, 0));
        config.black_time_control = Some(tc(600_000, 0));
        let mut ctrl = controller(config);
        ctrl.apply_move("e2e4").unwrap();
        ctrl.take_back_move(None).unwrap();

        assert!(ctrl.moves.is_empty());
        let clock = ctrl.clock.as_ref().unwrap();
        assert_eq!(clock.white_time, Some(600_000));
        assert_eq!(clock.black_time, Some(600_000));
    }

    #[test]
    fn generation_versions_every_move_and_take_back() {
        let mut ctrl = controller(hvh_config());
        assert_eq!(ctrl.generation, 0);

        ctrl.apply_move("e2e4").unwrap();
        assert_eq!(ctrl.generation, 1);
        ctrl.apply_move("e7e5").unwrap();
        assert_eq!(ctrl.generation, 2);

        ctrl.take_back_move(Some(0)).unwrap();
        assert_eq!(ctrl.generation, 3);
        assert_eq!(ctrl.get_state().current_fen, START_FEN);

        ctrl.apply_move("e2e4").unwrap();
        assert_eq!(ctrl.generation, 4);
        ctrl.take_back_move(None).unwrap();
        assert_eq!(ctrl.generation, 5);
    }

    #[test]
    fn premove_is_for_the_side_not_to_move_and_is_consumed_on_take_back() {
        let mut ctrl = controller(hvh_config());
        // White to move -> a premove is queued for Black.
        ctrl.set_premove("e7e5").unwrap();
        assert_eq!(ctrl.premove_uci(), Some("e7e5"));
        ctrl.cancel_premove();
        assert_eq!(ctrl.premove_uci(), None);

        ctrl.set_premove("e7e5").unwrap();
        ctrl.apply_move("e2e4").unwrap();
        // Direct controller apply_move does not play premoves; take-back clears.
        ctrl.take_back_move(None).unwrap();
        assert_eq!(ctrl.premove_uci(), None);
    }

    #[test]
    fn set_premove_rejects_malformed_uci_and_finished_game() {
        let mut ctrl = controller(hvh_config());
        assert!(matches!(
            ctrl.set_premove("zz99"),
            Err(GameError::ParseUciMove(_))
        ));
        play_fools_mate(&mut ctrl);
        assert!(matches!(
            ctrl.set_premove("a2a4"),
            Err(GameError::GameNotInProgress)
        ));
    }
}

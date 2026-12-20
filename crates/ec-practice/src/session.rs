//! Practice drill state machine.
//!
//! Ports the practice orchestration from `PracticePanel.tsx`, the practice
//! branch of `Board.tsx` (`createMakeMove`) and the tab-scoped atoms in
//! `src/state/atoms/practice.ts`.

use ec_domain::Tree;
use ec_puzzles::Grade;
use serde::{Deserialize, Serialize};

use crate::deck::{
    build_from_tree, sync_deck, update_card_performance, Color, PracticeData, PracticeError,
};
use crate::persistence::{parse_tree_session_practice, PracticeAutoDifficulty};
use crate::tree_utils::{find_fen, resolve_node};

/// Delay before the full-repertoire drill advances or auto-difficulty rates.
pub const AUTO_ADVANCE_DELAY_MS: u64 = 300;
/// Pause after an incorrect move before the board's `goToNext` runs.
pub const INCORRECT_PAUSE_MS: u64 = 500;
/// Lifetime of the deck-sync alert in `PracticePanel`.
pub const SYNC_MESSAGE_TIMEOUT_MS: u64 = 5000;

/// Drill phase (`PracticePhase`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PracticePhase {
    #[default]
    Idle,
    Waiting,
    Correct,
    Incorrect,
}

/// Per-tab practice state (`PracticeState` in `state/atoms/practice.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PracticeState {
    pub phase: PracticePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_fen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub played_move: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_taken: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position_index: Option<usize>,
}

impl PracticeState {
    pub fn idle() -> Self {
        Self::default()
    }

    /// `offPosition` in `PracticePanel`: true while waiting on a card but the
    /// board has navigated to another FEN.
    pub fn is_off_position(&self, current_fen: &str) -> bool {
        self.current_fen
            .as_deref()
            .is_some_and(|expected| expected != current_fen)
    }
}

/// Session mode: Anki-style due reviews or one pass over the full repertoire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionMode {
    #[default]
    Anki,
    Full,
}

/// Per-tab drill counters (`PracticeSessionStats`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PracticeSessionStats {
    pub mode: SessionMode,
    pub remaining_positions: Vec<usize>,
    pub correct: i64,
    pub incorrect: i64,
    pub streak: i64,
    pub best_streak: i64,
}

impl PracticeSessionStats {
    /// True once at least one answer (correct or incorrect) was recorded.
    pub fn answered(&self) -> bool {
        self.correct + self.incorrect > 0
    }

    /// Rounded accuracy percentage once answered; `None` before the first
    /// answer (the UI shows the current streak instead).
    pub fn accuracy_percent(&self) -> Option<i64> {
        let answered = self.correct + self.incorrect;
        if answered <= 0 {
            return None;
        }
        Some(((self.correct as f64 / answered as f64 * 100.0) + 0.5).floor() as i64)
    }
}

impl Default for PracticeSessionStats {
    fn default() -> Self {
        PracticeSessionStats {
            mode: SessionMode::Anki,
            remaining_positions: Vec::new(),
            correct: 0,
            incorrect: 0,
            streak: 0,
            best_streak: 0,
        }
    }
}

/// Board/notation flags toggled by starting, stopping and finishing practice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PracticeDisplay {
    pub invisible: bool,
    pub show_comments: bool,
    pub eval_open: bool,
}

impl Default for PracticeDisplay {
    fn default() -> Self {
        PracticeDisplay {
            invisible: false,
            show_comments: true,
            eval_open: true,
        }
    }
}

/// What happened when the board received a move during practice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveOutcome {
    /// The current FEN has no card in the deck; the move is ignored.
    Ignored,
    Correct {
        position_index: usize,
        time_taken: i64,
    },
    Incorrect {
        position_index: usize,
        time_taken: i64,
    },
}

/// Result of the delayed auto-advance effect after a correct answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoAdvanceOutcome {
    /// Not in the correct phase (or no position index / auto-difficulty off).
    Ignored,
    /// Anki mode with auto-difficulty off: wait for a manual quality rating.
    AwaitingRating,
    /// Full mode advanced to the next remaining position (or idle).
    AdvancedFull,
    /// Anki mode auto-rated the card with `grade` and moved on.
    Rated(Grade),
}

/// Result of syncing the deck with an edited tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncEvent {
    /// The deck was empty and has been populated from the tree.
    Built { count: usize },
    /// Existing positions were merged: `added` new, `removed` dropped.
    Synced { added: usize, removed: usize },
}

/// Practice drill session for one tab.
#[derive(Debug, Clone, PartialEq)]
pub struct PracticeSession {
    pub deck: PracticeData,
    pub state: PracticeState,
    pub stats: PracticeSessionStats,
    /// Start-of-card timestamp in Unix milliseconds (`practiceCardStartTimeAtom`).
    pub card_start_time: i64,
    /// Tree branch followed during the drill (`practicePath` in the tree store).
    pub practice_path: Option<Vec<usize>>,
    pub display: PracticeDisplay,
}

impl PracticeSession {
    /// Fresh idle session over an existing deck (does not modify the deck).
    pub fn new(deck: PracticeData) -> Self {
        PracticeSession {
            deck,
            state: PracticeState::idle(),
            stats: PracticeSessionStats::default(),
            card_start_time: 0,
            practice_path: None,
            display: PracticeDisplay::default(),
        }
    }

    /// Restores a tab after reload: the deck and the tree session's
    /// `practicePath` persist, while the phase/session counters are in-memory
    /// only and start idle/zero.
    pub fn restore(deck: PracticeData, tree_session_json: Option<&str>) -> Self {
        let practice_path = tree_session_json
            .and_then(parse_tree_session_practice)
            .and_then(|session| session.practice_path);
        PracticeSession {
            deck,
            state: PracticeState::idle(),
            stats: PracticeSessionStats::default(),
            card_start_time: 0,
            practice_path,
            display: PracticeDisplay::default(),
        }
    }

    /// Restores from persisted localStorage/sessionStorage JSON strings.
    pub fn from_storage(deck_json: Option<&str>, tree_session_json: Option<&str>) -> Self {
        let deck = PracticeData::load_from_storage(deck_json);
        Self::restore(deck, tree_session_json)
    }

    fn enter_idle(&mut self) {
        self.state = PracticeState::idle();
        self.practice_path = None;
        self.display = PracticeDisplay::default();
    }

    fn select_practice(
        &mut self,
        tree: &mut Tree,
        now_ms: i64,
        mode: SessionMode,
        remaining_positions: &[usize],
    ) -> Option<usize> {
        // newPractice returns immediately for an empty deck without touching
        // state/path/display.
        if self.deck.positions.is_empty() {
            return None;
        }
        let selection = match mode {
            SessionMode::Full => remaining_positions.first().and_then(|&index| {
                self.deck
                    .positions
                    .get(index)
                    .map(|p| (index, p.fen.clone()))
            }),
            SessionMode::Anki => self
                .deck
                .positions
                .iter()
                .enumerate()
                .find(|(_, position)| position.card.due <= now_ms)
                .map(|(index, position)| (index, position.fen.clone())),
        };
        match selection {
            None => {
                self.enter_idle();
                None
            }
            Some((index, fen)) => {
                let path = find_fen(tree, &fen);
                let (node_index, _) = resolve_node(tree, &path);
                tree.select(node_index);
                self.practice_path = Some(path);
                self.display = PracticeDisplay {
                    invisible: true,
                    show_comments: false,
                    eval_open: false,
                };
                self.card_start_time = now_ms;
                self.state = PracticeState {
                    phase: PracticePhase::Waiting,
                    current_fen: Some(fen),
                    answer: None,
                    played_move: None,
                    time_taken: None,
                    position_index: None,
                };
                Some(index)
            }
        }
    }

    /// Stops practice and restores the idle UI/session defaults while keeping
    /// the deck and `card_start_time`.
    pub fn reset_to_idle(&mut self) {
        self.enter_idle();
        self.stats = PracticeSessionStats::default();
    }

    /// Starts an Anki-style due review or a full-repertoire pass (`full` walks
    /// every deck position in deck order via `remainingPositions`).
    pub fn start_practice(
        &mut self,
        mode: SessionMode,
        tree: &mut Tree,
        now_ms: i64,
    ) -> Option<usize> {
        let remaining_positions = match mode {
            SessionMode::Full => (0..self.deck.positions.len()).collect::<Vec<_>>(),
            SessionMode::Anki => Vec::new(),
        };
        self.stats = PracticeSessionStats {
            mode,
            remaining_positions: remaining_positions.clone(),
            correct: 0,
            incorrect: 0,
            streak: 0,
            best_streak: 0,
        };
        self.select_practice(tree, now_ms, mode, &remaining_positions)
    }

    /// Selects the next card using the current mode/session stats
    /// (`newPractice` without overrides).
    pub fn new_practice(&mut self, tree: &mut Tree, now_ms: i64) -> Option<usize> {
        let mode = self.stats.mode;
        let remaining = self.stats.remaining_positions.clone();
        self.select_practice(tree, now_ms, mode, &remaining)
    }

    /// Skips the current card. In full mode the remaining list advances; in
    /// Anki mode a new due card is selected from the current deck.
    pub fn skip_card(&mut self, tree: &mut Tree, now_ms: i64) -> Option<usize> {
        if self.stats.mode == SessionMode::Full && !self.stats.remaining_positions.is_empty() {
            let remaining = self.stats.remaining_positions[1..].to_vec();
            self.stats.remaining_positions = remaining.clone();
            self.select_practice(tree, now_ms, SessionMode::Full, &remaining)
        } else {
            let mode = self.stats.mode;
            let remaining = self.stats.remaining_positions.clone();
            self.select_practice(tree, now_ms, mode, &remaining)
        }
    }

    /// Increments correct/streak/best-streak counters (`recordAnswer`).
    pub fn record_answer(&mut self) {
        self.stats.correct += 1;
        self.stats.streak += 1;
        self.stats.best_streak = self.stats.best_streak.max(self.stats.streak);
    }

    /// Handles a player move while practicing, matching `createMakeMove` in
    /// `Board.tsx`.
    ///
    /// The deck is looked up by `current_fen`; a missing card ignores the move.
    /// A wrong move reschedules the card with `Again` in Anki mode, sets the
    /// incorrect phase and increments the incorrect counter while resetting
    /// the streak (the wrong move is not added to the tree). A correct move is
    /// played into the tree and sets the correct phase without changing stats
    /// or the card until a quality grade/auto-advance is recorded.
    pub fn record_move(
        &mut self,
        tree: &mut Tree,
        current_fen: &str,
        played_san: &str,
        now_ms: i64,
    ) -> MoveOutcome {
        let Some(index) = self
            .deck
            .positions
            .iter()
            .position(|position| position.fen == current_fen)
        else {
            return MoveOutcome::Ignored;
        };
        let card = self.deck.positions[index].clone();
        let time_taken = now_ms - self.card_start_time;
        if played_san != card.answer {
            if self.stats.mode != SessionMode::Full {
                let _ = update_card_performance(&mut self.deck, index, Grade::Again, now_ms);
            }
            self.state = PracticeState {
                phase: PracticePhase::Incorrect,
                current_fen: Some(card.fen),
                answer: Some(card.answer),
                played_move: Some(played_san.to_string()),
                time_taken: Some(time_taken),
                position_index: Some(index),
            };
            self.stats.incorrect += 1;
            self.stats.streak = 0;
            MoveOutcome::Incorrect {
                position_index: index,
                time_taken,
            }
        } else {
            let _ = tree.play(played_san);
            self.state = PracticeState {
                phase: PracticePhase::Correct,
                current_fen: Some(card.fen),
                answer: Some(card.answer),
                played_move: None,
                time_taken: Some(time_taken),
                position_index: Some(index),
            };
            MoveOutcome::Correct {
                position_index: index,
                time_taken,
            }
        }
    }

    /// Applies a manual quality grade (1..4) to the current correct card,
    /// records the answer and selects the next due card (`handleQualityRating`).
    /// Returns `Ok(false)` when not in the correct phase or without an index.
    pub fn qualify_current(
        &mut self,
        grade: Grade,
        tree: &mut Tree,
        now_ms: i64,
    ) -> Result<bool, PracticeError> {
        if self.state.phase != PracticePhase::Correct {
            return Ok(false);
        }
        let Some(index) = self.state.position_index else {
            return Ok(false);
        };
        update_card_performance(&mut self.deck, index, grade, now_ms)?;
        self.record_answer();
        self.new_practice(tree, now_ms);
        Ok(true)
    }

    /// Runs the delayed auto-advance effect after a correct answer
    /// (`PracticePanel` effect): in full mode always advances the remaining
    /// list and counters; in Anki mode auto-rates only when auto-difficulty is
    /// enabled.
    pub fn auto_advance_correct(
        &mut self,
        tree: &mut Tree,
        auto_difficulty: PracticeAutoDifficulty,
        now_ms: i64,
    ) -> Result<AutoAdvanceOutcome, PracticeError> {
        if self.state.phase != PracticePhase::Correct {
            return Ok(AutoAdvanceOutcome::Ignored);
        }
        if self.stats.mode == SessionMode::Full {
            let remaining = if self.stats.remaining_positions.is_empty() {
                Vec::new()
            } else {
                self.stats.remaining_positions[1..].to_vec()
            };
            self.stats.remaining_positions = remaining.clone();
            self.stats.correct += 1;
            self.stats.streak += 1;
            self.stats.best_streak = self.stats.best_streak.max(self.stats.streak);
            self.select_practice(tree, now_ms, SessionMode::Full, &remaining);
            return Ok(AutoAdvanceOutcome::AdvancedFull);
        }
        let Some(grade) = auto_difficulty.grade() else {
            return Ok(AutoAdvanceOutcome::AwaitingRating);
        };
        let Some(index) = self.state.position_index else {
            return Ok(AutoAdvanceOutcome::Ignored);
        };
        update_card_performance(&mut self.deck, index, grade, now_ms)?;
        self.record_answer();
        self.new_practice(tree, now_ms);
        Ok(AutoAdvanceOutcome::Rated(grade))
    }

    /// Resets the deck from the tree (clearing review logs and card schedules),
    /// both reset to idle/visible and the session counters.
    pub fn reset_deck(&mut self, tree: &Tree, color: Color, start: &[usize], now_ms: i64) {
        self.deck = PracticeData {
            positions: build_from_tree(tree, color, start, now_ms),
            logs: Vec::new(),
        };
        self.state = PracticeState::idle();
        self.practice_path = None;
        self.display = PracticeDisplay::default();
        self.stats = PracticeSessionStats::default();
    }

    /// Mirrors the deck-sync effect in `PracticePanel`: an empty deck is built
    /// from the tree (clearing logs when non-empty); a non-empty deck is
    /// merged with the tree, preserving cards and returning a notification
    /// only when positions were added or removed.
    pub fn sync_with_tree(
        &mut self,
        tree: &Tree,
        color: Color,
        start: &[usize],
        now_ms: i64,
    ) -> Option<SyncEvent> {
        if self.deck.positions.is_empty() {
            let built = build_from_tree(tree, color, start, now_ms);
            if built.is_empty() {
                return None;
            }
            let count = built.len();
            self.deck.positions = built;
            self.deck.logs.clear();
            return Some(SyncEvent::Built { count });
        }
        let result = sync_deck(&self.deck.positions, tree, color, start, now_ms);
        if result.added > 0 || result.removed > 0 {
            self.deck.positions = result.positions;
            Some(SyncEvent::Synced {
                added: result.added,
                removed: result.removed,
            })
        } else {
            None
        }
    }
}

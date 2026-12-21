//! UI-free practice and repertoire training logic for En Croissant.
//!
//! Ports the practice/repertoire domain logic from the shipping React app:
//! building practice decks from repertoire trees (`src/components/files/opening.ts`),
//! selecting due cards, FSRS grading via `ec_puzzles::fsrs`, the drill state
//! machine from `PracticePanel.tsx`/`Board.tsx`, tab storage formats, board
//! hint-shape rules, repertoire coverage/gaps and build-tab move helpers.

pub mod deck;
pub mod hints;
pub mod moves;
pub mod persistence;
pub mod repertoire;
pub mod session;
pub mod tree_utils;

pub use deck::{
    build_deck, build_from_tree, format_review_interval, get_card_for_review,
    get_card_for_review_random, get_next_review_times, get_stats, sync_deck,
    update_card_performance, Color, DeckStats, NextReviewTimes, Position, PracticeData,
    PracticeError, PracticeLog, SyncResult,
};
pub use hints::{
    awaiting_move, is_practice_locked, node_shapes, session_node_shapes, variation_arrows_shapes,
    variation_arrows_wanted, BoardShape,
};
pub use moves::{
    build_position_moves, build_responses, format_move_notation, gap_label, get_coverage_color,
    split_relevant_rare, ChildNodeInfo, Opening, PositionMove, ResponseRow,
};
pub use persistence::DeckStorageRead;
pub use persistence::{
    deck_storage_key, parse_deck_storage_key, parse_tree_session_practice, PracticeAutoDifficulty,
    TreeSessionPractice, COVERAGE_MIN_GAMES_DEFAULT, COVERAGE_MIN_GAMES_STORAGE_KEY,
    DECK_STORAGE_KEY_PREFIX, PRACTICE_AUTO_DIFFICULTY_DEFAULT,
    PRACTICE_AUTO_DIFFICULTY_STORAGE_KEY, TREE_SESSION_VERSION,
};
pub use repertoire::{
    compute_tree_coverage, find_biggest_gap, find_next_gap, is_before_start, tree_stats,
    CoverageError, CoverageMaps, RepertoireNode, RepertoireTreeSource, TreeStats,
};
pub use session::{
    AutoAdvanceOutcome, MoveOutcome, PracticeDisplay, PracticePhase, PracticeSession,
    PracticeSessionStats, PracticeState, SessionMode, SyncEvent, AUTO_ADVANCE_DELAY_MS,
    INCORRECT_PAUSE_MS, SYNC_MESSAGE_TIMEOUT_MS,
};
pub use tree_utils::{
    find_fen, half_moves_at, is_prefix, next_position, node_at_path, node_path, path_key,
    resolve_node, root_half_moves, tree_iterator, NextPositionResult, SoundCue, TreeEntry,
    TreeIter,
};

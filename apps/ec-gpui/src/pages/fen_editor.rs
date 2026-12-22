//! Small FEN placement editor helpers used by the database position filter,
//! the Scoutfish Sub-FEN rule and the Setup editor (React
//! `SubFenEditor`/`Chessground` free editing), plus shared opening-name
//! autocomplete and FEN validation helpers.

use crate::Workspace;
use crate::board;
use crate::i18n::text as t;
use crate::theme;
use ec_db::opening::OutOpening;
use gpui::{
    Anchor, AnyElement, AppContext, Bounds, BoxShadow, Context, Pixels, Task, anchored, deferred,
    div, point, prelude::*, px,
};
use shakmaty::fen::{Fen, ParseFenError};
use shakmaty::{CastlingMode, Chess, PositionErrorKinds};
use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

pub(crate) const MAX_OPENING_RESULTS: usize = 10;
pub(crate) const OPENING_SEARCH_DEBOUNCE_MS: u64 = 160;

/// Debounced opening-name suggestions shared by the Info FEN field and the
/// Setup FEN field.
#[derive(Default)]
pub(crate) struct FenSearchState {
    pub(crate) open: bool,
    pub(crate) query: String,
    pub(crate) results: Vec<OutOpening>,
    pub(crate) selected: Option<usize>,
    pub(crate) loading: bool,
    pub(crate) generation: u64,
    task: Option<Task<()>>,
    anchor_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
}

impl FenSearchState {
    pub(crate) fn anchor_store(&self) -> Rc<Cell<Option<Bounds<Pixels>>>> {
        self.anchor_bounds.clone()
    }

    pub(crate) fn anchor_bounds(&self) -> Option<Bounds<Pixels>> {
        self.anchor_bounds.get()
    }

    pub(crate) fn reset(&mut self) {
        self.open = false;
        self.query.clear();
        self.results.clear();
        self.selected = None;
        self.loading = false;
        self.task = None;
    }

    pub(crate) fn close(&mut self) {
        self.open = false;
        self.selected = None;
        self.task = None;
    }

    /// Starts a debounced opening-name search. Returns the generation token
    /// (also stored in `generation`) used to drop stale results.
    pub(crate) fn schedule(
        &mut self,
        query: String,
        cx: &mut Context<Workspace>,
        apply: impl Fn(&mut Workspace, u64, String, Vec<OutOpening>, &mut Context<Workspace>) + 'static,
    ) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        self.query = query.clone();
        self.results.clear();
        self.selected = None;
        self.task = None;
        let empty = query.trim().is_empty();
        self.open = !empty;
        self.loading = !empty;
        if !empty {
            let executor = cx.background_executor().clone();
            self.task = Some(cx.spawn(async move |this, cx| {
                executor
                    .timer(Duration::from_millis(OPENING_SEARCH_DEBOUNCE_MS))
                    .await;
                let search_query = query.clone();
                let results = cx
                    .background_spawn(async move { search_openings(&search_query) })
                    .await;
                let _ = this.update(cx, |view, cx| {
                    apply(view, generation, query, results, cx);
                });
            }));
        }
        generation
    }

    pub(crate) fn apply_results(
        &mut self,
        generation: u64,
        query: &str,
        results: Vec<OutOpening>,
    ) -> bool {
        if generation != self.generation || self.query != query {
            return false;
        }
        self.loading = false;
        self.results = results;
        self.results.truncate(MAX_OPENING_RESULTS);
        self.selected = None;
        self.open = !self.query.trim().is_empty();
        true
    }

    pub(crate) fn navigate(&mut self, delta: i8) {
        if self.results.is_empty() {
            return;
        }
        let len = self.results.len() as i32;
        let next = match self.selected {
            None if delta < 0 => len - 1,
            None => 0,
            Some(index) => (index as i32 + i32::from(delta)).rem_euclid(len),
        };
        self.selected = Some(next as usize);
        self.open = true;
    }

    pub(crate) fn selected_result(&self) -> Option<&OutOpening> {
        if !self.open {
            return None;
        }
        self.selected.and_then(|index| self.results.get(index))
    }
}

/// Runs the opening-name fuzzy search used by React's `FenSearch`, limited to
/// the ten best matches shown in the UI.
pub(crate) fn search_openings(query: &str) -> Vec<OutOpening> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut results = ec_db::opening::search_opening_name(trimmed).unwrap_or_default();
    results.truncate(MAX_OPENING_RESULTS);
    results
}

/// Floating autocomplete popover shared by the Info and Setup FEN fields.
/// It is anchored under the field, painted above panel content, scrolls its
/// own results, and closes on Escape (field callback) or a click outside.
pub(crate) fn fen_autocomplete_popover(
    prefix: &'static str,
    state: &FenSearchState,
    cx: &mut Context<Workspace>,
    on_pick: impl Fn(&mut Workspace, usize, &mut Context<Workspace>) + Clone + 'static,
    on_close: impl Fn(&mut Workspace, &mut Context<Workspace>) + Clone + 'static,
) -> Option<AnyElement> {
    if !state.open {
        return None;
    }
    let bounds = state.anchor_bounds()?;
    let results = state.results.clone();
    let selected = state.selected;
    let loading = state.loading;
    let popover_debug = format!("{prefix}-fen-options");
    let mut list = div()
        .id(format!("{prefix}-fen-popover"))
        .debug_selector(move || popover_debug.clone())
        .role(gpui::Role::Menu)
        .occlude()
        .flex()
        .flex_col()
        .gap(px(2.))
        .p(px(4.))
        .w(px(f32::from(bounds.size.width).max(260.)))
        .max_h(px(240.))
        .overflow_y_scroll()
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(theme::border())
        .bg(theme::overlay())
        .shadow(vec![
            BoxShadow::new(px(0.), px(8.), gpui::hsla(0., 0., 0., 0.35))
                .blur_radius(px(18.))
                .spread_radius(px(1.)),
        ])
        .on_mouse_down_out(cx.listener(move |view, _, _, cx| on_close(view, cx)));
    if results.is_empty() {
        if !loading {
            list = list.child(
                div()
                    .flex_none()
                    .px(px(6.))
                    .py(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t("No matching openings")),
            );
        }
    } else {
        for (index, opening) in results.into_iter().enumerate() {
            let is_selected = selected == Some(index);
            let name = opening.name.clone();
            let fen = opening.fen.clone();
            let option_debug = format!("{prefix}-fen-option-{index}");
            let pick = on_pick.clone();
            list = list.child(
                div()
                    .id((prefix, index))
                    .debug_selector(move || option_debug.clone())
                    .role(gpui::Role::MenuItem)
                    .aria_label(name.clone())
                    .aria_selected(is_selected)
                    .tab_index(0)
                    .focus(|s| s.bg(theme::surface_hover()))
                    .flex_none()
                    .flex()
                    .flex_col()
                    .gap(px(1.))
                    .min_w_0()
                    .px(px(6.))
                    .py(px(4.))
                    .rounded(px(theme::RADIUS_XS))
                    .cursor_pointer()
                    .when(is_selected, |d| d.bg(theme::primary_light()))
                    .hover(|s| s.bg(theme::surface_hover()))
                    .child(
                        div()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(name),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .child(fen),
                    )
                    .on_click(cx.listener(move |view, _, _, cx| {
                        pick(view, index, cx);
                    })),
            );
        }
    }
    Some(
        deferred(
            anchored()
                .attach(bounds, Anchor::BottomLeft)
                .offset(point(px(0.), px(4.)))
                .snap_to_window_with_margin(px(8.))
                .child(list),
        )
        .with_priority(100)
        .into_any_element(),
    )
}

fn error_key(key: &'static str) -> String {
    crate::i18n::tr(crate::i18n::current_locale(), key).to_string()
}

fn fen_parse_error(error: ParseFenError) -> String {
    let key = match error {
        ParseFenError::InvalidBoard => "Errors.InvalidBoard",
        ParseFenError::InvalidTurn => "Errors.InvalidTurn",
        ParseFenError::InvalidCastling => "Errors.InvalidCastlingRights",
        ParseFenError::InvalidEpSquare => "Errors.InvalidEpSquare",
        ParseFenError::InvalidHalfmoveClock => "Errors.InvalidHaldmoves",
        ParseFenError::InvalidFullmoves => "Errors.InvalidFullmoves",
        ParseFenError::InvalidFen
        | ParseFenError::InvalidPocket
        | ParseFenError::InvalidRemainingChecks => "Errors.InvalidFen",
    };
    error_key(key)
}

fn position_error(kinds: PositionErrorKinds) -> String {
    if kinds.contains(PositionErrorKinds::EMPTY_BOARD) {
        return error_key("Errors.EmptyBoard");
    }
    let mut messages = Vec::new();
    if kinds.intersects(PositionErrorKinds::MISSING_KING | PositionErrorKinds::TOO_MANY_KINGS) {
        messages.push(error_key("Errors.InvalidKings"));
    }
    if kinds.contains(PositionErrorKinds::OPPOSITE_CHECK) {
        messages.push(error_key("Errors.OppositeCheck"));
    }
    if kinds.contains(PositionErrorKinds::PAWNS_ON_BACKRANK) {
        messages.push(error_key("Errors.PawnsOnBackrank"));
    }
    if kinds.contains(PositionErrorKinds::INVALID_CASTLING_RIGHTS) {
        messages.push(error_key("Errors.InvalidCastlingRights"));
    }
    if kinds.contains(PositionErrorKinds::INVALID_EP_SQUARE) {
        messages.push(error_key("Errors.InvalidEpSquare"));
    }
    if kinds.contains(PositionErrorKinds::IMPOSSIBLE_CHECK) {
        messages.push(crate::i18n::text("Impossible check").to_string());
    }
    if kinds.contains(PositionErrorKinds::TOO_MUCH_MATERIAL) {
        messages.push(crate::i18n::text("Too much material").to_string());
    }
    if messages.is_empty() {
        error_key("Errors.Unknown")
    } else {
        messages.join(", ")
    }
}

/// Validates a FEN using the same strict rules as `Tree::from_fen`, returning
/// a user-facing explanation for the first problem (empty board, invalid
/// kings, opposite check, pawns on the back rank, castling/en-passant/move
/// fields, etc.).
pub(crate) fn validate_fen(fen: &str) -> Result<(), String> {
    let trimmed = fen.trim();
    if trimmed.is_empty() {
        return Err(error_key("Errors.EmptyBoard"));
    }
    let parsed = trimmed.parse::<Fen>().map_err(fen_parse_error)?;
    let castling_mode = CastlingMode::detect(parsed.as_setup());
    parsed
        .into_position::<Chess>(castling_mode)
        .map(|_| ())
        .map_err(|error| position_error(error.kinds()))
}

pub(crate) const EMPTY_PLACEMENT: &str = "8/8/8/8/8/8/8/8";
pub(crate) const START_FEN: &str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

/// True when `placement` is a syntactically valid 8x8 FEN placement (it does
/// not require kings, so partially built positions can be edited).
pub(crate) fn placement_is_valid(placement: &str) -> bool {
    let ranks: Vec<&str> = placement.split('/').collect();
    if ranks.len() != 8 {
        return false;
    }
    ranks.into_iter().all(|rank| {
        let mut width = 0usize;
        for ch in rank.chars() {
            match ch {
                '1'..='8' => width += ch.to_digit(10).unwrap_or(0) as usize,
                'p' | 'n' | 'b' | 'r' | 'q' | 'k' | 'P' | 'N' | 'B' | 'R' | 'Q' | 'K' => width += 1,
                _ => return false,
            }
        }
        width == 8
    })
}

/// Returns the placement field of `fen`, or the empty board when invalid.
pub(crate) fn placement_from_fen(fen: &str) -> String {
    let placement = fen.split_whitespace().next().unwrap_or(EMPTY_PLACEMENT);
    if placement_is_valid(placement) {
        placement.to_string()
    } else {
        EMPTY_PLACEMENT.to_string()
    }
}

pub(crate) fn board_from_fen(fen: &str) -> [Option<char>; 64] {
    let placement = placement_from_fen(fen);
    let cells: Vec<char> = board::position(&format!("{placement} w - - 0 1"));
    let mut result = [None; 64];
    for (index, cell) in cells.into_iter().take(64).enumerate() {
        result[index] = (cell != ' ').then_some(cell);
    }
    result
}

pub(crate) fn placement_from_board(board: &[Option<char>; 64]) -> String {
    let mut ranks = Vec::with_capacity(8);
    for rank in 0..8 {
        let mut out = String::new();
        let mut empty = 0u8;
        for file in 0..8 {
            let cell = board[rank * 8 + file];
            match cell {
                Some(piece) => {
                    if empty > 0 {
                        out.push(char::from(b'0' + empty));
                        empty = 0;
                    }
                    out.push(piece);
                }
                None => empty += 1,
            }
        }
        if empty > 0 {
            out.push(char::from(b'0' + empty));
        }
        ranks.push(out);
    }
    ranks.join("/")
}

pub(crate) fn fen_from_board(board: &[Option<char>; 64]) -> String {
    format!("{} w - - 0 1", placement_from_board(board))
}

/// Sets (`Some(piece)`) or clears (`None`) one square in a FEN placement. The
/// returned FEN keeps a standard `w - - 0 1` suffix.
pub(crate) fn set_square(fen: &str, square: usize, piece: Option<char>) -> String {
    if square >= 64 {
        return fen.to_string();
    }
    let mut board = board_from_fen(fen);
    board[square] = piece;
    fen_from_board(&board)
}

pub(crate) fn set_start() -> String {
    START_FEN.to_string()
}

pub(crate) fn clear_board() -> String {
    EMPTY_PLACEMENT.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn board_round_trips_fen_placements() {
        let start = placement_from_fen(START_FEN);
        let board = board_from_fen(&start);
        assert_eq!(board[0], Some('r'));
        assert_eq!(board[4], Some('k'));
        assert_eq!(board[56], Some('R'));
        assert_eq!(board[60], Some('K'));
        assert_eq!(board[63], Some('R'));
        assert_eq!(placement_from_board(&board), start);
        assert_eq!(board_from_fen("not a fen"), [None; 64]);
        assert_eq!(placement_from_fen(""), EMPTY_PLACEMENT);
        assert!(placement_is_valid("Q7/8/8/8/8/8/8/4K2k"));
        assert!(!placement_is_valid("Q7/8/8/8/8/8/8"));
        assert!(!placement_is_valid("Q8/8/8/8/8/8/8/8"));
    }

    #[test]
    fn editing_squares_updates_placement_and_validates() {
        let empty = clear_board();
        let with_white_king = set_square(&empty, 60, Some('K'));
        assert_eq!(placement_from_fen(&with_white_king), "8/8/8/8/8/8/8/4K3");
        let with_black = set_square(&with_white_king, 63, Some('k'));
        assert_eq!(placement_from_fen(&with_black), "8/8/8/8/8/8/8/4K2k");
        // Clearing a square restores compressible empty runs.
        let cleared = set_square(&with_black, 63, None);
        assert_eq!(placement_from_fen(&cleared), "8/8/8/8/8/8/8/4K3");
        assert_eq!(set_square(&empty, 99, Some('Q')), empty);
        assert_eq!(
            placement_from_fen(&set_start()),
            placement_from_fen(START_FEN)
        );
        assert_eq!(placement_from_fen(&clear_board()), EMPTY_PLACEMENT);
    }
}

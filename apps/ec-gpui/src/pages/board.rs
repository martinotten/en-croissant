//! Board page: board, player rows, panel tabs, inline move list and action strip.

use crate::board::{index, parse_square, piece_path, position, square};
use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::layout::PaneId;
use crate::report;
use crate::shapes;
use crate::theme::{self, PieceSet};
use crate::ui::{activate_with_key, button, icon, icon_button, panel, tooltip_owned};
use crate::{
    Back, BoardSetup, ClearShapes, DeleteMove, ExportImage, Flip, Forward, GoEnd, GoStart,
    PanelTab, Promote, Save, ShowReport, Workspace,
};
use ec_domain::{ScoreValue, Tree};
use gpui::{
    Animation, AnimationExt, AnyElement, Context, CursorStyle, Div, IntoElement, MouseButton,
    Render, ScrollDelta, SharedString, Stateful, Window, div, img, prelude::*, px, rgb,
};
use std::time::Duration;

/// Piece slide animation stored on the workspace for the current move.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PieceAnimation {
    pub id: u64,
    pub from: usize,
    pub to: usize,
    pub piece: char,
    pub revision: u64,
    pub node: usize,
    pub fen: String,
    pub duration_ms: u64,
}

/// React `PIECE_ANIMATION_MS` (`src/chessground/Chessground.tsx`).
pub(crate) fn piece_animation_ms(preference: &str) -> u64 {
    match preference {
        "none" => 0,
        "fast" => 120,
        "slow" => 400,
        _ => 200,
    }
}

/// Format one move according to the notation preference (`symbols`, `letters`
/// or `lan`). `before_fen` is the position before the move.
pub(crate) fn format_move_text(before_fen: &str, san: &str, notation: &str) -> String {
    match notation {
        "symbols" => add_piece_symbol(san),
        "lan" => ec_domain::make_lan(before_fen, san),
        _ => san.to_string(),
    }
}

/// Chessground's `snapToValidMove`: arrows snap to the nearest square that is
/// aligned with the origin (same rank/file/diagonal) or a knight move away.
pub(crate) fn snap_arrow_target(from: usize, to: usize) -> usize {
    if from == to {
        return to;
    }
    let coords = |idx: usize| ((idx % 8) as i32, (7 - idx / 8) as i32);
    let (fx, fy) = coords(from);
    let (tx, ty) = coords(to);
    let mut best = to;
    let mut best_distance = i32::MAX;
    for candidate in 0..64usize {
        if candidate == from {
            continue;
        }
        let (cx, cy) = coords(candidate);
        let dx = (cx - fx).abs();
        let dy = (cy - fy).abs();
        let aligned = dx == 0 || dy == 0 || dx == dy || (dx, dy) == (1, 2) || (dx, dy) == (2, 1);
        if !aligned {
            continue;
        }
        let distance = (cx - tx) * (cx - tx) + (cy - ty) * (cy - ty);
        if distance < best_distance {
            best_distance = distance;
            best = candidate;
        }
    }
    best
}

/// Variation arrow pairs for the current node's alternative continuations
/// (React `variationArrowsShapes`), skipping duplicates of existing arrows.
pub(crate) fn variation_arrow_pairs(
    tree: &Tree,
    existing: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let nodes = tree.nodes();
    let current = tree.current();
    let parent_fen = &nodes[current].fen;
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for &child in &nodes[current].children {
        let Some((from, to)) = ec_domain::move_endpoints(parent_fen, &nodes[child].san) else {
            continue;
        };
        let (Some(from), Some(to)) = (parse_square(&from), parse_square(&to)) else {
            continue;
        };
        if existing.contains(&(from, to)) || pairs.contains(&(from, to)) {
            continue;
        }
        pairs.push((from, to));
    }
    pairs
}

/// Chessground coordinate colours for each board image
/// (`src/chessground/Chessground.tsx` `BOARD_COORDINATE_COLORS`).
///
/// Returns `(on_dark_square, on_light_square)` as `(0xRRGGBB, alpha)`:
/// chessground's `--board-coord-color-white` is painted on dark squares and
/// `--board-coord-color-black` on light squares. Unknown images use the
/// contrasting translucent fallback colours.
pub(crate) fn board_coordinate_colors(board_image: &str) -> ((u32, f32), (u32, f32)) {
    let key = board_image
        .rsplit_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(board_image);
    let (white, black) = match key {
        "blue" => (0xdee3e6, 0x788a94),
        "blue2" => (0x97b2c7, 0x546f82),
        "blue3" => (0xd9e0e6, 0x315991),
        "blue4" => (0xe9e9d1, 0x4e7293),
        "blue-marble" => (0xeae6dd, 0x7c7f87),
        "canvas2" => (0xd7daeb, 0x547388),
        "wood" => (0xd8a45b, 0x9b4d0f),
        "wood2" => (0xa38b5d, 0x6c5017),
        "wood3" => (0xd0ceca, 0x755839),
        "wood4" => (0xcaaf7d, 0x7b5330),
        "maple" => (0xe8ceab, 0xbc7944),
        "maple2" => (0xe2c89f, 0x996633),
        "leather" => (0xd1d1c9, 0xc28e16),
        "green" => (0xffffdd, 0x6d8753),
        "brown" => (0xf0d9b5, 0x946f51),
        "pink-pyramid" => (0xe8e9b7, 0xed7272),
        "marble" => (0x93ab91, 0x4f644e),
        "green-plastic" => (0xf2f9bb, 0x59935d),
        "grey" => (0xb8b8b8, 0x7d7d7d),
        "metal" => (0xc9c9c9, 0x727272),
        "olive" => (0xb8b19f, 0x6d6655),
        "newspaper" => (0xffffff, 0x8d8d8d),
        "purple" => (0x9f90b0, 0x7d4a8d),
        "purple-diag" => (0xe5daf0, 0x957ab0),
        "ic" => (0xececec, 0xc1c18e),
        "horsey" => (0xf0d9b5, 0x946f51),
        "gray" => (0xe9ecef, 0x868e96),
        _ => return ((0xffffff, 0.8), (0x484848, 0.8)),
    };
    ((white, 1.0), (black, 1.0))
}

/// Which coordinate labels are drawn on a screen cell for the preference
/// (`no`, `edge` or `all`).
pub(crate) fn coordinate_labels(show: &str, rank: usize, file: usize) -> (bool, bool) {
    match show {
        "all" => (true, true),
        "edge" => (rank == 7, file == 0),
        _ => (false, false),
    }
}

/// Adds the coordinate labels to one board square using the shared
/// preference/board-image palette (React `Chessground.tsx` coordinates).
pub(crate) fn add_board_coordinates<T: gpui::ParentElement + Sized>(
    mut tile: T,
    show_coordinates: &str,
    board_image: &str,
    rank: usize,
    file: usize,
    name: &str,
) -> T {
    if show_coordinates == "no" {
        return tile;
    }
    let light_square = (rank + file).is_multiple_of(2);
    let (on_dark, on_light) = board_coordinate_colors(board_image);
    let (coord_hex, coord_alpha) = if light_square { on_light } else { on_dark };
    let coord_color = rgb(coord_hex).opacity(coord_alpha);
    let (show_file, show_rank) = coordinate_labels(show_coordinates, rank, file);
    let file_char = name.chars().next().unwrap_or('a').to_string();
    let rank_char = name.chars().nth(1).unwrap_or('1').to_string();
    if show_file {
        let debug = format!("coord-file-{name}");
        tile = tile.child(
            div()
                .debug_selector(move || debug.clone())
                .absolute()
                .bottom(px(1.))
                .right(px(3.))
                .text_size(px(theme::scaled_font(10.)))
                .font_weight(theme::WEIGHT_SEMIBOLD)
                .text_color(coord_color)
                .child(file_char),
        );
    }
    if show_rank {
        let debug = format!("coord-rank-{name}");
        tile = tile.child(
            div()
                .debug_selector(move || debug.clone())
                .absolute()
                .top(px(1.))
                .left(px(3.))
                .text_size(px(theme::scaled_font(10.)))
                .font_weight(theme::WEIGHT_SEMIBOLD)
                .text_color(coord_color)
                .child(rank_char),
        );
    }
    tile
}

/// Zero-impact marker for tests that assert check highlighting.
pub(crate) fn check_marker(name: &str) -> Div {
    let debug = format!("check-{name}");
    div()
        .debug_selector(move || debug.clone())
        .absolute()
        .top(px(0.))
        .left(px(0.))
        .size(px(1.))
}

/// Destination marker shared by the analysis, Play and Puzzles boards.
pub(crate) fn destination_marker(piece: char, side_px: f32, name: &str) -> Div {
    let mark = if piece != ' ' {
        div()
            .absolute()
            .inset_0()
            .border(px(4.))
            .border_color(theme::dim_black())
    } else {
        div()
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .size(px(side_px * 0.28))
                    .rounded_full()
                    .bg(theme::dim_black()),
            )
    };
    mark.debug_selector(move || format!("dest-{name}"))
}

/// Square tint precedence shared by all boards: selection, last move, check.
pub(crate) fn square_highlight_color(
    base: u32,
    selected: bool,
    last_move: bool,
    check: bool,
) -> u32 {
    if selected {
        theme::mix(base, theme::BLUE_5, theme::SELECTED_ALPHA)
    } else if last_move {
        theme::mix(base, theme::BLUE_5, theme::LAST_MOVE_ALPHA)
    } else if check {
        theme::mix(base, 0xE03131, 0.5)
    } else {
        base
    }
}

/// King square to highlight when check highlighting is enabled (React
/// `Board.tsx`: `check: prefs.moveHighlight && pos?.isCheck()`).
pub(crate) fn checked_king_square(fen: &str, move_highlight: bool) -> Option<usize> {
    if !move_highlight {
        return None;
    }
    let parsed: shakmaty::fen::Fen = fen.parse().ok()?;
    let setup = parsed.as_setup().clone();
    let castling_mode = shakmaty::CastlingMode::detect(&setup);
    use shakmaty::Position;
    let position: shakmaty::Chess = match setup.position(castling_mode) {
        Ok(position) => position,
        Err(error) => error.ignore_too_much_material().ok()?,
    };
    if !position.is_check() {
        return None;
    }
    let square = position.board().king_of(position.turn())?;
    let raw = square.to_u32() as usize;
    let file = raw % 8;
    let rank = raw / 8;
    Some((7 - rank) * 8 + file)
}

/// Legal destinations for a board position, honouring forced en passant.
pub(crate) fn legal_moves_for_board(fen: &str, forced_en_passant: bool) -> Vec<String> {
    let moves = Tree::from_fen(fen)
        .map(|tree| tree.legal_moves())
        .unwrap_or_default();
    if forced_en_passant {
        ec_domain::force_en_passant_moves(fen, &moves)
    } else {
        moves
    }
}

/// Parses a UCI coordinate string (`e2e4`, `e7e8q`) into board indices.
pub(crate) fn uci_squares(uci: &str) -> Option<(usize, usize)> {
    if uci.len() < 4 {
        return None;
    }
    Some((parse_square(&uci[0..2])?, parse_square(&uci[2..4])?))
}

/// Piece and endpoints for a move animation from the position before the
/// move and the played UCI coordinate.
pub(crate) fn move_animation_parts(before_fen: &str, uci: &str) -> Option<(usize, usize, char)> {
    let (from, to) = uci_squares(uci)?;
    let piece = position(before_fen).get(from).copied().unwrap_or(' ');
    (piece != ' ').then_some((from, to, piece))
}

/// Shared piece slide overlay (React `Chessground.tsx` piece animation).
#[allow(clippy::too_many_arguments)]
pub(crate) fn piece_animation_overlay(
    id: u64,
    from: usize,
    to: usize,
    piece: char,
    flipped: bool,
    side: gpui::Pixels,
    side_px: f32,
    piece_set: PieceSet,
    duration_ms: u64,
) -> impl IntoElement {
    let from_screen = index(from, flipped);
    let to_screen = index(to, flipped);
    let (fx, fy) = (
        (from_screen % 8) as f32 * side_px,
        (from_screen / 8) as f32 * side_px,
    );
    let (tx, ty) = (
        (to_screen % 8) as f32 * side_px,
        (to_screen / 8) as f32 * side_px,
    );
    let duration = Duration::from_millis(duration_ms);
    div()
        .debug_selector(|| "piece-animation".into())
        .absolute()
        .size(side)
        .child(img(piece_path(piece_set, piece)).size_full())
        .with_animation(
            ("piece-anim", id),
            Animation::new(duration).with_easing(gpui::ease_out_quint()),
            move |element, progress| {
                element
                    .left(px(fx + (tx - fx) * progress))
                    .top(px(fy + (ty - fy) * progress))
            },
        )
}

/// Modifier-to-annotation-colour mapping (React chessground brushes).
pub(crate) fn annotation_shape_color(modifiers: &gpui::Modifiers) -> char {
    if modifiers.shift {
        'R'
    } else if modifiers.alt {
        'B'
    } else if modifiers.control || modifiers.platform {
        'Y'
    } else {
        'G'
    }
}

/// Adds or removes an arrow in a Play/Puzzles shape list using the same
/// color-keyed toggle semantics as `ec_domain::Tree::toggle_shape`.
pub(crate) fn toggle_shape_in_list(
    list: &mut Vec<shapes::Shape>,
    color: char,
    from: usize,
    to: usize,
) {
    let color_value = match color {
        'G' => theme::shape_green(),
        'R' => theme::shape_red(),
        'Y' => theme::shape_yellow(),
        'B' => theme::shape_blue(),
        _ => return,
    };
    if let Some(index) = list
        .iter()
        .position(|shape| shape.from == from && shape.to == to && shape.color == color_value)
    {
        list.remove(index);
    } else {
        list.push(shapes::Shape {
            from,
            to,
            color: color_value,
        });
    }
}

/// Move animation stored by the Play and Puzzles boards (the analysis board
/// keeps its revision/node-aware [`PieceAnimation`]).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct MoveAnimation {
    pub id: u64,
    pub from: usize,
    pub to: usize,
    pub piece: char,
    pub fen: String,
    pub duration_ms: u64,
}

impl Workspace {
    pub(crate) fn board(&self, width: f32, cx: &mut Context<Self>) -> impl IntoElement {
        let tree = self.tree(cx);
        let nodes = tree.nodes();
        let current = tree.current();
        let shapes = shapes::read(&nodes[current].comments);
        let doc = self.documents[self.game].read(cx);
        let flipped = doc.flipped;
        let eval_open = doc.eval_open;
        let doc_revision = doc.revision;
        let fen = tree.fen();
        let pieces = position(&fen);
        let legal = legal_moves_for_board(&fen, self.preferences.forced_en_passant);
        let check_square = checked_king_square(&fen, self.preferences.move_highlight);
        let (light, dark) = self.theme.colors();
        let side = px(width / 8.);
        let side_px = f32::from(side);
        let selected = self.selected;
        let last_move = if self.preferences.move_highlight {
            last_move_squares(tree)
        } else {
            None
        };
        let show_dests = self.preferences.show_dests;
        let piece_set = self.piece_set();
        let move_method = self.preferences.move_method.clone();
        let show_coordinates = self.preferences.show_coordinates.clone();
        let board_image = crate::board_images::background_path(&self.preferences.board_image);
        let engine_arrows = if eval_open && self.preferences.show_arrows {
            self.analysis_arrows()
        } else {
            Vec::new()
        };
        let mut occupied: Vec<(usize, usize)> = shapes.iter().map(|s| (s.from, s.to)).collect();
        for arrow in &engine_arrows {
            if let (Some(from), Some(to)) = (parse_square(&arrow.orig), parse_square(&arrow.dest)) {
                occupied.push((from, to));
            }
        }
        let variation_arrows = if self.preferences.show_variation_arrows
            && self.panel_tab != PanelTab::Practice
            && nodes[current].children.len() > 1
        {
            variation_arrow_pairs(tree, &occupied)
        } else {
            Vec::new()
        };
        let mut board = div()
            .id("board-surface")
            .debug_selector(|| "board-surface".into())
            .relative()
            .flex()
            .flex_col()
            .size(px(width))
            .flex_none()
            .on_scroll(cx.listener(|view, event: &gpui::ScrollEvent, _, cx| {
                if !view.preferences.board_scroll {
                    return;
                }
                let down = match event.delta {
                    ScrollDelta::Pixels(delta) => f32::from(delta.y) > 0.0,
                    ScrollDelta::Lines(delta) => delta.y > 0.0,
                };
                view.navigate(
                    |tree| {
                        if down {
                            tree.forward();
                        } else {
                            tree.back();
                        }
                    },
                    cx,
                );
            }));
        if let Some(path) = board_image {
            board = board.child(img(path).absolute().inset_0().size_full());
        }
        if crate::perf::enabled() {
            board = board.child(crate::perf::board_bounds_probe());
        }
        for rank in 0..8 {
            let mut row = div().flex().h(side);
            for file in 0..8 {
                let i = index(rank * 8 + file, flipped);
                let name = square(i);
                let piece = pieces[i];
                let base = if (rank + file) % 2 == 0 { light } else { dark };
                let is_selected = selected == Some(i);
                let is_last = last_move.is_some_and(|(from, to)| from == i || to == i);
                let is_check = check_square == Some(i);
                let target = show_dests
                    && selected.is_some_and(|from| {
                        legal.iter().any(|m| m.starts_with(&(square(from) + &name)))
                    });
                let has_shape = shapes.iter().any(|s| s.from == i && s.to == i);
                let color =
                    if let Some(mark) = shapes.iter().rev().find(|s| s.from == i && s.to == i) {
                        mark.color
                    } else {
                        square_highlight_color(base, is_selected, is_last, is_check)
                    };
                let highlighted = has_shape || is_selected || is_last || is_check;
                let drag = Dragged {
                    from: i,
                    piece,
                    side,
                    generation: self.generation,
                    piece_set,
                };
                let mut tile = div()
                    .id(("square", i))
                    .debug_selector(|| name.clone())
                    .relative()
                    .size(side)
                    .when(board_image.is_none() || highlighted, |tile| {
                        tile.bg(if board_image.is_some() {
                            rgb(color).opacity(0.55)
                        } else {
                            rgb(color)
                        })
                    })
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |view, event: &gpui::MouseDownEvent, window, cx| {
                            view.focus.focus(window, cx);
                            let color = annotation_shape_color(&event.modifiers);
                            view.drawing = Some((i, color));
                        }),
                    )
                    .on_mouse_up(
                        MouseButton::Right,
                        cx.listener(move |view, _, _, cx| {
                            if let Some((from, color)) = view.drawing.take() {
                                let dest = if view.preferences.snap_arrows {
                                    snap_arrow_target(from, i)
                                } else {
                                    i
                                };
                                view.change(
                                    |tree| tree.toggle_shape(color, &square(from), &square(dest)),
                                    cx,
                                );
                            }
                        }),
                    );
                tile = add_board_coordinates(
                    tile,
                    &show_coordinates,
                    &self.preferences.board_image,
                    rank,
                    file,
                    &name,
                );
                if target {
                    tile = tile.child(destination_marker(piece, side_px, &name));
                }
                if is_check {
                    tile = tile.child(check_marker(&name));
                }
                if piece != ' ' {
                    tile = tile.child(img(piece_path(piece_set, piece)).size_full());
                }
                let drag_allowed =
                    move_method != "select" && legal.iter().any(|m| m.starts_with(&name));
                tile = tile
                    .when(drag_allowed, |tile| {
                        tile.on_drag(drag, |drag, _, _, cx| cx.new(|_| *drag))
                    })
                    .on_drop(cx.listener(move |view, drag: &Dragged, window, cx| {
                        view.focus.focus(window, cx);
                        if drag.generation == view.generation {
                            view.selected = Some(drag.from);
                            view.click(i, false, cx);
                        }
                    }))
                    .on_click(
                        cx.listener(move |view, event: &gpui::ClickEvent, window, cx| {
                            view.focus.focus(window, cx);
                            if view.preferences.erase_drawables_on_click {
                                view.erase_shapes_on_click(cx);
                            }
                            if view.preferences.move_method != "drag" {
                                let modifiers = event.modifiers();
                                view.click(i, modifiers.control || modifiers.platform, cx);
                            }
                        }),
                    );
                row = row.child(tile);
            }
            board = board.child(row);
        }
        if !engine_arrows.is_empty() {
            board = board.child(crate::pages::eval_arrows::draw(engine_arrows, flipped));
        }
        if !variation_arrows.is_empty() {
            board = board.child(crate::pages::eval_arrows::draw_variation(
                variation_arrows,
                flipped,
            ));
        }
        board = board.child(shapes::arrows(shapes, flipped));
        if let Some(anim) = self.piece_anim.as_ref()
            && anim.revision == doc_revision
            && anim.node == current
            && anim.fen == fen
            && anim.duration_ms > 0
        {
            board = board.child(piece_animation_overlay(
                anim.id,
                anim.from,
                anim.to,
                anim.piece,
                flipped,
                side,
                side_px,
                piece_set,
                anim.duration_ms,
            ));
        }
        board
    }

    fn erase_shapes_on_click(&mut self, cx: &mut Context<Self>) {
        if self.documents[self.game].read(cx).is_play() {
            return;
        }
        self.documents[self.game].update(cx, |doc, _| {
            let _ = doc.edit(|tree| {
                tree.clear_shapes();
                Ok(())
            });
        });
        cx.notify();
    }
}

#[derive(Clone, Copy)]
struct Dragged {
    from: usize,
    piece: char,
    side: gpui::Pixels,
    generation: u64,
    piece_set: PieceSet,
}

impl Render for Dragged {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        img(piece_path(self.piece_set, self.piece)).size(self.side)
    }
}

fn tree_tag<'a>(tree: &'a Tree, name: &str) -> Option<&'a str> {
    tree.tags()
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

pub(crate) fn player_parts(tree: &Tree, color: &str) -> (Option<String>, Option<String>) {
    let name = tree_tag(tree, color)
        .map(str::trim)
        .filter(|v| !v.is_empty() && *v != "?")
        .map(str::to_owned);
    let elo = tree_tag(tree, &format!("{color}Elo"))
        .map(str::trim)
        .map(|v| v.trim_start_matches('+'))
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    (name, elo)
}

#[cfg(test)]
pub(crate) fn player_label(tree: &Tree, color: &str) -> Option<String> {
    let (name, elo) = player_parts(tree, color);
    match (name, elo) {
        (Some(name), Some(elo)) => Some(format!("{name} ({elo})")),
        (Some(name), None) => Some(name),
        (None, Some(elo)) => Some(format!("({elo})")),
        (None, None) => None,
    }
}

pub(crate) fn player_row(name: Option<String>, elo: Option<String>) -> Div {
    let mut row = div()
        .h(px(30.))
        .w_full()
        .flex()
        .items_center()
        .gap(px(6.))
        .px(px(4.));
    if let Some(name) = name {
        row = row.child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_MD)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::text())
                .truncate()
                .child(name),
        );
    }
    if let Some(elo) = elo {
        row = row.child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(format!("({elo})")),
        );
    }
    row
}

/// Material display in a player bar (React `ShowMaterial.tsx`).
pub(crate) fn material_row(fen: &str, color: &str, mode: &str, piece_set: PieceSet) -> Option<Div> {
    if mode == "none" {
        return None;
    }
    let diff = ec_domain::get_material_diff(fen)?;
    let white = color == "white";
    let all = mode == "all";
    let display = ec_domain::material_display(&diff, white, all);
    let upper = if all { !white } else { white };
    let mut pieces = div().flex().items_center().gap(px(0.));
    for (role, count) in [
        ('p', display.pawns),
        ('n', display.knights),
        ('b', display.bishops),
        ('r', display.rooks),
        ('q', display.queens),
    ] {
        let piece = if upper {
            role.to_ascii_uppercase()
        } else {
            role
        };
        for _ in 0..count {
            pieces = pieces.child(img(piece_path(piece_set, piece)).size(px(16.)).ml(px(-3.)));
        }
    }
    let debug = format!("material-{color}");
    let mut row = div()
        .debug_selector(move || debug.clone())
        .flex()
        .items_center()
        .gap(px(4.))
        .flex_none()
        .child(pieces);
    if let Some(diff) = display.diff_label {
        row = row.child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .line_height(px(theme::scaled_font(16.)))
                .text_color(theme::text())
                .child(format!("+{}", diff.abs())),
        );
    }
    Some(row)
}

/// Player bar with the optional material display on the right.
pub(crate) fn player_row_with_material(
    name: Option<String>,
    elo: Option<String>,
    material: Option<Div>,
) -> Div {
    let mut left = div().flex().items_center().gap(px(6.)).min_w_0();
    if let Some(name) = name {
        left = left.child(
            div()
                .text_size(px(theme::scaled_font(theme::FONT_MD)))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::text())
                .truncate()
                .child(name),
        );
    }
    if let Some(elo) = elo {
        left = left.child(
            div()
                .flex_none()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(format!("({elo})")),
        );
    }
    let mut row = div()
        .h(px(30.))
        .w_full()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(6.))
        .px(px(4.))
        .child(left);
    if let Some(material) = material {
        row = row.child(material);
    }
    row
}

/// Heights of the white and the black part of the evaluation bar. `white_percent`
/// is White's winning chance from 0 to 100.
fn eval_bar_heights(board_size: f32, white_percent: f32) -> (gpui::Pixels, gpui::Pixels) {
    let white = board_size * white_percent / 100.0;
    (px(white), px(board_size - white))
}

fn san_destination(san: &str) -> Option<usize> {
    let cleaned = san.trim_end_matches(['+', '#', '!', '?']);
    let base = cleaned.split('=').next().unwrap_or(cleaned);
    let chars: Vec<char> = base.chars().collect();
    if chars.len() < 2 {
        return None;
    }
    let file = chars[chars.len() - 2];
    let rank = chars[chars.len() - 1];
    if ('a'..='h').contains(&file) && ('1'..='8').contains(&rank) {
        Some((b'8' - rank as u8) as usize * 8 + (file as u8 - b'a') as usize)
    } else {
        None
    }
}

/// Squares of the move leading to the current node, for the last-move
/// highlight. Derived from the move tree without changing ec-domain.
pub(crate) fn last_move_squares(tree: &Tree) -> Option<(usize, usize)> {
    let nodes = tree.nodes();
    let current = tree.current();
    if current == 0 {
        return None;
    }
    let parent = nodes
        .iter()
        .position(|node| node.children.contains(&current))?;
    let san = nodes[current].san.as_str();
    let white_moved = nodes[current].fen.split_whitespace().nth(1) == Some("b");
    if san.starts_with("O-O") {
        let rank_offset = if white_moved { 56 } else { 0 };
        let to = if san.starts_with("O-O-O") {
            2 + rank_offset
        } else {
            6 + rank_offset
        };
        return Some((4 + rank_offset, to));
    }
    let to = san_destination(san)?;
    let before = position(&nodes[parent].fen);
    let after = position(&nodes[current].fen);
    let moved_side = after[to];
    let first_file = san
        .chars()
        .next()
        .filter(|c| ('a'..='h').contains(c))
        .map(|c| c as u8 - b'a');
    let mut candidates = Vec::new();
    for idx in 0..64 {
        if before[idx] != after[idx] && after[idx] == ' ' && before[idx] != ' ' {
            candidates.push(idx);
        }
    }
    let same_kind = |idx: usize| {
        let from = before[idx];
        if from.eq_ignore_ascii_case(&moved_side) {
            return true;
        }
        // Pawn moves and promotions can end on a different piece letter.
        first_file.is_some() && from.is_ascii_alphabetic() && (from == 'P' || from == 'p')
    };
    let from = candidates
        .iter()
        .copied()
        .find(|&idx| first_file.is_none_or(|f| (idx % 8) as u8 == f) && same_kind(idx))
        .or_else(|| {
            candidates
                .iter()
                .copied()
                .find(|&idx| first_file.is_none_or(|f| (idx % 8) as u8 == f))
        })
        .or_else(|| candidates.first().copied())?;
    Some((from, to))
}

fn annotation_glyph_button(
    glyph: &'static str,
    index: usize,
    active: bool,
    cx: &mut Context<Workspace>,
) -> Stateful<Div> {
    let info = ec_domain::annotation_info(glyph);
    let nag = info.map(|info| info.nag).unwrap_or(0);
    let name = info.map(|info| info.name).unwrap_or(glyph);
    let color = if ec_domain::is_basic_annotation(glyph) {
        theme::annotation_color(nag).unwrap_or(theme::primary())
    } else {
        theme::primary()
    };
    let button = div()
        .id(SharedString::from(format!("annotate-glyph-{index}")))
        .debug_selector(move || format!("annotate-glyph-{index}"))
        .role(gpui::Role::Button)
        .aria_label(t(name))
        .aria_selected(active)
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .justify_center()
        .min_w(px(34.))
        .h(px(30.))
        .px(px(6.))
        .rounded(px(theme::RADIUS_SM))
        .border_1()
        .border_color(if active { color } else { theme::border() })
        .bg(if active { color } else { theme::surface() })
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .font_weight(theme::WEIGHT_SEMIBOLD)
        .text_color(if active {
            theme::text_bright()
        } else {
            theme::text()
        })
        .cursor_pointer()
        .when(!active, |d| d.hover(|s| s.bg(theme::surface_hover())))
        .tooltip(tooltip_owned(t(name).to_string()))
        .child(glyph)
        .symbol_fallback()
        .on_click(cx.listener(move |view, _, _, cx| {
            view.change(
                |tree| {
                    tree.annotate(nag);
                },
                cx,
            );
        }));
    activate_with_key(button, cx, move |view, _, cx| {
        view.change(
            |tree| {
                tree.annotate(nag);
            },
            cx,
        );
    })
}

pub(crate) fn add_piece_symbol(san: &str) -> String {
    let mut chars = san.chars();
    let symbol = match chars.next() {
        Some('K') => '♔',
        Some('Q') => '♕',
        Some('R') => '♖',
        Some('B') => '♗',
        Some('N') => '♘',
        _ => return san.to_owned(),
    };
    format!("{symbol}{}", chars.as_str())
}

/// Spoken name of a move-quality NAG, as in `src/presentation/annotation.ts`.
fn quality_name(nag: u8) -> Option<&'static str> {
    Some(match nag {
        1 => "Good",
        2 => "Mistake",
        3 => "Brilliant",
        4 => "Blunder",
        5 => "Interesting",
        6 => "Dubious",
        _ => return None,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct MoveToken {
    pub(crate) id: Option<usize>,
    pub(crate) text: String,
    pub(crate) aria: String,
    /// First move-quality NAG (`!`, `?`, ...), which colours the move.
    pub(crate) quality: Option<u8>,
}

#[cfg(test)]
pub(crate) fn inline_moves(tree: &Tree) -> Vec<MoveToken> {
    inline_moves_with(tree, false)
}

pub(crate) fn inline_moves_with(tree: &Tree, symbols: bool) -> Vec<MoveToken> {
    let mut tokens = Vec::new();
    if !tree.nodes()[0].children.is_empty() {
        emit_move_sequence(tree, 0, 0, false, symbols, &mut tokens);
    }
    tokens
}

fn emit_move_sequence(
    tree: &Tree,
    parent: usize,
    child_index: usize,
    follows_white: bool,
    symbols: bool,
    tokens: &mut Vec<MoveToken>,
) {
    let nodes = tree.nodes();
    let Some(&id) = nodes[parent].children.get(child_index) else {
        return;
    };
    let node = &nodes[id];
    let mut fields = node.fen.split_whitespace();
    let white_moved = fields.nth(1) == Some("b");
    let fullmove = node
        .fen
        .split_whitespace()
        .last()
        .and_then(|n| n.parse::<u32>().ok())
        .unwrap_or(1);
    let number = if white_moved {
        fullmove
    } else {
        fullmove.saturating_sub(1)
    };
    let san = if symbols {
        add_piece_symbol(&node.san)
    } else {
        node.san.clone()
    };
    let mut text = if white_moved {
        format!("{number}. {san}")
    } else if follows_white {
        san.clone()
    } else {
        format!("{number}… {san}")
    };
    let mut aria = if white_moved {
        format!("{number}. {san}")
    } else {
        format!("{number}… {san}")
    };
    // Move-quality glyphs attach to the move (`e4??`), others follow it
    // (`e4 ±`); NAGs without a glyph keep their PGN form.
    let mut nags = node.nags.clone();
    nags.sort_by_key(|nag| !ec_domain::is_move_quality_nag(*nag));
    for nag in &nags {
        let marker = match ec_domain::nag_glyph(*nag) {
            Some(glyph) if ec_domain::is_move_quality_nag(*nag) => glyph.to_string(),
            Some(glyph) => format!(" {glyph}"),
            None => format!(" ${nag}"),
        };
        text.push_str(&marker);
        // Screen readers announce the judgement, not the punctuation.
        match quality_name(*nag) {
            Some(name) => aria.push_str(&format!(", {}", t(name))),
            None => aria.push_str(&marker),
        }
    }
    let quality = nags
        .iter()
        .copied()
        .find(|nag| ec_domain::is_move_quality_nag(*nag));
    if node
        .comments
        .iter()
        .chain(&node.starting_comments)
        .any(|comment| !ec_domain::comment_text(comment).is_empty())
    {
        text.push_str("  •");
        aria.push_str("  •");
    }
    tokens.push(MoveToken {
        id: Some(id),
        text,
        aria,
        quality,
    });
    if child_index == 0 {
        for alt in 1..nodes[parent].children.len() {
            tokens.push(MoveToken {
                id: None,
                text: "(".into(),
                aria: String::new(),
                quality: None,
            });
            emit_move_sequence(tree, parent, alt, false, symbols, tokens);
            tokens.push(MoveToken {
                id: None,
                text: ")".into(),
                aria: String::new(),
                quality: None,
            });
        }
    }
    if !nodes[id].children.is_empty() {
        emit_move_sequence(tree, id, 0, white_moved, symbols, tokens);
    }
}

impl Workspace {
    /// Vertical icon action strip matching React's `BoardControls`:
    /// camera (snapshot), target (report), eraser, edit, save, flip.
    pub(crate) fn board_toolbar(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let mut bar = div()
            .id("board-actions")
            .debug_selector(|| "board-actions".into())
            .flex()
            .flex_col()
            .items_center()
            .gap(px(4.))
            .px(px(6.))
            .py(px(8.))
            .flex_none()
            .overflow_y_scroll();

        macro_rules! action {
            ($id:literal, $icon:literal, $label:literal, $action:ident, $method:ident, $debug:literal) => {
                bar = bar.child(
                    icon_button($id, $icon, $label, false, 28.)
                        .debug_selector(move || $debug.into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.$method(&$action, window, cx);
                        })),
                );
            };
        }
        let export_open = self.analysis_panel.export_menu_open;
        bar = bar.child(
            icon_button("image", "camera", "Take Snapshot", export_open, 28.)
                .debug_selector(|| "action-image".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.analysis_panel.export_menu_open = !view.analysis_panel.export_menu_open;
                    cx.notify();
                })),
        );
        if export_open {
            let svg = icon_button("export-svg", "file-export", "Export SVG", false, 28.)
                .debug_selector(|| "action-export-svg".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.analysis_panel.export_menu_open = false;
                    view.image(&ExportImage, window, cx);
                }));
            let png = icon_button("export-png", "photo", "Export PNG", false, 28.)
                .debug_selector(|| "action-export-png".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.export_png_dialog(window, cx);
                }));
            bar = bar.child(
                div()
                    .id("board-export-menu")
                    .debug_selector(|| "board-export-menu".into())
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .p(px(4.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .child(svg)
                    .child(png),
            );
        }
        action!(
            "report",
            "target",
            "Report",
            ShowReport,
            show_report,
            "action-report"
        );
        if !self.preferences.erase_drawables_on_click {
            action!(
                "clear-shapes",
                "eraser",
                "Clear Drawings",
                ClearShapes,
                clear_shapes,
                "action-clear-shapes"
            );
        }
        action!(
            "setup",
            "edit",
            "Edit Position",
            BoardSetup,
            board_setup,
            "action-setup"
        );
        action!("save", "device-floppy", "Save", Save, save, "action-save");
        action!("flip", "switch-vertical", "Flip", Flip, flip, "action-flip");
        bar = bar.child(
            icon_button("play-from-here", "swords", "Play from here", false, 28.)
                .debug_selector(|| "action-play-from-here".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.open_play_tab(cx);
                })),
        );
        bar
    }

    pub(crate) fn analysis_panel(&self, cx: &mut Context<Self>) -> Div {
        let loaded_engines =
            self.documents[self.game].read(cx).engine.is_some() || !self.engines.is_empty();
        let mut rail = div()
            .id("analysis-subtabs")
            .debug_selector(|| "analysis-subtabs".into())
            .flex()
            .flex_col()
            .flex_none()
            .w(px(theme::scaled_font(128.)))
            .h_full()
            .pt(px(8.))
            .border_l_1()
            .border_color(theme::border());
        for (tab, label, debug) in [
            (
                crate::review::AnalysisTab::Engines,
                "Engines",
                "analysis-tab-engines",
            ),
            (
                crate::review::AnalysisTab::Report,
                "Report",
                "analysis-tab-report",
            ),
            (
                crate::review::AnalysisTab::Logs,
                "Logs",
                "analysis-tab-logs",
            ),
        ] {
            let active = self.analysis_tab == tab;
            let disabled = tab == crate::review::AnalysisTab::Logs && !loaded_engines;
            let item = div()
                .id(debug)
                .debug_selector(move || debug.into())
                .role(gpui::Role::Tab)
                .aria_label(t(label))
                .aria_selected(active)
                .tab_index(if disabled { -1 } else { 0 })
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .relative()
                .flex()
                .items_center()
                .justify_center()
                .flex_none()
                .h(px(36.))
                .w_full()
                .min_w_0()
                .overflow_hidden()
                .px(px(8.))
                .cursor(if disabled {
                    CursorStyle::Arrow
                } else {
                    CursorStyle::PointingHand
                })
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(if disabled {
                    theme::dimmed().opacity(0.5)
                } else if active {
                    theme::text_bright()
                } else {
                    theme::text()
                })
                .when(!disabled, |d| d.hover(|s| s.bg(theme::surface_hover())))
                .when(active, |d| {
                    d.child(
                        div()
                            .absolute()
                            .left(px(0.))
                            .top(px(2.))
                            .w(px(2.))
                            .h(px(32.))
                            .bg(theme::primary()),
                    )
                })
                .child(div().min_w_0().truncate().child(t(label)))
                .tooltip(tooltip_owned(t(label).to_string()));
            rail = rail.child(if disabled {
                item
            } else {
                activate_with_key(item, cx, move |view, _, cx| {
                    view.set_analysis_tab(tab, cx);
                })
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.set_analysis_tab(tab, cx);
                }))
            });
        }
        let content = match self.analysis_tab {
            crate::review::AnalysisTab::Report => div()
                .id("analysis-content")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .p(px(theme::SPACE_SM))
                .child(self.report_panel(cx)),
            crate::review::AnalysisTab::Logs => div()
                .id("analysis-content")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_hidden()
                .p(px(theme::SPACE_SM))
                .child(self.logs_panel(cx)),
            crate::review::AnalysisTab::Engines => div()
                .id("analysis-content")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_hidden()
                .child(self.analysis_engines_panel(cx)),
        };
        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .child(content)
            .child(rail)
    }

    pub(crate) fn annotate_panel(&self, cx: &mut Context<Self>) -> Div {
        let tree = self.tree(cx);
        let nags = tree.nodes()[tree.current()].nags.clone();
        let show_more = self.analysis_panel.show_more_annotations;
        let mut controls = div()
            .flex()
            .flex_wrap()
            .gap(px(8.))
            .text_size(px(theme::scaled_font(theme::FONT_SM)));
        controls = controls
            .child(
                button("Promote").on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.promote(&Promote, window, cx);
                })),
            )
            .child(
                button("Delete line").on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.delete_move(&DeleteMove, window, cx);
                })),
            )
            .child(
                button("Clear marks")
                    .on_click(cx.listener(|view, _, _, cx| view.change(Tree::clear_shapes, cx))),
            );
        let mut basic = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(4.))
            .w_full()
            .min_w_0();
        for (offset, glyph) in ec_domain::BASIC_ANNOTATIONS.iter().enumerate() {
            let nag = ec_domain::annotation_info(glyph)
                .map(|info| info.nag)
                .unwrap_or(0);
            basic = basic.child(annotation_glyph_button(
                glyph,
                offset,
                nags.contains(&nag),
                cx,
            ));
        }
        let more_button = div()
            .id("annotate-toggle-more")
            .debug_selector(|| "annotate-toggle-more".into())
            .role(gpui::Role::Button)
            .aria_label(t("More"))
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_center()
            .size(px(26.))
            .rounded(px(theme::RADIUS_SM))
            .cursor_pointer()
            .hover(|s| s.bg(theme::surface_hover()))
            .tooltip(tooltip_owned(if show_more {
                t("Hide more glyphs").to_string()
            } else {
                t("More glyphs").to_string()
            }))
            .child(icon(
                "chevron-down",
                16.,
                if show_more {
                    theme::primary_light_text()
                } else {
                    theme::dimmed()
                },
            ))
            .on_click(cx.listener(|view, _, _, cx| view.analysis_toggle_more_annotations(cx)));
        let more_button = activate_with_key(more_button, cx, |view, _, cx| {
            view.analysis_toggle_more_annotations(cx)
        });
        let divider = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .w_full()
            .child(div().flex_1().h(px(1.)).bg(theme::border()))
            .child(more_button)
            .child(div().flex_1().h(px(1.)).bg(theme::border()));
        let mut glyphs = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .min_w_0()
            .w_full()
            .child(basic)
            .child(divider);
        if show_more {
            let mut advantage = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(4.))
                .w_full()
                .min_w_0();
            for (offset, glyph) in ec_domain::ADVANTAGE_ANNOTATIONS.iter().enumerate() {
                let nag = ec_domain::annotation_info(glyph)
                    .map(|info| info.nag)
                    .unwrap_or(0);
                advantage = advantage.child(annotation_glyph_button(
                    glyph,
                    6 + offset,
                    nags.contains(&nag),
                    cx,
                ));
            }
            let mut extra = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(4.))
                .w_full()
                .min_w_0();
            for (offset, glyph) in ec_domain::EXTRA_ANNOTATIONS.iter().enumerate() {
                let nag = ec_domain::annotation_info(glyph)
                    .map(|info| info.nag)
                    .unwrap_or(0);
                extra = extra.child(annotation_glyph_button(
                    glyph,
                    14 + offset,
                    nags.contains(&nag),
                    cx,
                ));
            }
            glyphs = glyphs.child(advantage).child(extra);
        }
        div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(controls)
            .child(glyphs)
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t("Comment")),
            )
            .child(self.editor.clone())
    }

    pub(crate) fn top_panel(&self, compact: bool, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let mut tab_specs = Vec::new();
        if compact {
            tab_specs.push((PanelTab::Moves, "Moves", "file-text", "panel-tab-moves"));
        }
        if self.practice_is_repertoire_active(cx) {
            tab_specs.push((
                PanelTab::Practice,
                "Practice",
                "target",
                "panel-tab-practice",
            ));
        }
        tab_specs.extend([
            (
                PanelTab::Analysis,
                "Analysis",
                "zoom-check",
                "panel-tab-analysis",
            ),
            (
                PanelTab::Database,
                "Database",
                "database",
                "panel-tab-database",
            ),
            (
                PanelTab::Annotate,
                "Annotate",
                "notes",
                "panel-tab-annotate",
            ),
            (PanelTab::Info, "Info", "info-circle", "panel-tab-info"),
        ]);
        let active_panel = if !compact && self.panel_tab == PanelTab::Moves {
            PanelTab::Info
        } else {
            self.panel_tab
        };
        let mut tabs = div()
            .id("top-panel-tabs")
            .flex()
            .flex_wrap()
            .items_center()
            .flex_none()
            .min_w_0()
            .w_full()
            .border_b_1()
            .border_color(theme::border())
            .text_size(px(theme::scaled_font(theme::FONT_SM)));
        for (tab, label, icon_name, debug) in tab_specs {
            let active = active_panel == tab;
            tabs = tabs.child(
                div()
                    .id(debug)
                    .debug_selector(move || debug.into())
                    .role(gpui::Role::Tab)
                    .aria_label(t(label))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .flex_auto()
                    .min_w(px(theme::scaled_font(56.)))
                    .items_center()
                    .justify_center()
                    .gap(px(5.))
                    .h(px(40.))
                    .px(px(theme::SPACE_SM))
                    .cursor_pointer()
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::text()
                    })
                    .border_b_2()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border().opacity(0.0)
                    })
                    .hover(|d| d.bg(theme::surface_hover()))
                    .child(icon(
                        icon_name,
                        16.,
                        if active {
                            theme::text_bright()
                        } else {
                            theme::dimmed()
                        },
                    ))
                    .child(div().whitespace_nowrap().child(t(label)))
                    .tooltip(tooltip_owned(t(label).to_string()))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.panel_tab = tab;
                        if tab == PanelTab::Practice {
                            view.practice_ensure_for_active(cx);
                        }
                        if tab == PanelTab::Analysis {
                            view.sync_tablebase(cx);
                        }
                        view.sync_database_panel(cx);
                        view.mark_session_dirty(cx);
                        cx.notify();
                    })),
            );
        }
        let body: gpui::AnyElement = match active_panel {
            PanelTab::Analysis => self.analysis_panel(cx).into_any_element(),
            PanelTab::Annotate => self.annotate_panel(cx).into_any_element(),
            PanelTab::Info => self.info_panel(cx).into_any_element(),
            PanelTab::Practice => self.practice_panel(cx).into_any_element(),
            PanelTab::Database => self.database_panel(cx).into_any_element(),
            PanelTab::Moves => div()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .gap(px(8.))
                .children(self.detached_engine_bar(cx))
                .child(self.moves_panel(cx))
                .child(self.nav_controls(cx))
                .into_any_element(),
        };
        let body = if matches!(active_panel, PanelTab::Analysis | PanelTab::Moves) {
            div()
                .id("top-panel-body")
                .debug_selector(|| "top-panel-body".into())
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_hidden()
                .child(body)
        } else {
            div()
                .id("top-panel-body")
                .debug_selector(|| "top-panel-body".into())
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_y_scroll()
                .p(px(theme::SPACE_MD))
                .child(body)
        };
        panel()
            .id("top-panel")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_hidden()
            .child(tabs)
            .child(body)
    }

    pub(crate) fn moves_panel(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        panel()
            .id("moves-panel")
            .debug_selector(|| "moves-panel".into())
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex_row()
            .child(self.board_toolbar(cx))
            .child(div().w(px(1.)).h_full().flex_none().bg(theme::border()))
            .child(self.notation_view(cx))
    }

    pub(crate) fn nav_controls(&self, cx: &mut Context<Self>) -> Div {
        let nav_button = |id: &'static str,
                          debug: &'static str,
                          icon_name: &'static str,
                          spoken: &'static str| {
            div()
                .id(id)
                .debug_selector(move || debug.into())
                .role(gpui::Role::Button)
                .aria_label(t(spoken))
                .tab_index(0)
                .focus(|s| s.border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .flex_1()
                .h(px(theme::CONTROL_HEIGHT))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .cursor_pointer()
                .hover(|style| style.bg(theme::surface_hover()))
                .child(icon(icon_name, 18., theme::text()))
        };
        div()
            .flex()
            .items_center()
            .gap(px(8.))
            .w_full()
            .flex_none()
            .child(
                nav_button("nav-start", "nav-start", "chevrons-left", "Go to start").on_click(
                    cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.go_start(&GoStart, window, cx);
                    }),
                ),
            )
            .child(
                nav_button("nav-back", "nav-back", "chevron-left", "Previous move").on_click(
                    cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.back(&Back, window, cx);
                    }),
                ),
            )
            .child(
                nav_button("nav-forward", "nav-forward", "chevron-right", "Next move").on_click(
                    cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.forward(&Forward, window, cx);
                    }),
                ),
            )
            .child(
                nav_button("nav-end", "nav-end", "chevrons-right", "Go to end").on_click(
                    cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.go_end(&GoEnd, window, cx);
                    }),
                ),
            )
    }

    fn current_eval_score(&self, cx: &Context<Self>) -> Option<ScoreValue> {
        if let Some(score) = self.primary_analysis_score() {
            return Some(score);
        }
        for line in self.evaluation.lines() {
            let Some(token) = line.split_whitespace().next() else {
                continue;
            };
            if token.starts_with("[%") {
                continue;
            }
            if let Some(score) = report::parse_engine_score(token) {
                return Some(score);
            }
        }
        let tree = self.tree(cx);
        let node = &tree.nodes()[tree.current()];
        ec_domain::report::node_score(node)
    }

    pub(crate) fn board_page_canvas(
        &mut self,
        content_width: f32,
        content_height: f32,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let node = self.current_layout_node(compact);
        let inner_width = (content_width - 24.).max(1.);
        let sizes = crate::layout::pane_sizes(&node, inner_width, content_height);
        let (left_width, left_height) = sizes
            .get(&PaneId::Left)
            .copied()
            .unwrap_or((inner_width, content_height));
        let split = self.comparison.is_some();
        let width = if split {
            ((left_width - 12.).max(140.) / 2.)
                .min(left_height)
                .max(140.)
        } else {
            left_width.min(left_height).max(140.)
        };
        self.board_width = width;
        let eval_open = self.documents[self.game].read(cx).eval_open;
        let flipped = self.documents[self.game].read(cx).flipped;
        let eval_score = if eval_open {
            self.current_eval_score(cx)
        } else {
            None
        };
        let (top_name, top_elo, bottom_name, bottom_elo) = {
            let tree = self.tree(cx);
            let (top, bottom) = if flipped {
                ("White", "Black")
            } else {
                ("Black", "White")
            };
            let (tn, te) = player_parts(tree, top);
            let (bn, be) = player_parts(tree, bottom);
            (tn, te, bn, be)
        };
        let (material_top, material_bottom) = {
            let tree = self.tree(cx);
            let fen = tree.fen();
            let mode = self.preferences.material_display.as_str();
            let piece_set = self.piece_set();
            let (top_color, bottom_color) = if flipped {
                ("white", "black")
            } else {
                ("black", "white")
            };
            (
                material_row(&fen, top_color, mode, piece_set),
                material_row(&fen, bottom_color, mode, piece_set),
            )
        };
        let scale = theme::font_size_pct() as f32 / 100.0;
        let bar_width = 25.0 * scale;
        let bar_space = if eval_open { 33.0 * scale } else { 0. };
        let board_size = (width - bar_space).max(140.);
        let eval_bar: AnyElement = if eval_open {
            let label = report::format_eval_bar_number(eval_score);
            let eval_score =
                eval_score.map(|score| ec_domain::resolve_mate_score(score, &self.tree(cx).fen()));
            let progress = report::win_chance_percent(eval_score).clamp(0.0, 100.0);
            let (white_h, black_h) = eval_bar_heights(board_size, progress);
            let positive = matches!(
                eval_score,
                Some(ScoreValue::Cp(cp)) if cp > 0.0
            ) || matches!(eval_score, Some(ScoreValue::Mate(mate)) if mate > 0);
            let show_white = eval_score.is_some() && positive;
            let show_black = eval_score.is_some() && !positive;
            let white_label = div()
                .debug_selector(|| "eval-bar-number".into())
                .py(px(3.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(rgb(theme::DARK_8))
                .whitespace_nowrap()
                .child(label.clone());
            let black_label = div()
                .debug_selector(|| "eval-bar-number".into())
                .py(px(3.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::eval_white())
                .whitespace_nowrap()
                .child(label.clone());
            let white_section = div()
                .w_full()
                .h(white_h)
                .flex_none()
                .flex()
                .flex_col()
                .items_center()
                .bg(theme::eval_white())
                .when(flipped, |d| d.justify_start())
                .when(!flipped, |d| d.justify_end())
                .when(show_white, |d| d.child(white_label));
            let black_section = div()
                .w_full()
                .h(black_h)
                .flex_none()
                .flex()
                .flex_col()
                .items_center()
                .bg(rgb(theme::DARK_4))
                .when(flipped, |d| d.justify_end())
                .when(!flipped, |d| d.justify_start())
                .when(show_black, |d| d.child(black_label));
            let mut bar = div()
                .id("eval-bar")
                .debug_selector(|| "eval-bar".into())
                .w(px(bar_width))
                .h(px(board_size))
                .flex_none()
                .flex()
                .flex_col()
                .rounded(px(theme::RADIUS_XS))
                .overflow_hidden()
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(|view, _, _, cx| {
                        view.documents[view.game].update(cx, |doc, _| doc.eval_open = false);
                        cx.notify();
                    }),
                )
                .children(if flipped {
                    [white_section, black_section]
                } else {
                    [black_section, white_section]
                });
            if let Some(score) = eval_score {
                bar = bar.tooltip(tooltip_owned(report::format_score(score, 2)));
            }
            bar.into_any_element()
        } else {
            div().into_any_element()
        };
        let board_column = div()
            .flex()
            .flex_col()
            .items_center()
            .h_full()
            .flex_none()
            .w(px(width))
            .child(
                div()
                    .w_full()
                    .child(player_row_with_material(top_name, top_elo, material_top)),
            )
            .child(
                div()
                    .flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .min_h_0()
                    .w_full()
                    .when(eval_open, |row| row.child(eval_bar))
                    .child(self.board(board_size, cx)),
            )
            .child(div().w_full().child(player_row_with_material(
                bottom_name,
                bottom_elo,
                material_bottom,
            )));
        let preview_overlay = self.analysis_preview_overlay(cx);
        let left_content = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .size_full()
            .min_h_0()
            .min_w_0()
            .child(board_column)
            .children(
                self.comparison
                    .as_ref()
                    .map(|other| self.secondary(other, width, cx)),
            )
            .into_any_element();
        let bottom_content = div()
            .flex()
            .flex_col()
            .size_full()
            .min_w_0()
            .min_h_0()
            .gap(px(8.))
            .children(self.detached_engine_bar(cx))
            .child(self.moves_panel(cx))
            .child(self.nav_controls(cx))
            .into_any_element();
        let top_content = self.top_panel(compact, cx).into_any_element();
        let panes = crate::layout::LayoutPanes::new(left_content, top_content, bottom_content);
        let tree = self.render_layout_tree(&node, compact, panes, cx);
        div()
            .relative()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .h_full()
            .px(px(12.))
            .pt(px(8.))
            .child(tree)
            .children(preview_overlay)
    }

    /// Floating 200px board preview shown while hovering a PV move (React
    /// `BoardPopover` in `AnalysisRow.tsx`).
    fn analysis_preview_overlay(&self, cx: &Context<Self>) -> Option<Stateful<Div>> {
        if !self.preferences.preview_board_on_hover || self.panel_tab != PanelTab::Analysis {
            return None;
        }
        let preview = self.analysis_panel.preview.as_ref()?;
        let pieces = position(&preview.fen);
        let flipped = self.documents[self.game].read(cx).flipped;
        let size = 200.0f32;
        let side = size / 8.0;
        let (light, dark) = self.theme.colors();
        let piece_set = self.piece_set();
        let mut mini = div()
            .flex()
            .flex_col()
            .size(px(size))
            .rounded(px(theme::RADIUS_SM))
            .overflow_hidden();
        for rank in 0..8 {
            let mut row = div().flex().h(px(side));
            for file in 0..8 {
                let i = index(rank * 8 + file, flipped);
                let piece = pieces[i];
                let base = if (rank + file) % 2 == 0 { light } else { dark };
                let color = if preview
                    .last_move
                    .is_some_and(|(from, to)| from == i || to == i)
                {
                    theme::mix(base, theme::BLUE_5, theme::LAST_MOVE_ALPHA)
                } else if preview.check && piece.eq_ignore_ascii_case(&'k') {
                    theme::mix(base, 0xE03131, 0.5)
                } else {
                    base
                };
                let mut tile = div().size(px(side)).bg(rgb(color));
                if piece != ' ' {
                    tile = tile.child(img(piece_path(piece_set, piece)).size_full());
                }
                row = row.child(tile);
            }
            mini = mini.child(row);
        }
        Some(
            div()
                .id("analysis-preview-board")
                .debug_selector(|| "analysis-preview-board".into())
                .absolute()
                .left(px(56.))
                .top(px(72.))
                .p(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface())
                .shadow_lg()
                .child(mini),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PanelTab, Workspace};
    use ec_domain::Tree;
    use gpui::TestAppContext;

    fn open_workspace(
        cx: &mut TestAppContext,
    ) -> (
        gpui::Entity<Workspace>,
        tempfile::TempDir,
        &mut gpui::VisualTestContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().to_path_buf();
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.preferences.flip_board_after_move = false;
            view.panel_tab = PanelTab::Analysis;
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        (workspace, dir, cx)
    }

    #[test]
    fn eval_bar_parts_fill_the_board_height() {
        assert_eq!(eval_bar_heights(400.0, 75.0), (px(300.0), px(100.0)));
        assert_eq!(eval_bar_heights(400.0, 0.0), (px(0.0), px(400.0)));
    }

    #[test]
    fn coordinate_colors_match_chessground_per_board_image() {
        // Chessground: light squares use the dark colour, dark squares the
        // light colour for each board image.
        assert_eq!(
            board_coordinate_colors("wood.jpg"),
            ((0xd8a45b, 1.0), (0x9b4d0f, 1.0))
        );
        assert_eq!(
            board_coordinate_colors("blue.png"),
            ((0xdee3e6, 1.0), (0x788a94, 1.0))
        );
        assert_eq!(
            board_coordinate_colors("green.png"),
            ((0xffffdd, 1.0), (0x6d8753, 1.0))
        );
        assert_eq!(
            board_coordinate_colors("gray.svg"),
            ((0xe9ecef, 1.0), (0x868e96, 1.0))
        );
        assert_eq!(
            board_coordinate_colors("wood2.jpg"),
            ((0xa38b5d, 1.0), (0x6c5017, 1.0))
        );
        assert_eq!(
            board_coordinate_colors("maple2.jpg"),
            ((0xe2c89f, 1.0), (0x996633, 1.0))
        );
        assert_eq!(
            board_coordinate_colors("custom.png"),
            ((0xffffff, 0.8), (0x484848, 0.8))
        );
        // Every embedded board image has a dedicated palette entry.
        for file in crate::board_images::BOARD_IMAGES {
            assert_ne!(
                board_coordinate_colors(file),
                ((0xffffff, 0.8), (0x484848, 0.8)),
                "missing coordinate palette for {file}"
            );
        }
    }

    #[test]
    fn coordinate_visibility_matches_preference() {
        assert_eq!(coordinate_labels("no", 7, 0), (false, false));
        assert_eq!(coordinate_labels("edge", 7, 0), (true, true));
        assert_eq!(coordinate_labels("edge", 7, 3), (true, false));
        assert_eq!(coordinate_labels("edge", 0, 0), (false, true));
        assert_eq!(coordinate_labels("edge", 3, 4), (false, false));
        assert_eq!(coordinate_labels("all", 3, 4), (true, true));
    }

    #[test]
    fn piece_animation_durations_match_react() {
        assert_eq!(piece_animation_ms("none"), 0);
        assert_eq!(piece_animation_ms("fast"), 120);
        assert_eq!(piece_animation_ms("normal"), 200);
        assert_eq!(piece_animation_ms("slow"), 400);
        assert_eq!(piece_animation_ms("unknown"), 200);
    }

    #[test]
    fn notation_formats_symbols_letters_and_lan() {
        let fen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
        assert_eq!(format_move_text(fen, "Nf3", "symbols"), "♘f3");
        assert_eq!(format_move_text(fen, "Nf3", "letters"), "Nf3");
        assert_eq!(format_move_text(fen, "Nf3", "lan"), "Ng1-f3");
        assert_eq!(format_move_text(fen, "e4", "lan"), "e2-e4");
        assert_eq!(format_move_text(fen, "e4", "letters"), "e4");
    }

    #[test]
    fn snap_arrows_keep_valid_targets_and_snap_others() {
        // e2 -> e4 is aligned and stays.
        let e2 = parse_square("e2").unwrap();
        let e4 = parse_square("e4").unwrap();
        assert_eq!(snap_arrow_target(e2, e4), e4);
        // e2 -> f4 is a knight move and stays.
        let f4 = parse_square("f4").unwrap();
        assert_eq!(snap_arrow_target(e2, f4), f4);
        // e2 -> d5 is not aligned/knight; the result must be a valid target.
        let d5 = parse_square("d5").unwrap();
        let snapped = snap_arrow_target(e2, d5);
        assert_ne!(snapped, d5);
        let (fx, fy) = ((e2 % 8) as i32, (7 - e2 / 8) as i32);
        let (sx, sy) = ((snapped % 8) as i32, (7 - snapped / 8) as i32);
        let dx = (sx - fx).abs();
        let dy = (sy - fy).abs();
        assert!(dx == 0 || dy == 0 || dx == dy || (dx, dy) == (1, 2) || (dx, dy) == (2, 1));
    }

    #[test]
    fn variation_arrows_cover_children_without_duplicates() {
        let mut tree = Tree::default();
        tree.play("e4").unwrap();
        tree.play("e5").unwrap();
        tree.back();
        tree.play("c5").unwrap();
        tree.select(1); // e4 node with children e5 and c5
        let pairs = variation_arrow_pairs(&tree, &[]);
        assert_eq!(pairs.len(), 2);
        let e5 = (parse_square("e7").unwrap(), parse_square("e5").unwrap());
        let c5 = (parse_square("c7").unwrap(), parse_square("c5").unwrap());
        assert!(pairs.contains(&e5));
        assert!(pairs.contains(&c5));
        // Existing arrows suppress duplicates.
        assert!(variation_arrow_pairs(&tree, &[e5, c5]).is_empty());
    }

    #[gpui::test]
    fn analysis_check_highlight_follows_move_highlight_preference(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        let fen = "4k3/8/8/8/8/8/4r3/4K3 w - - 0 1";
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(fen).unwrap();
            });
            view.preferences.move_highlight = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("check-e1").is_some());
        workspace.update(cx, |view, cx| {
            view.preferences.move_highlight = false;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("check-e1").is_none());
    }

    #[test]
    fn checked_king_square_only_reports_checked_side_to_move() {
        assert_eq!(
            checked_king_square("4k3/8/8/8/8/8/4r3/4K3 w - - 0 1", true),
            Some(60)
        );
        assert_eq!(
            checked_king_square("4k3/8/8/8/8/8/4r3/4K3 w - - 0 1", false),
            None
        );
        assert_eq!(
            checked_king_square(
                "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
                true
            ),
            None
        );
    }

    #[gpui::test]
    fn board_coordinates_and_material_follow_preferences(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.preferences.show_coordinates = "edge".into();
            view.preferences.material_display = "all".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("coord-file-a1").is_some());
        assert!(cx.debug_bounds("coord-rank-a1").is_some());
        assert!(cx.debug_bounds("coord-file-e4").is_none());
        assert!(cx.debug_bounds("coord-rank-e4").is_none());
        assert!(cx.debug_bounds("material-white").is_some());
        assert!(cx.debug_bounds("material-black").is_some());

        workspace.update(cx, |view, cx| {
            view.preferences.show_coordinates = "all".into();
            view.preferences.material_display = "none".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("coord-file-e4").is_some());
        assert!(cx.debug_bounds("coord-rank-e4").is_some());
        assert!(cx.debug_bounds("material-white").is_none());
        assert!(cx.debug_bounds("material-black").is_none());
    }

    #[gpui::test]
    fn move_method_drag_ignores_clicks_and_both_allows_them(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.preferences.move_method = "drag".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let from = cx.debug_bounds("e2").unwrap().center();
        let to = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(from, Default::default());
        cx.simulate_click(to, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| assert_eq!(view.tree(cx).current(), 0));

        workspace.update(cx, |view, cx| {
            view.preferences.move_method = "both".into();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let from = cx.debug_bounds("e2").unwrap().center();
        let to = cx.debug_bounds("e4").unwrap().center();
        cx.simulate_click(from, Default::default());
        cx.simulate_click(to, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| assert_eq!(view.tree(cx).current(), 1));
    }

    #[gpui::test]
    fn auto_promote_preference_controls_promotion_modal(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        let fen = "8/P7/8/8/8/8/8/K6k w - - 0 1";
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(fen).unwrap();
            });
            view.preferences.auto_promote = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let a7 = cx.debug_bounds("a7").unwrap().center();
        let a8 = cx.debug_bounds("a8").unwrap().center();
        cx.simulate_click(a7, Default::default());
        cx.simulate_click(a8, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.current(), 1);
            assert!(tree.nodes()[1].san.starts_with("a8=Q"));
        });

        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(fen).unwrap();
            });
            view.preferences.auto_promote = false;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let a7 = cx.debug_bounds("a7").unwrap().center();
        let a8 = cx.debug_bounds("a8").unwrap().center();
        cx.simulate_click(a7, Default::default());
        cx.simulate_click(a8, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(view.promotion.is_some());
            assert_eq!(view.tree(cx).current(), 0);
        });
        cx.simulate_keystrokes("n");
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.current(), 1);
            assert!(tree.nodes()[1].san.starts_with("a8=N"));
        });
    }

    #[gpui::test]
    fn forced_en_passant_restricts_board_moves(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        let fen = "8/8/8/3pP3/8/8/8/4K2k w - d6 0 2";
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree = Tree::from_fen(fen).unwrap();
            });
            view.preferences.forced_en_passant = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let e5 = cx.debug_bounds("e5").unwrap().center();
        let e6 = cx.debug_bounds("e6").unwrap().center();
        let d6 = cx.debug_bounds("d6").unwrap().center();
        cx.simulate_click(e5, Default::default());
        cx.simulate_click(e6, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| assert_eq!(view.tree(cx).current(), 0));
        cx.simulate_click(e5, Default::default());
        cx.simulate_click(d6, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            let tree = view.tree(cx);
            assert_eq!(tree.current(), 1);
            assert_eq!(tree.nodes()[1].san, "exd6");
        });
    }

    #[gpui::test]
    fn erase_drawables_on_click_clears_shapes(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree.toggle_shape('G', "e2", "e4");
            });
            view.preferences.erase_drawables_on_click = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            assert!(!view.tree(cx).nodes()[0].comments.is_empty());
        });
        let a3 = cx.debug_bounds("a3").unwrap().center();
        cx.simulate_click(a3, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| {
            assert!(view.tree(cx).nodes()[0].comments.is_empty());
        });
    }

    #[gpui::test]
    fn scroll_wheel_steps_through_moves_when_enabled(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.play("e4", cx);
            view.play("e5", cx);
            view.documents[view.game].update(cx, |doc, _| {
                doc.tree.select(1);
            });
            view.preferences.board_scroll = true;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        let center = cx.debug_bounds("board-surface").unwrap().center();
        cx.simulate_event(gpui::ScrollEvent {
            position: center,
            delta: gpui::ScrollDelta::Lines(gpui::point(0., 1.)),
            modifiers: Default::default(),
            touch_phase: Default::default(),
            source: Default::default(),
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| assert_eq!(view.tree(cx).current(), 2));
        cx.simulate_event(gpui::ScrollEvent {
            position: center,
            delta: gpui::ScrollDelta::Lines(gpui::point(0., -1.)),
            modifiers: Default::default(),
            touch_phase: Default::default(),
            source: Default::default(),
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| assert_eq!(view.tree(cx).current(), 1));

        // Disabled: wheel does nothing.
        workspace.update(cx, |view, cx| {
            view.preferences.board_scroll = false;
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        cx.simulate_event(gpui::ScrollEvent {
            position: center,
            delta: gpui::ScrollDelta::Lines(gpui::point(0., 1.)),
            modifiers: Default::default(),
            touch_phase: Default::default(),
            source: Default::default(),
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, cx| assert_eq!(view.tree(cx).current(), 1));
    }

    #[gpui::test]
    fn piece_animation_and_auto_flip_follow_preferences(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        workspace.update(cx, |view, cx| {
            view.preferences.piece_animation = "fast".into();
            view.preferences.flip_board_after_move = true;
            view.play("e4", cx);
        });
        workspace.read_with(cx, |view, cx| {
            assert!(view.piece_anim.is_some());
            assert!(view.documents[view.game].read(cx).flipped);
        });
        cx.executor().advance_clock(Duration::from_millis(250));
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(view.piece_anim.is_none()));

        workspace.update(cx, |view, cx| {
            view.preferences.flip_board_after_move = false;
            view.documents[view.game].update(cx, |doc, _| doc.flipped = false);
            view.play("e5", cx);
        });
        workspace.read_with(cx, |view, cx| {
            assert!(!view.documents[view.game].read(cx).flipped);
        });
    }

    #[gpui::test]
    fn default_panel_tab_applies_to_new_tabs(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().to_path_buf();
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile.clone());
            view.preferences.default_panel_tab = "analysis".into();
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            view.convert_new_tab_to_analysis(None, cx);
        });
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.panel_tab, PanelTab::Analysis);
        });
        workspace.update(cx, |view, cx| {
            view.preferences.default_panel_tab = "database".into();
            view.add_tab(crate::Document::new_tab_home(), cx);
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.panel_tab, PanelTab::Database);
        });
    }

    #[gpui::test]
    fn camera_menu_offers_svg_and_png_export(cx: &mut TestAppContext) {
        let (workspace, _dir, cx) = open_workspace(cx);
        assert!(cx.debug_bounds("action-image").is_some());
        assert!(cx.debug_bounds("board-export-menu").is_none());
        let camera = cx.debug_bounds("action-image").unwrap().center();
        cx.simulate_click(camera, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("board-export-menu").is_some());
        assert!(cx.debug_bounds("action-export-svg").is_some());
        assert!(cx.debug_bounds("action-export-png").is_some());
        let camera = cx.debug_bounds("action-image").unwrap().center();
        cx.simulate_click(camera, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("board-export-menu").is_none());
        workspace.read_with(cx, |view, _| {
            assert!(!view.analysis_panel.export_menu_open);
        });
    }
}

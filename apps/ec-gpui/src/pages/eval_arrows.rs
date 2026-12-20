//! Board overlay for engine evaluation arrows (React `evalArrows.ts`).
//!
//! The arrow list itself is built by the pure `ec_domain::build_eval_arrows`;
//! this module only paints it with GPUI paths using the four engine colour
//! slots and their pale MultiPV variants.

use crate::board::index;
use ec_domain::{EvalArrow, EvalArrowBrush};
use gpui::{PathBuilder, canvas, point, prelude::*, px, rgba};

fn brush_color(brush: EvalArrowBrush) -> (u32, u8) {
    // Matches chessground's default strong/pale brushes used by React.
    match brush {
        EvalArrowBrush::StrongBlue => (0x003088, 0xFF),
        EvalArrowBrush::PaleBlue => (0x003088, 0x66),
        EvalArrowBrush::StrongGreen => (0x15781B, 0xFF),
        EvalArrowBrush::PaleGreen => (0x15781B, 0x66),
        EvalArrowBrush::StrongRed => (0x882020, 0xFF),
        EvalArrowBrush::PaleRed => (0x882020, 0x66),
        EvalArrowBrush::StrongYellow => (0xE68F00, 0xFF),
        EvalArrowBrush::PaleYellow => (0xE68F00, 0x66),
    }
}

/// One painted board arrow in board-index coordinates (`0` = a8).
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BoardArrow {
    pub from: usize,
    pub to: usize,
    pub color: u32,
    pub alpha: u8,
    pub line_width: f32,
}

/// Parse a two-character square name (`"e4"`) into a board index.
fn square_index(square: &str) -> Option<usize> {
    let bytes = square.as_bytes();
    if bytes.len() != 2 || !matches!(bytes[0], b'a'..=b'h') || !matches!(bytes[1], b'1'..=b'8') {
        return None;
    }
    Some(((b'8' - bytes[1]) * 8 + (bytes[0] - b'a')) as usize)
}

pub(crate) fn draw_raw(arrows: Vec<BoardArrow>, flipped: bool) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let side = f32::from(bounds.size.width) / 8.;
            let center = |sq: usize| {
                let i = index(sq, flipped);
                ((i % 8) as f32 + 0.5, (i / 8) as f32 + 0.5)
            };
            for arrow in &arrows {
                if arrow.from == arrow.to {
                    continue;
                }
                let (x, y) = center(arrow.from);
                let (u, v) = center(arrow.to);
                let length = (u - x).hypot(v - y);
                if length <= 0.0 {
                    continue;
                }
                let (dx, dy) = ((u - x) / length, (v - y) / length);
                let scale = ((arrow.line_width - 4.0) / 7.0).clamp(0.0, 1.0);
                let half = 0.035 + 0.045 * scale;
                let head_half = 0.15 + 0.09 * scale;
                let at = |along: f32, across: f32| {
                    bounds.origin
                        + point(
                            px((x + along * dx - across * dy) * side),
                            px((y + along * dy + across * dx) * side),
                        )
                };
                let head = (length - 0.42).max(0.0);
                let mut path = PathBuilder::fill();
                path.move_to(at(0., -half));
                for (along, across) in [
                    (head, -half),
                    (head, -head_half),
                    (length, 0.),
                    (head, head_half),
                    (head, half),
                    (0., half),
                    (0., -half),
                ] {
                    path.line_to(at(along, across));
                }
                if let Ok(path) = path.build() {
                    window.paint_path(path, rgba(arrow.color << 8 | arrow.alpha as u32));
                }
            }
        },
    )
    .absolute()
    .inset(px(0.))
    .size_full()
}

pub(crate) fn draw(arrows: Vec<EvalArrow>, flipped: bool) -> impl IntoElement {
    let raw = arrows
        .into_iter()
        .filter_map(|arrow| {
            let from = square_index(&arrow.orig)?;
            let to = square_index(&arrow.dest)?;
            let (color, alpha) = brush_color(arrow.brush);
            Some(BoardArrow {
                from,
                to,
                color,
                alpha,
                line_width: arrow.line_width,
            })
        })
        .collect();
    draw_raw(raw, flipped)
}

/// Variation arrows use React's purple `variation` brush (#9b59b6, 0.8 opacity,
/// lineWidth 10).
pub(crate) fn draw_variation(pairs: Vec<(usize, usize)>, flipped: bool) -> impl IntoElement {
    let raw = pairs
        .into_iter()
        .map(|(from, to)| BoardArrow {
            from,
            to,
            color: 0x9B59B6,
            alpha: 0xCC,
            line_width: 10.0,
        })
        .collect();
    draw_raw(raw, flipped)
}

/// Small colored swatch used by engine cards and the summary strip.
pub(crate) fn engine_color(index: usize) -> gpui::Rgba {
    match index {
        0 => gpui::rgb(0x339AF0),
        1 => gpui::rgb(0x40C057),
        2 => gpui::rgb(0xFF6B6B),
        3 => gpui::rgb(0xFFD43B),
        _ => crate::theme::primary(),
    }
}

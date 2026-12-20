//! Board overlay for engine evaluation arrows (React `evalArrows.ts`).
//!
//! The arrow list itself is built by the pure `ec_domain::build_eval_arrows`;
//! this module only paints it with GPUI paths using the four engine colour
//! slots and their pale MultiPV variants.

use crate::board::index;
use ec_domain::{EvalArrow, EvalArrowBrush};
use gpui::{PathBuilder, canvas, point, prelude::*, px, rgba};

fn brush_color(brush: EvalArrowBrush) -> (u32, u8) {
    match brush {
        EvalArrowBrush::StrongBlue => (0x1971C2, 0xE6),
        EvalArrowBrush::PaleBlue => (0x339AF0, 0x99),
        EvalArrowBrush::StrongGreen => (0x2F9E44, 0xE6),
        EvalArrowBrush::PaleGreen => (0x40C057, 0x99),
        EvalArrowBrush::StrongRed => (0xD6392C, 0xE6),
        EvalArrowBrush::PaleRed => (0xFF6B6B, 0x99),
        EvalArrowBrush::StrongYellow => (0xF59F00, 0xE6),
        EvalArrowBrush::PaleYellow => (0xFCC419, 0x99),
    }
}

/// Parse a two-character square name (`"e4"`) into a board index.
fn square_index(square: &str) -> Option<usize> {
    let bytes = square.as_bytes();
    if bytes.len() != 2 || !matches!(bytes[0], b'a'..=b'h') || !matches!(bytes[1], b'1'..=b'8') {
        return None;
    }
    Some(((b'8' - bytes[1]) * 8 + (bytes[0] - b'a')) as usize)
}

pub(crate) fn draw(arrows: Vec<EvalArrow>, flipped: bool) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let side = f32::from(bounds.size.width) / 8.;
            let center = |sq: usize| {
                let i = index(sq, flipped);
                ((i % 8) as f32 + 0.5, (i / 8) as f32 + 0.5)
            };
            for arrow in &arrows {
                let (Some(from), Some(to)) = (square_index(&arrow.orig), square_index(&arrow.dest))
                else {
                    continue;
                };
                if from == to {
                    continue;
                }
                let (x, y) = center(from);
                let (u, v) = center(to);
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
                    let (hex, alpha) = brush_color(arrow.brush);
                    window.paint_path(path, rgba(hex << 8 | alpha as u32));
                }
            }
        },
    )
    .absolute()
    .inset_0()
    .size_full()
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

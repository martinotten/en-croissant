use super::*;
use crate::theme;
use gpui::{PathBuilder, canvas, point, rgba};

#[derive(Clone)]
pub(super) struct Shape {
    pub from: usize,
    pub to: usize,
    pub color: u32,
}

fn cell(code: &[u8]) -> Option<usize> {
    match code {
        [file @ b'a'..=b'h', rank @ b'1'..=b'8'] => {
            Some(((b'8' - rank) * 8 + file - b'a') as usize)
        }
        _ => None,
    }
}

pub(super) fn read(comments: &[String]) -> Vec<Shape> {
    let mut shapes = Vec::new();
    for text in comments {
        for token in text.split("[%").skip(1) {
            let Some((tag, _)) = token.split_once(']') else {
                continue;
            };
            let Some((name, codes)) = tag.split_once(' ') else {
                continue;
            };
            for entry in codes.split(',') {
                let bytes = entry.trim().as_bytes();
                if !matches!((name, bytes.len()), ("cal", 5) | ("csl", 3)) {
                    continue;
                }
                let color = match bytes[0] {
                    b'G' => theme::shape_green(),
                    b'R' => theme::shape_red(),
                    b'Y' => theme::shape_yellow(),
                    b'B' => theme::shape_blue(),
                    _ => continue,
                };
                let Some(from) = cell(&bytes[1..3]) else {
                    continue;
                };
                let Some(to) = cell(&bytes[bytes.len() - 2..]) else {
                    continue;
                };
                shapes.push(Shape { from, to, color });
            }
        }
    }
    shapes
}

pub(super) fn arrows(shapes: Vec<Shape>, flipped: bool) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let side = f32::from(bounds.size.width) / 8.;
            let center = |sq| {
                let i = index(sq, flipped);
                ((i % 8) as f32 + 0.5, (i / 8) as f32 + 0.5)
            };
            for shape in shapes {
                if shape.from == shape.to {
                    continue;
                }
                let (x, y) = center(shape.from);
                let (u, v) = center(shape.to);
                let length = (u - x).hypot(v - y);
                let (dx, dy) = ((u - x) / length, (v - y) / length);
                let at = |along: f32, across: f32| {
                    bounds.origin
                        + point(
                            px((x + along * dx - across * dy) * side),
                            px((y + along * dy + across * dx) * side),
                        )
                };
                let head = length - 0.42;
                let mut path = PathBuilder::fill();
                path.move_to(at(0., -0.07));
                for (along, across) in [
                    (head, -0.07),
                    (head, -0.23),
                    (length, 0.),
                    (head, 0.23),
                    (head, 0.07),
                    (0., 0.07),
                    (0., -0.07),
                ] {
                    path.line_to(at(along, across));
                }
                if let Ok(path) = path.build() {
                    window.paint_path(path, rgba(shape.color << 8 | theme::SHAPE_ALPHA as u32));
                }
            }
        },
    )
    .absolute()
    .inset_0()
    .size_full()
}

#[test]
fn malformed_tags_are_ignored() {
    let shapes = read(&["[%cal Ge2e4,Ra0h8,♥ab] [%csl Yh8]".into()]);
    assert_eq!(shapes.len(), 2);
    assert_eq!((shapes[0].from, shapes[0].to), (52, 36));
    assert_eq!((shapes[1].from, shapes[1].to), (7, 7));
}

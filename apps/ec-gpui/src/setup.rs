use super::{Document, Page, Workspace};
use crate::board::{index, piece_path, position, square};
use crate::theme::{self, PieceSet};
use crate::ui::button;
use ec_domain::Tree;
use gpui::{Context, Div, div, img, prelude::*, px};
const WHITE_PIECES: [char; 6] = ['K', 'Q', 'R', 'B', 'N', 'P'];
const BLACK_PIECES: [char; 6] = ['k', 'q', 'r', 'b', 'n', 'p'];

/// Graphical position editor used by the Setup page.
pub struct Setup {
    board: [char; 64],
    brush: Option<char>,
    side: char,
    castling: [bool; 4],
    suffix: String,
}

impl Setup {
    /// Creates a setup editor initialized from a FEN string.
    pub fn new(fen: &str) -> Self {
        let pieces = position(fen);
        let mut board = [' '; 64];
        for (cell, piece) in board.iter_mut().zip(pieces) {
            *cell = piece;
        }
        let mut fields = fen.split_whitespace();
        let side = if fields.nth(1) == Some("b") { 'b' } else { 'w' };
        let rights = fields.next().unwrap_or("-");
        let castling = [
            rights.contains('K'),
            rights.contains('Q'),
            rights.contains('k'),
            rights.contains('q'),
        ];
        Self {
            board,
            brush: Some('P'),
            side,
            castling,
            suffix: format!(
                "{} {} {}",
                fields.next().unwrap_or("-"),
                fields.next().unwrap_or("0"),
                fields.next().unwrap_or("1")
            ),
        }
    }

    /// Generates the FEN represented by the current editor state.
    pub fn fen(&self) -> String {
        let mut placement = String::new();
        for rank in 0..8 {
            if rank > 0 {
                placement.push('/');
            }
            let mut empty = 0;
            for file in 0..8 {
                let piece = self.board[rank * 8 + file];
                if piece == ' ' {
                    empty += 1;
                } else {
                    if empty > 0 {
                        placement.push(char::from_digit(empty, 10).unwrap());
                        empty = 0;
                    }
                    placement.push(piece);
                }
            }
            if empty > 0 {
                placement.push(char::from_digit(empty, 10).unwrap());
            }
        }
        let mut rights = String::new();
        for (enabled, symbol) in self.castling.into_iter().zip(['K', 'Q', 'k', 'q']) {
            if enabled {
                rights.push(symbol);
            }
        }
        if rights.is_empty() {
            rights.push('-');
        }
        format!("{placement} {} {rights} {}", self.side, self.suffix)
    }

    fn clear_board(&mut self) {
        self.board = [' '; 64];
        self.side = 'w';
        self.castling = [false; 4];
        self.suffix = "- 0 1".into();
    }

    fn reset(&mut self) {
        *self = Self::new(&Tree::default().fen());
    }

    fn paint(&mut self, cell: usize) {
        if let Some(slot) = self.board.get_mut(cell) {
            *slot = self.brush.unwrap_or(' ');
            self.suffix = "- 0 1".into();
        }
    }

    /// Renders the graphical setup panel.
    pub fn panel(
        &self,
        width: f32,
        colors: (u32, u32),
        piece_set: PieceSet,
        cx: &mut Context<Workspace>,
    ) -> Div {
        let fen = self.fen();
        let validation = Tree::from_fen(&fen);
        let status = match &validation {
            Ok(_) => "Valid position".to_owned(),
            Err(error) => error.to_string(),
        };
        let side = px(width.min(512.) / 8.);
        let mut board = div()
            .id("setup-board")
            .flex()
            .flex_col()
            .size(side * 8.)
            .flex_none();
        for rank in 0..8usize {
            let mut row = div().flex().h(side);
            for file in 0..8usize {
                let i = index(rank * 8 + file, false);
                let piece = self.board[i];
                let name = square(i);
                let color = if (rank + file) % 2 == 0 {
                    colors.0
                } else {
                    colors.1
                };
                row = row.child(
                    div()
                        .id(("setup-square", i))
                        .debug_selector(|| name.clone())
                        .size(side)
                        .bg(gpui::rgb(color))
                        .cursor_pointer()
                        .hover(|style| style.opacity(0.85))
                        .when(piece != ' ', |tile| {
                            tile.child(img(piece_path(piece_set, piece)).size(side))
                        })
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.setup_board.paint(i);
                            view.message.clear();
                            cx.notify();
                        })),
                );
            }
            board = board.child(row);
        }

        let palette_piece = |piece: char, cx: &mut Context<Workspace>| {
            div()
                .id(("setup-piece", piece as usize))
                .size(px(44.))
                .flex()
                .items_center()
                .justify_center()
                .rounded_md()
                .cursor_pointer()
                .hover(|style| style.bg(theme::surface_hover()))
                .when(self.brush == Some(piece), |d| {
                    d.bg(theme::primary())
                        .border_2()
                        .border_color(theme::text_bright())
                })
                .child(img(piece_path(piece_set, piece)).size(px(38.)))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.setup_board.brush = Some(piece);
                    view.message.clear();
                    cx.notify();
                }))
        };

        let tool_button = |label: &'static str, active: bool, cx: &mut Context<Workspace>| {
            button(label)
                .cursor_pointer()
                .when(active, |d| {
                    d.bg(theme::primary())
                        .border_2()
                        .border_color(theme::text_bright())
                })
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.setup_board.brush = None;
                    view.message.clear();
                    cx.notify();
                }))
        };

        let palette = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_sm().child("Pieces"))
            .child(
                div()
                    .flex()
                    .gap_1()
                    .children(WHITE_PIECES.into_iter().map(|p| palette_piece(p, cx))),
            )
            .child(
                div()
                    .flex()
                    .gap_1()
                    .children(BLACK_PIECES.into_iter().map(|p| palette_piece(p, cx))),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(tool_button("Erase", self.brush.is_none(), cx))
                    .child(button("Clear").on_click(cx.listener(|view, _, _, cx| {
                        view.setup_board.clear_board();
                        view.setup_board.brush = None;
                        view.message.clear();
                        cx.notify();
                    })))
                    .child(button("Reset").on_click(cx.listener(|view, _, _, cx| {
                        view.setup_board.reset();
                        view.message.clear();
                        cx.notify();
                    }))),
            );

        let side_toggle = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_sm().child("Side to move"))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .children([('w', "White"), ('b', "Black")].map(|(side_value, label)| {
                        let active = self.side == side_value;
                        button(label)
                            .when(active, |d| {
                                d.bg(theme::primary())
                                    .border_2()
                                    .border_color(theme::text_bright())
                            })
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.setup_board.side = side_value;
                                view.setup_board.suffix = "- 0 1".into();
                                view.message.clear();
                                cx.notify();
                            }))
                    })),
            );

        const CASTLING: [(&str, usize); 4] = [
            ("White O-O", 0),
            ("White O-O-O", 1),
            ("Black O-O", 2),
            ("Black O-O-O", 3),
        ];
        let castling = div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().text_sm().child("Castling rights"))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .children(CASTLING.into_iter().map(|(label, i)| {
                        let active = self.castling[i];
                        button(label)
                            .when(active, |d| {
                                d.bg(theme::primary())
                                    .border_2()
                                    .border_color(theme::text_bright())
                            })
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.setup_board.castling[i] = !view.setup_board.castling[i];
                                view.message.clear();
                                cx.notify();
                            }))
                    })),
            );

        let valid = validation.is_ok();
        let actions = div()
            .flex()
            .gap_2()
            .child(
                div()
                    .id("setup-apply")
                    .px_3()
                    .py_1()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(if valid {
                        theme::primary()
                    } else {
                        theme::danger()
                    })
                    .hover(|style| {
                        style.bg(if valid {
                            theme::primary_hover()
                        } else {
                            theme::danger()
                        })
                    })
                    .child("Apply position")
                    .on_click(cx.listener(|view, _, _, cx| {
                        let fen = view.setup_board.fen();
                        match Tree::from_fen(&fen) {
                            Ok(tree) => {
                                view.message.clear();
                                view.add_tab(Document::from_setup(tree), cx);
                            }
                            Err(error) => {
                                view.message = error.to_string();
                                cx.notify();
                            }
                        }
                    })),
            )
            .child(button("Cancel").on_click(cx.listener(|view, _, _, cx| {
                view.page = Page::Board;
                view.message.clear();
                cx.notify();
            })));

        let controls = div()
            .flex()
            .flex_col()
            .gap_4()
            .child(palette)
            .child(side_toggle)
            .child(castling)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(div().text_sm().child("FEN"))
                    .child(div().text_xs().child(fen))
                    .child(
                        div()
                            .text_sm()
                            .text_color(if valid {
                                theme::success()
                            } else {
                                theme::danger()
                            })
                            .child(status),
                    ),
            )
            .child(actions);

        div()
            .flex()
            .flex_1()
            .min_h_0()
            .gap_6()
            .p_2()
            .child(board)
            .child(
                div()
                    .id("setup-controls")
                    .flex_1()
                    .min_w_0()
                    .overflow_y_scroll()
                    .child(controls),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_initial_and_custom_fen() {
        let setup = Setup::new(&Tree::default().fen());
        assert_eq!(setup.fen(), Tree::default().fen());
        assert_eq!(setup.board[index(36, false)], ' ');
        assert_eq!(setup.board[index(4, false)], 'k');

        let fen = "r3k2r/8/8/8/8/8/8/R3K2R b KQkq - 0 1";
        let setup = Setup::new(fen);
        assert_eq!(setup.fen(), fen);
        assert_eq!(setup.side, 'b');
        assert_eq!(setup.castling, [true, true, true, true]);
        assert!(Tree::from_fen(&setup.fen()).is_ok());
    }

    #[test]
    fn painting_erasing_and_controls_build_fen() {
        let mut setup = Setup::new("8/8/8/8/8/8/8/8 w - - 0 1");
        setup.brush = Some('K');
        setup.paint(index(60, false));
        setup.brush = Some('k');
        setup.paint(index(4, false));
        setup.brush = Some('P');
        setup.paint(index(36, false));
        assert_eq!(setup.board[index(36, false)], 'P');
        setup.brush = Some('R');
        setup.paint(index(63, false));
        setup.brush = Some('r');
        setup.paint(index(0, false));
        setup.brush = Some('Q');
        setup.paint(index(1, false));
        setup.brush = None;
        setup.paint(index(1, false));
        setup.side = 'b';
        setup.castling[0] = true;
        setup.castling[3] = true;
        assert_eq!(setup.fen(), "r3k3/8/8/8/4P3/8/8/4K2R b Kq - 0 1");
        assert!(Tree::from_fen(&setup.fen()).is_ok());
    }

    #[test]
    fn clear_and_reset_behave_expected() {
        let mut setup = Setup::new("4k3/8/8/8/4P3/8/8/4K3 b Kq - 0 1");
        setup.clear_board();
        assert_eq!(setup.fen(), "8/8/8/8/8/8/8/8 w - - 0 1");
        assert!(Tree::from_fen(&setup.fen()).is_err());

        setup.reset();
        assert_eq!(setup.fen(), Tree::default().fen());
        assert!(Tree::from_fen(&setup.fen()).is_ok());
    }
}

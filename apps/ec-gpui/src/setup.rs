use super::{Document, Page, Workspace};
use crate::board::{index, piece_path, position, square};
use crate::i18n::text as t;
use crate::pages::databases::fen_editor::{self, FenSearchState};
use crate::text_input::TextField;
use crate::theme::{self, PieceSet};
use crate::ui::button;
use ec_db::opening::OutOpening;
use ec_domain::Tree;
use gpui::{Context, Div, Entity, div, img, prelude::*, px};
const WHITE_PIECES: [char; 6] = ['K', 'Q', 'R', 'B', 'N', 'P'];
const BLACK_PIECES: [char; 6] = ['k', 'q', 'r', 'b', 'n', 'p'];

/// Graphical position editor used by the Setup page.
pub struct Setup {
    board: [char; 64],
    brush: Option<char>,
    side: char,
    castling: [bool; 4],
    en_passant: String,
    halfmove: String,
    fullmove: String,
    flipped: bool,
    board_image: Option<&'static str>,
    fen_field: Option<Entity<TextField>>,
    ep_field: Option<Entity<TextField>>,
    halfmove_field: Option<Entity<TextField>>,
    fullmove_field: Option<Entity<TextField>>,
    fen_search: FenSearchState,
    fen_error: String,
}

impl Setup {
    /// Creates a setup editor initialized from a FEN string.
    pub fn new(fen: &str) -> Self {
        let mut setup = Self {
            board: [' '; 64],
            brush: Some('P'),
            side: 'w',
            castling: [false; 4],
            en_passant: "-".into(),
            halfmove: "0".into(),
            fullmove: "1".into(),
            flipped: false,
            board_image: None,
            fen_field: None,
            ep_field: None,
            halfmove_field: None,
            fullmove_field: None,
            fen_search: FenSearchState::default(),
            fen_error: String::new(),
        };
        setup.load_fen(fen);
        setup
    }

    /// Creates the text fields used by the setup page and wires their
    /// callbacks to the workspace.
    pub(crate) fn attach_inputs(&mut self, cx: &mut Context<Workspace>) {
        if self.fen_field.is_some() {
            return;
        }
        let weak = cx.weak_entity();
        let enter_weak = weak.clone();
        let escape_weak = weak.clone();
        let change_weak = weak.clone();
        let nav_weak = weak.clone();
        let fen_field = cx.new(|cx| {
            TextField::new(cx, t("Enter FEN"))
                .with_identity("setup-fen-input", t("FEN search"))
                .without_icon()
                .with_inline()
                .with_fen_input()
                .with_font_size(theme::scaled_font(theme::FONT_SM))
                .with_on_change(move |text, cx| {
                    let _ = change_weak.update(cx, |view, cx| {
                        view.setup_fen_changed(text, cx);
                    });
                })
                .with_on_nav(move |delta, cx| {
                    let _ = nav_weak.update(cx, |view, cx| {
                        view.setup_fen_navigate(delta, cx);
                    });
                })
                .with_on_enter(move |window, cx| {
                    let weak = enter_weak.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.setup_fen_enter(window, cx);
                        });
                    });
                })
                .with_on_escape(move |window, cx| {
                    let weak = escape_weak.clone();
                    window.defer(cx, move |_window, cx| {
                        let _ = weak.update(cx, |view, cx| {
                            view.setup_fen_escape(cx);
                        });
                    });
                })
        });
        let ep_weak = weak.clone();
        let ep_field = cx.new(|cx| {
            TextField::new(cx, "-")
                .with_identity("setup-en-passant", t("En passant"))
                .without_icon()
                .with_inline()
                .with_font_size(theme::scaled_font(theme::FONT_SM))
                .with_on_change(move |text, cx| {
                    let _ = ep_weak.update(cx, |view, cx| view.setup_ep_changed(text, cx));
                })
        });
        let half_weak = weak.clone();
        let halfmove_field = cx.new(|cx| {
            TextField::new(cx, "0")
                .with_identity("setup-halfmove", t("Halfmove clock"))
                .without_icon()
                .with_inline()
                .with_font_size(theme::scaled_font(theme::FONT_SM))
                .with_on_change(move |text, cx| {
                    let _ = half_weak.update(cx, |view, cx| view.setup_halfmove_changed(text, cx));
                })
        });
        let full_weak = weak.clone();
        let fullmove_field = cx.new(|cx| {
            TextField::new(cx, "1")
                .with_identity("setup-fullmove", t("Fullmove number"))
                .without_icon()
                .with_inline()
                .with_font_size(theme::scaled_font(theme::FONT_SM))
                .with_on_change(move |text, cx| {
                    let _ = full_weak.update(cx, |view, cx| view.setup_fullmove_changed(text, cx));
                })
        });
        self.fen_field = Some(fen_field);
        self.ep_field = Some(ep_field);
        self.halfmove_field = Some(halfmove_field);
        self.fullmove_field = Some(fullmove_field);
        self.sync_fields(cx);
    }

    fn sync_fields(&self, cx: &mut Context<Workspace>) {
        let fen = self.fen();
        if let Some(field) = self.fen_field.clone() {
            field.update(cx, |field, cx| field.set_text_quiet(fen, cx));
        }
        if let Some(field) = self.ep_field.clone() {
            field.update(cx, |field, cx| {
                field.set_text_quiet(self.en_passant.clone(), cx)
            });
        }
        if let Some(field) = self.halfmove_field.clone() {
            field.update(cx, |field, cx| {
                field.set_text_quiet(self.halfmove.clone(), cx)
            });
        }
        if let Some(field) = self.fullmove_field.clone() {
            field.update(cx, |field, cx| {
                field.set_text_quiet(self.fullmove.clone(), cx)
            });
        }
    }

    /// Applies the player's board image and orientation to the editor board.
    pub(crate) fn set_appearance(&mut self, board_image: Option<&'static str>, flipped: bool) {
        self.board_image = board_image;
        self.flipped = flipped;
    }

    fn load_fen(&mut self, fen: &str) {
        let pieces = position(fen);
        let mut board = [' '; 64];
        for (cell, piece) in board.iter_mut().zip(pieces) {
            *cell = piece;
        }
        let mut fields = fen.split_whitespace();
        let _placement = fields.next();
        let side = if fields.next() == Some("b") { 'b' } else { 'w' };
        let rights = fields.next().unwrap_or("-");
        let castling = [
            rights.contains('K'),
            rights.contains('Q'),
            rights.contains('k'),
            rights.contains('q'),
        ];
        self.board = board;
        self.side = side;
        self.castling = castling;
        self.en_passant = fields.next().unwrap_or("-").to_string();
        self.halfmove = fields.next().unwrap_or("0").to_string();
        self.fullmove = fields.next().unwrap_or("1").to_string();
        self.fen_error.clear();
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
        let ep = match self.en_passant.trim() {
            "" => "-",
            value => value,
        };
        let halfmove = match self.halfmove.trim() {
            "" => "0",
            value => value,
        };
        let fullmove = match self.fullmove.trim() {
            "" => "1",
            value => value,
        };
        format!(
            "{placement} {} {rights} {ep} {halfmove} {fullmove}",
            self.side
        )
    }

    fn clear_board(&mut self) {
        self.board = [' '; 64];
        self.side = 'w';
        self.castling = [false; 4];
        self.en_passant = "-".into();
        self.halfmove = "0".into();
        self.fullmove = "1".into();
    }

    fn reset(&mut self) {
        self.load_fen(&Tree::default().fen());
    }

    fn paint(&mut self, cell: usize) {
        if let Some(slot) = self.board.get_mut(cell) {
            *slot = self.brush.unwrap_or(' ');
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
        let validation = fen_editor::validate_fen(&fen);
        let valid = validation.is_ok();
        let status = match &validation {
            Ok(()) => t("Valid position").to_owned(),
            Err(error) => error.clone(),
        };
        let side = px(width.min(512.) / 8.);
        let mut board = div()
            .id("setup-board")
            .debug_selector(|| "setup-board".into())
            .relative()
            .flex()
            .flex_col()
            .size(side * 8.)
            .flex_none();
        if let Some(path) = self.board_image {
            board = board.child(img(path).absolute().inset_0().size_full());
        }
        for rank in 0..8usize {
            let mut row = div().flex().h(side);
            for file in 0..8usize {
                let i = index(rank * 8 + file, self.flipped);
                let piece = self.board[i];
                let name = square(i);
                let color = if (rank + file) % 2 == 0 {
                    colors.0
                } else {
                    colors.1
                };
                let mut tile = div()
                    .id(("setup-square", i))
                    .debug_selector(|| name.clone())
                    .role(gpui::Role::Button)
                    .aria_label(name.clone())
                    .relative()
                    .size(side)
                    .border_1()
                    .border_color(gpui::transparent_black())
                    .cursor_pointer()
                    .hover(|style| style.border_color(theme::primary()))
                    .when(self.board_image.is_none(), |tile| tile.bg(gpui::rgb(color)))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.setup_square_click(i, cx);
                    }));
                if piece != ' ' {
                    tile = tile.child(img(piece_path(piece_set, piece)).size(side));
                }
                row = row.child(tile);
            }
            board = board.child(row);
        }

        let palette_piece = |piece: char, cx: &mut Context<Workspace>| {
            let active = self.brush == Some(piece);
            let debug = format!("setup-piece-{piece}");
            div()
                .id(("setup-piece", piece as usize))
                .debug_selector(move || debug.clone())
                .role(gpui::Role::Button)
                .aria_label(format!("{} {piece}", t("Pieces")))
                .aria_selected(active)
                .tab_index(0)
                .focus(|s| s.border_color(theme::focus_ring()))
                .size(px(theme::scaled_font(44.)))
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(theme::RADIUS_SM))
                .border(px(if active { 2. } else { 1. }))
                .border_color(if active {
                    theme::primary()
                } else {
                    theme::border_subtle()
                })
                .bg(if active {
                    theme::primary_light()
                } else {
                    theme::surface()
                })
                .cursor_pointer()
                .hover(|style| style.bg(theme::surface_hover()))
                .child(img(piece_path(piece_set, piece)).size(px(theme::scaled_font(38.))))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.setup_brush(Some(piece), cx);
                }))
        };

        let erase_active = self.brush.is_none();
        let erase_button = button("Erase")
            .debug_selector(|| "setup-erase".into())
            .aria_selected(erase_active)
            .when(erase_active, |d| {
                d.bg(theme::primary_light()).border_color(theme::primary())
            })
            .on_click(cx.listener(|view, _, _, cx| view.setup_brush(None, cx)));

        let palette = div()
            .flex()
            .flex_col()
            .gap(px(theme::scaled_font(8.)))
            .child(section_label("Pieces"))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(theme::scaled_font(6.)))
                    .children(WHITE_PIECES.into_iter().map(|p| palette_piece(p, cx))),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(theme::scaled_font(6.)))
                    .children(BLACK_PIECES.into_iter().map(|p| palette_piece(p, cx))),
            )
            .child(div().flex().flex_wrap().gap(px(6.)).child(erase_button));

        let side_toggle = div()
            .flex()
            .flex_col()
            .gap(px(theme::scaled_font(6.)))
            .child(section_label("Side to move"))
            .child(
                div().flex().gap(px(6.)).children(
                    [
                        ('w', "White", "setup-side-w"),
                        ('b', "Black", "setup-side-b"),
                    ]
                    .map(|(side_value, label, debug)| {
                        let active = self.side == side_value;
                        button(label)
                            .debug_selector(move || debug.into())
                            .aria_selected(active)
                            .when(active, |d| {
                                d.bg(theme::primary_light()).border_color(theme::primary())
                            })
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.setup_side(side_value, cx);
                            }))
                    }),
                ),
            );

        const CASTLING: [(&str, usize, &str); 4] = [
            ("White O-O", 0, "setup-castle-K"),
            ("White O-O-O", 1, "setup-castle-Q"),
            ("Black O-O", 2, "setup-castle-k"),
            ("Black O-O-O", 3, "setup-castle-q"),
        ];
        let castling = div()
            .flex()
            .flex_col()
            .gap(px(theme::scaled_font(6.)))
            .child(section_label("Castling rights"))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(6.))
                    .content_start()
                    .children(CASTLING.into_iter().map(|(label, i, debug)| {
                        let active = self.castling[i];
                        button(label)
                            .debug_selector(move || debug.into())
                            .aria_selected(active)
                            .when(active, |d| {
                                d.bg(theme::primary_light()).border_color(theme::primary())
                            })
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.setup_castle(i, cx);
                            }))
                    })),
            );

        let field_box = |label: &'static str,
                         entity: Option<Entity<TextField>>,
                         value: &str,
                         debug: &'static str,
                         cx: &mut Context<Workspace>| {
            let mut boxed = div().flex().flex_col().gap(px(2.)).min_w_0().child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t(label)),
            );
            let content = match entity {
                Some(field) => div().child(field),
                None => div()
                    .debug_selector(move || debug.into())
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(value.to_string()),
            };
            boxed = boxed.child(content);
            let _ = cx;
            boxed
        };

        let fen_area = {
            let input = match self.fen_field.clone() {
                Some(field) => div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .child(field),
                None => div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .child(fen.clone()),
            };
            let mut area = div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .min_w_0()
                .child(section_label("FEN"))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .min_w_0()
                        .px(px(6.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(if self.fen_search.open {
                            theme::primary()
                        } else {
                            theme::border()
                        })
                        .bg(theme::surface())
                        .child(input),
                );
            if !self.fen_error.is_empty() {
                area = area.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::danger())
                        .child(self.fen_error.clone()),
                );
            }
            if self.fen_search.open {
                let results = self.fen_search.results.clone();
                let selected = self.fen_search.selected;
                let loading = self.fen_search.loading;
                let mut list = div()
                    .id("setup-fen-options")
                    .debug_selector(|| "setup-fen-options".into())
                    .role(gpui::Role::Menu)
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .p(px(4.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface())
                    .max_h(px(210.))
                    .overflow_y_scroll();
                if results.is_empty() {
                    if !loading {
                        list = list.child(
                            div()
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
                        let fen_text = opening.fen.clone();
                        list = list.child(
                            div()
                                .id(("setup-fen-option", index))
                                .debug_selector(move || format!("setup-fen-option-{index}"))
                                .role(gpui::Role::MenuItem)
                                .aria_label(name.clone())
                                .aria_selected(is_selected)
                                .tab_index(0)
                                .focus(|s| s.bg(theme::surface_hover()))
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
                                        .child(fen_text),
                                )
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    view.setup_fen_select(index, cx);
                                })),
                        );
                    }
                }
                area = area.child(list);
            }
            area
        };

        let fields = div()
            .flex()
            .flex_wrap()
            .items_start()
            .gap(px(theme::scaled_font(10.)))
            .min_w_0()
            .child(div().flex_1().min_w(px(100.)).child(field_box(
                "En passant",
                self.ep_field.clone(),
                &self.en_passant,
                "setup-en-passant",
                cx,
            )))
            .child(div().flex_1().min_w(px(100.)).child(field_box(
                "Halfmove clock",
                self.halfmove_field.clone(),
                &self.halfmove,
                "setup-halfmove",
                cx,
            )))
            .child(div().flex_1().min_w(px(100.)).child(field_box(
                "Fullmove number",
                self.fullmove_field.clone(),
                &self.fullmove,
                "setup-fullmove",
                cx,
            )));

        let actions = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .child(
                button("Start")
                    .debug_selector(|| "setup-start".into())
                    .on_click(cx.listener(|view, _, _, cx| view.setup_start(cx))),
            )
            .child(
                button("Empty")
                    .debug_selector(|| "setup-empty".into())
                    .on_click(cx.listener(|view, _, _, cx| view.setup_empty(cx))),
            )
            .child(
                button("Flip")
                    .debug_selector(|| "setup-flip".into())
                    .on_click(cx.listener(|view, _, _, cx| view.setup_flip(cx))),
            )
            .child(
                div()
                    .id("setup-apply")
                    .debug_selector(|| "setup-apply".into())
                    .role(gpui::Role::Button)
                    .aria_label(t("Apply position"))
                    .tab_index(0)
                    .px(px(theme::SPACE_MD))
                    .py(px(6.))
                    .rounded(px(theme::RADIUS_SM))
                    .cursor_pointer()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .text_color(theme::text_bright())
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
                    .child(t("Apply position"))
                    .on_click(cx.listener(|view, _, _, cx| view.setup_apply(cx))),
            )
            .child(
                button("Cancel")
                    .debug_selector(|| "setup-cancel".into())
                    .on_click(cx.listener(|view, _, _, cx| view.setup_cancel(cx))),
            );

        let controls = div()
            .flex()
            .flex_col()
            .gap(px(theme::scaled_font(14.)))
            .child(palette)
            .child(side_toggle)
            .child(castling)
            .child(fields)
            .child(fen_area)
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(if valid {
                        theme::success()
                    } else {
                        theme::danger()
                    })
                    .child(status),
            )
            .child(actions);

        div()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .gap(px(theme::SPACE_LG))
            .p(px(theme::SPACE_MD))
            .child(div().flex_none().child(board))
            .child(
                div()
                    .id("setup-controls")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(controls),
            )
    }
}

fn section_label(label: &'static str) -> Div {
    div()
        .text_size(px(theme::scaled_font(theme::FONT_SM)))
        .font_weight(theme::WEIGHT_SEMIBOLD)
        .text_color(theme::text())
        .child(t(label))
}

impl Workspace {
    pub(crate) fn setup_sync_fields(&mut self, cx: &mut Context<Self>) {
        self.setup_board.sync_fields(cx);
    }

    fn setup_clear_error(&mut self) {
        self.setup_board.fen_error.clear();
        self.message.clear();
    }

    pub(crate) fn setup_square_click(&mut self, cell: usize, cx: &mut Context<Self>) {
        self.setup_board.paint(cell);
        self.setup_clear_error();
        self.setup_sync_fields(cx);
        cx.notify();
    }

    pub(crate) fn setup_brush(&mut self, brush: Option<char>, cx: &mut Context<Self>) {
        self.setup_board.brush = brush;
        self.message.clear();
        cx.notify();
    }

    pub(crate) fn setup_side(&mut self, side: char, cx: &mut Context<Self>) {
        self.setup_board.side = if side == 'b' { 'b' } else { 'w' };
        self.setup_clear_error();
        self.setup_sync_fields(cx);
        cx.notify();
    }

    pub(crate) fn setup_castle(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(slot) = self.setup_board.castling.get_mut(index) {
            *slot = !*slot;
        }
        self.setup_clear_error();
        self.setup_sync_fields(cx);
        cx.notify();
    }

    pub(crate) fn setup_start(&mut self, cx: &mut Context<Self>) {
        self.setup_board.reset();
        self.setup_clear_error();
        self.setup_board.fen_search.reset();
        self.setup_sync_fields(cx);
        cx.notify();
    }

    pub(crate) fn setup_empty(&mut self, cx: &mut Context<Self>) {
        self.setup_board.clear_board();
        self.setup_board.brush = None;
        self.setup_clear_error();
        self.setup_board.fen_search.reset();
        self.setup_sync_fields(cx);
        cx.notify();
    }

    pub(crate) fn setup_flip(&mut self, cx: &mut Context<Self>) {
        self.setup_board.flipped = !self.setup_board.flipped;
        cx.notify();
    }

    pub(crate) fn setup_cancel(&mut self, cx: &mut Context<Self>) {
        self.page = Page::Board;
        self.message.clear();
        cx.notify();
    }

    pub(crate) fn setup_ep_changed(&mut self, text: String, cx: &mut Context<Self>) {
        self.setup_board.en_passant = text.trim().to_ascii_lowercase();
        self.setup_board.fen_error.clear();
        self.message.clear();
        if let Some(field) = self.setup_board.fen_field.clone() {
            let fen = self.setup_board.fen();
            field.update(cx, |field, cx| field.set_text_quiet(fen, cx));
        }
        cx.notify();
    }

    pub(crate) fn setup_halfmove_changed(&mut self, text: String, cx: &mut Context<Self>) {
        self.setup_board.halfmove = text.trim().to_string();
        self.setup_board.fen_error.clear();
        self.message.clear();
        if let Some(field) = self.setup_board.fen_field.clone() {
            let fen = self.setup_board.fen();
            field.update(cx, |field, cx| field.set_text_quiet(fen, cx));
        }
        cx.notify();
    }

    pub(crate) fn setup_fullmove_changed(&mut self, text: String, cx: &mut Context<Self>) {
        self.setup_board.fullmove = text.trim().to_string();
        self.setup_board.fen_error.clear();
        self.message.clear();
        if let Some(field) = self.setup_board.fen_field.clone() {
            let fen = self.setup_board.fen();
            field.update(cx, |field, cx| field.set_text_quiet(fen, cx));
        }
        cx.notify();
    }

    pub(crate) fn setup_fen_changed(&mut self, text: String, cx: &mut Context<Self>) {
        self.setup_board
            .fen_search
            .schedule(text, cx, |view, generation, query, results, cx| {
                view.setup_fen_results(generation, query, results, cx);
            });
        self.setup_board.fen_error.clear();
        cx.notify();
    }

    fn setup_fen_results(
        &mut self,
        generation: u64,
        query: String,
        results: Vec<OutOpening>,
        cx: &mut Context<Self>,
    ) {
        if self
            .setup_board
            .fen_search
            .apply_results(generation, &query, results)
        {
            cx.notify();
        }
    }

    pub(crate) fn setup_fen_navigate(&mut self, delta: i8, cx: &mut Context<Self>) {
        self.setup_board.fen_search.navigate(delta);
        cx.notify();
    }

    pub(crate) fn setup_fen_select(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(opening) = self.setup_board.fen_search.results.get(index).cloned() else {
            return;
        };
        self.setup_load_fen_text(opening.fen, cx);
    }

    fn setup_load_fen_text(&mut self, fen: String, cx: &mut Context<Self>) {
        self.setup_board.load_fen(&fen);
        self.setup_board.fen_search.reset();
        self.setup_clear_error();
        self.setup_sync_fields(cx);
        cx.notify();
    }

    pub(crate) fn setup_fen_enter(&mut self, _window: &mut gpui::Window, cx: &mut Context<Self>) {
        if let Some(opening) = self.setup_board.fen_search.selected_result().cloned() {
            self.setup_load_fen_text(opening.fen, cx);
            return;
        }
        let raw = self
            .setup_board
            .fen_field
            .as_ref()
            .map(|field| field.read(cx).text())
            .unwrap_or_else(|| self.setup_board.fen());
        let fen = raw.trim().to_string();
        if fen.is_empty() {
            self.setup_board.fen_error = t("Invalid FEN").to_owned();
            self.setup_board.fen_search.close();
            cx.notify();
            return;
        }
        match fen_editor::validate_fen(&fen) {
            Ok(()) => self.setup_load_fen_text(fen, cx),
            Err(error) => {
                self.setup_board.fen_error = error;
                self.setup_board.fen_search.close();
                cx.notify();
            }
        }
    }

    pub(crate) fn setup_fen_escape(&mut self, cx: &mut Context<Self>) {
        if self.setup_board.fen_search.open {
            self.setup_board.fen_search.close();
            self.setup_board.fen_search.results.clear();
            cx.notify();
        } else {
            self.setup_board.fen_error.clear();
            self.setup_sync_fields(cx);
            cx.notify();
        }
    }

    pub(crate) fn setup_apply(&mut self, cx: &mut Context<Self>) {
        let fen = self.setup_board.fen();
        match fen_editor::validate_fen(&fen) {
            Ok(()) => match Tree::from_fen(&fen) {
                Ok(mut tree) => {
                    if self.setup_board.flipped {
                        let _ = tree.set_tag("Orientation", "black");
                    }
                    let mut doc = Document::from_setup(tree);
                    doc.flipped = self.setup_board.flipped;
                    self.message.clear();
                    self.add_tab(doc, cx);
                }
                Err(error) => {
                    self.message = error.to_string();
                    cx.notify();
                }
            },
            Err(error) => {
                self.setup_board.fen_error = error.clone();
                self.message = error;
                cx.notify();
            }
        }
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

    #[test]
    fn preserves_en_passant_clocks_and_flip_on_edits() {
        let mut setup = Setup::new("4k3/8/8/3pP3/8/8/8/4K3 w - d6 4 12");
        assert_eq!(setup.en_passant, "d6");
        assert_eq!(setup.halfmove, "4");
        assert_eq!(setup.fullmove, "12");
        setup.paint(index(36, false));
        assert_eq!(setup.fen(), "4k3/8/8/3pP3/4P3/8/8/4K3 w - d6 4 12");
        setup.flipped = true;
        assert!(setup.flipped);
        setup.side = 'b';
        assert_eq!(setup.fen(), "4k3/8/8/3pP3/4P3/8/8/4K3 b - d6 4 12");
    }

    #[test]
    fn validation_reports_explanatory_errors() {
        let empty = fen_editor::validate_fen("8/8/8/8/8/8/8/8 w - - 0 1").unwrap_err();
        assert!(empty.contains("Empty board"), "{empty}");

        let kings = fen_editor::validate_fen("8/8/8/8/8/8/8/4K3 w - - 0 1").unwrap_err();
        assert!(kings.contains("kings"), "{kings}");

        let pawns = fen_editor::validate_fen("4k3/8/8/8/8/8/8/P3K3 w - - 0 1").unwrap_err();
        assert!(pawns.contains("Pawns on backrank"), "{pawns}");

        let castle = fen_editor::validate_fen("4k3/8/8/8/8/8/8/4K3 w K - 0 1").unwrap_err();
        assert!(castle.contains("castling"), "{castle}");

        let ep = fen_editor::validate_fen("4k3/8/8/8/8/8/8/4K3 w - e6 0 1").unwrap_err();
        assert!(ep.contains("en passant"), "{ep}");

        assert!(fen_editor::validate_fen(Tree::default().fen().as_str()).is_ok());
        let bad_half = fen_editor::validate_fen("4k3/8/8/8/8/8/8/4K3 w - - nope 1").unwrap_err();
        assert!(bad_half.contains("halfmove"), "{bad_half}");
        let bad_full = fen_editor::validate_fen("4k3/8/8/8/8/8/8/4K3 w - - 0 nope").unwrap_err();
        assert!(bad_full.contains("fullmove"), "{bad_full}");
    }

    fn click_id(cx: &mut gpui::VisualTestContext, id: &'static str) {
        let bounds = cx
            .debug_bounds(id)
            .unwrap_or_else(|| panic!("missing bounds for {id}"));
        cx.simulate_click(bounds.center(), Default::default());
        cx.run_until_parked();
    }

    fn wait_for_opening_results(cx: &mut gpui::VisualTestContext, workspace: &Entity<Workspace>) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            cx.executor()
                .advance_clock(std::time::Duration::from_millis(25));
            cx.run_until_parked();
            let done = workspace.read_with(cx, |view, _| {
                !view.setup_board.fen_search.loading
                    && !view.setup_board.fen_search.results.is_empty()
            });
            if done {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "opening search timed out"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[gpui::test]
    fn setup_editor_controls_validation_and_apply(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            doc.update(cx, |doc, _| doc.new_tab = false);
            let mut board = Setup::new(&Tree::default().fen());
            board.attach_inputs(cx);
            board.set_appearance(Some("board/wood.jpg"), false);
            view.setup_board = board;
            view.page = Page::Setup;
            cx.notify();
        });
        cx.run_until_parked();
        for id in [
            "setup-board",
            "setup-fen-input",
            "setup-en-passant",
            "setup-halfmove",
            "setup-fullmove",
            "setup-side-w",
            "setup-side-b",
            "setup-castle-K",
            "setup-castle-Q",
            "setup-castle-k",
            "setup-castle-q",
            "setup-piece-P",
            "setup-erase",
            "setup-empty",
            "setup-start",
            "setup-flip",
            "setup-apply",
            "setup-cancel",
        ] {
            assert!(cx.debug_bounds(id).is_some(), "missing setup control {id}");
        }
        // Place a piece from the palette and erase it with the eraser tool.
        click_id(cx, "setup-piece-Q");
        click_id(cx, "e5");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.setup_board.board[index(28, false)], 'Q');
            assert!(view.setup_board.fen().contains("4Q3"));
            cx.notify();
        });
        click_id(cx, "setup-erase");
        click_id(cx, "e5");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.setup_board.board[index(28, false)], ' ');
            assert_eq!(view.setup_board.fen(), Tree::default().fen());
            cx.notify();
        });

        // Side to move, castling rights, en passant and move clocks update FEN.
        click_id(cx, "setup-side-b");
        click_id(cx, "setup-castle-K");
        let ep = cx.debug_bounds("setup-en-passant").unwrap().center();
        cx.simulate_click(ep, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("d6");
        let half = cx.debug_bounds("setup-halfmove").unwrap().center();
        cx.simulate_click(half, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("4");
        let full = cx.debug_bounds("setup-fullmove").unwrap().center();
        cx.simulate_click(full, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("12");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.setup_board.side, 'b');
            assert!(!view.setup_board.castling[0]);
            assert_eq!(view.setup_board.en_passant, "d6");
            assert_eq!(view.setup_board.halfmove, "4");
            assert_eq!(view.setup_board.fullmove, "12");
            let fen = view.setup_board.fen();
            assert!(fen.contains(" b Qkq "), "{fen}");
            assert!(fen.ends_with(" d6 4 12"), "{fen}");
            cx.notify();
        });

        // Clear the en passant square again so the position is legal, then
        // flip, apply and start analysis from the new tab.
        let ep = cx.debug_bounds("setup-en-passant").unwrap().center();
        cx.simulate_click(ep, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("-");
        cx.run_until_parked();
        click_id(cx, "setup-flip");
        workspace.update(cx, |view, _| assert!(view.setup_board.flipped));
        let before_tabs = workspace.read_with(cx, |view, _| view.documents.len());
        click_id(cx, "setup-apply");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), before_tabs + 1);
            assert_eq!(view.page, Page::Board);
            let doc = view.documents[view.game].read(cx);
            assert!(doc.flipped);
            assert_eq!(
                doc.tree.fen(),
                "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b Qkq - 4 12"
            );
            assert!(
                doc.tree
                    .tags()
                    .iter()
                    .any(|(key, value)| key == "Orientation" && value == "black")
            );
        });

        // Empty board is rejected with an explanatory error instead of a tab.
        workspace.update(cx, |view, cx| {
            let mut board = Setup::new(&Tree::default().fen());
            board.attach_inputs(cx);
            view.setup_board = board;
            view.page = Page::Setup;
            cx.notify();
        });
        cx.run_until_parked();
        let before_tabs = workspace.read_with(cx, |view, _| view.documents.len());
        click_id(cx, "setup-empty");
        workspace.update(cx, |view, _| {
            assert!(view.setup_board.fen().starts_with("8/8/8/8/8/8/8/8"))
        });
        click_id(cx, "setup-apply");
        workspace.update(cx, |view, _| {
            assert_eq!(view.documents.len(), before_tabs);
            assert!(view.message.contains("Empty board"), "{}", view.message);
        });
        click_id(cx, "setup-start");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.setup_board.fen(), Tree::default().fen());
            cx.notify();
        });
        click_id(cx, "setup-cancel");
        workspace.update(cx, |view, _| assert_eq!(view.page, Page::Board));
        let _ = before_tabs;
    }

    #[gpui::test]
    fn setup_fen_field_autocomplete_escape_and_invalid_fen(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        workspace.update(cx, |view, cx| {
            let doc = view.documents[view.game].clone();
            doc.update(cx, |doc, _| doc.new_tab = false);
            let mut board = Setup::new(&Tree::default().fen());
            board.attach_inputs(cx);
            view.setup_board = board;
            view.page = Page::Setup;
            cx.notify();
        });
        cx.run_until_parked();
        let field = cx.debug_bounds("setup-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("bongcloud");
        wait_for_opening_results(cx, &workspace);
        let expected = workspace.read_with(cx, |view, _| {
            assert!(view.setup_board.fen_search.open);
            assert!(
                view.setup_board
                    .fen_search
                    .results
                    .iter()
                    .any(|opening| opening.name == "Bongcloud Attack")
            );
            view.setup_board.fen_search.results[0].fen.clone()
        });
        assert!(cx.debug_bounds("setup-fen-options").is_some());
        assert!(cx.debug_bounds("setup-fen-option-0").is_some());
        cx.simulate_keystrokes("down");
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert_eq!(view.setup_board.fen_search.selected, Some(0));
        });
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.setup_board.fen(), expected);
            assert!(!view.setup_board.fen_search.open);
            assert_eq!(
                view.setup_board.fen_field.as_ref().unwrap().read(cx).text(),
                expected
            );
        });

        // Escape closes suggestions; invalid FEN reports an error and keeps
        // the previous position.
        let field = cx.debug_bounds("setup-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("bongcloud");
        wait_for_opening_results(cx, &workspace);
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert!(!view.setup_board.fen_search.open);
            assert_eq!(view.setup_board.fen(), expected);
            cx.notify();
        });
        let field = cx.debug_bounds("setup-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("8/8/8/8/8/8/8/8 w - - 0 1");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(view.setup_board.fen_error.contains("Empty board"));
            assert_eq!(view.setup_board.fen(), expected);
        });
        // Clicking a result selects it too.
        let field = cx.debug_bounds("setup-fen-input").unwrap().center();
        cx.simulate_click(field, Default::default());
        cx.simulate_keystrokes(shortcut!("a"));
        cx.simulate_input("bongcloud");
        wait_for_opening_results(cx, &workspace);
        click_id(cx, "setup-fen-option-0");
        workspace.update(cx, |view, _| {
            assert_eq!(view.setup_board.fen(), expected);
        });
    }

    #[test]
    fn opening_search_is_limited_and_keyboard_navigation_wraps() {
        let mut state = FenSearchState::default();
        let results = fen_editor::search_openings("bongcloud");
        assert!(!results.is_empty());
        assert!(results.iter().any(|item| item.name == "Bongcloud Attack"));
        let generation = state.generation;
        assert!(!state.apply_results(generation, "wrong", results.clone()));
        state.generation += 1;
        state.query = "bongcloud".into();
        assert!(state.apply_results(state.generation, "bongcloud", results));
        assert!(state.results.len() <= fen_editor::MAX_OPENING_RESULTS);
        assert!(state.selected_result().is_none());
        state.navigate(1);
        assert_eq!(state.selected, Some(0));
        state.navigate(-1);
        assert_eq!(state.selected, Some(state.results.len() - 1));
        state.navigate(1);
        assert_eq!(state.selected, Some(0));
        state.close();
        assert!(state.selected_result().is_none());
    }
}

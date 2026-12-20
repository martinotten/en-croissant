//! Board page: board, player rows, panel tabs, inline move list and action strip.

use crate::board::{index, piece_path, position, square};
use crate::i18n::text as t;
use crate::report;
use crate::shapes;
use crate::theme::{self, PieceSet};
use crate::ui::{activate_with_key, button, icon, icon_button, panel};
use crate::{
    Back, BoardSetup, Compare, CopyFen, DeleteMove, ExportImage, Flip, Forward, GoEnd, GoStart,
    New, Open, PanelTab, Promote, Redo, Save, SaveAs, ShowReport, Start, Stop, Undo, Workspace,
};
use ec_domain::Tree;
use gpui::{
    AnyElement, Context, CursorStyle, Div, IntoElement, MouseButton, Render, Window, div, img,
    prelude::*, px, rgb,
};

impl Workspace {
    pub(crate) fn board(&self, width: f32, cx: &mut Context<Self>) -> impl IntoElement {
        let tree = self.tree(cx);
        let nodes = tree.nodes();
        let current = tree.current();
        let shapes = shapes::read(&nodes[current].comments);
        let flipped = self.documents[self.game].read(cx).flipped;
        let pieces = position(&self.tree(cx).fen());
        let legal = self.tree(cx).legal_moves();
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
        let mut board = div()
            .relative()
            .flex()
            .flex_col()
            .size(px(width))
            .flex_none();
        for rank in 0..8 {
            let mut row = div().flex().h(side);
            for file in 0..8 {
                let i = index(rank * 8 + file, flipped);
                let name = square(i);
                let piece = pieces[i];
                let base = if (rank + file) % 2 == 0 { light } else { dark };
                let is_selected = selected == Some(i);
                let is_last = last_move.is_some_and(|(from, to)| from == i || to == i);
                let target = show_dests
                    && selected.is_some_and(|from| {
                        legal.iter().any(|m| m.starts_with(&(square(from) + &name)))
                    });
                let color =
                    if let Some(mark) = shapes.iter().rev().find(|s| s.from == i && s.to == i) {
                        mark.color
                    } else if is_selected {
                        theme::mix(base, theme::BLUE_5, theme::SELECTED_ALPHA)
                    } else if is_last {
                        theme::mix(base, theme::BLUE_5, theme::LAST_MOVE_ALPHA)
                    } else {
                        base
                    };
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
                    .bg(rgb(color))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |view, event: &gpui::MouseDownEvent, window, cx| {
                            view.focus.focus(window, cx);
                            let m = event.modifiers;
                            let color = if m.shift {
                                'R'
                            } else if m.alt {
                                'B'
                            } else if m.control || m.platform {
                                'Y'
                            } else {
                                'G'
                            };
                            view.drawing = Some((i, color));
                        }),
                    )
                    .on_mouse_up(
                        MouseButton::Right,
                        cx.listener(move |view, _, _, cx| {
                            if let Some((from, color)) = view.drawing.take() {
                                view.change(
                                    |tree| tree.toggle_shape(color, &square(from), &square(i)),
                                    cx,
                                );
                            }
                        }),
                    );
                if target {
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
                    tile = tile.child(mark);
                }
                if piece != ' ' {
                    tile = tile.child(img(piece_path(piece_set, piece)).size_full());
                }
                tile = tile
                    .when(legal.iter().any(|m| m.starts_with(&name)), |tile| {
                        tile.on_drag(drag, |drag, _, _, cx| cx.new(|_| *drag))
                    })
                    .on_drop(cx.listener(move |view, drag: &Dragged, window, cx| {
                        view.focus.focus(window, cx);
                        if drag.generation == view.generation {
                            view.selected = Some(drag.from);
                            view.click(i, cx);
                        }
                    }))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.click(i, cx);
                    }));
                row = row.child(tile);
            }
            board = board.child(row);
        }
        board.child(shapes::arrows(shapes, flipped))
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
                .text_size(px(theme::FONT_MD))
                .font_weight(theme::WEIGHT_BOLD)
                .text_color(theme::text())
                .truncate()
                .child(name),
        );
    }
    if let Some(elo) = elo {
        row = row.child(
            div()
                .text_size(px(theme::FONT_XS))
                .text_color(theme::dimmed())
                .child(format!("({elo})")),
        );
    }
    row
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
    /// Vertical icon action strip, like Tauri's GameNotation controls.
    pub(crate) fn board_toolbar(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let split = self.comparison.is_some();
        let has_engine = self.documents[self.game].read(cx).engine.is_some();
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
        action!("new", "file-plus", "New", New, new_game, "action-new");
        action!("open", "folder-open", "Open", Open, open, "action-open");
        action!("save", "device-floppy", "Save", Save, save, "action-save");
        action!(
            "save-as",
            "copy",
            "Save As…",
            SaveAs,
            save_as,
            "action-save-as"
        );
        if self.documents[self.game]
            .read(cx)
            .database
            .as_ref()
            .is_some_and(|origin| origin.managed)
        {
            bar = bar.child(
                icon_button("save-database", "database", "Save to database", false, 28.)
                    .debug_selector(|| "action-save-database".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.save_document_to_database(cx);
                    })),
            );
        }
        action!(
            "setup",
            "edit",
            "Setup",
            BoardSetup,
            board_setup,
            "action-setup"
        );
        action!(
            "report",
            "target",
            "Report",
            ShowReport,
            show_report,
            "action-report"
        );
        if split {
            action!(
                "compare",
                "arrows-exchange",
                "Join",
                Compare,
                compare,
                "action-compare"
            );
        } else {
            action!(
                "compare",
                "arrows-exchange",
                "Split",
                Compare,
                compare,
                "action-compare"
            );
        }
        action!("undo", "arrow-back-up", "Undo", Undo, undo, "action-undo");
        action!(
            "redo",
            "arrow-forward-up",
            "Redo",
            Redo,
            redo,
            "action-redo"
        );
        action!("flip", "switch-vertical", "Flip", Flip, flip, "action-flip");
        if has_engine {
            action!("engine", "player-stop", "Stop", Stop, stop, "action-engine");
        } else {
            action!("engine", "cpu", "Engine…", Start, start, "action-engine");
        }
        bar
    }

    pub(crate) fn analysis_panel(&self, cx: &mut Context<Self>) -> Div {
        let mut tabs = div()
            .id("analysis-subtabs")
            .flex()
            .items_center()
            .gap(px(4.))
            .flex_none()
            .min_w_0()
            .border_b_1()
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
        ] {
            let active = self.analysis_tab == tab;
            let item = div()
                .id(debug)
                .debug_selector(move || debug.into())
                .role(gpui::Role::Tab)
                .aria_label(t(label))
                .aria_selected(active)
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .h(px(34.))
                .px(px(theme::SPACE_SM))
                .cursor_pointer()
                .text_size(px(theme::FONT_SM))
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
                .child(t(label));
            let item = activate_with_key(item, cx, move |view, _, cx| {
                view.analysis_tab = tab;
                cx.notify();
            })
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.analysis_tab = tab;
                cx.notify();
            }));
            tabs = tabs.child(item);
        }
        let panel = div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(tabs);
        if self.analysis_tab == crate::review::AnalysisTab::Report {
            return panel.child(self.report_panel(cx));
        }
        let (has_engine, active_path, engine_name) = {
            let doc = self.documents[self.game].read(cx);
            let active_path = doc.engine.clone();
            let engine_name = active_path
                .as_ref()
                .and_then(|path| self.engine_name_for_path(path));
            (doc.engine.is_some(), active_path, engine_name)
        };
        let mut chooser = div().flex().flex_wrap().items_center().gap(px(4.));
        if self.engines.is_empty() {
            chooser = chooser.child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(t("No engines saved")),
            );
        }
        for (index, engine) in self.engines.iter().enumerate() {
            let active = active_path.as_ref() == Some(&engine.path);
            let path = engine.path.clone();
            let label = if engine.name.is_empty() {
                engine.file_name()
            } else {
                engine.name.clone()
            };
            chooser = chooser.child(
                div()
                    .id(("analysis-engine", index))
                    .debug_selector(move || format!("analysis-engine-{index}"))
                    .role(gpui::Role::Button)
                    .aria_label(label.clone())
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|style| style.border_color(theme::focus_ring()))
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if active {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .text_size(px(theme::FONT_XS))
                    .text_color(if active {
                        theme::primary_light_text()
                    } else {
                        theme::text()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .truncate()
                    .child(label)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.set_engine(Some(path.clone()), cx);
                    })),
            );
        }
        let mut controls = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .text_size(px(theme::FONT_SM))
            .child(
                button("Choose engine…")
                    .debug_selector(|| "analysis-choose-engine".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.start(&Start, window, cx);
                    })),
            )
            .child(
                button("Manage engines")
                    .debug_selector(|| "analysis-manage-engines".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.navigate_sidebar(crate::Page::Engines, cx);
                    })),
            );
        if has_engine {
            controls =
                controls.child(button("Stop").on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.stop(&Stop, window, cx);
                })));
        }
        if let Some(name) = engine_name {
            controls = controls.child(
                div()
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(name),
            );
        }
        panel.child(
            div()
                .flex()
                .flex_col()
                .gap(px(theme::SPACE_SM))
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::dimmed())
                        .child(t("Engine")),
                )
                .child(chooser)
                .child(controls)
                .child(
                    div()
                        .id("pv")
                        .debug_selector(|| "pv".into())
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .flex_1()
                        .min_h(px(60.))
                        .min_w_0()
                        .overflow_y_scroll()
                        .children(self.evaluation.lines().map(|line| {
                            div()
                                .text_size(px(theme::FONT_SM))
                                .text_color(theme::text())
                                .child(line.to_owned())
                        })),
                ),
        )
    }

    pub(crate) fn annotate_panel(&self, cx: &mut Context<Self>) -> Div {
        let mut controls = div()
            .flex()
            .flex_wrap()
            .gap(px(8.))
            .text_size(px(theme::FONT_SM));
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
            );
        let mut glyphs = div()
            .flex()
            .flex_wrap()
            .gap(px(6.))
            .text_size(px(theme::FONT_SM));
        for (nag, label) in [
            (1, "!"),
            (2, "?"),
            (3, "!!"),
            (4, "??"),
            (5, "!?"),
            (6, "?!"),
        ] {
            glyphs = glyphs.child(button(label).h(px(28.)).px(px(8.)).on_click(cx.listener(
                move |view, _, _, cx| {
                    view.change(
                        |tree| {
                            tree.annotate(nag);
                        },
                        cx,
                    );
                },
            )));
        }
        glyphs = glyphs.child(
            button("Clear marks")
                .h(px(28.))
                .px(px(8.))
                .on_click(cx.listener(|view, _, _, cx| view.change(Tree::clear_shapes, cx))),
        );
        div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0()
            .child(controls)
            .child(glyphs)
            .child(
                div()
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::dimmed())
                    .child(t("Comment")),
            )
            .child(self.editor.clone())
    }

    pub(crate) fn info_panel(&self, cx: &mut Context<Self>) -> Div {
        let (games, source, active_game) = {
            let doc = self.documents[self.game].read(cx);
            let games = doc.source.as_ref().map_or(0, |file| file.len());
            (games, doc.source.clone(), doc.index)
        };
        let (fen, result, tags) = {
            let tree = self.tree(cx);
            (tree.fen(), tree.result().to_owned(), tree.tags().to_vec())
        };
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .flex_1()
            .min_h_0();
        if games > 1 {
            let labels: Vec<String> = source
                .as_ref()
                .map(|source| (0..games).map(|i| source.label(i)).collect())
                .unwrap_or_default();
            let mut list = div()
                .id("games-list")
                .debug_selector(|| "games-list".into())
                .flex()
                .flex_none()
                .flex_col()
                .gap(px(2.))
                .h(px(100.))
                .overflow_y_scroll();
            for (i, label) in labels.into_iter().enumerate() {
                list = list.child(
                    div()
                        .id(("game", i))
                        .debug_selector(move || format!("game-{i}"))
                        .role(gpui::Role::Button)
                        .tab_index(0)
                        .aria_label(label.clone())
                        .flex_none()
                        .h(px(26.))
                        .px(px(8.))
                        .rounded(px(theme::RADIUS_SM))
                        .flex()
                        .items_center()
                        .truncate()
                        .cursor_pointer()
                        .text_size(px(theme::FONT_SM))
                        .hover(|d| d.bg(theme::surface_hover()))
                        .when(i == active_game, |d| d.bg(theme::primary_light()))
                        .child(label)
                        .on_click(cx.listener(move |view, _, _, cx| {
                            let tab = view.game;
                            view.request_switch_game_at(tab, i, cx);
                        })),
                );
            }
            panel = panel
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::dimmed())
                        .child(t("Games ({games})").replace("{games}", &games.to_string())),
                )
                .child(list);
        }
        let value = |name: &str| {
            tags.iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
                .unwrap_or_else(|| "—".into())
        };
        let elo = |name: &str| {
            tags.iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.trim_start_matches('+').to_owned())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "—".into())
        };
        let mut fields = vec![
            (t("White"), value("White")),
            (t("Black"), value("Black")),
            (t("Event"), value("Event")),
            (t("Date"), value("Date")),
            (t("Round"), value("Round")),
            (t("Result"), result),
            (t("White Elo"), elo("WhiteElo")),
            (t("Black Elo"), elo("BlackElo")),
        ];
        if let Some(origin) = self.documents[self.game].read(cx).database.clone() {
            fields.push((
                t("Database"),
                if origin.managed {
                    format!("{} · {}", origin.title, t("editable"))
                } else {
                    format!("{} · {}", origin.title, t("read-only"))
                },
            ));
        }
        let mut header = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .text_size(px(theme::FONT_SM));
        for (label, value) in fields {
            header = header.child(
                div()
                    .flex()
                    .gap(px(12.))
                    .child(
                        div()
                            .w(px(84.))
                            .flex_none()
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .child(label),
                    )
                    .child(div().min_w_0().truncate().child(value)),
            );
        }
        panel.child(header).child(
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::dimmed())
                        .child(t("FEN")),
                )
                .child(
                    div()
                        .px(px(10.))
                        .py(px(8.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(theme::surface())
                        .text_size(px(theme::FONT_XS))
                        .text_color(theme::text())
                        .child(fen),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(px(8.))
                        .child(
                            button("Copy FEN").on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.copy_fen(&CopyFen, window, cx);
                            })),
                        )
                        .child(button("SVG").on_click(cx.listener(|view, _, window, cx| {
                            view.focus.focus(window, cx);
                            view.image(&ExportImage, window, cx);
                        }))),
                ),
        )
    }

    pub(crate) fn top_panel(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let mut tab_specs = vec![
            (
                PanelTab::Analysis,
                "Analysis",
                "zoom-check",
                "panel-tab-analysis",
            ),
            (
                PanelTab::Annotate,
                "Annotate",
                "notes",
                "panel-tab-annotate",
            ),
            (PanelTab::Info, "Info", "info-circle", "panel-tab-info"),
        ];
        if self.practice_is_repertoire_active(cx) {
            tab_specs.push((
                PanelTab::Practice,
                "Practice",
                "target",
                "panel-tab-practice",
            ));
        }
        tab_specs.push((
            PanelTab::Database,
            "Database",
            "database",
            "panel-tab-database",
        ));
        let mut tabs = div()
            .id("top-panel-tabs")
            .flex()
            .items_center()
            .flex_none()
            .min_w_0()
            .overflow_x_scroll()
            .border_b_1()
            .border_color(theme::border())
            .text_size(px(theme::FONT_SM));
        for (tab, label, icon_name, debug) in tab_specs {
            let active = self.panel_tab == tab;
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
                    .flex_none()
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
                    .child(t(label))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.panel_tab = tab;
                        if tab == PanelTab::Practice {
                            view.practice_ensure_for_active(cx);
                        }
                        view.sync_database_panel(cx);
                        view.mark_session_dirty(cx);
                        cx.notify();
                    })),
            );
        }
        let body: gpui::AnyElement = match self.panel_tab {
            PanelTab::Analysis => self.analysis_panel(cx).into_any_element(),
            PanelTab::Annotate => self.annotate_panel(cx).into_any_element(),
            PanelTab::Info => self.info_panel(cx).into_any_element(),
            PanelTab::Practice => self.practice_panel(cx).into_any_element(),
            PanelTab::Database => self.database_panel(cx).into_any_element(),
        };
        panel()
            .id("top-panel")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(tabs)
            .child(
                div()
                    .id("top-panel-body")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .overflow_y_scroll()
                    .p(px(theme::SPACE_MD))
                    .child(body),
            )
    }

    pub(crate) fn moves_panel(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let (tokens, current, result, starting_comments) = {
            let tree = self.tree(cx);
            let current = tree.current();
            let comments =
                ec_domain::comment_text(&tree.nodes()[current].starting_comments.join(" "));
            (
                inline_moves_with(tree, self.notation_symbols()),
                current,
                tree.result().to_owned(),
                comments,
            )
        };
        let blurred = self.documents[self.game].read(cx).notation_blurred;
        let mut list = div()
            .id("move-list")
            .debug_selector(|| "move-list".into())
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(2.))
            .text_size(px(theme::FONT_SM))
            .text_color(theme::text());
        for token in tokens {
            match token.id {
                None => {
                    list = list.child(
                        div()
                            .px(px(2.))
                            .text_color(theme::dimmed())
                            .child(token.text),
                    );
                }
                Some(id) => {
                    let selected = id == current;
                    list = list.child(
                        div()
                            .id(("move", id))
                            .debug_selector(move || format!("move-{id}"))
                            .role(gpui::Role::Button)
                            .aria_label(token.aria)
                            .aria_selected(selected)
                            .tab_index(0)
                            .focus(|s| s.bg(theme::surface_hover()))
                            .px(px(5.))
                            .py(px(3.))
                            .rounded(px(theme::RADIUS_SM))
                            .cursor_pointer()
                            .when(selected, |d| d.bg(theme::surface_hover()))
                            .hover(|d| d.bg(theme::surface_hover()))
                            .when_some(
                                token.quality.and_then(theme::annotation_color),
                                |d, color| d.text_color(color),
                            )
                            .child(token.text)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.navigate(
                                    |tree| {
                                        tree.select(id);
                                    },
                                    cx,
                                );
                            })),
                    );
                }
            }
        }
        let mut notation = div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(
                div()
                    .id("moves-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(theme::SPACE_SM))
                    .child(list),
            );
        if !starting_comments.is_empty() {
            notation = notation.child(
                div()
                    .px(px(theme::SPACE_SM))
                    .pb(px(6.))
                    .text_size(px(theme::FONT_XS))
                    .text_color(theme::dimmed())
                    .child(starting_comments),
            );
        }
        if result != "*" && !result.is_empty() {
            let outcome = match result.as_str() {
                "1-0" => Some(t("White wins")),
                "0-1" => Some(t("Black wins")),
                "1/2-1/2" => Some(t("Draw")),
                _ => None,
            };
            let mut outcome_column = div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.))
                .pb(px(theme::SPACE_SM))
                .child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .text_color(theme::text())
                        .child(result),
                );
            if let Some(outcome) = outcome {
                outcome_column = outcome_column.child(
                    div()
                        .text_size(px(theme::FONT_SM))
                        .italic()
                        .text_color(theme::text())
                        .child(outcome),
                );
            }
            notation = notation.child(outcome_column);
        }
        if blurred {
            notation = notation.child(
                div()
                    .id("moves-blur-overlay")
                    .debug_selector(|| "moves-blur-overlay".into())
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(theme::background().opacity(0.78))
                    .child(icon("eye", 20., theme::dimmed())),
            );
        }
        panel()
            .id("moves-panel")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex_row()
            .child(self.board_toolbar(cx))
            .child(div().w(px(1.)).h_full().flex_none().bg(theme::border()))
            .child(notation)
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

    fn current_eval_score(&self, cx: &Context<Self>) -> Option<f32> {
        for line in self.evaluation.lines() {
            let Some(token) = line.split_whitespace().next() else {
                continue;
            };
            if token.starts_with("[%") {
                continue;
            }
            if let Some(score) = report::parse_eval_token(token) {
                return Some(score);
            }
        }
        let tree = self.tree(cx);
        let node = &tree.nodes()[tree.current()];
        let mut found = None;
        for comment in &node.comments {
            if let Some(value) = report::eval_from_comment(comment) {
                found = Some(value);
            }
        }
        found
    }

    pub(crate) fn board_page_canvas(&self, width: f32, cx: &mut Context<Self>) -> Div {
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
        let bar_space = if eval_open { 33. } else { 0. };
        let board_size = (width - bar_space).max(140.);
        let eval_bar: AnyElement = if eval_open {
            let cp = (eval_score.unwrap_or(0.0) * 100.0).clamp(-1000., 1000.);
            let progress = if eval_score.is_some() {
                let value = 50.0 + 50.0 * (2.0 / (1.0 + (-0.00368208 * cp).exp()) - 1.0);
                value.clamp(0.0, 100.0)
            } else {
                50.0
            };
            let white_h = px(board_size * progress / 100.0);
            let black_h = px(board_size * (1.0 - progress / 100.0));
            let white = div().w_full().h(white_h).flex_none().bg(rgb(theme::DARK_0));
            let black = div().w_full().h(black_h).flex_none().bg(rgb(theme::DARK_4));
            div()
                .id("eval-bar")
                .debug_selector(|| "eval-bar".into())
                .w(px(25.))
                .h(px(board_size))
                .flex_none()
                .flex()
                .flex_col()
                .rounded(px(theme::RADIUS_XS))
                .overflow_hidden()
                .children(if flipped {
                    [white, black]
                } else {
                    [black, white]
                })
                .into_any_element()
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
            .child(div().w_full().child(player_row(top_name, top_elo)))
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
            .child(div().w_full().child(player_row(bottom_name, bottom_elo)));
        let divider = div()
            .w(px(14.))
            .h_full()
            .flex_none()
            .cursor(CursorStyle::ResizeColumn)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|view, _, _, _| view.resizing = true),
            );
        div()
            .flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .h_full()
            .px(px(12.))
            .pt(px(8.))
            .child(board_column)
            .children(
                self.comparison
                    .as_ref()
                    .map(|other| self.secondary(other, width, cx)),
            )
            .child(divider)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .gap(px(8.))
                    .child(self.top_panel(cx))
                    .child(self.moves_panel(cx))
                    .child(self.nav_controls(cx)),
            )
    }
}

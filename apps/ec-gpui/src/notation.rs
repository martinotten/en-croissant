//! Game notation panel: header with opening name and view toggles, React's
//! indented variation tree and the table view (`GameNotation.tsx`,
//! `CompleteMoveCell.tsx`, `MoveCell.tsx`).
//!
//! The pure layout model ([`layout`] / [`table_segments`]) is independent of
//! GPUI so the tree/indent/comment/variation rules are unit-tested.

use super::*;
use crate::fonts::SymbolFallback;
use crate::i18n::text as t;
use crate::pages::board::add_piece_symbol;
use crate::theme;
use crate::ui::{activate_with_key, icon, tooltip};
use ec_domain::Tree;
use gpui::{Context, Div, Window, div, prelude::*, px};
use std::rc::Rc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NotationOptions {
    pub symbols: bool,
    pub lan: bool,
    pub show_comments: bool,
    pub show_variations: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct NotationMove {
    pub node_id: usize,
    pub number: u32,
    pub is_white: bool,
    pub san: String,
    pub annotations: String,
    /// First annotation NAG when comments are visible (React colours the move
    /// by `annotations[0]`; hidden with comments).
    pub quality: Option<u8>,
    pub comment: Option<String>,
    pub show_number: bool,
}

impl NotationMove {
    pub(crate) fn number_label(&self) -> String {
        if self.is_white {
            format!("{}.", self.number)
        } else {
            format!("{}...", self.number)
        }
    }

    pub(crate) fn text(&self) -> String {
        format!("{}{}", self.san, self.annotations)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum NotationEntry {
    Move(NotationMove),
    Variations {
        key: String,
        branches: Vec<VariationBranch>,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct VariationBranch {
    pub key: String,
    pub entries: Vec<NotationEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct NotationLayout {
    pub root_comment: Option<String>,
    pub entries: Vec<NotationEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TableSegment {
    Row {
        number: u32,
        white: Option<NotationMove>,
        black: Option<NotationMove>,
        split: bool,
    },
    Comment(String),
    Variations {
        key: String,
        branches: Vec<VariationBranch>,
    },
}

fn path_key(path: &[usize]) -> String {
    path.iter()
        .map(|index| index.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn move_cell(
    tree: &Tree,
    node_id: usize,
    options: NotationOptions,
    first: bool,
    show_number: bool,
) -> NotationMove {
    let node = &tree.nodes()[node_id];
    let side = node.fen.split_whitespace().nth(1).unwrap_or("w");
    let is_white = side == "b";
    let fullmove = node
        .fen
        .split_whitespace()
        .last()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(1);
    let number = if is_white {
        fullmove
    } else {
        fullmove.saturating_sub(1)
    };
    let san = if options.lan {
        let parent_fen = tree
            .nodes()
            .iter()
            .find(|candidate| candidate.children.contains(&node_id))
            .map(|candidate| candidate.fen.as_str());
        parent_fen
            .map(|fen| ec_domain::make_lan(fen, &node.san))
            .unwrap_or_else(|| node.san.clone())
    } else if options.symbols {
        add_piece_symbol(&node.san)
    } else {
        node.san.clone()
    };
    let glyphs = if options.show_comments {
        ec_domain::report::annotations_from_nags(&node.nags)
    } else {
        Vec::new()
    };
    let quality = glyphs
        .first()
        .and_then(|glyph| ec_domain::report::annotation_info(glyph))
        .map(|info| info.nag);
    let annotations = glyphs.join("");
    let comment = if options.show_comments {
        let text = ec_domain::comment_text(
            &node
                .starting_comments
                .iter()
                .chain(node.comments.iter())
                .cloned()
                .collect::<Vec<_>>()
                .join(" "),
        );
        (!text.is_empty()).then_some(text)
    } else {
        None
    };
    NotationMove {
        node_id,
        number,
        is_white,
        san,
        annotations,
        quality,
        comment,
        show_number: show_number && (first || is_white),
    }
}

fn variation_branches(
    tree: &Tree,
    children: &[usize],
    parent_path: &[usize],
    options: NotationOptions,
) -> Vec<VariationBranch> {
    let mut branches = Vec::new();
    for (offset, &child) in children.iter().skip(1).enumerate() {
        let mut path = parent_path.to_vec();
        path.push(offset + 1);
        let mut entries = vec![NotationEntry::Move(move_cell(
            tree, child, options, true, true,
        ))];
        layout_node(tree, child, &path, options, &mut entries);
        branches.push(VariationBranch {
            key: path_key(&path),
            entries,
        });
    }
    branches
}

fn layout_node(
    tree: &Tree,
    node_id: usize,
    path: &[usize],
    options: NotationOptions,
    entries: &mut Vec<NotationEntry>,
) {
    let nodes = tree.nodes();
    let node = &nodes[node_id];
    let Some(&main_child) = node.children.first() else {
        return;
    };
    let mut main_path = path.to_vec();
    main_path.push(0);
    let first = path.is_empty();
    entries.push(NotationEntry::Move(move_cell(
        tree, main_child, options, first, true,
    )));
    if options.show_variations && node.children.len() > 1 {
        let branches = variation_branches(tree, &node.children, path, options);
        entries.push(NotationEntry::Variations {
            key: path_key(path),
            branches,
        });
    }
    layout_node(tree, main_child, &main_path, options, entries);
}

/// Builds the normal (non-table) notation layout from the mainline and its
/// sibling variations, mirroring `RenderVariationTree`.
pub(crate) fn layout(tree: &Tree, options: NotationOptions) -> NotationLayout {
    let nodes = tree.nodes();
    let root_comment = if options.show_comments {
        let text = ec_domain::comment_text(&nodes[0].comments.join(" "));
        (!text.is_empty()).then_some(text)
    } else {
        None
    };
    let mut entries = Vec::new();
    if !nodes[0].children.is_empty() {
        layout_node(tree, 0, &[], options, &mut entries);
    }
    NotationLayout {
        root_comment,
        entries,
    }
}

/// Builds React's table-view segments (move-number/white/black rows with
/// comments and variations on their own rows).
pub(crate) fn table_segments(tree: &Tree, options: NotationOptions) -> Vec<TableSegment> {
    let nodes = tree.nodes();
    let mut segments = Vec::new();
    let mut current = 0usize;
    let mut path: Vec<usize> = Vec::new();
    while let Some(&child) = nodes[current].children.first() {
        let mut child_path = path.clone();
        child_path.push(0);
        let mut cell = move_cell(tree, child, options, false, false);
        let comment = cell.comment.take();
        let branches = if options.show_variations && nodes[current].children.len() > 1 {
            Some((
                path_key(&path),
                variation_branches(tree, &nodes[current].children, &path, options),
            ))
        } else {
            None
        };
        if cell.is_white {
            let black = nodes[child].children.first().copied();
            let mut black_path = child_path.clone();
            black_path.push(0);
            let black_cell = black.map(|id| {
                let mut cell = move_cell(tree, id, options, false, false);
                cell.comment = None;
                cell
            });
            let black_comment = black.and_then(|id| {
                if options.show_comments {
                    let node = &nodes[id];
                    let text = ec_domain::comment_text(
                        &node
                            .starting_comments
                            .iter()
                            .chain(node.comments.iter())
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                    (!text.is_empty()).then_some(text)
                } else {
                    None
                }
            });
            let black_branches = black.and_then(|_| {
                if options.show_variations && nodes[child].children.len() > 1 {
                    Some((
                        path_key(&child_path),
                        variation_branches(tree, &nodes[child].children, &child_path, options),
                    ))
                } else {
                    None
                }
            });
            if comment.is_some() || branches.is_some() {
                segments.push(TableSegment::Row {
                    number: cell.number,
                    white: Some(cell.clone()),
                    black: None,
                    split: black.is_some(),
                });
                if let Some(comment) = comment {
                    segments.push(TableSegment::Comment(comment));
                }
                if let Some((key, branches)) = branches {
                    segments.push(TableSegment::Variations { key, branches });
                }
                if let Some(black) = black {
                    if let Some(cell) = black_cell {
                        segments.push(TableSegment::Row {
                            number: cell.number,
                            white: None,
                            black: Some(cell),
                            split: false,
                        });
                    }
                    if let Some(comment) = black_comment {
                        segments.push(TableSegment::Comment(comment));
                    }
                    if let Some((key, branches)) = black_branches {
                        segments.push(TableSegment::Variations { key, branches });
                    }
                    current = black;
                    path = black_path;
                } else {
                    current = child;
                    path = child_path;
                }
            } else {
                segments.push(TableSegment::Row {
                    number: cell.number,
                    white: Some(cell),
                    black: black_cell,
                    split: false,
                });
                if let Some(black) = black {
                    if let Some(comment) = black_comment {
                        segments.push(TableSegment::Comment(comment));
                    }
                    if let Some((key, branches)) = black_branches {
                        segments.push(TableSegment::Variations { key, branches });
                    }
                    current = black;
                    path = black_path;
                } else {
                    current = child;
                    path = child_path;
                }
            }
        } else {
            segments.push(TableSegment::Row {
                number: cell.number,
                white: None,
                black: Some(cell),
                split: false,
            });
            if let Some(comment) = comment {
                segments.push(TableSegment::Comment(comment));
            }
            if let Some((key, branches)) = branches {
                segments.push(TableSegment::Variations { key, branches });
            }
            current = child;
            path = child_path;
        }
    }
    segments
}

/// Current opening name for the notation header, falling back to React's
/// "Starting Position" label in the UI.
pub(crate) fn opening_name(tree: &Tree) -> String {
    let nodes = tree.nodes();
    if nodes.is_empty() {
        return String::new();
    }
    let path = crate::navigation::path_of(tree, tree.current());
    let mut fens = vec![nodes[0].fen.clone()];
    let mut node = 0usize;
    for index in path {
        let Some(&child) = nodes[node].children.get(index) else {
            break;
        };
        node = child;
        fens.push(nodes[node].fen.clone());
    }
    ec_db::opening::get_opening_from_fens(fens).unwrap_or_default()
}

type NotationHeaderHandler = Rc<dyn Fn(&mut Workspace, &mut Window, &mut Context<Workspace>)>;

struct NotationViewState {
    options: NotationOptions,
    current: usize,
    collapsed: std::collections::HashSet<String>,
}

impl Workspace {
    fn notation_header_button(
        id: &'static str,
        icon_name: &'static str,
        label: &'static str,
        active: bool,
        on_click: impl Fn(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<Div> {
        let handler: NotationHeaderHandler = Rc::new(on_click);
        let key_handler = Rc::clone(&handler);
        div()
            .id(id)
            .debug_selector(move || id.into())
            .role(gpui::Role::Button)
            .aria_label(t(label))
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_center()
            .size(px(26.))
            .rounded(px(theme::RADIUS_SM))
            .cursor_pointer()
            .when(active, |d| d.bg(theme::surface_hover()))
            .hover(|s| s.bg(theme::surface_hover()))
            .tooltip(tooltip(label))
            .child(icon(icon_name, 16., theme::text()))
            .on_key_down(
                cx.listener(move |view, event: &gpui::KeyDownEvent, window, cx| {
                    if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                        key_handler(view, window, cx);
                    }
                }),
            )
            .on_click(cx.listener(move |view, _, window, cx| {
                view.focus.focus(window, cx);
                handler(view, window, cx);
            }))
    }

    fn render_notation_move(
        &self,
        cell: &NotationMove,
        state: &NotationViewState,
        cx: &mut Context<Self>,
    ) -> Div {
        let color = if state.options.show_comments {
            cell.quality.and_then(theme::annotation_color_text)
        } else {
            None
        };
        let base_color = color.unwrap_or_else(theme::move_text);
        let selected = cell.node_id == state.current;
        let node_id = cell.node_id;
        let mut wrapper = div()
            .flex()
            .items_center()
            .flex_none()
            .min_w_0()
            .when(cell.show_number, |d| d.ml(px(6.)));
        if cell.show_number {
            wrapper = wrapper.child(
                div()
                    .flex_none()
                    .text_size(px(theme::scaled_font(11.)))
                    .text_color(theme::text())
                    .child(cell.number_label()),
            );
        }
        let text = cell.text();
        let mut button = div()
            .id(("notation-move", node_id))
            .debug_selector(move || format!("move-{node_id}"))
            .role(gpui::Role::Button)
            .aria_label(text.clone())
            .aria_selected(selected)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .px(px(6.))
            .py(px(6.))
            .rounded(px(theme::RADIUS_SM))
            .cursor_pointer()
            .text_size(px(theme::scaled_font(14.)))
            .font_weight(theme::WEIGHT_SEMIBOLD)
            .text_color(base_color)
            .when(selected, |d| d.bg(base_color.opacity(0.2)))
            .when(!selected, |d| d.hover(|s| s.bg(base_color.opacity(0.1))))
            .symbol_fallback()
            .child(text);
        button = activate_with_key(button, cx, move |view, _, cx| {
            view.navigate(
                |tree| {
                    tree.select(node_id);
                },
                cx,
            );
        })
        .on_click(cx.listener(move |view, _, window, cx| {
            view.focus.focus(window, cx);
            view.navigate(
                |tree| {
                    tree.select(node_id);
                },
                cx,
            );
        }));
        wrapper = wrapper.child(button);
        if let Some(comment) = &cell.comment {
            wrapper = wrapper.child(
                div()
                    .flex_none()
                    .max_w_full()
                    .px(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::text())
                    .child(crate::comment::markdown_text(comment.clone(), cx)),
            );
        }
        wrapper
    }

    fn render_variations(
        &self,
        key: &str,
        branches: &[VariationBranch],
        state: &NotationViewState,
        cx: &mut Context<Self>,
    ) -> Div {
        let collapsed = state.collapsed.contains(key);
        let key_for_toggle = key.to_string();
        let toggle = div()
            .id(format!("notation-var-toggle-{key}"))
            .debug_selector({
                let key = key.to_string();
                move || format!("notation-var-toggle-{key}")
            })
            .role(gpui::Role::Button)
            .aria_label(t(if collapsed {
                "Show variations"
            } else {
                "Hide variations"
            }))
            .aria_expanded(!collapsed)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .flex()
            .items_center()
            .justify_center()
            .size(px(16.))
            .rounded(px(theme::RADIUS_SM))
            .cursor_pointer()
            .hover(|s| s.bg(theme::surface_hover()))
            .child(icon(
                if collapsed { "plus" } else { "minus" },
                10.,
                theme::text(),
            ));
        let toggle = activate_with_key(toggle, cx, move |view, _, cx| {
            view.toggle_variation_collapsed(&key_for_toggle, cx);
        })
        .on_click(cx.listener({
            let key = key.to_string();
            move |view, _, _, cx| view.toggle_variation_collapsed(&key, cx)
        }));
        let mut container = div()
            .flex()
            .flex_col()
            .items_start()
            .ml(px(12.))
            .pl(px(5.))
            .border_l_2()
            .border_color(theme::variation_border())
            .min_w_0()
            .child(toggle);
        if !collapsed {
            for branch in branches {
                let content = self.render_notation_entries(&branch.entries, state, cx);
                container = container.child(
                    div()
                        .flex()
                        .items_start()
                        .min_w_0()
                        .w_full()
                        .child(
                            div()
                                .w(px(8.))
                                .h(px(5.))
                                .mt(px(16.))
                                .ml(px(-5.))
                                .flex_none()
                                .border_t_2()
                                .border_color(theme::variation_border()),
                        )
                        .child(div().flex_1().min_w_0().child(content)),
                );
            }
        }
        container
    }

    fn render_notation_entries(
        &self,
        entries: &[NotationEntry],
        state: &NotationViewState,
        cx: &mut Context<Self>,
    ) -> Div {
        let mut column = div().flex().flex_col().items_start().w_full().min_w_0();
        let mut row = div().flex().flex_wrap().items_center().min_w_0().w_full();
        let mut has_row = false;
        for entry in entries {
            match entry {
                NotationEntry::Move(cell) => {
                    row = row.child(self.render_notation_move(cell, state, cx));
                    has_row = true;
                }
                NotationEntry::Variations { key, branches } => {
                    if has_row {
                        column = column.child(row);
                        row = div().flex().flex_wrap().items_center().min_w_0().w_full();
                        has_row = false;
                    }
                    column = column.child(self.render_variations(key, branches, state, cx));
                }
            }
        }
        if has_row {
            column = column.child(row);
        }
        column
    }

    fn toggle_variation_collapsed(&mut self, key: &str, cx: &mut Context<Self>) {
        let doc = self.documents[self.game].clone();
        doc.update(cx, |doc, _| {
            if !doc.collapsed_variations.remove(key) {
                doc.collapsed_variations.insert(key.to_string());
            }
        });
        cx.notify();
    }

    fn toggle_notation_flag(&mut self, which: &'static str, cx: &mut Context<Self>) {
        if which == "table" {
            let next = !self.preferences.table_view;
            self.preferences.table_view = next;
            self.persist(cx);
            for document in &self.documents {
                document.update(cx, |doc, _| doc.notation_table = next);
            }
            cx.notify();
            return;
        }
        let doc = self.documents[self.game].clone();
        doc.update(cx, |doc, _| match which {
            "moves" => doc.notation_blurred = !doc.notation_blurred,
            "comments" => doc.show_comments = !doc.show_comments,
            "variations" => doc.show_variations = !doc.show_variations,
            _ => {}
        });
        cx.notify();
    }

    pub(crate) fn notation_view(&self, cx: &mut Context<Self>) -> Div {
        let tree = self.tree(cx).clone();
        let current = tree.current();
        let doc = self.documents[self.game].read(cx);
        let options = NotationOptions {
            symbols: self.notation_symbols(),
            lan: self.notation_lan(),
            show_comments: doc.show_comments,
            show_variations: doc.show_variations,
        };
        let blurred = doc.notation_blurred;
        let table = self.preferences.table_view;
        let collapsed = doc.collapsed_variations.clone();
        let result = tree.result().to_owned();

        let opening = if self.opening_name.is_empty() {
            t("Starting Position").to_string()
        } else {
            crate::i18n::text_owned(&self.opening_name)
        };
        let header = div()
            .flex()
            .flex_col()
            .flex_none()
            .w_full()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .px(px(12.))
                    .py(px(8.))
                    .min_w_0()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::text())
                            .child(opening),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .flex_none()
                            .child(Self::notation_header_button(
                                "notation-toggle-moves",
                                if blurred { "eye-off" } else { "eye" },
                                if blurred { "Show moves" } else { "Hide moves" },
                                false,
                                |view, _, cx| view.toggle_notation_flag("moves", cx),
                                cx,
                            ))
                            .child(Self::notation_header_button(
                                "notation-toggle-table",
                                if table { "list" } else { "layout-list" },
                                if table { "Normal view" } else { "Table view" },
                                table,
                                |view, _, cx| view.toggle_notation_flag("table", cx),
                                cx,
                            ))
                            .child(Self::notation_header_button(
                                "notation-toggle-comments",
                                if options.show_comments {
                                    "article"
                                } else {
                                    "article-off"
                                },
                                if options.show_comments {
                                    "Hide comments"
                                } else {
                                    "Show comments"
                                },
                                false,
                                |view, _, cx| view.toggle_notation_flag("comments", cx),
                                cx,
                            ))
                            .child(Self::notation_header_button(
                                "notation-toggle-variations",
                                if options.show_variations {
                                    "arrows-split"
                                } else {
                                    "arrow-right"
                                },
                                if options.show_variations {
                                    "Hide variations"
                                } else {
                                    "Show variations"
                                },
                                false,
                                |view, _, cx| view.toggle_notation_flag("variations", cx),
                                cx,
                            )),
                    ),
            )
            .child(div().w_full().h(px(1.)).flex_none().bg(theme::border()));

        let state = NotationViewState {
            options,
            current,
            collapsed,
        };
        let mut content = div()
            .id("move-list")
            .debug_selector(|| "move-list".into())
            .flex()
            .flex_col()
            .gap(px(6.))
            .w_full()
            .min_w_0()
            .p(px(12.))
            .text_size(px(theme::scaled_font(theme::FONT_SM)))
            .text_color(theme::text())
            .symbol_fallback();
        if table {
            let segments = table_segments(&tree, options);
            for segment in segments {
                match segment {
                    TableSegment::Row {
                        number,
                        white,
                        black,
                        split,
                    } => {
                        let mut row = div().flex().items_center().w_full().min_w_0().child(
                            div()
                                .w(px(36.))
                                .flex_none()
                                .text_center()
                                .text_size(px(theme::scaled_font(11.)))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(theme::dimmed())
                                .child(number.to_string()),
                        );
                        for cell in [white, black] {
                            let cell_div = match cell {
                                Some(cell) => self.render_notation_move(&cell, &state, cx),
                                None if split => div()
                                    .px(px(8.))
                                    .py(px(5.))
                                    .text_color(theme::dimmed())
                                    .child("..."),
                                None => div(),
                            };
                            row = row
                                .child(div().flex_1().min_w_0().overflow_hidden().child(cell_div));
                        }
                        content = content.child(row);
                    }
                    TableSegment::Comment(comment) => {
                        content = content.child(
                            div()
                                .pl(px(12.))
                                .pt(px(6.))
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .text_color(theme::text())
                                .child(crate::comment::markdown_text(comment, cx)),
                        );
                    }
                    TableSegment::Variations { key, branches } => {
                        content = content.child(
                            div()
                                .pl(px(12.))
                                .pt(px(6.))
                                .min_w_0()
                                .child(self.render_variations(&key, &branches, &state, cx)),
                        );
                    }
                }
            }
        } else {
            let layout = layout(&tree, options);
            if let Some(comment) = layout.root_comment {
                content = content.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text())
                        .child(crate::comment::markdown_text(comment, cx)),
                );
            }
            content = content.child(self.render_notation_entries(&layout.entries, &state, cx));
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
                .w_full()
                .gap(px(2.))
                .pt(px(4.))
                .pb(px(theme::SPACE_SM))
                .child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text())
                        .child(result),
                );
            if let Some(outcome) = outcome {
                outcome_column = outcome_column.child(
                    div()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .italic()
                        .text_color(theme::text())
                        .child(outcome),
                );
            }
            content = content.child(outcome_column);
        }

        let mut scroll_body = div()
            .id("moves-scroll")
            .relative()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .overflow_y_scroll()
            .child(content);
        if blurred {
            scroll_body = scroll_body.child(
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

        div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(header)
            .child(scroll_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ec_domain::Tree;

    const ALL: NotationOptions = NotationOptions {
        symbols: false,
        lan: false,
        show_comments: true,
        show_variations: true,
    };

    fn move_sans(entries: &[NotationEntry]) -> Vec<String> {
        entries
            .iter()
            .filter_map(|entry| match entry {
                NotationEntry::Move(cell) => Some(cell.text()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn mainline_is_inline_and_variations_are_nested_branches() {
        let tree = Tree::parse("1. e4 e5 (1... c5 2. Nf3 (2. d4 cxd4) 2... d6) 2. Nf3 *").unwrap();
        let layout = layout(&tree, ALL);
        let sans = move_sans(&layout.entries);
        assert_eq!(sans, ["e4", "e5", "Nf3"]);
        let moves: Vec<&NotationMove> = layout
            .entries
            .iter()
            .filter_map(|entry| match entry {
                NotationEntry::Move(cell) => Some(cell),
                _ => None,
            })
            .collect();
        assert!(moves[0].show_number);
        assert_eq!(moves[0].number_label(), "1.");
        assert!(!moves[1].show_number);
        assert!(moves[2].show_number);
        assert_eq!(moves[2].number_label(), "2.");

        let branch = layout
            .entries
            .iter()
            .find_map(|entry| match entry {
                NotationEntry::Variations { key, branches } => Some((key, branches)),
                _ => None,
            })
            .expect("variation group after 1. e4");
        assert_eq!(branch.0, "0");
        assert_eq!(branch.1.len(), 1);
        let variation = &branch.1[0];
        assert_eq!(move_sans(&variation.entries), ["c5", "Nf3", "d6"]);
        match &variation.entries[0] {
            NotationEntry::Move(cell) => {
                assert!(cell.show_number);
                assert_eq!(cell.number_label(), "1...");
            }
            _ => panic!("expected variation move"),
        }
        let nested = variation
            .entries
            .iter()
            .find_map(|entry| match entry {
                NotationEntry::Variations { key, branches } => Some((key, branches)),
                _ => None,
            })
            .expect("nested variation after 2. Nf3");
        assert_eq!(nested.0, "0,1");
        assert_eq!(move_sans(&nested.1[0].entries), ["d4", "cxd4"]);
    }

    #[test]
    fn options_hide_variations_and_comments_and_annotations() {
        let tree = Tree::parse("1. e4 $1 {strong} e5 $6 {reply} (1... c5) *").unwrap();
        let layout_all = layout(&tree, ALL);
        assert_eq!(move_sans(&layout_all.entries), ["e4!", "e5?!"]);
        let first = match &layout_all.entries[0] {
            NotationEntry::Move(cell) => cell,
            _ => panic!(),
        };
        assert_eq!(first.comment.as_deref(), Some("strong"));
        assert_eq!(first.quality, Some(1));
        assert!(
            layout_all
                .entries
                .iter()
                .any(|entry| matches!(entry, NotationEntry::Variations { .. }))
        );

        let hidden = NotationOptions {
            show_comments: false,
            show_variations: false,
            ..ALL
        };
        let layout_hidden = layout(&tree, hidden);
        assert_eq!(move_sans(&layout_hidden.entries), ["e4", "e5"]);
        assert!(
            !layout_hidden
                .entries
                .iter()
                .any(|entry| matches!(entry, NotationEntry::Variations { .. }))
        );
        for entry in &layout_hidden.entries {
            if let NotationEntry::Move(cell) = entry {
                assert!(cell.comment.is_none());
                assert!(cell.quality.is_none());
            }
        }
    }

    #[test]
    fn root_comment_is_only_shown_with_comments() {
        let tree = Tree::parse("{root note} 1. e4 *").unwrap();
        assert_eq!(
            layout(&tree, ALL).root_comment.as_deref(),
            Some("root note")
        );
        assert!(
            layout(
                &tree,
                NotationOptions {
                    show_comments: false,
                    ..ALL
                }
            )
            .root_comment
            .is_none()
        );
    }

    #[test]
    fn symbols_and_annotations_follow_react_move_cell() {
        let tree = Tree::parse("1. Nf3 $1 $6 e5 *").unwrap();
        let symbols = NotationOptions {
            symbols: true,
            ..ALL
        };
        let layout = layout(&tree, symbols);
        let first = match &layout.entries[0] {
            NotationEntry::Move(cell) => cell,
            _ => panic!(),
        };
        // Sorted by canonical NAG like React's annotations array.
        assert_eq!(first.text(), "♘f3!?!");
    }

    #[test]
    fn lan_notation_formats_moves_with_squares() {
        let tree = Tree::parse("1. Nf3 d5 2. e4 *").unwrap();
        let lan = NotationOptions { lan: true, ..ALL };
        let layout = layout(&tree, lan);
        assert_eq!(move_sans(&layout.entries), ["Ng1-f3", "d7-d5", "e2-e4"]);
    }

    #[test]
    fn table_segments_group_white_and_black_rows() {
        let tree = Tree::parse("1. e4 e5 2. Nf3 Nc6 *").unwrap();
        let segments = table_segments(&tree, ALL);
        let rows: Vec<(u32, Option<String>, Option<String>, bool)> = segments
            .iter()
            .filter_map(|segment| match segment {
                TableSegment::Row {
                    number,
                    white,
                    black,
                    split,
                } => Some((
                    *number,
                    white.as_ref().map(NotationMove::text),
                    black.as_ref().map(NotationMove::text),
                    *split,
                )),
                _ => None,
            })
            .collect();
        assert_eq!(
            rows,
            [
                (1, Some("e4".into()), Some("e5".into()), false),
                (2, Some("Nf3".into()), Some("Nc6".into()), false),
            ]
        );
    }

    #[test]
    fn table_splits_rows_around_comments_and_variations() {
        let tree = Tree::parse("1. e4 {note} (1. d4 d5) e5 *").unwrap();
        let segments = table_segments(&tree, ALL);
        assert!(matches!(
            &segments[0],
            TableSegment::Row {
                number: 1,
                white: Some(_),
                black: None,
                split: true
            }
        ));
        assert!(matches!(&segments[1], TableSegment::Comment(text) if text == "note"));
        assert!(matches!(&segments[2], TableSegment::Variations { key, .. } if key.is_empty()));
        assert!(matches!(
            &segments[3],
            TableSegment::Row {
                number: 1,
                white: None,
                black: Some(_),
                split: false
            }
        ));
    }
}

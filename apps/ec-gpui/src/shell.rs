//! Application shell: sidebar, tab bar, status line and root layout.

use crate::i18n::text as t;
use crate::theme::{self, SIDEBAR_ITEM, TAB_HEIGHT};
use crate::ui::{button, icon, icon_button, tooltip};
use crate::{Page, SIDEBAR_WIDTH, Workspace};
use gpui::{Context, Div, IntoElement, MouseButton, Render, Stateful, Window, div, prelude::*, px};

fn sidebar_item(
    id: &'static str,
    icon_name: &'static str,
    label: &'static str,
    active: bool,
    page: Page,
    cx: &mut Context<Workspace>,
) -> Stateful<Div> {
    div()
        .id(id)
        .debug_selector(move || id.into())
        .role(gpui::Role::Button)
        .aria_label(t(label))
        .aria_selected(active)
        .tab_index(0)
        .flex()
        .items_center()
        .justify_center()
        .size(px(SIDEBAR_ITEM))
        .flex_none()
        .border_l_3()
        .border_color(if active {
            theme::primary()
        } else {
            theme::border().opacity(0.0)
        })
        .cursor_pointer()
        .text_color(if active {
            theme::text_bright()
        } else {
            theme::text()
        })
        .when(!active, |d| {
            d.hover(|s| {
                s.bg(theme::surface_hover())
                    .text_color(theme::text_bright())
            })
        })
        .focus(|s| s.bg(theme::surface_hover()))
        .tooltip(tooltip(label))
        .child(icon(
            icon_name,
            24.,
            if active {
                theme::text_bright()
            } else {
                theme::text()
            },
        ))
        .on_click(cx.listener(move |view, _, window, cx| {
            view.focus.focus(window, cx);
            view.navigate_sidebar(page, cx);
        }))
}

impl Workspace {
    pub(crate) fn sidebar(&self, cx: &mut Context<Self>) -> Div {
        div()
            .w(px(SIDEBAR_WIDTH))
            .h_full()
            .flex()
            .flex_col()
            .items_center()
            .flex_none()
            .bg(theme::background())
            .border_r_1()
            .border_color(theme::border())
            .child(sidebar_item(
                "sidebar-board",
                "chess",
                "Board",
                self.page == Page::Board,
                Page::Board,
                cx,
            ))
            .child(sidebar_item(
                "sidebar-play",
                "swords",
                "Play",
                self.page == Page::Play,
                Page::Play,
                cx,
            ))
            .child(sidebar_item(
                "sidebar-puzzles",
                "puzzle",
                "Puzzles",
                self.page == Page::Puzzles,
                Page::Puzzles,
                cx,
            ))
            .child(sidebar_item(
                "sidebar-accounts",
                "user",
                "Accounts",
                self.page == Page::Accounts,
                Page::Accounts,
                cx,
            ))
            .child(sidebar_item(
                "sidebar-home",
                "home",
                "Home",
                self.page == Page::Home,
                Page::Home,
                cx,
            ))
            .child(sidebar_item(
                "sidebar-files",
                "files",
                "Files",
                self.page == Page::Files,
                Page::Files,
                cx,
            ))
            .child(sidebar_item(
                "sidebar-databases",
                "database",
                "Databases",
                matches!(self.page, Page::Databases | Page::DatabaseView),
                Page::Databases,
                cx,
            ))
            .child(sidebar_item(
                "sidebar-engines",
                "cpu",
                "Engines",
                self.page == Page::Engines,
                Page::Engines,
                cx,
            ))
            .child(div().flex_1())
            .child(sidebar_item(
                "sidebar-settings",
                "settings",
                "Settings",
                self.page == Page::Settings,
                Page::Settings,
                cx,
            ))
    }

    pub(crate) fn tab_bar(&self, cx: &mut Context<Self>) -> Div {
        let mut tabs = div()
            .id("tabs")
            .flex()
            .items_center()
            .h_full()
            .min_w_0()
            .flex_1()
            .overflow_x_scroll();
        for (i, tab) in self.documents.iter().enumerate() {
            let title = tab.read(cx).title(cx);
            let dirty = self.dirty(i, cx);
            let display = if dirty {
                format!("● {title}")
            } else {
                title.clone()
            };
            let close_label = format!("{}: {title}", t("Close tab"));
            let tab_icon = if tab.read(cx).is_play() {
                "swords"
            } else if tab.read(cx).source.is_some() || tab.read(cx).database.is_some() {
                "chess"
            } else {
                "zoom-check"
            };
            let active = i == self.game;
            tabs = tabs.child(
                div()
                    .id(("tab-shell", i))
                    .flex()
                    .items_center()
                    .h_full()
                    .flex_shrink_0()
                    .max_w(px(230.))
                    .border_t_2()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border().opacity(0.0)
                    })
                    .when(!active, |d| d.hover(|s| s.bg(theme::surface())))
                    .child(
                        div()
                            .id(("tab", i))
                            .role(gpui::Role::Tab)
                            .aria_selected(active)
                            .aria_label(display.clone())
                            .tab_index(0)
                            .focus(|s| s.border_1().border_color(theme::focus_ring()))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .h_full()
                            .pl(px(theme::SPACE_SM))
                            .min_w_0()
                            .cursor_pointer()
                            .child(icon(
                                tab_icon,
                                14.,
                                if active {
                                    theme::text()
                                } else {
                                    theme::dimmed()
                                },
                            ))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(13.))
                                    .text_color(if active {
                                        theme::text_bright()
                                    } else {
                                        theme::text()
                                    })
                                    .child(display),
                            )
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.switch(i, cx);
                            })),
                    )
                    .child(
                        div()
                            .id(("tab-close", i))
                            .debug_selector(move || format!("tab-close-{i}"))
                            .role(gpui::Role::Button)
                            .aria_label(close_label)
                            .tab_index(0)
                            .focus(|s| s.border_1().border_color(theme::focus_ring()))
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(20.))
                            .mr(px(8.))
                            .flex_none()
                            .rounded(px(theme::RADIUS_SM))
                            .cursor_pointer()
                            .hover(|d| d.bg(theme::with_alpha(theme::WHITE, 0.1)))
                            .child(icon("x", 14., theme::text()))
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.close_tab(i, window, cx);
                            })),
                    ),
            );
        }
        tabs = tabs.child(
            div()
                .id("+")
                .role(gpui::Role::Button)
                .aria_label(t("New game"))
                .tab_index(0)
                .focus(|s| s.border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .size(px(34.))
                .flex_none()
                .border_1()
                .border_color(theme::border())
                .bg(theme::background())
                .cursor_pointer()
                .hover(|d| d.bg(theme::surface()))
                .tooltip(tooltip("New game"))
                .child(icon("plus", 16., theme::text()))
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.new_game(&crate::New, window, cx);
                })),
        );
        div()
            .flex()
            .items_center()
            .h(px(TAB_HEIGHT))
            .flex_none()
            .px(px(theme::SPACE_SM))
            .border_b_1()
            .border_color(theme::border())
            .bg(theme::background())
            .child(tabs)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .flex_none()
                    .pl(px(8.))
                    .child(
                        icon_button("tab-left", "chevron-left", "Move tab left", false, 28.)
                            .debug_selector(|| "tab-move-left".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.left(&crate::MoveLeft, window, cx);
                            })),
                    )
                    .child(
                        icon_button("tab-right", "chevron-right", "Move tab right", false, 28.)
                            .debug_selector(|| "tab-move-right".into())
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.focus.focus(window, cx);
                                view.right(&crate::MoveRight, window, cx);
                            })),
                    ),
            )
    }

    pub(crate) fn status_line(&self, window: &Window) -> String {
        if !self.move_input.is_empty() && self.focus.is_focused(window) {
            t("Move: {input} · Enter to play · Esc to cancel").replace("{input}", &self.move_input)
        } else if let Some(job) = &self.review {
            job.progress()
        } else if self.message.is_empty() {
            let split = self.comparison.is_some();
            t(match self.page {
                Page::Setup => "Choose a piece and click a square · Apply opens a new tab · Esc cancels",
                Page::Report => "Click a column to open a position · Esc returns to the board",
                Page::Play => "Play: click or drag a piece, type a move (e2e4) and press Enter · Esc cancels",
                Page::Puzzles => "Puzzles: click or drag a move · Get a Hint or View Solution · Esc clears the selection",
                Page::Databases => "Databases: select a database, double-click or Enter opens it · Esc closes dialogs",
                Page::DatabaseView => "Database: select rows with the arrow keys · Enter or double-click opens a game · Esc returns to Databases",
                Page::Engines => "Engines: add a local UCI engine, edit its options, or remove it · Esc closes dialogs",
                Page::Accounts => "Accounts: add a Lichess or Chess.com account, download games or import a game URL · Esc closes dialogs",
                Page::Files => "Files: select a file, Enter opens it, Delete asks before deleting, type to search · Esc closes dialogs",
                Page::Home => "Open a PGN or an exported SVG · Esc returns to the board",
                Page::Settings => "Preview settings · Esc returns to the board",
                Page::Board if split => "Click the second board to swap sides · Join hides it without closing its tab",
                Page::Board => "Type a move (e2e4) and press Enter · Tab for comments · Save As creates a new file",
            })
            .to_owned()
        } else {
            self.message.clone()
        }
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let viewport = window.viewport_size();
        let split = self.comparison.is_some();
        let available = (f32::from(viewport.width) - SIDEBAR_WIDTH) * 0.46;
        let width = self
            .board_width
            .min(if split {
                (available - 12.) / 2.
            } else {
                available
            })
            .min(f32::from(viewport.height) - 165.)
            .max(140.);
        let status = self.status_line(window);
        let promotion = self.promotion.as_ref().map(|prefix| {
            let choices = [
                ("Queen", 'q'),
                ("Rook", 'r'),
                ("Bishop", 'b'),
                ("Knight", 'n'),
            ];
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .px(px(theme::SPACE_SM))
                .text_size(px(theme::FONT_SM))
                .text_color(theme::text())
                .child(t("Promote to"))
                .children(choices.map(|(label, piece)| {
                    let mv = format!("{prefix}{piece}");
                    button(label).on_click(cx.listener(move |view, _, _, cx| view.play(&mv, cx)))
                }))
        });
        let content = match self.page {
            Page::Setup => self.setup_board.panel(
                (f32::from(viewport.width) - SIDEBAR_WIDTH - 64.).min(512.),
                self.theme.colors(),
                self.piece_set(),
                cx,
            ),
            Page::Report => div()
                .flex()
                .flex_1()
                .min_h_0()
                .px(px(theme::SPACE_SM))
                .pt(px(8.))
                .child(self.review_page(cx)),
            Page::Board => self.board_page_canvas(width, cx),
            Page::Play => {
                let play_width = ((f32::from(viewport.width) - SIDEBAR_WIDTH) * 0.44)
                    .min(f32::from(viewport.height) - 230.)
                    .max(220.);
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .child(self.play_page(play_width, cx))
            }
            Page::Puzzles => {
                let board_width = ((f32::from(viewport.width) - SIDEBAR_WIDTH) * 0.42)
                    .min(f32::from(viewport.height) - 190.)
                    .max(220.);
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .child(self.puzzle_page(board_width, cx))
            }
            Page::Databases => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.databases_page(cx)),
            Page::DatabaseView => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.database_view_page(cx)),
            Page::Engines => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.engines_page(cx)),
            Page::Accounts => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.accounts_page(cx)),
            Page::Files => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.files_page(cx)),
            Page::Home => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.home_page(cx)),
            Page::Settings => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.settings_page(cx)),
        };
        div()
            .size_full()
            .flex()
            .bg(theme::background())
            .text_color(theme::text())
            .text_size(px(theme::FONT_BASE))
            .track_focus(&self.focus)
            .key_context("Board")
            .on_key_down(cx.listener(Self::type_move))
            .on_action(cx.listener(Self::cycle_focus))
            .on_action(cx.listener(Self::compare))
            .on_action(cx.listener(Self::show_report))
            .on_action(cx.listener(Self::board_setup))
            .on_action(cx.listener(Self::escape))
            .on_action(cx.listener(Self::new_game))
            .on_action(cx.listener(Self::save))
            .on_action(cx.listener(Self::close))
            .on_action(cx.listener(Self::quit))
            .on_action(cx.listener(Self::undo))
            .on_action(cx.listener(Self::redo))
            .on_action(cx.listener(Self::next))
            .on_action(cx.listener(Self::previous))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::settings))
            .on_action(cx.listener(Self::setup))
            .on_action(cx.listener(Self::copy_fen))
            .on_action(cx.listener(Self::promote))
            .on_action(cx.listener(Self::delete_move))
            .on_action(cx.listener(Self::image))
            .on_action(cx.listener(Self::back))
            .on_action(cx.listener(Self::forward))
            .on_action(cx.listener(Self::go_start))
            .on_action(cx.listener(Self::go_end))
            .on_action(cx.listener(Self::flip))
            .on_action(cx.listener(Self::open))
            .on_action(cx.listener(Self::start))
            .on_action(cx.listener(Self::stop))
            .on_mouse_move(cx.listener(|view, event: &gpui::MouseMoveEvent, _, cx| {
                if view.resizing {
                    view.board_width =
                        (f32::from(event.position.x) - SIDEBAR_WIDTH - 12.).max(240.);
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|view, _, _, _| view.resizing = false),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|view, _, _, _| view.resizing = false),
            )
            .child(self.sidebar(cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(self.tab_bar(cx))
                    .child(div().flex().flex_1().min_h_0().min_w_0().child(content))
                    .children(promotion)
                    .child(
                        div()
                            .flex_none()
                            .px(px(theme::SPACE_SM))
                            .pb(px(6.))
                            .pt(px(2.))
                            .text_size(px(theme::FONT_XS))
                            .text_color(theme::dimmed())
                            .truncate()
                            .child(status),
                    ),
            )
    }
}

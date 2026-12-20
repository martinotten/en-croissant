//! Application shell: sidebar, tab bar, status line and root layout.

use crate::i18n::text as t;
use crate::theme::{self, SIDEBAR_ITEM, TAB_HEIGHT};
use crate::ui::{button, icon, icon_button, tooltip};
use crate::{Page, SIDEBAR_WIDTH, Workspace};
use gpui::{
    AnyElement, App, Context, CursorStyle, Div, ExternalPaths, IntoElement, MouseButton, Render,
    Stateful, Window, div, prelude::*, px,
};
use std::path::PathBuf;

#[derive(Clone, Copy)]
struct TabDrag {
    from: usize,
}

struct TabDragPreview;

impl Render for TabDragPreview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(8.))
            .py(px(4.))
            .rounded(px(theme::RADIUS_SM))
            .bg(theme::surface())
            .border_1()
            .border_color(theme::border())
            .text_size(px(theme::scaled_font(theme::FONT_XS)))
            .child(t("Tab"))
    }
}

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
        .focus(|s| {
            s.bg(theme::surface_hover())
                .border_1()
                .border_color(theme::focus_ring())
        })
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

const BOARD_PAGE_PADDING: f32 = 24.;
const SPLITTER_WIDTH: f32 = 14.;
pub(crate) const MIN_BOARD_COLUMN_WIDTH: f32 = 240.;
pub(crate) const MIN_ANALYSIS_PANEL_WIDTH: f32 = 320.;

/// Computes the board column width from the content width and persisted split
/// ratio, enforcing minimum widths for both the board column and right panel.
pub(crate) fn analysis_board_width(available: f32, ratio: f32) -> f32 {
    let available = available.max(1.);
    let usable = (available - BOARD_PAGE_PADDING - SPLITTER_WIDTH).max(1.);
    let min_board = MIN_BOARD_COLUMN_WIDTH.min((usable - MIN_ANALYSIS_PANEL_WIDTH).max(140.));
    let max_board = (usable - MIN_ANALYSIS_PANEL_WIDTH).max(min_board);
    (available * ratio.clamp(0.0, 1.0)).clamp(min_board, max_board)
}

fn analysis_available_width(window: &Window, show_sidebar: bool) -> f32 {
    let sidebar = if show_sidebar { SIDEBAR_WIDTH } else { 0. };
    (f32::from(window.viewport_size().width) - sidebar).max(1.)
}

impl Workspace {
    pub(crate) fn set_board_split_ratio(
        &mut self,
        ratio: f32,
        window: &Window,
        persist: bool,
        cx: &mut Context<Self>,
    ) {
        let available = analysis_available_width(window, self.preferences.show_sidebar);
        let width = analysis_board_width(available, ratio);
        self.preferences.board_split_ratio = (width / available).clamp(
            crate::preferences::MIN_BOARD_SPLIT_RATIO,
            crate::preferences::MAX_BOARD_SPLIT_RATIO,
        );
        self.board_width = width;
        if persist {
            self.persist(cx);
        } else {
            cx.notify();
        }
    }

    pub(crate) fn set_board_split_from_x(
        &mut self,
        x: f32,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let sidebar = if self.preferences.show_sidebar {
            SIDEBAR_WIDTH
        } else {
            0.
        };
        let available = analysis_available_width(window, self.preferences.show_sidebar);
        let ratio = ((x - sidebar - 12.) / available).clamp(0.0, 1.0);
        self.set_board_split_ratio(ratio, window, false, cx);
    }

    pub(crate) fn reset_board_split_ratio(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.resizing = false;
        self.set_board_split_ratio(
            crate::preferences::DEFAULT_BOARD_SPLIT_RATIO,
            window,
            true,
            cx,
        );
    }

    pub(crate) fn analysis_splitter(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let ratio = self.preferences.board_split_ratio;
        let percent = (ratio * 100.).round() as i32;
        let resizing = self.resizing;
        div()
            .id("analysis-splitter")
            .debug_selector(|| "analysis-splitter".into())
            .role(gpui::Role::Splitter)
            .aria_label(t("Resize analysis panels"))
            .aria_numeric_value(f64::from(ratio) * 100.)
            .aria_min_numeric_value(f64::from(crate::preferences::MIN_BOARD_SPLIT_RATIO) * 100.)
            .aria_max_numeric_value(f64::from(crate::preferences::MAX_BOARD_SPLIT_RATIO) * 100.)
            .aria_numeric_value_step(3.)
            .aria_value(format!("{percent}%"))
            .track_focus(&self.split_focus)
            .tab_index(0)
            .focus(|s| s.bg(theme::surface_hover()))
            .hover(|s| s.bg(theme::surface_hover()))
            .when(resizing, |d| d.bg(theme::surface_hover()))
            .w(px(SPLITTER_WIDTH))
            .h_full()
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .border_l_1()
            .border_r_1()
            .border_color(theme::border_subtle())
            .cursor(CursorStyle::ResizeColumn)
            .tooltip(tooltip("Resize analysis panels"))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|view, event: &gpui::MouseDownEvent, window, cx| {
                    view.split_focus.focus(window, cx);
                    if event.click_count >= 2 {
                        view.reset_board_split_ratio(window, cx);
                    } else {
                        view.resizing = true;
                        cx.notify();
                    }
                }),
            )
            .on_key_down(cx.listener(|view, event: &gpui::KeyDownEvent, window, cx| {
                if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                    cx.stop_propagation();
                    view.reset_board_split_ratio(window, cx);
                }
            }))
            .child(
                div()
                    .w(px(4.))
                    .h(px(44.))
                    .rounded_full()
                    .when(resizing, |d| d.bg(theme::primary()))
                    .when(!resizing, |d| d.bg(theme::dimmed().opacity(0.7))),
            )
    }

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
                "sidebar-home",
                "home",
                "Home",
                self.page == Page::Home,
                Page::Home,
                cx,
            ))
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
            .child(
                div()
                    .id("sidebar-about")
                    .debug_selector(|| "sidebar-about".into())
                    .role(gpui::Role::Button)
                    .aria_label(t("About"))
                    .tab_index(0)
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(SIDEBAR_ITEM))
                    .flex_none()
                    .cursor_pointer()
                    .text_color(theme::text())
                    .hover(|s| {
                        s.bg(theme::surface_hover())
                            .text_color(theme::text_bright())
                    })
                    .focus(|s| {
                        s.bg(theme::surface_hover())
                            .border_1()
                            .border_color(theme::focus_ring())
                    })
                    .tooltip(tooltip("About"))
                    .child(icon("info-circle", 22., theme::text()))
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.open_about(window, cx);
                    })),
            )
            .child(sidebar_item(
                "sidebar-settings",
                "settings",
                "Settings",
                self.page == Page::Settings,
                Page::Settings,
                cx,
            ))
    }

    pub(crate) fn tab_bar(&mut self, cx: &mut Context<Self>) -> Div {
        while self.tab_focus.len() < self.documents.len() {
            let handle = cx.focus_handle().tab_stop(true);
            self.tab_focus.push(handle);
        }
        let mut tabs = div()
            .id("tabs")
            .flex()
            .items_center()
            .h_full()
            .min_w_0()
            .flex_1()
            .overflow_x_scroll();
        for (i, tab) in self.documents.iter().enumerate() {
            let tab_focus = self.tab_focus[i].clone();
            let title = tab.read(cx).title(cx);
            let dirty = self.dirty(i, cx);
            let display = if dirty {
                format!("● {title}")
            } else {
                title.clone()
            };
            let close_label = format!("{}: {title}", t("Close tab"));
            let tab_icon = if tab.read(cx).new_tab {
                None
            } else if tab.read(cx).is_play() {
                Some("swords")
            } else if tab.read(cx).source.is_some() || tab.read(cx).database.is_some() {
                Some("chess")
            } else {
                Some("zoom-check")
            };
            let active = i == self.game;
            let renaming = self
                .tab_rename
                .as_ref()
                .is_some_and(|rename| rename.index == i);
            let title_element: AnyElement = if renaming {
                let field = self.tab_rename.as_ref().unwrap().field.clone();
                div()
                    .id("tab-rename-wrap")
                    .debug_selector(|| "tab-rename-wrap".into())
                    .min_w(px(96.))
                    .max_w(px(150.))
                    .on_mouse_down_out(cx.listener(|view, _, window, cx| {
                        if view.tab_rename.is_some() {
                            view.finish_rename_tab(true, window, cx);
                        }
                    }))
                    .child(field)
                    .into_any_element()
            } else {
                div()
                    .min_w_0()
                    .truncate()
                    .text_size(px(theme::scaled_font(13.)))
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::text()
                    })
                    .child(display.clone())
                    .into_any_element()
            };
            let drag = TabDrag { from: i };
            tabs = tabs.child(
                div()
                    .id(("tab-shell", i))
                    .debug_selector(move || format!("tab-shell-{i}"))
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
                    .on_drag(drag, |_, _, _, cx| cx.new(|_| TabDragPreview))
                    .on_drop(cx.listener(move |view, drag: &TabDrag, _, cx| {
                        view.move_tab(drag.from, i, cx);
                    }))
                    .child(
                        div()
                            .id(("tab", i))
                            .debug_selector(move || format!("tab-{i}"))
                            .role(gpui::Role::Tab)
                            .aria_selected(active)
                            .aria_label(display.clone())
                            .track_focus(&tab_focus)
                            .tab_index(0)
                            .focus(|s| s.border_1().border_color(theme::focus_ring()))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .h_full()
                            .pl(px(theme::SPACE_SM))
                            .min_w_0()
                            .cursor_pointer()
                            .children(tab_icon.map(|name| {
                                icon(
                                    name,
                                    14.,
                                    if active {
                                        theme::text()
                                    } else {
                                        theme::dimmed()
                                    },
                                )
                            }))
                            .child(title_element)
                            .on_click(cx.listener(
                                move |view, event: &gpui::ClickEvent, window, cx| {
                                    view.focus.focus(window, cx);
                                    if event.click_count() == 2 {
                                        view.begin_rename_tab(i, window, cx);
                                    } else {
                                        view.tab_menu = None;
                                        view.switch(i, cx);
                                    }
                                },
                            ))
                            .on_aux_click(cx.listener(
                                move |view, event: &gpui::ClickEvent, window, cx| {
                                    if let gpui::ClickEvent::Mouse(mouse) = event {
                                        match mouse.down.button {
                                            MouseButton::Middle => {
                                                view.close_tab(i, window, cx);
                                            }
                                            MouseButton::Right => {
                                                let position = mouse.up.position;
                                                view.open_tab_menu(
                                                    i,
                                                    f32::from(position.x),
                                                    f32::from(position.y),
                                                );
                                                cx.notify();
                                            }
                                            _ => {}
                                        }
                                    }
                                },
                            ))
                            .on_key_down(cx.listener(
                                move |view, event: &gpui::KeyDownEvent, window, cx| {
                                    if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                                        view.focus.focus(window, cx);
                                        view.tab_menu = None;
                                        view.switch(i, cx);
                                    }
                                },
                            )),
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
                .debug_selector(|| "tab-new".into())
                .role(gpui::Role::Button)
                .aria_label(t("New Tab"))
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
                .tooltip(tooltip("New Tab"))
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

    /// Pushes a Mantine-style notification toast and schedules its dismissal.
    pub(crate) fn toast(
        &mut self,
        kind: crate::ui::ToastKind,
        message: impl Into<String>,
        cx: &mut Context<Self>,
    ) -> u64 {
        let id = self.toasts.push(kind, message);
        cx.notify();
        let executor = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            executor.timer(std::time::Duration::from_secs(4)).await;
            let _ = this.update(cx, |view, cx| {
                if view.toasts.remove(id) {
                    cx.notify();
                }
            });
        })
        .detach();
        id
    }

    pub(crate) fn toast_success(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.toast(crate::ui::ToastKind::Success, message, cx);
    }

    pub(crate) fn toast_error(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.toast(crate::ui::ToastKind::Error, message, cx);
    }

    pub(crate) fn toast_info(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.toast(crate::ui::ToastKind::Info, message, cx);
    }

    pub(crate) fn toast_warning(&mut self, message: impl Into<String>, cx: &mut Context<Self>) {
        self.toast(crate::ui::ToastKind::Warning, message, cx);
    }

    #[allow(dead_code)]
    pub(crate) fn dismiss_toast(&mut self, id: u64, cx: &mut Context<Self>) {
        if self.toasts.remove(id) {
            cx.notify();
        }
    }

    pub(crate) fn status_line(&self, window: &Window, cx: &App) -> String {
        if !self.move_input.is_empty()
            && self.preferences.move_input
            && self.focus.is_focused(window)
        {
            t("Move: {input} · Enter to play · Esc to cancel").replace("{input}", &self.move_input)
        } else if let Some(job) = self.active_report_job() {
            t("{done} of {total} positions")
                .replace("{done}", &job.done.to_string())
                .replace("{total}", &job.total.to_string())
        } else if self.message.is_empty() {
            let split = self.comparison.is_some();
            let new_tab = self.documents[self.game].read(cx).new_tab;
            t(match self.page {
                Page::Setup if self.setup_board.in_place_target.is_some() => {
                    "Edit the current position · Apply replaces the game · Esc cancels"
                }
                Page::Setup => "Choose a piece and click a square · Apply opens a new tab · Esc cancels",
                Page::Play if self.preferences.move_input => {
                    "Play: click or drag a piece, type a move (e2e4) and press Enter · Esc cancels"
                }
                Page::Play => "Play: click or drag a piece · Esc cancels",
                Page::Puzzles => "Puzzles: click or drag a move · Get a Hint or View Solution · Esc clears the selection",
                Page::Databases => "Databases: select a database, double-click or Enter opens it · Esc closes dialogs",
                Page::DatabaseView => "Database: select rows with the arrow keys · Enter or double-click opens a game · Esc returns to Databases",
                Page::Engines => "Engines: add a local UCI engine, edit its options, or remove it · Esc closes dialogs",
                Page::Accounts => "Accounts: add a Lichess or Chess.com account, download games or import a game URL · Esc closes dialogs",
                Page::Files => "Files: select a file, Enter opens it, Delete asks before deleting, type to search · Esc closes dialogs",
                Page::Home => "Open a PGN or an exported SVG · Esc returns to the board",
                Page::Settings => "Preview settings · Esc returns to the board",
                Page::Board if new_tab => "Choose an action or open a recent file · Esc returns to the board",
                Page::Board if split => "Click the second board to swap sides · Join hides it without closing its tab",
                Page::Board if self.preferences.move_input => {
                    "Type a move (e2e4) and press Enter · Tab for comments · Ctrl/Cmd+S saves to the file · Save As creates a copy"
                }
                Page::Board => "Tab for comments · Ctrl/Cmd+S saves to the file · Save As creates a copy",
            })
            .to_owned()
        } else {
            self.message.clone()
        }
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        theme::sync_window_appearance(matches!(
            window.appearance(),
            gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
        ));
        if self.welcome.open {
            return self.welcome_page(cx);
        }
        theme::sync_window_appearance(matches!(
            window.appearance(),
            gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
        ));
        let viewport = window.viewport_size();
        let split = self.comparison.is_some();
        let sidebar_width = if self.preferences.show_sidebar {
            SIDEBAR_WIDTH
        } else {
            0.
        };
        let content_width = (f32::from(viewport.width) - sidebar_width).max(1.);
        let ratio_width = analysis_board_width(content_width, self.preferences.board_split_ratio);
        let width = if split {
            let split_available = content_width * 0.46;
            ratio_width
                .min((split_available - 12.) / 2.)
                .min(f32::from(viewport.height) - 165.)
                .max(140.)
        } else {
            ratio_width.min(f32::from(viewport.height) - 165.).max(140.)
        };
        self.board_width = width;
        let status = self.status_line(window, cx);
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
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                .text_color(theme::text())
                .child(t("Promote to"))
                .children(choices.map(|(label, piece)| {
                    let mv = format!("{prefix}{piece}");
                    button(label).on_click(cx.listener(move |view, _, _, cx| view.play(&mv, cx)))
                }))
        });
        let content = match self.page {
            Page::Setup => self.setup_board.panel(
                (f32::from(viewport.width) - sidebar_width - 64.).min(512.),
                self.theme.colors(),
                self.piece_set(),
                cx,
            ),
            Page::Board if self.documents[self.game].read(cx).new_tab => div()
                .flex()
                .flex_1()
                .min_h_0()
                .min_w_0()
                .child(self.new_tab_page(cx)),
            Page::Board => self.board_page_canvas(width, cx),
            Page::Play => {
                let play_width = ((f32::from(viewport.width) - sidebar_width) * 0.44)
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
                let board_width = ((f32::from(viewport.width) - sidebar_width) * 0.42)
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
        let show_sidebar = self.preferences.show_sidebar;
        let show_tab_bar = self.preferences.show_tab_bar;
        let menu_active = self.menu.is_active();
        div()
            .id("workspace-root")
            .size_full()
            .relative()
            .flex()
            .bg(theme::background())
            .text_color(theme::text())
            .text_size(px(theme::scaled_font(theme::FONT_BASE)))
            .track_focus(&self.focus)
            .key_context(if menu_active { "Menu" } else { "Board" })
            .on_key_down(cx.listener(Self::type_move))
            .on_action(cx.listener(Self::cycle_focus))
            .on_action(cx.listener(Self::compare))
            .on_action(cx.listener(Self::show_report))
            .on_action(cx.listener(Self::board_setup))
            .on_action(cx.listener(Self::escape))
            .on_action(cx.listener(Self::new_game))
            .on_action(cx.listener(Self::save))
            .on_action(cx.listener(Self::save_as))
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
            .on_action(cx.listener(Self::copy_pgn))
            .on_action(cx.listener(Self::clear_shapes))
            .on_action(cx.listener(Self::promote))
            .on_action(cx.listener(Self::delete_move))
            .on_action(cx.listener(Self::image))
            .on_action(cx.listener(Self::back))
            .on_action(cx.listener(Self::forward))
            .on_action(cx.listener(Self::go_start))
            .on_action(cx.listener(Self::go_end))
            .on_action(cx.listener(Self::go_branch_start))
            .on_action(cx.listener(Self::go_branch_end))
            .on_action(cx.listener(Self::next_branch))
            .on_action(cx.listener(Self::previous_branch))
            .on_action(cx.listener(Self::next_branching))
            .on_action(cx.listener(Self::previous_branching))
            .on_action(cx.listener(Self::toggle_eval_bar))
            .on_action(cx.listener(Self::toggle_all_engines))
            .on_action(cx.listener(Self::toggle_blur))
            .on_action(cx.listener(Self::previous_game))
            .on_action(cx.listener(Self::next_game))
            .on_action(cx.listener(Self::toggle_sidebar))
            .on_action(cx.listener(Self::toggle_tab_bar))
            .on_action(cx.listener(Self::practice_tab))
            .on_action(cx.listener(Self::analysis_tab))
            .on_action(cx.listener(Self::database_tab))
            .on_action(cx.listener(Self::annotate_tab))
            .on_action(cx.listener(Self::info_tab))
            .on_action(cx.listener(Self::annotation_brilliant))
            .on_action(cx.listener(Self::annotation_good))
            .on_action(cx.listener(Self::annotation_interesting))
            .on_action(cx.listener(Self::annotation_dubious))
            .on_action(cx.listener(Self::annotation_mistake))
            .on_action(cx.listener(Self::annotation_blunder))
            .on_action(cx.listener(Self::rename_active_tab))
            .on_action(cx.listener(Self::flip))
            .on_action(cx.listener(Self::open))
            .on_action(cx.listener(Self::menu_reload))
            .on_action(cx.listener(Self::menu_toggle_fullscreen))
            .on_action(cx.listener(Self::menu_open_documentation))
            .on_action(cx.listener(Self::menu_clear_saved_data))
            .on_action(cx.listener(Self::menu_open_logs))
            .on_action(cx.listener(Self::menu_import_from_tauri))
            .on_action(cx.listener(Self::menu_check_for_updates))
            .on_action(cx.listener(Self::menu_show_about))
            .on_action(cx.listener(Self::menu_hide_window))
            .on_action(cx.listener(Self::start))
            .on_action(cx.listener(Self::stop))
            .on_drop(cx.listener(|view, paths: &ExternalPaths, _, cx| {
                view.handle_dropped_paths(paths.paths().iter().cloned(), cx);
            }))
            .on_drop(cx.listener(|view, path: &PathBuf, _, cx| {
                view.handle_dropped_paths([path.clone()], cx);
            }))
            .on_mouse_move(
                cx.listener(|view, event: &gpui::MouseMoveEvent, window, cx| {
                    if view.resizing {
                        view.set_board_split_from_x(f32::from(event.position.x), window, cx);
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|view, _, _, cx| {
                    if view.resizing {
                        view.resizing = false;
                        view.persist(cx);
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|view, _, _, cx| {
                    if view.resizing {
                        view.resizing = false;
                        view.persist(cx);
                    }
                }),
            )
            .when(show_sidebar, |root| root.child(self.sidebar(cx)))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .when(crate::menus::shows_in_app_menu(), |column| {
                        column.child(self.menu_bar(cx))
                    })
                    .when(show_tab_bar, |column| column.child(self.tab_bar(cx)))
                    .child(div().flex().flex_1().min_h_0().min_w_0().child(content))
                    .children(promotion)
                    .child(
                        div()
                            .id("status-line")
                            .flex_none()
                            .px(px(theme::SPACE_SM))
                            .pb(px(6.))
                            .pt(px(2.))
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(theme::dimmed())
                            .truncate()
                            .tooltip(crate::ui::tooltip_owned(status.clone()))
                            .child(status),
                    ),
            )
            .children(self.menu_overlay(cx))
            .children(self.tab_menu_overlay(cx))
            .children(self.confirm_dialog(cx))
            .children(self.file_dialog(cx))
            .children(if self.about_open {
                Some(self.about_dialog(cx))
            } else {
                None
            })
            .children(self.update_dialog(cx))
            .children(self.report_dialog_overlay(cx))
            .children(self.fide_dialog_overlay(cx))
            .children(self.auto_save_notice(cx))
            .children((!self.toasts.is_empty()).then(|| crate::ui::toast_overlay(&self.toasts)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;

    #[gpui::test]
    fn typed_move_input_respects_move_input_preference(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let mut view = Workspace::new(cx);
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.preferences.move_input = true;
            cx.notify();
        });
        cx.run_until_parked();
        cx.simulate_keystrokes("e");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert_eq!(view.move_input, "e"));
        let status = workspace.update_in(cx, |view, window, cx| view.status_line(window, cx));
        assert!(status.contains("Move: e"), "{status}");

        workspace.update(cx, |view, cx| {
            view.preferences.move_input = false;
            view.move_input.clear();
            cx.notify();
        });
        cx.run_until_parked();
        let status = workspace.update_in(cx, |view, window, cx| view.status_line(window, cx));
        assert!(!status.contains("Type a move"), "{status}");
        assert!(status.contains("Tab for comments"), "{status}");
        cx.simulate_keystrokes("e");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(view.move_input.is_empty()));

        workspace.update(cx, |view, cx| view.open_play_tab(cx));
        cx.run_until_parked();
        let status = workspace.update_in(cx, |view, window, cx| view.status_line(window, cx));
        assert!(status.contains("Play: click or drag a piece"), "{status}");
        assert!(!status.contains("type a move"), "{status}");
        workspace.update(cx, |view, cx| {
            view.preferences.move_input = true;
            cx.notify();
        });
        cx.run_until_parked();
        let status = workspace.update_in(cx, |view, window, cx| view.status_line(window, cx));
        assert!(status.contains("type a move (e2e4)"), "{status}");
    }

    #[gpui::test]
    fn sidebar_places_home_first_and_keeps_relative_order(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (_workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        let ids = [
            "sidebar-home",
            "sidebar-board",
            "sidebar-play",
            "sidebar-puzzles",
            "sidebar-accounts",
            "sidebar-files",
            "sidebar-databases",
            "sidebar-engines",
        ];
        let ys: Vec<f32> = ids
            .iter()
            .map(|id| {
                let bounds = cx
                    .debug_bounds(id)
                    .unwrap_or_else(|| panic!("missing sidebar entry {id}"));
                f32::from(bounds.origin.y)
            })
            .collect();
        assert!(
            ys.windows(2).all(|pair| pair[0] < pair[1]),
            "sidebar order: {ys:?}"
        );
        // Settings stays pinned at the bottom, below Engines.
        let settings = f32::from(cx.debug_bounds("sidebar-settings").unwrap().origin.y);
        assert!(settings > *ys.last().unwrap(), "settings y {settings}");
    }
    #[test]
    fn analysis_board_width_respects_minimums_and_ratio() {
        // 1280px window minus 48px sidebar.
        let available = 1232.;
        let width = analysis_board_width(available, 0.46);
        assert!((width - available * 0.46).abs() < 0.01);
        let panel = available - 24. - 14. - width;
        assert!(panel >= MIN_ANALYSIS_PANEL_WIDTH - 0.01);
        // Min/max ratios clamp to minimum board and panel widths.
        assert_eq!(analysis_board_width(available, 0.0), MIN_BOARD_COLUMN_WIDTH);
        assert_eq!(
            analysis_board_width(available, 1.0),
            available - 24. - 14. - MIN_ANALYSIS_PANEL_WIDTH
        );
        // 1600px window minus 48px sidebar keeps ~46% default board column.
        let wide = analysis_board_width(1552., 0.46);
        assert!((wide - 1552. * 0.46).abs() < 0.01);
        assert!(1552. - 24. - 14. - wide >= MIN_ANALYSIS_PANEL_WIDTH);
    }

    #[gpui::test]
    fn analysis_splitter_drag_keyboard_reset_and_persist(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        let splitter = cx.debug_bounds("analysis-splitter").expect("splitter");
        let before = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        let center = splitter.center();
        cx.simulate_mouse_down(center, MouseButton::Left, Default::default());
        cx.run_until_parked();
        cx.simulate_mouse_move(
            gpui::point(center.x + px(80.), center.y),
            MouseButton::Left,
            Default::default(),
        );
        cx.run_until_parked();
        cx.simulate_mouse_up(
            gpui::point(center.x + px(80.), center.y),
            MouseButton::Left,
            Default::default(),
        );
        cx.run_until_parked();
        let after_drag = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        assert!(after_drag > before + 0.02, "drag {before} -> {after_drag}");

        // Ratio persisted to preferences.json after mouse-up.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            cx.executor()
                .advance_clock(std::time::Duration::from_millis(25));
            cx.run_until_parked();
            if let Ok(loaded) = crate::preferences::load_from_dir(profile.path())
                && (loaded.board_split_ratio - after_drag).abs() < 0.001
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "ratio was not persisted"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // Keyboard: focus splitter, arrows resize, Home/End clamp, Enter resets.
        let splitter = cx.debug_bounds("analysis-splitter").unwrap().center();
        cx.simulate_click(splitter, Default::default());
        cx.run_until_parked();
        cx.simulate_keystrokes("right");
        cx.run_until_parked();
        let after_right = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        assert!(
            after_right > after_drag + 0.02,
            "keyboard {after_drag} -> {after_right}"
        );
        cx.simulate_keystrokes("left");
        cx.run_until_parked();
        let after_left = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        assert!(after_left < after_right - 0.01);
        cx.simulate_keystrokes("end");
        cx.run_until_parked();
        let at_end = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        assert!(at_end > after_right);
        cx.simulate_keystrokes("home");
        cx.run_until_parked();
        let at_home = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        assert!(at_home < after_left);
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        let reset = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        assert!(
            (reset - crate::preferences::DEFAULT_BOARD_SPLIT_RATIO).abs() < 0.001,
            "reset {reset}"
        );

        // Double-click resets a changed ratio and stops resizing.
        cx.simulate_keystrokes("right");
        cx.run_until_parked();
        let changed = workspace.read_with(cx, |view, _| view.preferences.board_split_ratio);
        assert!((changed - reset).abs() > 0.01);
        let splitter = cx.debug_bounds("analysis-splitter").unwrap().center();
        cx.simulate_event(gpui::MouseDownEvent {
            button: MouseButton::Left,
            position: splitter,
            modifiers: Default::default(),
            click_count: 2,
            first_mouse: false,
        });
        cx.run_until_parked();
        cx.simulate_mouse_up(splitter, MouseButton::Left, Default::default());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!((view.preferences.board_split_ratio - reset).abs() < 0.001);
            assert!(!view.resizing);
        });
    }

    #[gpui::test]
    fn tab_bar_focus_order_tabs_close_buttons_and_enter_switch(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            if view.active_is_new_tab(cx) {
                view.convert_new_tab_to_analysis(None, cx);
            }
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.add_tab(
                crate::Document::new(ec_domain::Tree::default(), None, 0, None),
                cx,
            );
            view.switch(0, cx);
        });
        cx.run_until_parked();
        let (tab0, tab1) = workspace.read_with(cx, |view, _| {
            assert!(view.tab_focus.len() >= 2);
            (view.tab_focus[0].clone(), view.tab_focus[1].clone())
        });
        cx.update(|window, app| tab0.focus(window, app));
        cx.run_until_parked();
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(tab0.clone())
        );
        // Tab 0 -> its close button -> tab 1.
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        let after_first_tab = cx.update(|window, app| window.focused(app));
        assert_ne!(after_first_tab, Some(tab0.clone()));
        assert_ne!(after_first_tab, Some(tab1.clone()));
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(tab1.clone()),
            "second Tab reaches the next tab"
        );
        // Enter on the focused tab switches to it.
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert_eq!(view.game, 1));
    }

    #[gpui::test]
    fn toast_queue_renders_and_dismisses(cx: &mut gpui::TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let profile_dir = profile.path().to_path_buf();
        cx.update(bind_keys);
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("toast-stack").is_none());
        let id = workspace.update(cx, |view, cx| {
            view.toast(crate::ui::ToastKind::Success, "File moved", cx)
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("toast-stack").is_some());
        assert!(cx.debug_bounds("toast-1").is_some());
        assert_eq!(id, 1);
        workspace.update(cx, |view, _| {
            assert_eq!(view.toasts.items().len(), 1);
            assert_eq!(view.toasts.items()[0].kind, crate::ui::ToastKind::Success);
            assert_eq!(view.toasts.items()[0].message, "File moved");
        });
        let error_id = workspace.update(cx, |view, cx| {
            view.toast(crate::ui::ToastKind::Error, "Failed", cx)
        });
        assert_eq!(error_id, 2);
        workspace.update(cx, |view, cx| {
            view.toast_warning("Skipped", cx);
        });
        workspace.update(cx, |view, cx| {
            view.toast_info("Heads up", cx);
        });
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.toasts.items().len(), 4));
        workspace.update(cx, |view, cx| {
            view.dismiss_toast(id, cx);
        });
        cx.run_until_parked();
        let _ = id;
        assert!(cx.debug_bounds("toast-1").is_none());
        assert!(cx.debug_bounds("toast-2").is_some());
        workspace.update(cx, |view, _| {
            assert_eq!(view.toasts.items().len(), 3);
            assert!(!view.toasts.remove(id));
        });
    }

    #[test]
    fn toast_queue_orders_and_removes_by_id() {
        let mut queue = crate::ui::ToastQueue::new();
        assert!(queue.is_empty());
        let a = queue.push(crate::ui::ToastKind::Info, "one");
        let b = queue.push(crate::ui::ToastKind::Error, "two");
        assert_ne!(a, b);
        assert_eq!(queue.items().len(), 2);
        assert_eq!(queue.items()[0].message, "one");
        assert!(queue.remove(a));
        assert!(!queue.remove(a));
        assert_eq!(queue.items().len(), 1);
        assert_eq!(queue.items()[0].id, b);
    }
}

//! Home page: action cards and recent files.

use crate::i18n::text as t;
use crate::theme;
use crate::ui::{button, card, home_card, icon, light_button};
use crate::{New, Setup, Workspace};
use gpui::{Context, Div, div, prelude::*, px};

impl Workspace {
    pub(crate) fn home_page(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let play = light_button("home-play", "Play", "Play").on_click(cx.listener(
            |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.open_play_tab(cx);
            },
        ));
        let puzzles = light_button("home-puzzles", "Train", "Train").on_click(cx.listener(
            |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.navigate_sidebar(crate::Page::Puzzles, cx);
            },
        ));
        let analysis = light_button("home-new", "New game", "New game").on_click(cx.listener(
            |view, _, window, cx| {
                view.focus.focus(window, cx);
                view.new_game(&New, window, cx);
            },
        ));
        let import = light_button("home-open", "Import", "Import Game")
            .debug_selector(|| "home-open".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.home_import_open(cx);
            }));
        let setup = light_button(
            "home-setup",
            "New from clipboard FEN",
            "New from clipboard FEN",
        )
        .on_click(cx.listener(|view, _, window, cx| {
            view.focus.focus(window, cx);
            view.setup(&Setup, window, cx);
        }));
        let mut recent_card = card()
            .w_full()
            .gap(px(theme::SPACE_SM))
            .p(px(theme::SPACE_MD))
            .min_w_0()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(theme::SPACE_SM))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(theme::FONT_LG))
                                    .font_weight(theme::WEIGHT_SEMIBOLD)
                                    .text_color(theme::text_bright())
                                    .child(t("Recent files")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::FONT_XS))
                                    .text_color(theme::dimmed())
                                    .child(t("Files opened in this session")),
                            ),
                    )
                    .child(
                        button("Clear history").on_click(cx.listener(|view, _, _, cx| {
                            view.recent.clear();
                            view.persist(cx);
                        })),
                    ),
            );
        if self.recent.is_empty() {
            recent_card = recent_card.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(theme::SPACE_XS))
                    .h(px(160.))
                    .child(icon("clock", 48., theme::text().opacity(0.3)))
                    .child(
                        div()
                            .text_size(px(theme::FONT_SM))
                            .text_color(theme::dimmed())
                            .child(t("No recent files yet")),
                    ),
            );
        }
        for (i, path) in self.recent.iter().cloned().enumerate() {
            let label = path.display().to_string();
            recent_card = recent_card.child(
                div()
                    .id(("path", i))
                    .role(gpui::Role::Button)
                    .aria_label(label.clone())
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .gap(px(theme::SPACE_XS))
                    .py(px(6.))
                    .px(px(theme::SPACE_SM))
                    .rounded(px(theme::RADIUS_SM))
                    .min_w_0()
                    .cursor_pointer()
                    .hover(|d| d.bg(theme::surface_hover()))
                    .child(icon("chess", 20., theme::dimmed()))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(theme::FONT_SM))
                            .child(label),
                    )
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.load_game(Some(path.clone()), 0, cx);
                    })),
            );
        }
        let mut page = div()
            .id("home-page")
            .debug_selector(|| "home-page".into())
            .relative()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_MD))
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px(px(theme::SPACE_SM))
            .pt(px(8.))
            .pb(px(theme::SPACE_SM));
        if let Some(error) = self.profile_error.clone() {
            page = page.child(
                div()
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::danger())
                    .child(format!("{}: {error}", t("Settings are not saved"))),
            );
        }
        page = page
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap(px(theme::SPACE_MD))
                    .child(home_card(
                        "swords",
                        "Play Chess",
                        "Play against an engine or a friend",
                        play,
                    ))
                    .child(home_card(
                        "puzzle",
                        "Puzzles",
                        "Train your chess skills",
                        puzzles,
                    ))
                    .child(home_card(
                        "chess",
                        "Analysis Board",
                        "Create a new game and analyze positions",
                        analysis,
                    ))
                    .child(home_card(
                        "file-import",
                        "Import Game",
                        "Open a PGN file or exported board image",
                        import,
                    ))
                    .child(home_card(
                        "edit",
                        "Board Setup",
                        "Edit a position or start from a clipboard FEN",
                        setup,
                    )),
            )
            .child(recent_card);
        if self.accounts.home_import_open {
            page = page.child(self.home_import_dialog(cx));
        }
        page
    }
}

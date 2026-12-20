//! Home page: five starting actions, recent files and the new-repertoire
//! dialog mirrored from React's `NewTabHome`.

use crate::files::{self, FileType};
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{
    button, card, home_card, icon, light_button, primary_button, segment, segment_group,
};
use crate::{Document, PanelTab, Workspace};
use ec_domain::Tree;
use gpui::{Context, Div, Stateful, div, prelude::*, px};
use std::path::Path;

pub(crate) fn recent_display_name(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".pgn") {
        name[..name.len() - 4].to_string()
    } else {
        name
    }
}

fn repertoire_pgn(name: &str, black: bool) -> String {
    let escaped = name.replace('\\', "").replace('"', "'");
    let orientation = if black { "black" } else { "white" };
    format!(
        "[Event \"{escaped}\"]\n[Site \"?\"]\n[Date \"????.??.??\"]\n[Round \"?\"]\n[White \"?\"]\n[Black \"?\"]\n[Result \"*\"]\n[Orientation \"{orientation}\"]\n\n*\n"
    )
}

impl Workspace {
    pub(crate) fn open_home_repertoire(
        &mut self,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.home_rep_open = true;
        self.home_rep_black = false;
        self.home_rep_error.clear();
        self.home_rep_name
            .update(cx, |field, cx| field.set_text(String::new(), cx));
        let field = self.home_rep_name.clone();
        window.defer(cx, move |window, cx| {
            field.update(cx, |field, cx| field.focus(window, cx));
        });
        cx.notify();
    }

    pub(crate) fn close_home_repertoire(&mut self, cx: &mut Context<Self>) {
        self.home_rep_open = false;
        self.home_rep_error.clear();
        cx.notify();
    }

    pub(crate) fn home_repertoire_submit(&mut self, cx: &mut Context<Self>) {
        let name = self.home_rep_name.read(cx).text().trim().to_string();
        if name.is_empty() {
            self.home_rep_error = t("Please enter a name").into();
            cx.notify();
            return;
        }
        let dir = files::document_dir(self.profile_dir.as_deref());
        let pgn = repertoire_pgn(&name, self.home_rep_black);
        match files::create_file(&dir, &name, FileType::Repertoire, Some(&pgn)) {
            Ok(path) => {
                self.home_rep_open = false;
                self.home_rep_error.clear();
                self.home_rep_name
                    .update(cx, |field, cx| field.set_text(String::new(), cx));
                self.files_refresh(cx);
                self.panel_tab = PanelTab::Practice;
                self.load_game(Some(path), 0, cx);
            }
            Err(error) => {
                self.home_rep_error = error.to_string();
                cx.notify();
            }
        }
    }

    pub(crate) fn home_repertoire_dialog(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(theme::SPACE_MD))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .child(t("Name")),
                    )
                    .child(self.home_rep_name.clone()),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_size(px(theme::FONT_SM))
                            .font_weight(theme::WEIGHT_MEDIUM)
                            .child(t("For")),
                    )
                    .child(segment_group([
                        segment("home-rep-white", "White", !self.home_rep_black)
                            .debug_selector(|| "home-rep-white".into())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.home_rep_black = false;
                                cx.notify();
                            })),
                        segment("home-rep-black", "Black", self.home_rep_black)
                            .debug_selector(|| "home-rep-black".into())
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.home_rep_black = true;
                                cx.notify();
                            })),
                    ])),
            );
        if !self.home_rep_error.is_empty() {
            body = body.child(
                div()
                    .debug_selector(|| "home-rep-error".into())
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::danger())
                    .child(self.home_rep_error.clone()),
            );
        }
        body = body.child(
            div()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(8.))
                .pt(px(4.))
                .child(
                    button("Cancel")
                        .debug_selector(|| "home-rep-cancel".into())
                        .on_click(cx.listener(|view, _, _, cx| view.close_home_repertoire(cx))),
                )
                .child(
                    primary_button("home-rep-create", "Create", "Create repertoire")
                        .debug_selector(|| "home-rep-create".into())
                        .h(px(32.))
                        .on_click(cx.listener(|view, _, _, cx| view.home_repertoire_submit(cx))),
                ),
        );
        div()
            .id("home-rep-dialog")
            .debug_selector(|| "home-rep-dialog".into())
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme::dim_black())
            .child(
                card()
                    .w(px(400.))
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .p(px(theme::SPACE_MD))
                            .border_b_1()
                            .border_color(theme::border())
                            .child(
                                div()
                                    .text_size(px(theme::FONT_LG))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t("New Repertoire")),
                            )
                            .child(
                                crate::ui::icon_button("home-rep-close", "x", "Close", false, 26.)
                                    .on_click(
                                        cx.listener(|view, _, _, cx| {
                                            view.close_home_repertoire(cx)
                                        }),
                                    ),
                            ),
                    )
                    .child(body),
            )
    }

    pub(crate) fn home_page(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let play = light_button("home-play", "Play", "Play")
            .debug_selector(|| "home-play".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.open_play_tab(cx);
            }));
        let puzzles = light_button("home-puzzles", "Train", "Train")
            .debug_selector(|| "home-puzzles".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.navigate_sidebar(crate::Page::Puzzles, cx);
            }));
        let analysis = light_button("home-new", "Open", "Analysis Board")
            .debug_selector(|| "home-new".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.add_tab(Document::new(Tree::default(), None, 0, None), cx);
            }));
        let repertoire = light_button("home-repertoire", "Create", "New Repertoire")
            .debug_selector(|| "home-repertoire".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.open_home_repertoire(window, cx);
            }));
        let import = light_button("home-open", "Import", "Import Game")
            .debug_selector(|| "home-open".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.home_import_open(cx);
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
            let label = recent_display_name(&path);
            let tooltip_path = path.display().to_string();
            recent_card = recent_card.child(
                div()
                    .id(("home-recent", i))
                    .debug_selector(move || format!("home-recent-{i}"))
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
                    .tooltip(crate::ui::tooltip_owned(tooltip_path))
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
            .min_w_0()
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
                    .flex()
                    .flex_wrap()
                    .items_stretch()
                    .gap(px(theme::SPACE_MD))
                    .content_start()
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(home_card(
                                "swords",
                                "Play Chess",
                                "Play against an engine or a friend",
                                play,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(home_card(
                                "chess",
                                "Analysis Board",
                                "Analyze a game or position",
                                analysis,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(home_card(
                                "book",
                                "New Repertoire",
                                "Build and practice your opening repertoire",
                                repertoire,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(home_card(
                                "file-import",
                                "Import Game",
                                "Open a PGN file or exported board image",
                                import,
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(home_card(
                                "puzzle",
                                "Puzzles",
                                "Train your chess skills",
                                puzzles,
                            )),
                    ),
            )
            .child(recent_card);
        if self.accounts.home_import_open {
            page = page.child(self.home_import_dialog(cx));
        }
        if self.home_rep_open {
            page = page.child(self.home_repertoire_dialog(cx));
        }
        page
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;
    use std::path::PathBuf;

    #[gpui::test]
    fn home_cards_recent_files_and_pruning(cx: &mut gpui::TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        files::set_document_dir(profile.path(), docs.path()).unwrap();
        let existing = docs.path().join("Club Night.pgn");
        std::fs::write(&existing, "[White \"Alice\"]\n[Black \"Bob\"]\n\n1. e4 *").unwrap();
        let recent_existing = existing.clone();
        let missing = docs.path().join("gone.pgn");
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.recent = vec![PathBuf::from(&missing), recent_existing];
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.navigate_sidebar(crate::Page::Home, cx));
        cx.run_until_parked();
        for id in [
            "home-play",
            "home-new",
            "home-repertoire",
            "home-open",
            "home-puzzles",
        ] {
            assert!(cx.debug_bounds(id).is_some(), "missing card {id}");
        }
        workspace.update(cx, |view, _| {
            assert_eq!(view.recent, vec![existing.clone()]);
        });
        assert_eq!(recent_display_name(&existing), "Club Night");
        assert!(cx.debug_bounds("home-recent-0").is_some());
        let row = cx.debug_bounds("home-recent-0").unwrap().center();
        cx.simulate_click(row, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });
    }

    #[gpui::test]
    fn home_creates_repertoire_file_and_opens_practice(cx: &mut gpui::TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        files::set_document_dir(profile.path(), docs.path()).unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.navigate_sidebar(crate::Page::Home, cx));
        cx.run_until_parked();
        let create = cx.debug_bounds("home-repertoire").unwrap().center();
        cx.simulate_click(create, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("home-rep-dialog").is_some());
        // Empty names are refused.
        let submit = cx.debug_bounds("home-rep-create").unwrap().center();
        cx.simulate_click(submit, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("home-rep-error").is_some());
        workspace.update(cx, |view, cx| {
            view.home_rep_name
                .update(cx, |field, cx| field.set_text("Sicilian".into(), cx));
            view.home_rep_black = true;
        });
        cx.run_until_parked();
        let submit = cx.debug_bounds("home-rep-create").unwrap().center();
        cx.simulate_click(submit, Default::default());
        cx.run_until_parked();
        let file = docs.path().join("Sicilian.pgn");
        assert!(file.is_file());
        let info: crate::files::FileInfoMetadata =
            serde_json::from_slice(&std::fs::read(docs.path().join("Sicilian.info")).unwrap())
                .unwrap();
        assert_eq!(info.kind, FileType::Repertoire);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("[Orientation \"black\"]"));
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            assert_eq!(view.panel_tab, PanelTab::Practice);
            assert_eq!(
                view.documents[view.game].read(cx).path.as_deref(),
                Some(file.as_path())
            );
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("practice-panel").is_some());
    }
}

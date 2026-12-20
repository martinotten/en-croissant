//! Per-tab "New Tab" chooser mirrored from React's `NewTabHome`: five
//! starting cards plus the recent-files list. Actions convert this tab in
//! place (or open the existing dialog/page flows).

use crate::Workspace;
use crate::files::FileType;
use crate::i18n::text as t;
use crate::pages::home::{
    recent_age, recent_display_name, recent_due_count, recent_file_type, recent_icon,
};
use crate::theme;
use crate::ui::{activate_with_key, card, icon, tooltip_owned};
use gpui::{Context, Div, Stateful, Window, div, prelude::*, px};
use std::path::Path;
use std::rc::Rc;

type Activation = Rc<dyn Fn(&mut Workspace, &mut Window, &mut Context<Workspace>)>;

#[allow(clippy::too_many_arguments)]
fn new_tab_card(
    id: &'static str,
    icon_name: &'static str,
    title: &'static str,
    description: &'static str,
    action_label: &'static str,
    cx: &mut Context<Workspace>,
    on_activate: impl Fn(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
) -> Stateful<Div> {
    let activate: Activation = Rc::new(on_activate);
    let click = Rc::clone(&activate);
    let key = Rc::clone(&activate);
    let label = t(title);
    let element = div()
        .id(id)
        .debug_selector(move || id.into())
        .role(gpui::Role::Button)
        .aria_label(label)
        .tab_index(0)
        .focus(|style| style.border_color(theme::focus_ring()))
        .flex()
        .flex_col()
        .items_center()
        .px(px(14.))
        .py(px(theme::SPACE_MD))
        .min_h(px(192.))
        .h_full()
        .w_full()
        .min_w_0()
        .rounded(px(theme::RADIUS_MD))
        .border_1()
        .border_color(theme::border())
        .bg(theme::surface())
        .cursor_pointer()
        .hover(|style| style.border_color(theme::border_subtle()))
        .tooltip(tooltip_owned(format!("{} — {}", t(title), t(description))))
        .child(icon(icon_name, 60., theme::text()))
        .child(
            div()
                .mt(px(theme::SPACE_SM))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.))
                .w_full()
                .min_w_0()
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_center()
                        .text_size(px(theme::FONT_MD))
                        .line_height(px(20.))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .text_color(theme::text_bright())
                        .child(t(title)),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_center()
                        .text_size(px(theme::FONT_XS))
                        .line_height(px(16.))
                        .text_color(theme::dimmed())
                        .child(t(description)),
                ),
        )
        .child(div().flex_1().min_h(px(8.)))
        .child(
            div()
                .debug_selector(move || format!("{id}-action"))
                .flex()
                .items_center()
                .justify_center()
                .w_full()
                .h(px(theme::CONTROL_HEIGHT))
                .px(px(theme::SPACE_MD))
                .rounded(px(theme::RADIUS_MD))
                .bg(theme::primary_light())
                .text_size(px(theme::FONT_SM))
                .font_weight(theme::WEIGHT_MEDIUM)
                .text_color(theme::primary_light_text())
                .child(t(action_label)),
        )
        .on_click(cx.listener(move |view, _, window, cx| click(view, window, cx)));
    activate_with_key(element, cx, move |view, window, cx| key(view, window, cx))
}

fn recent_file_row(
    index: usize,
    path: std::path::PathBuf,
    profile_dir: Option<&Path>,
    cx: &mut Context<Workspace>,
) -> Stateful<Div> {
    let label = recent_display_name(&path);
    let kind = recent_file_type(&path);
    let age = recent_age(&path);
    let due = (kind == FileType::Repertoire)
        .then(|| recent_due_count(profile_dir, &path))
        .flatten();
    let tooltip = path.display().to_string();
    let open_path = path.clone();
    let activate: Activation = Rc::new(move |view, window, cx| {
        view.focus.focus(window, cx);
        view.open_in_current_tab(open_path.clone(), cx);
    });
    let click = Rc::clone(&activate);
    let key = Rc::clone(&activate);
    let aria = label.clone();
    let element = div()
        .id(("newtab-recent", index))
        .debug_selector(move || format!("newtab-recent-{index}"))
        .role(gpui::Role::Button)
        .aria_label(aria.clone())
        .tab_index(0)
        .focus(|style| {
            style
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::focus_ring())
        })
        .flex()
        .items_center()
        .justify_between()
        .gap(px(theme::SPACE_SM))
        .w_full()
        .min_w_0()
        .px(px(theme::SPACE_SM))
        .py(px(6.))
        .rounded(px(theme::RADIUS_SM))
        .cursor_pointer()
        .hover(|style| style.bg(theme::surface_hover()))
        .tooltip(tooltip_owned(tooltip))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(theme::SPACE_XS))
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .debug_selector(move || format!("newtab-recent-icon-{index}"))
                        .flex_none()
                        .flex()
                        .child(icon(recent_icon(kind), 20., theme::dimmed())),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(theme::FONT_SM))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .child(label),
                )
                .when_some(due, |row, due| {
                    row.child(
                        div()
                            .debug_selector(move || format!("newtab-recent-due-{index}"))
                            .flex()
                            .items_center()
                            .gap(px(3.))
                            .flex_none()
                            .px(px(6.))
                            .h(px(18.))
                            .rounded(px(theme::RADIUS_XS))
                            .bg(theme::warning().opacity(0.16))
                            .text_size(px(10.))
                            .text_color(theme::warning())
                            .child(icon("target", 10., theme::warning()))
                            .child(format!("{due} due")),
                    )
                }),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(4.))
                .flex_none()
                .child(icon("clock", 14., theme::dimmed()))
                .child(
                    div()
                        .debug_selector(move || format!("newtab-recent-age-{index}"))
                        .text_size(px(theme::FONT_XS))
                        .text_color(theme::dimmed())
                        .child(age),
                ),
        )
        .on_click(cx.listener(move |view, _, window, cx| click(view, window, cx)));
    activate_with_key(element, cx, move |view, window, cx| key(view, window, cx))
}

impl Workspace {
    pub(crate) fn new_tab_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let play = new_tab_card(
            "newtab-play",
            "chess",
            "Play Chess",
            "Play against an engine or a friend",
            "Play",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.open_play_tab(cx);
            },
        );
        let analysis = new_tab_card(
            "newtab-analysis",
            "chessboard",
            "Analysis Board",
            "Analyze a game or position",
            "Open",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.convert_new_tab_to_analysis(Some("Analysis Board"), cx);
            },
        );
        let repertoire = new_tab_card(
            "newtab-repertoire",
            "target-arrow",
            "New Repertoire",
            "Build and practice your opening repertoire",
            "Create",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.open_home_repertoire(window, cx);
            },
        );
        let import = new_tab_card(
            "newtab-import",
            "file-import",
            "Import Game",
            "Import a game from a PGN",
            "Import",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.home_import_open(cx);
            },
        );
        let puzzles = new_tab_card(
            "newtab-puzzles",
            "puzzle",
            "Puzzles",
            "Train your chess skills",
            "Train",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.open_puzzles_from_new_tab(cx);
            },
        );
        let mut page = div()
            .id("newtab-page")
            .debug_selector(|| "newtab-page".into())
            .relative()
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_LG))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .px(px(theme::SPACE_MD))
            .pt(px(theme::SPACE_SM))
            .pb(px(theme::SPACE_MD))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_stretch()
                    .gap(px(theme::SPACE_MD))
                    .content_start()
                    .w_full()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(180.))
                            .max_w(px(280.))
                            .child(play),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(180.))
                            .max_w(px(280.))
                            .child(analysis),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(180.))
                            .max_w(px(280.))
                            .child(repertoire),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(180.))
                            .max_w(px(280.))
                            .child(import),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(180.))
                            .max_w(px(280.))
                            .child(puzzles),
                    ),
            );
        let mut recent_card = card()
            .w_full()
            .min_w_0()
            .p(px(theme::SPACE_MD))
            .gap(px(theme::SPACE_XS))
            .child(
                div()
                    .text_size(px(theme::FONT_LG))
                    .font_weight(theme::WEIGHT_SEMIBOLD)
                    .text_color(theme::text_bright())
                    .child(t("Recent Files")),
            );
        if self.recent.is_empty() {
            recent_card = recent_card.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(theme::SPACE_XS))
                    .h(px(200.))
                    .w_full()
                    .child(icon("clock", 48., theme::text().opacity(0.3)))
                    .child(
                        div()
                            .text_size(px(theme::FONT_SM))
                            .text_color(theme::dimmed())
                            .child(t("No files open recently")),
                    ),
            );
        } else {
            let mut list = div().flex().flex_col().gap(px(2.)).w_full().min_w_0();
            for (index, path) in self.recent.iter().cloned().enumerate() {
                list = list.child(recent_file_row(
                    index,
                    path,
                    self.profile_dir.as_deref(),
                    cx,
                ));
            }
            recent_card = recent_card.child(list);
        }
        page = page.child(recent_card);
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
    use crate::files;
    use crate::{Page, PanelTab};
    use gpui::{Entity, TestAppContext, VisualTestContext};

    fn open_new_tab(
        cx: &mut TestAppContext,
    ) -> (
        Entity<Workspace>,
        &mut VisualTestContext,
        tempfile::TempDir,
        tempfile::TempDir,
    ) {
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
        (workspace, cx, profile, docs)
    }

    fn click(cx: &mut VisualTestContext, id: &'static str) {
        let bounds = cx
            .debug_bounds(id)
            .unwrap_or_else(|| panic!("missing selector {id}"))
            .center();
        cx.simulate_click(bounds, Default::default());
        cx.run_until_parked();
    }

    #[gpui::test]
    fn new_tab_layout_cards_empty_state_and_single_tab_context(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, _docs) = open_new_tab(cx);
        workspace.update(cx, |view, cx| {
            view.recent.clear();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("newtab-page").is_some());
        for id in [
            "newtab-play",
            "newtab-analysis",
            "newtab-repertoire",
            "newtab-import",
            "newtab-puzzles",
        ] {
            assert!(cx.debug_bounds(id).is_some(), "missing card {id}");
        }
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.documents[0].read(cx).new_tab);
            assert_eq!(view.documents[0].read(cx).title(cx), t("New Tab"));
        });
    }

    #[gpui::test]
    fn analysis_card_and_recent_file_convert_in_place(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, docs) = open_new_tab(cx);
        workspace.update(cx, |view, cx| {
            view.recent.clear();
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        click(cx, "newtab-analysis");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            let doc = view.documents[0].read(cx);
            assert!(!doc.new_tab);
            assert_eq!(doc.title(cx), "Analysis Board");
            assert_eq!(view.page, Page::Board);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("e2").is_some());

        // A recent file opened from a new tab loads into that same tab.
        let file = docs.path().join("club.pgn");
        std::fs::write(
            &file,
            "[Event \"Club\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n\n1. e4 e5 *",
        )
        .unwrap();
        workspace.update(cx, |view, cx| {
            view.add_tab(crate::Document::new_tab_home(), cx);
            view.recent = vec![file.clone()];
            view.refresh(false, cx);
        });
        cx.run_until_parked();
        click(cx, "newtab-recent-0");
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.game, 1);
            let doc = view.documents[view.game].read(cx);
            assert!(!doc.new_tab);
            assert_eq!(doc.tree.nodes()[1].san, "e4");
            assert_eq!(doc.path.as_deref(), Some(file.as_path()));
        });
    }

    #[gpui::test]
    fn play_card_converts_to_play_setup(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, _docs) = open_new_tab(cx);
        click(cx, "newtab-play");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            assert!(!view.documents[0].read(cx).new_tab);
            assert_eq!(view.page, Page::Play);
            let play = view.active_play_tab(cx).expect("play tab");
            assert_eq!(play.read(cx).title(), "Play Chess");
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("play-start").is_some() || cx.debug_bounds("play-page").is_some());
    }

    #[gpui::test]
    fn repertoire_card_opens_dialog_and_creates_in_place(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, docs) = open_new_tab(cx);
        click(cx, "newtab-repertoire");
        assert!(cx.debug_bounds("home-rep-dialog").is_some());
        workspace.update(cx, |view, cx| {
            view.home_rep_name
                .update(cx, |field, cx| field.set_text("Sicilian".into(), cx));
        });
        click(cx, "home-rep-create");
        cx.run_until_parked();
        let file = docs.path().join("Sicilian.pgn");
        assert!(file.is_file());
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.panel_tab, PanelTab::Practice);
            let doc = view.documents[0].read(cx);
            assert!(!doc.new_tab);
            assert_eq!(doc.path.as_deref(), Some(file.as_path()));
        });
    }

    #[gpui::test]
    fn opening_file_or_url_replaces_untouched_new_tab(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, docs) = open_new_tab(cx);
        let first = docs.path().join("launch.pgn");
        std::fs::write(
            &first,
            "[Event \"Launch\"]\n[White \"Alice\"]\n[Black \"Bob\"]\n\n1. e4 e5 *",
        )
        .unwrap();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert!(view.documents[0].read(cx).is_untouched_new_tab());
            view.handle_launch_actions(
                vec![crate::launch::LaunchAction::OpenFile(first.clone())],
                cx,
            );
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 1);
            assert_eq!(view.game, 0);
            let doc = view.documents[0].read(cx);
            assert!(!doc.new_tab);
            assert!(!doc.is_untouched_new_tab());
            assert_eq!(doc.path.as_deref(), Some(first.as_path()));
            assert_eq!(view.tree(cx).nodes()[1].san, "e4");
        });

        // Once the active tab has content, opening another file adds a tab.
        let second = docs.path().join("second.pgn");
        std::fs::write(
            &second,
            "[Event \"Second\"]\n[White \"Carol\"]\n[Black \"Dave\"]\n\n1. d4 d5 *",
        )
        .unwrap();
        workspace.update(cx, |view, cx| view.load_game(Some(second.clone()), 0, cx));
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 2);
            assert_eq!(view.game, 1);
            assert_eq!(view.tree(cx).nodes()[1].san, "d4");
        });

        // URL/deep-link imports (add_or_convert_new_tab) replace an active
        // untouched New Tab in place too.
        workspace.update(cx, |view, cx| {
            view.add_tab(crate::Document::new_tab_home(), cx);
            assert_eq!(view.documents.len(), 3);
            assert!(view.documents[view.game].read(cx).is_untouched_new_tab());
            let tree = ec_domain::Tree::parse("[Event \"Link\"]\n\n1. c4 e5 *").unwrap();
            view.add_or_convert_new_tab(crate::Document::new(tree, None, 0, None), cx);
        });
        workspace.update(cx, |view, cx| {
            assert_eq!(view.documents.len(), 3);
            assert_eq!(view.game, 2);
            let doc = view.documents[2].read(cx);
            assert!(!doc.new_tab);
            assert_eq!(view.tree(cx).nodes()[1].san, "c4");
        });
    }

    #[gpui::test]
    fn import_and_puzzles_cards_use_existing_flows(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, _docs) = open_new_tab(cx);
        click(cx, "newtab-import");
        assert!(cx.debug_bounds("home-import-dialog").is_some());
        click(cx, "home-import-close");
        assert!(cx.debug_bounds("home-import-dialog").is_none());
        workspace.update(cx, |view, cx| {
            assert!(view.documents[0].read(cx).new_tab);
        });

        click(cx, "newtab-puzzles");
        workspace.update(cx, |view, cx| {
            assert_eq!(view.page, Page::Puzzles);
            assert_eq!(view.documents.len(), 1);
            let doc = view.documents[0].read(cx);
            assert!(!doc.new_tab);
            assert_eq!(doc.title(cx), "Puzzle Training");
        });
    }
}

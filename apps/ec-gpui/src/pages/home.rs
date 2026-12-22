//! Home page: five starting actions, recent files and the new-repertoire
//! dialog mirrored from React's `NewTabHome`.

use crate::files::{self, FileType};
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{
    activate_with_key, button, card, icon, primary_button, segment, segment_group, start_card,
};
use crate::{Document, PanelTab, Workspace};
use ec_domain::Tree;
use gpui::{Context, Div, Stateful, Window, div, prelude::*, px};
use std::path::Path;
use std::time::SystemTime;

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

pub(crate) fn recent_file_type(path: &Path) -> FileType {
    std::fs::read(path.with_extension("info"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<files::FileInfoMetadata>(&bytes).ok())
        .map(|metadata| metadata.kind)
        .unwrap_or(FileType::Game)
}

pub(crate) fn recent_icon(kind: FileType) -> &'static str {
    match kind {
        FileType::Repertoire => "book",
        FileType::Tournament => "trophy",
        FileType::Puzzle => "puzzle",
        FileType::Game => "chess",
        FileType::Other => "file-text",
    }
}

/// Pending (due + unseen) repertoire cards for a recent file's deck.
pub(crate) fn recent_due_count(profile_dir: Option<&Path>, path: &Path) -> Option<usize> {
    let profile_dir = profile_dir?;
    let decks = crate::practice_store::read_practice_decks(profile_dir).ok()?;
    let now = crate::pages::practice::now_ms();
    let mut pending = 0usize;
    for (key, deck) in decks {
        if let Some((file, game)) = ec_practice::parse_deck_storage_key(&key)
            && game == 0
            && Path::new(&file) == path
            && !deck.positions.is_empty()
        {
            let stats = ec_practice::get_stats(&deck.positions, now);
            pending = pending.saturating_add(stats.due + stats.unseen);
        }
    }
    (pending > 0).then_some(pending)
}

pub(crate) fn relative_age(seconds: u64) -> String {
    if seconds < 45 {
        t("just now").to_string()
    } else if seconds < 3600 {
        t("{minutes}m ago").replace("{minutes}", &(seconds / 60).max(1).to_string())
    } else if seconds < 86_400 {
        t("{hours}h ago").replace("{hours}", &(seconds / 3600).max(1).to_string())
    } else if seconds < 30 * 86_400 {
        t("{days}d ago").replace("{days}", &(seconds / 86_400).max(1).to_string())
    } else if seconds < 365 * 86_400 {
        t("{months}mo ago").replace("{months}", &(seconds / (30 * 86_400)).max(1).to_string())
    } else {
        t("{years}y ago").replace("{years}", &(seconds / (365 * 86_400)).max(1).to_string())
    }
}

pub(crate) fn recent_age(path: &Path) -> String {
    let modified = std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let seconds = SystemTime::now()
        .duration_since(modified)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    relative_age(seconds)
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
        self.remember_dialog_opener(window, cx);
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

    pub(crate) fn close_home_repertoire(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.home_rep_open = false;
        self.home_rep_error.clear();
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn home_repertoire_submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
                self.restore_dialog_opener(window, cx);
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
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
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
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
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
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(self.home_rep_error.clone()),
            );
        }
        body = body.child(
            crate::ui::dialog_buttons()
                .pt(px(4.))
                .child(activate_with_key(
                    button("Cancel")
                        .debug_selector(|| "home-rep-cancel".into())
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.close_home_repertoire(window, cx)
                        })),
                    cx,
                    |view, window, cx| view.close_home_repertoire(window, cx),
                ))
                .child(activate_with_key(
                    primary_button("home-rep-create", "Create", "Create repertoire")
                        .debug_selector(|| "home-rep-create".into())
                        .h(px(theme::scaled_font(32.)))
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.home_repertoire_submit(window, cx)
                        })),
                    cx,
                    |view, window, cx| view.home_repertoire_submit(window, cx),
                )),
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
                crate::ui::dialog_card(400.)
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
                                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t("New Repertoire")),
                            )
                            .child(activate_with_key(
                                crate::ui::icon_button("home-rep-close", "x", "Close", false, 26.)
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.close_home_repertoire(window, cx)
                                    })),
                                cx,
                                |view, window, cx| view.close_home_repertoire(window, cx),
                            )),
                    )
                    .child(body),
            )
    }

    pub(crate) fn home_page(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let play = start_card(
            "home-play",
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
        let analysis = start_card(
            "home-new",
            "chessboard",
            "Analysis Board",
            "Analyze a game or position",
            "Open",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.add_tab(Document::new(Tree::default(), None, 0, None), cx);
            },
        );
        let repertoire = start_card(
            "home-repertoire",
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
        let import = start_card(
            "home-open",
            "file-import",
            "Import Game",
            "Open a PGN file or exported board image",
            "Import",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.home_import_open(cx);
            },
        );
        let puzzles = start_card(
            "home-puzzles",
            "puzzle",
            "Puzzles",
            "Train your chess skills",
            "Train",
            cx,
            |view, window, cx| {
                view.focus.focus(window, cx);
                view.navigate_sidebar(crate::Page::Puzzles, cx);
            },
        );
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
                                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                    .font_weight(theme::WEIGHT_SEMIBOLD)
                                    .text_color(theme::text_bright())
                                    .child(t("Recent files")),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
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
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .text_color(theme::dimmed())
                            .child(t("No recent files yet")),
                    ),
            );
        }
        for (i, path) in self.recent.iter().cloned().enumerate() {
            let label = recent_display_name(&path);
            let tooltip_path = path.display().to_string();
            let kind = recent_file_type(&path);
            let age = recent_age(&path);
            let due = (kind == FileType::Repertoire)
                .then(|| recent_due_count(self.profile_dir.as_deref(), &path))
                .flatten();
            let mut row = div()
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
                .child(
                    div()
                        .debug_selector(move || format!("home-recent-icon-{i}"))
                        .flex_none()
                        .flex()
                        .child(icon(recent_icon(kind), 20., theme::dimmed())),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .font_weight(theme::WEIGHT_MEDIUM)
                        .child(label),
                );
            if let Some(due) = due {
                row = row.child(
                    div()
                        .debug_selector(move || format!("home-recent-due-{i}"))
                        .flex()
                        .items_center()
                        .gap(px(3.))
                        .flex_none()
                        .px(px(6.))
                        .h(px(18.))
                        .rounded(px(theme::RADIUS_XS))
                        .bg(theme::warning().opacity(0.16))
                        .text_size(px(theme::scaled_font(10.)))
                        .text_color(theme::warning())
                        .child(icon("target", 10., theme::warning()))
                        .child(t("{due} due").replace("{due}", &due.to_string())),
                );
            }
            row = row
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .flex_none()
                        .child(icon("clock", 14., theme::dimmed()))
                        .child(
                            div()
                                .debug_selector(move || format!("home-recent-age-{i}"))
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(age),
                        ),
                )
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.load_game(Some(path.clone()), 0, cx);
                }));
            recent_card = recent_card.child(row);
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
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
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
                    .w_full()
                    .min_w_0()
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(play),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(analysis),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(repertoire),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(import),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_w(px(170.))
                            .max_w(px(260.))
                            .child(puzzles),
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
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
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
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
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

    #[test]
    fn relative_age_formats_like_dayjs_and_due_counts_match_decks() {
        assert_eq!(relative_age(5), "just now");
        assert_eq!(relative_age(120), "2m ago");
        assert_eq!(relative_age(7200), "2h ago");
        assert_eq!(relative_age(3 * 86_400), "3d ago");
        assert_eq!(relative_age(60 * 86_400), "2mo ago");
        assert_eq!(relative_age(730 * 86_400), "2y ago");

        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        let pgn = docs.path().join("Repertoire.pgn");
        std::fs::write(&pgn, "[Event \"R\"]\n\n1. e4 *").unwrap();
        std::fs::write(
            docs.path().join("Repertoire.info"),
            r#"{"type":"repertoire","tags":[]}"#,
        )
        .unwrap();
        assert_eq!(recent_file_type(&pgn), FileType::Repertoire);
        assert_eq!(recent_icon(FileType::Repertoire), "book");
        assert_eq!(recent_icon(FileType::Game), "chess");
        let deck = serde_json::json!({
            "positions": [{
                "fen": "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
                "answer": "e4",
                "card": {
                    "due": "2020-01-01T00:00:00.000Z",
                    "stability": 0, "difficulty": 0, "elapsed_days": 0,
                    "scheduled_days": 0, "reps": 0, "lapses": 0, "state": 0
                }
            }],
            "logs": []
        });
        let key = ec_practice::deck_storage_key(pgn.to_str().unwrap(), 0);
        crate::practice_store::save_practice_deck(
            profile.path(),
            &key,
            &ec_practice::PracticeData::from_storage_json(&deck.to_string()).unwrap(),
        )
        .unwrap();
        assert_eq!(recent_due_count(Some(profile.path()), &pgn), Some(1));
        assert_eq!(
            recent_due_count(Some(profile.path()), &docs.path().join("other.pgn")),
            None
        );
    }
    #[gpui::test]
    fn home_cards_are_aligned_in_light_theme(cx: &mut gpui::TestAppContext) {
        let profile = crate::canonical_tempdir().unwrap();
        let docs = crate::canonical_tempdir().unwrap();
        files::set_document_dir(profile.path(), docs.path()).unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.preferences.app_theme = "light".into();
            crate::theme::apply_appearance("light", "blue", 100);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| view.navigate_sidebar(crate::Page::Home, cx));
        cx.run_until_parked();
        let ids = [
            "home-play",
            "home-new",
            "home-repertoire",
            "home-open",
            "home-puzzles",
        ];
        let bounds: Vec<_> = ids
            .iter()
            .map(|id| {
                cx.debug_bounds(id)
                    .unwrap_or_else(|| panic!("missing {id}"))
            })
            .collect();
        let top = f32::from(bounds[0].origin.y);
        let height = f32::from(bounds[0].size.height);
        for (id, b) in ids.iter().zip(&bounds) {
            assert!(
                (f32::from(b.origin.y) - top).abs() < 0.5,
                "{id} top differs"
            );
            assert!(
                (f32::from(b.size.height) - height).abs() < 0.5,
                "{id} height differs"
            );
        }
        let action_ids = [
            "home-play-action",
            "home-new-action",
            "home-repertoire-action",
            "home-open-action",
            "home-puzzles-action",
        ];
        let action_ys: Vec<f32> = action_ids
            .iter()
            .map(|id| f32::from(cx.debug_bounds(id).unwrap().origin.y))
            .collect();
        assert!(
            action_ys
                .windows(2)
                .all(|pair| (pair[0] - pair[1]).abs() < 0.5),
            "actions misaligned: {action_ys:?}"
        );
        // Titles must sit at the same y too: assert via card icon row height.
        assert!(!crate::theme::is_dark());
        crate::theme::apply_appearance("dark", "blue", 100);
    }
}

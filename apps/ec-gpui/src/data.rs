//! Profile data utilities: log file, clearing saved data and the About dialog.

use crate::Workspace;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{icon_button, primary_button};
use gpui::{Context, Div, MouseButton, Stateful, Window, div, prelude::*, px};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const LOG_DIR: &str = "logs";
const LOG_FILE: &str = "ec-gpui.log";

/// Files owned by the GPUI preview profile that "Clear saved data" removes.
/// Logs and the practice/account databases are kept out of the list except
/// for the small JSON stores; each path is removed individually and missing
/// entries are ignored.
const PROFILE_FILES: &[&str] = &[
    "preferences.json",
    crate::preferences::FIRST_RUN_MARKER,
    "window.json",
    "engines.json",
    "tabs.json",
    "puzzles.json",
    "databases.json",
    "directories.json",
    "accounts.json",
    "practice/decks.json",
    "practice/settings.json",
];

pub(crate) fn log_file_path(profile_dir: &Path) -> PathBuf {
    profile_dir.join(LOG_DIR).join(LOG_FILE)
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub(crate) fn append_log(profile_dir: &Path, message: &str) -> Result<PathBuf, String> {
    let path = log_file_path(profile_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create log directory: {error}"))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|error| format!("failed to open log file: {error}"))?;
    writeln!(file, "[{}] {message}", unix_timestamp())
        .map_err(|error| format!("failed to write log file: {error}"))?;
    Ok(path)
}

/// Removes the profile's saved JSON stores. Missing files are ignored; log
/// files and the user's PGNs/databases are never touched.
pub(crate) fn clear_profile_files(dir: &Path) -> Result<(), String> {
    for relative in PROFILE_FILES {
        let path = dir.join(relative);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_dir() {
                    continue;
                }
                fs::remove_file(&path)
                    .map_err(|error| format!("failed to remove {}: {error}", path.display()))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("failed to inspect {}: {error}", path.display()));
            }
        }
    }
    Ok(())
}

fn attribution_row(cx: &mut Context<Workspace>) -> Div {
    let template = t(crate::brand::ABOUT_ATTRIBUTION);
    let (before_name, after_name) = template.split_once("{name}").unwrap_or((template, ""));
    let before_name = before_name.trim().to_owned();
    let after_name = after_name
        .replace("{author}", crate::brand::UPSTREAM_AUTHOR)
        .trim()
        .to_owned();
    let suffix = if after_name.is_empty() {
        format!("· {}", crate::brand::LICENSE)
    } else {
        format!("{after_name} · {}", crate::brand::LICENSE)
    };
    let mut row = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(4.))
        .text_size(px(theme::scaled_font(theme::FONT_XS)))
        .text_color(theme::dimmed());
    if !before_name.is_empty() {
        row = row.child(before_name);
    }
    row.child(
        div()
            .id("about-attribution-link")
            .debug_selector(|| "about-attribution-link".into())
            .role(gpui::Role::Link)
            .aria_label(crate::brand::UPSTREAM_NAME)
            .tab_index(0)
            .focus(|s| s.border_1().border_color(theme::focus_ring()))
            .text_color(theme::primary_light_text())
            .cursor_pointer()
            .hover(|s| s.text_color(theme::text_bright()))
            .child(crate::brand::UPSTREAM_NAME)
            .on_click(cx.listener(|_, _, _, cx| {
                cx.open_url(crate::brand::UPSTREAM_REPO_URL);
            })),
    )
    .child(suffix)
}

impl Workspace {
    pub(crate) fn log_path(&self) -> Option<PathBuf> {
        self.profile_dir.as_deref().map(log_file_path)
    }

    pub(crate) fn log_startup(&self) {
        if let Some(dir) = &self.profile_dir {
            let line = format!(
                "{} gpui {} started ({} {})",
                crate::brand::PACKAGE_NAME,
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            let _ = append_log(dir, &line);
        }
    }

    pub(crate) fn open_about(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember_dialog_opener(window, cx);
        self.about_open = true;
        self.focus_dialog_control(window, cx);
        cx.notify();
    }

    pub(crate) fn close_about(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.about_open = false;
        self.restore_dialog_opener(window, cx);
        cx.notify();
    }

    pub(crate) fn open_logs(&mut self, cx: &mut Context<Self>) {
        let Some(dir) = self.profile_dir.clone() else {
            self.message = t("Profile directory unavailable").into();
            cx.notify();
            return;
        };
        match append_log(&dir, "log opened from Settings") {
            Ok(_) => {
                let path = self.log_path().unwrap_or_else(|| log_file_path(&dir));
                self.message =
                    t("Opened logs at {path}").replace("{path}", &path.display().to_string());
                let url = format!("file://{}", path.display());
                cx.open_url(&url);
            }
            Err(error) => {
                self.message = error;
            }
        }
        cx.notify();
    }

    pub(crate) fn request_clear_data(&mut self, cx: &mut Context<Self>) {
        self.confirm = Some(crate::tabs::ConfirmState::new(
            crate::tabs::ConfirmKind::ClearData,
        ));
        cx.notify();
    }

    pub(crate) fn request_clear_data_with_focus(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.remember_dialog_opener(window, cx);
        self.request_clear_data(cx);
        self.focus_dialog_control(window, cx);
    }

    pub(crate) fn clear_saved_data_now(&mut self, cx: &mut Context<Self>) {
        if let Some(dir) = self.profile_dir.clone()
            && let Err(error) = clear_profile_files(&dir)
        {
            self.message = error;
            cx.notify();
            return;
        }
        self.finish_analysis();
        self.shutdown_play_games();
        self.comparison = None;
        self.preferences = crate::preferences::Preferences::default();
        crate::i18n::activate(&self.preferences.locale);
        self.theme = crate::theme::BoardTheme::from_key(&self.preferences.theme);
        self.recent.clear();
        self.engines.clear();
        self.engines_page = crate::pages::engines::EnginesState::new(cx);
        self.practice_settings = crate::practice_store::PracticeSettingsStore::default();
        self.practice_ui = crate::pages::practice::PracticeUi::default();
        let lines = self.preferences.lines;
        let blank = cx.new(|_| {
            let mut doc = crate::document::Document::new(ec_domain::Tree::default(), None, 0, None);
            doc.lines = lines;
            doc
        });
        self.observe_document(&blank, cx);
        self.documents = vec![blank];
        self.game = 0;
        self.panel_tab = crate::PanelTab::Annotate;
        self.page = crate::Page::Board;
        self.profile_error = None;
        self.dirty_preferences = false;
        self.refresh(true, cx);
        self.message = t("All saved data cleared.").into();
        cx.notify();
    }

    pub(crate) fn about_dialog(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let version = env!("CARGO_PKG_VERSION");
        let row = |label: &'static str, value: String| {
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .w(px(theme::scaled_font(110.)))
                        .flex_none()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t(label)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text_bright())
                        .child(value),
                )
        };
        let body = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(theme::SPACE_MD))
            .child(row("Version", version.to_string()))
            .child(row("GPUI version", "0.3.0".to_string()))
            .child(row(
                "Operating system",
                format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            ))
            .child(attribution_row(cx))
            .child(
                div()
                    .id("about-link")
                    .debug_selector(|| "about-link".into())
                    .role(gpui::Role::Link)
                    .aria_label(crate::brand::PROJECT_REPO_URL)
                    .track_focus(&self.dialog_focus)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .pt(px(4.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::primary_light_text())
                    .cursor_pointer()
                    .hover(|s| s.text_color(theme::text_bright()))
                    .child(crate::brand::PROJECT_REPO_URL)
                    .on_click(cx.listener(|_, _, _, cx| {
                        cx.open_url(crate::brand::PROJECT_REPO_URL);
                    })),
            )
            .child(
                crate::ui::dialog_buttons()
                    .pt(px(4.))
                    .child(crate::ui::activate_with_key(
                        primary_button("about-close", "Close", "Close")
                            .debug_selector(|| "about-close".into())
                            .h(px(theme::scaled_font(32.)))
                            .on_click(
                                cx.listener(|view, _, window, cx| view.close_about(window, cx)),
                            ),
                        cx,
                        |view, window, cx| view.close_about(window, cx),
                    )),
            );
        div()
            .id("about-dialog")
            .debug_selector(|| "about-dialog".into())
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme::dim_black())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|view, _, window, cx| view.close_about(window, cx)),
            )
            .child(
                crate::ui::dialog_card(380.)
                    .overflow_hidden()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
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
                                    .child(crate::brand::SHORT_NAME),
                            )
                            .child(icon_button("about-x", "x", "Close", false, 26.).on_click(
                                cx.listener(|view, _, window, cx| view.close_about(window, cx)),
                            )),
                    )
                    .child(body),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_append_under_profile_and_clear_only_removes_saved_json_stores() {
        let dir = tempfile::tempdir().unwrap();
        let path = append_log(dir.path(), "first").unwrap();
        assert_eq!(path, log_file_path(dir.path()));
        append_log(dir.path(), "second").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("first") && text.contains("second"));

        for name in [
            "preferences.json",
            "window.json",
            "engines.json",
            "tabs.json",
            "practice/decks.json",
        ] {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "{}").unwrap();
        }
        let user_pgn = dir.path().join("games.pgn");
        fs::write(&user_pgn, "1. e4 *").unwrap();
        clear_profile_files(dir.path()).unwrap();
        assert!(!dir.path().join("preferences.json").exists());
        assert!(!dir.path().join("window.json").exists());
        assert!(!dir.path().join("practice/decks.json").exists());
        assert!(user_pgn.exists());
        assert!(path.exists());
        // Missing files are ignored on a second clear.
        clear_profile_files(dir.path()).unwrap();
    }

    #[gpui::test]
    fn about_dialog_opens_and_closes(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("about-dialog").is_none());
        // The sidebar's small about button opens the modal.
        let about = cx.debug_bounds("sidebar-about").unwrap().center();
        cx.simulate_click(about, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("about-dialog").is_some());
        assert!(cx.debug_bounds("about-link").is_some());
        assert!(cx.debug_bounds("about-attribution-link").is_some());
        let close = cx.debug_bounds("about-close").unwrap().center();
        cx.simulate_click(close, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(!view.about_open));
        assert!(cx.debug_bounds("about-dialog").is_none());
    }

    #[gpui::test]
    fn about_dialog_focus_order_and_opener_restore(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let dir = tempfile::tempdir().unwrap();
        let profile_dir = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.navigate_sidebar(crate::Page::Settings, cx)
        });
        cx.run_until_parked();
        // Focused search field is the dialog opener.
        workspace.update_in(cx, |view, window, cx| {
            view.settings_search
                .update(cx, |field, cx| field.focus(window, cx));
            view.open_about(window, cx);
        });
        cx.run_until_parked();
        let search_handle = workspace.read_with(cx, |view, app| {
            gpui::Focusable::focus_handle(view.settings_search.read(app), app)
        });
        let dialog_handle = workspace.read_with(cx, |view, _| view.dialog_focus.clone());
        assert!(cx.debug_bounds("about-dialog").is_some());
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(dialog_handle.clone()),
            "dialog focuses its first control (link)"
        );
        // Link -> Close tab order, then Enter on Close dismisses and returns
        // focus to the opener.
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        let second = cx.update(|window, app| window.focused(app));
        assert_ne!(second, Some(dialog_handle));
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        assert!(cx.debug_bounds("about-dialog").is_none());
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(search_handle.clone())
        );
        // Escape closes the dialog and returns focus to the opener as well.
        workspace.update_in(cx, |view, window, cx| view.open_about(window, cx));
        cx.run_until_parked();
        assert!(cx.debug_bounds("about-dialog").is_some());
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        assert!(cx.debug_bounds("about-dialog").is_none());
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(search_handle)
        );
    }

    #[gpui::test]
    fn clear_saved_data_prompts_and_resets_profile(cx: &mut gpui::TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("preferences.json"), "{}").unwrap();
        std::fs::write(dir.path().join("engines.json"), "{}").unwrap();
        cx.update(crate::bind_keys);
        let profile = dir.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir(cx, profile.clone());
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            view.recent = vec![std::path::PathBuf::from("/tmp/game.pgn")];
            view.preferences.theme = "walnut".into();
            view.play("e4", cx);
            view.request_clear_data(cx);
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_some());
        let cancel = cx.debug_bounds("confirm-cancel").unwrap().center();
        cx.simulate_click(cancel, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("confirm-dialog").is_none());
        assert_eq!(workspace.read_with(cx, |view, _| view.documents.len()), 1);
        assert!(dir.path().join("preferences.json").exists());

        workspace.update(cx, |view, cx| view.request_clear_data(cx));
        cx.run_until_parked();
        let confirm = cx.debug_bounds("confirm-discard").unwrap().center();
        cx.simulate_click(confirm, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, cx| {
            assert_eq!(view.preferences.theme, "gray");
            assert!(view.recent.is_empty());
            assert_eq!(view.tree(cx), &ec_domain::Tree::default());
        });
        assert!(!dir.path().join("preferences.json").exists());
        assert!(!dir.path().join("engines.json").exists());
    }
}

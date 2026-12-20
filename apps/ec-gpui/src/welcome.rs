//! First-run welcome screen and Tauri app-data detection.
//!
//! A profile is treated as first-run only when it has no `preferences.json`
//! and no `first_run_done` marker, and never during perf runs
//! (`EC_GPUI_PERF` set). Detection of the default Tauri app-data directory is
//! a single directory stat: no Tauri file is read until the user explicitly
//! starts the import wizard.

use crate::Workspace;
use crate::brand;
use crate::i18n::{self, text as t};
use crate::preferences;
use crate::theme;
use crate::ui::{
    activate_with_key, button_as, icon, segment, segment_group, select_option, select_trigger,
    tooltip_owned,
};
use gpui::{App, Context, Div, Role, Stateful, Window, div, prelude::*, px, relative};
use std::path::{Path, PathBuf};

pub(crate) const PERF_ENV: &str = "EC_GPUI_PERF";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WelcomeStep {
    Choice,
    Import,
}

pub(crate) struct WelcomeState {
    pub(crate) open: bool,
    pub(crate) step: WelcomeStep,
    pub(crate) language_open: bool,
    pub(crate) tauri_data_dir: Option<PathBuf>,
    pub(crate) error: Option<String>,
}

impl WelcomeState {
    pub(crate) fn new(open: bool, tauri_data_dir: Option<PathBuf>) -> Self {
        Self {
            open,
            step: WelcomeStep::Choice,
            language_open: false,
            tauri_data_dir,
            error: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostPlatform {
    Windows,
    MacOs,
    Linux,
}

pub(crate) fn host_platform() -> HostPlatform {
    if cfg!(target_os = "windows") {
        HostPlatform::Windows
    } else if cfg!(target_os = "macos") {
        HostPlatform::MacOs
    } else {
        HostPlatform::Linux
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Resolves the default Tauri app-data directory for a platform. Tauri uses
/// the bundle identifier as the final directory component under the OS data
/// directory (`dirs::data_dir`).
pub(crate) fn tauri_app_data_dir_for(
    platform: HostPlatform,
    home: Option<&Path>,
    xdg_data_home: Option<&Path>,
    appdata: Option<&Path>,
    local_appdata: Option<&Path>,
) -> Option<PathBuf> {
    match platform {
        HostPlatform::Windows => appdata
            .or(local_appdata)
            .map(|root| root.join(brand::TAURI_BUNDLE_ID)),
        HostPlatform::MacOs => home.map(|root| {
            root.join("Library")
                .join("Application Support")
                .join(brand::TAURI_BUNDLE_ID)
        }),
        HostPlatform::Linux => xdg_data_home
            .map(|root| root.join(brand::TAURI_BUNDLE_ID))
            .or_else(|| {
                home.map(|root| {
                    root.join(".local")
                        .join("share")
                        .join(brand::TAURI_BUNDLE_ID)
                })
            }),
    }
}

pub(crate) fn default_tauri_app_data_dir() -> Option<PathBuf> {
    let home = env_path("HOME");
    let xdg = env_path("XDG_DATA_HOME");
    let appdata = env_path("APPDATA");
    let local = env_path("LOCALAPPDATA");
    tauri_app_data_dir_for(
        host_platform(),
        home.as_deref(),
        xdg.as_deref(),
        appdata.as_deref(),
        local.as_deref(),
    )
}

fn path_is_directory(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

/// Detection seam: probes only the candidate directory itself.
pub(crate) fn detect_existing_tauri_data_with(
    candidate: Option<PathBuf>,
    is_dir: impl FnOnce(&Path) -> bool,
) -> Option<PathBuf> {
    let path = candidate?;
    is_dir(&path).then_some(path)
}

pub(crate) fn detect_existing_tauri_data() -> Option<PathBuf> {
    detect_existing_tauri_data_with(default_tauri_app_data_dir(), path_is_directory)
}

pub(crate) fn perf_recording_active() -> bool {
    std::env::var_os(PERF_ENV).is_some_and(|value| !value.is_empty())
}

/// First-run rule: only a profile without `preferences.json` and without the
/// marker shows the welcome; perf runs always skip it.
pub(crate) fn welcome_required(profile_dir: Option<&Path>, perf_active: bool) -> bool {
    if perf_active {
        return false;
    }
    let Some(dir) = profile_dir else {
        return false;
    };
    !preferences::preferences_file_exists(dir) && !preferences::first_run_marker_exists(dir)
}

pub(crate) fn welcome_required_for_current_profile(profile_dir: Option<&Path>) -> bool {
    welcome_required(profile_dir, perf_recording_active())
}

fn parse_locale_candidates(values: impl IntoIterator<Item = Option<String>>) -> Option<String> {
    for raw in values.into_iter().flatten() {
        for part in raw.split(':') {
            let part = part.trim();
            if part.is_empty() || part == "C" || part == "POSIX" {
                continue;
            }
            let tag = part.split(['.', '@']).next().unwrap_or(part);
            if let Ok(Some(mapped)) = ec_i18n::map_locale(tag) {
                return Some(mapped.to_string());
            }
        }
    }
    None
}

pub(crate) fn system_locale_from_env(
    lc_all: Option<&str>,
    lc_messages: Option<&str>,
    lang: Option<&str>,
    language: Option<&str>,
) -> String {
    parse_locale_candidates([
        lc_all.map(str::to_owned),
        lc_messages.map(str::to_owned),
        lang.map(str::to_owned),
        language.map(str::to_owned),
    ])
    .unwrap_or_else(|| "en".to_string())
}

#[cfg(target_os = "macos")]
fn platform_locale() -> Option<String> {
    let output = std::process::Command::new("defaults")
        .args(["read", "-g", "AppleLocale"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    parse_locale_candidates([Some(raw)])
}

#[cfg(target_os = "windows")]
fn platform_locale() -> Option<String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultLocaleName(locale_name: *mut u16, locale_name_count: i32) -> i32;
    }
    let mut buffer = [0u16; 85];
    // SAFETY: buffer is valid for the duration of the call and sized as
    // LOCALE_NAME_MAX_LENGTH.
    let length = unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
    if length <= 0 {
        return None;
    }
    let raw = String::from_utf16_lossy(&buffer[..(length as usize).saturating_sub(1)]);
    parse_locale_candidates([Some(raw)])
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn platform_locale() -> Option<String> {
    None
}

pub(crate) fn os_locale() -> String {
    let env = system_locale_from_env(
        std::env::var("LC_ALL").ok().as_deref(),
        std::env::var("LC_MESSAGES").ok().as_deref(),
        std::env::var("LANG").ok().as_deref(),
        std::env::var("LANGUAGE").ok().as_deref(),
    );
    if env != "en" {
        return env;
    }
    platform_locale().unwrap_or(env)
}

fn language_display_name(code: &str) -> String {
    match code {
        "ko-KR" => "Korean".to_string(),
        "zh-CN" => "Chinese (Simplified)".to_string(),
        "zh-TW" => "Chinese (Traditional)".to_string(),
        _ => i18n::LANGUAGES
            .iter()
            .find(|(candidate, _)| *candidate == code)
            .map(|(_, name)| (*name).to_string())
            .unwrap_or_else(|| code.to_string()),
    }
}

fn welcome_action(
    id: &'static str,
    icon_name: &'static str,
    title: &'static str,
    subtitle: &'static str,
    primary: bool,
) -> Stateful<Div> {
    let title_text = t(title);
    let subtitle_text = t(subtitle);
    let icon_color = if primary {
        theme::text_bright()
    } else {
        theme::primary_light_text()
    };
    let mut action = div()
        .id(id)
        .debug_selector(move || id.into())
        .role(Role::Button)
        .aria_label(title_text)
        .tab_index(0)
        .focus(|s| s.border_1().border_color(theme::focus_ring()))
        .flex()
        .items_center()
        .gap(px(12.))
        .flex_1()
        .min_w(px(theme::scaled_font(220.)))
        .p(px(theme::SPACE_SM))
        .rounded(px(theme::RADIUS_MD))
        .border_1()
        .cursor_pointer();
    action = if primary {
        action
            .bg(theme::primary())
            .border_color(theme::primary())
            .hover(|s| s.bg(theme::primary_hover()))
    } else {
        action
            .bg(theme::surface())
            .border_color(theme::border())
            .hover(|s| {
                s.bg(theme::surface_hover())
                    .border_color(theme::border_subtle())
            })
    };
    action.child(icon(icon_name, 28., icon_color)).child(
        div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .min_w(px(0.))
            .flex_1()
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .font_weight(theme::WEIGHT_SEMIBOLD)
                    .text_color(theme::text_bright())
                    .child(title_text),
            )
            .child(
                div()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(if primary {
                        theme::text_bright().opacity(0.85)
                    } else {
                        theme::dimmed()
                    })
                    .child(subtitle_text),
            ),
    )
}

impl Workspace {
    pub(crate) fn welcome_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let root = div()
            .id("welcome-screen")
            .debug_selector(|| "welcome-screen".into())
            .size_full()
            .relative()
            .flex()
            .items_center()
            .justify_center()
            .bg(theme::background())
            .text_color(theme::text())
            .text_size(px(theme::scaled_font(theme::FONT_BASE)))
            .track_focus(&self.focus)
            .aria_label(t(brand::WELCOME_TITLE))
            .key_context("Board")
            .on_action(cx.listener(Self::cycle_focus))
            .on_action(cx.listener(Self::escape))
            .on_action(cx.listener(Self::menu_import_from_tauri))
            .p(px(theme::SPACE_MD));
        if self.welcome.step == WelcomeStep::Import {
            root.child(self.welcome_import_card(cx))
        } else {
            root.child(self.welcome_choice_card(cx))
        }
    }

    fn welcome_choice_card(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let active_tag = ec_i18n::canonical_tag(&self.preferences.locale);
        let selected_language = i18n::LANGUAGES
            .iter()
            .find(|(code, _)| {
                self.preferences.locale.eq_ignore_ascii_case(code)
                    || active_tag == ec_i18n::canonical_tag(code)
            })
            .map(|(code, _)| language_display_name(code))
            .unwrap_or_else(|| "English (US)".to_string());

        let trigger = select_trigger(
            "welcome-language-trigger",
            t("Language"),
            selected_language,
            self.welcome.language_open,
        )
        .debug_selector(|| "welcome-language-trigger".into())
        .track_focus(&self.dialog_focus)
        .on_click(cx.listener(|view, _, window, cx| {
            view.welcome_toggle_language(window, cx);
        }));
        let trigger = activate_with_key(trigger, cx, |view, window, cx| {
            view.welcome_toggle_language(window, cx);
        });
        let mut language_group = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .flex_1()
            .min_w(px(theme::scaled_font(220.)))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .text_color(theme::dimmed())
                    .child(icon("language", 14., theme::dimmed()))
                    .child(t("Language")),
            )
            .child(trigger);
        if self.welcome.language_open {
            let mut menu = div()
                .id("welcome-language-menu")
                .debug_selector(|| "welcome-language-menu".into())
                .flex()
                .flex_col()
                .gap(px(2.))
                .p(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::overlay())
                .max_h(px(theme::scaled_font(220.)))
                .overflow_y_scroll();
            for (index, &(code, _)) in i18n::LANGUAGES.iter().enumerate() {
                let label = language_display_name(code);
                let selected = self.preferences.locale.eq_ignore_ascii_case(code)
                    || active_tag == ec_i18n::canonical_tag(code);
                let option = select_option(("welcome-language-option", index), label, selected)
                    .debug_selector(move || format!("welcome-language-{code}"))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.welcome_select_language(code, window, cx);
                    }));
                menu = menu.child(activate_with_key(option, cx, move |view, window, cx| {
                    view.welcome_select_language(code, window, cx);
                }));
            }
            language_group = language_group.child(menu);
        }

        let mut theme_segments = Vec::new();
        for (index, (value, label)) in [("auto", "Auto"), ("light", "Light"), ("dark", "Dark")]
            .into_iter()
            .enumerate()
        {
            let selected = self.preferences.app_theme == value;
            let control = segment(("welcome-theme", index), label, selected)
                .debug_selector(move || format!("welcome-theme-{value}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.welcome_set_theme(value, cx);
                }));
            theme_segments.push(activate_with_key(control, cx, move |view, _, cx| {
                view.welcome_set_theme(value, cx);
            }));
        }
        let theme_group = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .flex_none()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .font_weight(theme::WEIGHT_MEDIUM)
                    .text_color(theme::dimmed())
                    .child(icon("eye", 14., theme::dimmed()))
                    .child(t("Theme")),
            )
            .child(segment_group(theme_segments));

        let preferences_box = div()
            .flex()
            .flex_wrap()
            .items_start()
            .gap(px(theme::SPACE_MD))
            .p(px(theme::SPACE_MD))
            .rounded(px(theme::RADIUS_MD))
            .border_1()
            .border_color(theme::border())
            .bg(theme::background())
            .child(language_group)
            .child(theme_group);

        let mut card = div()
            .id("welcome-card")
            .debug_selector(|| "welcome-card".into())
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .w_full()
            .max_w(px(theme::scaled_font(760.)))
            .max_h(relative(1.0))
            .overflow_y_scroll()
            .p(px(24.))
            .rounded(px(theme::RADIUS_LG))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .shadow_lg()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(14.))
                    .child(
                        div()
                            .size(px(56.))
                            .flex_none()
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(theme::RADIUS_MD))
                            .bg(theme::primary_light())
                            .child(icon("chess", 34., theme::primary_light_text())),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.))
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XL)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t(brand::WELCOME_TITLE)),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .text_color(theme::dimmed())
                                    .child(t(brand::WELCOME_INTRO)),
                            ),
                    ),
            )
            .child(preferences_box);

        if let Some(path) = &self.welcome.tauri_data_dir {
            let full = t(brand::WELCOME_TAURI_FOUND);
            let (before, _) = full.split_once("{path}").unwrap_or((full, ""));
            card = card.child(
                div()
                    .debug_selector(|| "welcome-tauri-found".into())
                    .flex()
                    .items_start()
                    .gap(px(10.))
                    .p(px(theme::SPACE_SM))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::primary().opacity(0.5))
                    .bg(theme::primary_light())
                    .child(icon("database", 20., theme::primary_light_text()))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                    .font_weight(theme::WEIGHT_MEDIUM)
                                    .text_color(theme::text_bright())
                                    .child(before.trim().to_string()),
                            )
                            .child(
                                div()
                                    .id("welcome-tauri-path")
                                    .debug_selector(|| "welcome-tauri-path".into())
                                    .min_w(px(0.))
                                    .truncate()
                                    .tooltip(tooltip_owned(path.display().to_string()))
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::text())
                                    .child(path.display().to_string()),
                            ),
                    ),
            );
        } else {
            card = card.child(
                div()
                    .debug_selector(|| "welcome-tauri-missing".into())
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(t(brand::WELCOME_TAURI_NOT_FOUND)),
            );
        }

        card = card.child(
            div()
                .debug_selector(|| "welcome-export-note".into())
                .flex()
                .items_start()
                .gap(px(8.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(theme::dimmed())
                .child(icon("info-circle", 16., theme::dimmed()))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .child(t(brand::WELCOME_EXPORT_NOTE)),
                ),
        );

        if let Some(error) = &self.welcome.error {
            card = card.child(
                div()
                    .debug_selector(|| "welcome-error".into())
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.6))
                    .bg(theme::danger().opacity(0.12))
                    .px(px(10.))
                    .py(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        }

        let import = welcome_action(
            "welcome-import",
            "file-import",
            brand::WELCOME_IMPORT_LABEL,
            "Choose a Tauri folder or export JSON, then apply.",
            true,
        )
        .on_click(cx.listener(|view, _, window, cx| {
            view.welcome_open_import(window, cx);
        }));
        let import = activate_with_key(import, cx, |view, window, cx| {
            view.welcome_open_import(window, cx);
        });
        let start_fresh = welcome_action(
            "welcome-start-fresh",
            "player-play",
            "Start fresh",
            "Use a clean profile. Import later from Settings.",
            false,
        )
        .on_click(cx.listener(|view, _, window, cx| {
            view.welcome_start_fresh(window, cx);
        }));
        let start_fresh = activate_with_key(start_fresh, cx, |view, window, cx| {
            view.welcome_start_fresh(window, cx);
        });
        card.child(
            div()
                .flex()
                .flex_wrap()
                .gap(px(theme::SPACE_SM))
                .w_full()
                .child(import)
                .child(start_fresh),
        )
    }

    fn welcome_import_card(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let back = button_as("welcome-back", "Back", "Back")
            .debug_selector(|| "welcome-back".into())
            .track_focus(&self.dialog_focus)
            .on_click(cx.listener(|view, _, window, cx| {
                view.welcome_back_to_choice(window, cx);
            }));
        let back = activate_with_key(back, cx, |view, window, cx| {
            view.welcome_back_to_choice(window, cx);
        });
        let mut card = div()
            .id("welcome-import-card")
            .debug_selector(|| "welcome-import-card".into())
            .flex()
            .flex_col()
            .gap(px(theme::SPACE_SM))
            .w_full()
            .max_w(px(theme::scaled_font(860.)))
            .max_h(relative(1.0))
            .overflow_y_scroll()
            .p(px(24.))
            .rounded(px(theme::RADIUS_LG))
            .border_1()
            .border_color(theme::border())
            .bg(theme::surface())
            .shadow_lg()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .flex_wrap()
                    .child(back)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_LG)))
                                    .font_weight(theme::WEIGHT_BOLD)
                                    .text_color(theme::text_bright())
                                    .child(t(brand::WELCOME_IMPORT_LABEL)),
                            )
                            .child(
                                div()
                                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                    .text_color(theme::dimmed())
                                    .child(t(
                                        "Preview what will be imported, then apply. The Tauri profile is only read, never modified.",
                                    )),
                            ),
                    ),
            )
            .child(
                div()
                    .debug_selector(|| "welcome-import-export-note".into())
                    .flex()
                    .items_start()
                    .gap(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(icon("info-circle", 16., theme::dimmed()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .child(t(brand::WELCOME_EXPORT_NOTE)),
                    ),
            )
            .child(self.migration_panel(cx));
        if let Some(error) = &self.welcome.error {
            card = card.child(
                div()
                    .debug_selector(|| "welcome-error".into())
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(theme::danger().opacity(0.6))
                    .bg(theme::danger().opacity(0.12))
                    .px(px(10.))
                    .py(px(8.))
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(error.clone()),
            );
        }
        card
    }

    pub(crate) fn focus_welcome(&self, window: &mut Window, cx: &mut App) {
        window.focus(&self.dialog_focus, cx);
    }

    pub(crate) fn welcome_toggle_language(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.welcome.language_open = !self.welcome.language_open;
        window.focus(&self.dialog_focus, cx);
        cx.notify();
    }

    pub(crate) fn welcome_select_language(
        &mut self,
        code: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.preferences.locale = code.to_string();
        i18n::activate(code);
        self.welcome.language_open = false;
        window.focus(&self.dialog_focus, cx);
        cx.notify();
    }

    pub(crate) fn welcome_set_theme(&mut self, value: &'static str, cx: &mut Context<Self>) {
        self.preferences.app_theme = value.to_string();
        theme::apply_appearance(
            &self.preferences.app_theme,
            &self.preferences.accent_color,
            self.preferences.font_size,
        );
        cx.notify();
    }

    pub(crate) fn welcome_open_import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.welcome.step = WelcomeStep::Import;
        self.welcome.language_open = false;
        self.welcome.error = None;
        if let Some(path) = self.welcome.tauri_data_dir.clone() {
            // User clicked Import: now it is safe to read the Tauri folder and
            // show the existing wizard preview.
            self.migration_load_path(path, cx);
        } else {
            self.migration_reset_for_welcome(cx);
        }
        window.focus(&self.dialog_focus, cx);
        cx.notify();
    }

    pub(crate) fn welcome_back_to_choice(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.welcome.step = WelcomeStep::Choice;
        self.welcome.language_open = false;
        self.welcome.error = None;
        window.focus(&self.dialog_focus, cx);
        cx.notify();
    }

    pub(crate) fn welcome_start_fresh(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(dir) = self.profile_dir.clone() else {
            self.welcome.error = Some(t("Profile directory unavailable").to_string());
            cx.notify();
            return;
        };
        if let Err(error) = preferences::save_to_dir(&dir, &self.preferences) {
            self.welcome.error = Some(error);
            cx.notify();
            return;
        }
        if let Err(error) = preferences::mark_first_run_done(&dir) {
            self.welcome.error = Some(error);
            cx.notify();
            return;
        }
        self.dirty_preferences = false;
        self.welcome.open = false;
        self.welcome.step = WelcomeStep::Choice;
        self.welcome.language_open = false;
        self.welcome.error = None;
        self.session_ready = true;
        self.focus.focus(window, cx);
        cx.notify();
    }

    pub(crate) fn welcome_complete_import(&mut self, cx: &mut Context<Self>) {
        if !self.welcome.open {
            return;
        }
        self.welcome.open = false;
        self.welcome.step = WelcomeStep::Choice;
        self.welcome.language_open = false;
        self.welcome.error = None;
        self.session_ready = true;
        self.page = crate::Page::Board;
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bind_keys;
    use crate::preferences::Preferences;
    use gpui::{Entity, TestAppContext, VisualTestContext};
    use std::cell::RefCell;
    use std::fs;

    fn open_first_run<'a>(
        cx: &'a mut TestAppContext,
        profile: &Path,
    ) -> (Entity<Workspace>, &'a mut VisualTestContext) {
        cx.update(bind_keys);
        let profile = profile.to_path_buf();
        cx.add_window_view(move |window, cx| {
            let view = Workspace::new_first_run_with_profile_dir(cx, profile);
            if view.welcome.open {
                view.focus_welcome(window, cx);
            }
            view
        })
    }

    fn click(cx: &mut VisualTestContext, id: &'static str) {
        let bounds = cx
            .debug_bounds(id)
            .unwrap_or_else(|| panic!("missing selector {id}"))
            .center();
        cx.simulate_click(bounds, Default::default());
        cx.run_until_parked();
    }

    #[test]
    fn first_run_rule_respects_preferences_marker_and_perf() {
        let empty = tempfile::tempdir().unwrap();
        assert!(welcome_required(Some(empty.path()), false));
        assert!(!welcome_required(Some(empty.path()), true));
        assert!(!welcome_required(None, false));

        let seeded = tempfile::tempdir().unwrap();
        preferences::save_to_dir(seeded.path(), &Preferences::default()).unwrap();
        assert!(
            !welcome_required(Some(seeded.path()), false),
            "seeded preferences.json means not first run even without the marker"
        );
        assert!(!preferences::first_run_marker_exists(seeded.path()));

        let marked = tempfile::tempdir().unwrap();
        preferences::mark_first_run_done(marked.path()).unwrap();
        assert!(preferences::first_run_marker_exists(marked.path()));
        assert!(!welcome_required(Some(marked.path()), false));
    }

    #[test]
    fn tauri_app_data_paths_and_detection_only_stat_the_directory() {
        let home = Path::new("/home/tester");
        let xdg = Path::new("/data/home");
        let appdata = Path::new("/roaming");
        let local = Path::new("/local");
        assert_eq!(brand::TAURI_BUNDLE_ID, "org.encroissant.app");
        assert_eq!(
            tauri_app_data_dir_for(
                HostPlatform::Windows,
                Some(home),
                Some(xdg),
                Some(appdata),
                Some(local)
            ),
            Some(appdata.join(brand::TAURI_BUNDLE_ID))
        );
        assert_eq!(
            tauri_app_data_dir_for(
                HostPlatform::MacOs,
                Some(home),
                Some(xdg),
                Some(appdata),
                Some(local)
            ),
            Some(
                home.join("Library")
                    .join("Application Support")
                    .join(brand::TAURI_BUNDLE_ID)
            )
        );
        assert_eq!(
            tauri_app_data_dir_for(
                HostPlatform::Linux,
                Some(home),
                Some(xdg),
                Some(appdata),
                Some(local)
            ),
            Some(xdg.join(brand::TAURI_BUNDLE_ID))
        );
        assert_eq!(
            tauri_app_data_dir_for(HostPlatform::Linux, Some(home), None, None, None),
            Some(
                home.join(".local")
                    .join("share")
                    .join(brand::TAURI_BUNDLE_ID)
            )
        );

        let root = tempfile::tempdir().unwrap();
        let tauri = root.path().join(brand::TAURI_BUNDLE_ID);
        fs::create_dir_all(tauri.join("engines")).unwrap();
        let file = tauri.join("engines/engines.json");
        fs::write(&file, b"secret").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&file, fs::Permissions::from_mode(0o000));
        }
        let calls = RefCell::new(Vec::new());
        let found = detect_existing_tauri_data_with(Some(tauri.clone()), |path| {
            calls.borrow_mut().push(path.to_path_buf());
            path == tauri
        });
        assert_eq!(found, Some(tauri.clone()));
        assert_eq!(calls.borrow().as_slice(), std::slice::from_ref(&tauri));
        // The real stat seam only inspects the directory metadata and works
        // even when files inside are unreadable.
        assert_eq!(
            detect_existing_tauri_data_with(Some(tauri.clone()), path_is_directory),
            Some(tauri)
        );
        let mut probed = false;
        assert_eq!(
            detect_existing_tauri_data_with(None, |_| {
                probed = true;
                true
            }),
            None
        );
        assert!(!probed);
    }

    #[test]
    fn stable_builds_detect_tauri_profile_using_tauri_bundle_id() {
        assert_eq!(brand::TAURI_BUNDLE_ID, "org.encroissant.app");
        assert_ne!(
            brand::BUNDLE_ID,
            brand::TAURI_BUNDLE_ID,
            "GPUI bundle id must stay distinct so stable can coexist with Tauri"
        );
        let root = tempfile::tempdir().unwrap();
        let tauri = root.path().join(brand::TAURI_BUNDLE_ID);
        fs::create_dir_all(&tauri).unwrap();
        let own = root.path().join(brand::BUNDLE_ID);
        if own != tauri {
            fs::create_dir_all(&own).unwrap();
        }
        let candidate = tauri_app_data_dir_for(
            HostPlatform::Linux,
            Some(root.path()),
            Some(root.path()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(candidate, tauri);
        assert_eq!(
            detect_existing_tauri_data_with(Some(candidate), path_is_directory),
            Some(tauri)
        );
    }

    #[test]
    fn system_locale_maps_environment_tags() {
        assert_eq!(
            system_locale_from_env(None, None, Some("de_DE.UTF-8"), None),
            "de"
        );
        assert_eq!(
            system_locale_from_env(None, None, Some("fr_FR.UTF-8"), None),
            "fr"
        );
        assert_eq!(
            system_locale_from_env(None, Some("en_GB.UTF-8"), Some("de_DE.UTF-8"), None),
            "en-GB"
        );
        assert_eq!(
            system_locale_from_env(Some("C.UTF-8"), None, Some("de_DE.UTF-8"), None),
            "de"
        );
        assert_eq!(
            system_locale_from_env(None, None, None, Some("fr:de")),
            "fr"
        );
        assert_eq!(system_locale_from_env(None, None, Some("C"), None), "en");
    }

    #[gpui::test]
    fn first_run_shows_welcome_screen_and_controls(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_first_run(cx, profile.path());
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(view.welcome.open);
            assert_eq!(view.welcome.step, WelcomeStep::Choice);
        });
        for id in [
            "welcome-screen",
            "welcome-card",
            "welcome-language-trigger",
            "welcome-theme-auto",
            "welcome-theme-light",
            "welcome-theme-dark",
            "welcome-import",
            "welcome-start-fresh",
            "welcome-export-note",
        ] {
            assert!(cx.debug_bounds(id).is_some(), "missing {id}");
        }
        assert!(cx.debug_bounds("newtab-page").is_none());
        let focused = cx.update(|window, app| window.focused(app));
        let dialog_handle = workspace.read_with(cx, |view, _| view.dialog_focus.clone());
        assert_eq!(focused, Some(dialog_handle));
    }

    #[gpui::test]
    fn seeded_preferences_skip_welcome_even_without_marker(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        preferences::save_to_dir(profile.path(), &Preferences::default()).unwrap();
        assert!(!preferences::first_run_marker_exists(profile.path()));
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir_checked(cx, profile_dir, false);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(!view.welcome.open));
        assert!(cx.debug_bounds("welcome-screen").is_none());
        assert!(cx.debug_bounds("newtab-page").is_some());
    }

    #[gpui::test]
    fn perf_recording_skips_welcome(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        cx.update(bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let view = Workspace::new_with_profile_dir_checked(cx, profile_dir, true);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(!view.welcome.open));
        assert!(cx.debug_bounds("welcome-screen").is_none());
        assert!(cx.debug_bounds("newtab-page").is_some());
    }

    #[gpui::test]
    fn start_fresh_writes_preferences_and_marker(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_first_run(cx, profile.path());
        cx.run_until_parked();
        click(cx, "welcome-theme-light");
        click(cx, "welcome-language-trigger");
        click(cx, "welcome-language-de");
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.app_theme, "light");
            assert_eq!(view.preferences.locale, "de");
        });
        click(cx, "welcome-start-fresh");
        assert!(profile.path().join(preferences::FIRST_RUN_MARKER).is_file());
        let saved = preferences::load_from_dir(profile.path()).unwrap();
        assert_eq!(saved.app_theme, "light");
        assert_eq!(saved.locale, "de");
        workspace.read_with(cx, |view, _| assert!(!view.welcome.open));
        assert!(cx.debug_bounds("welcome-screen").is_none());
        assert!(cx.debug_bounds("newtab-page").is_some());
    }

    #[gpui::test]
    fn import_button_prefills_detected_path_and_shows_wizard_preview(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let tauri = tempfile::tempdir().unwrap();
        fs::create_dir_all(tauri.path().join("engines")).unwrap();
        fs::write(
            tauri.path().join("engines/engines.json"),
            r#"[{"type":"local","name":"Stockfish","version":"16","path":"/tmp/missing-engine"}]"#,
        )
        .unwrap();
        let (workspace, cx) = open_first_run(cx, profile.path());
        workspace.update(cx, |view, cx| {
            view.welcome.tauri_data_dir = Some(tauri.path().to_path_buf());
            cx.notify();
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("welcome-tauri-found").is_some());
        assert!(cx.debug_bounds("welcome-tauri-path").is_some());
        click(cx, "welcome-import");
        workspace.read_with(cx, |view, cx| {
            assert_eq!(view.welcome.step, WelcomeStep::Import);
            assert_eq!(
                view.migration.path.read(cx).text(),
                tauri.path().display().to_string()
            );
            let plan = view.migration.plan.as_ref().expect("folder preview loaded");
            assert_eq!(plan.engines.len(), 1);
        });
        assert!(cx.debug_bounds("welcome-import-card").is_some());
        assert!(cx.debug_bounds("migration-panel").is_some());
        assert!(cx.debug_bounds("migration-apply").is_some());
        // Escape returns to the choice without writing the marker.
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.welcome.step, WelcomeStep::Choice);
            assert!(view.welcome.open);
        });
        assert!(!profile.path().join(preferences::FIRST_RUN_MARKER).exists());
    }

    #[gpui::test]
    fn welcome_keyboard_focus_order_enter_and_escape(cx: &mut TestAppContext) {
        let profile = tempfile::tempdir().unwrap();
        let (workspace, cx) = open_first_run(cx, profile.path());
        cx.run_until_parked();
        let dialog_handle = workspace.read_with(cx, |view, _| view.dialog_focus.clone());
        assert_eq!(
            cx.update(|window, app| window.focused(app)),
            Some(dialog_handle)
        );
        // Enter opens the language menu; Escape closes it without leaving welcome.
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert!(view.welcome.language_open));
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert!(!view.welcome.language_open);
            assert_eq!(view.welcome.step, WelcomeStep::Choice);
            assert!(view.welcome.open);
        });
        // Tab order: language -> Auto -> Light -> Dark -> Import.
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| assert_eq!(view.preferences.app_theme, "auto"));
        for _ in 0..3 {
            cx.simulate_keystrokes("tab");
            cx.run_until_parked();
        }
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.welcome.step, WelcomeStep::Import);
        });
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.welcome.step, WelcomeStep::Choice);
        });
    }
}

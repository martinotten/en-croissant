//! Analysis → Logs sub-tab (React `LogsPanel` / `EngineLogsView`).
//!
//! GPUI's shared `ec-services` analysis stream reports formatted evaluations,
//! not the raw UCI transcript, so the log records the GUI commands sent for a
//! search plus the engine events received from the stream. Filtering, search,
//! refresh, CSV export and the empty states mirror `EngineLogsView`.

use super::*;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{
    activate_with_key, icon, icon_button, segment, segment_group, select_option, select_trigger,
    tooltip_owned,
};
use gpui::{Context, Entity, Window, div, prelude::*, px};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogKind {
    Gui,
    Engine,
}

#[derive(Clone, Debug)]
pub(crate) struct EngineLogLine {
    pub(crate) target: Entity<Document>,
    pub(crate) engine: Option<PathBuf>,
    pub(crate) kind: LogKind,
    pub(crate) value: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LogsFilter {
    #[default]
    All,
    Gui,
    Engine,
}

impl Workspace {
    pub(crate) fn record_engine_log(
        &mut self,
        target: Entity<Document>,
        engine: Option<PathBuf>,
        kind: LogKind,
        value: &str,
    ) {
        let value = value.trim();
        if value.is_empty() {
            return;
        }
        self.engine_logs.push(EngineLogLine {
            target,
            engine,
            kind,
            value: value.to_string(),
        });
        // Bound the in-memory transcript for long analysis sessions.
        if self.engine_logs.len() > 4000 {
            self.engine_logs.drain(..1000);
        }
    }

    pub(crate) fn logs_engine_for_tab(&self, cx: &Context<Self>) -> Option<PathBuf> {
        if let Some(path) = &self.logs_engine
            && (self.engines.iter().any(|engine| &engine.path == path)
                || self.documents[self.game].read(cx).engine.as_ref() == Some(path))
        {
            return Some(path.clone());
        }
        self.documents[self.game]
            .read(cx)
            .engine
            .clone()
            .or_else(|| self.engines.first().map(|engine| engine.path.clone()))
    }

    pub(crate) fn logs_engine_label(&self, path: &PathBuf) -> String {
        self.engines
            .iter()
            .find(|engine| &engine.path == path)
            .map(|engine| {
                if engine.name.is_empty() {
                    engine.file_name()
                } else {
                    engine.name.clone()
                }
            })
            .unwrap_or_else(|| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string())
            })
    }

    pub(crate) fn logs_toggle_engine_menu(&mut self, cx: &mut Context<Self>) {
        self.logs_engine_menu_open = !self.logs_engine_menu_open;
        cx.notify();
    }

    pub(crate) fn logs_select_engine(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.logs_engine = Some(path);
        self.logs_engine_menu_open = false;
        cx.notify();
    }

    pub(crate) fn logs_refresh(&mut self, cx: &mut Context<Self>) {
        // GPUI's log buffer lives in memory; refresh just repaints the view.
        cx.notify();
    }

    pub(crate) fn logs_export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.documents[self.game].clone();
        let engine = self.logs_engine_for_tab(cx);
        let content = self
            .engine_logs
            .iter()
            .filter(|line| line.target == target && line.engine == engine)
            .map(|line| {
                let kind = match line.kind {
                    LogKind::Gui => "gui",
                    LogKind::Engine => "engine",
                };
                format!("{kind}, {}", line.value)
            })
            .collect::<Vec<_>>()
            .join("\n");
        let folder = self
            .profile_dir
            .clone()
            .or_else(|| {
                self.documents[self.game]
                    .read(cx)
                    .path
                    .as_deref()
                    .and_then(|p| p.parent().map(PathBuf::from))
            })
            .unwrap_or_else(|| PathBuf::from("."));
        let prompt = cx.prompt_for_new_path(&folder, Some("logs.csv"));
        self.message = t("Choose a new file name…").into();
        cx.notify();
        cx.spawn_in(window, async move |view, cx| {
            let result = match prompt.await {
                Ok(Ok(Some(path))) => std::fs::write(&path, content)
                    .map(|_| Some(path))
                    .map_err(|error| error.to_string()),
                Ok(Err(error)) => Err(error.to_string()),
                _ => Ok(None),
            };
            view.update_in(cx, |view, _, cx| {
                view.message = match result {
                    Ok(Some(path)) => {
                        t("Exported {path}").replace("{path}", &path.display().to_string())
                    }
                    Ok(None) => String::new(),
                    Err(error) => t("Export failed: {error}").replace("{error}", &error),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(crate) fn logs_panel(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let selected_engine = self.logs_engine_for_tab(cx);
        let target = self.documents[self.game].clone();
        let query = self.logs_search.read(cx).text().trim().to_lowercase();
        let filter = self.logs_filter;
        let all_for_engine: Vec<&EngineLogLine> = self
            .engine_logs
            .iter()
            .filter(|line| {
                line.target == target
                    && (selected_engine.is_none() || line.engine == selected_engine)
            })
            .collect();
        let filtered: Vec<&EngineLogLine> = all_for_engine
            .iter()
            .copied()
            .filter(|line| {
                let kind_ok = match filter {
                    LogsFilter::All => true,
                    LogsFilter::Gui => line.kind == LogKind::Gui,
                    LogsFilter::Engine => line.kind == LogKind::Engine,
                };
                kind_ok && (query.is_empty() || line.value.to_lowercase().contains(&query))
            })
            .collect();

        let refresh = activate_with_key(
            icon_button("logs-refresh", "refresh", "Refresh logs", false, 30.)
                .debug_selector(|| "logs-refresh".into()),
            cx,
            |view, _, cx| view.logs_refresh(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.logs_refresh(cx)));
        let export = activate_with_key(
            icon_button("logs-export", "file-export", "Export logs", false, 30.)
                .debug_selector(|| "logs-export".into()),
            cx,
            |view, window, cx| view.logs_export(window, cx),
        )
        .on_click(cx.listener(|view, _, window, cx| view.logs_export(window, cx)));

        let mut segments = Vec::new();
        for (value, label, debug) in [
            (LogsFilter::All, "All", "logs-filter-all"),
            (LogsFilter::Gui, "GUI", "logs-filter-gui"),
            (LogsFilter::Engine, "Engine", "logs-filter-engine"),
        ] {
            let seg = segment(debug, label, filter == value)
                .debug_selector(move || debug.into())
                .h(px(24.))
                .px(px(8.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)));
            let seg = activate_with_key(seg, cx, move |view, _, cx| {
                view.logs_filter = value;
                cx.notify();
            })
            .on_click(cx.listener(move |view, _, _, cx| {
                view.logs_filter = value;
                cx.notify();
            }));
            segments.push(seg);
        }
        let filter_group = segment_group(segments).h(px(28.)).p(px(2.)).flex_none();

        let selected_label = selected_engine
            .as_ref()
            .map(|path| self.logs_engine_label(path))
            .unwrap_or_else(|| t("No engines saved").to_string());
        let engine_trigger = activate_with_key(
            select_trigger(
                "logs-engine-select",
                "Engine",
                selected_label,
                self.logs_engine_menu_open,
            )
            .debug_selector(|| "logs-engine-select".into())
            .h(px(28.))
            .w(px(150.))
            .flex_none(),
            cx,
            |view, _, cx| view.logs_toggle_engine_menu(cx),
        )
        .on_click(cx.listener(|view, _, _, cx| view.logs_toggle_engine_menu(cx)));

        let mut controls = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .min_w_0()
            .w_full()
            .child(refresh)
            .child(export)
            .child(filter_group)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h(px(28.))
                    .child(self.logs_search.clone()),
            )
            .child(engine_trigger);
        if self.logs_engine_menu_open {
            let mut menu = div()
                .id("logs-engine-menu")
                .debug_selector(|| "logs-engine-menu".into())
                .flex()
                .flex_col()
                .gap(px(2.))
                .min_w_0()
                .p(px(4.))
                .mt(px(4.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(theme::border())
                .bg(theme::surface_deep())
                .max_h(px(180.))
                .overflow_y_scroll();
            if self.engines.is_empty() {
                menu = menu.child(
                    div()
                        .px(px(8.))
                        .py(px(4.))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(t("No engines saved")),
                );
            }
            for (index, engine) in self.engines.iter().enumerate() {
                let label = if engine.name.is_empty() {
                    engine.file_name()
                } else {
                    engine.name.clone()
                };
                let selected = selected_engine.as_ref() == Some(&engine.path);
                let path = engine.path.clone();
                let option = activate_with_key(
                    select_option(format!("logs-engine-option-{index}"), label, selected)
                        .debug_selector(move || format!("logs-engine-option-{index}")),
                    cx,
                    move |view, _, cx| view.logs_select_engine(path.clone(), cx),
                )
                .on_click(cx.listener({
                    let path = engine.path.clone();
                    move |view, _, _, cx| view.logs_select_engine(path.clone(), cx)
                }));
                menu = menu.child(option);
            }
            controls = div()
                .flex()
                .flex_col()
                .gap(px(2.))
                .min_w_0()
                .w_full()
                .child(controls)
                .child(menu);
        }

        let empty = div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(px(8.))
            .flex_1()
            .min_h_0()
            .w_full()
            .py(px(theme::SPACE_XL))
            .child(icon("terminal-2", 40., theme::dimmed().opacity(0.3)))
            .child(
                div()
                    .text_center()
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::dimmed())
                    .child(t(if all_for_engine.is_empty() {
                        "No logs available yet"
                    } else {
                        "No logs match the current filter"
                    })),
            );

        let mut list = div()
            .id("logs-list")
            .debug_selector(|| "logs-list".into())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll();
        for (index, line) in filtered.iter().enumerate() {
            let is_gui = line.kind == LogKind::Gui;
            let badge_bg = if is_gui {
                theme::primary().opacity(0.16)
            } else {
                theme::success().opacity(0.14)
            };
            let badge_text = if is_gui {
                theme::primary_light_text()
            } else {
                theme::success()
            };
            list = list.child(
                div()
                    .id(("log-line", index))
                    .debug_selector(move || format!("log-line-{index}"))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .px(px(8.))
                    .h(px(26.))
                    .flex_none()
                    .min_w_0()
                    .border_b_1()
                    .border_color(theme::border_subtle())
                    .child(
                        div()
                            .w(px(48.))
                            .flex_none()
                            .flex()
                            .items_center()
                            .justify_center()
                            .py(px(1.))
                            .rounded(px(theme::RADIUS_XS))
                            .bg(badge_bg)
                            .text_size(px(theme::scaled_font(10.)))
                            .font_weight(theme::WEIGHT_SEMIBOLD)
                            .text_color(badge_text)
                            .child(if is_gui { "GUI" } else { "ENG" }),
                    )
                    .child(
                        div()
                            .id(("log-text", index))
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family("monospace")
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(if is_gui {
                                theme::primary_light_text()
                            } else {
                                theme::dimmed()
                            })
                            .tooltip(tooltip_owned(line.value.clone()))
                            .child(line.value.clone()),
                    ),
            );
        }

        div()
            .id("logs-panel")
            .debug_selector(|| "logs-panel".into())
            .flex()
            .flex_col()
            .gap(px(0.))
            .flex_1()
            .min_h_0()
            .min_w_0()
            .child(controls)
            .child(
                div()
                    .w_full()
                    .h(px(1.))
                    .flex_none()
                    .mt(px(10.))
                    .bg(theme::border()),
            )
            .child(if filtered.is_empty() {
                empty.into_any_element()
            } else {
                list.into_any_element()
            })
            .into_any_element()
    }
}

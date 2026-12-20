//! Settings page: search, section list, setting rows and controls.

use crate::i18n::text as t;
use crate::theme::{self, BoardTheme, PieceSet};
use crate::ui::{
    activate_with_key, button, icon, option_chip, section_heading, segment, segment_group,
    setting_row, slider, switch,
};
use crate::{SettingsSection, Workspace, shortcuts};
use gpui::{AnyElement, Context, Div, div, prelude::*, px};

struct Entry {
    section: SettingsSection,
    title: &'static str,
    description: &'static str,
    control: AnyElement,
}

fn section_info(section: SettingsSection) -> (&'static str, &'static str, &'static str) {
    match section {
        SettingsSection::Engine => (
            "Engine",
            "cpu",
            "Select a trusted local UCI engine and PV lines",
        ),
        SettingsSection::Board => (
            "Board",
            "chess",
            "Customize the analysis board and game controls",
        ),
        SettingsSection::Sound => (
            "Sound",
            "volume",
            "Choose the move sound collection and volume",
        ),
        SettingsSection::Language => ("Language", "language", "Choose the interface language"),
        SettingsSection::Keybinds => ("Keybinds", "keyboard", "View and change keyboard shortcuts"),
        SettingsSection::Data => ("Data", "database-off", "Logs, About and saved data"),
        SettingsSection::Import => (
            "Import from En Croissant (Tauri)",
            "file-import",
            "Bring preferences, tabs, engines and practice decks from the Tauri app",
        ),
    }
}

const SECTIONS: &[SettingsSection] = &[
    SettingsSection::Engine,
    SettingsSection::Board,
    SettingsSection::Sound,
    SettingsSection::Language,
    SettingsSection::Keybinds,
    SettingsSection::Import,
    SettingsSection::Data,
];

impl Workspace {
    fn settings_entries(&self, cx: &mut Context<Self>) -> Vec<Entry> {
        let mut entries = Vec::new();
        let doc_lines = self.documents[self.game].read(cx).lines;
        let mut lines_controls = Vec::new();
        for (label, n) in [("1", 1usize), ("2", 2), ("3", 3), ("4", 4), ("5", 5)] {
            lines_controls.push(
                segment(("pv-lines", n), label, doc_lines as usize == n)
                    .debug_selector(move || format!("settings-pv-lines-{n}"))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.documents[view.game].update(cx, |doc, _| doc.lines = n as u16);
                        view.preferences.lines = n as u16;
                        view.analyse(cx);
                        view.persist(cx);
                    })),
            );
        }
        entries.push(Entry {
            section: SettingsSection::Engine,
            title: "Engines",
            description: "Manage saved local UCI engines and options",
            control: button("Open Engines")
                .debug_selector(|| "settings-open-engines".into())
                .on_click(cx.listener(|view, _, _, cx| {
                    view.navigate_sidebar(crate::Page::Engines, cx);
                }))
                .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Engine,
            title: "Default PV lines",
            description: "Principal variations requested per search",
            control: segment_group(lines_controls).into_any_element(),
        });

        let notation_control = segment_group([
            segment(
                "notation-symbols",
                "Symbols",
                self.preferences.notation == "symbols",
            )
            .debug_selector(|| "settings-notation-symbols".into())
            .on_click(cx.listener(|view, _, _, cx| {
                view.preferences.notation = "symbols".into();
                view.persist(cx);
            })),
            segment(
                "notation-letters",
                "Letters",
                self.preferences.notation == "letters",
            )
            .debug_selector(|| "settings-notation-letters".into())
            .on_click(cx.listener(|view, _, _, cx| {
                view.preferences.notation = "letters".into();
                view.persist(cx);
            })),
        ]);
        let piece_set = self.piece_set();
        let pieces_control = segment_group([
            segment(
                "piece-staunty",
                PieceSet::Staunty.label(),
                piece_set == PieceSet::Staunty,
            )
            .debug_selector(|| "settings-piece-staunty".into())
            .on_click(cx.listener(|view, _, _, cx| {
                view.preferences.piece_set = "staunty".into();
                view.persist(cx);
            })),
            segment(
                "piece-cburnett",
                PieceSet::Cburnett.label(),
                piece_set == PieceSet::Cburnett,
            )
            .debug_selector(|| "settings-piece-cburnett".into())
            .on_click(cx.listener(|view, _, _, cx| {
                view.preferences.piece_set = "cburnett".into();
                view.persist(cx);
            })),
        ]);
        let themes = self.themes(cx);
        let move_highlight = self.preferences.move_highlight;
        let show_dests = self.preferences.show_dests;
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Piece Destinations",
            description: "Show legal moves for the selected piece",
            control: switch("switch-show-dests", "Piece Destinations", show_dests)
                .debug_selector(|| "settings-switch-show-dests".into())
                .on_click(cx.listener(|view, _, _, cx| {
                    view.preferences.show_dests = !view.preferences.show_dests;
                    view.persist(cx);
                }))
                .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Move Highlight",
            description: "Highlight the last move on the board",
            control: switch("switch-move-highlight", "Move Highlight", move_highlight)
                .debug_selector(|| "settings-switch-move-highlight".into())
                .on_click(cx.listener(|view, _, _, cx| {
                    view.preferences.move_highlight = !view.preferences.move_highlight;
                    view.persist(cx);
                }))
                .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Move Notation",
            description: "Choose how to display pieces in notation",
            control: notation_control.into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Piece set",
            description: "Pieces used on the board",
            control: pieces_control.into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Board colors",
            description: "Colors used for the analysis board",
            control: themes.into_any_element(),
        });

        let collection_controls: Vec<_> = ec_sound::collections()
            .iter()
            .enumerate()
            .map(|(index, collection)| {
                let id = collection.id;
                let chip = option_chip(
                    ("sound-collection", index),
                    t(collection.label),
                    self.preferences.sound_collection == id,
                )
                .debug_selector(move || format!("settings-sound-collection-{id}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.set_sound_collection(id, cx);
                }));
                activate_with_key(chip, cx, move |view, _, cx| {
                    view.set_sound_collection(id, cx);
                })
            })
            .collect();
        entries.push(Entry {
            section: SettingsSection::Sound,
            title: "Sound collection",
            description: "Move sound pack used on boards",
            control: div()
                .flex()
                .flex_wrap()
                .justify_end()
                .gap(px(4.))
                .max_w(px(340.))
                .children(collection_controls)
                .into_any_element(),
        });
        let weak = cx.weak_entity();
        let on_volume_change = move |value: f32, _window: &mut gpui::Window, cx: &mut gpui::App| {
            let _ = weak.update(cx, |view, cx| view.set_sound_volume(value, cx));
        };
        entries.push(Entry {
            section: SettingsSection::Sound,
            title: "Volume",
            description: "Move sound volume with preview",
            control: slider(
                "settings-sound-volume",
                self.preferences.sound_volume,
                "Volume",
                &self.sound_volume_focus,
                on_volume_change,
            )
            .debug_selector(|| "settings-sound-volume".into())
            .into_any_element(),
        });

        entries.push(Entry {
            section: SettingsSection::Language,
            title: "Language",
            description: "Interface language for this window",
            control: self.languages(cx).into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Data,
            title: "Open logs",
            description: "Open the app log file",
            control: button("Open logs")
                .debug_selector(|| "settings-open-logs".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.open_logs(cx);
                }))
                .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Data,
            title: "About En Croissant",
            description: "Version and operating system information",
            control: button("About")
                .debug_selector(|| "settings-about".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.focus.focus(window, cx);
                    view.open_about(cx);
                }))
                .into_any_element(),
        });
        let network_enabled = self.preferences.network_enabled;
        entries.push(Entry {
            section: SettingsSection::Data,
            title: "Network access",
            description: "Allow online requests to Lichess and other services",
            control: switch("switch-network-access", "Network access", network_enabled)
                .debug_selector(|| "settings-switch-network-access".into())
                .on_click(cx.listener(|view, _, _, cx| {
                    view.preferences.network_enabled = !view.preferences.network_enabled;
                    let enabled = view.preferences.network_enabled;
                    view.set_database_network_enabled(enabled, cx);
                    view.persist(cx);
                }))
                .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Data,
            title: "Clear saved data",
            description: "Remove saved preferences, tabs and engine settings",
            control: crate::ui::danger_button(
                "settings-clear-data",
                "Clear saved data",
                "Clear saved data",
            )
            .debug_selector(|| "settings-clear-data".into())
            .on_click(cx.listener(|view, _, window, cx| {
                view.focus.focus(window, cx);
                view.request_clear_data(cx);
            }))
            .into_any_element(),
        });
        entries
    }

    fn section_list(&self, cx: &mut Context<Self>) -> Div {
        let mut list = div()
            .flex()
            .flex_col()
            .w(px(137.))
            .h_full()
            .flex_none()
            .border_r_1()
            .border_color(theme::border())
            .pt(px(8.));
        for &section in SECTIONS {
            let (label, icon_name, _) = section_info(section);
            let active = self.settings_section == section;
            let display_label = if section == SettingsSection::Import {
                "Import"
            } else {
                label
            };
            let debug = match section {
                SettingsSection::Engine => "settings-section-engine",
                SettingsSection::Board => "settings-section-board",
                SettingsSection::Sound => "settings-section-sound",
                SettingsSection::Language => "settings-section-language",
                SettingsSection::Keybinds => "settings-section-keybinds",
                SettingsSection::Data => "settings-section-data",
                SettingsSection::Import => "settings-section-import",
            };
            list = list.child(
                div()
                    .id(debug)
                    .debug_selector(move || debug.into())
                    .role(gpui::Role::Tab)
                    .aria_label(t(label))
                    .aria_selected(active)
                    .tab_index(0)
                    .focus(|s| s.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .items_center()
                    .gap(px(theme::SPACE_XS))
                    .h(px(36.))
                    .px(px(theme::SPACE_SM))
                    .flex_shrink_0()
                    .cursor_pointer()
                    .border_r_2()
                    .border_color(if active {
                        theme::primary()
                    } else {
                        theme::border().opacity(0.0)
                    })
                    .when(!active, |d| {
                        d.hover(|style| style.bg(theme::surface_hover()))
                    })
                    .text_size(px(theme::FONT_SM))
                    .text_color(if active {
                        theme::text_bright()
                    } else {
                        theme::text()
                    })
                    .child(icon(
                        icon_name,
                        16.,
                        if active {
                            theme::text_bright()
                        } else {
                            theme::dimmed()
                        },
                    ))
                    .child(t(display_label))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.settings_section = section;
                        cx.notify();
                    })),
            );
        }
        list
    }

    fn card_shell(children: impl IntoIterator<Item = Div>) -> Div {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::background())
            .child(
                div()
                    .id("settings-content")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(theme::SPACE_LG))
                    .children(children),
            )
    }

    pub(crate) fn settings_page(&self, cx: &mut Context<Self>) -> gpui::Stateful<Div> {
        let query = self.settings_search.read(cx).text().trim().to_lowercase();
        let entries = self.settings_entries(cx);
        let mut page = div()
            .id("settings-page")
            .debug_selector(|| "settings-page".into())
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full();
        page = page.child(
            div()
                .flex()
                .items_center()
                .px(px(theme::SPACE_MD))
                .pt(px(theme::SPACE_MD))
                .pb(px(theme::SPACE_SM))
                .flex_none()
                .child(
                    div()
                        .w_full()
                        .max_w(px(400.))
                        .child(self.settings_search.clone()),
                ),
        );
        if !query.is_empty() {
            let mut results = Vec::new();
            let matches = |entry: &Entry| {
                t(entry.title).to_lowercase().contains(&query)
                    || t(entry.description).to_lowercase().contains(&query)
                    || entry.title.to_lowercase().contains(&query)
                    || entry.description.to_lowercase().contains(&query)
            };
            let keybinds_match = "keybinds".contains(&query)
                || "keyboard shortcuts".contains(&query)
                || t("View and change keyboard shortcuts")
                    .to_lowercase()
                    .contains(&query);
            let import_match = "import".contains(&query)
                || "migration".contains(&query)
                || "encroissant".contains(&query)
                || "tauri".contains(&query)
                || t("Import from En Croissant (Tauri)")
                    .to_lowercase()
                    .contains(&query)
                || t("Bring preferences, tabs, engines and practice decks from the Tauri app")
                    .to_lowercase()
                    .contains(&query);
            let mut remaining = entries;
            let mut matched_any = false;
            for &section in SECTIONS {
                let (mut matching, rest): (Vec<Entry>, Vec<Entry>) = remaining
                    .into_iter()
                    .partition(|entry| entry.section == section && matches(entry));
                remaining = rest;
                let keybinds_here = section == SettingsSection::Keybinds && keybinds_match;
                let import_here = section == SettingsSection::Import && import_match;
                if matching.is_empty() && !keybinds_here && !import_here {
                    continue;
                }
                matched_any = true;
                let (label, icon_name, _) = section_info(section);
                results.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .pt(px(theme::SPACE_SM))
                        .child(icon(icon_name, 16., theme::dimmed()))
                        .child(
                            div()
                                .text_size(px(theme::FONT_SM))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(theme::dimmed())
                                .child(t(label)),
                        ),
                );
                for entry in matching.drain(..) {
                    results.push(setting_row(entry.title, entry.description, entry.control));
                }
                if keybinds_here {
                    results.push(
                        div()
                            .pt(px(theme::SPACE_SM))
                            .child(shortcuts::panel(self, cx)),
                    );
                }
                if import_here {
                    results.push(
                        div()
                            .pt(px(theme::SPACE_SM))
                            .child(self.migration_panel(cx)),
                    );
                }
            }
            if !matched_any {
                results.push(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .py(px(theme::SPACE_XL))
                        .child(
                            div()
                                .text_size(px(theme::FONT_SM))
                                .text_color(theme::dimmed())
                                .child(
                                    t("No settings found for \"{query}\"")
                                        .replace("{query}", &query),
                                ),
                        ),
                );
            }
            return page.child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .px(px(theme::SPACE_MD))
                    .child(Self::card_shell(results)),
            );
        }
        let mut content = div().flex().flex_col().min_w_0();
        if let Some(error) = self.profile_error.clone() {
            content = content.child(
                div()
                    .pb(px(theme::SPACE_SM))
                    .text_size(px(theme::FONT_SM))
                    .text_color(theme::danger())
                    .child(format!("{}: {error}", t("Settings are not saved"))),
            );
        }
        let (title, _, description) = section_info(self.settings_section);
        let section_rows = entries
            .into_iter()
            .filter(|entry| entry.section == self.settings_section)
            .map(|entry| setting_row(entry.title, entry.description, entry.control));
        let heading = section_heading(title, description);
        match self.settings_section {
            SettingsSection::Keybinds => {
                content = content.child(heading).child(
                    div()
                        .pt(px(theme::SPACE_SM))
                        .child(shortcuts::panel(self, cx)),
                );
            }
            SettingsSection::Engine => {
                content = content.child(heading).children(section_rows);
            }
            SettingsSection::Import => {
                content = content.child(heading).child(
                    div()
                        .pt(px(theme::SPACE_SM))
                        .child(self.migration_panel(cx)),
                );
            }
            _ => {
                content = content.child(heading).children(section_rows);
            }
        }
        page.child(
            div()
                .flex()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .child(self.section_list(cx))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        .pl(px(18.))
                        .pr(px(theme::SPACE_MD))
                        .pb(px(theme::SPACE_MD))
                        .child(Self::card_shell([content])),
                ),
        )
    }

    pub(crate) fn themes(&self, cx: &mut Context<Self>) -> Div {
        let options = [
            BoardTheme::Gray,
            BoardTheme::Sage,
            BoardTheme::Walnut,
            BoardTheme::Blue,
        ];
        segment_group(options.into_iter().map(|theme| {
            let label = theme.label();
            let swatch = theme;
            segment(theme.key(), label, theme == self.theme)
                .debug_selector(move || format!("settings-theme-{}", swatch.key()))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.theme = theme;
                    view.persist(cx);
                }))
        }))
    }
}

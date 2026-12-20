//! Settings page: search, React-style section list, setting rows and controls.

use crate::board::piece_path;
use crate::brand;
use crate::files;
use crate::i18n::text as t;
use crate::theme::{self, Accent, BoardTheme, PieceSet};
use crate::ui::{
    activate_with_key, button, icon, icon_button, option_chip, section_heading, segment,
    segment_group, setting_block, setting_row, slider, switch,
};
use crate::{SettingsSection, Workspace, shortcuts};
use gpui::{AnyElement, Context, Div, PathPromptOptions, div, img, prelude::*, px};
use std::path::PathBuf;

struct Entry {
    section: SettingsSection,
    title: &'static str,
    description: &'static str,
    control: AnyElement,
}

fn render_entry(entry: Entry) -> Div {
    if entry.section == SettingsSection::Appearance
        && matches!(entry.title, "Piece Set" | "Board Image")
    {
        setting_block(entry.title, entry.description, entry.control)
    } else {
        setting_row(entry.title, entry.description, entry.control)
    }
}

fn section_info(section: SettingsSection) -> (&'static str, &'static str, &'static str) {
    match section {
        SettingsSection::Board => (
            "Board",
            "chess",
            "Customize the analysis board and game controls",
        ),
        SettingsSection::Inputs => ("Inputs", "target-arrow", "Customize the input settings"),
        SettingsSection::Anarchy => ("Anarchy", "flame", "Fun options"),
        SettingsSection::Appearance => ("Appearance", "eye", "Customize the look of the app"),
        SettingsSection::Sound => ("Sound", "volume", "Customize the sound settings"),
        SettingsSection::Keybinds => ("Keybinds", "keyboard", "Customize keyboard shortcuts"),
        SettingsSection::Directories => (
            "Directories",
            "folder",
            "Customize the directories used by the app",
        ),
        SettingsSection::Repertoire => ("Repertoire", "book", "Customize the repertoire settings"),
        SettingsSection::Privacy => (
            "Privacy",
            "info-circle",
            "Privacy and data collection settings",
        ),
        SettingsSection::Engine => (
            "Engine",
            "cpu",
            "Select a trusted local UCI engine and PV lines",
        ),
        SettingsSection::Data => ("Data", "database-off", "Logs, About and saved data"),
        SettingsSection::Import => (
            "Import from En Croissant (Tauri)",
            "file-import",
            "Bring preferences, tabs, engines and practice decks from the Tauri app",
        ),
    }
}

const SECTION_ORDER: &[SettingsSection] = &[
    SettingsSection::Board,
    SettingsSection::Inputs,
    SettingsSection::Anarchy,
    SettingsSection::Appearance,
    SettingsSection::Sound,
    SettingsSection::Keybinds,
    SettingsSection::Directories,
    SettingsSection::Repertoire,
    SettingsSection::Privacy,
    SettingsSection::Engine,
    SettingsSection::Data,
    SettingsSection::Import,
];

fn section_debug(section: SettingsSection) -> &'static str {
    match section {
        SettingsSection::Board => "settings-section-board",
        SettingsSection::Inputs => "settings-section-inputs",
        SettingsSection::Anarchy => "settings-section-anarchy",
        SettingsSection::Appearance => "settings-section-appearance",
        SettingsSection::Sound => "settings-section-sound",
        SettingsSection::Keybinds => "settings-section-keybinds",
        SettingsSection::Directories => "settings-section-directories",
        SettingsSection::Repertoire => "settings-section-repertoire",
        SettingsSection::Privacy => "settings-section-privacy",
        SettingsSection::Engine => "settings-section-engine",
        SettingsSection::Data => "settings-section-data",
        SettingsSection::Import => "settings-section-import",
    }
}

fn label_for_color(key: &str) -> &'static str {
    match key {
        "dark" => "Dark",
        "gray" => "Gray",
        "red" => "Red",
        "pink" => "Pink",
        "grape" => "Grape",
        "violet" => "Violet",
        "indigo" => "Indigo",
        "blue" => "Blue",
        "cyan" => "Cyan",
        "teal" => "Teal",
        "green" => "Green",
        "lime" => "Lime",
        "yellow" => "Yellow",
        "orange" => "Orange",
        _ => "Blue",
    }
}

fn file_stem_label(file: &'static str) -> &'static str {
    file.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(file)
}

impl Workspace {
    fn settings_appearance_changed(&mut self, cx: &mut Context<Self>) {
        theme::apply_appearance(
            &self.preferences.app_theme,
            &self.preferences.accent_color,
            self.preferences.font_size,
        );
        self.persist(cx);
    }

    /// Validates, persists and applies a Settings → Directories picker value.
    pub(crate) fn settings_set_directory(
        &mut self,
        key: &'static str,
        path: PathBuf,
        cx: &mut Context<Self>,
    ) -> Result<(), files::FileError> {
        let Some(profile) = self.profile_dir.clone() else {
            return Err(files::FileError::Io(
                t("Profile directory unavailable").to_string(),
            ));
        };
        std::fs::create_dir_all(&path).map_err(|error| files::FileError::Io(error.to_string()))?;
        files::set_directory(&profile, key, &path)?;
        match key {
            files::DOCUMENT_DIR_KEY => self.files_refresh(cx),
            files::PUZZLES_DIR_KEY => self.load_puzzle_state_from_dir(profile, cx),
            files::DATABASES_DIR_KEY => self.load_database_state_from_dir(profile, cx),
            files::ENGINES_DIR_KEY => self.load_engine_state_from_dir(profile, cx),
            _ => {}
        }
        self.files.error = None;
        cx.notify();
        Ok(())
    }

    fn settings_pick_directory(&mut self, key: &'static str, cx: &mut Context<Self>) {
        let prompt: gpui::SharedString = t("Choose directory").into();
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(prompt),
        });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = paths.await
                && let Some(path) = paths.pop()
            {
                this.update(cx, |view, cx| {
                    match view.settings_set_directory(key, path.clone(), cx) {
                        Ok(()) => view.toast_success(
                            format!("{}: {}", t("Directory saved"), path.display()),
                            cx,
                        ),
                        Err(error) => {
                            view.files.error = Some(error.message());
                            view.toast_error(error.message(), cx);
                        }
                    }
                    cx.notify();
                })
                .ok();
            }
        })
        .detach();
    }

    #[allow(clippy::too_many_lines)]
    fn settings_entries(&self, cx: &mut Context<Self>) -> Vec<Entry> {
        let mut entries: Vec<Entry> = Vec::new();

        // ── Board ──────────────────────────────────────────────────────────
        let add_switch = |entries: &mut Vec<Entry>,
                          cx: &mut Context<Self>,
                          section: SettingsSection,
                          title: &'static str,
                          description: &'static str,
                          id: &'static str,
                          checked: bool,
                          update: fn(&mut Workspace)| {
            let control = switch(id, t(title), checked)
                .debug_selector(move || format!("settings-switch-{id}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    update(view);
                    view.persist(cx);
                }));
            let control = activate_with_key(control, cx, move |view, _, cx| {
                update(view);
                view.persist(cx);
            });
            entries.push(Entry {
                section,
                title,
                description,
                control: control.into_any_element(),
            });
        };
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Piece Destinations",
            "Show possible moves for each piece",
            "show-dests",
            self.preferences.show_dests,
            |view| view.preferences.show_dests = !view.preferences.show_dests,
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Move Highlight",
            "Show highlight for last move and check",
            "move-highlight",
            self.preferences.move_highlight,
            |view| view.preferences.move_highlight = !view.preferences.move_highlight,
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Arrows",
            "Show best move arrows",
            "show-arrows",
            self.preferences.show_arrows,
            |view| view.preferences.show_arrows = !view.preferences.show_arrows,
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Variation Arrows",
            "Show arrows for alternative moves in the current position",
            "show-variation-arrows",
            self.preferences.show_variation_arrows,
            |view| view.preferences.show_variation_arrows = !view.preferences.show_variation_arrows,
        );

        let choice_controls = |current: &str,
                               prefix: &'static str,
                               options: &'static [(&'static str, &'static str)],
                               setter: fn(&mut Workspace, &'static str),
                               persist: bool,
                               cx: &mut Context<Self>| {
            let segments = options.iter().map(|&(value, label)| {
                let selected = current == value;
                let debug = format!("settings-{prefix}-{value}");
                let segment = segment(format!("setting-choice-{prefix}-{value}"), label, selected)
                    .debug_selector(move || debug.clone())
                    .on_click(cx.listener(move |view, _, _, cx| {
                        setter(view, value);
                        if persist {
                            view.settings_appearance_changed(cx);
                        } else {
                            view.persist(cx);
                        }
                    }));
                activate_with_key(segment, cx, move |view, _, cx| {
                    setter(view, value);
                    if persist {
                        view.settings_appearance_changed(cx);
                    } else {
                        view.persist(cx);
                    }
                })
            });
            segment_group(segments)
        };

        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Move Notation",
            description: "Choose how to display pieces in notation",
            control: choice_controls(
                &self.preferences.notation,
                "notation",
                &[
                    ("symbols", "Symbols (♔♕♖♗♘)"),
                    ("letters", "Letters (K Q R B N)"),
                    ("lan", "LAN (Large Algebraic Notation)"),
                ],
                |view, value| view.preferences.notation = value.to_string(),
                false,
                cx,
            )
            .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Ways to Move Pieces",
            description: "Move pieces by dragging, clicking, or both",
            control: choice_controls(
                &self.preferences.move_method,
                "move-method",
                &[("drag", "Drag"), ("select", "Click"), ("both", "Both")],
                |view, value| view.preferences.move_method = value.to_string(),
                false,
                cx,
            )
            .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Piece Animation",
            description: "How fast pieces move on the board",
            control: choice_controls(
                &self.preferences.piece_animation,
                "piece-animation",
                &[
                    ("none", "None"),
                    ("fast", "Fast"),
                    ("normal", "Normal"),
                    ("slow", "Slow"),
                ],
                |view, value| view.preferences.piece_animation = value.to_string(),
                false,
                cx,
            )
            .into_any_element(),
        });
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Snap Arrows",
            "Snap arrows to valid moves",
            "snap-arrows",
            self.preferences.snap_arrows,
            |view| view.preferences.snap_arrows = !view.preferences.snap_arrows,
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Consecutive Arrows",
            "Show multiple arrows for the best line, if it involves moving the same piece several times",
            "consecutive-arrows",
            self.preferences.show_consecutive_arrows,
            |view| {
                view.preferences.show_consecutive_arrows = !view.preferences.show_consecutive_arrows
            },
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Erase Drawables On Click",
            "Clear the board of drawn arrows & circles by left-clicking the mouse",
            "erase-drawables",
            self.preferences.erase_drawables_on_click,
            |view| {
                view.preferences.erase_drawables_on_click =
                    !view.preferences.erase_drawables_on_click
            },
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Auto Promotion",
            "Automatically promote to a queen when a pawn reaches the last rank",
            "auto-promote",
            self.preferences.auto_promote,
            |view| view.preferences.auto_promote = !view.preferences.auto_promote,
        );
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Coordinates",
            description: "Show coordinates on the board",
            control: choice_controls(
                &self.preferences.show_coordinates,
                "coordinates",
                &[
                    ("no", "No"),
                    ("edge", "On the edge"),
                    ("all", "On all squares"),
                ],
                |view, value| view.preferences.show_coordinates = value.to_string(),
                false,
                cx,
            )
            .into_any_element(),
        });
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Auto Save",
            "Automatically save changes to the opened file after a short delay",
            "auto-save",
            self.preferences.auto_save,
            |view| view.preferences.auto_save = !view.preferences.auto_save,
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Preview Board",
            "Show a preview of the board when hovering over a move in the engine analysis",
            "preview-board",
            self.preferences.preview_board_on_hover,
            |view| {
                view.preferences.preview_board_on_hover = !view.preferences.preview_board_on_hover
            },
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Automatically flip board",
            "Automatically flip the board after making a move on human games",
            "flip-board",
            self.preferences.flip_board_after_move,
            |view| view.preferences.flip_board_after_move = !view.preferences.flip_board_after_move,
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Board,
            "Scroll Through Moves",
            "Enable or disable scrolling through moves on the chessboard",
            "scroll-moves",
            self.preferences.board_scroll,
            |view| view.preferences.board_scroll = !view.preferences.board_scroll,
        );
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Material Display",
            description: "Show net material difference or all captured pieces",
            control: choice_controls(
                &self.preferences.material_display,
                "material-display",
                &[
                    ("diff", "Difference"),
                    ("all", "All Captured"),
                    ("none", "None"),
                ],
                |view, value| view.preferences.material_display = value.to_string(),
                false,
                cx,
            )
            .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Default Panel Tab",
            description: "The tab a game or analysis board opens on (repertoires open on Practice)",
            control: choice_controls(
                &self.preferences.default_panel_tab,
                "default-panel-tab",
                &[
                    ("analysis", "Analysis"),
                    ("database", "Database"),
                    ("annotate", "Annotate"),
                    ("info", "Info"),
                ],
                |view, value| view.preferences.default_panel_tab = value.to_string(),
                false,
                cx,
            )
            .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Board,
            title: "Board colors",
            description: "Colors used for the analysis board",
            control: self.themes(cx).into_any_element(),
        });

        // ── Inputs ─────────────────────────────────────────────────────────
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Inputs,
            "Text Move Input",
            "Enter moves in text format",
            "text-input",
            self.preferences.move_input,
            |view| view.preferences.move_input = !view.preferences.move_input,
        );
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Inputs,
            "Spell Check",
            "Enable or disable spell check on text inputs",
            "spell-check",
            self.preferences.spell_check,
            |view| view.preferences.spell_check = !view.preferences.spell_check,
        );

        // ── Anarchy ────────────────────────────────────────────────────────
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Anarchy,
            "Forced En Passant",
            "Forces you to capture en passant whenever it is legal.",
            "forced-en-passant",
            self.preferences.forced_en_passant,
            |view| view.preferences.forced_en_passant = !view.preferences.forced_en_passant,
        );

        // ── Appearance ─────────────────────────────────────────────────────
        entries.push(Entry {
            section: SettingsSection::Appearance,
            title: "Theme",
            description: "Overall color scheme",
            control: choice_controls(
                &self.preferences.app_theme,
                "app-theme",
                &[("auto", "Auto"), ("light", "Light"), ("dark", "Dark")],
                |view, value| view.preferences.app_theme = value.to_string(),
                true,
                cx,
            )
            .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Appearance,
            title: "Language",
            description: "Language used in the app",
            control: self.languages(cx).into_any_element(),
        });

        let font_size_controls = {
            let mut controls = Vec::new();
            for size in [50u32, 100, 150, 200] {
                let label = match size {
                    50 => "50%",
                    100 => "100%",
                    150 => "150%",
                    _ => "200%",
                };
                let selected = self.preferences.font_size == size;
                let control = segment(("font-size-preset", size), label, selected)
                    .debug_selector(move || format!("settings-font-size-{size}"))
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.preferences.font_size = size;
                        view.settings_appearance_changed(cx);
                    }));
                controls.push(activate_with_key(control, cx, move |view, _, cx| {
                    view.preferences.font_size = size;
                    view.settings_appearance_changed(cx);
                }));
            }
            div()
                .flex()
                .items_center()
                .gap(px(6.))
                .child(activate_with_key(
                    icon_button(
                        "settings-font-size-minus",
                        "minus",
                        "Decrease font size",
                        false,
                        28.,
                    )
                    .debug_selector(|| "settings-font-size-minus".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.preferences.font_size =
                            view.preferences.font_size.saturating_sub(10).max(50);
                        view.settings_appearance_changed(cx);
                    })),
                    cx,
                    |view, _, cx| {
                        view.preferences.font_size =
                            view.preferences.font_size.saturating_sub(10).max(50);
                        view.settings_appearance_changed(cx);
                    },
                ))
                .child(segment_group(controls))
                .child(activate_with_key(
                    icon_button(
                        "settings-font-size-plus",
                        "plus",
                        "Increase font size",
                        false,
                        28.,
                    )
                    .debug_selector(|| "settings-font-size-plus".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.preferences.font_size = (view.preferences.font_size + 10).min(200);
                        view.settings_appearance_changed(cx);
                    })),
                    cx,
                    |view, _, cx| {
                        view.preferences.font_size = (view.preferences.font_size + 10).min(200);
                        view.settings_appearance_changed(cx);
                    },
                ))
                .child(
                    div()
                        .debug_selector(|| "settings-font-size-value".into())
                        .min_w(px(44.))
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(format!("{}%", self.preferences.font_size)),
                )
        };
        entries.push(Entry {
            section: SettingsSection::Appearance,
            title: "Font Size",
            description: "Overall font size",
            control: font_size_controls.into_any_element(),
        });

        let piece_set = self.piece_set();
        let piece_grid = div().grid().grid_cols(5).gap(px(8.)).w_full().min_w_0();
        let mut piece_options = Vec::new();
        for set in PieceSet::all() {
            let key = set.key();
            let selected = piece_set == set;
            let preview_bg = if theme::is_dark() {
                theme::surface_deep()
            } else {
                theme::surface_hover()
            };
            let card = div()
                .id(format!("settings-piece-{key}"))
                .debug_selector(move || format!("settings-piece-{key}"))
                .role(gpui::Role::RadioButton)
                .aria_label(set.label())
                .aria_selected(selected)
                .tab_index(0)
                .focus(|style| style.border_1().border_color(theme::focus_ring()))
                .flex()
                .flex_col()
                .items_center()
                .justify_start()
                .gap(px(5.))
                .w_full()
                .min_w_0()
                .h_full()
                .px(px(8.))
                .py(px(8.))
                .rounded(px(theme::RADIUS_SM))
                .border_1()
                .border_color(if selected {
                    theme::primary()
                } else {
                    theme::border()
                })
                .bg(if selected {
                    theme::primary_light()
                } else {
                    theme::surface()
                })
                .cursor_pointer()
                .hover(|style| style.bg(theme::surface_hover()))
                .child(
                    div()
                        .debug_selector(move || format!("settings-piece-preview-{key}"))
                        .flex()
                        .items_center()
                        .justify_center()
                        .gap(px(2.))
                        .w(px(104.))
                        .h(px(56.))
                        .rounded(px(theme::RADIUS_SM))
                        .border_1()
                        .border_color(theme::border())
                        .bg(preview_bg)
                        .child(img(piece_path(set, 'N')).size(px(48.)))
                        .child(img(piece_path(set, 'k')).size(px(48.))),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .text_center()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(if selected {
                            theme::primary_light_text()
                        } else {
                            theme::text()
                        })
                        .child(set.label()),
                )
                .tooltip(crate::ui::tooltip_owned(
                    crate::pieces::def(key)
                        .map(|def| {
                            format!(
                                "{} — {} · {} · {}",
                                set.label(),
                                def.author,
                                def.license,
                                def.source
                            )
                        })
                        .unwrap_or_else(|| set.label().to_string()),
                ))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.preferences.piece_set = key.into();
                    view.persist(cx);
                }));
            piece_options.push(activate_with_key(card, cx, move |view, _, cx| {
                view.preferences.piece_set = key.into();
                view.persist(cx);
            }));
        }
        let pieces_control = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .w_full()
            .min_w_0()
            .child(piece_grid.children(piece_options))
            .child(
                div()
                    .w_full()
                    .text_size(px(theme::scaled_font(theme::FONT_XS)))
                    .text_color(theme::dimmed())
                    .child(format!(
                        "{} {}",
                        crate::pieces::EXCLUDED_PIECE_SETS.len(),
                        t("sets omitted for licensing")
                    )),
            );
        entries.push(Entry {
            section: SettingsSection::Appearance,
            title: "Piece Set",
            description: "Pieces used on the boards",
            control: pieces_control.into_any_element(),
        });

        let images: &[&str] = if self.preferences.is_3d {
            crate::preferences::BOARD_IMAGES_3D
        } else {
            crate::preferences::BOARD_IMAGES_2D
        };
        let current_image = self.preferences.board_image.clone();
        let image_grid = div().grid().grid_cols(6).gap(px(8.)).w_full().min_w_0();
        let image_controls: Vec<_> = images
            .iter()
            .map(|&file| {
                let selected = current_image == file;
                let thumb = crate::board_images::asset_path(file);
                let mut preview = div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(56.))
                    .rounded(px(theme::RADIUS_SM))
                    .overflow_hidden()
                    .border_1()
                    .border_color(theme::border())
                    .bg(theme::surface_deep());
                if let Some(path) = thumb {
                    preview =
                        preview.child(img(path).size_full().object_fit(gpui::ObjectFit::Cover));
                }
                let card = div()
                    .id(format!("settings-board-image-{}", file_stem_label(file)))
                    .debug_selector(move || {
                        format!("settings-board-image-{}", file_stem_label(file))
                    })
                    .role(gpui::Role::RadioButton)
                    .aria_label(file_stem_label(file))
                    .aria_selected(selected)
                    .tab_index(0)
                    .focus(|style| style.border_1().border_color(theme::focus_ring()))
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(6.))
                    .w_full()
                    .min_w_0()
                    .h_full()
                    .px(px(8.))
                    .py(px(8.))
                    .rounded(px(theme::RADIUS_SM))
                    .border_1()
                    .border_color(if selected {
                        theme::primary()
                    } else {
                        theme::border()
                    })
                    .bg(if selected {
                        theme::primary_light()
                    } else {
                        theme::surface()
                    })
                    .cursor_pointer()
                    .hover(|style| style.bg(theme::surface_hover()))
                    .child(preview)
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .text_center()
                            .truncate()
                            .text_size(px(theme::scaled_font(theme::FONT_XS)))
                            .text_color(if selected {
                                theme::primary_light_text()
                            } else {
                                theme::text()
                            })
                            .child(file_stem_label(file)),
                    )
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.preferences.board_image = file.to_string();
                        view.persist(cx);
                    }));
                activate_with_key(card, cx, move |view, _, cx| {
                    view.preferences.board_image = file.to_string();
                    view.persist(cx);
                })
            })
            .collect();
        entries.push(Entry {
            section: SettingsSection::Appearance,
            title: "Board Image",
            description: "Image used as the background of the board",
            control: div()
                .w_full()
                .min_w_0()
                .child(image_grid.children(image_controls))
                .into_any_element(),
        });

        entries.push(Entry {
            section: SettingsSection::Appearance,
            title: "3D Mode",
            description: "Use 3D-styled pieces and board texture",
            control: segment_group([
                activate_with_key(
                    segment("dimension-2d", "2D", !self.preferences.is_3d)
                        .debug_selector(|| "settings-3d-false".into())
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.preferences.is_3d = false;
                            if !crate::preferences::BOARD_IMAGES_2D
                                .contains(&view.preferences.board_image.as_str())
                            {
                                view.preferences.board_image = "gray.svg".into();
                            }
                            view.persist(cx);
                        })),
                    cx,
                    |view, _, cx| {
                        view.preferences.is_3d = false;
                        if !crate::preferences::BOARD_IMAGES_2D
                            .contains(&view.preferences.board_image.as_str())
                        {
                            view.preferences.board_image = "gray.svg".into();
                        }
                        view.persist(cx);
                    },
                ),
                activate_with_key(
                    segment("dimension-3d", "3D", self.preferences.is_3d)
                        .debug_selector(|| "settings-3d-true".into())
                        .on_click(cx.listener(|view, _, _, cx| {
                            view.preferences.is_3d = true;
                            if !crate::preferences::BOARD_IMAGES_3D
                                .contains(&view.preferences.board_image.as_str())
                            {
                                view.preferences.board_image =
                                    crate::preferences::BOARD_IMAGES_3D[0].into();
                            }
                            view.persist(cx);
                        })),
                    cx,
                    |view, _, cx| {
                        view.preferences.is_3d = true;
                        if !crate::preferences::BOARD_IMAGES_3D
                            .contains(&view.preferences.board_image.as_str())
                        {
                            view.preferences.board_image =
                                crate::preferences::BOARD_IMAGES_3D[0].into();
                        }
                        view.persist(cx);
                    },
                ),
            ])
            .into_any_element(),
        });

        let current_accent = self.preferences.accent_color.clone();
        let mut swatches = Vec::new();
        for &key in crate::preferences::SUPPORTED_ACCENT_COLORS {
            let accent = Accent::from_key(key);
            let selected = current_accent == key;
            let chip = div()
                .id(format!("settings-accent-{key}"))
                .debug_selector(move || format!("settings-accent-{key}"))
                .role(gpui::Role::RadioButton)
                .aria_label(t(label_for_color(key)))
                .aria_selected(selected)
                .tab_index(0)
                .focus(|style| style.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .size(px(24.))
                .rounded(px(theme::RADIUS_SM))
                .bg(gpui::rgb(accent.shade(6)))
                .border_2()
                .border_color(if selected {
                    theme::text_bright()
                } else {
                    theme::border()
                })
                .cursor_pointer()
                .tooltip(crate::ui::tooltip(label_for_color(key)))
                .when(selected, |chip| {
                    chip.child(icon("circle-check", 14., theme::text_bright()))
                })
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.preferences.accent_color = key.to_string();
                    view.settings_appearance_changed(cx);
                }));
            swatches.push(activate_with_key(chip, cx, move |view, _, cx| {
                view.preferences.accent_color = key.to_string();
                view.settings_appearance_changed(cx);
            }));
        }
        entries.push(Entry {
            section: SettingsSection::Appearance,
            title: "Accent Color",
            description: "Main color of the app",
            control: div()
                .flex()
                .flex_wrap()
                .justify_end()
                .gap(px(6.))
                .max_w(px(340.))
                .children(swatches)
                .into_any_element(),
        });

        // ── Sound ──────────────────────────────────────────────────────────
        let weak = cx.weak_entity();
        let on_volume_change = move |value: f32, _window: &mut gpui::Window, cx: &mut gpui::App| {
            let _ = weak.update(cx, |view, cx| view.set_sound_volume(value, cx));
        };
        entries.push(Entry {
            section: SettingsSection::Sound,
            title: "Volume",
            description: "Overall volume",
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
            description: "Collection of sounds used",
            control: div()
                .flex()
                .flex_wrap()
                .justify_end()
                .gap(px(4.))
                .max_w(px(340.))
                .children(collection_controls)
                .into_any_element(),
        });

        // ── Directories ────────────────────────────────────────────────────
        for (key, title, description) in [
            (
                files::DOCUMENT_DIR_KEY,
                "Files directory",
                "This is where your games in the Files page are stored",
            ),
            (
                files::DATABASES_DIR_KEY,
                "Databases directory",
                "This is where your databases are stored",
            ),
            (
                files::ENGINES_DIR_KEY,
                "Engines directory",
                "This is where your engine binaries and configuration are stored",
            ),
            (
                files::PUZZLES_DIR_KEY,
                "Puzzles directory",
                "This is where your puzzle databases are stored",
            ),
        ] {
            let path = files::directory_path(self.profile_dir.as_deref(), key);
            let display_path = path.display().to_string();
            let control = div()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(8.))
                .max_w(px(430.))
                .min_w_0()
                .child(
                    div()
                        .debug_selector(move || format!("settings-directory-{key}"))
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(theme::scaled_font(theme::FONT_XS)))
                        .text_color(theme::dimmed())
                        .child(display_path),
                )
                .child(activate_with_key(
                    button("Change…")
                        .debug_selector(move || format!("settings-change-directory-{key}"))
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.settings_pick_directory(key, cx);
                        })),
                    cx,
                    move |view, _, cx| view.settings_pick_directory(key, cx),
                ));
            entries.push(Entry {
                section: SettingsSection::Directories,
                title,
                description,
                control: control.into_any_element(),
            });
        }

        // ── Repertoire ─────────────────────────────────────────────────────
        let min_games = self.practice_settings.coverage_min_games;
        let preset_controls = [
            ("essential", "Essential", 200i64),
            ("standard", "Standard", 50),
            ("deep", "Deep", 20),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (id, label, value))| {
            let selected = min_games == value;
            let chip = option_chip(("repertoire-depth", index), t(label), selected)
                .debug_selector(move || format!("settings-repertoire-depth-{id}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.practice_set_coverage_min_games(value, cx);
                }));
            activate_with_key(chip, cx, move |view, _, cx| {
                view.practice_set_coverage_min_games(value, cx);
            })
        })
        .collect::<Vec<_>>();
        let depth_control = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_end()
            .gap(px(6.))
            .max_w(px(360.))
            .children(preset_controls)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .child(activate_with_key(
                        icon_button(
                            "settings-repertoire-min-games-minus",
                            "minus",
                            "Decrease minimum games",
                            false,
                            26.,
                        )
                        .debug_selector(|| "settings-repertoire-min-games-minus".into())
                        .on_click(cx.listener(|view, _, _, cx| {
                            let next = view.practice_settings.coverage_min_games - 5;
                            view.practice_set_coverage_min_games(next, cx);
                        })),
                        cx,
                        |view, _, cx| {
                            let next = view.practice_settings.coverage_min_games - 5;
                            view.practice_set_coverage_min_games(next, cx);
                        },
                    ))
                    .child(
                        div()
                            .debug_selector(|| "settings-repertoire-min-games".into())
                            .min_w(px(32.))
                            .text_center()
                            .text_size(px(theme::scaled_font(theme::FONT_SM)))
                            .child(min_games.to_string()),
                    )
                    .child(activate_with_key(
                        icon_button(
                            "settings-repertoire-min-games-plus",
                            "plus",
                            "Increase minimum games",
                            false,
                            26.,
                        )
                        .debug_selector(|| "settings-repertoire-min-games-plus".into())
                        .on_click(cx.listener(|view, _, _, cx| {
                            let next = view.practice_settings.coverage_min_games + 5;
                            view.practice_set_coverage_min_games(next, cx);
                        })),
                        cx,
                        |view, _, cx| {
                            let next = view.practice_settings.coverage_min_games + 5;
                            view.practice_set_coverage_min_games(next, cx);
                        },
                    )),
            );
        entries.push(Entry {
            section: SettingsSection::Repertoire,
            title: "Repertoire Depth",
            description: "Minimum number of games for a move to be considered relevant",
            control: depth_control.into_any_element(),
        });
        let current_difficulty = self.practice_settings.auto_difficulty.clone();
        let difficulty_controls = [
            ("none", "None"),
            ("1", "Again"),
            ("2", "Hard"),
            ("3", "Good"),
            ("4", "Easy"),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (value, label))| {
            let selected = current_difficulty == value;
            let chip = option_chip(("auto-difficulty", index), t(label), selected)
                .debug_selector(move || format!("settings-auto-difficulty-{value}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.practice_set_auto_difficulty(value, cx);
                }));
            activate_with_key(chip, cx, move |view, _, cx| {
                view.practice_set_auto_difficulty(value, cx);
            })
        })
        .collect::<Vec<_>>();
        entries.push(Entry {
            section: SettingsSection::Repertoire,
            title: "Auto-select Difficulty",
            description: "Automatically select a difficulty when you correctly guess a move",
            control: div()
                .flex()
                .flex_wrap()
                .justify_end()
                .gap(px(4.))
                .max_w(px(360.))
                .children(difficulty_controls)
                .into_any_element(),
        });

        // ── Privacy ────────────────────────────────────────────────────────
        add_switch(
            &mut entries,
            cx,
            SettingsSection::Privacy,
            "Anonymous Telemetry",
            brand::TELEMETRY_DESCRIPTION,
            "telemetry",
            self.preferences.telemetry_enabled,
            |view| view.preferences.telemetry_enabled = !view.preferences.telemetry_enabled,
        );
        entries.push(Entry {
            section: SettingsSection::Privacy,
            title: "Data export",
            description: "Save preferences, shortcuts, recent file paths and custom folders for future migration.",
            control: self.migration_export_control(cx).into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Privacy,
            title: "Import from En Croissant (Tauri)",
            description: "Bring preferences, tabs, engines and practice decks from the Tauri app",
            control: activate_with_key(
                button("Import…")
                    .debug_selector(|| "settings-open-import".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.settings_section = SettingsSection::Import;
                        cx.notify();
                    })),
                cx,
                |view, _, cx| {
                    view.settings_section = SettingsSection::Import;
                    cx.notify();
                },
            )
            .into_any_element(),
        });

        // ── Engine (GPUI preview specific) ─────────────────────────────────
        entries.push(Entry {
            section: SettingsSection::Engine,
            title: "Engines",
            description: "Manage saved local UCI engines and options",
            control: activate_with_key(
                button("Open Engines")
                    .debug_selector(|| "settings-open-engines".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.navigate_sidebar(crate::Page::Engines, cx);
                    })),
                cx,
                |view, _, cx| view.navigate_sidebar(crate::Page::Engines, cx),
            )
            .into_any_element(),
        });
        let doc_lines = self.documents[self.game].read(cx).lines;
        let mut lines_controls = Vec::new();
        for (label, n) in [("1", 1usize), ("2", 2), ("3", 3), ("4", 4), ("5", 5)] {
            let control = segment(("pv-lines", n), label, doc_lines as usize == n)
                .debug_selector(move || format!("settings-pv-lines-{n}"))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.documents[view.game].update(cx, |doc, _| doc.lines = n as u16);
                    view.preferences.lines = n as u16;
                    view.analyse(cx);
                    view.persist(cx);
                }));
            lines_controls.push(activate_with_key(control, cx, move |view, _, cx| {
                view.documents[view.game].update(cx, |doc, _| doc.lines = n as u16);
                view.preferences.lines = n as u16;
                view.analyse(cx);
                view.persist(cx);
            }));
        }
        entries.push(Entry {
            section: SettingsSection::Engine,
            title: "Default PV lines",
            description: "Principal variations requested per search",
            control: segment_group(lines_controls).into_any_element(),
        });

        // ── Data ───────────────────────────────────────────────────────────
        entries.push(Entry {
            section: SettingsSection::Data,
            title: "Open logs",
            description: "Open the app log file",
            control: activate_with_key(
                button("Open logs")
                    .debug_selector(|| "settings-open-logs".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.focus.focus(window, cx);
                        view.open_logs(cx);
                    })),
                cx,
                |view, _, cx| view.open_logs(cx),
            )
            .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Data,
            title: brand::MENU_ABOUT_LABEL,
            description: "Version and operating system information",
            control: activate_with_key(
                button("About")
                    .debug_selector(|| "settings-about".into())
                    .on_click(cx.listener(|view, _, window, cx| {
                        view.open_about(window, cx);
                    })),
                cx,
                |view, window, cx| view.open_about(window, cx),
            )
            .into_any_element(),
        });
        let network_enabled = self.preferences.network_enabled;
        entries.push(Entry {
            section: SettingsSection::Data,
            title: "Network access",
            description: "Allow online requests to Lichess and other services",
            control: activate_with_key(
                switch("network-access", "Network access", network_enabled)
                    .debug_selector(|| "settings-switch-network-access".into())
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.preferences.network_enabled = !view.preferences.network_enabled;
                        let enabled = view.preferences.network_enabled;
                        view.set_database_network_enabled(enabled, cx);
                        view.persist(cx);
                    })),
                cx,
                |view, _, cx| {
                    view.preferences.network_enabled = !view.preferences.network_enabled;
                    let enabled = view.preferences.network_enabled;
                    view.set_database_network_enabled(enabled, cx);
                    view.persist(cx);
                },
            )
            .into_any_element(),
        });
        entries.push(Entry {
            section: SettingsSection::Data,
            title: "Clear saved data",
            description: "Remove saved preferences, tabs and engine settings",
            control: activate_with_key(
                crate::ui::danger_button(
                    "settings-clear-data",
                    "Clear saved data",
                    "Clear saved data",
                )
                .debug_selector(|| "settings-clear-data".into())
                .on_click(cx.listener(|view, _, window, cx| {
                    view.request_clear_data_with_focus(window, cx);
                })),
                cx,
                |view, window, cx| view.request_clear_data_with_focus(window, cx),
            )
            .into_any_element(),
        });

        entries
    }

    fn section_list(&self, cx: &mut Context<Self>) -> Div {
        let mut list = div()
            .flex()
            .flex_col()
            .min_w(px(theme::scaled_font(160.)))
            .max_w(px(theme::scaled_font(260.)))
            .h_full()
            .flex_none()
            .border_r_1()
            .border_color(theme::border())
            .pt(px(8.));
        for &section in SECTION_ORDER {
            let (label, icon_name, _) = section_info(section);
            let active = self.settings_section == section;
            let display_label = if section == SettingsSection::Import {
                "Import"
            } else {
                label
            };
            let debug = section_debug(section);
            let item = div()
                .id(debug)
                .debug_selector(move || debug.into())
                .role(gpui::Role::Tab)
                .aria_label(t(label))
                .aria_selected(active)
                .tab_index(0)
                .focus(|s| s.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .gap(px(8.))
                .min_h(px(36.))
                .py(px(4.))
                .px(px(10.))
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
                .text_size(px(theme::scaled_font(theme::FONT_SM)))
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
                .child(div().whitespace_nowrap().child(t(display_label)))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.settings_section = section;
                    cx.notify();
                }));
            let item = activate_with_key(item, cx, move |view, _, cx| {
                view.settings_section = section;
                cx.notify();
            });
            list = list.child(item);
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
                    || entry
                        .title
                        .split_whitespace()
                        .any(|word| word.to_lowercase().starts_with(&query))
            };
            let keybinds_match = "keybinds".contains(&query)
                || "keyboard shortcuts".contains(&query)
                || t("Customize keyboard shortcuts")
                    .to_lowercase()
                    .contains(&query);
            let import_match = "import".contains(&query)
                || "migration".contains(&query)
                || brand::SHORT_NAME
                    .to_ascii_lowercase()
                    .replace(' ', "")
                    .contains(&query)
                || "tauri".contains(&query)
                || t("Import from En Croissant (Tauri)")
                    .to_lowercase()
                    .contains(&query)
                || t("Bring preferences, tabs, engines and practice decks from the Tauri app")
                    .to_lowercase()
                    .contains(&query);
            let mut remaining = entries;
            let mut matched_any = false;
            for &section in SECTION_ORDER {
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
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
                                .font_weight(theme::WEIGHT_SEMIBOLD)
                                .text_color(theme::dimmed())
                                .child(t(label)),
                        ),
                );
                for entry in matching.drain(..) {
                    results.push(render_entry(entry));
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
                                .text_size(px(theme::scaled_font(theme::FONT_SM)))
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
                    .text_size(px(theme::scaled_font(theme::FONT_SM)))
                    .text_color(theme::danger())
                    .child(format!("{}: {error}", t("Settings are not saved"))),
            );
        }
        let (title, _, description) = section_info(self.settings_section);
        let section_rows = entries
            .into_iter()
            .filter(|entry| entry.section == self.settings_section)
            .map(render_entry);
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
            let control = segment(theme.key(), label, theme == self.theme)
                .debug_selector(move || format!("settings-theme-{}", swatch.key()))
                .on_click(cx.listener(move |view, _, _, cx| {
                    view.theme = theme;
                    view.preferences.theme = theme.key().to_string();
                    view.persist(cx);
                }));
            activate_with_key(control, cx, move |view, _, cx| {
                view.theme = theme;
                view.preferences.theme = theme.key().to_string();
                view.persist(cx);
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{TestAppContext, VisualTestContext};

    fn open_settings(
        cx: &mut TestAppContext,
    ) -> (
        gpui::Entity<Workspace>,
        &mut VisualTestContext,
        tempfile::TempDir,
        tempfile::TempDir,
    ) {
        let profile = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        files::set_document_dir(profile.path(), docs.path()).unwrap();
        cx.update(crate::bind_keys);
        let profile_dir = profile.path().to_path_buf();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.page = crate::Page::Settings;
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        cx.simulate_resize(gpui::size(px(1280.), px(2800.)));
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

    fn click_section(cx: &mut VisualTestContext, section: SettingsSection) {
        click(cx, section_debug(section));
    }

    #[gpui::test]
    fn react_sections_and_controls_are_present_and_persisted(cx: &mut TestAppContext) {
        let (workspace, cx, profile, _docs) = open_settings(cx);
        for section in [
            SettingsSection::Board,
            SettingsSection::Inputs,
            SettingsSection::Anarchy,
            SettingsSection::Appearance,
            SettingsSection::Sound,
            SettingsSection::Keybinds,
            SettingsSection::Directories,
            SettingsSection::Repertoire,
            SettingsSection::Privacy,
        ] {
            assert!(
                cx.debug_bounds(section_debug(section)).is_some(),
                "missing section {}",
                section_debug(section)
            );
        }

        // Board section: all React rows in order with working controls.
        for id in [
            "settings-switch-show-dests",
            "settings-switch-move-highlight",
            "settings-switch-show-arrows",
            "settings-switch-show-variation-arrows",
            "settings-notation-symbols",
            "settings-move-method-both",
            "settings-piece-animation-normal",
            "settings-switch-snap-arrows",
            "settings-switch-consecutive-arrows",
            "settings-switch-erase-drawables",
            "settings-switch-auto-promote",
            "settings-coordinates-no",
            "settings-switch-auto-save",
            "settings-switch-preview-board",
            "settings-switch-flip-board",
            "settings-switch-scroll-moves",
            "settings-material-display-diff",
            "settings-default-panel-tab-info",
            "settings-theme-gray",
        ] {
            assert!(cx.debug_bounds(id).is_some(), "missing board control {id}");
        }
        click(cx, "settings-coordinates-edge");
        click(cx, "settings-move-method-drag");
        click(cx, "settings-piece-animation-fast");
        click(cx, "settings-material-display-all");
        click(cx, "settings-default-panel-tab-analysis");
        click(cx, "settings-notation-letters");
        click(cx, "settings-switch-auto-promote");
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.show_coordinates, "edge");
            assert_eq!(view.preferences.move_method, "drag");
            assert_eq!(view.preferences.piece_animation, "fast");
            assert_eq!(view.preferences.material_display, "all");
            assert_eq!(view.preferences.default_panel_tab, "analysis");
            assert_eq!(view.preferences.notation, "letters");
            assert!(!view.preferences.auto_promote);
        });

        // Inputs + Anarchy.
        click_section(cx, SettingsSection::Inputs);
        assert!(cx.debug_bounds("settings-switch-text-input").is_some());
        assert!(cx.debug_bounds("settings-switch-spell-check").is_some());
        click(cx, "settings-switch-text-input");
        click(cx, "settings-switch-spell-check");
        click_section(cx, SettingsSection::Anarchy);
        click(cx, "settings-switch-forced-en-passant");
        workspace.read_with(cx, |view, _| {
            assert!(view.preferences.move_input);
            assert!(view.preferences.spell_check);
            assert!(view.preferences.forced_en_passant);
        });

        // Appearance: live theme, accent, font size and language.
        click_section(cx, SettingsSection::Appearance);
        for id in [
            "settings-app-theme-light",
            "settings-language-de",
            "settings-font-size-150",
            "settings-piece-cburnett",
            "settings-board-image-gray",
            "settings-3d-true",
            "settings-accent-violet",
            "settings-piece-preview-staunty",
            "settings-piece-fantasy",
        ] {
            assert!(
                cx.debug_bounds(id).is_some(),
                "missing appearance control {id}"
            );
        }
        click(cx, "settings-app-theme-light");
        assert!(!theme::is_dark());
        assert_eq!(theme::background(), gpui::rgb(0xFFFFFF));
        click(cx, "settings-accent-violet");
        assert_eq!(theme::accent(), Accent::Violet);
        assert_eq!(theme::primary(), gpui::rgb(Accent::Violet.shade(6)));
        click(cx, "settings-font-size-150");
        assert_eq!(theme::scaled_font(14.), 21.);
        click(cx, "settings-font-size-plus");
        assert_eq!(theme::scaled_font(10.), 16.);
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.app_theme, "light");
            assert_eq!(view.preferences.accent_color, "violet");
            assert_eq!(view.preferences.font_size, 160);
        });
        click(cx, "settings-piece-cburnett");
        click(cx, "settings-language-de");
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.piece_set, "cburnett");
            assert_eq!(view.preferences.locale, "de");
        });
        // Restore defaults for other tests' visual state.
        click(cx, "settings-app-theme-dark");
        click(cx, "settings-accent-blue");
        click(cx, "settings-font-size-100");
        click(cx, "settings-language-en");
        assert!(theme::is_dark());
        assert_eq!(theme::scaled_font(14.), 14.);

        // Directories rows use migration's directories.json keys.
        click_section(cx, SettingsSection::Directories);
        for id in [
            "settings-change-directory-document-dir",
            "settings-change-directory-databases-dir",
            "settings-change-directory-engines-dir",
            "settings-change-directory-puzzles-dir",
        ] {
            assert!(
                cx.debug_bounds(id).is_some(),
                "missing directory picker {id}"
            );
        }

        // Repertoire depth + auto difficulty persist to practice/settings.json.
        click_section(cx, SettingsSection::Repertoire);
        click(cx, "settings-repertoire-depth-deep");
        click(cx, "settings-auto-difficulty-3");
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.practice_settings.coverage_min_games, 20);
            assert_eq!(view.practice_settings.auto_difficulty, "3");
        });
        let stored = crate::migration::read_practice_settings(profile.path()).unwrap();
        assert_eq!(stored.coverage_min_games, 20);
        assert_eq!(stored.auto_difficulty, "3");
        click(cx, "settings-repertoire-min-games-plus");
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.practice_settings.coverage_min_games, 25);
        });

        // Privacy and import navigation.
        click_section(cx, SettingsSection::Privacy);
        click(cx, "settings-switch-telemetry");
        workspace.read_with(cx, |view, _| {
            assert!(!view.preferences.telemetry_enabled);
        });
        assert!(cx.debug_bounds("migration-export-button").is_some());
        assert!(cx.debug_bounds("migration-export-snapshot").is_some());
        click(cx, "migration-export-snapshot");
        workspace.read_with(cx, |view, _| {
            assert!(view.migration.export_include_snapshot);
        });
        click(cx, "settings-open-import");
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.settings_section, SettingsSection::Import);
        });
        assert!(cx.debug_bounds("migration-panel").is_some());
    }

    #[gpui::test]
    fn settings_keyboard_tab_order_reaches_sections_and_first_control(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, _docs) = open_settings(cx);
        // Start in the settings search field.
        let search = cx.debug_bounds("settings-search").unwrap().center();
        cx.simulate_click(search, Default::default());
        cx.run_until_parked();
        let search_handle = workspace.read_with(cx, |view, app| {
            gpui::Focusable::focus_handle(view.settings_search.read(app), app)
        });
        let first_focus = cx.update(|window, app| window.focused(app));
        assert_eq!(first_focus, Some(search_handle), "search field focused");

        // Tab order moves search -> section rail in order; the fourth tab is
        // Appearance and Enter activates it.
        for _ in 0..4 {
            cx.simulate_keystrokes("tab");
            cx.run_until_parked();
        }
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.settings_section, SettingsSection::Appearance);
        });

        // Remaining rail sections, then the first content control (Theme
        // Auto). Enter activates it and updates the preference.
        for _ in 0..8 {
            cx.simulate_keystrokes("tab");
            cx.run_until_parked();
        }
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.app_theme, "auto");
        });

        // Tab order in the content continues through the Theme group into
        // Language without skipping choices.
        cx.simulate_keystrokes("tab");
        cx.run_until_parked();
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.preferences.app_theme, "light");
        });
    }

    #[gpui::test]
    fn settings_search_finds_new_rows(cx: &mut TestAppContext) {
        let (workspace, cx, _profile, _docs) = open_settings(cx);
        workspace.update(cx, |view, cx| {
            view.settings_search
                .update(cx, |field, cx| field.set_text("coordinates".into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("settings-coordinates-edge").is_some());
        workspace.update(cx, |view, cx| {
            view.settings_search
                .update(cx, |field, cx| field.set_text("accent".into(), cx));
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("settings-accent-violet").is_some());
    }
    #[gpui::test]
    fn custom_directories_apply_live_and_keep_external_databases_read_only(
        cx: &mut TestAppContext,
    ) {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("profile");
        let docs = root.path().join("docs");
        let custom_db = root.path().join("custom-db");
        let external = root.path().join("external");
        for dir in [&profile, &docs, &custom_db, &external] {
            std::fs::create_dir_all(dir).unwrap();
        }
        files::set_directory(&profile, files::DOCUMENT_DIR_KEY, &docs).unwrap();
        files::set_directory(&profile, files::DATABASES_DIR_KEY, &custom_db).unwrap();
        let custom_file = custom_db.join("managed.duckdb");
        let external_file = external.join("external.duckdb");
        std::fs::write(&custom_file, b"not a db").unwrap();
        std::fs::write(&external_file, b"not a db").unwrap();
        std::fs::write(
            profile.join("databases.json"),
            serde_json::to_string(&serde_json::json!({
                "opened": [external_file],
                "reference": null
            }))
            .unwrap(),
        )
        .unwrap();
        cx.update(crate::bind_keys);
        let profile_dir = profile.clone();
        let (workspace, cx) = cx.add_window_view(move |window, cx| {
            let mut view = Workspace::new_with_profile_dir(cx, profile_dir.clone());
            view.page = crate::Page::Settings;
            view.focus.focus(window, cx);
            view
        });
        // Wait for the async database info task to populate entries.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            cx.executor()
                .advance_clock(std::time::Duration::from_millis(25));
            cx.run_until_parked();
            let ready = workspace.read_with(cx, |view, _| {
                view.databases
                    .entries
                    .iter()
                    .any(|entry| entry.path == custom_file)
                    && view
                        .databases
                        .entries
                        .iter()
                        .any(|entry| entry.path == external_file)
            });
            if ready || std::time::Instant::now() > deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        workspace.read_with(cx, |view, _| {
            let managed = view
                .databases
                .entries
                .iter()
                .find(|entry| entry.path == custom_file)
                .expect("custom database listed");
            assert!(managed.managed, "configured databases-dir is managed");
            let external = view
                .databases
                .entries
                .iter()
                .find(|entry| entry.path == external_file)
                .expect("external opened database listed");
            assert!(!external.managed, "external database stays read-only");
        });

        // Live directory change: puzzles and engines reload from directories.json.
        let new_puzzles = root.path().join("new-puzzles");
        let new_engines = root.path().join("new-engines");
        let new_docs = root.path().join("new-docs");
        workspace.update(cx, |view, cx| {
            view.settings_set_directory(files::PUZZLES_DIR_KEY, new_puzzles.clone(), cx)
                .unwrap();
            view.settings_set_directory(files::ENGINES_DIR_KEY, new_engines.clone(), cx)
                .unwrap();
            view.settings_set_directory(files::DOCUMENT_DIR_KEY, new_docs.clone(), cx)
                .unwrap();
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.puzzles_dir(), Some(new_puzzles.clone()));
            assert_eq!(view.engine_dir(), Some(new_engines.clone()));
            assert_eq!(files::document_dir(Some(&profile)), new_docs);
        });
    }
}

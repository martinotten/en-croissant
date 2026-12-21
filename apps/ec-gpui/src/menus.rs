//! Application menu model: native macOS menus via `cx.set_menus` and the
//! in-app menu bar fallback for Linux/Windows.

use crate::brand;
use crate::i18n::text as t;
use crate::theme;
use crate::ui::{activate_with_key, icon};
use crate::{Workspace, shortcuts};
use gpui::{
    AnyElement, App, Context, Div, KeyBinding, KeyBindingContextPredicate, KeyDownEvent, Menu,
    MenuItem, OperatingSystem, Stateful, Window, div, prelude::*, px, relative,
};
use std::rc::Rc;

pub(crate) const MENU_BAR_HEIGHT: f32 = 28.;
const MENU_TRIGGER_WIDTH: f32 = 56.;

/// The in-app menu bar replaces native menus only off macOS; GPUI 0.3 renders
/// `cx.set_menus` natively on macOS only.
pub(crate) fn shows_in_app_menu() -> bool {
    cfg!(not(target_os = "macos"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum MenuCommand {
    NewTab,
    OpenFile,
    Exit,
    ToggleSidebar,
    ToggleTabBar,
    Reload,
    ToggleFullscreen,
    Documentation,
    ClearSavedData,
    OpenLogs,
    ImportFromTauri,
    CheckForUpdates,
    About,
    Settings,
    Hide,
    Quit,
    Undo,
    Redo,
    Copy,
    Cut,
    Paste,
    SelectAll,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OsKind {
    Undo,
    Redo,
    Copy,
    Cut,
    Paste,
    SelectAll,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MenuEntry {
    Separator,
    Item {
        label: &'static str,
        command: MenuCommand,
        shortcut_id: Option<&'static str>,
        shortcut: Option<&'static str>,
        os_kind: Option<OsKind>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MenuGroupDef {
    pub(crate) label: &'static str,
    pub(crate) items: Vec<MenuEntry>,
}

impl MenuEntry {
    fn item(label: &'static str, command: MenuCommand) -> Self {
        Self::Item {
            label,
            command,
            shortcut_id: None,
            shortcut: None,
            os_kind: None,
        }
    }

    fn shortcut(mut self, id: &'static str) -> Self {
        if let Self::Item { shortcut_id, .. } = &mut self {
            *shortcut_id = Some(id);
        }
        self
    }

    fn fixed_shortcut(mut self, label: &'static str) -> Self {
        if let Self::Item { shortcut, .. } = &mut self {
            *shortcut = Some(label);
        }
        self
    }

    fn os_kind(mut self, kind: OsKind) -> Self {
        if let Self::Item { os_kind, .. } = &mut self {
            *os_kind = Some(kind);
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn label(&self) -> Option<&'static str> {
        match self {
            Self::Separator => None,
            Self::Item { label, .. } => Some(*label),
        }
    }

    pub(crate) fn command(&self) -> Option<MenuCommand> {
        match self {
            Self::Separator => None,
            Self::Item { command, .. } => Some(*command),
        }
    }
}

impl MenuCommand {
    pub(crate) fn action(&self) -> Box<dyn gpui::Action> {
        match self {
            Self::NewTab => Box::new(crate::New),
            Self::OpenFile => Box::new(crate::Open),
            Self::Exit | Self::Quit => Box::new(crate::Quit),
            Self::ToggleSidebar => Box::new(crate::ToggleSidebar),
            Self::ToggleTabBar => Box::new(crate::ToggleTabBar),
            Self::Reload => Box::new(crate::Reload),
            Self::ToggleFullscreen => Box::new(crate::ToggleFullscreen),
            Self::Documentation => Box::new(crate::OpenDocumentation),
            Self::ClearSavedData => Box::new(crate::ClearSavedData),
            Self::OpenLogs => Box::new(crate::OpenLogs),
            Self::ImportFromTauri => Box::new(crate::ImportFromTauri),
            Self::CheckForUpdates => Box::new(crate::CheckForUpdates),
            Self::About => Box::new(crate::ShowAbout),
            Self::Settings => Box::new(crate::Settings),
            Self::Hide => Box::new(crate::HideWindow),
            Self::Undo => Box::new(crate::Undo),
            Self::Redo => Box::new(crate::Redo),
            Self::Copy | Self::Cut | Self::Paste | Self::SelectAll => Box::new(gpui::NoAction),
        }
    }
}

fn map_os_kind(kind: OsKind) -> gpui::OsAction {
    match kind {
        OsKind::Undo => gpui::OsAction::Undo,
        OsKind::Redo => gpui::OsAction::Redo,
        OsKind::Copy => gpui::OsAction::Copy,
        OsKind::Cut => gpui::OsAction::Cut,
        OsKind::Paste => gpui::OsAction::Paste,
        OsKind::SelectAll => gpui::OsAction::SelectAll,
    }
}

/// Mirrors `src/components/root/menuGroups.ts` for the platform.
pub(crate) fn menu_groups(
    _prefs: &crate::preferences::Preferences,
    os: OperatingSystem,
) -> Vec<MenuGroupDef> {
    let mac = os == OperatingSystem::Mac;
    if mac {
        vec![
            MenuGroupDef {
                label: "Application Menu",
                items: vec![
                    MenuEntry::item(brand::MENU_ABOUT_LABEL, MenuCommand::About),
                    MenuEntry::item("Check for updates", MenuCommand::CheckForUpdates),
                    MenuEntry::Separator,
                    MenuEntry::item("Settings...", MenuCommand::Settings),
                    MenuEntry::item(brand::MENU_HIDE_LABEL, MenuCommand::Hide),
                    MenuEntry::Separator,
                    MenuEntry::item(brand::MENU_QUIT_LABEL, MenuCommand::Quit),
                ],
            },
            MenuGroupDef {
                label: "File",
                items: vec![
                    MenuEntry::item("New Tab", MenuCommand::NewTab).shortcut("new"),
                    MenuEntry::item("Open File", MenuCommand::OpenFile).shortcut("open"),
                ],
            },
            MenuGroupDef {
                label: "Edit",
                items: vec![
                    MenuEntry::item("Undo", MenuCommand::Undo).os_kind(OsKind::Undo),
                    MenuEntry::item("Redo", MenuCommand::Redo).os_kind(OsKind::Redo),
                    MenuEntry::Separator,
                    MenuEntry::item("Copy", MenuCommand::Copy).os_kind(OsKind::Copy),
                    MenuEntry::item("Cut", MenuCommand::Cut).os_kind(OsKind::Cut),
                    MenuEntry::item("Paste", MenuCommand::Paste).os_kind(OsKind::Paste),
                    MenuEntry::Separator,
                    MenuEntry::item("Select All", MenuCommand::SelectAll)
                        .os_kind(OsKind::SelectAll),
                ],
            },
            view_group(),
            help_group(mac),
        ]
    } else {
        vec![
            MenuGroupDef {
                label: "File",
                items: vec![
                    MenuEntry::item("New Tab", MenuCommand::NewTab).shortcut("new"),
                    MenuEntry::item("Open File", MenuCommand::OpenFile).shortcut("open"),
                    MenuEntry::item("Exit", MenuCommand::Exit),
                ],
            },
            view_group(),
            help_group(mac),
        ]
    }
}

fn view_group() -> MenuGroupDef {
    MenuGroupDef {
        label: "View",
        items: vec![
            MenuEntry::item("Toggle Sidebar", MenuCommand::ToggleSidebar)
                .shortcut("toggle-sidebar"),
            MenuEntry::item("Toggle Tab Bar", MenuCommand::ToggleTabBar).shortcut("toggle-tab-bar"),
            MenuEntry::item("Reload", MenuCommand::Reload).fixed_shortcut("Ctrl+R"),
            MenuEntry::item("Toggle Fullscreen", MenuCommand::ToggleFullscreen)
                .fixed_shortcut("F11"),
        ],
    }
}

fn help_group(mac: bool) -> MenuGroupDef {
    let mut items = vec![
        MenuEntry::item(brand::MENU_IMPORT_LABEL, MenuCommand::ImportFromTauri),
        MenuEntry::item("Documentation", MenuCommand::Documentation),
        MenuEntry::item("Clear saved data", MenuCommand::ClearSavedData),
        MenuEntry::item("Open Logs", MenuCommand::OpenLogs),
    ];
    if !mac {
        items.push(MenuEntry::Separator);
        items.push(MenuEntry::item(
            "Check for updates",
            MenuCommand::CheckForUpdates,
        ));
        items.push(MenuEntry::item("About", MenuCommand::About));
    }
    MenuGroupDef {
        label: "Help",
        items,
    }
}

fn menu_shortcut_label(
    entry: &MenuEntry,
    prefs: &crate::preferences::Preferences,
    os: OperatingSystem,
) -> Option<String> {
    let MenuEntry::Item {
        shortcut_id,
        shortcut,
        command,
        ..
    } = entry
    else {
        return None;
    };
    if let Some(id) = shortcut_id {
        return shortcuts::display_binding(prefs, os, id);
    }
    if let Some(label) = shortcut {
        if *command == MenuCommand::ToggleFullscreen && os == OperatingSystem::Mac {
            return Some("Ctrl+Cmd+F".into());
        }
        return Some((*label).to_owned());
    }
    None
}

/// Builds the native GPUI menus (rendered by macOS, stored by other platforms).
pub(crate) fn native_menus(
    prefs: &crate::preferences::Preferences,
    os: OperatingSystem,
) -> Vec<Menu> {
    menu_groups(prefs, os)
        .into_iter()
        .map(|group| {
            let items = group
                .items
                .into_iter()
                .map(|entry| match entry {
                    MenuEntry::Separator => MenuItem::separator(),
                    MenuEntry::Item {
                        label,
                        command,
                        os_kind,
                        ..
                    } => {
                        let title: gpui::SharedString = t(label).into();
                        let action = command.action();
                        MenuItem::Action {
                            name: title,
                            action,
                            os_action: os_kind.map(map_os_kind),
                            checked: false,
                            disabled: false,
                        }
                    }
                })
                .collect::<Vec<_>>();
            Menu::new(t(group.label)).items(items)
        })
        .collect()
}

pub(crate) fn first_selectable(group: &MenuGroupDef) -> usize {
    group
        .items
        .iter()
        .position(|entry| matches!(entry, MenuEntry::Item { .. }))
        .unwrap_or(0)
}

pub(crate) fn next_selectable(group: &MenuGroupDef, current: usize, delta: i32) -> usize {
    let selectable: Vec<usize> = group
        .items
        .iter()
        .enumerate()
        .filter(|(_, entry)| matches!(entry, MenuEntry::Item { .. }))
        .map(|(index, _)| index)
        .collect();
    if selectable.is_empty() {
        return 0;
    }
    let Some(position) = selectable.iter().position(|&index| index == current) else {
        return selectable[0];
    };
    let len = selectable.len() as i32;
    let next = (position as i32 + delta).rem_euclid(len) as usize;
    selectable[next]
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(crate) struct MenuState {
    pub(crate) focused: bool,
    pub(crate) open: Option<usize>,
    pub(crate) group: usize,
    pub(crate) item: usize,
}

impl MenuState {
    pub(crate) fn is_active(&self) -> bool {
        self.focused || self.open.is_some()
    }
}

/// Registers the menu-only shortcuts (Reload, Fullscreen) globally and
/// suppresses them inside text inputs.
pub(crate) fn init(cx: &mut App) {
    let context = KeyBindingContextPredicate::parse(crate::shortcuts::KEY_CONTEXT)
        .ok()
        .map(Rc::new);
    let text_input = KeyBindingContextPredicate::parse("TextInput")
        .ok()
        .map(Rc::new);
    let comment = KeyBindingContextPredicate::parse("Comment")
        .ok()
        .map(Rc::new);
    let mut bindings = Vec::new();
    let fullscreen = if cfg!(target_os = "macos") {
        "ctrl-cmd-f"
    } else {
        "f11"
    };
    for (key, action) in [
        ("ctrl-r", Box::new(crate::Reload) as Box<dyn gpui::Action>),
        (
            fullscreen,
            Box::new(crate::ToggleFullscreen) as Box<dyn gpui::Action>,
        ),
    ] {
        let Ok(binding) = KeyBinding::load(key, action, context.clone(), false, None, cx) else {
            continue;
        };
        bindings.push(binding);
        for scope in [&text_input, &comment] {
            if let Ok(no_action) = KeyBinding::load(
                key,
                Box::new(gpui::NoAction),
                scope.clone(),
                false,
                None,
                cx,
            ) {
                bindings.push(no_action);
            }
        }
    }
    cx.bind_keys(bindings);
}

impl Workspace {
    pub(crate) fn open_menu_group(
        &mut self,
        group: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !shows_in_app_menu() {
            return;
        }
        let groups = menu_groups(&self.preferences, cx.platform_info().os);
        if group >= groups.len() {
            return;
        }
        if self.menu.open == Some(group) && self.menu.focused {
            self.close_menu(window, cx);
            return;
        }
        self.sync_info(cx);
        self.focus.focus(window, cx);
        self.menu.focused = true;
        self.menu.group = group;
        self.menu.open = Some(group);
        self.menu.item = first_selectable(&groups[group]);
        cx.notify();
    }

    pub(crate) fn close_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.menu.focused = false;
        self.menu.open = None;
        self.menu.item = 0;
        self.focus.focus(window, cx);
        cx.notify();
    }

    pub(crate) fn menu_activate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(group_index) = self.menu.open else {
            return;
        };
        let groups = menu_groups(&self.preferences, cx.platform_info().os);
        let Some(group) = groups.get(group_index) else {
            self.close_menu(window, cx);
            return;
        };
        let Some(entry) = group.items.get(self.menu.item) else {
            return;
        };
        let Some(command) = entry.command() else {
            return;
        };
        self.close_menu(window, cx);
        let action = command.action();
        window.dispatch_action(action, cx);
    }

    pub(crate) fn menu_keydown(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let stroke = &event.keystroke;
        let key = stroke.key.as_str();
        let mods = stroke.modifiers;
        if shows_in_app_menu() && key == "alt" && mods.number_of_modifiers() == 0 {
            if self.confirm.is_some()
                || self.about_open
                || self.file_dialog.is_some()
                || self.report_dialog.is_some()
                || self.vision_model.dialog.is_some()
                || self.home_rep_open
                || self.info.fide.is_some()
            {
                return false;
            }
            if self.menu.is_active() {
                self.close_menu(window, cx);
            } else {
                self.sync_info(cx);
                self.focus.focus(window, cx);
                self.menu.focused = true;
                self.menu.open = None;
                self.menu.group = 0;
                self.menu.item = 0;
                cx.notify();
            }
            return true;
        }
        if !self.menu.is_active() {
            return false;
        }
        let groups = menu_groups(&self.preferences, cx.platform_info().os);
        if groups.is_empty() {
            self.close_menu(window, cx);
            return true;
        }
        let count = groups.len() as i32;
        match key {
            "left" | "right" => {
                let delta = if key == "right" { 1 } else { -1 };
                let next = ((self.menu.group as i32 + delta).rem_euclid(count)) as usize;
                self.menu.group = next;
                if self.menu.open.is_some() {
                    self.menu.open = Some(next);
                    self.menu.item = first_selectable(&groups[next]);
                }
                cx.notify();
                true
            }
            "down" => {
                if self.menu.open.is_none() {
                    self.menu.open = Some(self.menu.group.min(groups.len() - 1));
                    self.menu.item =
                        first_selectable(&groups[self.menu.group.min(groups.len() - 1)]);
                } else {
                    let group = self.menu.group.min(groups.len() - 1);
                    self.menu.item = next_selectable(&groups[group], self.menu.item, 1);
                }
                cx.notify();
                true
            }
            "up" => {
                if self.menu.open.is_none() {
                    let group = self.menu.group.min(groups.len() - 1);
                    self.menu.open = Some(group);
                    self.menu.item = first_selectable(&groups[group]);
                } else {
                    let group = self.menu.group.min(groups.len() - 1);
                    self.menu.item = next_selectable(&groups[group], self.menu.item, -1);
                }
                cx.notify();
                true
            }
            "enter" | "space" => {
                if self.menu.open.is_none() {
                    let group = self.menu.group.min(groups.len() - 1);
                    self.menu.open = Some(group);
                    self.menu.item = first_selectable(&groups[group]);
                    cx.notify();
                } else {
                    self.menu_activate(window, cx);
                }
                true
            }
            "escape" => {
                self.close_menu(window, cx);
                true
            }
            _ => false,
        }
    }

    /// Compact in-app menu bar shown above the tab bar off macOS.
    pub(crate) fn menu_bar(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        if !shows_in_app_menu() {
            return div().id("menu-bar-hidden");
        }
        let os = cx.platform_info().os;
        let groups = menu_groups(&self.preferences, os);
        let mut bar = div()
            .id("menu-bar")
            .debug_selector(|| "menu-bar".into())
            .role(gpui::Role::MenuBar)
            .aria_label(t("Application menu"))
            .flex()
            .items_center()
            .h(px(MENU_BAR_HEIGHT))
            .flex_none()
            .min_w_0()
            .px(px(4.))
            .bg(theme::background())
            .border_b_1()
            .border_color(theme::border());
        for (index, group) in groups.into_iter().enumerate() {
            let label = t(group.label);
            let open = self.menu.open == Some(index);
            let focused = self.menu.focused && self.menu.group == index;
            let trigger = div()
                .id(("menu-trigger", index))
                .debug_selector(move || format!("menu-trigger-{index}"))
                .role(gpui::Role::Menu)
                .aria_label(label)
                .aria_expanded(open)
                .tab_index(0)
                .focus(|style| style.border_1().border_color(theme::focus_ring()))
                .flex()
                .items_center()
                .justify_center()
                .flex_none()
                .w(px(theme::scaled_font(MENU_TRIGGER_WIDTH)))
                .h(px(MENU_BAR_HEIGHT - 4.))
                .rounded(px(theme::RADIUS_XS))
                .cursor_pointer()
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .text_color(if open || focused {
                    theme::text_bright()
                } else {
                    theme::text()
                })
                .when(open, |d| d.bg(theme::primary_light()))
                .when(!open, |d| d.hover(|s| s.bg(theme::surface_hover())))
                .child(label)
                .on_click(cx.listener(move |view, _, window, cx| {
                    view.open_menu_group(index, window, cx);
                }));
            let trigger = activate_with_key(trigger, cx, move |view, window, cx| {
                view.open_menu_group(index, window, cx);
            });
            bar = bar.child(trigger);
        }
        bar.child(div().flex_1()).child(
            div()
                .flex()
                .items_center()
                .gap(px(4.))
                .px(px(6.))
                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                .font_weight(theme::WEIGHT_SEMIBOLD)
                .text_color(theme::dimmed())
                .child(icon("chess", 14., theme::dimmed()))
                .child(brand::SHORT_NAME),
        )
    }

    /// Dropdown layer for the open in-app menu. Rendered at the root so the
    /// popup paints above the tab bar and page content.
    pub(crate) fn menu_overlay(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !shows_in_app_menu() {
            return None;
        }
        let group_index = self.menu.open?;
        let os = cx.platform_info().os;
        let groups = menu_groups(&self.preferences, os);
        let group = groups.get(group_index)?;
        let sidebar = if self.preferences.show_sidebar {
            crate::SIDEBAR_WIDTH
        } else {
            0.
        };
        let mut menu = div()
            .id("menu-dropdown")
            .debug_selector(|| "menu-dropdown".into())
            .role(gpui::Role::Menu)
            .aria_label(t(group.label))
            .absolute()
            .left(px(sidebar
                + 4.
                + group_index as f32 * theme::scaled_font(MENU_TRIGGER_WIDTH)))
            .top(px(2.))
            .w(px(theme::scaled_font(240.)))
            .max_w(relative(0.9))
            .flex()
            .flex_col()
            .gap(px(2.))
            .p(px(4.))
            .rounded(px(theme::RADIUS_SM))
            .border_1()
            .border_color(theme::border())
            .bg(theme::overlay())
            .shadow_md()
            .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation());
        for (item_index, entry) in group.items.iter().enumerate() {
            match entry {
                MenuEntry::Separator => {
                    menu = menu.child(div().h(px(1.)).my(px(3.)).mx(px(4.)).bg(theme::border()));
                }
                MenuEntry::Item { label, .. } => {
                    let selected = self.menu.open.is_some() && self.menu.item == item_index;
                    let shortcut = menu_shortcut_label(entry, &self.preferences, os);
                    let title = t(label);
                    let mut row = div()
                        .id(("menu-item", group_index * 64 + item_index))
                        .debug_selector(move || format!("menu-item-{group_index}-{item_index}"))
                        .role(gpui::Role::MenuItem)
                        .aria_label(title)
                        .aria_selected(selected)
                        .aria_keyshortcuts(shortcut.clone().unwrap_or_default())
                        .tab_index(0)
                        .focus(|s| s.border_1().border_color(theme::focus_ring()))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(12.))
                        .h(px(theme::scaled_font(28.)))
                        .px(px(8.))
                        .rounded(px(theme::RADIUS_XS))
                        .cursor_pointer()
                        .text_size(px(theme::scaled_font(theme::FONT_SM)))
                        .text_color(theme::text())
                        .when(selected, |d| d.bg(theme::primary_light()))
                        .when(!selected, |d| d.hover(|s| s.bg(theme::surface_hover())))
                        .child(div().min_w_0().truncate().child(title));
                    if let Some(shortcut) = shortcut {
                        row = row.child(
                            div()
                                .flex_none()
                                .text_size(px(theme::scaled_font(theme::FONT_XS)))
                                .text_color(theme::dimmed())
                                .child(shortcut),
                        );
                    }
                    let row = row.on_click(cx.listener(move |view, _, window, cx| {
                        view.menu.group = group_index;
                        view.menu.item = item_index;
                        view.menu.open = Some(group_index);
                        view.menu_activate(window, cx);
                    }));
                    menu = menu.child(row);
                }
            }
        }
        let overlay = div()
            .id("menu-overlay")
            .debug_selector(|| "menu-overlay".into())
            .absolute()
            .left(px(0.))
            .right(px(0.))
            .top(px(MENU_BAR_HEIGHT))
            .bottom(px(0.))
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|view, _, window, cx| {
                    cx.stop_propagation();
                    view.close_menu(window, cx);
                }),
            )
            .child(menu);
        Some(overlay.into_any_element())
    }

    pub(crate) fn menu_reload(
        &mut self,
        _: &crate::Reload,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.documents[self.game].read(cx).is_play() {
            self.refresh(true, cx);
            return;
        }
        let (path, index, flipped) = {
            let doc = self.documents[self.game].read(cx);
            (doc.path.clone(), doc.index, doc.flipped)
        };
        let Some(path) = path else {
            self.refresh(true, cx);
            return;
        };
        match crate::collection::Collection::open(path.clone()) {
            Ok(collection) => {
                let count = collection.len();
                if count == 0 {
                    self.message = t("No games in file").into();
                    cx.notify();
                    return;
                }
                let target = index.min(count - 1);
                match collection.parse(target) {
                    Ok(tree) => {
                        let title = crate::game_title(&tree);
                        let fingerprint = collection.fingerprint().cloned();
                        self.documents[self.game].update(cx, |doc, _| {
                            doc.tree = tree;
                            doc.source = Some(std::sync::Arc::new(collection));
                            doc.index = target;
                            doc.file_state = fingerprint;
                            doc.flipped = flipped;
                            doc.restore_session_state(false, flipped);
                            if title.is_some() {
                                doc.custom_title = title;
                            }
                        });
                        self.refresh(true, cx);
                    }
                    Err(error) => {
                        self.message = error;
                        cx.notify();
                    }
                }
            }
            Err(error) => {
                self.message = error;
                cx.notify();
            }
        }
    }

    pub(crate) fn menu_toggle_fullscreen(
        &mut self,
        _: &crate::ToggleFullscreen,
        window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        window.toggle_fullscreen();
    }

    pub(crate) fn menu_open_documentation(
        &mut self,
        _: &crate::OpenDocumentation,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.open_url(brand::DOCS_URL);
    }

    pub(crate) fn menu_clear_saved_data(
        &mut self,
        _: &crate::ClearSavedData,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.request_clear_data_with_focus(window, cx);
    }

    pub(crate) fn menu_open_logs(
        &mut self,
        _: &crate::OpenLogs,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_logs(cx);
    }

    pub(crate) fn menu_check_for_updates(
        &mut self,
        _: &crate::CheckForUpdates,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.request_update_check(window, cx);
    }

    pub(crate) fn menu_show_about(
        &mut self,
        _: &crate::ShowAbout,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_about(window, cx);
    }

    pub(crate) fn menu_hide_window(
        &mut self,
        _: &crate::HideWindow,
        window: &mut Window,
        _cx: &mut Context<Self>,
    ) {
        window.minimize_window();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preferences::Preferences;

    #[test]
    fn menu_groups_match_the_react_structure() {
        let prefs = Preferences::default();
        let linux = menu_groups(&prefs, OperatingSystem::Linux);
        let labels: Vec<&str> = linux.iter().map(|group| group.label).collect();
        assert_eq!(labels, ["File", "View", "Help"]);
        let file: Vec<Option<&str>> = linux[0].items.iter().map(MenuEntry::label).collect();
        assert_eq!(file, [Some("New Tab"), Some("Open File"), Some("Exit")]);
        let view: Vec<Option<&str>> = linux[1].items.iter().map(MenuEntry::label).collect();
        assert_eq!(
            view,
            [
                Some("Toggle Sidebar"),
                Some("Toggle Tab Bar"),
                Some("Reload"),
                Some("Toggle Fullscreen")
            ]
        );
        let help: Vec<Option<&str>> = linux[2].items.iter().map(MenuEntry::label).collect();
        assert_eq!(
            help,
            [
                Some(brand::MENU_IMPORT_LABEL),
                Some("Documentation"),
                Some("Clear saved data"),
                Some("Open Logs"),
                None,
                Some("Check for updates"),
                Some("About")
            ]
        );
        assert_eq!(
            linux[2].items[0].command(),
            Some(MenuCommand::ImportFromTauri)
        );

        let mac = menu_groups(&prefs, OperatingSystem::Mac);
        let labels: Vec<&str> = mac.iter().map(|group| group.label).collect();
        assert_eq!(labels, ["Application Menu", "File", "Edit", "View", "Help"]);
        let file: Vec<Option<&str>> = mac[1].items.iter().map(MenuEntry::label).collect();
        assert_eq!(file, [Some("New Tab"), Some("Open File")]);
        let edit: Vec<Option<&str>> = mac[2].items.iter().map(MenuEntry::label).collect();
        assert_eq!(
            edit,
            [
                Some("Undo"),
                Some("Redo"),
                None,
                Some("Copy"),
                Some("Cut"),
                Some("Paste"),
                None,
                Some("Select All")
            ]
        );
        assert_eq!(
            mac[4].items.last().and_then(MenuEntry::label),
            Some("Open Logs")
        );
    }

    #[test]
    fn menu_shortcut_labels_follow_the_platform_and_preferences() {
        let mut prefs = Preferences::default();
        let linux = OperatingSystem::Linux;
        let groups = menu_groups(&prefs, linux);
        assert_eq!(
            menu_shortcut_label(&groups[0].items[0], &prefs, linux).as_deref(),
            Some("Ctrl+T")
        );
        assert_eq!(
            menu_shortcut_label(&groups[0].items[1], &prefs, linux).as_deref(),
            Some("Ctrl+O")
        );
        assert_eq!(
            menu_shortcut_label(&groups[1].items[2], &prefs, linux).as_deref(),
            Some("Ctrl+R")
        );
        assert_eq!(
            menu_shortcut_label(&groups[1].items[3], &prefs, linux).as_deref(),
            Some("F11")
        );
        prefs.shortcuts.insert("new".into(), "ctrl-alt-n".into());
        let groups = menu_groups(&prefs, linux);
        assert_eq!(
            menu_shortcut_label(&groups[0].items[0], &prefs, linux).as_deref(),
            Some("Ctrl+Alt+N")
        );
        let default_prefs = Preferences::default();
        let mac = OperatingSystem::Mac;
        let groups = menu_groups(&default_prefs, mac);
        assert_eq!(
            menu_shortcut_label(&groups[1].items[0], &default_prefs, mac).as_deref(),
            Some(if cfg!(target_os = "macos") {
                "Cmd+T"
            } else {
                "Ctrl+T"
            })
        );
        assert_eq!(
            menu_shortcut_label(&groups[3].items[3], &default_prefs, mac).as_deref(),
            Some("Ctrl+Cmd+F")
        );
    }

    #[test]
    fn native_menus_include_the_same_groups_and_items() {
        let prefs = Preferences::default();
        let menus = native_menus(&prefs, OperatingSystem::Linux);
        let names: Vec<&str> = menus.iter().map(|menu| menu.name.as_ref()).collect();
        assert_eq!(names, ["File", "View", "Help"]);
        assert_eq!(menus[0].items.len(), 3);
        let mac = native_menus(&prefs, OperatingSystem::Mac);
        let names: Vec<&str> = mac.iter().map(|menu| menu.name.as_ref()).collect();
        assert_eq!(names, ["Application Menu", "File", "Edit", "View", "Help"]);
        assert_eq!(mac[2].items.len(), 8);
    }

    #[test]
    fn in_app_menu_is_hidden_on_macos_only() {
        assert_eq!(shows_in_app_menu(), !cfg!(target_os = "macos"));
    }

    #[gpui::test]
    fn menu_opens_navigates_and_activates_actions(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        if !shows_in_app_menu() {
            assert!(cx.debug_bounds("menu-bar").is_none());
            return;
        }
        assert!(cx.debug_bounds("menu-bar").is_some());
        assert!(cx.debug_bounds("menu-trigger-0").is_some());

        // Click File, then activate New Tab with Enter.
        let file = cx.debug_bounds("menu-trigger-0").unwrap().center();
        cx.simulate_click(file, Default::default());
        cx.run_until_parked();
        assert!(cx.debug_bounds("menu-dropdown").is_some());
        assert!(cx.debug_bounds("menu-item-0-0").is_some());
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert_eq!(view.documents.len(), 2));
        assert!(cx.debug_bounds("menu-dropdown").is_none());

        // Keyboard: Alt focuses the menu bar, Right moves to View, Down opens,
        // Down selects the second item (Toggle Tab Bar), Enter activates it.
        cx.simulate_keystrokes("alt");
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.menu.focused));
        cx.simulate_keystrokes("right down down");
        cx.run_until_parked();
        assert!(cx.debug_bounds("menu-dropdown").is_some());
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        workspace.update(cx, |view, _| {
            assert!(!view.preferences.show_tab_bar);
            assert!(view.menu.open.is_none());
        });
        assert!(cx.debug_bounds("menu-dropdown").is_none());

        // Escape closes an open menu; clicking a menu item dispatches it too.
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        let trigger = cx.debug_bounds("menu-trigger-0").unwrap().center();
        cx.simulate_click(trigger, Default::default());
        cx.run_until_parked();
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        assert!(cx.debug_bounds("menu-dropdown").is_none());

        let trigger = cx.debug_bounds("menu-trigger-1").unwrap().center();
        cx.simulate_click(trigger, Default::default());
        cx.run_until_parked();
        let toggle = cx.debug_bounds("menu-item-1-1").unwrap().center();
        cx.simulate_click(toggle, Default::default());
        cx.run_until_parked();
        workspace.update(cx, |view, _| assert!(view.preferences.show_tab_bar));
    }

    #[gpui::test]
    fn help_import_action_opens_settings_import(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let (workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        workspace.update_in(cx, |view, window, cx| {
            view.menu_import_from_tauri(&crate::ImportFromTauri, window, cx);
        });
        cx.run_until_parked();
        workspace.read_with(cx, |view, _| {
            assert_eq!(view.page, crate::Page::Settings);
            assert_eq!(view.settings_section, crate::SettingsSection::Import);
        });
        assert!(cx.debug_bounds("migration-panel").is_some());
    }

    #[gpui::test]
    fn native_menus_are_registered_on_the_platform(cx: &mut gpui::TestAppContext) {
        cx.update(crate::bind_keys);
        let (_workspace, cx) = cx.add_window_view(|window, cx| {
            let view = Workspace::new(cx);
            view.focus.focus(window, cx);
            view
        });
        cx.run_until_parked();
        let menus = cx.update(|_, cx| cx.get_menus());
        let margins = menus.unwrap_or_default();
        if cfg!(not(target_os = "macos")) {
            let names: Vec<&str> = margins.iter().map(|menu| menu.name.as_ref()).collect();
            assert_eq!(names, ["File", "View", "Help"]);
        }
    }
}

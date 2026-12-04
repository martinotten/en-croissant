import type { TFunction } from "i18next";
import { expect, test, vi } from "vitest";
import type { KeyMap } from "@/state/keybinds";
import { buildMenuGroups, type RootMenuActions } from "../menuGroups";

// The builder only forwards keys (and defaultValues) to i18next, so a key
// pass-through is enough to assert the structure it assembles.
const t = ((key: string) => key) as unknown as TFunction;

const keyMap: KeyMap = {
    NEW_TAB: { name: "New tab", keys: "cmd+t" },
    OPEN_FILE: { name: "Open File", keys: "cmd+o" },
    TOGGLE_SIDEBAR: { name: "Toggle Sidebar", keys: "cmd+shift+b" },
    TOGGLE_TAB_BAR: { name: "Toggle Tab Bar", keys: "cmd+shift+t" },
};

function makeActions(): RootMenuActions {
    return {
        createNewTab: vi.fn<() => void>(),
        openNewFile: vi.fn<() => void>(),
        toggleSidebar: vi.fn<() => void>(),
        toggleTabBar: vi.fn<() => void>(),
        toggleFullscreen: vi.fn<() => void>(),
        checkForUpdates: vi.fn<() => void>(),
        openSettings: vi.fn<() => void>(),
        about: vi.fn<() => void>(),
        exit: vi.fn<() => void>(),
        reload: vi.fn<() => void>(),
        openDocumentation: vi.fn<() => void>(),
        clearSavedData: vi.fn<() => void>(),
        openLogs: vi.fn<() => void>(),
    };
}

function groupOf(groups: ReturnType<typeof buildMenuGroups>, label: string) {
    return groups.find((group) => group.label === label);
}

test("macOS puts the application menu first with About, updates, settings, Hide and Quit", () => {
    const actions = makeActions();

    const groups = buildMenuGroups({ t, keyMap, isMacOS: true, actions });

    expect(groups[0]).toEqual({
        label: "Application Menu",
        options: [
            { label: "Menu.Application.About", id: "about", action: actions.about },
            {
                label: "Menu.Help.CheckUpdate",
                id: "check_for_updates",
                action: actions.checkForUpdates,
            },
            { label: "divider" },
            {
                label: "SideBar.Settings...",
                id: "settings",
                shortcut: "cmd+,",
                action: actions.openSettings,
            },
            { label: "Menu.Application.Hide", item: "Hide" },
            { label: "divider" },
            { label: "Menu.Application.Quit", item: "Quit" },
        ],
    });
});

test("macOS adds the Edit menu with predefined items", () => {
    const groups = buildMenuGroups({ t, keyMap, isMacOS: true, actions: makeActions() });

    expect(groupOf(groups, "Menu.Edit")).toEqual({
        label: "Menu.Edit",
        options: [
            { label: "Menu.Edit.Undo", item: "Undo" },
            { label: "Menu.Edit.Redo", item: "Redo" },
            { label: "divider" },
            { label: "Menu.Edit.Copy", item: "Copy" },
            { label: "Menu.Edit.Cut", item: "Cut" },
            { label: "Menu.Edit.Paste", item: "Paste" },
            { label: "divider" },
            { label: "Menu.Edit.SelectAll", item: "SelectAll" },
        ],
    });
});

test("group order is application, file, edit, view, help on macOS", () => {
    const groups = buildMenuGroups({ t, keyMap, isMacOS: true, actions: makeActions() });

    expect(groups.map((group) => group.label)).toEqual([
        "Application Menu",
        "Menu.File",
        "Menu.Edit",
        "Menu.View",
        "Menu.Help",
    ]);
});

test("off macOS there is no application menu and no Edit menu", () => {
    const groups = buildMenuGroups({ t, keyMap, isMacOS: false, actions: makeActions() });

    expect(groups.map((group) => group.label)).toEqual(["Menu.File", "Menu.View", "Menu.Help"]);
});

test("the File menu offers Exit only off macOS", () => {
    const actions = makeActions();

    const macFile = groupOf(buildMenuGroups({ t, keyMap, isMacOS: true, actions }), "Menu.File");
    expect(macFile?.options.some((option) => option.id === "exit")).toBe(false);

    const linuxFile = groupOf(buildMenuGroups({ t, keyMap, isMacOS: false, actions }), "Menu.File");
    expect(linuxFile?.options.at(-1)).toEqual({
        label: "Menu.File.Exit",
        id: "exit",
        action: actions.exit,
    });
});

test("the View menu uses keymap shortcuts and platform fullscreen accelerators", () => {
    const actions = makeActions();

    const view = (isMacOS: boolean) =>
        groupOf(buildMenuGroups({ t, keyMap, isMacOS, actions }), "Menu.View");

    expect(view(false)?.options).toEqual([
        {
            label: "Menu.View.ToggleSidebar",
            id: "toggle_sidebar",
            shortcut: "cmd+shift+b",
            action: actions.toggleSidebar,
        },
        {
            label: "Menu.View.ToggleTabBar",
            id: "toggle_tabbar",
            shortcut: "cmd+shift+t",
            action: actions.toggleTabBar,
        },
        { label: "Menu.View.Reload", id: "reload", shortcut: "Ctrl+R", action: actions.reload },
        {
            label: "Menu.View.Fullscreen",
            id: "toggle_fullscreen",
            shortcut: "F11",
            action: actions.toggleFullscreen,
        },
    ]);
    expect(view(true)?.options[3]?.shortcut).toBe("Ctrl+Cmd+F");
});

test("the Help menu ends with update and about options only off macOS", () => {
    const actions = makeActions();

    const help = (isMacOS: boolean) =>
        groupOf(buildMenuGroups({ t, keyMap, isMacOS, actions }), "Menu.Help");

    expect(help(false)?.options.slice(3)).toEqual([
        { label: "divider" },
        {
            label: "Menu.Help.CheckUpdate",
            id: "check_for_updates",
            action: actions.checkForUpdates,
        },
        { label: "Menu.Help.About", id: "about", action: actions.about },
    ]);
    expect(help(true)?.options).toEqual([
        {
            label: "Menu.Help.Documentation",
            id: "documentation",
            action: actions.openDocumentation,
        },
        {
            label: "Menu.Help.ClearSavedData",
            id: "clear_saved_data",
            action: actions.clearSavedData,
        },
        { label: "Menu.Help.OpenLogs", id: "logs", action: actions.openLogs },
        { label: "divider" },
    ]);
});

test("wires every injected callback through to the matching menu action", () => {
    const actions = makeActions();

    const groups = buildMenuGroups({ t, keyMap, isMacOS: true, actions });
    const optionsById = new Map(
        groups.flatMap((group) =>
            group.options.flatMap((option) => (option.id ? [[option.id, option]] : [])),
        ),
    );

    expect(optionsById.get("new_tab")?.action).toBe(actions.createNewTab);
    expect(optionsById.get("open_file")?.action).toBe(actions.openNewFile);
    expect(optionsById.get("toggle_sidebar")?.action).toBe(actions.toggleSidebar);
    expect(optionsById.get("toggle_tabbar")?.action).toBe(actions.toggleTabBar);
    expect(optionsById.get("toggle_fullscreen")?.action).toBe(actions.toggleFullscreen);
    expect(optionsById.get("check_for_updates")?.action).toBe(actions.checkForUpdates);
    expect(optionsById.get("settings")?.action).toBe(actions.openSettings);
    expect(optionsById.get("about")?.action).toBe(actions.about);
});

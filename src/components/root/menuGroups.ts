import type { TFunction } from "i18next";
import type { MenuGroup } from "@/adapters/tauri/nativeMenu";
import type { KeyMap } from "@/state/keybinds";

export type RootMenuActions = {
    createNewTab: () => void;
    openNewFile: () => void | Promise<void>;
    toggleSidebar: () => void;
    toggleTabBar: () => void;
    toggleFullscreen: () => void | Promise<void>;
    checkForUpdates: () => void | Promise<void>;
    openSettings: () => void | Promise<void>;
    about: () => void;
    exit: () => void;
    reload: () => void;
    openDocumentation: () => void;
    clearSavedData: () => void;
    openLogs: () => void | Promise<void>;
};

export type BuildMenuGroupsArgs = {
    t: TFunction;
    keyMap: KeyMap;
    isMacOS: boolean;
    actions: RootMenuActions;
};

export function buildMenuGroups({ t, keyMap, isMacOS, actions }: BuildMenuGroupsArgs): MenuGroup[] {
    const aboutOption = {
        label: t("Menu.Help.About"),
        id: "about",
        action: actions.about,
    };

    const checkForUpdatesOption = {
        label: t("Menu.Help.CheckUpdate"),
        id: "check_for_updates",
        action: actions.checkForUpdates,
    };

    const appMenu: MenuGroup = {
        label: "Application Menu",
        options: [
            {
                label: t("Menu.Application.About", {
                    defaultValue: t("Menu.Help.About"),
                }),
                id: aboutOption.id,
                action: aboutOption.action,
            },
            checkForUpdatesOption,
            { label: "divider" },
            {
                label: t("SideBar.Settings") + "...",
                id: "settings",
                shortcut: "cmd+,",
                action: actions.openSettings,
            },
            {
                label: t("Menu.Application.Hide"),
                item: "Hide",
            },
            { label: "divider" },
            {
                label: t("Menu.Application.Quit", {
                    defaultValue: t("Menu.File.Exit"),
                }),
                item: "Quit",
            },
        ],
    };

    const macOSEditMenu: MenuGroup = {
        label: t("Menu.Edit"),
        options: [
            {
                label: t("Menu.Edit.Undo"),
                item: "Undo",
            },
            {
                label: t("Menu.Edit.Redo"),
                item: "Redo",
            },
            { label: "divider" },
            {
                label: t("Menu.Edit.Copy"),
                item: "Copy",
            },
            {
                label: t("Menu.Edit.Cut"),
                item: "Cut",
            },
            {
                label: t("Menu.Edit.Paste"),
                item: "Paste",
            },
            { label: "divider" },
            {
                label: t("Menu.Edit.SelectAll"),
                item: "SelectAll",
            },
        ],
    };

    return [
        ...(isMacOS ? [appMenu] : []),
        {
            label: t("Menu.File"),
            options: [
                {
                    label: t("Menu.File.NewTab"),
                    id: "new_tab",
                    shortcut: keyMap.NEW_TAB.keys,
                    action: actions.createNewTab,
                },
                {
                    label: t("Menu.File.OpenFile"),
                    id: "open_file",
                    shortcut: keyMap.OPEN_FILE.keys,
                    action: actions.openNewFile,
                },
                ...(!isMacOS
                    ? [
                          {
                              label: t("Menu.File.Exit"),
                              id: "exit",
                              action: actions.exit,
                          },
                      ]
                    : []),
            ],
        },
        ...(!isMacOS ? [] : [macOSEditMenu]),
        {
            label: t("Menu.View"),
            options: [
                {
                    label: t("Menu.View.ToggleSidebar", {
                        defaultValue: "Toggle Sidebar",
                    }),
                    id: "toggle_sidebar",
                    shortcut: keyMap.TOGGLE_SIDEBAR.keys,
                    action: actions.toggleSidebar,
                },
                {
                    label: t("Menu.View.ToggleTabBar", {
                        defaultValue: "Toggle Tab Bar",
                    }),
                    id: "toggle_tabbar",
                    shortcut: keyMap.TOGGLE_TAB_BAR.keys,
                    action: actions.toggleTabBar,
                },
                {
                    label: t("Menu.View.Reload"),
                    id: "reload",
                    shortcut: "Ctrl+R",
                    action: actions.reload,
                },
                {
                    label: t("Menu.View.Fullscreen", {
                        defaultValue: "Toggle Fullscreen",
                    }),
                    id: "toggle_fullscreen",
                    shortcut: isMacOS ? "Ctrl+Cmd+F" : "F11",
                    action: actions.toggleFullscreen,
                },
            ],
        },
        {
            label: t("Menu.Help"),
            options: [
                {
                    label: t("Menu.Help.Documentation"),
                    id: "documentation",
                    action: actions.openDocumentation,
                },
                {
                    label: t("Menu.Help.ClearSavedData"),
                    id: "clear_saved_data",
                    action: actions.clearSavedData,
                },
                {
                    label: t("Menu.Help.OpenLogs"),
                    id: "logs",
                    action: actions.openLogs,
                },
                { label: "divider" },
                ...(!isMacOS ? [checkForUpdatesOption, aboutOption] : []),
            ],
        },
    ];
}

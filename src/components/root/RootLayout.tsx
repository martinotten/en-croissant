import { AppShell } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Outlet, useNavigate } from "@tanstack/react-router";
import { appLogDir, resolve } from "@tauri-apps/api/path";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { ask, open } from "@tauri-apps/plugin-dialog";
import { openPath, openUrl } from "@tauri-apps/plugin-opener";
import { platform } from "@tauri-apps/plugin-os";
import { exit } from "@tauri-apps/plugin-process";
import { useAtom, useAtomValue } from "jotai";
import { useCallback, useMemo, useState } from "react";
import { useHotkeys } from "react-hotkeys-hook";
import { useTranslation } from "react-i18next";
import AboutModal from "@/components/About";
import { SideBar } from "@/components/Sidebar";
import TopBar from "@/components/TopBar";
import { nativeBarAtom, showSidebarAtom, showTabBarAtom } from "@/state/atoms/preferences/app";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { keyMapAtom } from "@/state/keybinds";
import { openFile } from "@/utils/files";
import { createTab } from "@/utils/tabs";
import { buildMenuGroups } from "./menuGroups";
import { useNativeMenu } from "./useNativeMenu";
import { usePgnDragDrop } from "./usePgnDragDrop";
import { useUpdater } from "./useUpdater";

export default function RootLayout() {
  const isNative = useAtomValue(nativeBarAtom);
  const navigate = useNavigate();

  const [, setTabs] = useAtom(tabsAtom);
  const [, setActiveTab] = useAtom(activeTabAtom);

  const { t } = useTranslation();

  // The custom web titlebar only replaces native chrome on win32/linux when
  // the native bar is off; everywhere else the window keeps native decorations.
  const usesWebChrome =
    !isNative &&
    (import.meta.env.VITE_PLATFORM === "win32" || import.meta.env.VITE_PLATFORM === "linux");
  const isMacOS = platform() === "macos";

  const openNewFile = useCallback(async () => {
    const selected = await open({
      multiple: false,
      filters: [{ name: "PGN file", extensions: ["pgn"] }],
    });
    if (typeof selected === "string") {
      navigate({ to: "/" });
      openFile(selected, setTabs, setActiveTab);
    }
  }, [navigate, setActiveTab, setTabs]);

  const createNewTab = useCallback(() => {
    navigate({ to: "/" });
    createTab({
      tab: { name: t("Tab.NewTab"), type: "new" },
      setTabs,
      setActiveTab,
    });
  }, [navigate, setActiveTab, setTabs, t]);

  const checkForUpdates = useUpdater();

  const openSettings = useCallback(async () => {
    navigate({ to: "/settings" });
  }, [navigate]);

  const toggleFullscreen = useCallback(async () => {
    const currentWindow = getCurrentWindow();
    const isFullscreen = await currentWindow.isFullscreen();
    await currentWindow.setFullscreen(!isFullscreen);
  }, []);

  const [showSidebar, setShowSidebar] = useAtom(showSidebarAtom);
  const toggleSidebar = useCallback(() => {
    setShowSidebar((prev) => !prev);
  }, [setShowSidebar]);

  const [, setShowTabBar] = useAtom(showTabBarAtom);
  const toggleTabBar = useCallback(() => {
    setShowTabBar((prev) => !prev);
  }, [setShowTabBar]);

  const [keyMap] = useAtom(keyMapAtom);

  useHotkeys(keyMap.NEW_TAB.keys, createNewTab);
  useHotkeys(keyMap.OPEN_FILE.keys, openNewFile);
  useHotkeys(keyMap.TOGGLE_SIDEBAR.keys, toggleSidebar);
  useHotkeys(keyMap.TOGGLE_TAB_BAR.keys, toggleTabBar);
  const [opened, setOpened] = useState(false);

  const menuActions = useMemo(
    () =>
      buildMenuGroups({
        t,
        keyMap,
        isMacOS,
        actions: {
          createNewTab,
          openNewFile,
          toggleSidebar,
          toggleTabBar,
          toggleFullscreen,
          checkForUpdates,
          openSettings,
          about: () => setOpened(true),
          exit: () => exit(0),
          reload: () => location.reload(),
          openDocumentation: () => openUrl("https://encroissant.org/docs/"),
          clearSavedData: () => {
            ask("Are you sure you want to clear all saved data?", {
              title: "Clear data",
            }).then((res) => {
              if (res) {
                localStorage.clear();
                sessionStorage.clear();
                location.reload();
              }
            });
          },
          openLogs: async () => {
            const path = await resolve(await appLogDir(), "en-croissant.log");
            notifications.show({
              title: "Logs",
              message: `Opened logs in ${path}`,
            });
            await openPath(path);
          },
        },
      }),
    [
      t,
      keyMap,
      isMacOS,
      createNewTab,
      openNewFile,
      toggleSidebar,
      toggleTabBar,
      toggleFullscreen,
      checkForUpdates,
      openSettings,
    ],
  );

  useNativeMenu(menuActions, usesWebChrome);
  usePgnDragDrop();

  return (
    <AppShell
      navbar={{
        width: "3rem",
        breakpoint: 0,
        collapsed: {
          desktop: !showSidebar,
          mobile: !showSidebar,
        },
      }}
      header={usesWebChrome ? { height: "2.25rem" } : undefined}
      styles={{
        main: {
          height: "100vh",
          userSelect: "none",
        },
      }}
    >
      <AboutModal opened={opened} setOpened={setOpened} />
      {usesWebChrome && (
        <AppShell.Header>
          <TopBar menuActions={menuActions} />
        </AppShell.Header>
      )}
      {showSidebar && (
        <AppShell.Navbar>
          <SideBar />
        </AppShell.Navbar>
      )}
      <AppShell.Main>
        <Outlet />
      </AppShell.Main>
    </AppShell>
  );
}

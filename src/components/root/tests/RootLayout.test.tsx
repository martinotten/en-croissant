import { MantineProvider } from "@mantine/core";
import { Provider, createStore } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import RootLayout from "../RootLayout";
import { nativeBarAtom } from "@/state/atoms/preferences/app";
import { keyMapAtom } from "@/state/keybinds";
import { act, render } from "@/tests/harness";

// VITE_PLATFORM is a compile-time define (host os.platform()), so tests pin the
// native bar on to stay on the deterministic native-chrome path on every host.
const mocks = vi.hoisted(() => ({
  navigate: vi.fn<(options: { to: string }) => Promise<void>>(),
  useHotkeys: vi.fn<(keys: string, handler: unknown) => void>(),
  listen: vi.fn<
    (event: string, handler: (event: { payload: unknown }) => void) => Promise<() => void>
  >(() => Promise.resolve(() => {})),
  setDecorations: vi.fn<() => Promise<void>>(),
  isFullscreen: vi.fn<() => Promise<boolean>>(() => Promise.resolve(false)),
  setFullscreen: vi.fn<() => Promise<void>>(),
  menuNew: vi.fn<() => Promise<unknown>>(),
  menuItemNew: vi.fn<(options: Record<string, unknown>) => Promise<unknown>>(),
  predefinedMenuItemNew: vi.fn<(options: Record<string, unknown>) => Promise<unknown>>(),
  submenuNew: vi.fn<(options: Record<string, unknown>) => Promise<unknown>>(),
  platform: vi.fn<() => string>(() => "macos"),
  open: vi.fn<(options: unknown) => Promise<string | null>>(),
  ask: vi.fn<(message: string, options: unknown) => Promise<boolean>>(),
  message: vi.fn<(message: string) => Promise<boolean | undefined>>(),
  error: vi.fn<(message: string) => Promise<void>>(() => Promise.resolve()),
  exit: vi.fn<(code: number) => Promise<void>>(),
  relaunch: vi.fn<() => Promise<void>>(),
  openUrl: vi.fn<(url: string) => Promise<string>>(),
  openPath: vi.fn<(path: string) => Promise<string>>(),
  check: vi.fn<() => Promise<unknown>>(() => Promise.resolve(null)),
  appLogDir: vi.fn<() => Promise<string>>(() => Promise.resolve("/logs")),
  resolve: vi.fn<(...parts: string[]) => Promise<string>>(() =>
    Promise.resolve("/logs/en-croissant.log"),
  ),
  openFile: vi.fn<(file: string, setTabs: unknown, setActiveTab: unknown) => Promise<string>>(),
  createTab: vi.fn<() => void>(),
  setAsAppMenu: vi.fn<() => void>(),
  swrData: undefined as { setAsAppMenu: () => void } | undefined,
}));

vi.mock("@tanstack/react-router", () => ({
  useNavigate: () => mocks.navigate,
  Outlet: () => null,
}));

vi.mock("react-hotkeys-hook", () => ({ useHotkeys: mocks.useHotkeys }));

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({
    listen: mocks.listen,
    setDecorations: mocks.setDecorations,
    isFullscreen: mocks.isFullscreen,
    setFullscreen: mocks.setFullscreen,
  }),
}));

vi.mock("@tauri-apps/api/event", () => ({
  TauriEvent: { DRAG_DROP: "tauri://drag-drop" },
}));

vi.mock("@tauri-apps/api/menu", () => ({
  Menu: { new: mocks.menuNew },
  MenuItem: { new: mocks.menuItemNew },
  PredefinedMenuItem: { new: mocks.predefinedMenuItemNew },
  Submenu: { new: mocks.submenuNew },
}));

vi.mock("@tauri-apps/api/path", () => ({
  appLogDir: mocks.appLogDir,
  resolve: mocks.resolve,
}));

vi.mock("@tauri-apps/plugin-dialog", () => ({
  ask: mocks.ask,
  message: mocks.message,
  open: mocks.open,
}));

vi.mock("@tauri-apps/plugin-log", () => ({ error: mocks.error }));

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: mocks.openUrl,
  openPath: mocks.openPath,
}));

vi.mock("@tauri-apps/plugin-process", () => ({
  exit: mocks.exit,
  relaunch: mocks.relaunch,
}));

vi.mock("@tauri-apps/plugin-updater", () => ({ check: mocks.check }));

vi.mock("@tauri-apps/plugin-os", () => ({ platform: mocks.platform }));

vi.mock("swr/immutable", () => ({
  default: () => ({ data: mocks.swrData }),
}));

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

vi.mock("@/components/About", async () => {
  const { createElement } = await import("react");
  return { default: () => createElement("div", { "data-testid": "about-modal" }) };
});

vi.mock("@/components/Sidebar", async () => {
  const { createElement } = await import("react");
  return { SideBar: () => createElement("div", { "data-testid": "sidebar" }) };
});

vi.mock("@/components/TopBar", async () => {
  const { createElement } = await import("react");
  return { default: () => createElement("div", { "data-testid": "topbar" }) };
});

vi.mock("@/utils/files", () => ({ openFile: mocks.openFile }));
// Plain atoms stand in for the persisted tab atoms: the smoke test only needs
// the setters to exist, and this keeps the heavy adapter chain out of the graph.
vi.mock("@/state/atoms/tabs", async () => {
  const { atom } = await import("jotai");
  return {
    tabsAtom: atom([]),
    activeTabAtom: atom<string | null>(null),
  };
});
vi.mock("@/utils/tabs", () => ({ createTab: mocks.createTab }));

beforeEach(() => {
  vi.clearAllMocks();
  mocks.swrData = undefined;
});

function renderLayout() {
  const store = createStore();
  store.set(nativeBarAtom, true);
  return render(
    <Provider store={store}>
      <MantineProvider>
        <RootLayout />
      </MantineProvider>
    </Provider>,
  );
}

test("renders the shell with sidebar and about modal, without the web titlebar", () => {
  const { container } = renderLayout();

  expect(container.querySelector('[data-testid="sidebar"]')).not.toBeNull();
  expect(container.querySelector('[data-testid="about-modal"]')).not.toBeNull();
  expect(container.querySelector('[data-testid="topbar"]')).toBeNull();
});

test("registers the four global hotkeys from the keymap", () => {
  renderLayout();

  const keyMap = createStore().get(keyMapAtom);
  const expected = [
    keyMap.NEW_TAB.keys,
    keyMap.OPEN_FILE.keys,
    keyMap.TOGGLE_SIDEBAR.keys,
    keyMap.TOGGLE_TAB_BAR.keys,
  ];
  // The tree renders twice under MantineProvider in this harness (a probe
  // component fires its render-phase hooks twice with the provider, once
  // bare; no StrictMode is involved), so each render cycle registers the
  // four hotkeys; every cycle must match.
  const calls = mocks.useHotkeys.mock.calls.map(([keys]) => keys);
  expect(calls.length % expected.length).toBe(0);
  for (let i = 0; i < calls.length; i += expected.length) {
    expect(calls.slice(i, i + expected.length)).toEqual(expected);
  }
});

test("does not touch window decorations before the menu exists", () => {
  renderLayout();

  expect(mocks.setDecorations).not.toHaveBeenCalled();
  expect(mocks.setAsAppMenu).not.toHaveBeenCalled();
});

test("applies the native menu and decorations once the menu is built", () => {
  mocks.swrData = { setAsAppMenu: mocks.setAsAppMenu };

  renderLayout();

  expect(mocks.setAsAppMenu).toHaveBeenCalledTimes(1);
  expect(mocks.setDecorations).toHaveBeenCalledWith(true);
});

test("opens dropped PGN files through the drag-drop listener", () => {
  renderLayout();

  expect(mocks.listen).toHaveBeenCalledTimes(1);
  const [event, handler] = mocks.listen.mock.calls[0];
  expect(event).toBe("tauri://drag-drop");

  act(() => {
    handler({ payload: { paths: ["games/a.pgn", "notes.txt", "b.PGN"] } });
  });

  expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" });
  expect(mocks.openFile.mock.calls.map(([file]) => file)).toEqual(["games/a.pgn", "b.PGN"]);
});

test("ignores drops without PGN files", () => {
  renderLayout();

  const [, handler] = mocks.listen.mock.calls[0];
  act(() => {
    handler({ payload: { paths: ["notes.txt"] } });
  });

  expect(mocks.navigate).not.toHaveBeenCalled();
  expect(mocks.openFile).not.toHaveBeenCalled();
});

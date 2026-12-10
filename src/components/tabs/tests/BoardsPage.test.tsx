import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import type { ReactElement } from "react";
import { beforeEach, expect, test, vi } from "vitest";
import BoardsPage from "@/components/tabs/BoardsPage";
import type { Tab } from "@/utils/tabs";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { isCompactLayoutAtom, showTabBarAtom } from "@/state/atoms/preferences/app";
import { keyMapAtom } from "@/state/keybinds";
import { click, flush, render } from "@/tests/harness";

type Store = ReturnType<typeof createStore>;

// The mosaic node shape, shared by the mock's capture slot and its factory.
type MosaicLeaf =
  | string
  | { direction: string; first: MosaicLeaf; second: MosaicLeaf; splitPercentage?: number };

const mocks = vi.hoisted(() => ({
  killEngines: vi
    .fn<(tab: string) => Promise<{ status: "ok"; data: null }>>()
    .mockResolvedValue({ status: "ok", data: null }),
  abort: vi.fn<(id: string) => Promise<unknown>>().mockResolvedValue(undefined),
  platform: vi.fn<() => string>(() => "macos"),
  useHotkeys: vi.fn<(bindings: [string, () => void][]) => void>(),
  elementWidth: 1200,
  onDragEnd: undefined as
    | ((result: { source: { index: number }; destination?: { index: number } }) => void)
    | undefined,
  mosaicOnChange: undefined as ((node: MosaicLeaf) => void) | undefined,
  confirmGetStore: undefined as (() => unknown) | undefined,
  boardTabProps: [] as {
    tab: { value: string; name: string };
    selected: boolean;
    closeTab: (value: string | null, forced?: boolean) => void;
    duplicateTab: (value: string) => void;
    renameTab: (value: string, name: string) => void;
    setActiveTab: (value: string) => void;
  }[],
}));

vi.mock("@/bindings", () => ({ commands: { killEngines: mocks.killEngines } }));
vi.mock("@/adapters/tauri/gameCommands", () => ({ tauriGameCommands: { abort: mocks.abort } }));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: mocks.platform }));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

// useElementSize has no layout engine to measure in jsdom, so the width is a
// test knob; the real MantineProvider still mounts around everything.
vi.mock("@mantine/hooks", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@mantine/hooks")>();
  return {
    ...actual,
    useHotkeys: mocks.useHotkeys,
    useElementSize: (() => ({
      ref: { current: null },
      width: mocks.elementWidth,
      height: 0,
    })) as unknown as typeof actual.useElementSize,
  };
});

// The dnd engine only fires onDragEnd during a real drag, so the sentinel
// captures it and renders the render-props with synthetic `provided`
// objects; the strip's structure stays exactly as the page composes it.
vi.mock("@hello-pangea/dnd", () => ({
  DragDropContext: (props: {
    children: ReactElement;
    onDragEnd: (result: { source: { index: number }; destination?: { index: number } }) => void;
  }) => {
    mocks.onDragEnd = props.onDragEnd;
    return props.children;
  },
  Droppable: (props: {
    children: (provided: {
      innerRef: { current: null };
      droppableProps: Record<string, never>;
      placeholder: null;
    }) => ReactElement;
  }) => props.children({ innerRef: { current: null }, droppableProps: {}, placeholder: null }),
  Draggable: (props: {
    children: (provided: {
      innerRef: { current: null };
      draggableProps: Record<string, never>;
      dragHandleProps: Record<string, never>;
    }) => ReactElement;
  }) =>
    props.children({
      innerRef: { current: null },
      draggableProps: {},
      dragHandleProps: {},
    }),
}));

// The tab strip, the confirm modal and the board views have their own
// coverage stories; here they are the seams the page drives (the FilesPage
// and RootLayout test pattern). The BoardTab sentinel captures the callbacks
// so tests can close/duplicate through the page's own handlers.
vi.mock("../BoardTab", async () => {
  const { createElement } = await import("react");
  return {
    BoardTab: (props: { tab: { value: string; name: string }; selected: boolean }) => {
      mocks.boardTabProps.push(props as (typeof mocks.boardTabProps)[number]);
      return createElement(
        "div",
        { "data-testid": "board-tab", "data-selected": String(props.selected) },
        props.tab.name,
      );
    },
  };
});
vi.mock("../ConfirmChangesModal", async () => {
  const { createElement } = await import("react");
  return {
    default: (props: {
      opened: boolean;
      onConfirm: () => void;
      onClose: () => void;
      getStore: () => unknown;
    }) => {
      if (props.opened) mocks.confirmGetStore = props.getStore;
      return props.opened
        ? createElement(
            "div",
            { "data-testid": "confirm-modal" },
            createElement("button", { type: "button", onClick: props.onConfirm }, "confirm"),
            createElement("button", { type: "button", onClick: props.onClose }, "cancel"),
          )
        : null;
    },
  };
});
vi.mock("../NewTabHome", () => ({ default: () => <div data-testid="new-tab-home" /> }));
vi.mock("../../boards/BoardGame", () => ({ default: () => <div data-testid="board-game" /> }));
vi.mock("../../boards/BoardAnalysis", () => ({
  default: () => <div data-testid="board-analysis" />,
}));
vi.mock("../../puzzles/Puzzles", () => ({ default: () => <div data-testid="puzzles" /> }));
vi.mock("react-mosaic-component", async () => {
  const { createElement } = await import("react");
  const leaves = (node: MosaicLeaf): string[] =>
    typeof node === "string" ? [node] : [...leaves(node.first), ...leaves(node.second)];
  return {
    // Renders the layout's leaves through the page's own renderTile, so the
    // pane ids are observable after a layout change.
    Mosaic: (props: {
      renderTile: (id: string) => ReactElement;
      value: MosaicLeaf | null;
      onChange: (node: MosaicLeaf) => void;
    }) => {
      mocks.mosaicOnChange = props.onChange;
      return createElement(
        "div",
        { "data-testid": "mosaic" },
        (props.value ? leaves(props.value) : []).map((id) =>
          createElement("div", { key: id }, props.renderTile(id)),
        ),
      );
    },
  };
});

function makeTab(value: string, overrides: Partial<Tab> = {}): Tab {
  return {
    name: `Tab ${value}`,
    value,
    type: "new",
    gameOrigin: { kind: "none" },
    ...overrides,
  };
}

function mount(
  tabs: Tab[],
  activeTab: string | null = tabs[0]?.value ?? null,
  configure?: (store: Store) => void,
) {
  const store = createStore();
  if (configure) configure(store);
  store.set(tabsAtom, tabs);
  store.set(activeTabAtom, activeTab);
  const rendered = render(
    <MantineProvider>
      <Provider store={store}>
        <BoardsPage />
      </Provider>
    </MantineProvider>,
  );
  return { store, ...rendered };
}

function boardTabOf(value: string) {
  const entry = mocks.boardTabProps.find((props) => props.tab.value === value);
  if (!entry) throw new Error(`no BoardTab rendered for ${value}`);
  return entry;
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.killEngines.mockResolvedValue({ status: "ok", data: null });
  mocks.abort.mockResolvedValue(undefined);
  mocks.platform.mockReturnValue("macos");
  mocks.elementWidth = 1200;
  mocks.onDragEnd = undefined;
  mocks.mosaicOnChange = undefined;
  mocks.confirmGetStore = undefined;
  mocks.boardTabProps.length = 0;
  localStorage.clear();
  sessionStorage.clear();
});

test("renders a tab strip entry per tab and marks the active one", () => {
  const { container } = mount([makeTab("a"), makeTab("b")], "a");
  const strip = container.querySelectorAll('[data-testid="board-tab"]');
  expect(strip).toHaveLength(2);
  expect(strip[0].getAttribute("data-selected")).toBe("true");
  expect(strip[1].getAttribute("data-selected")).toBe("false");
  // The active panel renders its tab content underneath the strip.
  expect(container.querySelector('[data-testid="new-tab-home"]')).not.toBeNull();
});

test("creates a tab when the store has none", async () => {
  const { store, container } = mount([]);
  await flush();
  expect(container.querySelectorAll('[data-testid="board-tab"]')).toHaveLength(1);
  expect(store.get(activeTabAtom)).not.toBeNull();
});

test("hides the strip when the tab bar is off, panels keep rendering", () => {
  const { container } = mount([makeTab("a")], "a", (store) => store.set(showTabBarAtom, false));
  expect(container.querySelectorAll('[data-testid="board-tab"]')).toHaveLength(0);
  expect(container.querySelector('[data-testid="new-tab-home"]')).not.toBeNull();
});

test("adds a tab through the strip's plus button", async () => {
  const { container } = mount([makeTab("a")], "a");
  const plus = container.querySelector("button");
  expect(plus).not.toBeNull();
  click(plus as Element);
  await flush();
  expect(container.querySelectorAll('[data-testid="board-tab"]')).toHaveLength(2);
});

test("closing the active tab moves selection to its neighbour and kills its engines", async () => {
  const { store, container } = mount([makeTab("a"), makeTab("b")], "a");
  boardTabOf("a").closeTab("a");
  await flush();
  expect(store.get(tabsAtom).map((tab) => tab.value)).toEqual(["b"]);
  expect(store.get(activeTabAtom)).toBe("b");
  expect(mocks.killEngines).toHaveBeenCalledWith("a");
  expect(mocks.abort).toHaveBeenCalledWith("a-game");
  expect(container.querySelectorAll('[data-testid="board-tab"]')).toHaveLength(1);
});

test("closing the last tab selects the previous one", async () => {
  const { store } = mount([makeTab("a"), makeTab("b")], "b");
  boardTabOf("b").closeTab("b");
  await flush();
  expect(store.get(tabsAtom).map((tab) => tab.value)).toEqual(["a"]);
  expect(store.get(activeTabAtom)).toBe("a");
});

const dirtyAnalysisTab = () =>
  makeTab("an", {
    type: "analysis",
    gameOrigin: { kind: "database", database: "db", gameId: 1 },
  });

test("asks before closing a dirty persistent analysis tab and closes on confirm", async () => {
  sessionStorage.setItem("an", JSON.stringify({ version: 0, state: { dirty: true } }));
  const { container } = mount([dirtyAnalysisTab()], "an");
  boardTabOf("an").closeTab("an");
  await flush();
  const modal = container.querySelector('[data-testid="confirm-modal"]');
  expect(modal).not.toBeNull();
  expect(mocks.killEngines).not.toHaveBeenCalled();
  // The modal's store getter rebuilds the tab's tree store from the session.
  expect(mocks.confirmGetStore!()).toBeDefined();

  click(modal!.querySelector("button") as Element);
  await flush();
  expect(container.querySelector('[data-testid="confirm-modal"]')).toBeNull();
  expect(mocks.killEngines).toHaveBeenCalledWith("an");
  expect(mocks.abort).toHaveBeenCalledWith("an-game");
  // The boot effect replaces the emptied tab set with a fresh tab.
  expect(container.querySelectorAll('[data-testid="board-tab"]')).toHaveLength(1);
});

test("keeps a dirty analysis tab when the prompt is dismissed", async () => {
  sessionStorage.setItem("an", JSON.stringify({ version: 0, state: { dirty: true } }));
  const { store, container } = mount([dirtyAnalysisTab()], "an");
  boardTabOf("an").closeTab("an");
  await flush();
  const modal = container.querySelector('[data-testid="confirm-modal"]');
  expect(modal).not.toBeNull();

  click(modal!.querySelectorAll("button")[1] as Element);
  await flush();
  expect(container.querySelector('[data-testid="confirm-modal"]')).toBeNull();
  expect(store.get(tabsAtom).map((tab) => tab.value)).toEqual(["an"]);
  expect(mocks.killEngines).not.toHaveBeenCalled();
});

test("closes a non-persistent analysis tab without asking", async () => {
  const { container } = mount([makeTab("an", { type: "analysis" })], "an");
  boardTabOf("an").closeTab("an");
  await flush();
  expect(container.querySelector('[data-testid="confirm-modal"]')).toBeNull();
  expect(mocks.killEngines).toHaveBeenCalledWith("an");
});

test("closeTab ignores null and unknown values", async () => {
  const { store } = mount([makeTab("a")], "a");
  boardTabOf("a").closeTab(null);
  boardTabOf("a").closeTab("missing");
  await flush();
  expect(store.get(tabsAtom)).toHaveLength(1);
  expect(mocks.killEngines).not.toHaveBeenCalled();
});

test("renames a tab and switches selection through the strip's callbacks", async () => {
  const { store, container } = mount([makeTab("a"), makeTab("b")], "a");
  boardTabOf("a").renameTab("a", "Renamed");
  await flush();
  expect(store.get(tabsAtom).find((tab) => tab.value === "a")!.name).toBe("Renamed");
  expect(container.querySelectorAll('[data-testid="board-tab"]')[0].textContent).toBe("Renamed");

  boardTabOf("b").setActiveTab("b");
  await flush();
  expect(store.get(activeTabAtom)).toBe("b");
  const strip = container.querySelectorAll('[data-testid="board-tab"]');
  expect(strip[0].getAttribute("data-selected")).toBe("false");
  expect(strip[1].getAttribute("data-selected")).toBe("true");
});

test("reorders the tabs through the drag-and-drop context", async () => {
  const { store, container } = mount([makeTab("a"), makeTab("b")], "a");
  // Without a destination the reorder is a no-op.
  mocks.onDragEnd!({ source: { index: 0 } });
  await flush();
  expect(store.get(tabsAtom).map((tab) => tab.value)).toEqual(["a", "b"]);

  mocks.onDragEnd!({ source: { index: 0 }, destination: { index: 1 } });
  await flush();
  expect(store.get(tabsAtom).map((tab) => tab.value)).toEqual(["b", "a"]);
  const strip = [...container.querySelectorAll('[data-testid="board-tab"]')].map(
    (element) => element.textContent,
  );
  expect(strip).toEqual(["Tab b", "Tab a"]);
});

test("stores a changed mosaic layout in the windows-state atoms", async () => {
  const playTab = () => makeTab("t-play", { type: "play" });

  // Wide layout: the default node's bottom-right pane disappears once the
  // layout is replaced. The windows-state atoms are module-private, so the
  // rendered mosaic is the observable.
  const wide = mount([playTab()], "t-play");
  await flush();
  expect(wide.container.querySelector("#bottomRight")).not.toBeNull();
  mocks.mosaicOnChange!({
    direction: "column",
    first: "left",
    second: "topRight",
    splitPercentage: 50,
  });
  await flush();
  expect(wide.container.querySelector("#bottomRight")).toBeNull();

  // Compact layout writes to the other atom; the compact default has no
  // bottom-right pane, and a changed node adds one.
  mocks.elementWidth = 800;
  const compact = mount([playTab()], "t-play");
  await flush();
  expect(compact.container.querySelector("#bottomRight")).toBeNull();
  mocks.mosaicOnChange!({
    direction: "row",
    first: "left",
    second: { direction: "column", first: "topRight", second: "bottomRight" },
  });
  await flush();
  expect(compact.container.querySelector("#bottomRight")).not.toBeNull();
});

test("duplicates a tab and seeds the copy from the session store", async () => {
  sessionStorage.setItem("a", JSON.stringify({ version: 0, state: { dirty: false } }));
  const { store } = mount([makeTab("a")], "a");
  boardTabOf("a").duplicateTab("a");
  await flush();
  const tabs = store.get(tabsAtom);
  expect(tabs).toHaveLength(2);
  const copy = tabs.find((tab) => tab.value !== "a");
  expect(copy).toBeDefined();
  expect(store.get(activeTabAtom)).toBe(copy!.value);
  // publish seeds the copy's tree session before placing it (U-50).
  expect(sessionStorage.getItem(copy!.value)).not.toBeNull();
});

test("appends a duplicate when the source has no session tree", async () => {
  const { store } = mount([makeTab("a")], "a");
  boardTabOf("a").duplicateTab("a");
  await flush();
  const tabs = store.get(tabsAtom);
  expect(tabs).toHaveLength(2);
  const copy = tabs.find((tab) => tab.value !== "a");
  expect(copy).toBeDefined();
  expect(store.get(activeTabAtom)).toBe(copy!.value);
  expect(sessionStorage.getItem(copy!.value)).toBeNull();
});

test("cmd+W closes the active tab on macOS", async () => {
  const { store } = mount([makeTab("a"), makeTab("b")], "b");
  window.dispatchEvent(new KeyboardEvent("keydown", { key: "w", metaKey: true }));
  await flush();
  expect(mocks.killEngines).toHaveBeenCalledWith("b");
  expect(store.get(tabsAtom).map((tab) => tab.value)).toEqual(["a"]);
});

test("registers the tab hotkeys and cycles selection", async () => {
  const { store } = mount([makeTab("a"), makeTab("b")], "a");
  const keyMap = store.get(keyMapAtom);
  const latestBindings = () =>
    (mocks.useHotkeys.mock.calls.at(-1)?.[0] ?? []) as [string, () => void][];
  const keys = latestBindings().map(([key]) => key);
  expect(keys).toContain(keyMap.CLOSE_TAB.keys);
  expect(keys).toContain(keyMap.CYCLE_TABS.keys);
  expect(keys).toContain(keyMap.REVERSE_CYCLE_TABS.keys);
  expect(keys).toContain("alt+1");
  expect(keys).toContain("ctrl+9");

  // The handlers close over the active tab from their render, so flush
  // between invocations and always invoke the newest binding.
  const invoke = (key: string) => {
    const binding = latestBindings().find(([bound]) => bound === key);
    if (!binding) throw new Error(`no hotkey binding for ${key}`);
    binding[1]();
  };
  invoke(keyMap.CYCLE_TABS.keys);
  expect(store.get(activeTabAtom)).toBe("b");
  await flush();
  invoke(keyMap.REVERSE_CYCLE_TABS.keys);
  expect(store.get(activeTabAtom)).toBe("a");
  await flush();
  invoke("ctrl+2");
  expect(store.get(activeTabAtom)).toBe("b");

  // The close-tab binding runs the page's own close handler on the active tab.
  invoke(keyMap.CLOSE_TAB.keys);
  await flush();
  expect(mocks.killEngines).toHaveBeenCalledTimes(1);

  // The numbered selects are trivial dispatches into selectTab; invoking
  // every binding pins that none of them throws on the remaining strip.
  for (const [, handler] of latestBindings()) handler();
  await flush();
  const tabs = store.get(tabsAtom);
  expect(tabs.length).toBeGreaterThan(0);
  expect(tabs.some((tab) => tab.value === store.get(activeTabAtom))).toBe(true);
});

test("TabSwitch renders the board view per tab type", async () => {
  const tabs = [
    makeTab("t-new"),
    makeTab("t-play", { type: "play" }),
    makeTab("t-analysis", { type: "analysis" }),
    makeTab("t-puzzles", { type: "puzzles" }),
  ];
  const { store, container } = mount(tabs, "t-new");
  expect(container.querySelector('[data-testid="new-tab-home"]')).not.toBeNull();
  expect(container.querySelector('[data-testid="mosaic"]')).toBeNull();

  for (const [value, testId] of [
    ["t-play", "board-game"],
    ["t-analysis", "board-analysis"],
    ["t-puzzles", "puzzles"],
  ] as const) {
    store.set(activeTabAtom, value);
    await flush();
    expect(container.querySelector(`[data-testid="${testId}"]`)).not.toBeNull();
    expect(container.querySelector('[data-testid="mosaic"]')).not.toBeNull();
  }
});

test("marks the layout compact below the breakpoint", async () => {
  // The width knob is read during render and React bails out on a
  // re-render with identical props, so each width gets a fresh mount.
  mocks.elementWidth = 800;
  const narrow = mount([makeTab("a")], "a");
  await flush();
  expect(narrow.store.get(isCompactLayoutAtom)).toBe(true);

  mocks.elementWidth = 1200;
  const wide = mount([makeTab("a")], "a");
  await flush();
  expect(wide.store.get(isCompactLayoutAtom)).toBe(false);
});

import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import { BoardTab } from "@/components/tabs/BoardTab";
import type { Tab } from "@/utils/tabs";
import { act, click, keydown, render, setInputValue, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  useHotkeys: vi.fn<(bindings: [string, () => void][]) => void>(),
}));

// useToggle and useClickOutside stay real: the menu state and the
// outside-click listener are part of what the tests drive.
vi.mock("@mantine/hooks", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@mantine/hooks")>();
  return { ...actual, useHotkeys: mocks.useHotkeys };
});

// The icons become queryable sentinels — FileIcon picks from the same set.
vi.mock("@tabler/icons-react", () => ({
  IconBook: () => <div data-testid="icon-book" />,
  IconChess: () => <div data-testid="icon-chess" />,
  IconCopy: () => <div data-testid="icon-copy" />,
  IconDatabase: () => <div data-testid="icon-database" />,
  IconEdit: () => <div data-testid="icon-edit" />,
  IconFile: () => <div data-testid="icon-file" />,
  IconPuzzle: () => <div data-testid="icon-puzzle" />,
  IconTrophy: () => <div data-testid="icon-trophy" />,
  IconX: () => <div data-testid="icon-x" />,
  IconZoomCheck: () => <div data-testid="icon-zoom-check" />,
}));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string, options?: { defaultValue?: string }) => options?.defaultValue ?? key,
  }),
}));

const fileOrigin = (fileType: "repertoire" | "game" | "tournament" | "puzzle" | "other") =>
  ({
    kind: "file",
    file: {
      type: "file",
      name: "f.pgn",
      path: "/f.pgn",
      numGames: 1,
      metadata: { type: fileType, tags: [] },
      lastModified: 0,
    },
    gameNumber: 1,
  }) satisfies Tab["gameOrigin"];

function mount(
  options: {
    tabType?: string;
    gameOrigin?: Tab["gameOrigin"];
    selected?: boolean;
  } = {},
) {
  const tab: Tab = {
    name: "Tab.Name",
    value: "tab-1",
    type: (options.tabType ?? "new") as Tab["type"],
    gameOrigin: options.gameOrigin ?? { kind: "none" },
  };
  const callbacks = {
    setActiveTab: vi.fn<(value: string) => void>(),
    closeTab: vi.fn<(value: string) => void>(),
    renameTab: vi.fn<(value: string, name: string) => void>(),
    duplicateTab: vi.fn<(value: string) => void>(),
  };
  const rendered = render(
    <MantineProvider>
      <BoardTab
        tab={tab}
        tabType={options.tabType ?? "new"}
        selected={options.selected ?? true}
        {...callbacks}
      />
    </MantineProvider>,
  );
  // The first div in the container is the tab button; the menu dropdown
  // portals to the body when open.
  return {
    ...callbacks,
    ...rendered,
    tabButton: rendered.container.querySelector("div") as HTMLElement,
  };
}

const f2Handler = () => {
  const bindings = (mocks.useHotkeys.mock.calls.at(-1)?.[0] ?? []) as [string, () => void][];
  const binding = bindings.find(([key]) => key === "F2");
  if (!binding) throw new Error("no F2 binding registered");
  return binding[1];
};

const menuItem = (label: string) =>
  [...document.body.querySelectorAll("*")].find(
    (element) => element.textContent === label,
  ) as HTMLElement;

test("shows the tab name and closes through the inline button", () => {
  const { closeTab, container, tabButton } = mount();
  expect(container.textContent).toContain("Tab.Name");
  click(tabButton.querySelector('[data-testid="icon-x"]') as Element);
  expect(closeTab).toHaveBeenCalledWith("tab-1");
});

test("selects on a primary pointer-down and closes on middle click", () => {
  const { setActiveTab, closeTab, tabButton } = mount();
  act(() => tabButton.dispatchEvent(new PointerEvent("pointerdown", { button: 0, bubbles: true })));
  expect(setActiveTab).toHaveBeenCalledWith("tab-1");
  act(() => tabButton.dispatchEvent(new MouseEvent("auxclick", { button: 1, bubbles: true })));
  expect(closeTab).toHaveBeenCalledWith("tab-1");
});

test("opens the context menu and runs its items", async () => {
  const { duplicateTab, closeTab, container, tabButton } = mount();
  act(() => tabButton.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true })));
  // Mantine mounts portal content on a later macrotask.
  await waitFor(() => expect(menuItem("Duplicate Tab")).toBeDefined());
  click(menuItem("Duplicate Tab"));
  expect(duplicateTab).toHaveBeenCalledWith("tab-1");
  click(menuItem("Close Tab"));
  expect(closeTab).toHaveBeenCalledWith("tab-1");
  click(menuItem("Rename Tab"));
  expect(container.querySelector("input")).not.toBeNull();
});

test("double-click starts renaming, focuses the input, and Enter commits", () => {
  const { renameTab, container, tabButton } = mount();
  act(() => tabButton.dispatchEvent(new MouseEvent("dblclick", { bubbles: true })));
  const input = container.querySelector("input") as HTMLInputElement;
  expect(input).not.toBeNull();
  expect(document.activeElement).toBe(input);

  setInputValue(input, "New Name");
  expect(renameTab).toHaveBeenCalledWith("tab-1", "New Name");
  keydown(input, "Enter");
  expect(container.querySelector("input")).toBeNull();
});

test("F2 renames only the selected tab", () => {
  const unselected = mount({ selected: false });
  act(() => f2Handler()());
  expect(unselected.container.querySelector("input")).toBeNull();

  const selected = mount({ selected: true });
  act(() => f2Handler()());
  expect(selected.container.querySelector("input")).not.toBeNull();
});

test("clicking outside closes the menu and stops renaming", () => {
  const { container, tabButton } = mount();
  act(() => tabButton.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true })));
  act(() => tabButton.dispatchEvent(new MouseEvent("dblclick", { bubbles: true })));
  expect(container.querySelector("input")).not.toBeNull();

  act(() => document.body.dispatchEvent(new MouseEvent("mousedown", { bubbles: true })));
  expect(container.querySelector("input")).toBeNull();
  expect(menuItem("Duplicate Tab")).toBeUndefined();
});

test("shows the type icon for every tab shape", () => {
  const cases: { options: Parameters<typeof mount>[0]; testId: string | null }[] = [
    { options: { tabType: "puzzles" }, testId: "icon-puzzle" },
    { options: { tabType: "play" }, testId: "icon-chess" },
    // A database origin outranks the analysis tab type.
    {
      options: { tabType: "analysis", gameOrigin: { kind: "database", database: "db", gameId: 1 } },
      testId: "icon-database",
    },
    { options: { gameOrigin: fileOrigin("game") }, testId: "icon-chess" },
    { options: { gameOrigin: fileOrigin("other") }, testId: "icon-file" },
    { options: { tabType: "analysis" }, testId: "icon-zoom-check" },
    { options: { tabType: "new" }, testId: null },
  ];
  for (const { options, testId } of cases) {
    const { container } = mount(options);
    const present = container.querySelector(
      testId
        ? `[data-testid="${testId}"]`
        : '[data-testid="icon-zoom-check"], [data-testid="icon-puzzle"], [data-testid="icon-database"]',
    );
    expect(present !== null).toBe(testId !== null);
  }
});

import { MantineProvider } from "@mantine/core";
import { beforeEach, expect, test, vi } from "vitest";
import TopBar from "@/components/TopBar";
import { act, click, flush, render, text } from "@/tests/harness";

const appWindow = vi.hoisted(() => ({
  isMaximized: vi.fn<() => Promise<boolean>>(),
  onResized: vi.fn<(cb: () => void) => Promise<() => void>>(),
  minimize: vi.fn<() => void>(),
  toggleMaximize: vi.fn<() => void>(),
  close: vi.fn<() => void>(),
}));

vi.mock("@tauri-apps/api/webviewWindow", () => ({
  getCurrentWebviewWindow: () => appWindow,
}));

const MENU = [
  {
    label: "File",
    options: [
      { label: "New", shortcut: "Ctrl+N", action: vi.fn() },
      { label: "divider" },
      { label: "Quit", action: vi.fn() },
    ],
  },
  { label: "Help", options: [{ label: "About", action: vi.fn() }] },
];

function mount(maximized = false) {
  const unlisten = vi.fn();
  appWindow.isMaximized.mockResolvedValue(maximized);
  appWindow.onResized.mockResolvedValue(unlisten);

  const rendered = render(
    <MantineProvider>
      <TopBar menuActions={MENU} />
    </MantineProvider>,
  );
  return { ...rendered, unlisten };
}

function icon(container: HTMLElement, title: string): Element {
  const svg = Array.from(container.querySelectorAll("svg")).find(
    (el) => el.querySelector("title")?.textContent === title,
  );
  const center = svg?.parentElement;
  if (!center) throw new Error(`icon "${title}" not found`);
  return center;
}

function iconPath(container: HTMLElement, title: string): string {
  const svg = Array.from(container.querySelectorAll("svg")).find(
    (el) => el.querySelector("title")?.textContent === title,
  );
  const path = svg?.querySelector("path");
  if (!path) throw new Error(`icon "${title}" not found`);
  return path.getAttribute("d") ?? "";
}

beforeEach(() => {
  vi.clearAllMocks();
});

test("renders one menu button per group", async () => {
  const { container } = mount();
  await flush();

  expect(text(container)).toContain("File");
  expect(text(container)).toContain("Help");
});

test("menu items render in a dropdown and fire their actions", async () => {
  const { container } = mount();
  await flush();

  const fileButton = Array.from(container.querySelectorAll("button")).find(
    (b) => b.textContent?.trim() === "File",
  ) as HTMLButtonElement;
  click(fileButton);
  await flush();

  const newItem = Array.from(document.body.querySelectorAll("[role=menuitem]")).find((b) =>
    b.textContent?.includes("New"),
  ) as HTMLElement;
  click(newItem);
  expect(MENU[0].options[0].action).toHaveBeenCalledTimes(1);

  // clicking an item closes the dropdown; reopen and click the second action item
  click(fileButton);
  await flush();
  const quit = Array.from(document.body.querySelectorAll("[role=menuitem]")).find((b) =>
    b.textContent?.includes("Quit"),
  ) as HTMLElement;
  click(quit);
  expect(MENU[0].options[2].action).toHaveBeenCalledTimes(1);
});

test("shortcut text renders next to its menu item", async () => {
  const { container } = mount();
  await flush();

  const fileButton = Array.from(container.querySelectorAll("button")).find(
    (b) => b.textContent?.trim() === "File",
  ) as HTMLButtonElement;
  click(fileButton);
  await flush();

  const newItem = Array.from(document.body.querySelectorAll("[role=menuitem]")).find((b) =>
    b.textContent?.includes("New"),
  ) as HTMLElement;
  expect(newItem.textContent).toContain("Ctrl+N");
});

test("minimize, toggle-maximize and close call the window methods", async () => {
  const { container } = mount();
  await flush();

  click(icon(container, "Minimize"));
  expect(appWindow.minimize).toHaveBeenCalledTimes(1);

  click(icon(container, "Maximize"));
  expect(appWindow.toggleMaximize).toHaveBeenCalledTimes(1);

  click(icon(container, "Close"));
  expect(appWindow.close).toHaveBeenCalledTimes(1);
});

test("shows the restore icon when the window is maximized", async () => {
  const { container } = mount(true);
  await flush();

  expect(icon(container, "Restore")).toBeTruthy();
  // restore draws two overlapping squares, maximize draws one
  expect(iconPath(container, "Restore")).toMatch(/^M5\.08496/);
});

test("shows the maximize icon when the window is not maximized", async () => {
  const { container } = mount(false);
  await flush();

  expect(icon(container, "Maximize")).toBeTruthy();
  expect(iconPath(container, "Maximize")).toMatch(/^M2 4\.5/);
});

test("re-checks maximized state on window resize", async () => {
  const { container } = mount();
  await flush();

  expect(appWindow.isMaximized).toHaveBeenCalledTimes(1);

  const resizeCallback = appWindow.onResized.mock.calls[0][0] as () => void;
  appWindow.isMaximized.mockResolvedValue(true);
  act(() => resizeCallback());
  await flush();

  expect(appWindow.isMaximized).toHaveBeenCalledTimes(2);
  expect(icon(container, "Restore")).toBeTruthy();
});

test("unlistens from resize on unmount", async () => {
  const { unmount, unlisten } = mount();
  await flush();

  unmount();
  await flush();

  expect(unlisten).toHaveBeenCalledTimes(1);
});

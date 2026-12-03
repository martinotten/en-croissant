import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { expect, test, vi } from "vitest";
import NewTabHome from "@/components/tabs/NewTabHome";
import { commands } from "@/bindings";
import { recentFilesAtom } from "@/adapters/session/recentFiles";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { click, flush, render, text, waitFor } from "@/tests/harness";

const navigate = vi.hoisted(() => vi.fn<(options: { to: string }) => void>());
const createTab = vi.hoisted(() =>
  vi.fn<(options: unknown) => Promise<string>>().mockResolvedValue("new-tab"),
);

vi.mock("@tanstack/react-router", () => ({ useNavigate: () => navigate }));
vi.mock("@/utils/tabs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/tabs")>()),
  createTab,
}));
vi.mock("@/components/tabs/ImportModal", () => ({
  default: ({ openModal }: { openModal: boolean }) => (
    <div>{openModal ? "import-open" : "import-closed"}</div>
  ),
}));
vi.mock("@/components/tabs/CreateRepertoireModal", () => ({
  default: ({ opened }: { opened: boolean }) => (
    <div>{opened ? "repertoire-open" : "repertoire-closed"}</div>
  ),
}));
vi.mock("@/bindings", () => ({
  commands: {
    fileExists: vi.fn<(path: string) => Promise<unknown>>(),
    readGames: vi.fn<(path: string, a: number, b: number) => Promise<unknown>>(),
    countPgnGames: vi.fn<(path: string) => Promise<unknown>>(),
  },
}));

const ok = <T,>(data: T) => ({ status: "ok", data });

function mount(
  recent: { name: string; path: string; type: "game" | "repertoire"; lastOpened: number }[] = [],
  { missing = false }: { missing?: boolean } = {},
) {
  localStorage.clear();
  const store = createStore();
  store.set(tabsAtom, [
    { name: "Tab 1", value: "tab-1", type: "new", gameOrigin: { kind: "none" } },
  ]);
  store.set(activeTabAtom, "tab-1");
  store.set(recentFilesAtom, recent);

  vi.mocked(commands.fileExists).mockImplementation(() => Promise.resolve(ok(!missing) as never));

  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <NewTabHome id="tab-1" />
      </Provider>
    </MantineProvider>,
  );
  return { store, container };
}

function button(container: HTMLElement, label: string) {
  return [...container.querySelectorAll("button")].find((candidate) =>
    (candidate.textContent ?? "").includes(label),
  ) as HTMLButtonElement;
}

test("offers the five starting points", () => {
  const { container } = mount();

  const visible = text(container);
  for (const title of [
    "Home.Card.PlayChess.Title",
    "Home.Card.AnalysisBoard.Title",
    "Home.Card.NewRepertoire.Title",
    "Home.Card.ImportGame.Title",
    "Home.Card.Puzzle.Title",
  ]) {
    expect(visible).toContain(title);
  }
});

test("turns the tab into a play tab", () => {
  const { store, container } = mount();

  click(button(container, "Home.Card.PlayChess.Button"));

  expect(store.get(tabsAtom)[0].type).toBe("play");
  expect(store.get(tabsAtom)[0].name).toBe("Home.NewGame");
});

test("turns the tab into an analysis tab", () => {
  const { store, container } = mount();

  click(button(container, "Home.Card.AnalysisBoard.Button"));

  expect(store.get(tabsAtom)[0].type).toBe("analysis");
});

test("turns the tab into a puzzle tab", () => {
  const { store, container } = mount();

  click(button(container, "Home.Card.Puzzle.Button"));

  expect(store.get(tabsAtom)[0].type).toBe("puzzles");
});

test("opens the import modal from its card", () => {
  const { container } = mount();

  click(button(container, "Home.Card.ImportGame.Button"));

  expect(text(container)).toContain("import-open");
});

test("opens the repertoire modal from its card", () => {
  const { container } = mount();

  click(button(container, "Home.Card.NewRepertoire.Button"));

  expect(text(container)).toContain("repertoire-open");
});

test("says so when there are no recent files", () => {
  const { container } = mount();

  expect(text(container)).toContain("Home.RecentFiles.NoRecentFiles");
});

test("lists recent files without their pgn suffix", () => {
  const { container } = mount([
    { name: "game.pgn", path: "/game.pgn", type: "game", lastOpened: Date.now() },
  ]);

  const row = container.querySelector("[class*=recentFileRow]");
  expect(row).toBeTruthy();
  expect(row?.textContent).toContain("game");
  expect(row?.textContent).not.toContain("game.pgn");
  expect(text(container)).not.toContain("NoRecentFiles");
});

test("forgets recent files that no longer exist", async () => {
  const { store } = mount(
    [{ name: "gone.pgn", path: "/gone.pgn", type: "game", lastOpened: Date.now() }],
    { missing: true },
  );

  await waitFor(() => expect(store.get(recentFilesAtom)).toHaveLength(0));
});

test("keeps recent files that are still on disk", async () => {
  const { store } = mount([
    { name: "here.pgn", path: "/here.pgn", type: "game", lastOpened: Date.now() },
  ]);

  await waitFor(() => expect(commands.fileExists).toHaveBeenCalledWith("/here.pgn"));
  await flush();
  expect(store.get(recentFilesAtom)).toHaveLength(1);
});

test("opens a recent file in a new analysis tab", async () => {
  const { container } = mount([
    { name: "game.pgn", path: "/game.pgn", type: "game", lastOpened: Date.now() },
  ]);
  vi.mocked(commands.readGames).mockImplementation(() =>
    Promise.resolve(ok(['[Event "x"]']) as never),
  );
  vi.mocked(commands.countPgnGames).mockImplementation(() => Promise.resolve(ok(1) as never));

  click(button(container, "game"));

  await waitFor(() => expect(createTab).toHaveBeenCalledTimes(1));
  const options = createTab.mock.calls[0][0] as {
    pgn: string;
    tab: { name: string; type: string };
    gameOrigin: { kind: string };
  };
  expect(options.pgn).toBe('[Event "x"]');
  expect(options.tab).toEqual({ name: "game.pgn", type: "analysis" });
  expect(options.gameOrigin.kind).toBe("file");
  expect(navigate).toHaveBeenCalledWith({ to: "/" });
});

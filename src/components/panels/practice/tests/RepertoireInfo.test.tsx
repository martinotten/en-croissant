import { MantineProvider } from "@mantine/core";
import { createStore, Provider, type WritableAtom } from "jotai";
import { createTreeStore } from "@/state/store/tree";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { expect, test, vi } from "vitest";
import { render, text, waitFor } from "@/tests/harness";
import RepertoireInfo from "../RepertoireInfo";

const searchPosition = vi.hoisted(() => vi.fn<() => Promise<[never[], never]>>());
const computeTreeCoverage = vi.hoisted(() =>
  vi.fn<
    () => Promise<{
      coverageMap: Map<string, number>;
      gamesMap: Map<string, number>;
      missingGamesMap: Map<string, number>;
    }>
  >(),
);

vi.mock("@/utils/db", () => ({ searchPosition }));
vi.mock("@/utils/repertoire", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/utils/repertoire")>();
  return {
    ...actual,
    computeTreeCoverage,
    findNextGap: vi.fn(() => null),
    findBiggestGap: vi.fn(() => null),
  };
});
vi.mock("@/state/atoms/databases", async () => {
  const { atom } = await import("jotai");
  return { referenceDbAtom: atom(null as string | null) };
});
vi.mock("@/state/atoms/tabs", async () => {
  const { atom } = await import("jotai");
  return { currentTabAtom: atom({ value: "board" }) };
});
vi.mock("@/state/atoms/practice", async () => {
  const { atom } = await import("jotai");
  return { coverageMinGamesAtom: atom(10) };
});

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (k: string) => k }),
}));

async function mount(referenceDb: string | null = "/db.sqlite") {
  const { referenceDbAtom } = await import("@/state/atoms/databases");
  const store = createStore();
  store.set(
    referenceDbAtom as unknown as WritableAtom<string | null, [string | null], void>,
    referenceDb,
  );
  const treeStore = createTreeStore();
  searchPosition.mockResolvedValue([[], {} as never]);
  computeTreeCoverage.mockResolvedValue({
    coverageMap: new Map(),
    gamesMap: new Map(),
    missingGamesMap: new Map(),
  });
  const rendered = render(
    <MantineProvider>
      <Provider store={store}>
        <TreeStateContext.Provider value={treeStore}>
          <RepertoireInfo />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { treeStore, ...rendered };
}

test("shows the no-reference-database message", async () => {
  const { container } = await mount(null);
  expect(text(container)).toContain("Board.Practice.Build.NoRefDb");
});

test("renders the moves view once the openings load", async () => {
  const { container } = await mount();
  await waitFor(() => expect(searchPosition).toHaveBeenCalled());
  await waitFor(() => expect(text(container)).toContain("Board.Practice.Build.NoMovesFound"));
});

test("renders the empty-tree presets paper", async () => {
  const { container } = await mount();
  await waitFor(() => expect(text(container)).toContain("Board.Practice.Build.Presets"));
});

test("clicking a preset plays the moves and marks the start", async () => {
  const { container, treeStore } = await mount();
  await waitFor(() => expect(text(container)).toContain("Board.Practice.Build.Presets"));

  const button = [...container.querySelectorAll("button")].find(
    (b) => b.textContent === "Italian Game",
  ) as HTMLButtonElement;
  button.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));

  await waitFor(() => expect(treeStore.getState().root.children.length).toBeGreaterThan(0));
  expect(treeStore.getState().headers.start).toBeDefined();
});

test("renders the mark-start paper once the tree has a child", async () => {
  const { container, treeStore } = await mount();
  treeStore.getState().makeMove({ payload: "e4" });
  await waitFor(() => expect(text(container)).toContain("Board.Practice.MarkStart"));
});

test("renders the before-start paper when the position is before the start", async () => {
  const { container, treeStore } = await mount();
  treeStore.getState().makeMove({ payload: "e4" });
  treeStore.setState({
    ...treeStore.getState(),
    headers: { ...treeStore.getState().headers, start: [0] },
    position: [],
  });
  await waitFor(() => expect(text(container)).toContain("Board.Practice.Build.BeforeStart"));
});

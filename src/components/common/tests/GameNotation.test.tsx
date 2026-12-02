import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { afterEach, expect, test, vi } from "vitest";
import GameNotation from "@/components/common/GameNotation";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { currentShowCommentsAtom } from "@/state/atoms/notationView";
import { tableViewAtom } from "@/state/atoms/preferences/notation";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { createTreeStore, type TreeStore } from "@/state/store/tree";
import { click, render, text } from "@/tests/harness";

vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "macos" }));

type Options = {
  tableView?: boolean;
  showComments?: boolean;
  rootComment?: string;
  result?: string;
};

function mount(moves: string[], options: Options = {}) {
  localStorage.clear();
  const treeStore: TreeStore = createTreeStore();
  treeStore.getState().makeMoves({ payload: moves });
  const state = treeStore.getState();
  treeStore.setState({
    root: { ...state.root, comment: options.rootComment ?? "" },
    headers: { ...state.headers, result: (options.result ?? "*") as "1-0" },
  });

  const store = createStore();
  store.set(tabsAtom, [
    { name: "Tab 1", value: "tab-1", type: "analysis", gameOrigin: { kind: "none" } },
  ]);
  store.set(activeTabAtom, "tab-1");
  store.set(tableViewAtom, options.tableView ?? false);
  store.set(currentShowCommentsAtom, options.showComments ?? true);

  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <TreeStateContext.Provider value={treeStore}>
          <GameNotation topBar />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );

  return { container, store, treeStore };
}

function moveButton(container: HTMLElement, label: string) {
  return [...container.querySelectorAll("button")].find(
    (button) => button.textContent === label,
  ) as HTMLButtonElement | undefined;
}

afterEach(() => localStorage.clear());

test("writes the main line with move numbers and piece symbols", () => {
  const { container } = mount(["e4", "e5", "Nf3", "Nc6"]);

  const notation = text(container);
  for (const part of ["1.", "e4", "e5", "2.", "♘f3", "♘c6"]) {
    expect(notation).toContain(part);
  }
});

test("renders the notation as a table when the table view is on", () => {
  const { container } = mount(["e4", "e5", "Nf3", "Nc6"], { tableView: true });

  const rows = [...container.querySelectorAll("tbody tr")];
  expect(rows).toHaveLength(2);
  expect(rows[0].textContent).toContain("1");
  expect(rows[0].textContent).toContain("e4");
  expect(rows[1].textContent).toContain("♘c6");
});

test("shows the outcome of the game", () => {
  const { container } = mount(["e4"], { result: "1-0" });

  const visible = text(container);
  expect(visible).toContain("1-0");
  expect(visible).toContain("White wins");
});

test("names the winner for a black win", () => {
  const { container } = mount(["e4"], { result: "0-1" });

  expect(text(container)).toContain("Black wins");
});

test("explains a draw", () => {
  const { container } = mount(["e4"], { result: "1/2-1/2" });

  expect(text(container)).toContain("Draw");
});

test("shows comments only while they are enabled", () => {
  const withComments = mount(["e4"], { rootComment: "Opening comment" });
  expect(text(withComments.container)).toContain("Opening comment");

  const without = mount(["e4"], { rootComment: "Opening comment", showComments: false });
  expect(text(without.container)).not.toContain("Opening comment");
});

test("jumps to the clicked move", () => {
  const { container, treeStore } = mount(["e4", "e5", "Nf3"]);

  const e4 = moveButton(container, "e4");
  expect(e4).toBeDefined();
  click(e4 as HTMLButtonElement);

  expect(treeStore.getState().position).toEqual([0]);
});

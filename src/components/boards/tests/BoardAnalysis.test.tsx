import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import BoardAnalysis from "@/components/boards/BoardAnalysis";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { createTreeStore } from "@/state/store/tree";
import { currentTabSelectedAtom } from "@/state/atoms/boardView";
import { autoSaveAtom } from "@/state/atoms/preferences/app";
import { activeTabAtom, currentTabAtom, tabsAtom } from "@/state/atoms/tabs";
import type { Tab } from "@/application/tabs/types";
import { click, keydown, render } from "@/tests/harness";
import { writeTextFile } from "@tauri-apps/plugin-fs";

vi.mock("@tanstack/react-router", () => ({
  useLoaderData: () => ({ documentDir: "/docs" }),
}));
vi.mock("@tauri-apps/plugin-fs", () => ({ writeTextFile: vi.fn<() => Promise<void>>() }));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));
vi.mock("@/utils/tabs", async (importOriginal) => {
  const original = await importOriginal<typeof import("@/utils/tabs")>();
  return { ...original, saveToFile: vi.fn<() => Promise<boolean>>() };
});

// Heavy children are out of scope; replace with stable stubs.
vi.mock("@/components/boards/Board", () => ({ default: () => <div data-testid="board" /> }));
vi.mock("@/components/boards/EvalListener", () => ({ default: () => null }));
vi.mock("@/components/boards/BoardControls", () => ({
  default: () => <div data-testid="board-controls" />,
}));
vi.mock("@/components/boards/EditingCard", () => ({
  default: () => <div data-testid="editing-card" />,
}));
vi.mock("@/components/common/DetachedEval", () => ({ default: () => null }));
vi.mock("@/components/common/GameNotation", () => ({
  default: () => <div data-testid="notation" />,
}));
vi.mock("@/components/common/MoveControls", () => ({ default: () => null }));
vi.mock("@/components/panels/analysis/AnalysisPanel", () => ({
  default: () => <div data-testid="analysis" />,
}));
vi.mock("@/components/panels/annotation/AnnotationPanel", () => ({
  default: () => <div data-testid="annotate" />,
}));
vi.mock("@/components/panels/database/DatabasePanel", () => ({
  default: () => <div data-testid="database" />,
}));
vi.mock("@/components/panels/info/InfoPanel", () => ({
  default: ({ addGame }: { addGame?: () => void }) => <button onClick={addGame}>add game</button>,
}));
vi.mock("@/components/panels/practice/PracticePanel", () => ({
  default: () => <div data-testid="practice" />,
}));

import { saveToFile } from "@/utils/tabs";
const saveToFileMock = vi.mocked(saveToFile);
const writeTextFileMock = vi.mocked(writeTextFile);

function portals() {
  for (const id of ["left", "topRight", "bottomRight"]) {
    const el = document.createElement("div");
    el.id = id;
    document.body.appendChild(el);
  }
}

function removePortals() {
  for (const id of ["left", "topRight", "bottomRight"]) document.getElementById(id)?.remove();
}

function fileTab(
  overrides: Partial<
    Tab["gameOrigin"] extends infer O
      ? O extends { kind: "file"; file: infer F }
        ? Partial<F>
        : never
      : never
  > = {},
): Tab {
  return {
    name: "Repertoire",
    value: "tab-1",
    type: "play",
    gameOrigin: {
      kind: "file",
      file: {
        type: "file",
        name: "rep.pgn",
        path: "/docs/rep.pgn",
        numGames: 1,
        metadata: { type: "repertoire", tags: [] },
        lastModified: 0,
        ...overrides,
      },
      gameNumber: 0,
    },
  };
}

function mount(options: { tab?: Tab; editing?: boolean } = {}) {
  portals();
  const jotai = createStore();
  if (options.tab) {
    jotai.set(tabsAtom, [options.tab]);
    jotai.set(activeTabAtom, options.tab.value);
  }
  const tree = createTreeStore();
  const rendered = render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <BoardAnalysis />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { ...rendered, jotai, tree };
}

beforeEach(() => {
  localStorage.clear();
  saveToFileMock.mockClear();
  writeTextFileMock.mockClear();
});

afterEach(() => removePortals());

test("annotation hotkey toggles the brilliant annotation on the current node", () => {
  const { tree } = mount();

  keydown(document.body, "1");
  expect(tree.getState().currentNode().annotations).toContain("!!");

  keydown(document.body, "1");
  expect(tree.getState().currentNode().annotations).not.toContain("!!");
});

test("tab hotkeys switch the right-hand tab selection", () => {
  const { jotai } = mount();

  keydown(document.body, "b");
  expect(jotai.get(currentTabSelectedAtom)).toBe("database");

  keydown(document.body, "i");
  expect(jotai.get(currentTabSelectedAtom)).toBe("info");
});

test("SAVE_FILE hotkey saves through the user-save path", () => {
  mount();

  keydown(document.body, "s", { ctrlKey: true });

  expect(saveToFileMock).toHaveBeenCalledTimes(1);
  expect(saveToFileMock.mock.calls[0][0]).toMatchObject({ dir: "/docs", isUserSave: true });
});

test("CLEAR_SHAPES hotkey clears shapes on the current node", () => {
  const { tree } = mount();
  tree.setState({
    root: { ...tree.getState().root, shapes: [{ type: "arrow", orig: "e2", dest: "e4" } as never] },
  });

  keydown(document.body, "l", { ctrlKey: true });

  expect(tree.getState().root.shapes).toEqual([]);
});

test("addGame bumps the game counter and appends a fresh PGN", () => {
  const tab = fileTab();
  const { jotai, tree, container } = mount({ tab });

  const addGameButton = Array.from(document.querySelectorAll("#topRight button")).find(
    (b) => b.textContent === "add game",
  ) as HTMLElement;
  click(addGameButton);

  const origin = jotai.get(currentTabAtom)?.gameOrigin;
  expect(origin).toMatchObject({ kind: "file", gameNumber: 1 });
  if (origin?.kind !== "file") throw new Error("expected file origin");
  expect(origin.file.numGames).toBe(2);
  expect(tree.getState().dirty).toBe(false);
  expect(writeTextFileMock).toHaveBeenCalledWith(
    "/docs/rep.pgn",
    expect.stringContaining("[Event"),
    { append: true },
  );
});

test("auto-save fires when a persistent origin is dirty and the preference is on", () => {
  const tab = fileTab();
  const { tree, jotai } = mount({ tab });
  jotai.set(autoSaveAtom, true);
  tree.setState({ dirty: true });

  return import("@/tests/harness")
    .then(({ flush }) => flush())
    .then(() => {
      expect(saveToFileMock).toHaveBeenCalled();
    });
});

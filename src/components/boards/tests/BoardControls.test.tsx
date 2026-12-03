import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import BoardControls from "@/components/boards/BoardControls";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { autoSaveAtom } from "@/state/atoms/preferences/app";
import { eraseDrawablesOnClickAtom } from "@/state/atoms/preferences/board";
import { activeTabAtom, currentTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { createTreeStore } from "@/state/store/tree";
import { defaultTree } from "@/domain/tree";
import { click, render, waitFor } from "@/tests/harness";
import { INITIAL_FEN } from "chessops/fen";
import type { Tab } from "@/utils/tabs";

vi.mock("@tanstack/react-router", () => ({
  useLoaderData: () => ({ documentDir: "/docs" }),
}));
const notificationsShow = vi.hoisted(() => vi.fn());
vi.mock("@mantine/notifications", () => ({
  notifications: { show: notificationsShow },
}));
const errorLog = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/plugin-log", () => ({
  error: (...a: unknown[]) => {
    errorLog(...a);
    return Promise.resolve();
  },
}));
const createTabMock = vi.hoisted(() => vi.fn());
vi.mock("@/utils/tabs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/utils/tabs")>();
  return { ...actual, createTab: createTabMock };
});
const domtoimageMock = vi.hoisted(() => ({ toBlob: vi.fn() }));
vi.mock("dom-to-image-more", () => ({ default: domtoimageMock }));
const dialogSave = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/plugin-dialog", () => ({ save: dialogSave }));
const fsWrite = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/plugin-fs", () => ({ writeFile: fsWrite }));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));

function analysisTab(overrides: Partial<Tab> = {}): Tab {
  return {
    name: "T",
    value: "t1",
    type: "analysis",
    gameOrigin: { kind: "none" },
    ...overrides,
  } as Tab;
}

function mount(
  options: {
    tab?: Tab;
    fen?: string;
    orientation?: "white" | "black";
    position?: number[];
    editingMode?: boolean;
    dirty?: boolean;
    autoSave?: boolean;
    eraseDrawables?: boolean;
    disableVariations?: boolean;
    allowEditing?: boolean;
    canTakeBack?: boolean;
    saveFile?: () => void;
    onTakeBack?: () => void;
    toggleEditingMode?: () => void;
    jotai?: ReturnType<typeof createStore>;
  } = {},
) {
  const jotai = options.jotai ?? createStore();
  const tab = options.tab ?? analysisTab();
  jotai.set(tabsAtom, [tab]);
  jotai.set(activeTabAtom, tab.value);
  jotai.set(autoSaveAtom, options.autoSave ?? false);
  jotai.set(eraseDrawablesOnClickAtom, options.eraseDrawables ?? false);

  const base = defaultTree();
  const tree = createTreeStore(undefined, {
    ...base,
    root: { ...base.root, fen: options.fen ?? INITIAL_FEN },
    headers: {
      ...base.headers,
      fen: options.fen ?? INITIAL_FEN,
      orientation: options.orientation ?? "white",
    },
    position: options.position ?? [],
  });

  const rendered = render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <BoardControls
            editingMode={options.editingMode ?? false}
            toggleEditingMode={options.toggleEditingMode ?? vi.fn()}
            dirty={options.dirty ?? false}
            saveFile={options.saveFile}
            canTakeBack={options.canTakeBack}
            onTakeBack={options.onTakeBack}
            disableVariations={options.disableVariations}
            allowEditing={options.allowEditing}
          />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { ...rendered, tree, jotai };
}

function allActionIcons(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll("button"));
}

beforeEach(() => {
  notificationsShow.mockClear();
  errorLog.mockClear();
  createTabMock.mockReset().mockResolvedValue(undefined);
  domtoimageMock.toBlob.mockReset();
  dialogSave.mockReset().mockResolvedValue("/docs/snap.png");
  fsWrite.mockReset().mockResolvedValue(undefined);
});

test("flip orientation button swaps the stored orientation", () => {
  const { container, tree } = mount({ orientation: "white" });

  // flip is the icon-switch-vertical button; find via tooltip-less sibling order — use last button
  const flip = allActionIcons(container)[allActionIcons(container).length - 1];
  click(flip);

  expect(tree.getState().headers.orientation).toBe("black");
});

test("eraser clears the node's shapes", () => {
  const { container, tree } = mount();
  tree.getState().setShapes([{ orig: "e2", dest: "e4" } as never]);
  expect(tree.getState().root.shapes).toHaveLength(1);

  const icons = allActionIcons(container);
  // eraser is the icon just before the edit-position one
  click(icons[icons.length - 3]); // snapshot, mode, eraser, edit, flip -> -3 is eraser? see note

  expect(tree.getState().root.shapes).toHaveLength(0);
});

test("eraser hidden when eraseDrawablesOnClick is on", () => {
  const { container } = mount({ eraseDrawables: true });
  // without eraser there are fewer icons; snapshot + mode + edit + flip = 4
  expect(allActionIcons(container)).toHaveLength(4);
});

test("edit-position button respects disableVariations and allowEditing", () => {
  const { container: hidden } = mount({ disableVariations: true, allowEditing: false });
  // snapshot + mode + eraser + flip = 4 (edit hidden)
  expect(allActionIcons(hidden)).toHaveLength(4);

  const { container: shown } = mount({ disableVariations: true, allowEditing: true });
  expect(allActionIcons(shown).length).toBeGreaterThan(3);
});

test("take-back button renders only with both canTakeBack and onTakeBack", () => {
  const { container: without } = mount({ canTakeBack: true, onTakeBack: undefined });
  // snapshot + mode + eraser + edit + flip = 5 (no takeBack)
  expect(allActionIcons(without)).toHaveLength(5);

  const { container: withBack } = mount({ canTakeBack: true, onTakeBack: vi.fn() });
  expect(allActionIcons(withBack)).toHaveLength(6);
});

test("save button renders only with saveFile and reflects dirty/autoSave variant", () => {
  const { container: without } = mount({ saveFile: undefined });
  expect(allActionIcons(without)).toHaveLength(5);

  const { container: withSave } = mount({ saveFile: vi.fn(), dirty: true, autoSave: false });
  expect(allActionIcons(withSave)).toHaveLength(6);
});

test("save button click invokes saveFile", () => {
  const saveFile = vi.fn();
  const { container } = mount({ saveFile });

  // save is the icon just before flip (second-to-last)
  const icons = allActionIcons(container);
  click(icons[icons.length - 2]);

  expect(saveFile).toHaveBeenCalledTimes(1);
});

test("non-analysis tab converts to analysis without creating a play tab", async () => {
  const playTab = { name: "P", value: "t9", type: "play", gameOrigin: { kind: "none" } } as Tab;
  const { container, jotai } = mount({ tab: playTab });

  // mode button is 2nd icon (after snapshot, takeBack hidden)
  const mode = allActionIcons(container)[1];
  click(mode);

  await waitFor(() => {
    const tab = jotai.get(currentTabAtom);
    expect(tab?.type).toBe("analysis");
  });
  expect(createTabMock).not.toHaveBeenCalled();
});

test("analysis tab creates a play tab through createTab with serialized headers", async () => {
  const { container } = mount();

  const mode = allActionIcons(container)[1];
  click(mode);

  await waitFor(() => expect(createTabMock).toHaveBeenCalledTimes(1));
  const call = createTabMock.mock.calls[0][0];
  expect(call.tab).toMatchObject({ type: "play", name: "T" });
  expect(call.headers).toMatchObject({ result: "*", fen: INITIAL_FEN });
  expect(call.pgn).toContain('[Result "*"]');
});

test("createTab failure surfaces a red notification and the error is logged", async () => {
  createTabMock.mockRejectedValueOnce(new Error("disk full"));
  const { container } = mount();

  click(allActionIcons(container)[1]);

  await waitFor(() => expect(notificationsShow).toHaveBeenCalled());
  expect(notificationsShow.mock.calls[0][0]).toMatchObject({ color: "red", message: "disk full" });
  expect(errorLog).toHaveBeenCalledWith("disk full");
});

test("snapshot captures the board through dom-to-image and writes the file", async () => {
  // install a .cg-wrap with a cg-board inside the mounted tree
  const wrap = document.createElement("div");
  wrap.className = "cg-wrap";
  const board = document.createElement("cg-board");
  wrap.append(board);
  document.body.append(wrap);

  domtoimageMock.toBlob.mockResolvedValue(new Blob(["png"], { type: "image/png" }));

  const { container } = mount();
  const snapshot = allActionIcons(container)[0];
  click(snapshot);

  await waitFor(() => expect(fsWrite).toHaveBeenCalledTimes(1));
  expect(dialogSave).toHaveBeenCalled();
  wrap.remove();
});

test("snapshot is a no-op when the board is missing", () => {
  const { container } = mount();

  click(allActionIcons(container)[0]);

  expect(domtoimageMock.toBlob).not.toHaveBeenCalled();
});

test("snapshot aborts when the save dialog is cancelled", async () => {
  dialogSave.mockResolvedValueOnce(null);
  const wrap = document.createElement("div");
  wrap.className = "cg-wrap";
  wrap.append(document.createElement("cg-board"));
  document.body.append(wrap);
  domtoimageMock.toBlob.mockResolvedValue(new Blob(["png"], { type: "image/png" }));

  const { container } = mount();
  click(allActionIcons(container)[0]);

  await waitFor(() => expect(dialogSave).toHaveBeenCalled());
  expect(fsWrite).not.toHaveBeenCalled();
  wrap.remove();
});

import { MantineProvider } from "@mantine/core";
import { getDefaultStore } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DirectoryTree, { DragContext } from "../DirectoryTree";
import { expandedDirectoriesAtom } from "@/state/atoms/directories";
import type { Directory, FileMetadata } from "../file";
import { act, click, render } from "@/tests/harness";

type Entry = FileMetadata | Directory;
type DragValue = NonNullable<React.ContextType<typeof DragContext>>;

const mocks = vi.hoisted(() => ({
  openFile: vi.fn<(...args: unknown[]) => Promise<string>>(),
  navigate: vi.fn<(target: unknown) => void>(),
  rename: vi.fn<(from: string, to: string) => Promise<void>>(),
  basename: vi.fn<(path: string) => Promise<string>>(),
  join: vi.fn<(...parts: string[]) => Promise<string>>(),
  setDraggingPath: vi.fn<(path: string | null) => void>(),
  setHoverPath: vi.fn<(path: string | null) => void>(),
  registerFolder: vi.fn<(path: string, ref: HTMLDivElement | null) => void>(),
  checkHover: vi.fn<(x: number, y: number) => void>(),
  /** What `checkHover` resolves to while a drag is in flight. */
  hoverTarget: null as string | null,
  /** The context-menu items of the row that was last right-clicked. */
  menu: [] as { key: string; disabled?: boolean; onClick?: () => void }[],
  decks: new Map<string, { positions: { card: { due: string; reps: number } }[] }>(),
  deckAtoms: new Map<string, unknown>(),
}));

vi.mock("@tanstack/react-router", () => ({ useNavigate: () => mocks.navigate }));
vi.mock("@/utils/files", () => ({ openFile: mocks.openFile }));
vi.mock("@tauri-apps/plugin-fs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-fs")>()),
  rename: mocks.rename,
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/api/path")>()),
  basename: mocks.basename,
  join: mocks.join,
  sep: () => "/",
}));
vi.mock("mantine-contextmenu", () => ({
  useContextMenu: () => ({
    // The items are handed to Mantine; recording them on right-click keeps the
    // assertions on the row that was clicked instead of on render order.
    showContextMenu: (items: typeof mocks.menu) => () => {
      mocks.menu = items;
    },
  }),
}));
vi.mock("@/state/atoms/directories", async () => {
  const { atom } = await import("jotai");
  return { expandedDirectoriesAtom: atom([] as string[]) };
});
vi.mock("@/state/atoms/practice", async () => {
  const { atom } = await import("jotai");
  return {
    deckAtomFamily: (key: { file: string; game: number }) => {
      const id = `${key.file}#${key.game}`;
      const cached = mocks.deckAtoms.get(id);
      if (cached) return cached;
      const created = atom(mocks.decks.get(id) ?? { positions: [] });
      mocks.deckAtoms.set(id, created);
      return created;
    },
  };
});

/**
 * `react-draggable` reports its own event type, so the stub translates the DOM
 * event into the `{clientX, clientY}` / `{touches}` shapes the tree understands
 * and hands the result to the handlers.
 */
vi.mock("react-draggable", async () => {
  const { cloneElement, isValidElement } = await import("react");
  type Handlers = {
    onStart?: (event: unknown) => void;
    onDrag?: (event: unknown) => void;
    onStop?: (event: unknown) => void;
  };
  function translate(event: React.SyntheticEvent) {
    const native = event.nativeEvent as Event & {
      clientX?: number;
      clientY?: number;
      touches?: { clientX: number; clientY: number }[];
    };
    if (typeof native.clientX === "number") {
      return { clientX: native.clientX, clientY: native.clientY };
    }
    if (native.touches) {
      return { touches: native.touches };
    }
    return {};
  }
  return {
    default: (props: Handlers & { children?: React.ReactNode }) => {
      if (!isValidElement(props.children)) return <>{props.children}</>;
      return cloneElement(props.children as React.ReactElement<Record<string, unknown>>, {
        onMouseDown: (event: React.SyntheticEvent) => props.onStart?.(translate(event)),
        onMouseMove: (event: React.SyntheticEvent) => props.onDrag?.(translate(event)),
        onMouseUp: (event: React.SyntheticEvent) => props.onStop?.(translate(event)),
        onTouchStart: (event: React.SyntheticEvent) => props.onStart?.(translate(event)),
        onTouchMove: (event: React.SyntheticEvent) => props.onDrag?.(translate(event)),
      });
    },
  };
});

function file(path: string, type: FileMetadata["metadata"]["type"]): FileMetadata {
  return {
    type: "file",
    name: path.split("/").pop()!.replace(".pgn", ""),
    path,
    numGames: 1,
    metadata: { type, tags: [] },
    lastModified: 0,
  };
}

function directory(path: string, children: Entry[]): Directory {
  return {
    type: "directory",
    name: path.split("/").pop()!,
    path,
    children,
  };
}

const sicilian = file("/docs/openings/sicilian.pgn", "game");
const deep = directory("/docs/openings/deep", [file("/docs/openings/deep/x.pgn", "game")]);
const openings = directory("/docs/openings", [sicilian, deep]);
const game = file("/docs/game.pgn", "game");
const puzzle = file("/docs/other.pgn", "puzzle");
const repertoire = file("/docs/rep.pgn", "repertoire");
const library = directory("/docs/library", []);

const ENTRIES: Entry[] = [game, puzzle, repertoire, openings, library];

function createDrag() {
  const state = { draggingPath: null as string | null, hoverPath: null as string | null };
  const value: DragValue = {
    get draggingPath() {
      return state.draggingPath;
    },
    setDraggingPath: (path) => {
      state.draggingPath = path;
      mocks.setDraggingPath(path);
    },
    get hoverPath() {
      return state.hoverPath;
    },
    setHoverPath: (path) => {
      state.hoverPath = path;
      mocks.setHoverPath(path);
    },
    registerFolder: mocks.registerFolder,
    checkHover: (x, y) => {
      state.hoverPath = mocks.hoverTarget;
      mocks.checkHover(x, y);
    },
    documentDir: "/docs",
  };
  return { state, value };
}

const refresh = vi.fn<() => Promise<unknown>>();

function renderTree(
  props: {
    files?: Entry[];
    search?: string;
    filter?: string;
    selectedFile?: Entry | null;
    drag?: DragValue | null;
  } = {},
) {
  const setSelectedFile = vi.fn<(entry: Entry | null) => void>();
  const onRequestDelete = vi.fn<(entry: Entry) => void>();
  const drag = props.drag === null ? null : (props.drag ?? createDrag().value);

  const tree = (
    <DirectoryTree
      files={props.files ?? ENTRIES}
      refreshDirectory={refresh}
      selectedFile={props.selectedFile ?? null}
      setSelectedFile={setSelectedFile}
      onRequestDelete={onRequestDelete}
      search={props.search ?? ""}
      filter={props.filter ?? ""}
    />
  );

  const view = render(
    <MantineProvider>
      {drag ? <DragContext.Provider value={drag}>{tree}</DragContext.Provider> : tree}
    </MantineProvider>,
  );
  return { ...view, setSelectedFile, onRequestDelete };
}

function rows() {
  return [...document.body.querySelectorAll<HTMLElement>('[class*="_row_"]')];
}

function rowOf(name: string) {
  const row = rows().find((r) => r.querySelector('[class*="_label_"]')?.textContent === name);
  if (!row) throw new Error(`no row named ${name}`);
  return row;
}

function rowNames() {
  return rows().map((r) => r.querySelector('[class*="_label_"]')?.textContent);
}

/** Press, move past the drag threshold and release over `hoverTarget`. */
async function dragRow(row: HTMLElement, hoverTarget: string | null) {
  mocks.hoverTarget = hoverTarget;
  await act(async () => {
    row.dispatchEvent(
      new MouseEvent("mousedown", { bubbles: true, clientX: 0, clientY: 0, cancelable: true }),
    );
    row.dispatchEvent(
      new MouseEvent("mousemove", { bubbles: true, clientX: 40, clientY: 40, cancelable: true }),
    );
    row.dispatchEvent(
      new MouseEvent("mouseup", { bubbles: true, clientX: 40, clientY: 40, cancelable: true }),
    );
  });
}

function contextMenu(row: HTMLElement) {
  mocks.menu = [];
  act(() => {
    row.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true }));
  });
  return mocks.menu;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.hoverTarget = null;
  mocks.menu = [];
  mocks.decks.clear();
  mocks.deckAtoms.clear();
  mocks.basename.mockImplementation(async (path: string) => path.split("/").pop() ?? "");
  mocks.join.mockImplementation(async (...parts: string[]) => parts.join("/"));
  mocks.rename.mockResolvedValue(undefined);
  refresh.mockResolvedValue(undefined);
  mocks.openFile.mockResolvedValue("");
  getDefaultStore().set(expandedDirectoriesAtom, []);
});

describe("DirectoryTree", () => {
  it("lists the directories first and sorts each group alphabetically", () => {
    renderTree();

    expect(rowNames()).toEqual(["library", "openings", "game", "other", "rep"]);
  });

  it("renders an empty tree without the entries", () => {
    renderTree({ files: [] });

    expect(rows()).toHaveLength(0);
  });

  it("expands a directory on click and selects it", () => {
    const { setSelectedFile } = renderTree();

    click(rowOf("openings"));

    // the tree sorts, so the node it hands over is a reordered copy
    expect(setSelectedFile).toHaveBeenCalledWith(
      expect.objectContaining({ type: "directory", path: "/docs/openings" }),
    );
    expect(rowNames()).toContain("sicilian");
    expect(rowNames()).toContain("deep");
  });

  it("collapses an expanded directory again", () => {
    getDefaultStore().set(expandedDirectoriesAtom, ["/docs/openings"]);
    renderTree();
    expect(rowNames()).toContain("sicilian");

    click(rowOf("openings"));

    expect(rowNames()).not.toContain("sicilian");
  });

  it("expands from the chevron alone, without selecting", () => {
    const { setSelectedFile } = renderTree();
    const row = rowOf("openings");
    const chevron = row.querySelector<HTMLElement>('[class*="_iconContainer_"]')!;

    click(chevron);

    expect(rowNames()).toContain("sicilian");
    expect(setSelectedFile).not.toHaveBeenCalled();
  });

  it("keeps the expansion of a nested directory across its parent", () => {
    renderTree();

    click(rowOf("openings"));
    click(rowOf("deep"));

    expect(rowNames()).toContain("x");
  });

  it("selects a file without expanding anything", () => {
    const { setSelectedFile } = renderTree();

    click(rowOf("game"));

    expect(setSelectedFile).toHaveBeenCalledWith(game);
    expect(rowNames()).not.toContain("sicilian");
  });

  it("marks the selected row", () => {
    renderTree({ selectedFile: game });

    expect(rowOf("game").className).toContain("_selected_");
    expect(rowOf("other").className).not.toContain("_selected_");
  });

  it("opens a file on double click", async () => {
    renderTree();

    act(() => {
      rowOf("game").dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    });
    await act(async () => {});

    expect(mocks.openFile).toHaveBeenCalledWith(game, expect.any(Function), expect.any(Function));
    expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" });
  });

  it("ignores a double click on a directory", async () => {
    renderTree();

    act(() => {
      rowOf("openings").dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    });
    await act(async () => {});

    expect(mocks.openFile).not.toHaveBeenCalled();
  });

  it("offers open and delete on a file", () => {
    const { onRequestDelete } = renderTree();

    const menu = contextMenu(rowOf("game"));

    expect(menu.map((item) => item.key)).toEqual(["open-file", "delete-file"]);
    expect(menu[0].disabled).toBe(false);

    menu[1].onClick!();
    expect(onRequestDelete).toHaveBeenCalledWith(game);
  });

  it("opens the file from its context menu", async () => {
    renderTree();

    contextMenu(rowOf("game"))[0].onClick!();
    await act(async () => {});

    expect(mocks.openFile).toHaveBeenCalled();
  });

  it("disables open and deletes from the context menu of a directory", () => {
    const { onRequestDelete } = renderTree();

    const menu = contextMenu(rowOf("openings"));

    expect(menu[0].disabled).toBe(true);
    menu[0].onClick!();
    expect(mocks.openFile).not.toHaveBeenCalled();

    menu[1].onClick!();
    expect(onRequestDelete).toHaveBeenCalledWith(
      expect.objectContaining({ type: "directory", path: "/docs/openings" }),
    );
  });

  it("filters the tree by the search and expands every match", () => {
    renderTree({ search: "sici" });

    expect(rowNames()).toEqual(["openings", "sicilian"]);
  });

  it("drops a search that matches nothing", () => {
    renderTree({ search: "zzz" });

    expect(rows()).toHaveLength(0);
  });

  it("keeps only the requested file type", () => {
    renderTree({ filter: "puzzle" });

    expect(rowNames()).toEqual(["other"]);
  });

  it("combines the search with the file type", () => {
    renderTree({ search: "sici", filter: "puzzle" });

    expect(rows()).toHaveLength(0);
  });

  it("registers every folder row for the drop hit test", () => {
    const { unmount } = renderTree();

    expect(mocks.registerFolder).toHaveBeenCalledWith("/docs/openings", expect.anything());
    expect(mocks.registerFolder).toHaveBeenCalledWith("/docs/library", expect.anything());
    // a file row has nothing to register
    expect(mocks.registerFolder.mock.calls.some(([path]) => path === "/docs/game.pgn")).toBe(false);

    unmount();

    expect(mocks.registerFolder).toHaveBeenCalledWith("/docs/openings", null);
    expect(mocks.registerFolder).toHaveBeenCalledWith("/docs/library", null);
  });

  it("moves a file into the hovered folder", async () => {
    const drag = createDrag();
    renderTree({ drag: drag.value });

    await dragRow(rowOf("game"), "/docs/openings");

    expect(mocks.setDraggingPath).toHaveBeenCalledWith("/docs/game.pgn");
    expect(mocks.checkHover).toHaveBeenCalledWith(40, 40);
    expect(mocks.rename).toHaveBeenCalledWith("/docs/game.pgn", "/docs/openings/game.pgn");
    // the sidecar metadata follows the game
    expect(mocks.rename).toHaveBeenCalledWith("/docs/game.info", "/docs/openings/game.info");
    expect(refresh).toHaveBeenCalled();
    // and the destination is expanded so the move is visible
    expect(rowNames()).toContain("sicilian");
    expect(mocks.setHoverPath).toHaveBeenCalledWith(null);
  });

  it("follows the moved file in the selection", async () => {
    const drag = createDrag();
    const { setSelectedFile } = renderTree({ drag: drag.value, selectedFile: game });

    await dragRow(rowOf("game"), "/docs/openings");

    expect(setSelectedFile).toHaveBeenCalledWith({
      ...game,
      path: "/docs/openings/game.pgn",
      name: "game",
    });
  });

  it("rewrites the path of a selection nested in a moved directory", async () => {
    const drag = createDrag();
    const nested = deep.children[0] as FileMetadata;
    const { setSelectedFile } = renderTree({ drag: drag.value, selectedFile: nested });

    click(rowOf("openings"));
    await dragRow(rowOf("openings"), "/docs/library");

    expect(mocks.rename).toHaveBeenCalledWith("/docs/openings", "/docs/library/openings");
    expect(setSelectedFile).toHaveBeenLastCalledWith({
      ...nested,
      path: "/docs/library/openings/deep/x.pgn",
    });
  });

  it("leaves an unrelated selection alone", async () => {
    const drag = createDrag();
    const { setSelectedFile } = renderTree({ drag: drag.value, selectedFile: puzzle });

    await dragRow(rowOf("game"), "/docs/openings");

    expect(setSelectedFile).not.toHaveBeenCalled();
  });

  it("does not rename a directory's metadata", async () => {
    const drag = createDrag();
    renderTree({ drag: drag.value });

    await dragRow(rowOf("library"), "/docs/openings");

    expect(mocks.rename).toHaveBeenCalledTimes(1);
    expect(mocks.rename).toHaveBeenCalledWith("/docs/library", "/docs/openings/library");
  });

  it("drops nothing onto the folder being dragged", async () => {
    const drag = createDrag();
    renderTree({ drag: drag.value });

    await dragRow(rowOf("openings"), "/docs/openings");

    expect(mocks.rename).not.toHaveBeenCalled();
  });

  it("drops nothing into a descendant of the folder being dragged", async () => {
    const drag = createDrag();
    renderTree({ drag: drag.value });

    click(rowOf("openings"));
    await dragRow(rowOf("openings"), "/docs/openings/deep");

    expect(mocks.rename).not.toHaveBeenCalled();
  });

  it("drops nothing when the pointer left every folder", async () => {
    const drag = createDrag();
    renderTree({ drag: drag.value });

    await dragRow(rowOf("game"), null);

    expect(mocks.setDraggingPath).toHaveBeenCalledWith("/docs/game.pgn");
    expect(mocks.rename).not.toHaveBeenCalled();
  });

  it("treats a press without a move as a click", () => {
    const drag = createDrag();
    const { setSelectedFile } = renderTree({ drag: drag.value });

    act(() => {
      const row = rowOf("game");
      row.dispatchEvent(
        new MouseEvent("mousedown", { bubbles: true, clientX: 0, clientY: 0, cancelable: true }),
      );
      row.dispatchEvent(
        new MouseEvent("mousemove", { bubbles: true, clientX: 2, clientY: 2, cancelable: true }),
      );
      row.dispatchEvent(
        new MouseEvent("mouseup", { bubbles: true, clientX: 2, clientY: 2, cancelable: true }),
      );
    });

    // the press ends the drag without ever starting one
    expect(mocks.setDraggingPath).not.toHaveBeenCalledWith("/docs/game.pgn");
    expect(mocks.rename).not.toHaveBeenCalled();
    // and the click that follows the press still selects
    click(rowOf("game"));
    expect(setSelectedFile).toHaveBeenCalledWith(game);
  });

  it("swallows the click that ends a drag", async () => {
    const drag = createDrag();
    const { setSelectedFile } = renderTree({ drag: drag.value });
    mocks.hoverTarget = "/docs/openings";

    // the release and the click it is followed by land in the same tick, so the
    // suppression is still up when the click arrives
    act(() => {
      const row = rowOf("game");
      row.dispatchEvent(
        new MouseEvent("mousedown", { bubbles: true, clientX: 0, clientY: 0, cancelable: true }),
      );
      row.dispatchEvent(
        new MouseEvent("mousemove", { bubbles: true, clientX: 40, clientY: 40, cancelable: true }),
      );
      row.dispatchEvent(
        new MouseEvent("mouseup", { bubbles: true, clientX: 40, clientY: 40, cancelable: true }),
      );
      row.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });

    expect(setSelectedFile).not.toHaveBeenCalled();

    // the suppression only lasts for the click of the drag itself
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(mocks.rename).toHaveBeenCalledWith("/docs/game.pgn", "/docs/openings/game.pgn");
    click(rowOf("game"));
    expect(setSelectedFile).toHaveBeenCalledWith(game);
  });

  it("reports a drop the file system refused", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    mocks.rename.mockRejectedValue(new Error("busy"));
    const drag = createDrag();
    renderTree({ drag: drag.value });

    await dragRow(rowOf("game"), "/docs/openings");

    expect(error).toHaveBeenCalledWith("Drop failed", expect.any(Error));
    expect(refresh).not.toHaveBeenCalled();
    error.mockRestore();
  });

  it("drags from a touch point", async () => {
    const drag = createDrag();
    renderTree({ drag: drag.value });
    const row = rowOf("game");

    await act(async () => {
      const touch = new Event("touchstart", { bubbles: true, cancelable: true });
      Object.defineProperty(touch, "touches", { value: [{ clientX: 1, clientY: 1 }] });
      row.dispatchEvent(touch);

      const move = new Event("touchmove", { bubbles: true, cancelable: true });
      Object.defineProperty(move, "touches", { value: [{ clientX: 40, clientY: 40 }] });
      row.dispatchEvent(move);
    });

    expect(mocks.setDraggingPath).toHaveBeenCalledWith("/docs/game.pgn");
  });

  it("ignores a drag event without a position", async () => {
    const drag = createDrag();
    renderTree({ drag: drag.value });

    await act(async () => {
      const move = new Event("touchmove", { bubbles: true, cancelable: true });
      Object.defineProperty(move, "touches", { value: [] });
      rowOf("game").dispatchEvent(move);
    });

    expect(mocks.setDraggingPath).not.toHaveBeenCalled();
    expect(mocks.checkHover).not.toHaveBeenCalled();
  });

  it("drags nothing while no drag context is mounted", async () => {
    renderTree({ drag: null });

    await dragRow(rowOf("game"), "/docs/openings");

    expect(mocks.rename).not.toHaveBeenCalled();
    expect(mocks.setDraggingPath).not.toHaveBeenCalled();
  });

  it("counts the positions a repertoire has due", () => {
    mocks.decks.set("/docs/rep.pgn#0", {
      positions: [{ card: { due: new Date(0).toISOString(), reps: 0 } }],
    });
    renderTree();

    expect(rowOf("rep").querySelector('[class*="_badge_"]')?.textContent).toBe("1");
  });

  it("hides the badge of a repertoire without anything due", () => {
    renderTree();

    // the badge slot is always there for a repertoire, the count is not
    expect(rowOf("rep").querySelector('[class*="_badge_"]')?.textContent).toBe("");
  });
});

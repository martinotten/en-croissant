import { MantineProvider } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import type { NormalMove } from "chessops";
import { parseSquare } from "chessops";
import { parseFen } from "chessops/fen";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import { createEmptyCard } from "ts-fsrs";
import Board from "@/components/boards/Board";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { defaultTree } from "@/domain/tree/tree";
import { createTreeStore } from "@/state/store/tree";
import { currentEvalOpenAtom } from "@/state/atoms/boardView";
import {
  deckAtomFamily,
  practiceSessionStatsAtom,
  practiceStateAtom,
} from "@/state/atoms/practice";
import { currentTabAtom } from "@/state/atoms/tabs";
import {
  autoPromoteAtom,
  enableBoardScrollAtom,
  eraseDrawablesOnClickAtom,
  showVariationArrowsAtom,
} from "@/state/atoms/preferences/board";
import { positionFromFen } from "@/domain/chess/position";
import { act, advance, click, keydown, render, text } from "@/tests/harness";
import { chessopsError } from "@/utils/chessops";
import { getTabFile, getTabGameNumber } from "@/utils/tabs";

// The native board is an external widget; capture its props instead of mounting it.
const cgProps = vi.hoisted(() => ({ current: null as Record<string, any> | null }));
vi.mock("@/chessground/Chessground", () => ({
  Chessground: ({ ...props }: Record<string, any>) => {
    cgProps.current = props;
    return <div data-testid="chessground" />;
  },
}));

// The FIDE card fetches from the network; record whether each player's card is open.
const fide = vi.hoisted(() => ({ opened: {} as Record<string, boolean> }));
vi.mock("@/components/databases/FideInfo", () => ({
  default: ({ name, opened }: { name: string; opened: boolean }) => {
    fide.opened[name] = opened;
    return null;
  },
}));

vi.mock("@mantine/notifications", () => ({ notifications: { show: vi.fn() } }));

vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));

const START_FEN = defaultTree().root.fen;

function mount(
  options: {
    fen?: string;
    editing?: boolean;
    headers?: Record<string, unknown>;
    jotai?: ReturnType<typeof createStore>;
    props?: Partial<React.ComponentProps<typeof Board>>;
  } = {},
) {
  const jotai = options.jotai ?? createStore();
  const base = defaultTree();
  const tree = createTreeStore(undefined, {
    ...base,
    ...(options.fen
      ? { root: { ...base.root, fen: options.fen }, headers: { ...base.headers, fen: options.fen } }
      : {}),
  });
  if (options.headers) {
    tree.setState({ headers: { ...tree.getState().headers, ...options.headers } });
  }
  const boardRef = { current: null } as React.MutableRefObject<HTMLDivElement | null>;
  const rendered = render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <Board editingMode={options.editing ?? false} boardRef={boardRef} {...options.props} />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { ...rendered, jotai, tree };
}

function afterHandler() {
  const after = cgProps.current?.movable?.events?.after;
  if (!after) throw new Error("after handler missing");
  return after as (orig: string, dest: string, meta: Record<string, unknown>) => void;
}

function playAfter(orig: string, dest: string, meta: Record<string, unknown> = {}) {
  act(() => afterHandler()(orig, dest, meta));
}

function shapesOf(): Array<Record<string, any>> {
  return cgProps.current!.drawable.autoShapes;
}

function nameElement(container: HTMLElement, name: string): Element {
  const el = [...container.querySelectorAll("p")].find((p) => p.textContent === name);
  if (!el) throw new Error(`player name ${name} not rendered`);
  return el;
}

// Practice decks are keyed by the current tab's file and game.
function deckKeyOf(jotai: ReturnType<typeof createStore>) {
  const tab = jotai.get(currentTabAtom);
  return deckAtomFamily({ file: getTabFile(tab)?.path || "", game: getTabGameNumber(tab) });
}

function setDeck(
  jotai: ReturnType<typeof createStore>,
  positions: { fen: string; answer: string }[],
) {
  act(() =>
    jotai.set(deckKeyOf(jotai), {
      positions: positions.map((p) => ({ ...p, card: createEmptyCard(new Date("2024-01-01")) })),
      logs: [],
    }),
  );
}

beforeEach(() => {
  localStorage.clear();
  cgProps.current = null;
  vi.mocked(notifications.show).mockClear();
});

test("renders the configured player names in both bars", () => {
  const { container } = mount({
    headers: { white: "Alice", black: "Bob", white_elo: 2400, black_elo: 2500 },
  });

  const t = text(container);
  expect(t).toContain("Alice");
  expect(t).toContain("Bob");
});

test("swaps orientation on the SWAP_ORIENTATION hotkey", () => {
  const { tree } = mount({ headers: { orientation: "white" } });

  keydown(document.body, "f");

  expect(tree.getState().headers.orientation).toBe("black");
});

test("forwards a legal move from the board to the tree store", () => {
  const { tree } = mount();

  playAfter("e2", "e4");

  expect(tree.getState().currentNode().san).toBe("e4");
});

test("auto-promotes a pawn reaching the last rank", () => {
  const { tree } = mount({ fen: "8/P7/8/8/8/8/8/K6k w - - 0 1" });

  playAfter("a7", "a8");

  const node = tree.getState().currentNode();
  expect(node.san).toMatch(/a8=Q/);
});

test("opens the promotion modal when auto-promote is off", () => {
  const jotai = createStore();
  jotai.set(autoPromoteAtom, false);
  const { container, tree } = mount({ fen: "8/P7/8/8/8/8/8/K6k w - - 0 1", jotai });

  playAfter("a7", "a8");

  // modal asks for a piece; store unchanged until confirmed
  const icons = container.querySelectorAll("button");
  expect(icons.length).toBeGreaterThan(0);
  expect(tree.getState().currentNode().san).toBeNull();

  // confirming the offered piece makes the promotion move
  click(icons[0]);
  expect(tree.getState().currentNode().san).toMatch(/a8=[A-Za-z]/);
});

test("erases shapes on board click when the preference is on", () => {
  const jotai = createStore();
  jotai.set(eraseDrawablesOnClickAtom, true);
  const { tree, container } = mount({ jotai });
  tree.setState({
    root: { ...tree.getState().root, shapes: [{ type: "arrow", orig: "e2", dest: "e4" } as never] },
  });

  const box = container.querySelector("[class*=chessboard]") ?? container.firstElementChild!;
  click(box);

  expect(tree.getState().root.shapes).toEqual([]);
});

test("wheel up steps back a move when the preference is on", () => {
  const jotai = createStore();
  jotai.set(enableBoardScrollAtom, true);
  const { tree, container } = mount({ jotai });

  playAfter("e2", "e4");
  playAfter("e7", "e5");
  expect(tree.getState().position).toEqual([0, 0]);

  const box = container.querySelector("[class*=chessboard]") ?? container.firstElementChild!;
  box.dispatchEvent(new WheelEvent("wheel", { deltaY: -10, bubbles: true }));

  expect(tree.getState().position).toEqual([0]);
});

test("wheel down steps forward a move when the preference is on", () => {
  const jotai = createStore();
  jotai.set(enableBoardScrollAtom, true);
  const { tree, container } = mount({ jotai });

  playAfter("e2", "e4");
  playAfter("e7", "e5");
  expect(tree.getState().position).toEqual([0, 0]);

  const box = container.querySelector("[class*=chessboard]") ?? container.firstElementChild!;
  box.dispatchEvent(new WheelEvent("wheel", { deltaY: -10, bubbles: true }));
  expect(tree.getState().position).toEqual([0]);

  box.dispatchEvent(new WheelEvent("wheel", { deltaY: 10, bubbles: true }));
  expect(tree.getState().position).toEqual([0, 0]);
});

test("annotation hint renders for a move landing on a1", () => {
  const jotai = createStore();
  const base = defaultTree();
  const tree = createTreeStore(undefined, {
    ...base,
    root: {
      ...base.root,
      move: { from: 8, to: 0 } as NormalMove,
      annotations: ["!"],
    },
  });
  const boardRef = { current: null } as React.MutableRefObject<HTMLDivElement | null>;
  const { container } = render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <Board editingMode={false} boardRef={boardRef} />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );

  const group = container.querySelector("[class*=chessboard]")?.parentElement;
  expect(group?.querySelector("svg title")?.textContent).toBe("!");

  // a1 is square 0; a falsy `hintSquare` would render a bare "0" inside the board group
  const strayZeros = [...(group?.childNodes ?? [])].filter(
    (n) => n.nodeType === 3 && n.textContent === "0",
  );
  expect(strayZeros).toHaveLength(0);
});

test("wheel scroll does nothing when the preference is off", () => {
  const jotai = createStore();
  jotai.set(enableBoardScrollAtom, false);
  const { tree, container } = mount({ jotai });

  playAfter("e2", "e4");
  playAfter("e7", "e5");
  expect(tree.getState().position).toEqual([0, 0]);

  const box = container.querySelector("[class*=chessboard]") ?? container.firstElementChild!;
  box.dispatchEvent(new WheelEvent("wheel", { deltaY: -10, bubbles: true }));

  expect(tree.getState().position).toEqual([0, 0]);
});

test("the TOGGLE_EVAL_BAR hotkey closes and reopens the eval bar", () => {
  const { jotai } = mount();
  expect(jotai.get(currentEvalOpenAtom)).toBe(true);

  keydown(document.body, "z");
  expect(jotai.get(currentEvalOpenAtom)).toBe(false);

  keydown(document.body, "z");
  expect(jotai.get(currentEvalOpenAtom)).toBe(true);
});

test("the chevron opens a closed eval bar on click", () => {
  const jotai = createStore();
  jotai.set(currentEvalOpenAtom, false);
  const { container } = mount({ jotai });

  const chevron = container.querySelector(".tabler-icon-chevron-right")?.closest("button");
  expect(chevron).toBeTruthy();
  click(chevron!);

  expect(jotai.get(currentEvalOpenAtom)).toBe(true);
});

test("right-clicking the closed eval bar chevron opens it and suppresses the menu", () => {
  const jotai = createStore();
  jotai.set(currentEvalOpenAtom, false);
  const { container } = mount({ jotai });

  const chevron = container.querySelector(".tabler-icon-chevron-right")?.closest("button");
  expect(chevron).toBeTruthy();
  const event = new MouseEvent("contextmenu", { bubbles: true, cancelable: true });
  act(() => {
    chevron!.dispatchEvent(event);
  });

  expect(jotai.get(currentEvalOpenAtom)).toBe(true);
  expect(event.defaultPrevented).toBe(true);
});

test("clicking the top player's name opens the opponent's FIDE card", () => {
  const { container } = mount({
    headers: { orientation: "white", white: "Alice", black: "Bob" },
  });

  click(nameElement(container, "Bob"));

  expect(fide.opened.Bob).toBe(true);
  expect(fide.opened.Alice).toBe(false);
});

test("clicking the bottom player's name opens their own FIDE card", () => {
  const { container } = mount({
    headers: { orientation: "white", white: "Alice", black: "Bob" },
  });

  click(nameElement(container, "Alice"));

  expect(fide.opened.Alice).toBe(true);
  expect(fide.opened.Bob).toBe(false);
});

test("the FIDE cards flip sides when the board is oriented black", () => {
  const { container } = mount({
    headers: { orientation: "black", white: "Alice", black: "Bob" },
  });

  click(nameElement(container, "Alice"));
  expect(fide.opened.Alice).toBe(true);

  click(nameElement(container, "Bob"));
  expect(fide.opened.Bob).toBe(true);
});

test("in editing mode selecting a square places the selected piece there", () => {
  const { tree } = mount({
    editing: true,
    props: { selectedPiece: { role: "knight", color: "white" } },
  });

  act(() => cgProps.current!.events.select("e4"));

  const board = parseFen(tree.getState().root.fen).unwrap().board;
  expect(board.get(parseSquare("e4")!)).toMatchObject({ role: "knight", color: "white" });
});

test("selecting a square outside editing mode changes nothing", () => {
  const { tree } = mount({
    props: { selectedPiece: { role: "knight", color: "white" } },
  });
  const before = tree.getState().root;

  act(() => cgProps.current!.events.select("e4"));

  expect(tree.getState().root).toBe(before);
});

test("in editing mode a board edit keeps the side to move and castling rights", () => {
  const { tree } = mount({ editing: true });

  act(() => cgProps.current!.setBoardFen("4k3/8/8/8/8/8/8/4K3"));

  expect(tree.getState().root.fen).toBe("4k3/8/8/8/8/8/8/4K3 w KQkq - 0 1");
});

test("a board edit that changes nothing does not write to the store", () => {
  const { tree } = mount({ editing: true });
  const before = tree.getState().root;

  act(() => cgProps.current!.setBoardFen(START_FEN.split(" ")[0]));

  expect(tree.getState().root).toBe(before);
});

test("an empty board edit does not write to the store", () => {
  const { tree } = mount({ editing: true });
  const before = tree.getState().root;

  act(() => cgProps.current!.setBoardFen(""));

  expect(tree.getState().root).toBe(before);
});

test("a board edit outside editing mode does not write to the store", () => {
  const { tree } = mount({ editing: false });
  const before = tree.getState().root;

  act(() => cgProps.current!.setBoardFen("4k3/8/8/8/8/8/8/4K3"));

  expect(tree.getState().root).toBe(before);
});

test("onMove receives the UCI string of a move made on the board", () => {
  const onMove = vi.fn();
  mount({ props: { onMove } });

  playAfter("e2", "e4");

  expect(onMove).toHaveBeenCalledWith("e2e4");
});

test("the movable prop maps to the chessground movable colour", () => {
  const cases = [
    ["white", "white"],
    ["black", "black"],
    ["both", "both"],
    ["none", undefined],
  ] as const;
  for (const [movable, color] of cases) {
    mount({ props: { movable } });
    expect(cgProps.current!.movable.color).toBe(color);
  }
});

test("movable 'turn' follows the side to move", () => {
  mount({ fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR b KQkq - 0 1" });

  expect(cgProps.current!.movable.color).toBe("black");
});

test("editing mode makes both sides movable regardless of the movable prop", () => {
  mount({ editing: true, props: { movable: "none" } });

  expect(cgProps.current!.movable.color).toBe("both");
  expect(cgProps.current!.movable.free).toBe(true);
});

test("view-only boards offer no destinations", () => {
  mount({ props: { viewOnly: true } });
  expect(cgProps.current!.movable.dests).toBeUndefined();

  mount();
  expect(cgProps.current!.movable.dests).toBeInstanceOf(Map);
});

test("disableVariations removes destinations only where the node has children", () => {
  const { tree } = mount({ props: { disableVariations: true } });
  expect(cgProps.current!.movable.dests).toBeInstanceOf(Map);

  act(() => {
    tree.getState().makeMove({ payload: { from: 12, to: 28 } });
    tree.getState().goToPrevious();
  });

  expect(tree.getState().root.children).toHaveLength(1);
  expect(cgProps.current!.movable.dests).toBeUndefined();
});

test("premoves are enabled only on a live board that allows them", () => {
  mount({ props: { enablePremoves: true } });
  expect(cgProps.current!.premovable.enabled).toBe(true);

  mount({ props: { enablePremoves: true, viewOnly: true } });
  expect(cgProps.current!.premovable.enabled).toBe(false);

  mount({ editing: true, props: { enablePremoves: true } });
  expect(cgProps.current!.premovable.enabled).toBe(false);

  mount();
  expect(cgProps.current!.premovable.enabled).toBe(false);
});

test("practice: a position not in the deck locks the board", () => {
  mount({ props: { practicing: true } });

  expect(cgProps.current!.movable.color).toBeUndefined();
});

test("practice: a position in the deck unlocks the board", () => {
  const { jotai } = mount({ props: { practicing: true } });
  setDeck(jotai, [{ fen: START_FEN, answer: "e4" }]);

  expect(cgProps.current!.movable.color).toBe("white");
});

test("practice: a move from a position with no card is ignored", () => {
  const { jotai, tree } = mount({ props: { practicing: true } });
  setDeck(jotai, [{ fen: "8/8/8/8/8/8/8/K6k w - - 0 1", answer: "Kb1" }]);

  playAfter("e2", "e4");

  expect(tree.getState().currentNode().san).toBeNull();
  expect(jotai.get(practiceStateAtom).phase).toBe("idle");
});

test("practice: the expected move is accepted and marked correct", () => {
  const { jotai, tree } = mount({ props: { practicing: true } });
  setDeck(jotai, [{ fen: START_FEN, answer: "e4" }]);

  playAfter("e2", "e4");

  expect(jotai.get(practiceStateAtom)).toMatchObject({ phase: "correct", answer: "e4" });
  expect(tree.getState().currentNode().san).toBe("e4");
});

test("practice: a wrong move is rejected, counted, and skipped after a pause", async () => {
  const { jotai, tree } = mount({ props: { practicing: true } });
  act(() => {
    tree.getState().makeMove({ payload: { from: 12, to: 28 } });
    tree.getState().goToPrevious();
  });
  setDeck(jotai, [{ fen: START_FEN, answer: "d4" }]);

  vi.useFakeTimers();
  try {
    playAfter("e2", "e4");

    expect(jotai.get(practiceStateAtom)).toMatchObject({
      phase: "incorrect",
      answer: "d4",
      playedMove: "e4",
    });
    expect(jotai.get(practiceSessionStatsAtom)).toMatchObject({ incorrect: 1, streak: 0 });
    expect(notifications.show).toHaveBeenCalledWith(expect.objectContaining({ color: "red" }));
    // the wrong move is not added to the tree, and the position has not advanced yet
    expect(tree.getState().root.children).toHaveLength(1);
    expect(tree.getState().position).toEqual([]);

    await advance(500);

    expect(tree.getState().position).toEqual([0]);
  } finally {
    vi.useRealTimers();
  }
});

test("practice: while waiting for an answer the node's own shapes are hidden", () => {
  const { jotai, tree } = mount({ props: { practicing: true } });
  setDeck(jotai, [{ fen: START_FEN, answer: "e4" }]);
  act(() => {
    tree.setState({
      root: {
        ...tree.getState().root,
        shapes: [{ orig: "e2", dest: "e4", brush: "green" }] as never,
      },
    });
  });
  expect(shapesOf().some((s) => s.orig === "e2")).toBe(true);

  act(() => jotai.set(practiceStateAtom, { phase: "waiting" }));

  expect(shapesOf().some((s) => s.orig === "e2")).toBe(false);
});

test("the current node's own shapes are drawn on the board", () => {
  const { tree } = mount();
  act(() => {
    tree.setState({
      root: {
        ...tree.getState().root,
        shapes: [{ orig: "e2", dest: "e4", brush: "green" }] as never,
      },
    });
  });

  expect(shapesOf()).toContainEqual(expect.objectContaining({ orig: "e2", dest: "e4" }));
});

test("a node with several continuations draws a variation arrow for each", () => {
  const jotai = createStore();
  jotai.set(showVariationArrowsAtom, true);
  const { tree } = mount({ jotai });

  act(() => {
    tree.getState().makeMove({ payload: { from: 12, to: 28 } });
    tree.getState().goToPrevious();
    tree.getState().makeMove({ payload: { from: 11, to: 27 } });
    tree.getState().goToPrevious();
  });

  const variations = shapesOf().filter((s) => s.brush === "variation");
  expect(variations.map((s) => [s.orig, s.dest])).toEqual([
    ["e2", "e4"],
    ["d2", "d4"],
  ]);
});

test("practice hides variation arrows so they do not give the answer away", () => {
  const jotai = createStore();
  jotai.set(showVariationArrowsAtom, true);
  const { tree } = mount({ jotai, props: { practicing: true } });

  act(() => {
    tree.getState().makeMove({ payload: { from: 12, to: 28 } });
    tree.getState().goToPrevious();
    tree.getState().makeMove({ payload: { from: 11, to: 27 } });
    tree.getState().goToPrevious();
  });

  expect(shapesOf().filter((s) => s.brush === "variation")).toHaveLength(0);
});

test("drawing on the board stores the shapes on the tree", () => {
  const { tree } = mount();

  act(() => cgProps.current!.drawable.onChange([{ orig: "d2", dest: "d4", brush: "red" }]));

  expect(tree.getState().root.shapes).toEqual([
    expect.objectContaining({ orig: "d2", dest: "d4", brush: "red" }),
  ]);
});

test("an illegal position shows its error under the board", () => {
  const fen = "8/8/8/8/8/8/8/8 w - - 0 1";
  const { container } = mount({ fen });

  const [, error] = positionFromFen(fen);
  expect(error).toBeDefined();
  expect(text(container)).toContain(chessopsError(error!));
});

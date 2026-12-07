import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import type { NormalMove } from "chessops";
import Board from "@/components/boards/Board";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { defaultTree } from "@/domain/tree/tree";
import { createTreeStore } from "@/state/store/tree";
import {
  autoPromoteAtom,
  eraseDrawablesOnClickAtom,
  enableBoardScrollAtom,
} from "@/state/atoms/preferences/board";
import { act, click, keydown, render, text } from "@/tests/harness";

// The native board is an external widget; capture its props instead of mounting it.
const cgProps = vi.hoisted(() => ({ current: null as Record<string, any> | null }));
vi.mock("@/chessground/Chessground", () => ({
  Chessground: ({ ...props }: Record<string, any>) => {
    cgProps.current = props;
    return <div data-testid="chessground" />;
  },
}));

vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));

function mount(
  options: {
    fen?: string;
    editing?: boolean;
    headers?: Record<string, unknown>;
    jotai?: ReturnType<typeof createStore>;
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
          <Board editingMode={options.editing ?? false} boardRef={boardRef} />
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

beforeEach(() => {
  localStorage.clear();
  cgProps.current = null;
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

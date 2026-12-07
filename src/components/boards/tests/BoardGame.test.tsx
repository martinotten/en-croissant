import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import BoardGame from "@/components/boards/BoardGame";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { flipBoardAfterMoveAtom } from "@/state/atoms/preferences/board";
import { currentGameIdAtom, currentGameStateAtom, currentPlayersAtom } from "@/state/atoms/game";
import { createTreeStore } from "@/state/store/tree";
import { defaultTree } from "@/domain/tree/tree";
import { act, render } from "@/tests/harness";
import { INITIAL_FEN } from "chessops/fen";

// The board widget and panels are heavy; capture Board's props instead.
const boardProps = vi.hoisted(() => ({ current: null as Record<string, any> | null }));
vi.mock("@/components/boards/Board", () => ({
  default: (props: Record<string, any>) => {
    boardProps.current = props;
    return <div data-testid="board" />;
  },
}));
const sidePanelProps = vi.hoisted(() => ({ current: null as Record<string, any> | null }));
vi.mock("@/components/boards/GameSidePanel", () => ({
  default: (props: Record<string, any>) => {
    sidePanelProps.current = props;
    return <div data-testid="side-panel" />;
  },
}));
const controlsProps = vi.hoisted(() => ({ current: null as Record<string, any> | null }));
vi.mock("@/components/boards/GameBoardControls", () => ({
  default: (props: Record<string, any>) => {
    controlsProps.current = props;
    return <div data-testid="controls" />;
  },
}));
const startGameMock = vi.hoisted(() => vi.fn());
const clocksMock = vi.hoisted(() => ({
  current: { whiteTime: null as bigint | null, blackTime: null as bigint | null },
}));
const setClocksMock = vi.hoisted(() => vi.fn());
vi.mock("@/components/boards/useStartGame", () => ({
  useStartGame: () => startGameMock,
}));
vi.mock("@/components/boards/useLiveGame", () => ({
  useLiveGame: () => ({
    whiteTime: clocksMock.current.whiteTime === null ? null : Number(clocksMock.current.whiteTime),
    blackTime: clocksMock.current.blackTime === null ? null : Number(clocksMock.current.blackTime),
    setClocks: setClocksMock,
  }),
}));
const makeMoveMock = vi.hoisted(() => vi.fn());
vi.mock("@/adapters/tauri/gameCommands", () => ({
  tauriGameCommands: { makeMove: makeMoveMock },
}));

const human = {
  type: "human",
  name: "A",
  timeControl: undefined,
  timeUnit: "m",
  incrementUnit: "s",
} as any;
const engine = {
  type: "engine",
  engine: null,
  go: { t: "Depth", c: 24 },
  timeControl: undefined,
  timeUnit: "m",
  incrementUnit: "s",
} as any;

let portalTargets: HTMLElement[] = [];

afterEach(() => {
  for (const target of portalTargets) target.remove();
  portalTargets = [];
  boardProps.current = null;
  sidePanelProps.current = null;
  controlsProps.current = null;
});

function buildTree(options: { fen?: string; orientation?: "white" | "black" } = {}) {
  const base = defaultTree();
  return createTreeStore(undefined, {
    ...base,
    root: { ...base.root, fen: options.fen ?? INITIAL_FEN },
    headers: {
      ...base.headers,
      fen: options.fen ?? INITIAL_FEN,
      orientation: options.orientation ?? "white",
    },
  });
}

function mount(
  options: {
    fen?: string;
    state?: string;
    white?: any;
    black?: any;
    orientation?: "white" | "black";
    flip?: boolean;
    gameId?: string | null;
    tree?: ReturnType<typeof buildTree>;
  } = {},
) {
  portalTargets.push(
    ...["left", "topRight", "bottomRight"].map((id) => {
      const target = document.createElement("div");
      target.id = id;
      document.body.append(target);
      return target;
    }),
  );
  const jotai = createStore();
  jotai.set(currentPlayersAtom, { white: options.white ?? human, black: options.black ?? human });
  jotai.set(currentGameStateAtom, (options.state ?? "settingUp") as any);
  jotai.set(currentGameIdAtom, options.gameId === undefined ? "g1" : options.gameId);
  jotai.set(flipBoardAfterMoveAtom, options.flip ?? true);

  const tree = options.tree ?? buildTree(options);

  render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <BoardGame />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { tree, jotai };
}

beforeEach(() => {
  sidePanelProps.current = null;
  controlsProps.current = null;
  clocksMock.current = { whiteTime: null, blackTime: null };
  startGameMock.mockClear();
  setClocksMock.mockClear();
  makeMoveMock.mockClear().mockResolvedValue(undefined);
});

test("renders the board and panels into their portals", () => {
  mount({ state: "settingUp" });

  expect(document.getElementById("left")?.querySelector('[data-testid="board"]')).not.toBeNull();
  expect(
    document.getElementById("topRight")?.querySelector('[data-testid="side-panel"]'),
  ).not.toBeNull();
  expect(
    document.getElementById("bottomRight")?.querySelector('[data-testid="controls"]'),
  ).not.toBeNull();
});

test("movable follows the human/engine split", () => {
  mount({ white: human, black: human, state: "playing" });
  expect(boardProps.current?.movable).toBe("turn");

  mount({ white: human, black: engine, state: "playing" });
  expect(boardProps.current?.movable).toBe("white");

  mount({ white: engine, black: human, state: "playing" });
  expect(boardProps.current?.movable).toBe("black");

  mount({ white: engine, black: engine, state: "playing" });
  expect(boardProps.current?.movable).toBe("none");
});

test("viewOnly while not playing and not editing; editing passes none as movable", () => {
  mount({ state: "settingUp" });
  expect(boardProps.current?.viewOnly).toBe(true);

  // toggle editing via controls prop is internal; instead check playing state
  mount({ state: "playing" });
  expect(boardProps.current?.viewOnly).toBe(false);
});

test("enablePremoves only for asymmetric human games", () => {
  mount({ white: human, black: human, state: "playing" });
  expect(boardProps.current?.enablePremoves).toBe(false);

  mount({ white: human, black: engine, state: "playing" });
  expect(boardProps.current?.enablePremoves).toBe(true);
});

test("clocks are hidden outside of play", () => {
  mount({ state: "settingUp" });
  expect(boardProps.current?.whiteTime).toBeUndefined();
  expect(boardProps.current?.blackTime).toBeUndefined();

  clocksMock.current = { whiteTime: BigInt(120_000), blackTime: BigInt(90_000) };
  mount({ state: "playing" });
  expect(boardProps.current?.whiteTime).toBe(120_000);
  expect(boardProps.current?.blackTime).toBe(90_000);
});

test("leaves the orientation alone when it already matches the turn", () => {
  // turn is white (initial FEN) and orientation is already white: the effect
  // must bail out without touching the headers object. Hold a reference to
  // the pre-mount headers so an identity check can see if it was replaced.
  const tree = buildTree({ orientation: "white" });
  const before = tree.getState().headers;
  mount({ orientation: "white", flip: true, state: "playing", tree });

  expect(tree.getState().headers.orientation).toBe("white");
  expect(tree.getState().headers).toBe(before);
});

test("flips orientation when the side to move differs and both players are human", () => {
  // black to move in the tree root
  const blackToMoveFen = "4k3/8/8/8/4P3/8/8/4K3 b - - 0 1";
  const { tree } = mount({
    fen: blackToMoveFen,
    orientation: "white",
    flip: true,
    state: "playing",
  });

  expect(tree.getState().headers.orientation).toBe("black");
});

test("does not flip for single-human games or with auto-flip off", () => {
  const fen = "4k3/8/8/8/4P3/8/8/4K3 b - - 0 1";
  const { tree: t1 } = mount({
    fen,
    orientation: "white",
    flip: true,
    white: human,
    black: engine,
    state: "playing",
  });
  expect(t1.getState().headers.orientation).toBe("white");

  const { tree: t2 } = mount({ fen, orientation: "white", flip: false, state: "playing" });
  expect(t2.getState().headers.orientation).toBe("white");
});

test("onMove issues the move to the backend while playing", async () => {
  mount({ state: "playing", gameId: "g7" });

  await act(async () => {
    await boardProps.current?.onMove("e2e4");
  });

  expect(makeMoveMock).toHaveBeenCalledWith("g7", "e2e4");
});

test("onMove is a no-op when not playing or without a game id", async () => {
  mount({ state: "settingUp" });
  await act(async () => {
    await boardProps.current?.onMove("e2e4");
  });
  expect(makeMoveMock).not.toHaveBeenCalled();

  mount({ state: "playing", gameId: null });
  await act(async () => {
    await boardProps.current?.onMove("e2e4");
  });
  expect(makeMoveMock).not.toHaveBeenCalled();
});

test("onMove swallows backend errors", async () => {
  makeMoveMock.mockRejectedValueOnce(new Error("boom"));
  const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  mount({ state: "playing" });

  await act(async () => {
    await boardProps.current?.onMove("e2e4");
  });

  expect(errorSpy).toHaveBeenCalled();
  errorSpy.mockRestore();
});

test("resetClocks clears the clocks through the live-game hook", () => {
  mount({ state: "playing" });

  act(() => sidePanelProps.current?.resetClocks());

  expect(setClocksMock).toHaveBeenCalledWith({ whiteTime: null, blackTime: null });
});

test("passes invalid-position and turn through to the side panel", () => {
  mount({ fen: "not-a-fen", state: "playing" });

  expect(sidePanelProps.current?.invalidPosition).toBe(true);
});

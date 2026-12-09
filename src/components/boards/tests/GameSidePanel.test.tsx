import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import GameSidePanel from "@/components/boards/GameSidePanel";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import {
  currentGameIdAtom,
  currentGameStateAtom,
  currentPlayersAtom,
  type OpponentSettings,
} from "@/state/atoms/game";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { createTreeStore } from "@/state/store/tree";
import { defaultTree } from "@/domain/tree/tree";
import { click, render, waitFor, act } from "@/tests/harness";
import { INITIAL_FEN } from "chessops/fen";
import type { Tab } from "@/utils/tabs";
import type { EngineLog } from "@/bindings";

const abortMock = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));
const resignMock = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));
vi.mock("@/adapters/tauri/gameCommands", () => ({
  tauriGameCommands: { abort: abortMock, resign: resignMock },
}));
const getLogsMock = vi.hoisted(() =>
  vi.fn().mockResolvedValue({ status: "ok", data: [] as EngineLog[] }),
);
vi.mock("@/adapters/tauri/engineCompatibility", () => ({
  getGameEngineLogs: getLogsMock,
}));
vi.mock("@/components/common/GameInfo", () => ({ default: () => <div data-testid="game-info" /> }));
vi.mock("@/components/common/EngineLogsView", () => ({
  default: ({
    logs,
    additionalControls,
    onRefresh,
  }: {
    logs: EngineLog[];
    additionalControls?: React.ReactNode;
    onRefresh?: () => void;
  }) => (
    <div data-testid="logs-view">
      <span data-testid="log-count">{logs.length}</span>
      <button data-testid="refresh-logs" onClick={onRefresh}>
        refresh
      </button>
      <div data-testid="logs-controls">{additionalControls}</div>
    </div>
  ),
}));
vi.mock("@/components/boards/GameSetupPanel", () => ({
  default: ({
    startGame,
    invalidPosition,
  }: {
    startGame: () => void;
    invalidPosition: boolean;
  }) => (
    <button data-testid="start-game" disabled={invalidPosition} onClick={startGame}>
      start
    </button>
  ),
}));

const analysisTab: Tab = {
  name: "T",
  value: "t1",
  type: "analysis",
  gameOrigin: { kind: "none" },
} as Tab;

function humanOpponent(name = "Alice"): OpponentSettings {
  return { type: "human", name };
}
function engineOpponent(): OpponentSettings {
  return { type: "engine", engine: null, go: { t: "Depth", c: 24 } };
}

function mount(
  options: {
    state?: "settingUp" | "playing" | "gameOver";
    white?: OpponentSettings;
    black?: OpponentSettings;
    gameId?: string | null;
    turn?: "white" | "black" | undefined;
    startGame?: () => void;
    invalidPosition?: boolean;
    resetClocks?: () => void;
  } = {},
) {
  const jotai = createStore();
  jotai.set(tabsAtom, [analysisTab]);
  jotai.set(activeTabAtom, analysisTab.value);
  jotai.set(currentGameStateAtom, options.state ?? "playing");
  jotai.set(currentPlayersAtom, {
    white: options.white ?? humanOpponent(),
    black: options.black ?? humanOpponent("Bob"),
  });
  jotai.set(currentGameIdAtom, options.gameId === undefined ? "g1" : options.gameId);

  const base = defaultTree();
  const tree = createTreeStore(undefined, {
    ...base,
    root: { ...base.root, fen: INITIAL_FEN },
    headers: { ...base.headers, fen: INITIAL_FEN },
  });

  const resetClocks = options.resetClocks ?? vi.fn();
  const rendered = render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <GameSidePanel
            startGame={options.startGame ?? vi.fn()}
            invalidPosition={options.invalidPosition ?? false}
            turn={options.turn}
            resetClocks={resetClocks}
          />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { ...rendered, jotai, tree, resetClocks };
}

function buttonByText(container: HTMLElement, label: string): HTMLElement {
  const button = Array.from(container.querySelectorAll("button")).find((b) =>
    b.textContent?.includes(label),
  );
  if (!button) throw new Error(`button "${label}" not found`);
  return button;
}

beforeEach(() => {
  abortMock.mockClear();
  resignMock.mockClear();
  getLogsMock.mockClear().mockResolvedValue({ status: "ok", data: [] as EngineLog[] });
});

afterEach(() => {
  abortMock.mockReset().mockResolvedValue(undefined);
  resignMock.mockReset().mockResolvedValue(undefined);
});

test("settingUp renders the setup panel and wires startGame through", () => {
  const startGame = vi.fn();
  const { container } = mount({ state: "settingUp", startGame });

  click(container.querySelector('[data-testid="start-game"]') as HTMLElement);

  expect(startGame).toHaveBeenCalledTimes(1);
});

test("settingUp disables the start button when the position is invalid", () => {
  const { container } = mount({ state: "settingUp", invalidPosition: true });

  const button = container.querySelector('[data-testid="start-game"]') as HTMLButtonElement;

  expect(button.disabled).toBe(true);
});

test("playing with human players shows resign and calls resign with the white color when white is human", async () => {
  const { container } = mount({
    white: humanOpponent("Alice"),
    black: engineOpponent(),
    turn: "black",
  });

  click(buttonByText(container, "Resign"));

  await waitFor(() => expect(resignMock).toHaveBeenCalledWith("g1", "white"));
  expect(abortMock).not.toHaveBeenCalled();
});

test("playing with a human black player resigns as black", async () => {
  const { container } = mount({
    white: engineOpponent(),
    black: humanOpponent("Bob"),
    turn: "black",
  });

  click(buttonByText(container, "Resign"));

  await waitFor(() => expect(resignMock).toHaveBeenCalledWith("g1", "black"));
});

test("playing with two engines shows abort instead of resign and aborts the game", async () => {
  const { container, jotai, tree } = mount({
    white: engineOpponent(),
    black: engineOpponent(),
    turn: "white",
  });

  click(buttonByText(container, "Abort"));

  await waitFor(() => expect(abortMock).toHaveBeenCalledWith("g1"));
  await waitFor(() => expect(jotai.get(currentGameStateAtom)).toBe("gameOver"));
  expect(tree.getState().headers.result).toBe("*");
});

test("same-type players resign using the current turn, defaulting to black", async () => {
  const { container: withTurn } = mount({
    white: humanOpponent(),
    black: humanOpponent("Bob"),
    turn: "white",
  });
  click(buttonByText(withTurn, "Resign"));
  await waitFor(() => expect(resignMock).toHaveBeenCalledWith("g1", "white"));

  resignMock.mockClear();
  const { container: noTurn } = mount({
    white: humanOpponent(),
    black: humanOpponent("Bob"),
    turn: undefined,
  });
  click(buttonByText(noTurn, "Resign"));
  await waitFor(() => expect(resignMock).toHaveBeenCalledWith("g1", "black"));
});

test("gameOver shows a New Game button that resets the store, clocks and game id", async () => {
  const resetClocks = vi.fn();
  const { container, jotai } = mount({ state: "gameOver", resetClocks });

  click(buttonByText(container, "New Game"));

  await waitFor(() => expect(jotai.get(currentGameIdAtom)).toBeNull());
  expect(jotai.get(currentGameStateAtom)).toBe("settingUp");
  expect(resetClocks).toHaveBeenCalledTimes(1);
});

test("Analyze switches the active tab to analysis", async () => {
  const playTab: Tab = {
    name: "P",
    value: "t1",
    type: "play",
    gameOrigin: { kind: "none" },
  } as Tab;
  const jotai = createStore();
  jotai.set(tabsAtom, [playTab]);
  jotai.set(activeTabAtom, playTab.value);
  jotai.set(currentGameStateAtom, "playing");
  jotai.set(currentPlayersAtom, { white: humanOpponent(), black: humanOpponent("Bob") });
  jotai.set(currentGameIdAtom, "g1");

  const base = defaultTree();
  const tree = createTreeStore(undefined, {
    ...base,
    root: { ...base.root, fen: INITIAL_FEN },
    headers: { ...base.headers, fen: INITIAL_FEN },
  });

  const { container } = render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <GameSidePanel
            startGame={vi.fn()}
            invalidPosition={false}
            turn={"white"}
            resetClocks={vi.fn()}
          />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );

  click(buttonByText(container, "Analyze"));

  await waitFor(() => {
    const tab = jotai.get(tabsAtom).find((t) => t.value === "t1");
    expect(tab?.type).toBe("analysis");
  });
});

test("Engine Logs opens the logs view and fetches engine logs for the active color", async () => {
  getLogsMock.mockResolvedValueOnce({
    status: "ok",
    data: [{ type: "gui", value: "hi" } as EngineLog],
  });
  const { container } = mount({ white: engineOpponent(), black: humanOpponent("Bob") });

  click(buttonByText(container, "Engine Logs"));

  await waitFor(() => expect(container.querySelector('[data-testid="logs-view"]')).not.toBeNull());
  expect(getLogsMock).toHaveBeenCalledWith("g1", "white");
  await waitFor(() =>
    expect(container.querySelector('[data-testid="log-count"]')?.textContent).toBe("1"),
  );
});

test("both engines shows a color selector in the logs controls", async () => {
  const { container } = mount({ white: engineOpponent(), black: engineOpponent() });

  click(buttonByText(container, "Engine Logs"));

  const controls = container.querySelector('[data-testid="logs-controls"]') as HTMLElement;
  expect(controls.textContent).toContain("White");
  expect(controls.textContent).toContain("Black");
});

test("single-engine logs omit the color selector", async () => {
  const { container } = mount({ white: engineOpponent(), black: humanOpponent("Bob") });

  click(buttonByText(container, "Engine Logs"));

  const controls = container.querySelector('[data-testid="logs-controls"]') as HTMLElement;
  expect(controls.textContent).not.toContain("White");
});

test("closing the logs view returns to the summary", async () => {
  const { container } = mount({ white: engineOpponent(), black: humanOpponent("Bob") });

  click(buttonByText(container, "Engine Logs"));
  await waitFor(() => expect(container.querySelector('[data-testid="logs-view"]')).not.toBeNull());

  // the close ActionIcon is rendered by EngineLogsView's additionalControls; our stub renders them, so find the X icon button
  const close = Array.from(
    container.querySelectorAll('[data-testid="logs-controls"] button'),
  ).pop() as HTMLElement;
  click(close);

  await waitFor(() => expect(container.querySelector('[data-testid="logs-view"]')).toBeNull());
  expect(container.querySelector('[data-testid="game-info"]')).not.toBeNull();
});

test("refresh in the logs view re-fetches and updates the log count", async () => {
  getLogsMock.mockResolvedValue({ status: "ok", data: [{ type: "gui", value: "a" } as EngineLog] });
  const { container } = mount({ white: engineOpponent(), black: humanOpponent("Bob") });

  click(buttonByText(container, "Engine Logs"));
  await waitFor(() =>
    expect(container.querySelector('[data-testid="log-count"]')?.textContent).toBe("1"),
  );

  getLogsMock.mockResolvedValue({
    status: "ok",
    data: [{ type: "gui", value: "a" } as EngineLog, { type: "engine", value: "b" } as EngineLog],
  });
  click(container.querySelector('[data-testid="refresh-logs"]') as HTMLElement);

  await waitFor(() =>
    expect(container.querySelector('[data-testid="log-count"]')?.textContent).toBe("2"),
  );
});

test("abort without a game id is a no-op", async () => {
  const { container } = mount({ gameId: null, white: engineOpponent(), black: engineOpponent() });

  click(buttonByText(container, "Abort"));

  await new Promise((r) => setTimeout(r, 20));
  expect(abortMock).not.toHaveBeenCalled();
});

test("a deferred abort that resolves after a tab switch hits the new tab's guard", async () => {
  let resolveAbort: (() => void) | undefined;
  abortMock.mockImplementationOnce(
    () =>
      new Promise<void>((resolve) => {
        resolveAbort = resolve;
      }),
  );

  const gameTab: Tab = {
    name: "Game",
    value: "t1",
    type: "play",
    gameOrigin: { kind: "none" },
  } as Tab;
  const setupTab: Tab = {
    name: "Setup",
    value: "t2",
    type: "analysis",
    gameOrigin: { kind: "none" },
  } as Tab;
  const jotai = createStore();
  jotai.set(tabsAtom, [gameTab, setupTab]);
  // give the setup tab its own phase before the game tab starts playing
  jotai.set(activeTabAtom, setupTab.value);
  jotai.set(currentGameStateAtom, "settingUp");
  jotai.set(activeTabAtom, gameTab.value);
  jotai.set(currentGameStateAtom, "playing");
  jotai.set(currentGameIdAtom, "g1");
  jotai.set(currentPlayersAtom, { white: engineOpponent(), black: engineOpponent() });

  const base = defaultTree();
  const tree = createTreeStore(undefined, {
    ...base,
    root: { ...base.root, fen: INITIAL_FEN },
    headers: { ...base.headers, fen: INITIAL_FEN },
  });

  const { container } = render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <GameSidePanel
            startGame={vi.fn()}
            invalidPosition={false}
            turn={"white"}
            resetClocks={vi.fn()}
          />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );

  click(buttonByText(container, "Abort"));
  expect(abortMock).toHaveBeenCalledWith("g1");

  // the user switches to the setup tab while the abort command is in flight
  act(() => jotai.set(activeTabAtom, setupTab.value));

  await act(async () => resolveAbort!());

  // the phase write resolved on the setup tab, where `aborted` is a no-op
  expect(jotai.get(currentGameStateAtom)).toBe("settingUp");
  // the game tab keeps its playing phase: the guard is not an identity check
  act(() => jotai.set(activeTabAtom, gameTab.value));
  expect(jotai.get(currentGameStateAtom)).toBe("playing");
  // the result write is not tab-scoped, so the stray result lands on the tree
  expect(tree.getState().headers.result).toBe("*");
});

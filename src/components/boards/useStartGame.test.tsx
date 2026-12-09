import { notifications } from "@mantine/notifications";
import { error } from "@tauri-apps/plugin-log";
import { createStore, Provider } from "jotai";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { commands } from "@/bindings";
import { INITIAL_FEN } from "chessops/fen";
import {
  gameIdFamily,
  currentGameIdAtom,
  currentGameStateAtom,
  currentPlayersAtom,
  DEFAULT_TIME_CONTROL,
  gameInputColorAtom,
  gamePlayer1SettingsAtom,
  gamePlayer2SettingsAtom,
} from "@/state/atoms/game";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { createTreeStore } from "@/state/store/tree";
import { useStartGame } from "./useStartGame";

vi.mock("@tauri-apps/plugin-log", () => ({
  error: vi.fn<typeof error>(),
}));

it("logs the backend error and shows a red notification when a game fails to start", async () => {
  const message = "Could not start engine: executable not found";
  const startCommand = vi
    .spyOn(commands, "startGame")
    .mockResolvedValue({ status: "error", error: message });
  const show = vi.spyOn(notifications, "show").mockReturnValue("start-error");
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);

  const state = createStore();
  const tree = createTreeStore();
  const setClocks = vi.fn<Parameters<typeof useStartGame>[1]>();
  const container = document.createElement("div");
  const root = createRoot(container);

  function Harness() {
    const startGame = useStartGame(tree, setClocks);
    return (
      <button type="button" onClick={() => void startGame()}>
        Start game
      </button>
    );
  }

  try {
    await act(async () => {
      root.render(
        <Provider store={state}>
          <Harness />
        </Provider>,
      );
    });
    await act(async () => {
      container.querySelector("button")?.click();
    });

    expect(startCommand).toHaveBeenCalledOnce();
    expect(error).toHaveBeenCalledExactlyOnceWith(message);
    expect(show).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ title: "Error", message, color: "red" }),
    );
    expect(state.get(currentGameStateAtom)).toBe("settingUp");
    expect(setClocks).not.toHaveBeenCalled();
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  }
});

it("does not start a game when no tab is selected", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const startCommand = vi.spyOn(commands, "startGame").mockResolvedValue({
    status: "ok",
    data: {
      initialFen: INITIAL_FEN,
      moves: [],
      currentFen: INITIAL_FEN,
      ply: 1,
      turn: "white",
      status: "playing",
      gameId: "tab-1-game",
      whiteTime: BigInt(180000),
      blackTime: BigInt(180000),
      whitePlayer: "Alice",
      blackPlayer: "Bob",
    },
  });

  const state = createStore();
  state.set(tabsAtom, [
    { value: "tab-1", name: "Tab 1", type: "analysis", gameOrigin: { kind: "none" } },
  ]);
  state.set(activeTabAtom, null);
  const tree = createTreeStore();
  const setClocks = vi.fn<Parameters<typeof useStartGame>[1]>();
  const container = document.createElement("div");
  const root = createRoot(container);

  function Harness() {
    const startGame = useStartGame(tree, setClocks);
    return (
      <button type="button" onClick={() => void startGame()}>
        Start game
      </button>
    );
  }

  try {
    await act(async () => {
      root.render(
        <Provider store={state}>
          <Harness />
        </Provider>,
      );
    });
    await act(async () => {
      container.querySelector("button")?.click();
    });

    // the old tabValue setter threw in onStarting before the backend command;
    // a null selection keeps that "no start" outcome (no unowned game)
    expect(startCommand).not.toHaveBeenCalled();
    expect(setClocks).not.toHaveBeenCalled();
    expect(state.get(gameIdFamily("tab-1"))).toBeNull();
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  }
});

it("applies the started game to the tree, clocks, tabs and players", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const startCommand = vi.spyOn(commands, "startGame").mockResolvedValue({
    status: "ok",
    data: {
      initialFen: INITIAL_FEN,
      moves: [
        {
          uci: "e2e4",
          san: "e4",
          fenAfter: INITIAL_FEN,
          clock: null,
          whiteTime: BigInt(180000),
          blackTime: BigInt(180000),
        },
      ],
      currentFen: INITIAL_FEN,
      ply: 1,
      turn: "black",
      status: "playing",
      gameId: "tab-1-game",
      whiteTime: BigInt(180000),
      blackTime: BigInt(180000),
      whitePlayer: "Alice",
      blackPlayer: "Engine",
    },
  });

  const state = createStore();
  state.set(tabsAtom, [
    { value: "tab-1", name: "Tab 1", type: "analysis", gameOrigin: { kind: "none" } },
  ]);
  state.set(activeTabAtom, "tab-1");
  state.set(gameInputColorAtom, "white");
  state.set(gamePlayer1SettingsAtom, { type: "human", name: "Alice" });
  state.set(gamePlayer2SettingsAtom, {
    type: "engine",
    engine: {
      type: "local",
      id: "e1",
      name: "Engine",
      version: "1",
      path: "/bin/engine",
      loaded: false,
    },
    go: { t: "Infinite" },
    timeControl: DEFAULT_TIME_CONTROL,
  });
  const tree = createTreeStore();
  const setClocks = vi.fn<Parameters<typeof useStartGame>[1]>();
  const container = document.createElement("div");
  const root = createRoot(container);

  function Harness() {
    const startGame = useStartGame(tree, setClocks);
    return (
      <button type="button" onClick={() => void startGame()}>
        Start game
      </button>
    );
  }

  try {
    await act(async () => {
      root.render(
        <Provider store={state}>
          <Harness />
        </Provider>,
      );
    });
    await act(async () => {
      container.querySelector("button")?.click();
    });

    const config = startCommand.mock.calls[0][1];
    expect(config.white).toEqual({ type: "human", name: "Alice" });
    expect(config.black).toMatchObject({
      type: "engine",
      name: "Engine",
      path: "/bin/engine",
      go: null,
      options: [],
    });
    expect(config.blackTimeControl).toEqual({ initialTime: 180_000, increment: 2_000 });
    expect(state.get(currentGameStateAtom)).toBe("playing");
    expect(setClocks).toHaveBeenCalledExactlyOnceWith({ whiteTime: 180000, blackTime: 180000 });
    expect(tree.getState().root.fen).toBe(INITIAL_FEN);
    expect(tree.getState().headers.white).toBe("Alice");
    expect(tree.getState().headers.black).toBe("Engine");
    expect(state.get(tabsAtom)).toEqual([
      {
        value: "tab-1",
        name: "Alice vs. Engine",
        type: "analysis",
        gameOrigin: { kind: "none" },
      },
    ]);
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  }
});

it("pins the tab retargeting of a start that resolves after a tab switch", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  type StartResult = Awaited<ReturnType<typeof commands.startGame>>;
  let resolveStart: ((value: StartResult) => void) | undefined;
  vi.spyOn(commands, "startGame").mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        resolveStart = resolve;
      }),
  );

  const state = createStore();
  state.set(tabsAtom, [
    { value: "tab-1", name: "Tab 1", type: "analysis", gameOrigin: { kind: "none" } },
    { value: "tab-2", name: "Tab 2", type: "analysis", gameOrigin: { kind: "none" } },
  ]);
  state.set(activeTabAtom, "tab-1");
  state.set(gameInputColorAtom, "white");
  state.set(gamePlayer1SettingsAtom, { type: "human", name: "Alice" });
  state.set(gamePlayer2SettingsAtom, { type: "human", name: "Bob" });
  const tree = createTreeStore();
  const setClocks = vi.fn<Parameters<typeof useStartGame>[1]>();
  const container = document.createElement("div");
  const root = createRoot(container);

  function Harness() {
    const startGame = useStartGame(tree, setClocks);
    return (
      <button type="button" onClick={() => void startGame()}>
        Start game
      </button>
    );
  }

  try {
    await act(async () => {
      root.render(
        <Provider store={state}>
          <Harness />
        </Provider>,
      );
    });
    await act(async () => {
      container.querySelector("button")?.click();
    });

    // the start-time writes (game id, players) resolve on the tab that was
    // active when the user clicked Start
    expect(state.get(currentGameIdAtom)).toBe("tab-1-game");

    // the user switches tabs while the command is in flight
    act(() => state.set(activeTabAtom, "tab-2"));

    await act(async () => {
      resolveStart!({
        status: "ok",
        data: {
          initialFen: INITIAL_FEN,
          moves: [],
          currentFen: INITIAL_FEN,
          ply: 1,
          turn: "white",
          status: "playing",
          gameId: "tab-1-game",
          whiteTime: BigInt(180000),
          blackTime: BigInt(180000),
          whitePlayer: "Alice",
          blackPlayer: "Bob",
        },
      });
    });

    // the phase write resolved on the originating tab (S-14): the newly
    // selected tab-2 never sees it
    expect(state.get(currentGameStateAtom)).toBe("settingUp");
    expect(state.get(currentGameIdAtom)).toBeNull();
    expect(setClocks).toHaveBeenCalledExactlyOnceWith({ whiteTime: 180000, blackTime: 180000 });

    // the originating tab carries the started game and the players, and the
    // tab rename targeted that tab
    act(() => state.set(activeTabAtom, "tab-1"));
    expect(state.get(currentGameStateAtom)).toBe("playing");
    expect(state.get(currentGameIdAtom)).toBe("tab-1-game");
    expect(state.get(currentPlayersAtom)).toEqual({
      white: { type: "human", name: "Alice" },
      black: { type: "human", name: "Bob" },
    });
    expect(state.get(tabsAtom)).toEqual([
      { value: "tab-1", name: "Alice vs. Bob", type: "analysis", gameOrigin: { kind: "none" } },
      { value: "tab-2", name: "Tab 2", type: "analysis", gameOrigin: { kind: "none" } },
    ]);
  } finally {
    await act(async () => root.unmount());
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  }
});

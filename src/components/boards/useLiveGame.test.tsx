import { createStore, Provider } from "jotai";
import { act, type RefObject, useEffect } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { startLiveGame } from "@/application/game/liveGame";
import type { ChessgroundRef } from "@/chessground/Chessground";
import { currentGameIdAtom, currentGameStateAtom } from "@/state/atoms/game";
import { createTreeStore } from "@/state/store/tree";
import { syncGameMoves } from "./gameMoves";
import { gameClocks, useLiveGame } from "./useLiveGame";

vi.mock("@/application/game/liveGame", () => ({
  startLiveGame: vi.fn<(gameId: string, options: unknown) => () => Promise<void>>(),
}));
vi.mock("@/adapters/tauri/liveGameEvents", () => ({ tauriLiveGameEvents: {} }));
vi.mock("@/adapters/browser/timers", () => ({ browserTimerPort: {} }));
vi.mock("./gameMoves", () => ({
  syncGameMoves: vi.fn<(store: unknown, moves: unknown) => void>(),
}));

type LiveGameArgs = Parameters<typeof startLiveGame>[1];
type Callbacks = LiveGameArgs["callbacks"];
type HookResult = ReturnType<typeof useLiveGame>;

const startLiveGameMock = vi.mocked(startLiveGame);
const syncGameMovesMock = vi.mocked(syncGameMoves);

function renderLiveGame(initialGameId: string | null, state: "playing" | "settingUp") {
  const jotaiStore = createStore();
  jotaiStore.set(currentGameIdAtom, initialGameId);
  jotaiStore.set(currentGameStateAtom, state);
  const tree = createTreeStore();
  const playPremove = vi.fn<() => void>();
  const cgRef: RefObject<ChessgroundRef | null> = {
    current: { playPremove } as unknown as ChessgroundRef,
  };
  const container = document.createElement("div");
  const root = createRoot(container);
  const result: { current: HookResult | null } = { current: null };

  function Harness() {
    const value = useLiveGame(tree, cgRef);
    useEffect(() => {
      result.current = value;
    }, [value]);
    return null;
  }

  const render = () =>
    act(async () => {
      root.render(
        <Provider store={jotaiStore}>
          <Harness />
        </Provider>,
      );
    });

  let unmounted = false;
  const unmount = async () => {
    if (unmounted) return;
    unmounted = true;
    await act(async () => root.unmount());
  };
  mounted.push(unmount);

  return {
    cgRef,
    jotaiStore,
    playPremove,
    render,
    root,
    result,
    tree,
    unmount,
  };
}

function callbacksOf(): Callbacks {
  const call = startLiveGameMock.mock.calls.at(-1);
  if (!call) throw new Error("startLiveGame was not called");
  return call[1].callbacks;
}

const mounted: (() => Promise<void>)[] = [];

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  startLiveGameMock.mockReset();
  startLiveGameMock.mockReturnValue(vi.fn<() => Promise<void>>().mockResolvedValue());
  syncGameMovesMock.mockReset();
});

afterEach(async () => {
  // A failing assertion must not leave a component mounted for the next test.
  await Promise.all(mounted.splice(0).map((unmount) => unmount()));
  vi.unstubAllGlobals();
});

it("converts bigint clock times to numbers", () => {
  expect(gameClocks({ whiteTime: BigInt(180000), blackTime: null })).toEqual({
    whiteTime: 180000,
    blackTime: null,
  });
});

it("does not start a game without a game id", async () => {
  const { render, unmount } = renderLiveGame(null, "playing");
  await render();

  expect(startLiveGameMock).not.toHaveBeenCalled();
  await unmount();
});

it("does not start a game outside the playing state", async () => {
  const { render, unmount } = renderLiveGame("game-1", "settingUp");
  await render();

  expect(startLiveGameMock).not.toHaveBeenCalled();
  await unmount();
});

it("starts the live game with the tauri and browser ports", async () => {
  const { render, unmount } = renderLiveGame("game-1", "playing");
  await render();

  expect(startLiveGameMock).toHaveBeenCalledExactlyOnceWith("game-1", {
    events: {},
    timers: {},
    callbacks: expect.objectContaining({
      updateClocks: expect.any(Function),
      syncMoves: expect.any(Function),
      playPremove: expect.any(Function),
      finish: expect.any(Function),
    }),
  });
  await unmount();
});

it("updates the clocks when the game reports new times", async () => {
  const { render, result, unmount } = renderLiveGame("game-1", "playing");
  await render();

  await act(async () =>
    callbacksOf().updateClocks({ whiteTime: BigInt(5000), blackTime: BigInt(6000) }),
  );

  expect(result.current).toMatchObject({ whiteTime: 5000, blackTime: 6000 });
  await unmount();
});

it("exposes setClocks to the caller", async () => {
  const { render, result, unmount } = renderLiveGame("game-1", "playing");
  await render();

  await act(async () => result.current?.setClocks({ whiteTime: 1000, blackTime: null }));

  expect(result.current).toMatchObject({ whiteTime: 1000, blackTime: null });
  await unmount();
});

it("syncs the moves into the tree store", async () => {
  const { render, tree, unmount } = renderLiveGame("game-1", "playing");
  await render();

  const moves = [{ uci: "e2e4", clock: null }];
  await act(async () => callbacksOf().syncMoves(moves));

  expect(syncGameMovesMock).toHaveBeenCalledExactlyOnceWith(tree, moves);
  await unmount();
});

it("plays a pending premove through chessground", async () => {
  const { render, playPremove, unmount } = renderLiveGame("game-1", "playing");
  await render();

  await act(async () => callbacksOf().playPremove());

  expect(playPremove).toHaveBeenCalledOnce();
  await unmount();
});

it("marks the game over without a result update", async () => {
  const { render, jotaiStore, tree, unmount } = renderLiveGame("game-1", "playing");
  await render();

  await act(async () => callbacksOf().finish());

  expect(jotaiStore.get(currentGameStateAtom)).toBe("gameOver");
  expect(tree.getState().headers.result).toBe("*");
  await unmount();
});

it.each([["1-0"], ["0-1"], ["1/2-1/2"]] as const)(
  "marks the game over and stores the %s outcome for a live subscription",
  async (outcome) => {
    const { render, jotaiStore, tree, unmount } = renderLiveGame("game-1", "playing");
    await render();

    await act(async () => callbacksOf().finish(outcome));

    expect(jotaiStore.get(currentGameStateAtom)).toBe("gameOver");
    expect(tree.getState().headers.result).toBe(outcome);
    await unmount();
  },
);

it("disposes the game on unmount", async () => {
  const dispose = vi.fn<() => Promise<void>>().mockResolvedValue();
  startLiveGameMock.mockReturnValue(dispose);
  const { render, unmount } = renderLiveGame("game-1", "playing");
  await render();

  await unmount();

  expect(dispose).toHaveBeenCalledOnce();
});

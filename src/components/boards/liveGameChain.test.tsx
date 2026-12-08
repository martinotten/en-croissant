import { createStore, Provider } from "jotai";
import { act, type RefObject } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { ChessgroundRef } from "@/chessground/Chessground";
import { currentGameIdAtom, currentGameStateAtom } from "@/state/atoms/game";
import { createTreeStore } from "@/state/store/tree";
import type { GameMove, GameOverEvent, Outcome } from "@/bindings";
import { useLiveGame } from "./useLiveGame";

// The chain test drives a typed GameOverEvent through the REAL adapter, use
// case and hook; only the Tauri transport (bindings) is mocked.
const transport = vi.hoisted(() => ({
  getGameState: vi.fn<typeof import("@/bindings").commands.getGameState>(),
  listenMove: vi.fn<typeof import("@/bindings").events.gameMoveEvent.listen>(),
  listenClock: vi.fn<typeof import("@/bindings").events.clockUpdateEvent.listen>(),
  listenGameOver: vi.fn<typeof import("@/bindings").events.gameOverEvent.listen>(),
}));

vi.mock("@/bindings", () => ({
  commands: { getGameState: transport.getGameState },
  events: {
    gameMoveEvent: { listen: transport.listenMove },
    clockUpdateEvent: { listen: transport.listenClock },
    gameOverEvent: { listen: transport.listenGameOver },
  },
}));

const renders: (() => Promise<void>)[] = [];

function renderChain() {
  const jotaiStore = createStore();
  jotaiStore.set(currentGameIdAtom, "game-1");
  jotaiStore.set(currentGameStateAtom, "playing");
  const tree = createTreeStore();
  const cgRef: RefObject<ChessgroundRef | null> = {
    current: { playPremove: vi.fn<() => void>() } as unknown as ChessgroundRef,
  };
  const container = document.createElement("div");
  const root = createRoot(container);

  function Harness() {
    useLiveGame(tree, cgRef);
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
  renders.push(unmount);

  return { jotaiStore, tree, render, unmount };
}

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  transport.getGameState.mockReset().mockResolvedValue({
    status: "ok",
    data: {
      gameId: "game-1",
      status: "playing",
      initialFen: "",
      moves: [],
      currentFen: "",
      ply: 0,
      turn: "white",
      whiteTime: null,
      blackTime: null,
      whitePlayer: "",
      blackPlayer: "",
    },
  });
  transport.listenMove.mockReset().mockResolvedValue(() => {});
  transport.listenClock.mockReset().mockResolvedValue(() => {});
  transport.listenGameOver.mockReset().mockResolvedValue(() => {});
});

afterEach(async () => {
  await Promise.all(renders.splice(0).map((unmount) => unmount()));
  vi.unstubAllGlobals();
});

const moves: GameMove[] = [];

// The cases carry the generated event type, so a discriminant or payload
// change in the bindings fails the fixture instead of a cast.
const gameOverCases: [result: GameOverEvent["result"], outcome: Outcome][] = [
  [{ type: "whiteWins", reason: "checkmate" }, "1-0"],
  [{ type: "blackWins", reason: "resignation" }, "0-1"],
  [{ type: "draw", reason: "stalemate" }, "1/2-1/2"],
];

it.each(gameOverCases)(
  "a typed GameOverEvent %o reaches the atom and the tree through the real chain",
  async (result, outcome) => {
    const { jotaiStore, tree, render, unmount } = renderChain();
    await render();

    // the typed transport mock gives the real listener; invoke it with a
    // full tauri Event so the fixture is checked against GameOverEvent
    const gameOverListener = transport.listenGameOver.mock.calls[0][0];
    await act(async () => {
      gameOverListener({
        event: "game-over-event",
        id: 1,
        payload: { gameId: "game-1", moves, result },
      });
    });

    expect(jotaiStore.get(currentGameStateAtom)).toBe("gameOver");
    expect(tree.getState().headers.result).toBe(outcome);

    await unmount();
  },
);

it("keeps a live game on a playing snapshot", async () => {
  const { jotaiStore, render, unmount } = renderChain();
  await render();

  expect(jotaiStore.get(currentGameStateAtom)).toBe("playing");

  await unmount();
});

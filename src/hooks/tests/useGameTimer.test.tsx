import { parseFen } from "chessops/fen";
import { INITIAL_FEN } from "chessops/fen";
import { createStore, Provider } from "jotai";
import type { ReactNode } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { Tab } from "@/application/tabs/types";
import { useGameTimer } from "@/hooks/useGameTimer";
import { currentPlayersAtom } from "@/state/atoms/game";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { act, advance, renderHook } from "@/tests/harness";

const tab: Tab = { name: "Play", type: "play", value: "play-1", gameOrigin: { kind: "none" } };

// `fullmoves` drives the increment branch, so the positions come from real FENs.
const whiteToMove = parseFen(INITIAL_FEN).unwrap();
const blackToMoveSecondMove = parseFen(
  "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 2",
).unwrap();
const blackToMoveFirstMove = parseFen(
  "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
).unwrap();

function setup({
  pos,
  increment = 200,
}: {
  pos?: typeof whiteToMove;
  increment?: number;
} = {}) {
  const jotaiStore = createStore();
  jotaiStore.set(tabsAtom, [tab]);
  jotaiStore.set(activeTabAtom, tab.value);
  jotaiStore.set(currentPlayersAtom, {
    white: { type: "human", name: "white", timeControl: { seconds: 300, increment } },
    black: { type: "human", name: "black", timeControl: { seconds: 300, increment } },
  });

  const setGameState = vi.fn<(state: "playing" | "settingUp" | "gameOver") => void>();
  const setResult = vi.fn<(result: string) => void>();

  // The app sets the clocks up while the game is still "settingUp" and moves to
  // "playing" afterwards, which is what gives the interval a live closure.
  let gameState = "settingUp";
  const wrapper = ({ children }: { children: ReactNode }) => (
    <Provider store={jotaiStore}>{children}</Provider>
  );
  const rendered = renderHook(
    () =>
      useGameTimer({
        gameState,
        pos,
        setGameState,
        setResult,
      } as never),
    { wrapper },
  );

  return {
    ...rendered,
    setGameState,
    setResult,
    startPlaying: () => {
      gameState = "playing";
      rendered.rerender();
    },
  };
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

test("does not run a clock while the game is being set up", async () => {
  const { result, setGameState } = setup({ pos: whiteToMove });

  act(() => result.current.setWhiteTime(1000));
  await advance(500);

  expect(result.current.whiteTime).toBe(1000);
  expect(result.current.blackTime).toBeNull();
  expect(setGameState).not.toHaveBeenCalled();
});

test("counts down the side to move", async () => {
  const { result, startPlaying } = setup({ pos: whiteToMove });

  act(() => result.current.setWhiteTime(1000));
  startPlaying();
  await advance(300);

  expect(result.current.whiteTime).toBe(700);
  expect(result.current.blackTime).toBeNull();
});

test("counts down black when it is black's turn", async () => {
  const { result, startPlaying } = setup({ pos: blackToMoveSecondMove });

  act(() => result.current.setBlackTime(1000));
  startPlaying();
  await advance(200);

  expect(result.current.blackTime).toBe(800);
});

test("ends the game when white runs out of time", async () => {
  const { result, setGameState, setResult, startPlaying } = setup({ pos: whiteToMove });

  act(() => result.current.setWhiteTime(100));
  startPlaying();
  await advance(100);

  expect(setGameState).toHaveBeenCalledWith("gameOver");
  expect(setResult).toHaveBeenCalledWith("0-1");
});

test("ends the game when black runs out of time", async () => {
  const { result, setGameState, setResult, startPlaying } = setup({
    pos: blackToMoveSecondMove,
  });

  act(() => result.current.setBlackTime(100));
  startPlaying();
  await advance(100);

  expect(setGameState).toHaveBeenCalledWith("gameOver");
  expect(setResult).toHaveBeenCalledWith("1-0");
});

test("gives white the increment when black is to move after the first move", async () => {
  const { result, startPlaying } = setup({ pos: blackToMoveSecondMove, increment: 200 });

  act(() => result.current.setWhiteTime(1000));
  startPlaying();

  // The increment lands when the clock starts running, before the first tick.
  expect(result.current.whiteTime).toBe(1200);
});

test("skips black's increment on the first move", async () => {
  const { result, startPlaying } = setup({ pos: blackToMoveFirstMove, increment: 200 });

  act(() => result.current.setBlackTime(1000));
  startPlaying();

  expect(result.current.blackTime).toBe(1000);
});

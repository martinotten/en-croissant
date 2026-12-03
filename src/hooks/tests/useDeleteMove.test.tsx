import { createStore, Provider } from "jotai";
import type { ReactNode } from "react";
import { beforeEach, expect, test, vi } from "vitest";
import { tauriGameCommands } from "@/adapters/tauri/gameCommands";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { useDeleteMove } from "@/hooks/useDeleteMove";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { currentGameIdAtom, currentGameStateAtom } from "@/state/atoms/game";
import type { Tab } from "@/application/tabs/types";
import { createTreeStore } from "@/state/store/tree";
import { act, flush, renderHook } from "@/tests/harness";

vi.mock("@/adapters/tauri/gameCommands", () => ({
  tauriGameCommands: {
    takeBack: vi.fn<(gameId: string, ply: number) => Promise<unknown>>(),
  },
}));

const takeBack = vi.mocked(tauriGameCommands.takeBack);

const playTab: Tab = {
  name: "Play",
  type: "play",
  value: "play-1",
  gameOrigin: { kind: "none" },
};
const analysisTab: Tab = {
  name: "Analysis",
  type: "analysis",
  value: "analysis-1",
  gameOrigin: { kind: "none" },
};

function setup(options: {
  tab?: Tab;
  gameState?: "playing" | "settingUp" | "gameOver";
  gameId?: string | null;
}) {
  const store = createTreeStore();
  store.setState({ ...store.getState(), position: [0, 0] });
  const deleteMove = vi.spyOn(store.getState(), "deleteMove");

  const jotaiStore = createStore();
  const tab = options.tab ?? playTab;
  jotaiStore.set(tabsAtom, [tab]);
  jotaiStore.set(activeTabAtom, tab.value);
  jotaiStore.set(currentGameStateAtom, options.gameState ?? "playing");
  jotaiStore.set(currentGameIdAtom, options.gameId === undefined ? "game-1" : options.gameId);

  const wrapper = ({ children }: { children: ReactNode }) => (
    <Provider store={jotaiStore}>
      <TreeStateContext.Provider value={store}>{children}</TreeStateContext.Provider>
    </Provider>
  );

  return { store, deleteMove, ...renderHook(() => useDeleteMove(), { wrapper }) };
}

beforeEach(() => {
  takeBack.mockReset();
});

test("takes the move back through the game command while a live game is playing", async () => {
  takeBack.mockResolvedValue({ status: "ok" });
  const { result, deleteMove } = setup({});

  await result.current();

  expect(takeBack).toHaveBeenCalledWith("game-1", 1);
  expect(deleteMove).toHaveBeenCalledWith([0, 0]);
});

test("keeps the move when the game command reports an error", async () => {
  takeBack.mockResolvedValue({ status: "error", error: "not running" });
  const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
  const { result, deleteMove } = setup({});

  await result.current();

  expect(consoleError).toHaveBeenCalledWith("Failed to delete game move:", "not running");
  expect(deleteMove).not.toHaveBeenCalled();
  consoleError.mockRestore();
});

test("keeps the move when the game command throws", async () => {
  takeBack.mockRejectedValue(new Error("ipc down"));
  const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
  const { result, deleteMove } = setup({});

  await result.current();

  expect(consoleError).toHaveBeenCalledWith("Failed to delete game move:", expect.any(Error));
  expect(deleteMove).not.toHaveBeenCalled();
  consoleError.mockRestore();
});

test("does not touch the game command for a variation move", async () => {
  const { result, deleteMove } = setup({});
  // A variation path is not part of the game the backend knows about, so the
  // hook refuses the deletion instead of diverging from the backend position.
  await result.current([1, 0]);

  expect(takeBack).not.toHaveBeenCalled();
  expect(deleteMove).not.toHaveBeenCalled();
});

test("does nothing without a game id", async () => {
  const { result, deleteMove } = setup({ gameId: null });

  await result.current();

  expect(takeBack).not.toHaveBeenCalled();
  expect(deleteMove).not.toHaveBeenCalled();
});

test("deletes directly when the tab is not a live game", async () => {
  const { result, deleteMove } = setup({ tab: analysisTab });

  await result.current();

  expect(takeBack).not.toHaveBeenCalled();
  expect(deleteMove).toHaveBeenCalledWith([0, 0]);
});

test("deletes directly while the game is not playing", async () => {
  const { result, deleteMove } = setup({ gameState: "settingUp" });

  await result.current();

  expect(takeBack).not.toHaveBeenCalled();
  expect(deleteMove).toHaveBeenCalledWith([0, 0]);
});

test("ignores an empty path", async () => {
  const { result, deleteMove, store } = setup({});

  store.setState({ ...store.getState(), position: [] });
  await result.current();

  expect(takeBack).not.toHaveBeenCalled();
  expect(deleteMove).not.toHaveBeenCalled();
});

test("flushes without unhandled rejections", async () => {
  takeBack.mockResolvedValue({ status: "ok" });
  const { result } = setup({});

  await act(async () => {
    await result.current();
  });
  await expect(flush()).resolves.toBeUndefined();
});

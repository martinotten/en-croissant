import { parseUci } from "chessops";
import { createStore, Provider } from "jotai";
import type { ReactNode } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { commands, type PuzzleDatabaseInfo } from "@/bindings";
import { puzzleCommands } from "@/adapters/tauri/puzzleCommands";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { usePuzzlesSession } from "@/components/puzzles/usePuzzlesSession";
import { selectedPuzzleDbAtom } from "@/state/atoms/puzzles";
import { createTreeStore } from "@/state/store/tree";
import type { Puzzle } from "@/utils/puzzles";
import { act, advance, flush, renderHook } from "@/tests/harness";

vi.mock("@/adapters/tauri/puzzleCommands", () => ({
  puzzleCommands: {
    getPuzzle: vi.fn<typeof commands.getPuzzle>(),
    getThemesForPuzzle: vi.fn<typeof commands.getThemesForPuzzle>(),
    getPuzzleThemes: vi
      .fn<typeof commands.getPuzzleThemes>()
      .mockResolvedValue({ status: "ok", data: [] as string[] }),
    deletePuzzleDatabase: vi.fn<typeof commands.deletePuzzleDatabase>(),
  },
}));

vi.mock("@/utils/puzzles", () => ({
  getPuzzleDatabases: vi.fn<() => Promise<PuzzleDatabaseInfo[]>>().mockResolvedValue([]),
}));

const START_FEN = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";

function sessionPuzzle(
  id: number,
  moves: string[],
  completion: Puzzle["completion"] = "incomplete",
): Puzzle {
  return {
    id,
    fen: START_FEN,
    moves,
    rating: 1500,
    rating_deviation: 80,
    popularity: 90,
    nb_plays: 100,
    completion,
  };
}

function mountSession(id = "p1", puzzles: Puzzle[] = [sessionPuzzle(0, ["e2e4", "e7e5"])]) {
  sessionStorage.setItem(`${id}-puzzles`, JSON.stringify(puzzles));
  const store = createStore();
  const tree = createTreeStore();

  function Wrapper({ children }: { children: ReactNode }) {
    return (
      <Provider store={store}>
        <TreeStateContext.Provider value={tree}>{children}</TreeStateContext.Provider>
      </Provider>
    );
  }

  const rendered = renderHook(() => usePuzzlesSession(id), { wrapper: Wrapper });
  return { ...rendered, store, tree };
}

beforeEach(() => {
  vi.useFakeTimers();
  sessionStorage.clear();
  localStorage.clear();
});

afterEach(() => {
  vi.useRealTimers();
});

test("plays the whole solution and clears the playback flag", async () => {
  const { result, tree, unmount } = mountSession();
  await flush();

  await act(async () => {
    void result.current.playSolution();
  });

  // the runner plays the first solution move before its first delay
  expect(result.current.isPlayingSolution).toBe(true);
  expect(tree.getState().position).toHaveLength(1);

  await advance(500);
  expect(tree.getState().position).toHaveLength(2);
  expect(result.current.isPlayingSolution).toBe(true);

  await advance(500);
  expect(result.current.isPlayingSolution).toBe(false);

  await unmount();
});

test("clearSession aborts a running solution instead of moving on", async () => {
  const { result, tree, unmount } = mountSession();
  await flush();

  await act(async () => {
    void result.current.playSolution();
  });

  act(() => result.current.clearSession());
  expect(tree.getState().position).toHaveLength(0);

  // the pending runner wakes up, sees the abort and must not play move two
  await advance(1_000);
  expect(tree.getState().position).toHaveLength(0);
  expect(result.current.isPlayingSolution).toBe(false);

  await unmount();
});

test("selectPuzzle aborts the running solution and loads the selected puzzle", async () => {
  const puzzles = [sessionPuzzle(0, ["e2e4", "e7e5"]), sessionPuzzle(1, ["d2d4", "d7d5"])];
  const { result, tree, unmount } = mountSession("p1", puzzles);
  await flush();

  await act(async () => {
    void result.current.playSolution();
  });

  act(() => result.current.selectPuzzle(1));

  expect(result.current.currentPuzzle).toBe(1);
  // selectPuzzle resets the tree and plays the selected puzzle's first move
  expect(tree.getState().position).toHaveLength(1);

  await advance(1_000);
  expect(result.current.isPlayingSolution).toBe(false);
  // the aborted runner never appended the previous puzzle's second move
  expect(tree.getState().position).toHaveLength(1);

  await unmount();
});

test("showHint stops the runner and draws the hint on the current position", async () => {
  const { result, tree, unmount } = mountSession();
  await flush();

  await act(async () => {
    void result.current.playSolution();
  });

  act(() => result.current.showHint());

  expect(result.current.isPlayingSolution).toBe(false);
  expect(result.current.puzzles[0].completion).toBe("incorrect");
  const shapes = tree.getState().currentNode().shapes;
  expect(shapes).toContainEqual({ orig: "e7", dest: "e5", brush: "green" });

  await advance(1_000);
  expect(tree.getState().position).toHaveLength(1);

  await unmount();
});

test("showHint marks a fresh incomplete puzzle incorrect without a hint position", async () => {
  const { result, unmount } = mountSession();
  await flush();

  act(() => result.current.showHint());

  expect(result.current.isPlayingSolution).toBe(false);
  expect(result.current.puzzles[0].completion).toBe("incorrect");
  expect(result.current.timerStart).toBeNull();

  await unmount();
});

test("the catalog and theme probes stay silent for an empty selection", async () => {
  const { result, unmount } = mountSession();
  await flush();

  expect(result.current.puzzleDbs).toEqual([]);
  expect(result.current.selectedDb).toBeNull();
  expect(vi.mocked(puzzleCommands.getPuzzleThemes)).not.toHaveBeenCalled();

  await unmount();
});

test("a restarted solution owns the playback flag through its final delay", async () => {
  const { result, tree, unmount } = mountSession();
  await flush();

  await act(async () => {
    void result.current.playSolution();
  });
  await advance(750); // the first run reached its final delay

  await act(async () => {
    void result.current.playSolution();
  }); // restart

  await advance(250); // the first run wakes after its final delay
  expect(result.current.isPlayingSolution).toBe(true); // it must not end the second run

  await advance(1000); // the second run completes
  expect(result.current.isPlayingSolution).toBe(false);
  expect(tree.getState().position).toHaveLength(2);

  await unmount();
});

test("a replay started while a generation request is pending is replaced and aborted", async () => {
  let resolveGeneration:
    | ((value: Awaited<ReturnType<typeof commands.getPuzzle>>) => void)
    | undefined;
  vi.mocked(puzzleCommands.getPuzzle).mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        resolveGeneration = resolve;
      }),
  );

  const finished = sessionPuzzle(0, ["e2e4", "e7e5"], "correct");
  const { result, tree, unmount } = mountSession("p1", [finished]);
  await flush();

  const generation = result.current.generatePuzzle("puzzle-db", true);
  await act(async () => {
    void result.current.playSolution();
  });
  expect(result.current.isPlayingSolution).toBe(true);

  await act(async () => {
    resolveGeneration!({
      status: "ok",
      data: {
        id: 1,
        fen: START_FEN,
        moves: "d2d4 d7d5",
        rating: 1500,
        rating_deviation: 80,
        popularity: 90,
        nb_plays: 100,
      },
    });
  });
  await generation;

  expect(result.current.currentPuzzle).toBe(1);
  expect(result.current.isPlayingSolution).toBe(false);

  await advance(1000);
  expect(tree.getState().position).toHaveLength(1); // the replacement's first move only

  await unmount();
});

test("a cleared session discards a pending generation", async () => {
  let resolveGeneration:
    | ((value: Awaited<ReturnType<typeof commands.getPuzzle>>) => void)
    | undefined;
  vi.mocked(puzzleCommands.getPuzzle).mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        resolveGeneration = resolve;
      }),
  );

  const { result, tree, unmount } = mountSession();
  await flush();

  const generation = result.current.generatePuzzle("puzzle-db", true);

  act(() => result.current.clearSession());
  expect(result.current.puzzles).toHaveLength(0);

  await act(async () => {
    resolveGeneration!({
      status: "ok",
      data: {
        id: 1,
        fen: START_FEN,
        moves: "d2d4 d7d5",
        rating: 1500,
        rating_deviation: 80,
        popularity: 90,
        nb_plays: 100,
      },
    });
  });
  await generation;

  // the response is dropped: the board stays cleared instead of reappearing
  // with a stale selection
  expect(result.current.puzzles).toHaveLength(0);
  expect(tree.getState().position).toHaveLength(0);

  await unmount();
});

test("confirmDelete aborts playback and clears the session on success", async () => {
  vi.mocked(puzzleCommands.deletePuzzleDatabase).mockResolvedValue({ status: "ok", data: null });
  const { result, store, tree, unmount } = mountSession();
  await flush();
  act(() => store.set(selectedPuzzleDbAtom, "puzzles.duckdb"));

  await act(async () => {
    void result.current.playSolution();
  });
  expect(result.current.isPlayingSolution).toBe(true);

  act(() => result.current.setDeleteModalOpened(true));
  await act(async () => {
    await result.current.confirmDelete();
  });

  expect(result.current.puzzles).toHaveLength(0);
  expect(result.current.isPlayingSolution).toBe(false);
  expect(result.current.deleteModalOpened).toBe(false);
  expect(tree.getState().position).toHaveLength(0);

  await unmount();
});

test("confirmDelete keeps the session when the command fails", async () => {
  vi.mocked(puzzleCommands.deletePuzzleDatabase).mockResolvedValue({
    status: "error",
    error: "boom",
  });
  const { result, store, unmount } = mountSession();
  await flush();
  act(() => store.set(selectedPuzzleDbAtom, "puzzles.duckdb"));

  await act(async () => {
    void result.current.playSolution();
  });

  act(() => result.current.setDeleteModalOpened(true));
  await act(async () => {
    await result.current.confirmDelete();
  });

  expect(result.current.puzzles).toHaveLength(1);
  expect(result.current.isPlayingSolution).toBe(true);
  expect(result.current.deleteModalOpened).toBe(false); // the modal closes either way

  await unmount();
});

test("unmounting during a delay stops the runner", async () => {
  const { result, tree, unmount } = mountSession();
  await flush();

  await act(async () => {
    void result.current.playSolution();
  });
  await unmount();

  await advance(1000);
  expect(tree.getState().position).toHaveLength(1); // the first move stays, none follow
});

test("hint cycles replace the node shapes and keep unrelated drawings", async () => {
  const { result, tree, unmount } = mountSession();
  await flush();

  act(() => {
    tree.getState().makeMove({ payload: parseUci("e2e4")! });
    tree.getState().replaceShapes([{ orig: "a1", brush: "yellow" }]);
  });

  act(() => result.current.showHint());
  expect(tree.getState().currentNode().shapes).toEqual([
    { orig: "a1", brush: "yellow" },
    { orig: "e7", dest: "e5", brush: "green" },
  ]);

  act(() => result.current.showHint());
  expect(tree.getState().currentNode().shapes).toEqual([{ orig: "a1", brush: "yellow" }]);

  act(() => result.current.showHint());
  expect(tree.getState().currentNode().shapes).toEqual([
    { orig: "a1", brush: "yellow" },
    { orig: "e7", dest: "e5", brush: "green" },
  ]);

  await unmount();
});

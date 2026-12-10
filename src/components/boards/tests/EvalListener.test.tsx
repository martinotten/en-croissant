import { INITIAL_FEN } from "chessops/fen";
import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import EvalListener from "@/components/boards/EvalListener";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { currentThreatAtom } from "@/state/atoms/boardView";
import {
  engineMovesFamily,
  engineProgressFamily,
  tabEngineSettingsFamily,
} from "@/state/atoms/engineAnalysis";
import { enginesAtom } from "@/state/atoms/engines";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import { createTreeStore } from "@/state/store/tree";
import { act, render } from "@/tests/harness";
import { swapMove } from "@/utils/chessops";
import type { BestMoves } from "@/bindings";
import type { Engine } from "@/utils/engines";
import type { Tab } from "@/utils/tabs";

const listenMock = vi.hoisted(() => vi.fn());
vi.mock("@/bindings", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/bindings")>();
  return {
    ...actual,
    events: { bestMovesPayload: { listen: listenMock } },
  };
});

const localGetBestMovesMock = vi.hoisted(() => vi.fn());
const stopEngineMock = vi.hoisted(() => vi.fn());
vi.mock("@/utils/engines", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/utils/engines")>();
  return {
    ...actual,
    getBestMoves: localGetBestMovesMock,
    stopEngine: stopEngineMock,
  };
});
vi.mock("@/utils/chessdb/api", () => ({ getBestMoves: vi.fn() }));
vi.mock("@/utils/lichess/api", () => ({ getBestMoves: vi.fn() }));

vi.mock("@tauri-apps/plugin-fs", () => ({
  readTextFile: vi.fn<() => Promise<string>>(async () => {
    throw new Error("no file");
  }),
  writeTextFile: vi.fn<() => Promise<void>>(async () => undefined),
  exists: vi.fn<() => Promise<boolean>>(async () => true),
  readDir: vi.fn<() => Promise<never[]>>(async () => []),
  mkdir: vi.fn<() => Promise<void>>(async () => undefined),
}));
vi.mock("@/utils/directories", () => ({
  getEnginesDir: vi.fn<() => Promise<string>>(async () => "/engines"),
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@tauri-apps/api/path")>();
  return {
    ...actual,
    resolve: vi.fn<(...p: string[]) => Promise<string>>(async (...p: string[]) =>
      p.join("/").replace(/\/+/g, "/"),
    ),
    dirname: vi.fn<(p: string) => Promise<string>>(async (p: string) =>
      p.slice(0, p.lastIndexOf("/")),
    ),
  };
});
vi.mock("@tauri-apps/plugin-log", () => ({ warn: vi.fn<() => void>() }));

const tab: Tab = {
  name: "Tab 1",
  value: "t1",
  type: "new",
  gameOrigin: { kind: "none" },
};

const engine = {
  type: "local",
  id: "e1",
  name: "Engine 1",
  version: "1",
  path: "/x",
  loaded: true,
} as Engine;

const disabledEngine = { ...engine, loaded: false } as Engine;

function bestMove(cp: number, uciMoves: string[] = ["e2e4"]): BestMoves {
  return { score: { value: { type: "cp", value: cp } }, uciMoves } as unknown as BestMoves;
}

async function mount(
  options: { fen?: string; threat?: boolean; enabled?: boolean; engine?: Engine } = {},
) {
  const fen = options.fen ?? INITIAL_FEN;
  const jotai = createStore();
  jotai.sub(enginesAtom, () => {});
  await vi.waitFor(() => expect(jotai.get(enginesAtom)).toEqual([]));
  jotai.set(tabsAtom, [tab]);
  jotai.set(activeTabAtom, "t1");
  jotai.set(enginesAtom, [options.engine ?? engine]);
  jotai.set(
    tabEngineSettingsFamily({
      tab: "t1",
      engineId: (options.engine ?? engine).id,
      defaultSettings: (options.engine ?? engine).settings ?? undefined,
      defaultGo: (options.engine ?? engine).go ?? undefined,
    }),
    { enabled: options.enabled ?? true, settings: [], go: { t: "Infinite" }, synced: true },
  );
  if (options.threat) jotai.set(currentThreatAtom, true);

  const base = createTreeStore().getState();
  const tree = createTreeStore(undefined, {
    ...base,
    root: { ...base.root, fen },
    headers: { ...base.headers, fen },
  });

  listenMock.mockClear();
  listenMock.mockResolvedValue(() => Promise.resolve());

  render(
    <MantineProvider>
      <Provider store={jotai}>
        <TreeStateContext.Provider value={tree}>
          <EvalListener />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );

  return { jotai, tree };
}

async function flush(times = 3) {
  for (let i = 0; i < times; i++) {
    await act(async () => {});
  }
}

function invokeListener(payload: Record<string, unknown>) {
  const listener = listenMock.mock.calls.at(-1)?.[0];
  if (!listener) throw new Error("bestMovesPayload listener not registered");
  act(() => listener({ payload }));
}

// The search id the most recent request carried. Ids are module-unique (they
// survive remounts), so the tests read them from the mock instead of
// spelling them out.
function lastSearchId(): number {
  const call = localGetBestMovesMock.mock.calls.at(-1);
  if (!call) throw new Error("no getBestMoves request yet");
  return call[4] as number;
}

// Let the throttled effect issue the current search, then read its id.
async function requestAndReadSearchId(): Promise<number> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 80));
  });
  await flush();
  return lastSearchId();
}

function variationFor(jotai: ReturnType<typeof createStore>, engineId = "e1") {
  return jotai.get(engineMovesFamily({ tab: "t1", engine: engineId }));
}

beforeEach(() => {
  localStorage.clear();
  localGetBestMovesMock.mockReset().mockResolvedValue([0.4, [bestMove(30)]]);
  stopEngineMock.mockReset().mockResolvedValue(undefined);
});

afterEach(() => {
  localGetBestMovesMock.mockReset();
  stopEngineMock.mockReset();
});

test("stores variation, progress and score when a payload matches engine, tab and search id", async () => {
  const { jotai, tree } = await mount();
  const searchId = await requestAndReadSearchId();

  invokeListener({
    bestLines: [bestMove(30)],
    engine: "e1",
    tab: "t1",
    fen: INITIAL_FEN,
    moves: [],
    progress: 0.4,
    searchId,
  });
  await flush();

  const variation = variationFor(jotai);
  expect(variation.get(`${INITIAL_FEN}:`)).toEqual([bestMove(30)]);
  expect(jotai.get(engineProgressFamily({ tab: "t1", engine: "e1" }))).toBe(0.4);
  expect(tree.getState().root.score?.value).toEqual({ type: "cp", value: 30 });
});

test("ignores payloads for a different engine", async () => {
  const { jotai, tree } = await mount();

  invokeListener({
    bestLines: [bestMove(30)],
    engine: "e2",
    tab: "t1",
    fen: INITIAL_FEN,
    moves: [],
    progress: 0.4,
  });
  await flush();

  expect(variationFor(jotai).size).toBe(0);
  expect(tree.getState().root.score).toBeNull();
});

test("the search id is the only correlation — fen and moves no longer filter", async () => {
  const { jotai, tree } = await mount();
  const searchId = await requestAndReadSearchId();

  // the payload's fen and moves are stale, but its search id is the current
  // one: the fen+moves equality this replaces would have dropped it
  invokeListener({
    bestLines: [bestMove(30)],
    engine: "e1",
    tab: "t1",
    fen: "8/8/8/8/8/8/8/k6K w - - 0 1",
    moves: ["e2e4"],
    progress: 0.4,
    searchId,
  });
  await flush();

  expect(variationFor(jotai).get(`${INITIAL_FEN}:`)).toEqual([bestMove(30)]);
  expect(tree.getState().root.score?.value).toEqual({ type: "cp", value: 30 });
});

test("threat mode searches from the swapped final position and drops the stale unswapped key", async () => {
  const { jotai } = await mount({ threat: true });
  const searchId = await requestAndReadSearchId();
  const swapped = swapMove(INITIAL_FEN);

  // pre-seed a stale unswapped entry that must be deleted
  jotai.set(
    engineMovesFamily({ tab: "t1", engine: "e1" }),
    new Map([[`${INITIAL_FEN}:`, [bestMove(10)]]]),
  );

  invokeListener({
    bestLines: [bestMove(30)],
    engine: "e1",
    tab: "t1",
    fen: swapped,
    moves: [],
    progress: 0.2,
    searchId,
  });
  await flush();

  const variation = variationFor(jotai);
  expect(variation.get(`${swapped}:`)).toEqual([bestMove(30)]);
  expect(variation.has(`${INITIAL_FEN}:`)).toBe(false);
});

test("an empty bestLines payload only advances progress", async () => {
  const { jotai, tree } = await mount();
  // the request's cached result must not seed a variation: this test is
  // about the empty payload alone
  localGetBestMovesMock.mockResolvedValue(null);
  const searchId = await requestAndReadSearchId();

  invokeListener({
    bestLines: [],
    engine: "e1",
    tab: "t1",
    fen: INITIAL_FEN,
    moves: [],
    progress: 0.9,
    searchId,
  });
  await flush();

  expect(jotai.get(engineProgressFamily({ tab: "t1", engine: "e1" }))).toBe(0.9);
  expect(variationFor(jotai).size).toBe(0);
  expect(tree.getState().root.score).toBeNull();
});

test("throttled effect asks the local engine for moves and stores the result", async () => {
  const { jotai } = await mount();

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 80));
  });
  await flush();

  expect(localGetBestMovesMock).toHaveBeenCalledWith(
    engine,
    "t1",
    { t: "Infinite" },
    expect.objectContaining({ fen: INITIAL_FEN, moves: [], extraOptions: [] }),
    expect.any(Number),
  );
  expect(variationFor(jotai).get(`${INITIAL_FEN}:`)).toEqual([bestMove(30)]);
  expect(jotai.get(engineProgressFamily({ tab: "t1", engine: "e1" }))).toBe(0.4);
});

test("a stale search's payload is ignored once a new request is in flight", async () => {
  const { jotai } = await mount();

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 80));
  });
  await flush();
  expect(localGetBestMovesMock).toHaveBeenCalledTimes(1);

  // a re-search of the same position (the engine settings changed)
  // supersedes the first search
  localGetBestMovesMock.mockResolvedValue([0.9, [bestMove(50, ["d7d5"])]]);
  act(() => {
    jotai.set(
      tabEngineSettingsFamily({
        tab: "t1",
        engineId: engine.id,
        defaultSettings: engine.settings ?? undefined,
        defaultGo: engine.go ?? undefined,
      }),
      {
        enabled: true,
        settings: [{ name: "MultiPV", value: "2" }],
        go: { t: "Infinite" },
        synced: true,
      },
    );
  });
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 80));
  });
  await flush();

  expect(localGetBestMovesMock).toHaveBeenCalledTimes(2);
  // the re-search bumped the module-wide counter by exactly one
  const firstId = localGetBestMovesMock.mock.calls[0]?.[4] as number;
  const secondId = localGetBestMovesMock.mock.calls[1]?.[4] as number;
  expect(secondId).toBe(firstId + 1);
  expect(localGetBestMovesMock.mock.calls[1]?.slice(0, 4)).toEqual([
    engine,
    "t1",
    { t: "Infinite" },
    expect.objectContaining({
      fen: INITIAL_FEN,
      moves: [],
      extraOptions: [{ name: "MultiPV", value: "2" }],
    }),
  ]);
  expect(variationFor(jotai).get(`${INITIAL_FEN}:`)).toEqual([bestMove(50, ["d7d5"])]);

  // the superseded search's late payload no longer decorates anything — the
  // fen+moves equality it replaces would have accepted it
  invokeListener({
    bestLines: [bestMove(99, ["d2d4"])],
    engine: "e1",
    tab: "t1",
    fen: INITIAL_FEN,
    moves: [],
    progress: 0.4,
    searchId: firstId,
  });
  await flush();
  expect(variationFor(jotai).get(`${INITIAL_FEN}:`)).toEqual([bestMove(50, ["d7d5"])]);

  // the current search's payload does
  invokeListener({
    bestLines: [bestMove(99, ["d2d4"])],
    engine: "e1",
    tab: "t1",
    fen: INITIAL_FEN,
    moves: [],
    progress: 0.4,
    searchId: secondId,
  });
  await flush();
  expect(variationFor(jotai).get(`${INITIAL_FEN}:`)).toEqual([bestMove(99, ["d2d4"])]);
});

test("a position in check keeps the stale swapped-fen key", async () => {
  const checkFen = "7k/8/8/7Q/8/8/8/8 w - - 0 1";
  const { jotai } = await mount({ fen: checkFen });
  const searchId = await requestAndReadSearchId();
  const staleKey = `${swapMove(checkFen)}:`;

  jotai.set(engineMovesFamily({ tab: "t1", engine: "e1" }), new Map([[staleKey, [bestMove(10)]]]));

  invokeListener({
    bestLines: [bestMove(30)],
    engine: "e1",
    tab: "t1",
    fen: checkFen,
    moves: [],
    progress: 0.3,
    searchId,
  });
  await flush();

  const variation = variationFor(jotai);
  expect(variation.get(`${checkFen}:`)).toEqual([bestMove(30)]);
  expect(variation.has(staleKey)).toBe(true);
});

test("a disabled local engine is stopped instead of analysed", async () => {
  await mount({ enabled: false });

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 80));
  });

  expect(stopEngineMock).toHaveBeenCalledWith(engine, "t1");
  expect(localGetBestMovesMock).not.toHaveBeenCalled();
});

test("a finished game stops a local engine and ignores later payloads", async () => {
  // checkmate position: white queen f7, white king g6, black king h8
  const mateFen = "7k/5Q2/6K1/8/8/8/8/8 b - - 0 1";
  const { jotai, tree } = await mount({ fen: mateFen });

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 80));
  });
  await flush();

  expect(stopEngineMock).toHaveBeenCalledWith(engine, "t1");
  expect(localGetBestMovesMock).not.toHaveBeenCalled();

  invokeListener({
    bestLines: [bestMove(30)],
    engine: "e1",
    tab: "t1",
    fen: mateFen,
    moves: [],
    progress: 0.4,
  });
  await flush();

  expect(variationFor(jotai).size).toBe(0);
  expect(tree.getState().root.score).toBeNull();
});

test("does not render or analyse for engines that are not loaded", async () => {
  const { jotai } = await mount({ engine: disabledEngine });

  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 80));
  });

  expect(listenMock).not.toHaveBeenCalled();
  expect(localGetBestMovesMock).not.toHaveBeenCalled();
  expect(variationFor(jotai, disabledEngine.id).size).toBe(0);
});

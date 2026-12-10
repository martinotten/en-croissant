import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, expect, test, vi } from "vitest";
import Databases from "@/components/home/Databases";
import { activeDatabaseViewStore } from "@/state/store/database";
import { sessionsAtom } from "@/state/atoms/accounts";
import type { LichessAccount } from "@/utils/lichess/api";
import type { Session } from "@/utils/session";
import { flush, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  swrCalls: [] as { key: unknown; fetcher: () => Promise<unknown> }[],
  databasesResult: {} as { data?: unknown[]; isLoading?: boolean; error?: unknown },
  personalInfoResult: {} as { data?: unknown[]; isLoading?: boolean; error?: unknown },
  getDatabases: vi.fn<() => Promise<unknown[]>>(),
  getPlayersGameInfo: vi.fn<(file: string, username: string) => Promise<unknown>>(),
  progressListen:
    vi.fn<(handler: (event: { payload: { progress: number } }) => void) => Promise<() => void>>(),
  progressHandler: undefined as ((event: { payload: { progress: number } }) => void) | undefined,
  unlisten: vi.fn<() => void>(),
  playerCardProps: undefined as Record<string, unknown> | undefined,
  viewStore: undefined as unknown,
}));

// The component calls the two SWR hooks in a fixed order (databases first,
// personal info second, re-rendering in pairs), so the mock tells them apart
// by call position; the fetchers are captured so tests can drive the
// filtering/info logic directly.
vi.mock("swr/immutable", () => ({
  default: (key: unknown, fetcher: () => Promise<unknown>) => {
    const position = mocks.swrCalls.length;
    mocks.swrCalls.push({ key, fetcher });
    return position % 2 === 0 ? mocks.databasesResult : mocks.personalInfoResult;
  },
}));
vi.mock("@/bindings", () => ({
  commands: { getPlayersGameInfo: mocks.getPlayersGameInfo },
  events: { databaseProgress: { listen: mocks.progressListen } },
}));
vi.mock("@/utils/db", () => ({
  getDatabases: mocks.getDatabases,
  query_players: vi.fn<() => Promise<unknown[]>>(),
}));
vi.mock("../PersonalCard", async () => {
  const { createElement, useContext } = await import("react");
  const { DatabaseViewStateContext } =
    await import("@/components/databases/DatabaseViewStateContext");
  return {
    default: (props: Record<string, unknown>) => {
      mocks.playerCardProps = props;
      mocks.viewStore = useContext(DatabaseViewStateContext);
      return createElement("div", { "data-testid": "personal-card" });
    },
  };
});
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

const lichessSession: Session = {
  lichess: {
    username: "moriana",
    // The tests only read the username; the rest of the account shape is noise.
    account: { id: "moriana", username: "moriana" } as LichessAccount,
  },
  player: "Moriana",
  updatedAt: 1,
};

function mount(sessions: Session[] = [lichessSession]) {
  const store = createStore();
  store.set(sessionsAtom, sessions);
  const rendered = render(
    <MantineProvider>
      <Provider store={store}>
        <Databases />
      </Provider>
    </MantineProvider>,
  );
  return { store, ...rendered };
}

const fetchWith = (key: string) => {
  // The last render's fetcher: earlier ones close over the empty initial
  // `name`, before the sessions effect sets it.
  const matches = mocks.swrCalls.filter(
    (entry) => Array.isArray(entry.key) && entry.key[0] === key,
  );
  const call = matches[matches.length - 1];
  if (!call) throw new Error(`no SWR call keyed ${key}`);
  return call.fetcher;
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.swrCalls.length = 0;
  mocks.databasesResult = {};
  mocks.personalInfoResult = {};
  mocks.playerCardProps = undefined;
  mocks.viewStore = undefined;
  mocks.progressHandler = undefined;
  mocks.getDatabases.mockResolvedValue([]);
  mocks.getPlayersGameInfo.mockResolvedValue({ status: "ok", data: { site_stats_data: [] } });
  mocks.progressListen.mockImplementation((handler) => {
    mocks.progressHandler = handler;
    return Promise.resolve(mocks.unlisten);
  });
});

test("renders nothing without sessions", () => {
  const { container } = mount([]);
  expect(mocks.swrCalls[0].key).toBeNull();
  expect(text(container)).toBe("");
});

test("shows the progress card and tracks the progress event", async () => {
  // The card shows while the personal-info fetch is in flight with databases
  // already loaded (the isLoading it reads comes from the second SWR call).
  mocks.databasesResult = { data: [{ title: "db" }] };
  mocks.personalInfoResult = { isLoading: true };
  const { container, unmount } = mount();
  expect(text(container)).toContain("Home.Databases.ProcessingGames");
  expect(text(container)).toContain("0%");

  mocks.progressHandler!({ payload: { progress: 42 } });
  await flush();
  expect(text(container)).toContain("42%");

  unmount();
  await flush();
  expect(mocks.unlisten).toHaveBeenCalled();
});

test("shows the loading error", () => {
  mocks.databasesResult = { data: [{ title: "db" }] };
  mocks.personalInfoResult = { error: "boom" };
  const { container } = mount();
  expect(text(container)).toContain("Home.Databases.ErrorLoading");
});

test("shows the empty card when the player has no info", () => {
  mocks.databasesResult = { data: [{ title: "db" }] };
  mocks.personalInfoResult = { data: [] };
  const { container } = mount();
  expect(text(container)).toContain("Home.Databases.Empty.Title");
  expect(text(container)).toContain("Home.Databases.Empty.Description");
});

test("renders the personal card with merged stats and opening sources", () => {
  mocks.databasesResult = { data: [{ title: "db" }] };
  mocks.personalInfoResult = {
    data: [
      {
        db: { file: "moriana.pgn", username: "moriana", title: "Moriana", type: "success" },
        info: { site_stats_data: [1, 2] },
      },
      {
        db: { file: "other.pgn", username: "moriana", title: "Other", type: "success" },
        info: { site_stats_data: [3] },
      },
    ],
  };
  const { container } = mount();
  expect(container.querySelector('[data-testid="personal-card"]')).not.toBeNull();
  expect(mocks.playerCardProps).toMatchObject({ name: "Moriana" });
  expect(
    (mocks.playerCardProps as { info: { site_stats_data: number[] } }).info.site_stats_data,
  ).toEqual([1, 2, 3]);
  expect(
    (mocks.playerCardProps as { openingSources: { file: string; player: string }[] })
      .openingSources,
  ).toEqual([
    { file: "moriana.pgn", player: "moriana" },
    { file: "other.pgn", player: "moriana" },
  ]);
  // The card consumes the shared database view store through its context.
  expect(mocks.viewStore).toBe(activeDatabaseViewStore);
});

test("filters session databases and fetches player info through the fetchers", async () => {
  const sessionDb = {
    type: "success",
    filename: "moriana-main.pgn",
    file: "moriana-main.pgn",
    title: "moriana Lichess",
    username: "moriana",
  };
  const sessionDb2 = { ...sessionDb, file: "moriana-alt.pgn" };
  mocks.databasesResult = { data: [sessionDb, sessionDb2] };
  mocks.personalInfoResult = { data: [{ db: sessionDb, info: { site_stats_data: [7] } }] };
  const { container } = mount();

  // The databases fetcher keeps only successful databases whose filename
  // matches a session username, and stamps the matched username.
  mocks.getDatabases.mockResolvedValue([
    { type: "success", filename: "moriana-main.pgn", file: "moriana-main.pgn", title: "A" },
    { type: "legacy", filename: "old.pgn", file: "old.pgn", title: "B" },
    { type: "success", filename: "other.pgn", file: "other.pgn", title: "C" },
  ]);
  const databases = (await fetchWith("personalDatabases")()) as {
    filename: string;
    username?: string;
  }[];
  expect(databases).toHaveLength(1);
  expect(databases[0].filename).toBe("moriana-main.pgn");
  expect(databases[0].username).toBe("moriana");

  // The info fetcher queries every player database and keeps only the
  // fulfilled results.
  mocks.getPlayersGameInfo
    .mockResolvedValueOnce({ status: "ok", data: { site_stats_data: [7] } })
    .mockRejectedValueOnce(new Error("boom"));
  const infos = await fetchWith("personalInfo")();
  expect(mocks.getPlayersGameInfo).toHaveBeenCalledTimes(2);
  expect(mocks.getPlayersGameInfo).toHaveBeenCalledWith("moriana-main.pgn", "moriana");
  expect(infos).toEqual([{ db: sessionDb, info: { site_stats_data: [7] } }]);
  expect(container.querySelector('[data-testid="personal-card"]')).not.toBeNull();
});

test("a player-only session has no username to match", async () => {
  mount([{ player: "Nobody", updatedAt: 1 }]);
  mocks.getDatabases.mockResolvedValue([
    { type: "success", filename: "x.pgn", file: "x.pgn", title: "X" },
  ]);
  await expect(fetchWith("personalDatabases")()).rejects.toThrow(
    "Session does not have a username",
  );
});

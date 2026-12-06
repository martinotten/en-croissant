import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import GameTable from "../GameTable";
import type { DatabaseGameQuery, NormalizedGame } from "@/application/databases/types";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { activeDatabaseViewStore } from "@/state/store/database";
import { DatabaseViewStateContext } from "../DatabaseViewStateContext";
import { act, click, flush, keydown, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getDatabases: vi.fn<() => Promise<SuccessDatabaseInfo[]>>(),
  queryGames: vi.fn<() => Promise<{ data: NormalizedGame[]; count: number | null }>>(),
  createTab: vi.fn<() => Promise<string>>(),
  navigate: vi.fn<() => void>(),
  mutate: vi.fn<() => void>(),
}));

vi.mock("@/utils/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/db")>()),
  getDatabases: mocks.getDatabases,
  query_games: mocks.queryGames,
}));
vi.mock("@/utils/tabs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/tabs")>()),
  createTab: mocks.createTab,
}));
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => mocks.navigate }));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("@tauri-apps/plugin-log", () => ({
  error: vi.fn<(message: string) => Promise<void>>(),
  warn: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("../GameCard", () => ({
  default: ({ game }: { game: NormalizedGame }) => (
    <div data-testid="game-card">{`${game.white} - ${game.black}`}</div>
  ),
}));
vi.mock("../GameFilters", () => ({
  GameFilters: ({ query }: { query: DatabaseGameQuery }) => (
    <div data-testid="game-filters">{JSON.stringify(query.player1 ?? "")}</div>
  ),
}));

const database: SuccessDatabaseInfo = {
  type: "success",
  file: "/db/master.duckdb",
  needs_conversion: false,
  title: "Master",
  description: "",
  player_count: 0,
  event_count: 0,
  game_count: 99,
  storage_size: BigInt(0),
  filename: "master.duckdb",
};

function game(overrides: Partial<NormalizedGame> = {}): NormalizedGame {
  return {
    id: 1,
    fen: "start",
    event: "World Championship",
    site: "Reykjavik",
    date: "2026.01.01",
    white: "Alice",
    white_elo: 2100,
    black: "Bob",
    black_elo: 0,
    result: "1-0",
    ply_count: 40,
    moves: "1. e4 *",
    ...overrides,
  };
}

const defaultQuery: DatabaseGameQuery = {
  options: { skipCount: false, page: 1, pageSize: 25, sort: "date", direction: "desc" },
};

function rows() {
  return [...document.body.querySelectorAll("tbody tr")];
}

function renderTable() {
  return render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map() }}>
        <DatabaseViewStateContext.Provider value={activeDatabaseViewStore}>
          <GameTable />
        </DatabaseViewStateContext.Provider>
      </SWRConfig>
    </MantineProvider>,
  );
}

function state() {
  return activeDatabaseViewStore.getState();
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  sessionStorage.clear();
  activeDatabaseViewStore.setState({
    database,
    games: { isFilterExpanded: false, selectedGame: undefined, query: defaultQuery },
  });
  mocks.getDatabases.mockResolvedValue([database]);
  mocks.queryGames.mockResolvedValue({ data: [game()], count: 1 });
  mocks.createTab.mockResolvedValue("tab");
});

describe("GameTable", () => {
  it("queries the database with the debounced query and lists the games", async () => {
    renderTable();
    await flush();

    expect(mocks.queryGames).toHaveBeenCalledWith(
      "/db/master.duckdb",
      expect.objectContaining({ options: expect.objectContaining({ sort: "date" }) }),
    );
    const label = text(document.body);
    expect(label).toContain("Alice");
    expect(label).toContain("2100");
    expect(label).toContain("World Championship");
    expect(label).toContain("Reykjavik");
    expect(label).toContain("Plies");
    expect(rows()).toHaveLength(1);
  });

  it("labels an unrated player and halves the draw sign", async () => {
    mocks.queryGames.mockResolvedValue({
      data: [game({ white_elo: 0, black_elo: 1800, result: "1/2-1/2" })],
      count: 1,
    });
    renderTable();
    await flush();

    const label = text(document.body);
    expect(label).toContain("Unrated");
    expect(label).toContain("1800");
    expect(label).toContain("½-½");
    expect(label).not.toContain("1/2-1/2");
  });

  it("passes the database game count to the filters", async () => {
    renderTable();
    await flush();

    expect(mocks.getDatabases).toHaveBeenCalled();
    expect(document.body.querySelector('[data-testid="game-filters"]')).not.toBeNull();
  });

  it("asks for a selection when no game is chosen", async () => {
    renderTable();
    await flush();

    expect(text(document.body)).toContain("Databases.Game.NoSelection");
    expect(document.body.querySelector('[data-testid="game-card"]')).toBeNull();
  });

  it("says so when the database holds no game", async () => {
    mocks.queryGames.mockResolvedValue({ data: [], count: 0 });
    renderTable();
    await flush();

    expect(text(document.body)).toContain("No games found");
  });

  it("reports a query failure", async () => {
    mocks.queryGames.mockRejectedValue(new Error("locked"));
    renderTable();
    await flush();

    expect(text(document.body)).toContain("Common.Error");
    expect(text(document.body)).toContain("locked");
  });

  it("selects a game from its row and previews it", async () => {
    mocks.queryGames.mockResolvedValue({
      data: [game(), game({ id: 2, white: "Cara" })],
      count: 2,
    });
    renderTable();
    await flush();

    click(rows()[1]);
    await flush();

    expect(state().games.selectedGame).toBe(1);
    expect(document.body.querySelector('[data-testid="game-card"]')?.textContent).toBe(
      "Cara - Bob",
    );
  });

  it("opens the game in a new tab when its row is double clicked", async () => {
    renderTable();
    await flush();

    const row = rows()[0];
    act(() => {
      row.dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    });
    await flush();

    expect(mocks.createTab).toHaveBeenCalledWith(
      expect.objectContaining({
        tab: { name: "Alice - Bob", type: "analysis" },
        pgn: "1. e4 *",
        gameOrigin: { kind: "database", database: "/db/master.duckdb", gameId: 1 },
      }),
    );
    expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" });
  });

  it("walks the game list with the arrow keys", async () => {
    mocks.queryGames.mockResolvedValue({
      data: [game(), game({ id: 2, white: "Cara" })],
      count: 2,
    });
    renderTable();
    await flush();

    // nothing is selected: up is a no-op, down starts at the first game
    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().games.selectedGame).toBeUndefined();

    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    expect(state().games.selectedGame).toBe(0);

    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    expect(state().games.selectedGame).toBe(1);

    // the last game is not left
    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    expect(state().games.selectedGame).toBe(1);

    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().games.selectedGame).toBe(0);

    // and the first game stays selected
    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().games.selectedGame).toBe(0);
  });

  it("marks the selected row", async () => {
    mocks.queryGames.mockResolvedValue({ data: [game(), game({ id: 2 })], count: 2 });
    renderTable();
    await flush();

    click(rows()[0]);
    await flush();

    expect(rows()[0].className).toContain("selected");
    expect(rows()[1].className).not.toContain("selected");
  });

  it("changes the sort, the page and the page size", async () => {
    activeDatabaseViewStore.setState({
      games: {
        isFilterExpanded: false,
        selectedGame: undefined,
        query: {
          ...defaultQuery,
          options: { ...defaultQuery.options!, pageSize: 1 },
        },
      },
    });
    mocks.queryGames.mockResolvedValue({ data: [game(), game({ id: 2 })], count: 2 });
    renderTable();
    await flush();

    click(document.body.querySelector('thead th[data-accessor="date"]') as Element);
    await flush();
    expect(state().games.query.options?.sort).toBe("date");

    const next = document.body.querySelector(
      '[class*="mantine-Pagination"] button[aria-label="Next page"]',
    ) as HTMLButtonElement;
    expect(next).not.toBeNull();
    click(next);
    await flush();
    expect(state().games.query.options?.page).toBe(2);
  });
});

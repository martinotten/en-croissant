import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import TournamentCard from "../TournamentCard";
import type { NormalizedGame, Tournament } from "@/application/databases/types";
import { activeDatabaseViewStore } from "@/state/store/database";
import { DatabaseViewStateContext } from "../DatabaseViewStateContext";
import { act, click, flush, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getTournamentGames: vi.fn<() => Promise<{ data: NormalizedGame[] }>>(),
  createTab: vi.fn<() => Promise<string>>(),
  navigate: vi.fn<() => void>(),
}));

vi.mock("@/utils/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/db")>()),
  getTournamentGames: mocks.getTournamentGames,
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
// the collection has its own test; the card only wires it up
vi.mock("../useGameCollection", () => ({
  useGameCollection: () => ({ selectionProps: {}, toolbar: null, selectedCount: 0 }),
}));

const tournament: Tournament = { name: "World Championship", games_count: 4 };

function game(overrides: Partial<NormalizedGame>): NormalizedGame {
  return {
    id: 1,
    fen: "start",
    event: "World Championship",
    site: "Reykjavik",
    date: "2026.01.01",
    white: "Alice",
    white_elo: 2000,
    black: "Bob",
    black_elo: 2000,
    result: "1-0",
    ply_count: 10,
    moves: "1. e4 *",
    ...overrides,
  };
}

const games = [
  game({ id: 1, white: "Alice", black: "Bob", result: "1-0" }),
  game({ id: 2, white: "Carol", black: "Alice", result: "0-1" }),
  game({ id: 3, white: "Alice", black: "Dave", result: "1/2-1/2" }),
  game({ id: 4, white: "Erin", black: "Finn", result: "*" }),
];

function renderCard(activeTab: "games" | "leaderboard" = "games") {
  activeDatabaseViewStore.setState({
    database: {
      type: "success",
      file: "/db/master.duckdb",
      needs_conversion: false,
      title: "Master",
      description: "",
      player_count: 0,
      event_count: 1,
      game_count: 4,
      storage_size: BigInt(0),
      filename: "master.duckdb",
    },
    tournaments: {
      activeTab,
      selectedTournament: tournament.name!,
      query: {
        name: "",
        options: { page: 1, pageSize: 25, sort: "name", direction: "desc", skipCount: false },
      },
    },
  });
  return render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map() }}>
        <DatabaseViewStateContext.Provider value={activeDatabaseViewStore}>
          <TournamentCard tournament={tournament} file="/db/master.duckdb" />
        </DatabaseViewStateContext.Provider>
      </SWRConfig>
    </MantineProvider>,
  );
}

/** Both tab panels stay mounted, so a row has to be read from the table it belongs to. */
function tableWith(header: string) {
  const table = [...document.body.querySelectorAll("table")].find((candidate) =>
    (candidate.querySelector("thead")?.textContent ?? "").includes(header),
  );
  if (!table) throw new Error(`no table with ${header}`);
  return table;
}

function rows(header = "Ply count") {
  return [...tableWith(header).querySelectorAll("tbody tr")];
}

function tab(name: string) {
  const element = [...document.body.querySelectorAll('[role="tab"]')].find((candidate) =>
    (candidate.textContent ?? "").includes(name),
  );
  if (!element) throw new Error(`no tab ${name}`);
  return element;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  sessionStorage.clear();
  mocks.getTournamentGames.mockResolvedValue({ data: games });
  mocks.createTab.mockResolvedValue("tab");
});

describe("TournamentCard", () => {
  it("names the tournament and asks the database for its games", async () => {
    renderCard();
    await flush();

    expect(text(document.body)).toContain("World Championship");
    expect(mocks.getTournamentGames).toHaveBeenCalledWith(
      "/db/master.duckdb",
      "World Championship",
    );
    expect(rows()).toHaveLength(4);
  });

  it("opens a game for analysis in a new tab", async () => {
    renderCard();
    await flush();

    const eye = rows()[0].querySelector("button") as Element;
    click(eye);

    expect(mocks.createTab).toHaveBeenCalledWith(
      expect.objectContaining({
        tab: { name: "Alice - Bob", type: "analysis" },
        pgn: "1. e4 *",
        gameOrigin: { kind: "database", database: "/db/master.duckdb", gameId: 1 },
      }),
    );
    expect(mocks.navigate).toHaveBeenCalledWith({ to: "/" });
  });

  it("labels an unrated player", async () => {
    mocks.getTournamentGames.mockResolvedValue({
      data: [game({ id: 1, white_elo: 0, black_elo: null })],
    });
    renderCard();
    await flush();

    expect(text(document.body)).toContain("Unrated");
  });

  it("sorts the games by the column that was clicked", async () => {
    renderCard();
    await flush();

    const header = document.body.querySelector('thead th[data-accessor="ply_count"]');
    click(header as Element);
    await flush();

    const plies = rows().map((row) => row.textContent);
    expect(plies.length).toBe(4);

    click(header as Element);
    await flush();
    expect(rows().map((row) => row.textContent)).not.toEqual(plies);
  });

  it("scores the leaderboard from both sides of every game", async () => {
    renderCard("leaderboard");
    await flush();

    const board = rows("Player").map((row) => row.textContent);
    expect(board).toEqual(["1Alice2.5", "2Dave0.5", "3Bob0", "4Carol0", "5Erin0", "6Finn0"]);
  });

  it("switches to the leaderboard and back through the store", async () => {
    renderCard();
    await flush();

    click(tab("Databases.Tournament.Leaderboard"));
    await flush();

    expect(activeDatabaseViewStore.getState().tournaments.activeTab).toBe("leaderboard");
    expect(text(document.body)).toContain("Alice");

    click(tab("Common.Games"));
    await flush();

    expect(activeDatabaseViewStore.getState().tournaments.activeTab).toBe("games");
  });

  it("says so when the tournament holds no game", async () => {
    mocks.getTournamentGames.mockResolvedValue({ data: [] });
    renderCard();
    await flush();

    expect(text(document.body)).toContain("No games found");
  });

  it("says so when the leaderboard has no player", async () => {
    mocks.getTournamentGames.mockResolvedValue({ data: [] });
    renderCard("leaderboard");
    await flush();

    expect(text(document.body)).toContain("No players found");
  });

  it("keys the collection on the tournament name", async () => {
    renderCard();
    await flush();

    expect(mocks.getTournamentGames).toHaveBeenCalledTimes(1);
    await act(async () => {});
    expect(mocks.getTournamentGames).toHaveBeenCalledTimes(1);
  });
});

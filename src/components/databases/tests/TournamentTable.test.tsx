import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import TournamentTable from "../TournamentTable";
import type { Tournament } from "@/application/databases/types";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { activeDatabaseViewStore } from "@/state/store/database";
import { DatabaseViewStateContext } from "../DatabaseViewStateContext";
import { act, click, flush, keydown, render, setInputValue, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getTournaments: vi.fn<() => Promise<unknown>>(),
}));

vi.mock("@/bindings", () => ({ commands: { getTournaments: mocks.getTournaments } }));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
// `unwrap` reports a failed command through the tauri logger
vi.mock("@tauri-apps/plugin-log", () => ({
  error: vi.fn<(message: string) => Promise<void>>(),
  warn: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("../TournamentCard", () => ({
  default: ({ tournament }: { tournament: Tournament }) => (
    <div data-testid="tournament-card">{tournament.name}</div>
  ),
}));

const database: SuccessDatabaseInfo = {
  type: "success",
  file: "/db/master.duckdb",
  needs_conversion: false,
  title: "Master",
  description: "",
  player_count: 0,
  event_count: 2,
  game_count: 0,
  storage_size: BigInt(0),
  filename: "master.duckdb",
};

const world: Tournament = { name: "World Championship", games_count: 14 };
const local: Tournament = { name: "Club Night", games_count: 3 };

function rows() {
  return [...document.body.querySelectorAll("tbody tr")];
}

/** Mantine opens its menus through a transition, which a microtask flush does not settle. */
async function settle(ms = 60) {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, ms));
  });
}

function renderTable() {
  return render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map() }}>
        <DatabaseViewStateContext.Provider value={activeDatabaseViewStore}>
          <TournamentTable />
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
    tournaments: {
      activeTab: "games",
      selectedTournament: undefined,
      query: {
        name: "",
        options: { page: 1, pageSize: 25, sort: "name", direction: "desc", skipCount: false },
      },
    },
  });
  mocks.getTournaments.mockResolvedValue({
    status: "ok",
    data: { data: [world, local], count: 2 },
  });
});

describe("TournamentTable", () => {
  it("lists the queried tournaments with their game counts", async () => {
    renderTable();
    await flush();

    expect(mocks.getTournaments).toHaveBeenCalledWith("/db/master.duckdb", expect.anything());
    const label = text(document.body);
    expect(label).toContain("World Championship");
    expect(label).toContain("14");
    expect(label).toContain("Club Night");
    expect(rows()).toHaveLength(2);
  });

  it("asks for a selection when no tournament is chosen", async () => {
    renderTable();
    await flush();

    expect(text(document.body)).toContain("Databases.Tournament.NoSelection");
    expect(document.body.querySelector('[data-testid="tournament-card"]')).toBeNull();
  });

  it("reports a query failure", async () => {
    mocks.getTournaments.mockResolvedValue({ status: "error", error: "locked" });
    renderTable();
    await flush();

    expect(text(document.body)).toContain("Common.Error");
  });

  it("says so when the database holds no tournament", async () => {
    mocks.getTournaments.mockResolvedValue({ status: "ok", data: { data: [], count: 0 } });
    renderTable();
    await flush();

    expect(text(document.body)).toContain("Databases.Tournament.NoneFound");
  });

  it("selects a tournament from its row and shows the card", async () => {
    renderTable();
    await flush();

    click(rows()[1]);
    await flush();

    expect(state().tournaments.selectedTournament).toBe("Club Night");
    expect(document.body.querySelector('[data-testid="tournament-card"]')).not.toBeNull();
  });

  it("searches by name without resetting the page", async () => {
    renderTable();
    await flush();

    setInputValue(document.body.querySelector("input") as HTMLInputElement, "world");

    expect(state().tournaments.query.name).toBe("world");
  });

  it("walks the tournament list with the arrow keys", async () => {
    renderTable();
    await flush();

    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().tournaments.selectedTournament).toBeUndefined();

    click(rows()[0]);
    await flush();
    expect(state().tournaments.selectedTournament).toBe("World Championship");

    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    expect(state().tournaments.selectedTournament).toBe("Club Night");

    // the last row is not left
    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    expect(state().tournaments.selectedTournament).toBe("Club Night");

    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().tournaments.selectedTournament).toBe("World Championship");

    // and the first row is not left either
    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().tournaments.selectedTournament).toBe("World Championship");
  });

  it("stops walking down at the reported count", async () => {
    mocks.getTournaments.mockResolvedValue({
      status: "ok",
      data: { data: [world, local], count: 1 },
    });
    renderTable();
    await flush();

    click(rows()[0]);
    await flush();
    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();

    expect(state().tournaments.selectedTournament).toBe("World Championship");
  });

  it("changes the sort from the column header", async () => {
    renderTable();
    await flush();

    const header = document.body.querySelector('thead th[data-accessor="games_count"]');
    click(header as Element);
    await flush();

    expect(state().tournaments.query.options?.sort).toBe("games_count");
  });

  it("pages through the records", async () => {
    activeDatabaseViewStore.setState({
      tournaments: {
        ...state().tournaments,
        query: {
          ...state().tournaments.query,
          options: { ...state().tournaments.query.options!, pageSize: 1 },
        },
      },
    });
    renderTable();
    await flush();

    const next = document.body.querySelector(
      '[class*="mantine-Pagination"] button[aria-label="Next page"]',
    ) as HTMLButtonElement;
    expect(next).not.toBeNull();
    click(next);
    await flush();

    expect(state().tournaments.query.options?.page).toBe(2);
  });

  it("changes the page size", async () => {
    renderTable();
    await flush();

    const trigger = document.body.querySelector(
      '[class*="mantine-datatable-pagination"] button',
    ) as HTMLButtonElement;
    expect(trigger).not.toBeNull();
    click(trigger);
    await settle();

    const option = [...document.body.querySelectorAll('[role="menuitem"]')].find(
      (candidate) => (candidate.textContent ?? "").trim() === "10",
    ) as Element;
    expect(option).toBeDefined();
    click(option);
    await flush();

    expect(state().tournaments.query.options?.pageSize).toBe(10);
  });
});

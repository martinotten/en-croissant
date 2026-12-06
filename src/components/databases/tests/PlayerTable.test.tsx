import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import PlayerTable from "../PlayerTable";
import type { Player } from "@/application/databases/types";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { activeDatabaseViewStore } from "@/state/store/database";
import { DatabaseViewStateContext } from "../DatabaseViewStateContext";
import { act, click, flush, keydown, render, setInputValue, text, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  queryPlayers: vi.fn<() => Promise<{ data: Player[]; count: number | null }>>(),
}));

vi.mock("@/utils/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/db")>()),
  query_players: mocks.queryPlayers,
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("../PlayerCard", () => ({
  default: ({ player }: { player: Player }) => <div data-testid="player-card">{player.name}</div>,
}));

const database: SuccessDatabaseInfo = {
  type: "success",
  file: "/db/master.duckdb",
  needs_conversion: false,
  title: "Master",
  description: "",
  player_count: 2,
  event_count: 0,
  game_count: 0,
  storage_size: BigInt(0),
  filename: "master.duckdb",
};

const alice: Player = { name: "Alice", elo: 2100 };
const bob: Player = { name: "Bob", elo: 1900 };

function rows() {
  return [...document.body.querySelectorAll("tbody tr")];
}

function numberInputs() {
  return [
    ...document.body.querySelectorAll('[class*="mantine-NumberInput-input"]'),
  ] as HTMLInputElement[];
}

/** Mantine keeps a collapsed `Collapse` mounted and hides it with an inline style. */
function isHidden(element: Element) {
  for (let node: Element | null = element; node; node = node.parentElement) {
    if ((node.getAttribute("style") ?? "").includes("display: none")) return true;
  }
  return false;
}

/** Mantine's Collapse animates, so a microtask flush is not enough to settle it. */
async function settle(ms = 60) {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, ms));
  });
}

async function waitForText(value: string) {
  await waitFor(() => {
    if (!text(document.body).includes(value)) throw new Error(`no ${value}`);
  });
}

function renderTable() {
  const view = render(
    <MantineProvider>
      {/* a fresh cache per test: swr keys on the database file and the query */}
      <SWRConfig value={{ provider: () => new Map() }}>
        <DatabaseViewStateContext.Provider value={activeDatabaseViewStore}>
          <PlayerTable />
        </DatabaseViewStateContext.Provider>
      </SWRConfig>
    </MantineProvider>,
  );
  return view;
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
    players: {
      activeTab: "overview",
      selectedPlayer: undefined,
      query: {
        name: undefined,
        range: undefined,
        options: { page: 1, pageSize: 25, sort: "name", direction: "desc", skipCount: false },
      },
    },
  });
  mocks.queryPlayers.mockResolvedValue({ data: [alice, bob], count: 2 });
});

describe("PlayerTable", () => {
  it("lists the queried players", async () => {
    renderTable();
    await flush();

    expect(mocks.queryPlayers).toHaveBeenCalledWith("/db/master.duckdb", expect.anything());
    const label = text(document.body);
    expect(label).toContain("Alice");
    expect(label).toContain("Bob");
    expect(rows()).toHaveLength(2);
  });

  it("asks for a selection when no player is chosen", async () => {
    renderTable();
    await flush();

    expect(text(document.body)).toContain("Databases.Player.NoSelection");
    expect(document.body.querySelector('[data-testid="player-card"]')).toBeNull();
  });

  it("reports a query failure", async () => {
    mocks.queryPlayers.mockRejectedValue(new Error("locked"));
    renderTable();
    await waitForText("Common.Error");

    expect(text(document.body)).toContain("Common.Error: locked");
  });

  it("says so when the database holds no player", async () => {
    mocks.queryPlayers.mockResolvedValue({ data: [], count: 0 });
    renderTable();
    await flush();

    expect(text(document.body)).toContain("Databases.Player.NoPlayersFound");
  });

  it("selects a player from its row and shows the card", async () => {
    renderTable();
    await flush();

    click(rows()[1]);
    await flush();

    expect(state().players.selectedPlayer).toBe("Bob");
    expect(text(document.body)).toContain("Bob");
    expect(document.body.querySelector('[data-testid="player-card"]')).not.toBeNull();
  });

  it("searches by name and resets to the first page", async () => {
    activeDatabaseViewStore.setState({
      players: {
        ...state().players,
        query: {
          ...state().players.query,
          options: { ...state().players.query.options, page: 4 },
        },
      },
    });
    renderTable();
    await flush();

    setInputValue(document.body.querySelector("input") as HTMLInputElement, "ali");

    expect(state().players.query.name).toBe("ali");
    expect(state().players.query.options?.page).toBe(1);
  });

  it("reveals the elo range and edits both bounds", async () => {
    renderTable();
    await flush();

    expect(isHidden(numberInputs()[0])).toBe(true);

    click(document.body.querySelector("button.mantine-ActionIcon-root") as Element);
    await settle();

    expect(isHidden(numberInputs()[0])).toBe(false);
    expect(text(document.body)).toContain("Databases.Player.MinELO");
    expect(text(document.body)).toContain("Databases.Player.MaxELO");

    setInputValue(numberInputs()[0], "1500");
    expect(state().players.query.range).toEqual([1500, 3000]);

    setInputValue(numberInputs()[1], "2500");
    expect(state().players.query.range).toEqual([1500, 2500]);
  });

  it("falls back to the bounds when a number input is cleared", async () => {
    activeDatabaseViewStore.setState({
      players: { ...state().players, query: { ...state().players.query, range: [100, 200] } },
    });
    renderTable();
    await flush();

    click(document.body.querySelector('[class*="mantine-ActionIcon"]') as Element);
    await flush();

    setInputValue(numberInputs()[0], "");
    expect(state().players.query.range).toEqual([0, 200]);

    setInputValue(numberInputs()[1], "");
    expect(state().players.query.range).toEqual([0, 3000]);
  });

  it("hides the range again when the menu is toggled twice", async () => {
    renderTable();
    await flush();

    const toggle = document.body.querySelector("button.mantine-ActionIcon-root") as Element;
    click(toggle);
    await settle();
    expect(isHidden(numberInputs()[0])).toBe(false);

    click(toggle);
    await settle();

    expect(isHidden(numberInputs()[0])).toBe(true);
  });

  it("walks the player list with the arrow keys", async () => {
    renderTable();
    await flush();

    // nothing is selected: both keys are no-ops
    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().players.selectedPlayer).toBeUndefined();

    click(rows()[0]);
    await flush();
    expect(state().players.selectedPlayer).toBe("Alice");

    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    expect(state().players.selectedPlayer).toBe("Bob");

    // the last row is not left
    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    expect(state().players.selectedPlayer).toBe("Bob");

    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().players.selectedPlayer).toBe("Alice");

    // and the first row is not left either
    keydown(document.body, "ArrowUp", { code: "ArrowUp" });
    await flush();
    expect(state().players.selectedPlayer).toBe("Alice");
  });

  it("stops walking down at the reported count", async () => {
    mocks.queryPlayers.mockResolvedValue({ data: [alice, bob], count: 1 });
    renderTable();
    await flush();

    click(rows()[0]);
    await flush();
    keydown(document.body, "ArrowDown", { code: "ArrowDown" });
    await flush();
    // Bob is on the page but past the count
    expect(state().players.selectedPlayer).toBe("Alice");
  });

  it("changes the sort from the column header", async () => {
    renderTable();
    await flush();

    const header = document.body.querySelector('thead th[data-accessor="elo"]');
    click(header as Element);
    await flush();

    expect(state().players.query.options?.sort).toBe("elo");

    const direction = state().players.query.options?.direction;
    click(header as Element);
    await flush();

    expect(state().players.query.options?.sort).toBe("elo");
    expect(state().players.query.options?.direction).not.toBe(direction);
  });

  it("pages through the records", async () => {
    activeDatabaseViewStore.setState({
      players: {
        ...state().players,
        query: {
          ...state().players.query,
          options: { ...state().players.query.options, pageSize: 1 },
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

    expect(state().players.query.options?.page).toBe(2);
  });
});

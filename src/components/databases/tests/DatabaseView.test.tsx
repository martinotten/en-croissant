import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DatabaseView from "../DatabaseView";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { activeDatabaseViewStore } from "@/state/store/database";
import { click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  links: [] as { to: string; onClick?: () => void }[],
}));

vi.mock("@tanstack/react-router", () => ({
  Link: ({
    to,
    onClick,
    children,
  }: {
    to: string;
    onClick?: () => void;
    children: React.ReactNode;
  }) => {
    mocks.links.push({ to, onClick });
    return (
      <a href={to} onClick={onClick}>
        {children}
      </a>
    );
  },
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/databases/GameTable", () => ({
  default: () => <div data-testid="game-table" />,
}));
vi.mock("@/components/databases/PlayerTable", () => ({
  default: () => <div data-testid="player-table" />,
}));
vi.mock("@/components/databases/TournamentTable", () => ({
  default: () => <div data-testid="tournament-table" />,
}));

const database: SuccessDatabaseInfo = {
  type: "success",
  file: "/db/master.duckdb",
  needs_conversion: false,
  title: "Master Database",
  description: "Everything indexed",
  player_count: 12,
  event_count: 3,
  game_count: 1234,
  storage_size: BigInt(2048),
  filename: "master.duckdb",
};

function renderView() {
  return render(
    <MantineProvider>
      <DatabaseView />
    </MantineProvider>,
  );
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
  activeDatabaseViewStore.setState({
    database,
    activeTab: "games",
    games: { isFilterExpanded: false, selectedGame: undefined, query: {} },
    players: {
      activeTab: "overview",
      selectedPlayer: undefined,
      query: {
        options: { page: 1, pageSize: 25, sort: "name", direction: "desc", skipCount: false },
      },
    },
    tournaments: {
      activeTab: "games",
      selectedTournament: undefined,
      query: {
        name: "",
        options: { page: 1, pageSize: 25, sort: "name", direction: "desc", skipCount: false },
      },
    },
  });
  mocks.links.length = 0;
});

describe("DatabaseView", () => {
  it("renders nothing without a database", () => {
    activeDatabaseViewStore.setState({ database: undefined });
    renderView();

    expect(document.body.querySelector('[data-testid="game-table"]')).toBeNull();
    expect(text(document.body)).not.toContain("Master Database");
  });

  it("titles the view and opens on the games tab", () => {
    renderView();

    expect(text(document.body)).toContain("Master Database");
    expect(text(document.body)).toContain("Common.Games");
    expect(text(document.body)).toContain("Databases.Card.Players");
    expect(text(document.body)).toContain("Databases.Settings.Events");
    expect(document.body.querySelector('[data-testid="game-table"]')).not.toBeNull();
    expect(activeDatabaseViewStore.getState().activeTab).toBe("games");
  });

  it("switches the table through the store", () => {
    renderView();

    click(tab("Databases.Card.Players"));
    expect(activeDatabaseViewStore.getState().activeTab).toBe("players");
    expect(document.body.querySelector('[data-testid="player-table"]')).not.toBeNull();

    click(tab("Databases.Settings.Events"));
    expect(activeDatabaseViewStore.getState().activeTab).toBe("tournaments");
    expect(document.body.querySelector('[data-testid="tournament-table"]')).not.toBeNull();

    click(tab("Common.Games"));
    expect(activeDatabaseViewStore.getState().activeTab).toBe("games");
  });

  it("clears the database when the back link is used", () => {
    renderView();

    expect(mocks.links[0].to).toBe("/databases");
    click(document.body.querySelector('a[href="/databases"]') as Element);

    expect(activeDatabaseViewStore.getState().database).toBeUndefined();
    expect(activeDatabaseViewStore.getState().activeTab).toBe("games");
  });
});

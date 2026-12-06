import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { GameFilters } from "../GameFilters";
import type { DatabaseGameQuery } from "@/application/databases/types";
import { act, click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  setQueries: [] as DatabaseGameQuery[],
}));

// the inputs have their own tests; here only the wiring back into the query matters
vi.mock("../PlayerSearchInput", () => ({
  PlayerSearchInput: ({
    label,
    value,
    setValue,
    rightSection,
  }: {
    label: string;
    value?: string;
    setValue: (value: string | undefined) => void;
    rightSection?: React.ReactNode;
  }) => (
    <div data-testid={label} data-value={value ?? ""}>
      {label}
      <button onClick={() => setValue(`${label}!`)}>set</button>
      {rightSection}
    </div>
  ),
}));
vi.mock("../EventSearchInput", () => ({
  EventSearchInput: ({
    label,
    value,
    setValue,
  }: {
    label: string;
    value?: string;
    setValue: (value: string | undefined) => void;
  }) => (
    <div data-testid={label} data-value={value ?? ""}>
      <button onClick={() => setValue("Tournament!")}>set</button>
    </div>
  ),
}));
vi.mock("../SideInput", () => ({
  SideInput: ({ sides, setSides }: { sides: string; setSides: (value: string) => void }) => (
    <button data-testid={`sides-${sides}`} onClick={() => setSides("BlackWhite")}>
      sides
    </button>
  ),
}));
vi.mock("../ScoutfishQueryModal", () => ({
  ScoutfishQueryModal: ({ opened }: { opened?: boolean }) =>
    opened ? <div data-testid="scoutfish-modal" /> : null,
}));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const baseQuery: DatabaseGameQuery = {
  player1: undefined,
  range1: [0, 3000],
  player2: undefined,
  range2: [0, 3000],
  sides: "WhiteBlack",
  outcome: undefined,
  position: undefined,
  options: { skipCount: false, page: 3, pageSize: 25, sort: "date", direction: "desc" },
};

function renderFilters(
  overrides: Partial<DatabaseGameQuery> & {
    alwaysExpanded?: boolean;
    hidePositionSearch?: boolean;
    loading?: boolean;
  } = {},
) {
  const { alwaysExpanded, hidePositionSearch, loading, ...query } = overrides;
  const setQuery = vi.fn<(query: DatabaseGameQuery) => void>((next) => mocks.setQueries.push(next));
  const view = render(
    <MantineProvider>
      <GameFilters
        query={{ ...baseQuery, ...query }}
        setQuery={setQuery}
        file="/db/master.duckdb"
        alwaysExpanded={alwaysExpanded}
        hidePositionSearch={hidePositionSearch}
        totalCount={1234}
        matchingCount={7}
        loading={loading}
      />
    </MantineProvider>,
  );
  return { ...view, setQuery };
}

/** Mantine mounts its dropdowns on the next frame, which jsdom only reaches via a timer. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

function byTestId(testId: string) {
  const element = document.body.querySelector(`[data-testid="${testId}"]`);
  if (!element) throw new Error(`no element ${testId}`);
  return element;
}

function buttonByLabel(label: string) {
  const button = [...document.querySelectorAll("button")].find((candidate) =>
    (candidate.getAttribute("aria-label") ?? candidate.textContent ?? "").includes(label),
  );
  if (!button) throw new Error(`no button labelled ${label}`);
  return button;
}

beforeEach(() => {
  mocks.setQueries.length = 0;
  document.body.innerHTML = "";
});

describe("GameFilters", () => {
  it("collapses every filter into a dropdown and counts the games", () => {
    const { container } = renderFilters();

    expect(text(container)).toContain("Databases.Card.Players");
    expect(text(container)).toContain("Board.Practice.Rating");
    expect(text(container)).toContain("Databases.Settings.Events");
    expect(text(container)).toContain("Board.Database.Local.Result");
    expect(text(container)).toContain("Common.Date");
    expect(text(container)).toContain("1,234");
    // no filter is active, so nothing matches yet
    expect(text(container)).not.toContain("Databases.Game.Filters.Matching");
  });

  it("reports the matching count once a filter is active", () => {
    const { container } = renderFilters({ player1: "Alice" });

    expect(text(container)).toContain("7");
    expect(text(container)).toContain("Databases.Game.Filters.Matching");
  });

  it("shows the loading placeholder while the match count is unknown", () => {
    const { container } = renderFilters({ player1: "Alice", loading: true });

    expect(text(container)).toContain("…");
  });

  it("renders every section inline when always expanded", () => {
    const { container } = renderFilters({ alwaysExpanded: true });

    expect(text(container)).toContain("Databases.Player.One");
    expect(text(container)).toContain("Databases.Player.Two");
    expect(text(container)).toContain("Databases.Game.Filters.PlayerOneElo");
    expect(text(container)).toContain("Common.From");
    expect(text(container)).toContain("Common.To");
    expect(text(container)).toContain("Board.Database.Local.Result");
    expect(text(container)).toContain("Databases.Game.Filters.AdvancedScoutfishSearch");
  });

  it("hides the position search on request", () => {
    const { container } = renderFilters({ alwaysExpanded: true, hidePositionSearch: true });

    expect(text(container)).not.toContain("Databases.Game.Filters.AdvancedScoutfishSearch");
  });

  it("writes a player back into the query and resets the page", () => {
    renderFilters({ alwaysExpanded: true });

    click(byTestId("Databases.Player.One").querySelector("button")!);

    expect(mocks.setQueries).toHaveLength(1);
    expect(mocks.setQueries[0].player1).toBe("Databases.Player.One!");
    expect(mocks.setQueries[0].options?.page).toBe(1);
  });

  it("writes the tournament back into the query", () => {
    renderFilters({ alwaysExpanded: true });

    click(byTestId("Databases.Game.Filters.TournamentEvent").querySelector("button")!);

    expect(mocks.setQueries[0].tournament).toBe("Tournament!");
  });

  it("writes the side filter back into the query", () => {
    renderFilters({ alwaysExpanded: true });

    click(byTestId("sides-WhiteBlack"));

    expect(mocks.setQueries[0].sides).toBe("BlackWhite");
  });

  it("picks a result from the menu", async () => {
    renderFilters();

    click(buttonByLabel("Board.Database.Local.Result"));
    await settle();

    click(
      [...document.querySelectorAll('[role="menuitem"]')].find((item) =>
        (item.textContent ?? "").includes("Board.Analysis.Tablebase.WhiteWins"),
      )!,
    );

    expect(mocks.setQueries[0].outcome).toBe("1-0");
    expect(mocks.setQueries[0].wanted_result).toBeUndefined();
  });

  it("clears the player filter from its dropdown", async () => {
    renderFilters({ player1: "Alice", player2: "Bob", sides: "BlackWhite" });

    click(buttonByLabel("Databases.Card.Players"));
    await settle();

    click(buttonByLabel("Databases.Game.Filters.Clear"));

    expect(mocks.setQueries[0].player1).toBeUndefined();
    expect(mocks.setQueries[0].player2).toBeUndefined();
    expect(mocks.setQueries[0].sides).toBe("WhiteBlack");
  });

  it("summarises an active rating filter", () => {
    const { container } = renderFilters({ range1: [1200, 1800] });

    expect(text(document.body)).toContain("1200–1800");
    expect(text(container)).toContain("Board.Practice.Rating");
  });

  it("clears every filter at once", () => {
    renderFilters({ player1: "Alice", tournament: "Rndr", start_date: "2024.01.01" });

    click(buttonByLabel("Databases.Game.Filters.Clear"));

    expect(mocks.setQueries[0].range1).toEqual([0, 3000]);
    expect(mocks.setQueries[0].range2).toEqual([0, 3000]);
    expect(mocks.setQueries[0].sides).toBe("WhiteBlack");
  });

  it("opens the scoutfish search and reports an active query", async () => {
    renderFilters({
      alwaysExpanded: true,
      position: { fen: "8/8/8/8/8/8/8/8 w - - 0 1", type_: "scoutfish" },
    });

    expect(text(document.body)).toContain("Databases.Game.Filters.ScoutfishActive");

    click(buttonByLabel("Databases.Game.Filters.ScoutfishActive"));
    await settle();

    expect(byTestId("scoutfish-modal")).toBeTruthy();
  });

  it("removes the position query", () => {
    renderFilters({
      alwaysExpanded: true,
      position: { fen: "8/8/8/8/8/8/8/8 w - - 0 1", type_: "scoutfish" },
    });

    click(buttonByLabel("Common.Remove"));

    expect(mocks.setQueries[0].position).toBeUndefined();
  });
});

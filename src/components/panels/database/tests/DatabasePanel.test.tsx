import { MantineProvider } from "@mantine/core";
import { createStore, Provider, type WritableAtom } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DatabasePanel from "../DatabasePanel";
import { TreeStateContext } from "@/components/common/TreeStateContext";
import { createTreeStore } from "@/state/store/tree";
import { render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getDatabases: vi.fn<() => Promise<unknown[]>>(),
  query_games: vi.fn<() => Promise<unknown>>(),
  searchPosition: vi.fn<() => Promise<[never[], never]>>(),
  getLichessGames: vi.fn<() => Promise<unknown>>(),
  getMasterGames: vi.fn<() => Promise<unknown>>(),
  convertToNormalized: vi.fn<() => Promise<never[]>>(),
}));

vi.mock("@/utils/db", () => ({
  getDatabases: mocks.getDatabases,
  query_games: mocks.query_games,
  searchPosition: mocks.searchPosition,
}));
vi.mock("@/utils/lichess/api", () => ({
  convertToNormalized: mocks.convertToNormalized,
  getLichessGames: mocks.getLichessGames,
  getMasterGames: mocks.getMasterGames,
}));

// The panel reads/writes these through useAtom; simple atoms stand in so a test can
// drive the db type, the reference database and the session list directly.
vi.mock("@/state/atoms/databasePanel", async () => {
  const { atom } = await import("jotai");
  return {
    currentDbTabAtom: atom("stats"),
    currentDbTypeAtom: atom("local"),
    currentLocalOptionsAtom: atom({}),
    lichessOptionsAtom: atom({ color: "white" }),
    masterOptionsAtom: atom({}),
  };
});
vi.mock("@/state/atoms/accounts", async () => {
  const { atom } = await import("jotai");
  return { sessionsAtom: atom<unknown[]>([]) };
});
vi.mock("@/state/atoms/databases", async () => {
  const { atom } = await import("jotai");
  return {
    referenceDbAtom: atom<string | null>(null),
    storedReferenceDbAtom: atom<string | null>(null),
  };
});
vi.mock("@/state/atoms/tabs", async () => {
  const { atom } = await import("jotai");
  return { currentTabAtom: atom({ value: "board" }) };
});

// Every child the panel composes is a stub; the test asserts which one renders.
vi.mock("../DatabaseLoader", () => ({ default: () => <div data-testid="db-loader" /> }));
vi.mock("../GamesTable", () => ({ default: () => <div data-testid="games-table" /> }));
vi.mock("../NoDatabaseWarning", () => ({ default: () => <div data-testid="no-db-warning" /> }));
vi.mock("../OpeningsTable", () => ({ default: () => <div data-testid="openings-table" /> }));
vi.mock("../options/LichessOptionsPanel", () => ({
  default: () => <div data-testid="lch-options" />,
}));
vi.mock("../options/LocalOptionsPanel", () => ({
  default: () => <div data-testid="local-options" />,
}));
vi.mock("../options/MastersOptionsPanel", () => ({
  default: () => <div data-testid="master-options" />,
}));
vi.mock("@tanstack/react-router", () => ({
  Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
    <a href={to}>{children}</a>
  ),
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (k: string) => k }) }));

beforeEach(() => {
  mocks.getDatabases.mockResolvedValue([
    { type: "success", file: "/db.sqlite", title: "DB", filename: "db.sqlite" },
  ]);
  mocks.query_games.mockResolvedValue({ data: [], count: 0 });
  mocks.searchPosition.mockResolvedValue([[], {} as never]);
  mocks.getLichessGames.mockResolvedValue({ moves: [], topGames: [] });
  mocks.getMasterGames.mockResolvedValue({ moves: [], topGames: [] });
  mocks.convertToNormalized.mockResolvedValue([]);
});

async function mount(
  overrides: { db?: string; referenceDb?: string | null; sessions?: unknown[] } = {},
) {
  const dbPanel = await import("@/state/atoms/databasePanel");
  const databases = await import("@/state/atoms/databases");
  const accounts = await import("@/state/atoms/accounts");
  const store = createStore();
  store.set(
    databases.referenceDbAtom as unknown as WritableAtom<string | null, [string | null], void>,
    overrides.referenceDb === undefined ? "/db.sqlite" : overrides.referenceDb,
  );
  store.set(
    dbPanel.currentDbTypeAtom as unknown as WritableAtom<string, [string], void>,
    overrides.db ?? "local",
  );
  store.set(
    accounts.sessionsAtom as unknown as WritableAtom<unknown[], [unknown[]], void>,
    overrides.sessions ?? [],
  );

  const treeStore = createTreeStore();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <TreeStateContext.Provider value={treeStore}>
          <DatabasePanel />
        </TreeStateContext.Provider>
      </Provider>
    </MantineProvider>,
  );
  return { container, store };
}

describe("DatabasePanel", () => {
  it("warns about a missing reference database on the local panel", async () => {
    const { container } = await mount({ referenceDb: null });
    expect(container.querySelector('[data-testid="no-db-warning"]')).not.toBeNull();
  });

  it("renders the local panel rather than the warning when a reference is set", async () => {
    const { container } = await mount();
    expect(container.querySelector('[data-testid="no-db-warning"]')).toBeNull();
    // The options panel offers the local options for the chosen reference database.
    expect(container.querySelector('[data-testid="local-options"]')).not.toBeNull();
  });

  it("asks for explorer auth on a lichess panel without a token", async () => {
    const { container } = await mount({ db: "lch_all", sessions: [] });
    expect(text(container)).toContain("Board.Database.ExplorerAuthRequired1");
  });

  it("renders the stats, games and options tabs", async () => {
    const { container } = await mount();
    const label = text(container);
    expect(label).toContain("Board.Database.Stats");
    expect(label).toContain("Board.Database.Games");
    expect(label).toContain("Board.Database.Options");
    // The db-type switch offers all three sources.
    expect(label).toContain("Board.Database.Local");
    expect(label).toContain("Board.Database.LichessAll");
    expect(label).toContain("Board.Database.LichessMaster");
  });
});

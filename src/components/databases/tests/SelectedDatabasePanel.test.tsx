import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { SelectedDatabasePanel } from "../SelectedDatabasePanel";
import type { DatabaseInfo } from "@/application/databases/types";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { act, click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  convertLegacyDatabase: vi.fn<() => Promise<unknown>>(),
  convertPgn: vi.fn<() => Promise<unknown>>(),
  exportToPgn: vi.fn<() => Promise<unknown>>(),
  editDbInfo: vi.fn<() => Promise<unknown>>(),
  compactDatabase: vi.fn<() => Promise<unknown>>(),
  mergePlayers: vi.fn<() => Promise<unknown>>(),
  deleteDuplicatedGames: vi.fn<() => Promise<unknown>>(),
  deleteEmptyGames: vi.fn<() => Promise<unknown>>(),
  exists: vi.fn<() => Promise<boolean>>(),
  open: vi.fn<() => Promise<unknown>>(),
  save: vi.fn<() => Promise<unknown>>(),
  basename: vi.fn<(path: string) => Promise<string>>(),
  swrMutate: vi.fn<() => Promise<unknown>>(),
  setGamesSelectedGame: vi.fn<() => void>(),
  tabs: [] as { gameOrigin: { kind: string; database?: string } }[],
}));

vi.mock("@/adapters/tauri/databaseMaintenance", () => ({
  databaseMaintenance: {
    convertLegacyDatabase: mocks.convertLegacyDatabase,
    convertPgn: mocks.convertPgn,
    exportToPgn: mocks.exportToPgn,
    editDbInfo: mocks.editDbInfo,
    compactDatabase: mocks.compactDatabase,
    mergePlayers: mocks.mergePlayers,
    deleteDuplicatedGames: mocks.deleteDuplicatedGames,
    deleteEmptyGames: mocks.deleteEmptyGames,
  },
}));
vi.mock("@tauri-apps/plugin-fs", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-fs")>()),
  exists: mocks.exists,
}));
vi.mock("@tauri-apps/plugin-dialog", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-dialog")>()),
  open: mocks.open,
  save: mocks.save,
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/api/path")>()),
  basename: mocks.basename,
}));
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, to }: { children: React.ReactNode; to: string }) => (
    <a href={to}>{children}</a>
  ),
}));
vi.mock("swr", () => ({ useSWRConfig: () => ({ mutate: mocks.swrMutate }) }));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
// the compactor reads the open tabs through useAtomValue; a stub keeps the test off jotai
vi.mock("jotai", async (importOriginal) => ({
  ...(await importOriginal<typeof import("jotai")>()),
  useAtomValue: () => mocks.tabs,
}));
vi.mock("@/state/store/database", () => ({
  useActiveDatabaseViewStore: <T,>(selector: (state: { setGamesSelectedGame: () => void }) => T) =>
    selector({ setGamesSelectedGame: mocks.setGamesSelectedGame }),
}));
// the search input is a combobox of its own; the panel only wires its value
vi.mock("../PlayerSearchInput", () => ({
  PlayerSearchInput: () => <div data-testid="player-search" />,
}));

const common = {
  file: "/db/master.duckdb",
  needs_conversion: false,
  title: "Master",
  description: "Everything indexed",
  player_count: 12,
  event_count: 3,
  game_count: 1234,
  storage_size: BigInt(2048),
  filename: "master.duckdb",
};

const success: SuccessDatabaseInfo = { ...common, type: "success" };
const legacy: DatabaseInfo = { ...common, type: "legacy" };
const broken: DatabaseInfo = {
  type: "error",
  filename: "broken.db3",
  file: "/db/broken.db3",
  error: "Corrupt file",
  indexed: false,
};

function renderPanel(
  selectedDatabase: DatabaseInfo | null,
  overrides: {
    isReference?: boolean;
    tabs?: { gameOrigin: { kind: string; database?: string } }[];
  } = {},
) {
  mocks.tabs.push(...(overrides.tabs ?? []));
  const props = {
    selectedDatabase,
    isReference: overrides.isReference ?? false,
    changeReferenceDatabase: vi.fn<(database: DatabaseInfo) => void>(),
    setReferenceDatabase: vi.fn<(updater: unknown) => void>(),
    conversionState: { inProgress: false },
    setConversionState: vi.fn<(updater: (prev: never) => unknown) => void>(),
    mutate: vi.fn<() => void>(),
    setSelected: vi.fn<(file: string) => void>(),
    onToggleDelete: vi.fn<() => void>(),
  };
  const view = render(
    <MantineProvider>
      <SelectedDatabasePanel {...props} />
    </MantineProvider>,
  );
  return { ...view, props };
}

function buttonByLabel(container: HTMLElement, label: string) {
  const button = [...container.querySelectorAll("button")].find((candidate) =>
    (candidate.textContent ?? "").includes(label),
  );
  if (!button) throw new Error(`no button labelled ${label}`);
  return button;
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.tabs.length = 0;
  mocks.exists.mockResolvedValue(false);
  mocks.basename.mockImplementation(async (path: string) => path.split("/").at(-1) ?? path);
  mocks.convertLegacyDatabase.mockResolvedValue({ status: "ok" });
  mocks.convertPgn.mockResolvedValue({ status: "ok" });
  mocks.exportToPgn.mockResolvedValue({ status: "ok" });
  mocks.editDbInfo.mockResolvedValue({ status: "ok" });
  mocks.compactDatabase.mockResolvedValue({ status: "ok" });
  mocks.mergePlayers.mockResolvedValue({ status: "ok" });
  mocks.deleteDuplicatedGames.mockResolvedValue({ status: "ok" });
  mocks.deleteEmptyGames.mockResolvedValue({ status: "ok" });
});

describe("SelectedDatabasePanel", () => {
  it("asks for a selection when no database is selected", () => {
    const { container } = renderPanel(null);

    expect(text(container)).toContain("Databases.NoSelection");
  });

  it("reports why an unreadable database failed", () => {
    const { container } = renderPanel(broken);

    expect(text(container)).toContain("Databases.LoadError.Title");
    expect(text(container)).toContain("Corrupt file");
  });

  it("offers the conversion of a legacy database and runs it", async () => {
    const { container, props } = renderPanel(legacy);

    expect(text(container)).toContain("Master");
    expect(text(container)).toContain("Databases.Conversion.Required");

    click(buttonByLabel(container, "Databases.Conversion.Convert"));
    await act(async () => {});

    expect(mocks.convertLegacyDatabase).toHaveBeenCalledWith(
      "/db/master.duckdb",
      "/db/master.duckdb",
    );
    expect(props.setSelected).toHaveBeenCalledWith("/db/master.duckdb");
    expect(props.mutate).toHaveBeenCalled();
  });

  it("renames the conversion target when the file already exists", async () => {
    mocks.exists.mockResolvedValueOnce(true).mockResolvedValue(false);
    const { container, props } = renderPanel(legacy);

    click(buttonByLabel(container, "Databases.Conversion.Convert"));
    await act(async () => {});

    expect(mocks.convertLegacyDatabase).toHaveBeenCalledWith(
      "/db/master.duckdb",
      "/db/master (1).duckdb",
    );
    expect(props.setSelected).toHaveBeenCalledWith("/db/master (1).duckdb");
  });

  it("shows the counters, the reference switch and the explore link", () => {
    const { container, props } = renderPanel(success);
    const label = text(container);

    expect(label).toContain("1,234");
    expect(label).toContain("12");
    expect(label).toContain("3");
    expect(container.querySelector('a[href="/databases/Master"]')).not.toBeNull();
    expect(props.changeReferenceDatabase).not.toHaveBeenCalled();

    const checkbox = container.querySelector('input[type="checkbox"]') as HTMLInputElement;
    click(checkbox);

    expect(props.changeReferenceDatabase).toHaveBeenCalledWith(success);
  });

  it("imports the chosen pgn files into the database", async () => {
    mocks.open.mockResolvedValue(["/pgn/first.pgn", "/pgn/second.pgn"]);
    const { container } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.AddGames"));
    await act(async () => {});

    expect(mocks.convertPgn).toHaveBeenCalledWith(
      ["/pgn/first.pgn", "/pgn/second.pgn"],
      "/db/master.duckdb",
      null,
      "",
      null,
    );
  });

  it("does nothing when the pgn dialog is cancelled", async () => {
    mocks.open.mockResolvedValue(null);
    const { container } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.AddGames"));
    await act(async () => {});

    expect(mocks.convertPgn).not.toHaveBeenCalled();
  });

  it("exports the database to a pgn file", async () => {
    mocks.save.mockResolvedValue("/out/master.pgn");
    const { container } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.ExportPGN"));
    await act(async () => {});

    expect(mocks.exportToPgn).toHaveBeenCalledWith("/db/master.duckdb", "/out/master.pgn");
  });

  it("skips the export when the save dialog is cancelled", async () => {
    mocks.save.mockResolvedValue(null);
    const { container } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.ExportPGN"));
    await act(async () => {});

    expect(mocks.exportToPgn).not.toHaveBeenCalled();
  });

  it("deletes the selected database", () => {
    const { container, props } = renderPanel(success);

    click(buttonByLabel(container, "Common.Delete"));

    expect(props.onToggleDelete).toHaveBeenCalled();
  });

  it("compacts the database and refreshes the cache", async () => {
    const { container, props } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.Compact"));
    await act(async () => {});

    expect(mocks.compactDatabase).toHaveBeenCalledWith("/db/master.duckdb");
    expect(mocks.setGamesSelectedGame).toHaveBeenCalledWith(undefined);
    expect(mocks.swrMutate).toHaveBeenCalled();
    expect(props.mutate).toHaveBeenCalled();
  });

  it("compacts again after a failed compaction reports the error", async () => {
    mocks.compactDatabase.mockResolvedValue({ status: "error", error: "locked" });
    const { container } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.Compact"));
    await act(async () => {});

    expect(text(container)).toContain("locked");
  });

  it("warns while an open tab still reads the database", () => {
    const { container } = renderPanel(success, {
      tabs: [{ gameOrigin: { kind: "database", database: "/db/master.duckdb" } }],
    });

    expect(text(container)).toContain("Databases.Settings.Compact.CloseGames");
    expect(buttonByLabel(container, "Databases.Settings.Compact").disabled).toBe(true);
  });

  it("removes the duplicated games", async () => {
    const { container, props } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.RemoveDup"));
    await act(async () => {});

    expect(mocks.deleteDuplicatedGames).toHaveBeenCalledWith("/db/master.duckdb");
    expect(mocks.deleteEmptyGames).not.toHaveBeenCalled();
    expect(props.mutate).toHaveBeenCalled();
  });

  it("removes the empty games", async () => {
    const { container } = renderPanel(success);

    click(buttonByLabel(container, "Databases.Settings.RemoveEmpty"));
    await act(async () => {});

    expect(mocks.deleteEmptyGames).toHaveBeenCalledWith("/db/master.duckdb");
    expect(mocks.deleteDuplicatedGames).not.toHaveBeenCalled();
  });

  it("writes the renamed database back on debounce", () => {
    renderPanel(success);

    expect(mocks.editDbInfo).toHaveBeenCalledWith(
      "/db/master.duckdb",
      "Master",
      "Everything indexed",
    );
  });
});

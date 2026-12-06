import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DatabaseListPanel, filterDatabases } from "../DatabaseListPanel";
import type { DatabaseInfo } from "@/application/databases/types";
import type { DatabaseConversionState } from "@/state/atoms/databases";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { click, render, setInputValue, text } from "@/tests/harness";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));
vi.mock("../DatabaseCard", () => ({
  default: ({
    item,
    isSelected,
    isReference,
    onSelect,
    onOpen,
    onChangeReference,
  }: {
    item: DatabaseInfo;
    isSelected: boolean;
    isReference: boolean;
    onSelect: (file: string) => void;
    onOpen: (item: SuccessDatabaseInfo) => void;
    onChangeReference: (item: DatabaseInfo) => void;
  }) => (
    <div
      data-testid={`card-${item.filename}`}
      data-selected={isSelected}
      data-reference={isReference}
    >
      <button data-testid={`select-${item.filename}`} onClick={() => onSelect(item.file)}>
        select
      </button>
      <button
        data-testid={`open-${item.filename}`}
        onClick={() => onOpen(item as SuccessDatabaseInfo)}
      >
        open
      </button>
      <button data-testid={`reference-${item.filename}`} onClick={() => onChangeReference(item)}>
        reference
      </button>
    </div>
  ),
}));

const idle: DatabaseConversionState = {
  inProgress: false,
  totalGames: 0,
  elapsedSeconds: 0,
  targetDatabasePath: null,
  targetDatabaseTitle: null,
  sourceFileName: null,
};

const master: SuccessDatabaseInfo = {
  type: "success",
  file: "/db/master.duckdb",
  needs_conversion: false,
  title: "Master Database",
  description: "Everything indexed",
  player_count: 10,
  event_count: 5,
  game_count: 42,
  storage_size: BigInt(2048),
  filename: "master.duckdb",
};
const legacy: DatabaseInfo = {
  type: "legacy",
  file: "/db/old.db3",
  needs_conversion: true,
  title: "Old Database",
  description: "Needs a conversion",
  player_count: 1,
  event_count: 0,
  game_count: 3,
  storage_size: BigInt(7),
  filename: "old.db3",
};
const broken: DatabaseInfo = {
  type: "error",
  filename: "broken.db3",
  file: "/db/broken.db3",
  error: "Corrupt file",
  indexed: false,
};

function renderPanel(overrides: Partial<Parameters<typeof DatabaseListPanel>[0]> = {}) {
  const props = {
    databases: [master, legacy, broken],
    isLoading: false,
    search: "",
    onSearchChange: vi.fn<(value: string) => void>(),
    onAdd: vi.fn<() => void>(),
    conversionState: idle,
    selectedTitle: null as string | null,
    referenceDatabase: null as string | null,
    onSelect: vi.fn<(file: string) => void>(),
    onOpenDatabase: vi.fn<(item: SuccessDatabaseInfo) => void>(),
    onChangeReference: vi.fn<(item: DatabaseInfo) => void>(),
    ...overrides,
  };
  const view = render(
    <MantineProvider>
      <DatabaseListPanel {...props} />
    </MantineProvider>,
  );
  return { ...view, props };
}

function addButton() {
  const button = document.body.querySelector(
    '[class*="mantine-ActionIcon"]',
  ) as HTMLButtonElement;
  if (!button) throw new Error("no add button");
  return button;
}

function byTestId(testId: string) {
  const element = document.body.querySelector(`[data-testid="${testId}"]`);
  if (!element) throw new Error(`no element ${testId}`);
  return element;
}

beforeEach(() => {
  document.body.innerHTML = "";
});

describe("filterDatabases", () => {
  it("keeps every database without a search or a conversion", () => {
    expect(filterDatabases([master, legacy, broken], "", idle)).toHaveLength(3);
    expect(filterDatabases([master, legacy, broken], "   ", idle)).toHaveLength(3);
  });

  it("hides the database a conversion is writing to", () => {
    const converting: DatabaseConversionState = {
      ...idle,
      inProgress: true,
      targetDatabasePath: "/db/old.db3",
    };

    expect(filterDatabases([master, legacy], "", converting).map((item) => item.filename)).toEqual([
      "master.duckdb",
    ]);
  });

  it("keeps everything while a conversion runs without a target", () => {
    const converting: DatabaseConversionState = { ...idle, inProgress: true };

    expect(filterDatabases([master, legacy], "", converting)).toHaveLength(2);
  });

  it("searches the title, the description, the file and the filename", () => {
    const databases = [master, legacy, broken];

    expect(filterDatabases(databases, "MASTER", idle).map((i) => i.filename)).toEqual([
      "master.duckdb",
    ]);
    expect(filterDatabases(databases, "indexed", idle).map((i) => i.filename)).toEqual([
      "master.duckdb",
    ]);
    expect(filterDatabases(databases, "/db/old.db3", idle).map((i) => i.filename)).toEqual([
      "old.db3",
    ]);
    expect(filterDatabases(databases, "old.db3", idle).map((i) => i.filename)).toEqual(["old.db3"]);
  });

  it("searches the error of an unreadable database", () => {
    expect(filterDatabases([broken], "corrupt", idle).map((i) => i.filename)).toEqual([
      "broken.db3",
    ]);
    // an error entry has no title or description to match on
    expect(filterDatabases([broken], "Master Database", idle)).toEqual([]);
  });
});

describe("DatabaseListPanel", () => {
  it("shows a skeleton per card while loading", () => {
    renderPanel({ isLoading: true });

    expect(document.body.querySelectorAll('[class*="mantine-Skeleton"]')).toHaveLength(3);
    // the cards are replaced by the skeletons, not rendered next to them
    expect(document.body.querySelector('[data-testid="card-master.duckdb"]')).toBeNull();
    expect(text(document.body)).not.toContain("Databases.Empty.NoInstalled");
  });

  it("asks for a database when nothing is installed", () => {
    renderPanel({ databases: [] });

    expect(text(document.body)).toContain("Databases.Empty.NoInstalled");
    expect(text(document.body)).toContain("Databases.Empty.AddHint");
  });

  it("asks to refine the search when nothing matches", () => {
    renderPanel({ search: "zzz" });

    expect(text(document.body)).toContain("Common.NoResults");
    expect(text(document.body)).not.toContain("Databases.Empty.AddHint");
  });

  it("marks the selected and the reference database", () => {
    renderPanel({ selectedTitle: "old.db3", referenceDatabase: "/db/master.duckdb" });

    expect(byTestId("card-old.db3").getAttribute("data-selected")).toBe("true");
    expect(byTestId("card-master.duckdb").getAttribute("data-reference")).toBe("true");
    expect(byTestId("card-broken.db3").getAttribute("data-selected")).toBe("false");
  });

  it("forwards the card actions", () => {
    const { props } = renderPanel();

    click(byTestId("select-master.duckdb"));
    click(byTestId("open-old.db3"));
    click(byTestId("reference-broken.db3"));

    expect(props.onSelect).toHaveBeenCalledWith("/db/master.duckdb");
    expect(props.onOpenDatabase).toHaveBeenCalledWith(legacy);
    expect(props.onChangeReference).toHaveBeenCalledWith(broken);
  });

  it("reports the search and the add button", () => {
    const { props } = renderPanel();

    setInputValue(document.body.querySelector("input") as HTMLInputElement, "mast");
    expect(props.onSearchChange).toHaveBeenCalledWith("mast");

    click(addButton());
    expect(props.onAdd).toHaveBeenCalled();
  });

  it("disables the add button while a database converts", () => {
    const { props } = renderPanel({
      conversionState: { ...idle, inProgress: true, targetDatabasePath: "/db/old.db3" },
    });

    expect(addButton().disabled).toBe(true);

    click(addButton());
    expect(props.onAdd).not.toHaveBeenCalled();
  });

  it("names the conversion and its throughput", () => {
    renderPanel({
      conversionState: {
        ...idle,
        inProgress: true,
        totalGames: 120,
        elapsedSeconds: 40,
        targetDatabasePath: "/db/old.duckdb",
        targetDatabaseTitle: "Old Database",
        sourceFileName: "old.pgn",
      },
    });

    expect(text(document.body)).toContain("Databases.Add.Convert: old.pgn");
    expect(text(document.body)).toContain("120 games • 3.0 games/s");
  });

  it("falls back to the target title and to a game count without a rate", () => {
    renderPanel({
      conversionState: {
        ...idle,
        inProgress: true,
        totalGames: 120,
        elapsedSeconds: 0,
        targetDatabasePath: "/db/old.duckdb",
        targetDatabaseTitle: "Old Database",
        sourceFileName: null,
      },
    });

    expect(text(document.body)).toContain("Databases.Add.Convert: Old Database");
    expect(text(document.body)).toContain("120 games");
    expect(text(document.body)).not.toContain("games/s");
  });

  it("omits the throughput before any game is counted", () => {
    renderPanel({
      conversionState: { ...idle, inProgress: true, targetDatabasePath: "/db/old.duckdb" },
    });

    expect(text(document.body)).toContain("Databases.Add.Convert");
    expect(text(document.body)).not.toContain("games");
  });
});

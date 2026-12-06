import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ReactNode } from "react";
import { collectionKey, useGameCollection } from "../useGameCollection";
import type { DatabaseGameQuery, NormalizedGame } from "@/application/databases/types";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { act, click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  invoke: vi.fn<(...args: never[]) => Promise<unknown>>(),
  save: vi.fn<() => Promise<string | null>>(),
  getDatabases: vi.fn<() => Promise<SuccessDatabaseInfo[]>>(),
  swrMutate: vi.fn<(...args: unknown[]) => Promise<unknown>>(),
  show: vi.fn<() => void>(),
  getDatabasesDir: vi.fn<() => Promise<string>>(),
  databases: [] as SuccessDatabaseInfo[],
}));

vi.mock("@tauri-apps/api/core", () => ({ invoke: mocks.invoke }));
vi.mock("@tauri-apps/plugin-dialog", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-dialog")>()),
  save: mocks.save,
}));
vi.mock("@mantine/notifications", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@mantine/notifications")>()),
  notifications: { show: mocks.show },
}));
vi.mock("@/utils/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/db")>()),
  getDatabases: mocks.getDatabases,
}));
vi.mock("@/utils/directories", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/directories")>()),
  getDatabasesDir: mocks.getDatabasesDir,
}));
// the collection only reads the database list through swr; the rest of the cache is
// exercised through the mutate it is handed
vi.mock("swr", () => ({
  default: () => ({ data: mocks.databases }),
  useSWRConfig: () => ({ mutate: mocks.swrMutate }),
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

const common = {
  needs_conversion: false,
  description: "",
  player_count: 0,
  event_count: 0,
  game_count: 0,
  storage_size: BigInt(0),
};

const master: SuccessDatabaseInfo = {
  ...common,
  type: "success",
  file: "/db/master.duckdb",
  title: "Master",
  filename: "master.duckdb",
};
const other: SuccessDatabaseInfo = {
  ...common,
  type: "success",
  file: "/db/other.duckdb",
  title: "Other",
  filename: "other.duckdb",
};

function game(id: number, overrides: Partial<NormalizedGame> = {}): NormalizedGame {
  return {
    id,
    fen: "start",
    event: "Event",
    site: "Site",
    white: "Alice",
    black: "Bob",
    result: "1-0",
    moves: "1. e4 *",
    ...overrides,
  };
}

type Collection = ReturnType<typeof useGameCollection>;

function renderCollection(
  overrides: {
    file?: string;
    query?: DatabaseGameQuery;
    games?: NormalizedGame[];
    loading?: boolean;
    onDeleted?: () => void;
    totalCount?: number | null;
    children?: ReactNode;
  } = {},
) {
  const captured: { current?: Collection } = {};
  const props = {
    file: "/db/master.duckdb",
    query: {} as DatabaseGameQuery,
    games: [game(1), game(2)],
    loading: false,
    ...overrides,
  };

  function Probe() {
    const collection = useGameCollection(
      props.file,
      props.query,
      props.games,
      props.loading,
      props.onDeleted,
      props.totalCount,
    );
    captured.current = collection;
    return (
      <>
        {collection.toolbar}
        {props.children}
      </>
    );
  }

  const view = render(
    <MantineProvider>
      <Probe />
    </MantineProvider>,
  );

  return { ...view, captured, props };
}

/** Mantine renders menus and modals into `document.body`. */
function body() {
  return document.body;
}

async function flush() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

function byText(selector: string, value: string) {
  const element = [...body().querySelectorAll(selector)].find((candidate) =>
    (candidate.textContent ?? "").includes(value),
  );
  if (!element) throw new Error(`no ${selector} containing ${value}`);
  return element;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.databases = [master, other];
  mocks.getDatabases.mockResolvedValue([master, other]);
  mocks.getDatabasesDir.mockResolvedValue("/app/db");
  mocks.invoke.mockResolvedValue(undefined);
  mocks.save.mockResolvedValue(null);
});

describe("collectionKey", () => {
  it("ignores the pagination options but keeps every filter", () => {
    const options = { skipCount: false, sort: "id" as const, direction: "desc" as const };
    const base: DatabaseGameQuery = { player1: "Alice", options: { ...options, page: 1 } };

    expect(
      collectionKey("/db/a.duckdb", { ...base, options: { ...options, page: 4, pageSize: 50 } }),
    ).toBe(collectionKey("/db/a.duckdb", base));
    expect(collectionKey("/db/b.duckdb", base)).not.toBe(collectionKey("/db/a.duckdb", base));
    expect(collectionKey("/db/a.duckdb", { player1: "Bob" })).not.toBe(
      collectionKey("/db/a.duckdb", base),
    );
  });

  it("drops a position the query does not recognise", () => {
    expect(collectionKey("/db/a.duckdb", { position: { fen: "f", type_: "fuzzy" } })).toBe(
      collectionKey("/db/a.duckdb", { position: null }),
    );
    expect(collectionKey("/db/a.duckdb", { position: { fen: "f", type_: "exact" } })).not.toBe(
      collectionKey("/db/a.duckdb", { position: null }),
    );
  });
});

describe("useGameCollection without a database", () => {
  it("offers no selection and no toolbar", () => {
    const { captured } = renderCollection({ file: "" });

    expect(captured.current?.selectionProps).toEqual({});
    expect(captured.current?.toolbar).toBeNull();
  });
});

describe("selection state", () => {
  it("counts nothing selected before anything is picked", () => {
    const { captured } = renderCollection({ totalCount: 10 });

    expect(captured.current?.selectedCount).toBe(0);
    expect(captured.current?.selectionProps.selectedRecords).toEqual([]);
    // the whole action bar only appears once something is selected
    expect(text(body())).not.toContain("Selection actions");
  });

  it("selects every matching game across pages and counts the exceptions", () => {
    const { captured } = renderCollection({ totalCount: 10 });

    act(() => captured.current!.selectAll());

    // all-matching mode stores only the exceptions, so the count is the total
    expect(captured.current?.selectedCount).toBe(10);
    expect(text(body())).toContain("10 selected");
    // with no exception the whole page is selected
    expect(captured.current?.selectionProps.selectedRecords).toHaveLength(2);
  });

  it("reports an unknown count as 'all matching games selected'", () => {
    const { captured } = renderCollection({ totalCount: null });

    act(() => captured.current!.selectAll());

    expect(captured.current?.selectedCount).toBeNull();
    expect(text(body())).toContain("All matching games selected");
  });

  it("subtracts the exceptions an all-matching selection carries", () => {
    const { captured, props } = renderCollection({
      games: [game(1), game(2), game(3)],
      totalCount: 3,
    });

    act(() => captured.current!.selectAll());
    // deselecting one game on the page records it as an exception
    act(() =>
      captured.current!.selectionProps.onSelectedRecordsChange!([props.games[0], props.games[2]]),
    );

    expect(captured.current?.selectedCount).toBe(2);
    expect(captured.current?.selectionProps.selectedRecords?.map((g) => g.id)).toEqual([1, 3]);
  });

  it("never counts a negative selection", () => {
    const { captured, props } = renderCollection({ games: [game(1)], totalCount: 1 });

    act(() => captured.current!.selectAll());
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([props.games[0]]));

    // the exception list is empty again, so everything matches
    expect(captured.current?.selectedCount).toBe(1);
  });

  it("keeps the selections made on other pages", () => {
    const { captured, props } = renderCollection({ games: [game(1), game(2)] });

    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([props.games[1]]));
    expect(captured.current?.selectedCount).toBe(1);

    // a second page reporting only its own selection must not drop the first
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(2)]));
    expect(captured.current?.selectionProps.selectedRecords?.map((g) => g.id)).toEqual([2]);
  });

  it("marks the header checkbox checked, indeterminate and disabled", () => {
    const { captured } = renderCollection({ games: [], totalCount: 5 });
    const header = () => captured.current!.selectionProps.allRecordsSelectionCheckboxProps!;

    // nothing to select on an empty page
    expect(header().disabled).toBe(true);
    expect(header().checked).toBe(false);
    expect(header().indeterminate).toBe(false);

    const second = renderCollection({ games: [game(1), game(2)], totalCount: 2 });
    act(() => second.captured.current!.selectionProps.onSelectedRecordsChange!([game(1)]));
    expect(second.captured.current!.selectionProps.allRecordsSelectionCheckboxProps!.checked).toBe(
      false,
    );
    expect(
      second.captured.current!.selectionProps.allRecordsSelectionCheckboxProps!.indeterminate,
    ).toBe(true);

    act(() => second.captured.current!.selectionProps.onSelectedRecordsChange!([game(1), game(2)]));
    expect(second.captured.current!.selectionProps.allRecordsSelectionCheckboxProps!.checked).toBe(
      true,
    );
    expect(
      second.captured.current!.selectionProps.allRecordsSelectionCheckboxProps!.indeterminate,
    ).toBe(false);
  });

  it("drives the header checkbox from its change event", () => {
    const { captured } = renderCollection({ totalCount: 5 });
    const header = captured.current!.selectionProps.allRecordsSelectionCheckboxProps!;

    act(() => header.onChange({ currentTarget: { checked: true } } as never));
    expect(captured.current?.selectedCount).toBe(5);

    act(() => header.onChange({ currentTarget: { checked: false } } as never));
    expect(captured.current?.selectedCount).toBe(0);
  });

  it("blocks the row selection while loading", () => {
    const { captured } = renderCollection({ loading: true });

    expect(captured.current!.selectionProps.isRecordSelectable!()).toBe(false);
    expect(captured.current!.selectionProps.allRecordsSelectionCheckboxProps!.disabled).toBe(true);
  });

  it("drops the selection when the query changes", () => {
    const { captured, props, rerender } = renderCollection({ totalCount: 5 });

    act(() => captured.current!.selectAll());
    expect(captured.current?.selectedCount).toBe(5);

    props.query = { player1: "Bob" };
    rerender(
      <MantineProvider>
        <ProbeAgain props={props} captured={captured} />
      </MantineProvider>,
    );

    expect(captured.current?.selectedCount).toBe(0);
  });
});

function ProbeAgain({
  props,
  captured,
}: {
  props: { file: string; query: DatabaseGameQuery; games: NormalizedGame[]; loading: boolean };
  captured: { current?: Collection };
}) {
  captured.current = useGameCollection(props.file, props.query, props.games, props.loading);
  return null;
}

describe("the selection toolbar", () => {
  it("exports the affected games to a pgn file", async () => {
    mocks.invoke.mockResolvedValue([1, 2, 3]);
    mocks.save.mockResolvedValue("/out/games.pgn");
    const { captured } = renderCollection({ totalCount: 3 });

    act(() => captured.current!.selectAll());
    await openMenu();
    click(byText('[role="menuitem"]', "Export to PGN"));
    await flush();

    expect(mocks.invoke).toHaveBeenCalledWith("collection_ids", {
      file: "/db/master.duckdb",
      query: expect.objectContaining({ player1: undefined }),
    });
    expect(mocks.invoke).toHaveBeenCalledWith("export_collection", {
      file: "/db/master.duckdb",
      ids: [1, 2, 3],
      destination: "/out/games.pgn",
    });
    expect(mocks.show).toHaveBeenCalledWith(
      expect.objectContaining({ message: "Exported 3 games." }),
    );
  });

  it("exports nothing when the save dialog is cancelled", async () => {
    const { captured } = renderCollection();
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(2)]));

    await openMenu();
    click(byText('[role="menuitem"]', "Export to PGN"));
    await flush();

    expect(mocks.save).toHaveBeenCalled();
    expect(mocks.invoke).not.toHaveBeenCalledWith("export_collection", expect.anything());
  });

  it("deletes the selected games and reports the deletion", async () => {
    const onDeleted = vi.fn<() => void>();
    const { captured } = renderCollection({ onDeleted });
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(1), game(2)]));

    await openMenu();
    click(byText('[role="menuitem"]', "Delete selected"));
    await flush();

    expect(text(body())).toContain("Delete exactly 2 games");
    expect(text(body())).toContain("Master");

    click(byText("button", "Delete 2 games"));
    await flush();

    expect(mocks.invoke).toHaveBeenCalledWith("delete_collection", {
      file: "/db/master.duckdb",
      ids: [1, 2],
    });
    expect(onDeleted).toHaveBeenCalled();
    // the cache is refreshed for the queries the collection feeds
    expect(mocks.swrMutate).toHaveBeenCalled();
    expect(captured.current?.selectedCount).toBe(0);
  });

  it("refreshes every database-backed cache key", async () => {
    const { captured } = renderCollection();
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(1)]));

    await openMenu();
    click(byText('[role="menuitem"]', "Delete selected"));
    await flush();
    click(byText("button", "Delete 1 games"));
    await flush();

    const predicate = mocks.swrMutate.mock.calls[0][0] as (key: unknown) => boolean;
    expect(predicate("databases")).toBe(true);
    expect(predicate(["games", "f", {}])).toBe(true);
    expect(predicate(["position-games", "f", {}])).toBe(true);
    expect(predicate(["tournament-games", "f", {}])).toBe(true);
    expect(predicate(["players", "f", {}])).toBe(true);
    expect(predicate(["tournaments", "f", {}])).toBe(true);
    expect(predicate(["player-game-info", "f", {}])).toBe(true);
    expect(predicate(["unknown", "f"])).toBe(false);
    expect(predicate(42)).toBe(false);
  });

  it("copies the selection into an existing database", async () => {
    mocks.invoke.mockResolvedValue(2);
    const { captured } = renderCollection();
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(1), game(2)]));

    await openMenu();
    click(byText('[role="menuitem"]', "Copy to database"));
    await flush();

    expect(text(body())).toContain("Copy games");
    // the source database is not a destination
    click(body().querySelector('[role="dialog"] input[role="combobox"]') as Element);
    await flush();
    click(byText('[role="option"]', "Other"));
    await flush();

    click(byText("button", "Copy games"));
    await flush();

    expect(mocks.invoke).toHaveBeenCalledWith("copy_collection", {
      file: "/db/master.duckdb",
      ids: [1, 2],
      destination: "/db/other.duckdb",
      create: false,
    });
    expect(mocks.show).toHaveBeenCalledWith(
      expect.objectContaining({ message: "Copied 2 games to Other." }),
    );
  });

  it("creates a new database when the copy mode says so", async () => {
    mocks.invoke.mockResolvedValue(1);
    mocks.save.mockResolvedValue("/app/db/collection.duckdb");
    const { captured } = renderCollection();
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(1)]));

    await openMenu();
    click(byText('[role="menuitem"]', "Copy to database"));
    await flush();

    const newDatabase = [...body().querySelectorAll("label")].find((label) =>
      (label.textContent ?? "").includes("New database"),
    );
    click(newDatabase as Element);
    await flush();

    expect(text(body())).toContain("Choose a name and location for the new database");
    click(byText("button", "Copy games"));
    await flush();

    expect(mocks.invoke).toHaveBeenCalledWith("copy_collection", {
      file: "/db/master.duckdb",
      ids: [1],
      destination: "/app/db/collection.duckdb",
      create: true,
    });
  });

  it("says so when no other database can take the copy", async () => {
    mocks.databases = [master];
    const { captured } = renderCollection();
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(1)]));

    await openMenu();
    click(byText('[role="menuitem"]', "Copy to database"));
    await flush();

    expect(text(body())).toContain("No other databases available");
    expect(byText("button", "Copy games").hasAttribute("disabled")).toBe(true);
  });

  it("clears the selection from the toolbar", async () => {
    const { captured } = renderCollection({ totalCount: 4 });
    act(() => captured.current!.selectAll());
    expect(captured.current?.selectedCount).toBe(4);

    click(body().querySelector('[aria-label="Clear selection"]') as HTMLButtonElement);

    expect(captured.current?.selectedCount).toBe(0);
    expect(text(body())).not.toContain("Selection actions");
  });

  it("reports a failed collection action", async () => {
    mocks.invoke.mockRejectedValue(new Error("locked"));
    const { captured } = renderCollection();
    act(() => captured.current!.selectionProps.onSelectedRecordsChange!([game(1)]));

    await openMenu();
    click(byText('[role="menuitem"]', "Delete selected"));
    await flush();
    click(byText("button", "Delete 1 games"));
    await flush();

    expect(mocks.show).toHaveBeenCalledWith(
      expect.objectContaining({
        color: "red",
        title: "Collection action failed",
        message: "Error: locked",
      }),
    );
  });
});

async function openMenu() {
  click(byText("button", "Selection actions"));
  await flush();
}

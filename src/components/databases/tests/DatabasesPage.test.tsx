import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import DatabasesPage from "../DatabasesPage";
import type { DatabaseInfo } from "@/application/databases/types";
import type { DatabaseConversionState } from "@/state/atoms/databases";
import type { SuccessDatabaseInfo } from "@/utils/db";
import { act, click, render, setInputValue, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  databases: [] as DatabaseInfo[],
  isLoading: false,
  mutate: vi.fn<() => void>(),
  deleteDatabase: vi.fn<() => Promise<unknown>>(),
  navigate: vi.fn<() => void>(),
  setDatabase: vi.fn<() => void>(),
  reference: null as string | null,
  setReference: vi.fn<(updater: unknown) => void>(),
  conversion: {
    inProgress: false,
    totalGames: 0,
    elapsedSeconds: 0,
    targetDatabasePath: null,
    targetDatabaseTitle: null,
    sourceFileName: null,
  } as DatabaseConversionState,
  setConversion: vi.fn<(updater: unknown) => void>(),
  databaseDir: "/app/db",
}));

vi.mock("swr", () => ({
  default: () => ({
    data: mocks.databases,
    isLoading: mocks.isLoading,
    mutate: mocks.mutate,
  }),
}));
vi.mock("@/bindings", () => ({ commands: { deleteDatabase: mocks.deleteDatabase } }));
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => mocks.navigate }));
vi.mock("@/utils/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/db")>()),
  getDatabases: async () => mocks.databases,
}));
vi.mock("@/state/store/database", () => ({
  useActiveDatabaseViewStore: <T,>(selector: (state: { setDatabase: () => void }) => T) =>
    selector({ setDatabase: mocks.setDatabase }),
}));
vi.mock("@/state/atoms/directories", () => ({ storedDatabasesDirAtom: { __key: "dir" } }));
vi.mock("@/state/atoms/databases", () => ({
  storedReferenceDbAtom: { __key: "reference" },
  databaseConversionStateAtom: { __key: "conversion" },
}));
vi.mock("jotai", async (importOriginal) => {
  const actual = await importOriginal<typeof import("jotai")>();
  const values: Record<string, () => [unknown, unknown]> = {
    dir: () => [mocks.databaseDir, vi.fn<() => void>()],
    reference: () => [mocks.reference, mocks.setReference],
    conversion: () => [mocks.conversion, mocks.setConversion],
  };
  return {
    ...actual,
    useAtom: (atom: { __key?: string }) => {
      const read = values[atom.__key ?? ""];
      if (!read) throw new Error(`unknown atom ${atom.__key}`);
      return read() as [string, (updater: unknown) => void];
    },
  };
});
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("../../common/ConfirmModal", () => ({
  default: ({
    opened,
    onConfirm,
    onClose,
  }: {
    opened: boolean;
    onConfirm: () => void;
    onClose: () => void;
  }) =>
    opened ? (
      <div data-testid="confirm-modal">
        <button type="button" onClick={onConfirm}>
          confirm
        </button>
        <button type="button" onClick={onClose}>
          close
        </button>
      </div>
    ) : null,
}));
vi.mock("../../common/OpenFolderButton", () => ({
  default: ({ folder }: { folder: string }) => <div data-testid="open-folder">{folder}</div>,
}));
vi.mock("../AddDatabase", () => ({
  default: (props: AddDatabaseProps) => {
    addDatabaseProps = props;
    return (
      <div data-testid="add-database" data-opened={String(props.opened)}>
        <button type="button" onClick={() => props.setOpened(true)}>
          open
        </button>
        <button type="button" onClick={() => props.setLoading(true)}>
          busy
        </button>
        <button type="button" onClick={() => props.setLoading((prev: boolean) => !prev)}>
          toggle
        </button>
      </div>
    );
  },
}));
vi.mock("../DatabaseListPanel", () => ({
  DatabaseListPanel: (
    props: ListPanelProps & {
      onSearchChange: (value: string) => void;
      onAdd: () => void;
      onSelect: (file: string) => void;
      onOpenDatabase: (item: SuccessDatabaseInfo) => void;
      onChangeReference: (item: DatabaseInfo) => void;
    },
  ) => {
    listPanelProps = props;
    return (
      <div data-testid="database-list">
        <input
          aria-label="search"
          value={props.search}
          onChange={(event) => props.onSearchChange(event.currentTarget.value)}
        />
        <button type="button" onClick={props.onAdd}>
          add
        </button>
        <button type="button" onClick={() => props.onSelect("/db/master.duckdb")}>
          select
        </button>
        <button type="button" onClick={() => props.onOpenDatabase(master as SuccessDatabaseInfo)}>
          open-db
        </button>
        <button type="button" onClick={() => props.onChangeReference(master)}>
          reference
        </button>
        <button type="button" onClick={() => props.onChangeReference(broken)}>
          reference-broken
        </button>
      </div>
    );
  },
}));
vi.mock("../SelectedDatabasePanel", () => ({
  SelectedDatabasePanel: (
    props: SelectedPanelProps & {
      changeReferenceDatabase: (item: DatabaseInfo) => void;
      setReferenceDatabase: (updater: unknown) => void;
      setConversionState: (updater: unknown) => void;
      mutate: () => void;
      setSelected: (file: string) => void;
      onToggleDelete: () => void;
    },
  ) => {
    selectedPanelProps = props;
    return (
      <div data-testid="selected-database">
        <span data-selected={props.selectedDatabase?.filename ?? ""} />
        <span data-reference={String(props.isReference)} />
        <button type="button" onClick={props.onToggleDelete}>
          delete
        </button>
      </div>
    );
  },
}));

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
const broken: DatabaseInfo = {
  type: "error",
  filename: "broken.db3",
  file: "/db/broken.db3",
  error: "Corrupt file",
  indexed: false,
};

type AddDatabaseProps = {
  databases: DatabaseInfo[];
  opened: boolean;
  setOpened: (opened: boolean) => void;
  setLoading: (next: unknown) => void;
  disableLocalConversion: boolean;
  setDatabases: () => void;
};
type ListPanelProps = {
  databases: DatabaseInfo[];
  isLoading: boolean;
  search: string;
  selectedTitle: string | null;
  referenceDatabase: string | null;
  conversionState: DatabaseConversionState;
};
type SelectedPanelProps = {
  selectedDatabase: DatabaseInfo | null;
  isReference: boolean;
  conversionState: DatabaseConversionState;
};

let addDatabaseProps: AddDatabaseProps | undefined;
let listPanelProps: ListPanelProps | undefined;
let selectedPanelProps: SelectedPanelProps | undefined;

function renderPage() {
  const view = render(
    <MantineProvider>
      <DatabasesPage />
    </MantineProvider>,
  );
  return view;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  sessionStorage.clear();
  localStorage.clear();
  mocks.databases = [master, broken];
  mocks.isLoading = false;
  mocks.reference = null;
  mocks.conversion = {
    inProgress: false,
    totalGames: 0,
    elapsedSeconds: 0,
    targetDatabasePath: null,
    targetDatabaseTitle: null,
    sourceFileName: null,
  };
  mocks.databaseDir = "/app/db";
  mocks.deleteDatabase.mockResolvedValue({ status: "ok", data: undefined });
  addDatabaseProps = undefined;
  listPanelProps = undefined;
  selectedPanelProps = undefined;
});

describe("DatabasesPage", () => {
  it("titles the page and offers the databases folder", () => {
    renderPage();

    expect(text(document.body)).toContain("Databases.Title");
    expect(document.body.querySelector('[data-testid="open-folder"]')?.textContent).toBe("/app/db");
  });

  it("hands the installed databases to the list panel", () => {
    renderPage();

    expect(listPanelProps?.databases).toEqual([master, broken]);
    expect(listPanelProps?.isLoading).toBe(false);
    expect(listPanelProps?.selectedTitle).toBeNull();
    expect(listPanelProps?.referenceDatabase).toBeNull();
  });

  it("opens the add-database modal from the list panel", () => {
    renderPage();

    expect(addDatabaseProps?.opened).toBe(false);
    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "add")!);

    expect(addDatabaseProps?.opened).toBe(true);
  });

  it("reports the search", () => {
    renderPage();

    setInputValue(
      document.body.querySelector('input[aria-label="search"]') as HTMLInputElement,
      "mast",
    );

    expect(listPanelProps?.search).toBe("mast");
  });

  it("marks the selected and the reference database", () => {
    mocks.reference = "/db/master.duckdb";
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "select")!);

    expect(selectedPanelProps?.selectedDatabase).toEqual(master);
    expect(selectedPanelProps?.isReference).toBe(true);
    expect(listPanelProps?.selectedTitle).toBe("master.duckdb");
  });

  it("ignores a reference change for a database that could not be read", () => {
    renderPage();

    click(
      [...document.body.querySelectorAll("button")].find(
        (b) => b.textContent === "reference-broken",
      )!,
    );

    expect(mocks.setReference).not.toHaveBeenCalled();
  });

  it("toggles the reference database", () => {
    mocks.reference = "/db/master.duckdb";
    renderPage();

    click(
      [...document.body.querySelectorAll("button")].find((b) => b.textContent === "reference")!,
    );

    expect(mocks.setReference).toHaveBeenCalledWith(expect.any(Function));
    // the same database clears the reference
    const updater = mocks.setReference.mock.calls[0][0] as (current: string | null) => unknown;
    expect(updater("/db/master.duckdb")).toBeNull();
    expect(updater("/db/other.duckdb")).toBe("/db/master.duckdb");
  });

  it("opens a database through the router and the view store", () => {
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "open-db")!);

    expect(mocks.navigate).toHaveBeenCalledWith({
      to: "/databases/$databaseId",
      params: { databaseId: "Master" },
    });
    expect(mocks.setDatabase).toHaveBeenCalledWith(master);
  });

  it("deletes the selected database after the confirmation", async () => {
    mocks.reference = "/db/master.duckdb";
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "select")!);
    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "delete")!);
    expect(document.body.querySelector('[data-testid="confirm-modal"]')).not.toBeNull();
    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "confirm")!);
    await act(async () => {});

    expect(mocks.deleteDatabase).toHaveBeenCalledWith("/db/master.duckdb");
    expect(mocks.setReference).toHaveBeenCalled();
    expect(mocks.mutate).toHaveBeenCalled();
  });

  it("keeps the reference when another database is deleted", async () => {
    mocks.reference = "/db/other.duckdb";
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "select")!);
    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "delete")!);
    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "confirm")!);
    await act(async () => {});

    const updater = mocks.setReference.mock.calls[0][0] as (current: string | null) => unknown;
    expect(updater("/db/other.duckdb")).toBe("/db/other.duckdb");
  });

  it("keeps everything when the delete command fails", async () => {
    mocks.deleteDatabase.mockResolvedValue({ status: "error", error: "locked" });
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "select")!);
    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "delete")!);
    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "confirm")!);
    await act(async () => {});

    expect(mocks.deleteDatabase).toHaveBeenCalledWith("/db/master.duckdb");
    expect(mocks.mutate).not.toHaveBeenCalled();
  });

  it("does nothing when the delete is confirmed without a selection", () => {
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "delete")!);

    expect(mocks.deleteDatabase).not.toHaveBeenCalled();
  });

  it("drives the conversion state from the add-database modal", () => {
    mocks.conversion = { ...mocks.conversion, inProgress: true, totalGames: 12 };
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "toggle")!);
    expect(mocks.setConversion).toHaveBeenCalledTimes(1);
    const toggle = mocks.setConversion.mock.calls[0][0] as (
      prev: DatabaseConversionState,
    ) => DatabaseConversionState;

    // turning the conversion off clears its progress
    expect(
      toggle({ ...mocks.conversion, targetDatabasePath: "/x", sourceFileName: "old.pgn" }),
    ).toEqual({
      inProgress: false,
      totalGames: 0,
      elapsedSeconds: 0,
      targetDatabasePath: null,
      targetDatabaseTitle: null,
      sourceFileName: null,
    });
  });

  it("starts a conversion from a plain boolean and keeps its progress", () => {
    mocks.conversion = { ...mocks.conversion, inProgress: false };
    renderPage();

    click([...document.body.querySelectorAll("button")].find((b) => b.textContent === "busy")!);

    expect(mocks.setConversion).toHaveBeenCalledTimes(1);
    const start = mocks.setConversion.mock.calls[0][0] as (
      prev: DatabaseConversionState,
    ) => DatabaseConversionState;
    expect(
      start({ ...mocks.conversion, totalGames: 3, targetDatabasePath: "/db/x.duckdb" }),
    ).toMatchObject({ inProgress: true, totalGames: 3, targetDatabasePath: "/db/x.duckdb" });
    expect(addDatabaseProps?.disableLocalConversion).toBe(false);
  });

  it("passes the conversion state and the cache refresh to both panels", () => {
    mocks.conversion = { ...mocks.conversion, inProgress: true, totalGames: 7 };
    renderPage();

    expect(listPanelProps?.conversionState).toEqual(mocks.conversion);
    expect(selectedPanelProps?.conversionState).toEqual(mocks.conversion);
    expect(addDatabaseProps?.disableLocalConversion).toBe(true);
    expect(addDatabaseProps?.setDatabases).toBe(mocks.mutate);
  });
});

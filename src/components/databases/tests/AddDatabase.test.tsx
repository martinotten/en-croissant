import { MantineProvider } from "@mantine/core";
import { getDefaultStore } from "jotai";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AddDatabase from "../AddDatabase";
import type { DatabaseInfo, SuccessDatabaseInfo } from "@/application/databases/types";
import { storedDatabasesDirAtom } from "@/state/atoms/directories";
import { databaseConversionStateAtom, type DatabaseConversionState } from "@/state/atoms/databases";
import { act, click, flush, render, setInputValue, text, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  convertPgn: vi.fn<() => Promise<unknown>>(),
  downloadFile: vi.fn<() => Promise<unknown>>(),
  open: vi.fn<() => Promise<unknown>>(),
  resolve: vi.fn<(dir: string, file: string) => Promise<string>>(),
  basename: vi.fn<(path: string) => Promise<string>>(),
  getDatabases: vi.fn<() => Promise<DatabaseInfo[]>>(),
  isDefaultDatabaseInstalled: vi.fn<(databases: DatabaseInfo[], title: string) => boolean>(),
  setDatabases: vi.fn<() => Promise<DatabaseInfo[]>>(),
  defaults: [] as SuccessDatabaseInfo[],
  error: undefined as Error | undefined,
  isLoading: false,
}));

vi.mock("@/hooks/useDefaultDatabases", () => ({
  useDefaultDatabases: () => ({
    defaultDatabases: mocks.defaults,
    error: mocks.error,
    isLoading: mocks.isLoading,
  }),
}));
vi.mock("@/bindings", () => ({
  commands: { convertPgn: mocks.convertPgn, downloadFile: mocks.downloadFile },
}));
vi.mock("@/utils/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/db")>()),
  getDatabases: mocks.getDatabases,
  isDefaultDatabaseInstalled: mocks.isDefaultDatabaseInstalled,
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/api/path")>()),
  resolve: mocks.resolve,
  basename: mocks.basename,
}));
vi.mock("@tauri-apps/plugin-dialog", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@tauri-apps/plugin-dialog")>()),
  open: mocks.open,
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));
vi.mock("@tauri-apps/plugin-log", () => ({
  error: vi.fn<(message: string) => Promise<void>>(),
  warn: vi.fn<(message: string) => Promise<void>>(),
}));
vi.mock("../../common/FileInput", () => ({
  default: ({
    filename,
    error,
    onClick,
  }: {
    filename: string | null;
    error?: string;
    onClick: () => void;
  }) => (
    <div data-testid="file-input" data-filename={filename ?? ""} data-error={error ?? ""}>
      <button type="button" onClick={onClick}>
        pick
      </button>
    </div>
  ),
}));
vi.mock("../../common/ProgressButton", () => ({
  default: ({
    id,
    initInstalled,
    labels,
    onClick,
  }: {
    id: string;
    initInstalled: boolean;
    labels: { completed: string; action: string };
    onClick: (id: string) => void;
  }) => (
    <button
      type="button"
      data-testid="progress-button"
      data-id={id}
      data-installed={String(initInstalled)}
      onClick={() => onClick(id)}
    >
      {initInstalled ? labels.completed : labels.action}
    </button>
  ),
}));

const store = getDefaultStore();

const remote: SuccessDatabaseInfo = {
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
  downloadLink: "https://example.org/master.duckdb",
};

const installed: DatabaseInfo = { ...remote, type: "success", file: "/db/other.duckdb" };

const idleConversion: DatabaseConversionState = {
  inProgress: false,
  totalGames: 0,
  elapsedSeconds: 0,
  targetDatabasePath: null,
  targetDatabaseTitle: null,
  sourceFileName: null,
};

function renderModal(overrides: { opened?: boolean; disableLocalConversion?: boolean } = {}) {
  const props = {
    databases: [installed] as DatabaseInfo[],
    opened: overrides.opened ?? true,
    setOpened: vi.fn<(opened: boolean) => void>(),
    setLoading: vi.fn<() => void>(),
    disableLocalConversion: overrides.disableLocalConversion ?? false,
    setDatabases: mocks.setDatabases,
  };
  const view = render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map() }}>
        <AddDatabase {...props} />
      </SWRConfig>
    </MantineProvider>,
  );
  return { ...view, props };
}

function localTab() {
  const tab = [...document.body.querySelectorAll('[role="tab"]')].find((candidate) =>
    (candidate.textContent ?? "").includes("Common.Local"),
  );
  if (!tab) throw new Error("no local tab");
  click(tab);
}

function button(label: string) {
  const element = [...document.body.querySelectorAll("button")].find((candidate) =>
    (candidate.textContent ?? "").includes(label),
  );
  if (!element) throw new Error(`no button labelled ${label}`);
  return element as HTMLButtonElement;
}

function conversionState() {
  return store.get(databaseConversionStateAtom);
}

/** The local form owns the only two text inputs; the file picker is a button. */
function formInputs() {
  return [...document.body.querySelectorAll("form input")] as HTMLInputElement[];
}

function titleInput() {
  return formInputs()[0];
}

function fileInput() {
  return document.body.querySelector('[data-testid="file-input"]')!;
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  localStorage.clear();
  sessionStorage.clear();
  store.set(storedDatabasesDirAtom, "/app/db");
  store.set(databaseConversionStateAtom, idleConversion);
  mocks.defaults = [remote];
  mocks.error = undefined;
  mocks.isLoading = false;
  mocks.resolve.mockImplementation(async (dir, file) => `${dir}/${file}`);
  mocks.basename.mockImplementation(async (path: string) => path.split("/").at(-1) ?? path);
  mocks.getDatabases.mockResolvedValue([installed]);
  mocks.isDefaultDatabaseInstalled.mockReturnValue(false);
  mocks.convertPgn.mockResolvedValue({ status: "ok", data: undefined });
  mocks.downloadFile.mockResolvedValue({ status: "ok", data: undefined });
  mocks.setDatabases.mockResolvedValue([installed]);
  mocks.open.mockResolvedValue(null);
});

describe("AddDatabase web tab", () => {
  it("lists the downloadable databases with their counters", () => {
    renderModal();

    const label = text(document.body);
    expect(label).toContain("Databases.Add.Title");
    expect(label).toContain("Master Database");
    expect(label).toContain("Everything indexed");
    expect(label).toContain("1,234");
    expect(label).toContain("12");
    expect(label).toContain("Common.Install");
  });

  it("formats a missing storage size as zero bytes", () => {
    mocks.defaults = [{ ...remote, storage_size: undefined as unknown as bigint }];
    renderModal();

    expect(text(document.body)).toContain("0 B");
  });

  it("marks a database that is already installed", () => {
    mocks.isDefaultDatabaseInstalled.mockReturnValue(true);
    renderModal();

    const card = document.body.querySelector('[data-testid="progress-button"]')!;
    expect(card.getAttribute("data-installed")).toBe("true");
    expect(card.textContent).toContain("Common.Installed");
  });

  it("downloads a database into the databases directory and refreshes the list", async () => {
    renderModal();

    click(document.body.querySelector('[data-testid="progress-button"]') as Element);
    await flush();

    expect(mocks.resolve).toHaveBeenCalledWith("/app/db", "Master Database.duckdb");
    expect(mocks.downloadFile).toHaveBeenCalledWith(
      "db_0",
      "https://example.org/master.duckdb",
      "/app/db/Master Database.duckdb",
      null,
      null,
      null,
    );
    expect(mocks.getDatabases).toHaveBeenCalled();
    expect(mocks.setDatabases).toHaveBeenCalledWith([installed]);
  });

  it("shows a loader while the defaults are fetched", () => {
    mocks.isLoading = true;
    renderModal();

    expect(document.body.querySelector('[class*="mantine-Loader"]')).not.toBeNull();
  });

  it("reports a failed download of the database info", () => {
    mocks.error = new Error("offline");
    renderModal();

    expect(text(document.body)).toContain("Failed to fetch the database's info from the server.");
  });
});

describe("AddDatabase local tab", () => {
  it("requires a name and a pgn file", async () => {
    renderModal();
    localTab();
    await flush();

    click(button("Databases.Add.Convert"));
    await flush();

    expect(text(document.body)).toContain("Common.RequireName");
    expect(fileInput().getAttribute("data-error")).toBe("Common.RequirePath");
    expect(mocks.convertPgn).not.toHaveBeenCalled();
  });

  it("rejects a name another database already uses", async () => {
    renderModal();
    localTab();
    await flush();

    const nameInput = titleInput();
    setInputValue(nameInput, "Master Database");
    click(button("Databases.Add.Convert"));
    await flush();

    expect(text(document.body)).toContain("Common.NameAlreadyUsed");
  });

  it("names the database after the chosen pgn file", async () => {
    mocks.open.mockResolvedValue("/pgn/my_collection.pgn");
    renderModal();
    localTab();
    await flush();

    click(button("pick"));
    await flush();

    expect(fileInput().getAttribute("data-filename")).toBe("my_collection.pgn");
    expect(titleInput().value).toBe("My collection");
  });

  it("keeps a typed name and counts the extra files", async () => {
    mocks.open.mockResolvedValue(["/pgn/first.pgn", "/pgn/second.pgn.zst", "/pgn/third.pgn.bz2"]);
    renderModal();
    localTab();
    await flush();

    const nameInput = titleInput();
    setInputValue(nameInput, "Kept");
    click(button("pick"));
    await flush();

    expect(fileInput().getAttribute("data-filename")).toBe("first.pgn (+2)");
    expect(nameInput.value).toBe("Kept");
  });

  it("does nothing when the pgn dialog is cancelled", async () => {
    renderModal();
    localTab();
    await flush();

    click(button("pick"));
    await flush();

    expect(fileInput().getAttribute("data-filename")).toBe("");

    click(button("Databases.Add.Convert"));
    await flush();

    expect(fileInput().getAttribute("data-error")).toBe("Common.RequirePath");
  });

  it("converts the chosen files and reports the progress", async () => {
    let finish: (value: unknown) => void = () => {};
    mocks.open.mockResolvedValue("/pgn/my_collection.pgn");
    mocks.basename.mockResolvedValue("my_collection.pgn.zst");
    mocks.convertPgn.mockReturnValue(new Promise((resolve) => (finish = resolve)));
    const { props } = renderModal();
    localTab();
    await flush();

    click(button("pick"));
    await flush();
    setInputValue(titleInput(), "My Collection");
    click(button("Databases.Add.Convert"));
    await waitFor(() => expect(mocks.convertPgn).toHaveBeenCalled());

    expect(mocks.resolve).toHaveBeenCalledWith("/app/db", "My Collection.duckdb");
    expect(props.setLoading).toHaveBeenCalledWith(true);
    // the conversion is announced while it runs
    expect(conversionState()).toMatchObject({
      inProgress: true,
      targetDatabasePath: "/app/db/My Collection.duckdb",
      targetDatabaseTitle: "My Collection",
      sourceFileName: "my_collection.pgn.zst",
    });

    finish({ status: "ok", data: undefined });
    await flush();

    expect(mocks.convertPgn).toHaveBeenCalledWith(
      ["/pgn/my_collection.pgn"],
      "/app/db/My Collection.duckdb",
      null,
      "My Collection",
      // an untouched description is an empty string, not a null
      "",
    );
    expect(mocks.getDatabases).toHaveBeenCalled();
    expect(props.setOpened).toHaveBeenCalledWith(false);
    expect(props.setLoading).toHaveBeenCalledWith(false);
    // the finally block resets the conversion state
    expect(conversionState()).toEqual(idleConversion);
  });

  it("sends the description along with the conversion", async () => {
    mocks.open.mockResolvedValue("/pgn/collection.pgn");
    renderModal();
    localTab();
    await flush();

    click(button("pick"));
    await flush();
    setInputValue(titleInput(), "C");
    setInputValue(formInputs()[1], "Every game");
    click(button("Databases.Add.Convert"));
    await flush();

    expect(mocks.convertPgn).toHaveBeenCalledWith(
      ["/pgn/collection.pgn"],
      "/app/db/C.duckdb",
      null,
      "C",
      "Every game",
    );
  });

  it("refuses to convert while another database converts", async () => {
    mocks.open.mockResolvedValue("/pgn/collection.pgn");
    const { props } = renderModal({ disableLocalConversion: true });
    localTab();
    await flush();

    expect(button("Databases.Add.Convert").disabled).toBe(true);

    click(button("pick"));
    await flush();
    setInputValue(titleInput(), "C");
    click(button("Databases.Add.Convert"));
    await flush();

    expect(mocks.convertPgn).not.toHaveBeenCalled();
    expect(props.setOpened).not.toHaveBeenCalled();
  });

  it("closes the modal from its close button", () => {
    const { props } = renderModal();

    const close = document.body.querySelector('[class*="mantine-Modal-close"]') as Element;
    click(close);

    expect(props.setOpened).toHaveBeenCalledWith(false);
  });
});

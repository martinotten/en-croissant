import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { EngineConfig } from "@/bindings";
import { enginesAtom } from "@/state/atoms/engines";
import type { LocalEngine } from "@/utils/engines";
import { click, render, setInputValue, text, waitFor } from "@/tests/harness";
import AddEngine from "../AddEngine";

const mocks = vi.hoisted(() => ({
  useDefaultEngines: vi.fn<
    () => {
      defaultEngines: LocalEngine[] | undefined;
      error: Error | undefined;
      isLoading: boolean;
    }
  >(),
  downloadFile:
    vi.fn<(id: string, url: string, path: string, a: null, b: null, c: null) => Promise<unknown>>(),
  setFileAsExecutable: vi.fn<(path: string) => Promise<unknown>>(),
  getEngineConfig: vi.fn<(path: string) => Promise<{ status: "ok"; data: EngineConfig }>>(),
  getProgress: vi.fn<(id: string) => Promise<null>>(),
  clearProgress: vi.fn<(id: string) => Promise<unknown>>(),
  listen: vi.fn<() => Promise<() => void>>(async () => () => undefined),
  open: vi.fn<(options: unknown) => Promise<string | null>>(),
  getEnginesDir: vi.fn<() => Promise<string>>(),
  readTextFile: vi.fn<() => Promise<string>>(),
  writeTextFile: vi.fn<() => Promise<void>>(),
}));

vi.mock("@/hooks/usePlatform", () => ({ usePlatform: () => ({ os: "linux" }) }));
vi.mock("@/hooks/useDefaultEngines", () => ({
  useDefaultEngines: () => mocks.useDefaultEngines(),
}));
vi.mock("@/bindings", () => ({
  commands: {
    downloadFile: mocks.downloadFile,
    setFileAsExecutable: mocks.setFileAsExecutable,
    getEngineConfig: mocks.getEngineConfig,
    getProgress: mocks.getProgress,
    clearProgress: mocks.clearProgress,
  },
  events: { progressEvent: { listen: mocks.listen } },
}));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: mocks.open }));
vi.mock("@/utils/directories", () => ({ getEnginesDir: mocks.getEnginesDir }));
vi.mock("@tauri-apps/plugin-fs", () => ({
  readTextFile: mocks.readTextFile,
  writeTextFile: mocks.writeTextFile,
  exists: vi.fn<() => Promise<boolean>>(async () => true),
  mkdir: vi.fn<() => Promise<void>>(async () => undefined),
  readDir: vi.fn<() => Promise<never[]>>(async () => []),
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@tauri-apps/api/path")>();
  return {
    ...actual,
    resolve: vi.fn<(...p: string[]) => Promise<string>>(async (...p: string[]) =>
      p.join("/").replace(/\/+/g, "/"),
    ),
    join: vi.fn<(...p: string[]) => Promise<string>>(async (...p: string[]) =>
      p.join("/").replace(/\/+/g, "/"),
    ),
  };
});
vi.mock("@tauri-apps/plugin-log", () => ({
  warn: vi.fn<(message: string) => void>(),
  error: vi.fn<(message: string) => void>(),
}));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const n = (value: number) => value as unknown as bigint;

const detectedConfig: EngineConfig = {
  name: "Detected",
  options: [
    { type: "spin", value: { name: "MultiPV", default: n(1), min: n(1), max: n(10) } },
    { type: "spin", value: { name: "Threads", default: n(2), min: n(1), max: n(8) } },
    { type: "spin", value: { name: "Hash", default: n(128), min: n(1), max: n(1024) } },
    { type: "check", value: { name: "UCI_Chess960", default: false } },
    { type: "button", value: { name: "UCI_Quit" } },
  ],
};

const stockfish: LocalEngine = {
  type: "local",
  id: "sf-default",
  name: "Stockfish",
  version: "17.0",
  path: "stockfish",
  elo: 3593,
  downloadSize: 41_943_040,
  downloadLink: "https://example.com/stockfish",
};

function downloadDefaults(engines: LocalEngine[] = [stockfish]) {
  mocks.useDefaultEngines.mockReturnValue({
    defaultEngines: engines,
    error: undefined,
    isLoading: false,
  });
}

async function mount(engines: LocalEngine[] = []) {
  localStorage.clear();
  const store = createStore();
  store.sub(enginesAtom, () => {});
  await waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
  store.set(enginesAtom, engines);
  const setOpened = vi.fn<(opened: boolean) => void>();
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <AddEngine opened setOpened={setOpened} />
      </Provider>
    </MantineProvider>,
  );
  return { store, container, setOpened };
}

function bodyText() {
  return document.body.textContent ?? "";
}

function buttonByText(label: string, scope: ParentNode = document.body) {
  return [...scope.querySelectorAll("button")].filter((b) => b.textContent === label);
}

function tab(label: string) {
  const found = [...document.querySelectorAll('[role="tab"]')].find(
    (el) => el.textContent === label,
  ) as HTMLElement;
  click(found);
}

beforeEach(() => {
  mocks.downloadFile.mockReset().mockResolvedValue(undefined);
  mocks.setFileAsExecutable.mockReset().mockResolvedValue(undefined);
  mocks.getEngineConfig.mockReset().mockResolvedValue({ status: "ok", data: detectedConfig });
  mocks.getProgress.mockReset().mockResolvedValue(null);
  mocks.clearProgress.mockReset().mockResolvedValue(undefined);
  mocks.open.mockReset().mockResolvedValue(null);
  mocks.getEnginesDir.mockReset().mockResolvedValue("/engines");
  mocks.readTextFile.mockResolvedValue("[]");
  mocks.writeTextFile.mockResolvedValue(undefined);
  downloadDefaults();
});

describe("AddEngine", () => {
  it("shows the modal title and the download, cloud and local tabs", async () => {
    await mount();

    expect(bodyText()).toContain("Engines.Add.Title");
    expect(buttonByText("Common.Download").length).toBeGreaterThan(0);
    expect(buttonByText("Engines.Add.Cloud").length).toBeGreaterThan(0);
    expect(buttonByText("Common.Local").length).toBeGreaterThan(0);
  });

  it("shows a loader while the default engines load", async () => {
    mocks.useDefaultEngines.mockReturnValue({
      defaultEngines: undefined,
      error: undefined,
      isLoading: true,
    });
    await mount();

    expect(document.body.querySelector(".mantine-Loader-root")).not.toBeNull();
    expect(buttonByText("Common.Install")).toHaveLength(0);
  });

  it("shows an alert when the default engines fail to load", async () => {
    mocks.useDefaultEngines.mockReturnValue({
      defaultEngines: undefined,
      error: new Error("Failed to fetch engines"),
      isLoading: false,
    });
    await mount();

    expect(bodyText()).toContain("Engines.Add.ErrorFetch");
  });

  it("lists the default engines with their stats", async () => {
    downloadDefaults([
      { ...stockfish, image: "https://example.com/stockfish.png" },
      {
        ...stockfish,
        id: "small",
        name: "Small",
        version: "1.0",
        path: "small",
        downloadSize: undefined,
      },
    ]);
    await mount();

    expect(bodyText()).toContain("Stockfish 17.0");
    expect(bodyText()).toContain("3593 ELO");
    expect(bodyText()).toContain("40 MB");
    // An engine without a download size reports zero bytes.
    expect(bodyText()).toContain("0 Bytes");
    // The card shows the engine image when one is set.
    expect(document.body.querySelector("img")).not.toBeNull();
  });

  it("closes the dialog from its close button", async () => {
    const { setOpened } = await mount();

    const closeButton = document.querySelector(".mantine-Modal-header button") as HTMLButtonElement;
    click(closeButton);

    expect(setOpened).toHaveBeenCalledWith(false);
  });

  it("marks an already installed engine", async () => {
    await mount([{ ...stockfish, id: "installed", path: "/engines/stockfish" }]);

    await waitFor(() => {
      const installButtons = buttonByText("Common.Installed");
      expect(installButtons).toHaveLength(1);
      expect((installButtons[0] as HTMLButtonElement).disabled).toBe(true);
    });
  });

  it("downloads, unpacks and registers the engine", async () => {
    const { store } = await mount();

    click(buttonByText("Common.Install")[0] as HTMLButtonElement);

    await waitFor(() => expect(mocks.downloadFile).toHaveBeenCalled());
    expect(mocks.downloadFile).toHaveBeenCalledWith(
      "engine_0",
      "https://example.com/stockfish",
      "/engines/stockfish",
      null,
      null,
      null,
    );
    expect(mocks.setFileAsExecutable).toHaveBeenCalledWith("/engines/stockfish");
    expect(mocks.getEngineConfig).toHaveBeenCalledWith("/engines/stockfish");
    await waitFor(() => {
      const engines = store.get(enginesAtom) ?? [];
      expect(engines).toHaveLength(1);
      expect(engines[0]).toMatchObject({
        name: "Stockfish",
        type: "local",
        path: "/engines/stockfish",
        loaded: true,
        settings: [
          { name: "MultiPV", value: 1 },
          { name: "Threads", value: 2 },
          { name: "Hash", value: 128 },
        ],
      });
      expect(engines[0].id).not.toBe("sf-default");
    });
  });

  it("unpacks archives into the engines directory itself", async () => {
    downloadDefaults([{ ...stockfish, downloadLink: "https://example.com/stockfish.zip" }]);
    const { store } = await mount();

    click(buttonByText("Common.Install")[0] as HTMLButtonElement);

    await waitFor(() => expect(mocks.downloadFile).toHaveBeenCalled());
    expect(mocks.downloadFile.mock.calls[0][0]).toBe("engine_0");
    expect(mocks.downloadFile.mock.calls[0][2]).toBe("/engines");
    await waitFor(() => expect(store.get(enginesAtom)).toHaveLength(1));
  });

  it("trims a trailing separator from the engines directory", async () => {
    mocks.getEnginesDir.mockResolvedValue("/engines/");
    const { store } = await mount();

    click(buttonByText("Common.Install")[0] as HTMLButtonElement);

    await waitFor(() => expect(store.get(enginesAtom)).toHaveLength(1));
    expect(mocks.setFileAsExecutable).toHaveBeenCalledWith("/engines/stockfish");
  });

  it("ignores the install click without a download link", async () => {
    downloadDefaults([{ ...stockfish, downloadLink: undefined }]);
    await mount();

    click(buttonByText("Common.Install")[0] as HTMLButtonElement);

    await waitFor(() => expect(mocks.open).not.toHaveBeenCalled());
    expect(mocks.downloadFile).not.toHaveBeenCalled();
  });

  it("adds a cloud engine and disables it once added", async () => {
    const { store } = await mount();

    tab("Engines.Add.Cloud");
    expect(bodyText()).toContain("ChessDB");
    expect(bodyText()).toContain("Lichess Cloud");

    // Mantine keeps inactive tab panels mounted in tests, so scope the cloud
    // cards to their panel instead of searching the whole document.
    const cloudPanel = [...document.querySelectorAll('[role="tabpanel"]')].find((panel) =>
      panel.textContent?.includes("ChessDB"),
    ) as HTMLElement;

    click(buttonByText("Common.Add", cloudPanel)[0] as HTMLButtonElement);

    await waitFor(() => {
      const engines = store.get(enginesAtom) ?? [];
      expect(engines).toHaveLength(1);
      expect(engines[0]).toMatchObject({
        type: "chessdb",
        name: "ChessDB",
        loaded: true,
        settings: [{ name: "MultiPV", value: "1" }],
      });
    });
    await waitFor(() => {
      const addButtons = buttonByText("Common.Add", cloudPanel);
      expect(addButtons).toHaveLength(2);
      expect((addButtons[0] as HTMLButtonElement).disabled).toBe(true);
    });
  });

  it("adds a local engine through the form and closes the modal", async () => {
    mocks.open.mockResolvedValue("/usr/bin/engine");
    const { store, setOpened } = await mount();

    tab("Common.Local");
    const form = document.querySelector("form") as HTMLFormElement;
    const binaryButton = form.querySelector(".mantine-Input-input") as HTMLButtonElement;
    click(binaryButton);

    await waitFor(() => expect(mocks.getEngineConfig).toHaveBeenCalledWith("/usr/bin/engine"));

    click(buttonByText("Common.Add", form)[0] as HTMLButtonElement);

    await waitFor(() => {
      const engines = store.get(enginesAtom) ?? [];
      expect(engines).toHaveLength(1);
      expect(engines[0]).toMatchObject({
        name: "Detected",
        type: "local",
        path: "/usr/bin/engine",
        loaded: true,
        settings: [
          { name: "MultiPV", value: 1 },
          { name: "Threads", value: 2 },
          { name: "Hash", value: 128 },
        ],
      });
    });
    expect(setOpened).toHaveBeenCalledWith(false);
  });

  it("requires a name and a path before adding", async () => {
    const { store, setOpened } = await mount();

    tab("Common.Local");
    const form = document.querySelector("form") as HTMLFormElement;
    click(buttonByText("Common.Add", form)[0] as HTMLButtonElement);

    // Only the name field renders its error; the missing path blocks the
    // submit just as invisibly.
    await waitFor(() => expect(text(form)).toContain("Common.RequireName"));
    expect(store.get(enginesAtom)).toEqual([]);
    expect(setOpened).not.toHaveBeenCalled();
  });

  it("rejects a duplicate name and accepts an edited one", async () => {
    mocks.open.mockResolvedValue("/usr/bin/engine");
    mocks.getEngineConfig.mockResolvedValue({
      status: "ok",
      data: { ...detectedConfig, name: "Stockfish" },
    });
    const { store, setOpened } = await mount([{ ...stockfish, id: "installed" }]);

    tab("Common.Local");
    const form = document.querySelector("form") as HTMLFormElement;
    const binaryButton = form.querySelector(".mantine-Input-input") as HTMLButtonElement;
    click(binaryButton);
    await waitFor(() => expect(mocks.getEngineConfig).toHaveBeenCalled());

    // The autodetected name duplicates the installed engine; the error only
    // renders once the submit is attempted.
    click(buttonByText("Common.Add", form)[0] as HTMLButtonElement);
    await waitFor(() => expect(text(form)).toContain("Common.NameAlreadyUsed"));

    const nameInput = [...form.querySelectorAll("input")].find(
      (input) => input.getAttribute("placeholder") === "Engines.Add.Name.Autodetect",
    ) as HTMLInputElement;
    setInputValue(nameInput, "Fresh Fish");
    click(buttonByText("Common.Add", form)[0] as HTMLButtonElement);

    await waitFor(() => {
      const engines = store.get(enginesAtom) ?? [];
      expect(engines).toHaveLength(2);
      expect(engines[1]).toMatchObject({ name: "Fresh Fish", path: "/usr/bin/engine" });
    });
    expect(setOpened).toHaveBeenCalledWith(false);
  });
});

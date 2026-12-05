import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { enginesAtom } from "@/state/atoms/engines";
import type { Engine } from "@/utils/engines";
import { click, render, setInputValue, text, waitFor } from "@/tests/harness";
import EnginesPage from "../EnginesPage";

const mocks = vi.hoisted(() => ({
  selected: undefined as number | undefined,
  navigate: vi.fn<(search: unknown) => void>(),
  addEngineOpened: undefined as boolean | undefined,
  readTextFile: vi.fn<() => Promise<string>>(),
  writeTextFile: vi.fn<() => Promise<void>>(),
}));

const fakeOptions = vi.hoisted(() => {
  const n = (value: number) => value as unknown as bigint;
  return {
    name: "test",
    options: [
      {
        type: "spin" as const,
        value: { name: "MultiPV", default: n(1), min: n(1), max: n(10) },
      },
      {
        type: "spin" as const,
        value: { name: "Threads", default: n(2), min: n(1), max: n(8) },
      },
      {
        type: "spin" as const,
        value: { name: "Hash", default: n(128), min: n(1), max: n(1024) },
      },
    ],
  };
});

vi.mock("@tanstack/react-router", () => ({
  useSearch: () => ({ selected: mocks.selected }),
  useNavigate: () => mocks.navigate,
}));
// The add-engine modal has its own test file; here only the wiring matters.
vi.mock("../AddEngine", () => ({
  default: (props: { opened: boolean }) => {
    mocks.addEngineOpened = props.opened;
    return null;
  },
}));
vi.mock("swr/immutable", () => ({
  default: (key: unknown) =>
    Array.isArray(key) && key[0] === "engine-config" ? { data: fakeOptions } : { data: true },
}));
vi.mock("@/adapters/tauri/engineCompatibility", () => ({
  getEngineConfig: vi.fn<(path: string) => Promise<unknown>>(),
  fileExists: vi.fn<(path: string) => Promise<unknown>>(),
}));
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
vi.mock("@/utils/directories", () => ({
  getEnginesDir: vi.fn<() => Promise<string>>(async () => "/engines"),
  getDatabasesDir: vi.fn<() => Promise<string>>(async () => "/db"),
  getPuzzlesDir: vi.fn<() => Promise<string>>(async () => "/puzzles"),
}));
vi.mock("@tauri-apps/plugin-log", () => ({
  warn: vi.fn<(message: string) => void>(),
  error: vi.fn<(message: string) => void>(),
}));
vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: vi.fn<() => Promise<null>>(async () => null),
}));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const stockfish: Engine = {
  type: "local",
  id: "engine-1",
  name: "Stockfish",
  version: "17.0",
  path: "/usr/bin/stockfish",
  elo: 3593,
};

const obscure: Engine = {
  type: "local",
  id: "engine-2",
  name: "Obscure",
  version: "",
  path: "/opt/obscure/obscure",
};

const cloudEngine: Engine = {
  type: "chessdb",
  id: "cloud-1",
  name: "ChessDB",
  url: "https://chessdb.cn",
  settings: [{ name: "MultiPV", value: 1 }],
};

async function mount(engines: Engine[], selected?: number) {
  localStorage.clear();
  mocks.selected = selected;
  mocks.navigate.mockReset();
  mocks.addEngineOpened = undefined;
  mocks.readTextFile.mockResolvedValue("[]");
  mocks.writeTextFile.mockResolvedValue(undefined);
  const store = createStore();
  store.sub(enginesAtom, () => {});
  await waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
  store.set(enginesAtom, engines);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <EnginesPage />
      </Provider>
    </MantineProvider>,
  );
  return { store, container };
}

function searchInput(container: HTMLElement) {
  return container.querySelector("input") as HTMLInputElement;
}

function labelledInput(container: HTMLElement, label: string) {
  const labelEl = [...container.querySelectorAll("label")].find(
    (el) => el.textContent?.replace("*", "").trim() === label,
  ) as HTMLElement;
  let scope: HTMLElement | null = labelEl;
  while (scope && !scope.querySelector("input")) scope = scope.parentElement;
  return scope!.querySelector("input") as HTMLInputElement;
}

function buttonByText(container: HTMLElement, label: string) {
  return [...container.querySelectorAll("button")].find(
    (b) => b.textContent === label,
  ) as HTMLButtonElement;
}

beforeEach(() => {
  mocks.selected = undefined;
  mocks.navigate.mockReset();
});

describe("EnginesPage", () => {
  it("lists engine cards with their stats and asks to pick an engine", async () => {
    const { container } = await mount([stockfish, obscure, cloudEngine]);

    const visible = text(container);
    expect(visible).toContain("Stockfish");
    expect(visible).toContain("Obscure");
    expect(visible).toContain("ChessDB");
    // Local engines show their ELO and, when known, their version.
    expect(visible).toContain("3593");
    expect(visible).toContain("??");
    expect(visible).toContain("Common.Version");
    expect(visible).toContain("17.0");
    // Cloud engines show their type instead.
    expect(visible).toContain("Type");
    expect(visible).toContain("Cloud");
    expect(visible).toContain("Engines.Settings.NoEngine");
  });

  it("filters the cards by name", async () => {
    const { container } = await mount([stockfish, obscure, cloudEngine]);

    setInputValue(searchInput(container), "obscure");

    const visible = text(container);
    expect(visible).toContain("Obscure");
    expect(visible).not.toContain("Stockfish");
    expect(visible).not.toContain("ChessDB");
  });

  it("filters the cards by the binary path, case-insensitively", async () => {
    const { container } = await mount([stockfish, obscure, cloudEngine]);

    setInputValue(searchInput(container), "/OPT");

    const visible = text(container);
    expect(visible).toContain("Obscure");
    expect(visible).not.toContain("Stockfish");
  });

  it("explains how to add engines when none are installed", async () => {
    const { container } = await mount([]);

    const visible = text(container);
    expect(visible).toContain("Engines.Empty.NoInstalled");
    expect(visible).toContain("Engines.Empty.AddHint");
  });

  it("says so when the search matches nothing", async () => {
    const { container } = await mount([stockfish]);

    setInputValue(searchInput(container), "zzz");

    const visible = text(container);
    expect(visible).toContain("Common.NoResults");
    expect(visible).not.toContain("Engines.Empty.AddHint");
  });

  it("selects the clicked card by its index in the full list", async () => {
    const { container } = await mount([obscure, stockfish]);

    setInputValue(searchInput(container), "stockfish");
    const card = container.querySelector('[tabindex="0"]') as HTMLElement;
    click(card);

    expect(mocks.navigate).toHaveBeenCalledWith({
      to: "/engines",
      search: { selected: 1 },
    });
  });

  it("opens the add-engine dialog", async () => {
    const { container } = await mount([stockfish]);

    // The first icon button is the folder shortcut, the second the "+" action.
    const buttons = [...container.querySelectorAll("button")];
    expect(mocks.addEngineOpened).toBe(false);
    click(buttons[1] as HTMLButtonElement);

    await waitFor(() => expect(mocks.addEngineOpened).toBe(true));
  });

  it("shows the settings of the selected local engine", async () => {
    const { container, store } = await mount([stockfish], 0);

    const visible = text(container);
    expect(visible).toContain("Engines.Settings.EditJSON");
    expect(visible).toContain("Engines.Settings.Reset");
    // The settings panel merges the missing required options on mount.
    await waitFor(() => {
      const settings = store.get(enginesAtom)?.[0]?.settings ?? [];
      expect(settings.find((s) => s.name === "Threads")?.value).toBe(2);
    });
  });

  it("falls back to the placeholder when the selection is out of range", async () => {
    const { container } = await mount([stockfish], 5);

    expect(text(container)).toContain("Engines.Settings.NoEngine");
  });

  describe("cloud engines", () => {
    function mountCloud(
      settings?: { name: string; value: string | number | boolean | null }[] | null,
    ) {
      return mount([{ ...cloudEngine, settings } as Engine], 0);
    }

    it("renames the engine", async () => {
      const { container, store } = await mountCloud(cloudEngine.settings);

      const name = labelledInput(container, "Common.Name");
      expect(name.value).toBe("ChessDB");
      setInputValue(name, "My Cloud");

      await waitFor(() => expect(store.get(enginesAtom)?.[0]?.name).toBe("My Cloud"));
    });

    it("updates the MultiPV setting of an existing setting", async () => {
      const { container, store } = await mountCloud([{ name: "MultiPV", value: 1 }]);

      const radios = [...container.querySelectorAll('input[type="radio"]')];
      expect(radios.map((r) => (r as HTMLInputElement).value)).toEqual(["1", "2", "3", "4", "5"]);
      click(radios[2] as HTMLInputElement);

      await waitFor(() => {
        const settings = store.get(enginesAtom)?.[0]?.settings ?? [];
        expect(settings.find((s) => s.name === "MultiPV")?.value).toBe(3);
      });
    });

    it("appends a missing MultiPV setting", async () => {
      const { container, store } = await mountCloud([{ name: "Threads", value: 2 }]);

      const radios = [...container.querySelectorAll('input[type="radio"]')];
      click(radios[3] as HTMLInputElement);

      await waitFor(() => {
        const settings = store.get(enginesAtom)?.[0]?.settings ?? [];
        expect(settings).toContainEqual({ name: "MultiPV", value: 4 });
      });
    });

    it("defaults the slider to one line when no setting exists", async () => {
      const { container, store } = await mountCloud(undefined);

      const radios = [...container.querySelectorAll('input[type="radio"]')];
      expect((radios[0] as HTMLInputElement).checked).toBe(true);
      click(radios[1] as HTMLInputElement);

      // Without a settings array there is nothing to push into.
      await waitFor(() => expect(store.get(enginesAtom)).toHaveLength(1));
      expect(store.get(enginesAtom)?.[0]?.settings).toBeUndefined();
    });

    it("removes the engine", async () => {
      const { container, store } = await mountCloud(cloudEngine.settings);

      click(buttonByText(container, "Common.Remove"));

      await waitFor(() => expect(store.get(enginesAtom)).toHaveLength(0));
      expect(mocks.navigate).toHaveBeenCalledWith({
        to: "/engines",
        search: { selected: undefined },
      });
    });
  });
});

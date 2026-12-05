import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { enginesAtom } from "@/state/atoms/engines";
import type { LocalEngine } from "@/utils/engines";
import { click, flush, render, setInputValue, text, waitFor } from "@/tests/harness";
import EditEngine from "../EditEngine";

const mocks = vi.hoisted(() => ({
  open: vi.fn<(options: unknown) => Promise<string | null>>(),
  getEngineConfig: vi.fn<(path: string) => Promise<{ status: "ok"; data: unknown }>>(),
  readTextFile: vi.fn<() => Promise<string>>(),
  writeTextFile: vi.fn<() => Promise<void>>(),
}));

vi.mock("@tauri-apps/plugin-dialog", () => ({ open: mocks.open }));
vi.mock("@/bindings", () => ({ commands: { getEngineConfig: mocks.getEngineConfig } }));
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
}));
vi.mock("@tauri-apps/plugin-log", () => ({
  warn: vi.fn<(message: string) => void>(),
  error: vi.fn<(message: string) => void>(),
}));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const initialEngine: LocalEngine = {
  type: "local",
  id: "engine-1",
  name: "Stockfish",
  version: "17.0",
  path: "/usr/bin/stockfish",
  elo: 3593,
};

const otherEngine: LocalEngine = {
  type: "local",
  id: "engine-2",
  name: "Fruit",
  version: "1.0",
  path: "/usr/bin/fruit",
};

beforeEach(() => {
  localStorage.clear();
  mocks.readTextFile.mockResolvedValue("[]");
  mocks.writeTextFile.mockResolvedValue(undefined);
  mocks.open.mockReset().mockResolvedValue(null);
  mocks.getEngineConfig.mockReset();
});

async function mount(engines: LocalEngine[], initialEngine: LocalEngine) {
  const store = createStore();
  store.sub(enginesAtom, () => {});
  await waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
  store.set(enginesAtom, engines);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <EditEngine initialEngine={initialEngine} />
      </Provider>
    </MantineProvider>,
  );
  return { store, container };
}

function nameInput(container: HTMLElement) {
  return [...container.querySelectorAll("input")].find(
    (input) => input.value === "Stockfish" || input.value === "Fruit" || input.value === "",
  ) as HTMLInputElement;
}

function submitButton(container: HTMLElement) {
  return [...container.querySelectorAll("button")].find(
    (b) => b.textContent === "Common.Save",
  ) as HTMLButtonElement;
}

describe("EditEngine", () => {
  it("prefills the form with the engine's values", async () => {
    const { container } = await mount([otherEngine, initialEngine], initialEngine);

    const visible = text(container);
    expect(visible).toContain("/usr/bin/stockfish");
    expect(nameInput(container).value).toBe("Stockfish");
    expect(submitButton(container)).toBeDefined();
  });

  it("replaces the engine in the atom on submit", async () => {
    const { container, store } = await mount([otherEngine, initialEngine], initialEngine);

    click(submitButton(container));

    await waitFor(() => {
      const engines = store.get(enginesAtom) ?? [];
      expect(engines).toHaveLength(2);
      expect(engines[0]).toBe(otherEngine);
      expect(engines[1]).not.toBe(initialEngine);
      expect(engines[1]).toMatchObject({
        id: "engine-1",
        name: "Stockfish",
        path: "/usr/bin/stockfish",
        loaded: true,
        settings: [],
      });
    });
  });

  it("requires a name", async () => {
    const { container, store } = await mount([otherEngine, initialEngine], initialEngine);

    setInputValue(nameInput(container), "");
    click(submitButton(container));

    await waitFor(() => expect(text(container)).toContain("Name is required"));
    expect(store.get(enginesAtom)?.[1]).toBe(initialEngine);
  });

  it("rejects a name already used by another engine", async () => {
    const { container, store } = await mount([otherEngine, initialEngine], initialEngine);

    setInputValue(nameInput(container), "Fruit");
    click(submitButton(container));

    await waitFor(() => expect(text(container)).toContain("Name already used"));
    expect(store.get(enginesAtom)?.[1]).toBe(initialEngine);
  });

  it("blocks the submit while the path is missing", async () => {
    const noPath: LocalEngine = { ...initialEngine, path: "" };
    const { container, store } = await mount([noPath], noPath);

    click(submitButton(container));
    await flush();

    // The path field is a FileInput without the form's error prop, so the
    // "Path is required" message is not rendered — only the blocked submit is.
    expect(store.get(enginesAtom)?.[0]).toBe(noPath);
  });
});

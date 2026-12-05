import { MantineProvider } from "@mantine/core";
import { createStore, Provider, useAtom } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { enginesAtom } from "@/state/atoms/engines";
import type { LocalEngine } from "@/utils/engines";
import { click, render, setInputValue, text, waitFor } from "@/tests/harness";
import EngineSettings from "../EngineSettings";

const mocks = vi.hoisted(() => ({
  readTextFile: vi.fn<() => Promise<string>>(),
  writeTextFile: vi.fn<() => Promise<void>>(),
  exists: vi.fn<() => Promise<boolean>>(async () => true),
  mkdir: vi.fn<() => Promise<void>>(async () => undefined),
  open: vi.fn<(options: unknown) => Promise<string | null>>(),
}));

vi.mock("@tauri-apps/plugin-fs", () => ({
  readTextFile: mocks.readTextFile,
  writeTextFile: mocks.writeTextFile,
  exists: mocks.exists,
  readDir: vi.fn<() => Promise<never[]>>(async () => []),
  mkdir: mocks.mkdir,
}));
vi.mock("@tauri-apps/api/path", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@tauri-apps/api/path")>();
  return {
    ...actual,
    resolve: vi.fn<(...p: string[]) => Promise<string>>(async (...p: string[]) =>
      p.join("/").replace(/\/+/g, "/"),
    ),
  };
});
vi.mock("@/utils/directories", () => ({
  getEnginesDir: vi.fn<() => Promise<string>>(async () => "/engines"),
}));
vi.mock("@tauri-apps/plugin-log", () => ({ warn: vi.fn<(message: string) => void>() }));

const fakeOptions = vi.hoisted(() => {
  // The bindings type spin bounds as bigint, but IPC delivers plain JSON numbers;
  // keep the fixture's runtime values numeric, as the app really receives them.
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
      {
        type: "combo" as const,
        value: { name: "UCI_Variant", default: "normal", var: ["normal", "chess960"] },
      },
      { type: "string" as const, value: { name: "SyzygyPath", default: "" } },
      { type: "check" as const, value: { name: "UCI_Chess960", default: false } },
    ],
  };
});

vi.mock("swr/immutable", () => ({
  // The config fetcher runs for real (it feeds the merge effect below); every
  // key resolves to the same fixture, as the real SWR cache would.
  default: (key: unknown, fetcher?: (key: unknown) => Promise<unknown>) => {
    if (Array.isArray(key) && key[0] === "engine-config") void fetcher?.(key);
    return { data: fakeOptions };
  },
}));
vi.mock("@/adapters/tauri/engineCompatibility", () => ({
  getEngineConfig: vi.fn<() => Promise<{ status: "ok"; data: typeof fakeOptions }>>(async () => ({
    status: "ok",
    data: fakeOptions,
  })),
  fileExists: vi.fn<() => Promise<{ status: "ok"; data: boolean }>>(async () => ({
    status: "ok",
    data: true,
  })),
}));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: mocks.open }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (k: string) => k }),
}));

const fakeEngine: LocalEngine = {
  type: "local",
  id: "engine-1",
  name: "Test Engine",
  version: "1.0",
  path: "/usr/bin/engine",
  elo: 1500,
  settings: [{ name: "MultiPV", value: 3 }],
};

function EnginesHarness({ selected }: { selected: number }) {
  const [engines] = useAtom(enginesAtom);
  if (!engines || engines.length === 0) return null;
  return <EngineSettings selected={selected} setSelected={() => {}} />;
}

function mount(store: ReturnType<typeof createStore>, selected: number) {
  const rendered = render(
    <MantineProvider>
      <Provider store={store}>
        <EnginesHarness selected={selected} />
      </Provider>
    </MantineProvider>,
  );
  return { store, ...rendered };
}

beforeEach(() => {
  localStorage.clear();
  mocks.readTextFile.mockResolvedValue("[]");
  mocks.writeTextFile.mockResolvedValue(undefined);
  mocks.open.mockReset().mockResolvedValue(null);
});

async function mountWith(engines: LocalEngine[], selected = 0) {
  const store = createStore();
  store.sub(enginesAtom, () => {});
  await waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
  store.set(enginesAtom, engines);
  return mount(store, selected);
}

async function mountReady() {
  return mountWith([fakeEngine]);
}

function buttonByText(scope: ParentNode, label: string) {
  return [...scope.querySelectorAll("button")].find(
    (b) => b.textContent === label,
  ) as HTMLButtonElement;
}

describe("EngineSettings", () => {
  it("renders name, version and elo inputs", async () => {
    const { container } = await mountReady();
    const inputs = [...container.querySelectorAll("input")] as HTMLInputElement[];
    expect(inputs.some((i) => i.value === "Test Engine")).toBe(true);
    expect(inputs.some((i) => i.value === "1.0")).toBe(true);
    expect(text(container)).toContain("ELO");
    expect(inputs.some((i) => i.value === "1500")).toBe(true);
  });

  it("renders spin, combo, string and check options", async () => {
    const { container } = await mountReady();
    const visible = text(container);
    expect(visible).toContain("MultiPV");
    expect(visible).toContain("UCI_Variant");
    expect(visible).toContain("SyzygyPath");
    expect(visible).toContain("UCI_Chess960");
  });

  it("merges missing required settings on mount", async () => {
    const { store } = await mountReady();
    await waitFor(() => {
      const settings = store.get(enginesAtom)?.[0]?.settings ?? [];
      expect(settings.find((s) => s.name === "Threads")?.value).toBe(2);
      expect(settings.find((s) => s.name === "Hash")?.value).toBe(128);
      expect(settings.find((s) => s.name === "MultiPV")?.value).toBe(3);
    });
  });

  it("resets required settings to their defaults", async () => {
    const { container, store } = await mountReady();
    const resetButton = [...container.querySelectorAll("button")].find(
      (b) => b.textContent === "Engines.Settings.Reset",
    ) as HTMLButtonElement;
    click(resetButton);
    await waitFor(() => {
      const settings = store.get(enginesAtom)?.[0]?.settings ?? [];
      expect(settings).toEqual([
        { name: "MultiPV", value: 1 },
        { name: "Threads", value: 2 },
        { name: "Hash", value: 128 },
      ]);
    });
  });

  it("duplicates the engine into the atom", async () => {
    const { container, store } = await mountReady();
    const duplicateButton = [...container.querySelectorAll("button")].find(
      (b) => b.textContent === "Common.Duplicate",
    ) as HTMLButtonElement;
    click(duplicateButton);
    await waitFor(() => expect(store.get(enginesAtom)).toHaveLength(2));
    const [original, copy] = store.get(enginesAtom) ?? [];
    expect(copy.name).toBe("Test Engine (Copy)");
    expect(copy.id).not.toBe(original.id);
  });

  it("removes the engine after confirming in the modal", async () => {
    const { container, store } = await mountReady();
    const removeButton = [...container.querySelectorAll("button")].find(
      (b) => b.textContent === "Common.Remove",
    ) as HTMLButtonElement;
    click(removeButton);
    await waitFor(() => expect(document.body.textContent).toContain("Engines.Remove.Title"));
    const confirmButton = [...document.body.querySelectorAll("button")].find(
      (b) => b.textContent === "Common.Remove" && b.closest(".mantine-Modal-content"),
    ) as HTMLButtonElement;
    click(confirmButton);
    await waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
  });

  it("picks a new image through the dialog", async () => {
    mocks.open.mockResolvedValue("/images/stockfish.png");
    const { container, store } = await mountReady();

    // Without an image the settings show a dashed photo-plus action icon.
    const imageButton = container.querySelector('button[style*="dashed"]') as HTMLElement;
    click(imageButton);

    await waitFor(() => expect(store.get(enginesAtom)?.[0]?.image).toBe("/images/stockfish.png"));
    expect(mocks.open).toHaveBeenCalledWith({ title: "Select image" });
  });

  it("keeps the current image when the dialog is cancelled", async () => {
    const { container, store } = await mountReady();

    click(container.querySelector('button[style*="dashed"]') as HTMLElement);

    await waitFor(() => expect(mocks.open).toHaveBeenCalled());
    expect(store.get(enginesAtom)?.[0]?.image).toBeUndefined();
  });

  it("replaces the image of an engine that already has one", async () => {
    mocks.open.mockResolvedValue("/images/new.png");
    const { container, store } = await mountWith([{ ...fakeEngine, image: "/images/old.png" }]);

    // With an image the clickable area is the image's bordered paper.
    const image = container.querySelector("img") as HTMLImageElement;
    const imagePaper = image.closest('[style*="cursor"]') as HTMLElement;
    click(imagePaper);

    await waitFor(() => expect(store.get(enginesAtom)?.[0]?.image).toBe("/images/new.png"));
  });

  it("saves the engine edited in the JSON modal", async () => {
    const { container, store } = await mountReady();

    click(buttonByText(container, "Engines.Settings.EditJSON"));
    await waitFor(() => expect(document.querySelector("textarea")).not.toBeNull());

    const textarea = document.querySelector("textarea") as HTMLTextAreaElement;
    expect(textarea.value).toContain("Test Engine");
    setInputValue(textarea, JSON.stringify({ ...fakeEngine, name: "JSON Engine" }, null, 2));
    click(buttonByText(document.body, "Common.Save"));

    await waitFor(() => expect(store.get(enginesAtom)?.[0]?.name).toBe("JSON Engine"));
  });

  it("regenerates the id when the saved JSON collides with another engine", async () => {
    const twin: LocalEngine = { ...fakeEngine, name: "Twin" };
    const { container, store } = await mountWith([fakeEngine, twin], 1);

    click(buttonByText(container, "Engines.Settings.EditJSON"));
    await waitFor(() => expect(document.querySelector("textarea")).not.toBeNull());
    click(buttonByText(document.body, "Common.Save"));

    await waitFor(() => {
      const engines = store.get(enginesAtom) ?? [];
      expect(engines).toHaveLength(2);
      expect(engines[1].id).not.toBe(engines[0].id);
    });
  });

  it("edits and clears the elo", async () => {
    const { container, store } = await mountReady();

    const eloLabel = [...container.querySelectorAll("label")].find(
      (l) => l.textContent?.trim() === "ELO",
    ) as HTMLElement;
    let scope: HTMLElement | null = eloLabel;
    while (scope && !scope.querySelector("input")) scope = scope.parentElement;
    const eloInput = scope!.querySelector("input") as HTMLInputElement;
    expect(eloInput.value).toBe("1500");

    setInputValue(eloInput, "2000");
    await waitFor(() =>
      expect((store.get(enginesAtom)?.[0] as LocalEngine | undefined)?.elo).toBe(2000),
    );

    setInputValue(eloInput, "");
    await waitFor(() =>
      expect((store.get(enginesAtom)?.[0] as LocalEngine | undefined)?.elo).toBeUndefined(),
    );
  });

  it("leaves a complete settings list untouched", async () => {
    const complete: LocalEngine = {
      ...fakeEngine,
      settings: [
        { name: "MultiPV", value: 3 },
        { name: "Threads", value: 2 },
        { name: "Hash", value: 128 },
      ],
    };
    const { store } = await mountWith([complete]);

    // The merge effect must not rewrite an engine that has all required settings.
    await waitFor(() => expect(store.get(enginesAtom)?.[0]?.settings).toHaveLength(3));
    expect(store.get(enginesAtom)?.[0]?.settings).toEqual(complete.settings);
  });
});

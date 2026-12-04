import { MantineProvider } from "@mantine/core";
import { createStore, Provider, useAtom } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { enginesAtom } from "@/state/atoms/engines";
import type { LocalEngine } from "@/utils/engines";
import { click, render, text, waitFor } from "@/tests/harness";
import EngineSettings from "../EngineSettings";

const mocks = vi.hoisted(() => ({
  readTextFile: vi.fn<() => Promise<string>>(),
  writeTextFile: vi.fn<() => Promise<void>>(),
  exists: vi.fn<() => Promise<boolean>>(async () => true),
  mkdir: vi.fn<() => Promise<void>>(async () => undefined),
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

vi.mock("swr/immutable", () => ({ default: () => ({ data: fakeOptions }) }));
vi.mock("@/bindings", () => ({
  commands: {
    getEngineConfig: vi.fn<() => Promise<{ status: "ok"; data: typeof fakeOptions }>>(async () => ({
      status: "ok",
      data: fakeOptions,
    })),
    fileExists: vi.fn<() => Promise<{ status: "ok"; data: boolean }>>(async () => ({
      status: "ok",
      data: true,
    })),
  },
}));
vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));
vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: vi.fn<() => Promise<null>>(async () => null),
}));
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

function mount(store: ReturnType<typeof createStore>) {
  const rendered = render(
    <MantineProvider>
      <Provider store={store}>
        <EnginesHarness selected={0} />
      </Provider>
    </MantineProvider>,
  );
  return { store, ...rendered };
}

beforeEach(() => {
  localStorage.clear();
  mocks.readTextFile.mockResolvedValue("[]");
  mocks.writeTextFile.mockResolvedValue(undefined);
});

async function mountReady() {
  const store = createStore();
  store.sub(enginesAtom, () => {});
  await waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
  store.set(enginesAtom, [fakeEngine]);
  const { container } = mount(store);
  return { store, container };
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
});

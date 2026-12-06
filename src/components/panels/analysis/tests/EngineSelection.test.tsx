import { MantineProvider } from "@mantine/core";
import { createStore, Provider } from "jotai";
import { describe, expect, it, vi } from "vitest";
import EngineSelection from "../EngineSelection";
import { enginesAtom } from "@/state/atoms/engines";
import type { Engine } from "@/utils/engines";
import { click, render, text, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  stopEngine: vi.fn<(engine: unknown, tab: unknown) => void>(),
  readTextFile: vi.fn<() => Promise<string>>(),
  writeTextFile: vi.fn<() => Promise<void>>(),
}));

vi.mock("@tanstack/react-router", () => ({
  Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
    <a href={to}>{children}</a>
  ),
}));
vi.mock("react-i18next", () => ({
  Trans: ({ i18nKey }: { i18nKey: string }) => <span>{i18nKey}</span>,
}));
vi.mock("@/components/common/LocalImage", () => ({
  default: ({ src }: { src: string }) => <span data-image={src} />,
}));
vi.mock("@/utils/engines", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/utils/engines")>();
  return { ...actual, stopEngine: mocks.stopEngine };
});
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
    resolve: vi.fn<(...p: string[]) => Promise<string>>(async (...p) =>
      p.join("/").replace(/\/+/g, "/"),
    ),
    join: vi.fn<(...p: string[]) => Promise<string>>(async (...p) =>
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
  warn: vi.fn<() => void>(),
  error: vi.fn<() => void>(),
}));

const localEngine: Engine = {
  type: "local",
  id: "e1",
  name: "Stockfish",
  version: "1",
  path: "/x",
  loaded: true,
};
const cloudEngine: Engine = { type: "chessdb", id: "c1", name: "ChessDB", url: "u" };
const imagedEngine: Engine = {
  type: "local",
  id: "img",
  name: "Img",
  version: "1",
  path: "/x",
  image: "/img.png",
};

async function mount(engines: Engine[]) {
  localStorage.clear();
  mocks.stopEngine.mockReset();
  mocks.readTextFile.mockResolvedValue("[]");
  mocks.writeTextFile.mockResolvedValue(undefined);
  const store = createStore();
  store.sub(enginesAtom, () => {});
  await waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
  store.set(enginesAtom, engines);
  const { container } = render(
    <MantineProvider>
      <Provider store={store}>
        <EngineSelection />
      </Provider>
    </MantineProvider>,
  );
  return { container };
}

function firstBox(container: HTMLElement) {
  return container.querySelector('[style*="cursor"]') as HTMLElement;
}

describe("EngineSelection", () => {
  it("prompts to add an engine when the list is empty", async () => {
    const { container } = await mount([]);
    expect(text(container)).toContain("Engines.Selection.None");
  });

  it("renders a checkbox per engine", async () => {
    const { container } = await mount([localEngine, cloudEngine]);
    const label = text(container);
    expect(label).toContain("Stockfish");
    expect(label).toContain("ChessDB");
    expect(container.querySelectorAll("input[type='checkbox']")).toHaveLength(2);
  });

  it("shows a local image when the engine has one", async () => {
    const { container } = await mount([imagedEngine]);
    expect(container.querySelector('[data-image="/img.png"]')).not.toBeNull();
  });

  it("stops a loaded local engine when its box is clicked", async () => {
    const { container } = await mount([localEngine]);
    click(firstBox(container));
    expect(mocks.stopEngine).toHaveBeenCalled();
  });

  it("does not stop a cloud engine when clicked", async () => {
    const { container } = await mount([cloudEngine]);
    click(firstBox(container));
    expect(mocks.stopEngine).not.toHaveBeenCalled();
  });
});

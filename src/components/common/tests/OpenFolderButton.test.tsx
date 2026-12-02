import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import OpenFolderButton from "@/components/common/OpenFolderButton";
import { click, flush, render } from "@/tests/harness";

const openPath = vi.hoisted(() => vi.fn<(path: string) => Promise<void>>(() => Promise.resolve()));
const dirs = vi.hoisted(() => ({
  getDatabasesDir: vi.fn<() => Promise<string>>(() => Promise.resolve("/data/databases")),
  getEnginesDir: vi.fn<() => Promise<string>>(() => Promise.resolve("/data/engines")),
  getPuzzlesDir: vi.fn<() => Promise<string>>(() => Promise.resolve("/data/puzzles")),
}));

vi.mock("@tauri-apps/plugin-opener", () => ({ openPath }));
vi.mock("@/utils/directories", () => dirs);
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

function mount(base?: "Database" | "Document" | "Engines" | "Puzzles", folder = "/given/path") {
  const { container } = render(
    <MantineProvider>
      <OpenFolderButton base={base} folder={folder} />
    </MantineProvider>,
  );
  return container.querySelector("button") as HTMLButtonElement;
}

test("opens the given folder when no app directory is chosen", async () => {
  click(mount(undefined, "/given/path"));
  await flush();

  expect(openPath).toHaveBeenCalledWith("/given/path");
});

test.each([
  ["Database", "/data/databases"],
  ["Engines", "/data/engines"],
  ["Puzzles", "/data/puzzles"],
] as const)("opens the %s directory", async (base, expected) => {
  click(mount(base));
  await flush();

  expect(openPath).toHaveBeenLastCalledWith(expected);
});

test("keeps the given folder for document-based buttons", async () => {
  click(mount("Document", "/docs/game.pgn"));
  await flush();

  expect(openPath).toHaveBeenLastCalledWith("/docs/game.pgn");
});

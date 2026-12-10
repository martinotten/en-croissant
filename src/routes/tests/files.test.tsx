import { expect, test, vi } from "vitest";
import type { Dirs } from "@/App";
import { Route } from "../files";
import FilesPage from "@/components/files/FilesPage";

// The page's own graph is irrelevant to the route's wiring; the sentinel
// stands in (same pattern as RootLayout.test.tsx).
vi.mock("@/components/files/FilesPage", () => ({ default: () => null }));

test("the files route mounts FilesPage and loads the directories", async () => {
  const dirs: Dirs = {
    documentDir: "doc",
    databasesDir: "db",
    enginesDir: "eng",
    puzzlesDir: "puz",
  };
  const loadDirs = vi.fn<() => Promise<Dirs>>(() => Promise.resolve(dirs));
  expect(Route.options.component).toBe(FilesPage);
  // The router types every option as an optional union (lazy variants); the
  // route file passes a plain loader, so pin the shape it passes.
  const loader = Route.options.loader as (args: {
    context: { loadDirs: () => Promise<Dirs> };
  }) => Promise<Dirs>;
  await expect(loader({ context: { loadDirs } })).resolves.toBe(dirs);
  expect(loadDirs).toHaveBeenCalledTimes(1);
});

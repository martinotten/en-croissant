import { expect, test, vi } from "vitest";
import type { Dirs } from "@/App";
import { Route } from "../index";
import BoardsPage from "@/components/tabs/BoardsPage";

// The page's own graph is irrelevant to the route's wiring; the sentinel
// stands in (same pattern as RootLayout.test.tsx).
vi.mock("@/components/tabs/BoardsPage", () => ({ default: () => null }));

test("the index route mounts BoardsPage and loads the directories", async () => {
  const dirs: Dirs = {
    documentDir: "doc",
    databasesDir: "db",
    enginesDir: "eng",
    puzzlesDir: "puz",
  };
  const loadDirs = vi.fn<() => Promise<Dirs>>(() => Promise.resolve(dirs));
  expect(Route.options.component).toBe(BoardsPage);
  // The router types every option as an optional union (lazy variants); the
  // route file passes a plain loader, so pin the shape it passes.
  const loader = Route.options.loader as (args: {
    context: { loadDirs: () => Promise<Dirs> };
  }) => Promise<Dirs>;
  await expect(loader({ context: { loadDirs } })).resolves.toBe(dirs);
  expect(loadDirs).toHaveBeenCalledTimes(1);
});

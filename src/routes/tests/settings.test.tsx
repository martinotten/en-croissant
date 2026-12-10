import { expect, test, vi } from "vitest";
import type { Dirs } from "@/App";
import { Route } from "../settings";
import SettingsPage from "@/components/settings/SettingsPage";

// The page's own graph is irrelevant to the route's wiring; the sentinel
// stands in (same pattern as RootLayout.test.tsx). getVersion is IPC.
vi.mock("@/components/settings/SettingsPage", () => ({ default: () => null }));
vi.mock("@tauri-apps/api/app", () => ({ getVersion: () => Promise.resolve("9.9.9") }));

test("the settings route mounts SettingsPage and loads dirs and version", async () => {
  const dirs: Dirs = {
    documentDir: "doc",
    databasesDir: "db",
    enginesDir: "eng",
    puzzlesDir: "puz",
  };
  const loadDirs = vi.fn<() => Promise<Dirs>>(() => Promise.resolve(dirs));
  expect(Route.options.component).toBe(SettingsPage);
  // The router types every option as an optional union (lazy variants); the
  // route file passes a plain loader, so pin the shape it passes.
  const loader = Route.options.loader as (args: {
    context: { loadDirs: () => Promise<Dirs> };
  }) => Promise<{
    dirs: Dirs;
    version: string;
  }>;
  await expect(loader({ context: { loadDirs } })).resolves.toEqual({ dirs, version: "9.9.9" });
});

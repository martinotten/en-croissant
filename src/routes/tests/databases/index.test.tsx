import { expect, test, vi } from "vitest";
import { Route } from "../../databases/index";
import DatabasesPage from "@/components/databases/DatabasesPage";

const storeState = vi.hoisted(() => ({ database: null as { title: string } | null }));

// The page's own graph is irrelevant to the route's wiring; the sentinel
// stands in (same pattern as RootLayout.test.tsx). The store stands in for
// the persisted view store: beforeLoad only reads .database from it.
vi.mock("@/components/databases/DatabasesPage", () => ({ default: () => null }));
vi.mock("@/state/store/database", () => ({
  activeDatabaseViewStore: { getState: () => ({ database: storeState.database }) },
}));

test("the databases index redirects to the active database", async () => {
  expect(Route.options.component).toBe(DatabasesPage);
  storeState.database = { title: "My Book" };
  // The router types every option as an optional union (lazy variants); the
  // route file passes a plain beforeLoad, so pin the shape it passes.
  const beforeLoad = Route.options.beforeLoad as () => Promise<Response | null>;
  // redirect() rejects with a Response carrying the route options.
  await expect(beforeLoad()).rejects.toMatchObject({
    options: {
      to: "/databases/$databaseId",
      params: { databaseId: "My Book" },
      statusCode: 307,
    },
  });
});

test("the databases index stays put without an active database", async () => {
  storeState.database = null;
  const beforeLoad = Route.options.beforeLoad as () => Promise<Response | null>;
  await expect(beforeLoad()).resolves.toBeNull();
});

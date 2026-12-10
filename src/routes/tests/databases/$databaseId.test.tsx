import { expect, test, vi } from "vitest";
import { Route } from "../../databases/$databaseId";
import DatabaseView from "@/components/databases/DatabaseView";

// The page's own graph is irrelevant to the route's wiring; the sentinel
// stands in (same pattern as RootLayout.test.tsx).
vi.mock("@/components/databases/DatabaseView", () => ({ default: () => null }));

test("the database view route mounts DatabaseView", () => {
  expect(Route.options.component).toBe(DatabaseView);
});

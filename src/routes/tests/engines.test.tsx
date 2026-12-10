import { expect, test, vi } from "vitest";
import { Route } from "../engines";
import EnginesPage from "@/components/engines/EnginesPage";

// The page's own graph is irrelevant to the route's wiring; the sentinel
// stands in (same pattern as RootLayout.test.tsx).
vi.mock("@/components/engines/EnginesPage", () => ({ default: () => null }));

test("the engines route mounts EnginesPage and validates its search", () => {
  expect(Route.options.component).toBe(EnginesPage);
  // The router types validateSearch as a union of validator shapes; the
  // route file passes the zod schema itself.
  const validateSearch = Route.options.validateSearch as { parse: (value: unknown) => unknown };
  expect(validateSearch.parse({})).toEqual({});
  expect(validateSearch.parse({ selected: 3 })).toEqual({ selected: 3 });
});

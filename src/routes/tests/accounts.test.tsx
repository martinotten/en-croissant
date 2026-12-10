import { expect, test, vi } from "vitest";
import { Route } from "../accounts";
import AccountsPage from "@/components/home/AccountsPage";

// The page's own graph is irrelevant to the route's wiring; the sentinel
// stands in (same pattern as RootLayout.test.tsx) and the assertion below
// still fails if the route points at anything but this module's default.
vi.mock("@/components/home/AccountsPage", () => ({ default: () => null }));

test("the accounts route mounts AccountsPage", () => {
  expect(Route.options.component).toBe(AccountsPage);
});

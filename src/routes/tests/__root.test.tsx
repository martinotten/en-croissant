import { expect, test, vi } from "vitest";
import { Route } from "../__root";
import RootLayout from "@/components/root/RootLayout";

// TopBar reaches for the Tauri window at import time, and keybinds.ts calls
// plugin-os' platform() at module scope; both stand in as sentinels here
// (same as in RootLayout.test.tsx), the rest of the layout graph stays real.
vi.mock("@/components/TopBar", async () => {
  const { createElement } = await import("react");
  return { default: () => createElement("div") };
});
vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "macos" }));

// App.test.tsx mocks the generated route tree and the whole router, so no
// other unit test exercises the root route. This asserts the one thing the
// file owns: RootLayout as the component every page renders inside, and the
// root route identity the generated tree parents every other route to.
test("the root route mounts RootLayout as the app shell", () => {
  expect(Route.isRoot).toBe(true);
  expect(Route.options.component).toBe(RootLayout);
});

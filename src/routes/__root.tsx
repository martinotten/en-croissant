import { createRootRouteWithContext } from "@tanstack/react-router";
import type { Dirs } from "@/App";
import RootLayout from "@/components/root/RootLayout";

export const Route = createRootRouteWithContext<{
  loadDirs: () => Promise<Dirs>;
}>()({
  component: RootLayout,
});

import type { MantineColor } from "@mantine/core";
import { atom } from "jotai";
import { atomWithStorage } from "jotai/utils";

export const primaryColorAtom = atomWithStorage<MantineColor>("mantine-primary-color", "blue");
export const nativeBarAtom = atomWithStorage<boolean>("native-bar", false);
export const isCompactLayoutAtom = atom<boolean>(false);
export const showSidebarAtom = atomWithStorage<boolean>("show-sidebar", true);
export const showTabBarAtom = atomWithStorage<boolean>("show-tabbar", true);
export const telemetryEnabledAtom = atomWithStorage<boolean>("telemetry-enabled", true, undefined, {
    getOnInit: true,
});
export const autoSaveAtom = atomWithStorage<boolean>("auto-save", true);
export const defaultPanelTabAtom = atomWithStorage<"analysis" | "database" | "annotate" | "info">(
    "default-panel-tab",
    "info",
    undefined,
    { getOnInit: true },
);

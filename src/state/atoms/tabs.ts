import { atom } from "jotai";
import { atomWithStorage, createJSONStorage } from "jotai/utils";
import { z } from "zod";
import { genID, type Tab, tabSchema } from "@/utils/tabs";
import { createZodStorage } from "../utils";

const firstTab: Tab = {
    name: "Tab.NewTab",
    value: genID(),
    type: "new",
    gameOrigin: {
        kind: "none",
    },
};

export const tabsAtom = atomWithStorage<Tab[]>(
    "tabs",
    [firstTab],
    createZodStorage(z.array(tabSchema), sessionStorage),
);

export const activeTabAtom = atomWithStorage<string | null>(
    "activeTab",
    firstTab.value,
    createJSONStorage(() => sessionStorage),
);

export const currentTabAtom = atom(
    (get) => {
        const tabs = get(tabsAtom);
        const activeTab = get(activeTabAtom);
        return tabs.find((tab) => tab.value === activeTab);
    },
    (get, set, newValue: Tab | ((currentTab: Tab) => Tab)) => {
        // A dangling selection makes the write a no-op on both paths (S-2): the
        // value path keeps the pinned lost-write behaviour, and the updater is
        // never called with `undefined` (no `{...prev, name}` → `{name}` collapse).
        const currentTab = get(currentTabAtom);
        if (!currentTab) return;
        const nextValue = typeof newValue === "function" ? newValue(currentTab) : newValue;
        const newTabs = get(tabsAtom).map((tab) => {
            if (tab.value === currentTab.value) {
                return nextValue;
            }
            return tab;
        });
        set(tabsAtom, newTabs);
    },
);

// S-1: a dangling `activeTabAtom` (id not in `tabsAtom` — e.g. a corrupted
// "tabs" whose zod reset minted fresh ids while "activeTab" kept last
// session's id) re-pairs to the first tab's id, `null` when there are no tabs.
export function repairedActiveTabId(tabs: Tab[], activeTabId: string | null): string | null {
    if (tabs.length === 0) return null;
    return tabs.some((tab) => tab.value === activeTabId) ? activeTabId : tabs[0].value;
}

// S-1: the tab-cycle target — a dangling (or null) active id cycles to the
// first/last tab instead of indexing `tabs[-2]`.
export function cycledTabValue(
    tabs: Tab[],
    activeTabId: string | null,
    reverse: boolean,
): string | undefined {
    if (tabs.length === 0) return undefined;
    const index = tabs.findIndex((tab) => tab.value === activeTabId);
    if (index === -1) return tabs[reverse ? tabs.length - 1 : 0].value;
    if (reverse && index === 0) return tabs[tabs.length - 1].value;
    if (!reverse && index === tabs.length - 1) return tabs[0].value;
    return tabs[reverse ? index - 1 : index + 1].value;
}

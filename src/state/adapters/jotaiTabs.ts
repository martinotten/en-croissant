import type { createStore } from "jotai/vanilla";
import { seedTreeSession } from "@/adapters/session/treeSessionStorage";
import { addRecentFileAtom } from "@/adapters/session/recentFiles";
import { tabFamily } from "@/state/atoms/boardView";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import type { TabPublicationPort } from "@/application/tabs/ports";
import { placeTab } from "@/application/tabs/placeTab";
import type { Tab } from "@/application/tabs/types";
import type { TreeState } from "@/domain/tree/node";
import type { RecentFileInput, RecentFilesPort } from "@/application/recent-files/RecentFilesPort";

type Store = ReturnType<typeof createStore>;
type Setters = {
    setTabs(update: (previous: Tab[]) => Tab[]): void;
    setActiveTab(tabId: string): void;
};

export function createJotaiTabsAdapter(
    store: Store,
    setters?: Setters,
): TabPublicationPort & { recentFiles: RecentFilesPort } {
    return {
        recentFiles: {
            add(file: RecentFileInput) {
                store.set(addRecentFileAtom, file);
            },
        },
        publish(tab, tree) {
            // U-50: seed before place — TreeStateProvider hydrates the store
            // from storage at creation, so a seed landing after the publish
            // would mount an empty tree for the new tab.
            seedTreeSession(tab.value, tree);
            if (setters) setters.setTabs((previous) => placeTab(previous, tab));
            else store.set(tabsAtom, (previous) => placeTab(previous, tab));
        },
        activate(tabId) {
            if (setters) setters.setActiveTab(tabId);
            else store.set(activeTabAtom, tabId);
        },
        selectPractice(tabId) {
            store.set(tabFamily(tabId), "practice");
        },
    };
}

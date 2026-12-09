import type { TabSessionStore } from "@/application/tabs/ports";
import { treeSessionStorage, seedTreeSession } from "./treeSessionStorage";

export const tabSessionStore: TabSessionStore = {
    seed: seedTreeSession,
    load(tabId) {
        // The app's direct reader ignores the stored version (S-31): only
        // zustand's persist hydration compares TREE_SESSION_VERSION.
        return treeSessionStorage.getItem(tabId)?.state;
    },
};

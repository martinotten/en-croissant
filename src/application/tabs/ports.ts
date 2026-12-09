import type { TreeState } from "@/domain/tree/node";
import type { Tab } from "./types";

export interface TabSessionStore {
    seed(tabId: string, tree: TreeState): void;
    load(tabId: string): TreeState | undefined;
}

export interface TabPublicationPort {
    publish(tab: Tab, tree: TreeState): void;
    activate(tabId: string): void;
    selectPractice(tabId: string): void;
}

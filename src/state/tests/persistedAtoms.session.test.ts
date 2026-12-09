import { createStore } from "jotai";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
    IDLE_CONVERSION_STATE,
    databaseConversionStateAtom,
    recoverConversionState,
} from "@/state/atoms/databases";
import { expandedDirectoriesAtom } from "@/state/atoms/directories";
import { activeTabAtom, currentTabAtom, repairedActiveTabId, tabsAtom } from "@/state/atoms/tabs";

// the zod-storage catch path calls warn() without awaiting it; the Tauri runtime is absent in jsdom
vi.mock("@tauri-apps/plugin-log", () => ({ warn: vi.fn<(message: string) => void>() }));

const validTab = {
    name: "X",
    value: "x1",
    type: "analysis",
    gameOrigin: { kind: "none" },
} as const;

const defaultConversionState = {
    inProgress: false,
    totalGames: 0,
    elapsedSeconds: 0,
    targetDatabasePath: null,
    targetDatabaseTitle: null,
    sourceFileName: null,
};

beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
});

describe("tabsAtom", () => {
    it("defaults to a one-element array whose tab has name Tab.NewTab, type new and a string value", () => {
        const store = createStore();
        const tabs = store.get(tabsAtom);
        expect(tabs).toHaveLength(1);
        expect(tabs[0].name).toBe("Tab.NewTab");
        expect(tabs[0].type).toBe("new");
        expect(tabs[0].gameOrigin).toEqual({ kind: "none" });
        expect(typeof tabs[0].value).toBe("string");
    });

    it("plain store.get does not read sessionStorage (no getOnInit), mounted store does", () => {
        sessionStorage.setItem("tabs", JSON.stringify([validTab]));
        const store = createStore();
        // characterizes current behaviour: plain get returns the default without reading storage
        expect(store.get(tabsAtom)[0].value).not.toBe("x1");
        store.sub(tabsAtom, () => {});
        expect(store.get(tabsAtom)).toEqual([validTab]);
    });

    it("returns the default when stored content is invalid", () => {
        sessionStorage.setItem("tabs", `[{"foo":1}]`);
        const store = createStore();
        store.sub(tabsAtom, () => {});
        const tabs = store.get(tabsAtom);
        expect(tabs).toHaveLength(1);
        expect(tabs[0].name).toBe("Tab.NewTab");
        expect(tabs[0].type).toBe("new");
        expect(tabs[0].gameOrigin).toEqual({ kind: "none" });
        expect(typeof tabs[0].value).toBe("string");
        // characterizes current behaviour: invalid content is overwritten with the default
        expect(JSON.parse(sessionStorage.getItem("tabs")!)).toEqual(tabs);
    });

    it("returns a value previously written to sessionStorage", () => {
        sessionStorage.setItem("tabs", JSON.stringify([validTab]));
        const store = createStore();
        store.sub(tabsAtom, () => {});
        expect(store.get(tabsAtom)).toEqual([validTab]);
    });

    it("writes JSON to sessionStorage on set and leaves localStorage empty", () => {
        const store = createStore();
        store.set(tabsAtom, [validTab]);
        expect(sessionStorage.getItem("tabs")).toBe(JSON.stringify([validTab]));
        expect(localStorage.getItem("tabs")).toBeNull();
    });
});

describe("activeTabAtom", () => {
    it("defaults to the value of the default tab in tabsAtom", () => {
        const store = createStore();
        expect(store.get(activeTabAtom)).toBe(store.get(tabsAtom)[0].value);
    });

    it("re-pairs a dangling active id when a corrupted tabs reset mints fresh ids", () => {
        sessionStorage.setItem("tabs", `[{"foo":1}]`);
        sessionStorage.setItem("activeTab", JSON.stringify("stale-id"));
        const store = createStore();
        const unsubscribeTabs = store.sub(tabsAtom, () => {});
        const unsubscribeActiveTab = store.sub(activeTabAtom, () => {});
        try {
            // the reset is pinned in the tabsAtom describe above; the re-pairing
            // (S-1, applied by the BoardsPage boot effect) is what closes the gap.
            const tabs = store.get(tabsAtom);
            expect(store.get(activeTabAtom)).toBe("stale-id");
            store.set(activeTabAtom, repairedActiveTabId(tabs, store.get(activeTabAtom)));
            expect(store.get(activeTabAtom)).toBe(tabs[0].value);
            expect(store.get(currentTabAtom)).toEqual(tabs[0]);
        } finally {
            unsubscribeTabs();
            unsubscribeActiveTab();
        }
    });

    it("writes JSON to sessionStorage on set and leaves localStorage empty", () => {
        const store = createStore();
        store.set(activeTabAtom, "x1");
        expect(sessionStorage.getItem("activeTab")).toBe(JSON.stringify("x1"));
        expect(localStorage.getItem("activeTab")).toBeNull();
    });
});

describe("expandedDirectoriesAtom", () => {
    it("defaults to an empty array", () => {
        const store = createStore();
        expect(store.get(expandedDirectoriesAtom)).toEqual([]);
    });

    it("writes JSON to sessionStorage on set and leaves localStorage empty", () => {
        const store = createStore();
        store.set(expandedDirectoriesAtom, ["a", "b"]);
        expect(sessionStorage.getItem("expanded-directories")).toBe(JSON.stringify(["a", "b"]));
        expect(localStorage.getItem("expanded-directories")).toBeNull();
    });
});

describe("databaseConversionStateAtom", () => {
    it("defaults to the empty conversion state", () => {
        const store = createStore();
        expect(store.get(databaseConversionStateAtom)).toEqual(defaultConversionState);
    });

    it("writes JSON to sessionStorage on set and leaves localStorage empty", () => {
        const store = createStore();
        const value = { ...defaultConversionState, inProgress: true, totalGames: 42 };
        store.set(databaseConversionStateAtom, value);
        expect(sessionStorage.getItem("database-conversion-state")).toBe(JSON.stringify(value));
        expect(localStorage.getItem("database-conversion-state")).toBeNull();
    });
});

describe("recoverConversionState", () => {
    it("resets the whole orphaned job to idle", () => {
        expect(
            recoverConversionState({
                ...IDLE_CONVERSION_STATE,
                inProgress: true,
                totalGames: 1200,
                elapsedSeconds: 5.75,
                sourceFileName: "games.pgn",
            }),
        ).toEqual(IDLE_CONVERSION_STATE);
    });

    it("leaves an idle state untouched", () => {
        const idle = { ...IDLE_CONVERSION_STATE, totalGames: 3 };
        expect(recoverConversionState(idle)).toEqual(idle);
    });
});

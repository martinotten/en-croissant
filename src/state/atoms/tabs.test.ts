import { createStore } from "jotai";
import { beforeEach, expect, it, vi } from "vitest";
import { genID, type Tab } from "@/utils/tabs";
import {
    activeTabAtom,
    currentTabAtom,
    cycledTabValue,
    repairedActiveTabId,
    tabsAtom,
} from "./tabs";

const tab = (name: string): Tab => ({
    name,
    value: genID(),
    type: "new",
    gameOrigin: { kind: "none" },
});

let store = createStore();

beforeEach(() => {
    sessionStorage.clear();
    store = createStore();
});

it("starts with a single new tab that is active", () => {
    const tabs = store.get(tabsAtom);

    expect(tabs).toHaveLength(1);
    expect(tabs[0]).toMatchObject({ name: "Tab.NewTab", type: "new" });
    expect(store.get(activeTabAtom)).toBe(tabs[0].value);
    expect(store.get(currentTabAtom)).toEqual(tabs[0]);
});

it("returns undefined without an active tab", () => {
    store.set(activeTabAtom, "missing");

    expect(store.get(currentTabAtom)).toBeUndefined();
});

it("replaces the active tab", () => {
    const current = store.get(currentTabAtom);
    if (!current) throw new Error("expected an active tab");
    const replacement = { ...current, name: "Tab.Analysis" };

    store.set(currentTabAtom, replacement);

    expect(store.get(tabsAtom).map((t) => t.name)).toEqual(["Tab.Analysis"]);
    expect(store.get(currentTabAtom)).toEqual(replacement);
});

it("loses the current tab when the active id matches no tab", () => {
    store.set(currentTabAtom, tab("Tab.Analysis"));

    expect(store.get(tabsAtom)).toHaveLength(1);
    expect(store.get(currentTabAtom)).toBeUndefined();
});

it("updates the active tab with a function", () => {
    const current = store.get(currentTabAtom);
    if (!current) throw new Error("expected an active tab");

    store.set(currentTabAtom, (previous) => ({ ...previous, name: "Tab.Renamed" }));

    expect(store.get(currentTabAtom)).toMatchObject({
        name: "Tab.Renamed",
        value: current.value,
    });
});

it("never calls the updater with undefined when the active id dangles", () => {
    store.set(activeTabAtom, "missing");
    const updater = vi.fn<(currentTab: Tab) => Tab>((currentTab) => ({
        ...currentTab,
        name: "Tab.Renamed",
    }));

    store.set(currentTabAtom, updater);

    expect(updater).not.toHaveBeenCalled();
    expect(store.get(tabsAtom)).toHaveLength(1);
});

it("re-pairs a dangling active id to the first tab and nulls an empty tab list", () => {
    const tabs = [tab("A"), tab("B")];

    expect(repairedActiveTabId(tabs, tabs[1].value)).toBe(tabs[1].value);
    expect(repairedActiveTabId(tabs, "missing")).toBe(tabs[0].value);
    expect(repairedActiveTabId(tabs, null)).toBe(tabs[0].value);
    expect(repairedActiveTabId([], "missing")).toBeNull();
    expect(repairedActiveTabId([], null)).toBeNull();
});

it("cycles to the first or last tab when the active id dangles", () => {
    const tabs = [tab("A"), tab("B"), tab("C")];

    expect(cycledTabValue(tabs, "missing", false)).toBe(tabs[0].value);
    expect(cycledTabValue(tabs, "missing", true)).toBe(tabs[2].value);
    expect(cycledTabValue(tabs, null, false)).toBe(tabs[0].value);
    expect(cycledTabValue([], "missing", false)).toBeUndefined();
});

it("cycles through the tabs and wraps at both ends", () => {
    const tabs = [tab("A"), tab("B"), tab("C")];

    expect(cycledTabValue(tabs, tabs[0].value, false)).toBe(tabs[1].value);
    expect(cycledTabValue(tabs, tabs[1].value, false)).toBe(tabs[2].value);
    expect(cycledTabValue(tabs, tabs[2].value, false)).toBe(tabs[0].value);
    expect(cycledTabValue(tabs, tabs[2].value, true)).toBe(tabs[1].value);
    expect(cycledTabValue(tabs, tabs[1].value, true)).toBe(tabs[0].value);
    expect(cycledTabValue(tabs, tabs[0].value, true)).toBe(tabs[2].value);
});

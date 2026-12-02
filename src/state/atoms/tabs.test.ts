import { createStore } from "jotai";
import { beforeEach, expect, it } from "vitest";
import { genID, type Tab } from "@/utils/tabs";
import { activeTabAtom, currentTabAtom, tabsAtom } from "./tabs";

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

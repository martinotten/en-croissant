import { createStore } from "jotai";
import type { PrimitiveAtom } from "jotai";
import { beforeEach, describe, expect, it } from "vitest";
import {
    currentAnalysisTabAtom,
    currentBoardEditingAtom,
    currentEvalBarDisplayAtom,
    currentEvalOpenAtom,
    currentExpandedEnginesAtom,
    currentReportModalOpenAtom,
    currentTabSelectedAtom,
    currentThreatAtom,
    scoreTypeFamily,
} from "@/state/atoms/boardView";
import {
    currentDbTabAtom,
    currentDbTypeAtom,
    currentLocalOptionsAtom,
} from "@/state/atoms/databasePanel";
import { currentGameIdAtom, currentGameStateAtom, currentPlayersAtom } from "@/state/atoms/game";
import {
    currentInvisibleAtom,
    currentPgnOptionsAtom,
    currentShowCommentsAtom,
    currentShowVariationsAtom,
} from "@/state/atoms/notationView";
import {
    currentPracticeTabAtom,
    practiceCardStartTimeAtom,
    practiceSessionStatsAtom,
    practiceStateAtom,
} from "@/state/atoms/practice";
import { currentPuzzleAtom, currentPuzzleTimerAtom } from "@/state/atoms/puzzles";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";

const tab = (value: string) => ({
    name: value,
    value,
    type: "analysis" as const,
    gameOrigin: { kind: "none" as const },
});

function setupStore() {
    const store = createStore();
    store.set(tabsAtom, [tab("a"), tab("b")]);
    store.set(activeTabAtom, "a");
    return store;
}

beforeEach(() => {
    sessionStorage.clear();
    // defaultPanelTabAtom (backing currentTabSelectedAtom) reads localStorage synchronously
    localStorage.clear();
});

type Row = {
    name: string;
    atom: PrimitiveAtom<any>;
    defaultValue: unknown;
    sample: unknown;
};

const rows: Row[] = [
    {
        name: "currentBoardEditingAtom",
        atom: currentBoardEditingAtom,
        defaultValue: false,
        sample: true,
    },
    { name: "currentThreatAtom", atom: currentThreatAtom, defaultValue: false, sample: true },
    { name: "currentEvalOpenAtom", atom: currentEvalOpenAtom, defaultValue: true, sample: false },
    {
        name: "currentEvalBarDisplayAtom",
        atom: currentEvalBarDisplayAtom,
        defaultValue: "cp",
        sample: "wdl",
    },
    { name: "currentInvisibleAtom", atom: currentInvisibleAtom, defaultValue: false, sample: true },
    {
        name: "currentShowCommentsAtom",
        atom: currentShowCommentsAtom,
        defaultValue: true,
        sample: false,
    },
    {
        name: "currentShowVariationsAtom",
        atom: currentShowVariationsAtom,
        defaultValue: true,
        sample: false,
    },
    {
        name: "currentReportModalOpenAtom",
        atom: currentReportModalOpenAtom,
        defaultValue: false,
        sample: true,
    },
    {
        name: "currentLocalOptionsAtom",
        atom: currentLocalOptionsAtom,
        defaultValue: {},
        sample: { player1: "alice" },
    },
    { name: "currentDbTabAtom", atom: currentDbTabAtom, defaultValue: "stats", sample: "games" },
    {
        name: "currentAnalysisTabAtom",
        atom: currentAnalysisTabAtom,
        defaultValue: "engines",
        sample: "report",
    },
    {
        name: "currentPracticeTabAtom",
        atom: currentPracticeTabAtom,
        defaultValue: "train",
        sample: "edit",
    },
    {
        name: "currentExpandedEnginesAtom",
        atom: currentExpandedEnginesAtom,
        defaultValue: undefined,
        sample: ["e1"],
    },
    { name: "currentPuzzleAtom", atom: currentPuzzleAtom, defaultValue: 0, sample: 3 },
    {
        name: "currentPuzzleTimerAtom",
        atom: currentPuzzleTimerAtom,
        defaultValue: null,
        sample: 1000,
    },
    {
        name: "currentGameStateAtom",
        atom: currentGameStateAtom,
        defaultValue: "settingUp",
        sample: "playing",
    },
    { name: "currentGameIdAtom", atom: currentGameIdAtom, defaultValue: null, sample: "g1" },
    {
        name: "practiceCardStartTimeAtom",
        atom: practiceCardStartTimeAtom,
        defaultValue: 0,
        sample: 42,
    },
];

const defaultOnlyRows: { name: string; atom: PrimitiveAtom<any>; defaultValue: unknown }[] = [
    { name: "currentDbTypeAtom", atom: currentDbTypeAtom, defaultValue: "local" },
    {
        name: "currentPlayersAtom",
        atom: currentPlayersAtom,
        defaultValue: { white: {}, black: {} },
    },
    {
        name: "currentPgnOptionsAtom",
        atom: currentPgnOptionsAtom,
        defaultValue: { comments: true, glyphs: true, variations: true, extraMarkups: true },
    },
    { name: "practiceStateAtom", atom: practiceStateAtom, defaultValue: { phase: "idle" } },
    {
        name: "practiceSessionStatsAtom",
        atom: practiceSessionStatsAtom,
        defaultValue: {
            mode: "anki",
            remainingPositions: [],
            correct: 0,
            incorrect: 0,
            streak: 0,
            bestStreak: 0,
        },
    },
];

describe("current-tab atoms (tabValue)", () => {
    it.each(rows)("$name", ({ atom, defaultValue, sample }) => {
        const store = setupStore();

        // (1) the default in tab "a"
        expect(store.get(atom)).toEqual(defaultValue);

        // (2) set the sample in tab "a", switch to "b": "b" still has the default
        store.set(atom, sample);
        store.set(activeTabAtom, "b");
        expect(store.get(atom)).toEqual(defaultValue);

        // (3) switch back to "a": the sample persists
        store.set(activeTabAtom, "a");
        expect(store.get(atom)).toEqual(sample);

        // (4) the updater form works
        store.set(atom, (prev: unknown) => prev);
        expect(store.get(atom)).toEqual(sample);
    });

    it.each(defaultOnlyRows)('$name defaults in tab "a"', ({ atom, defaultValue }) => {
        const store = setupStore();
        expect(store.get(atom)).toEqual(defaultValue);
    });

    it.each(rows)('$name throws "No tab selected" when there is no current tab', ({ atom }) => {
        const store = setupStore();
        store.set(activeTabAtom, null);
        expect(() => store.get(atom)).toThrow("No tab selected");
        expect(() => store.set(atom, true)).toThrow("No tab selected");
    });
});

describe("currentTabSelectedAtom (tabFamily)", () => {
    it("defaults to the global default panel tab", () => {
        const store = setupStore();
        // characterizes current behaviour: the per-tab atom falls back to the
        // global defaultPanelTabAtom ("info") instead of its own default
        expect(store.get(currentTabSelectedAtom)).toBe("info");
    });

    it('writes to the per-tab family atom; tab "b" keeps the global default', () => {
        const store = setupStore();
        store.set(currentTabSelectedAtom, "database");
        expect(store.get(currentTabSelectedAtom)).toBe("database");
        store.set(activeTabAtom, "b");
        expect(store.get(currentTabSelectedAtom)).toBe("info");
    });
});

describe("scoreTypeFamily", () => {
    it('defaults to "cp" and is keyed by engine, not by tab', () => {
        const store = setupStore();
        expect(store.get(scoreTypeFamily("engine1"))).toBe("cp");

        store.set(scoreTypeFamily("engine1"), "wdl");
        store.set(activeTabAtom, "b");
        expect(store.get(scoreTypeFamily("engine1"))).toBe("wdl");

        // a different engine is unaffected
        expect(store.get(scoreTypeFamily("engine2"))).toBe("cp");
    });

    it("returns the same atom instance for the same engine", () => {
        expect(scoreTypeFamily("engine1")).toBe(scoreTypeFamily("engine1"));
    });
});

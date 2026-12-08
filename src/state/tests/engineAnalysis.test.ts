import { parseUci } from "chessops";
import { INITIAL_FEN, makeFen } from "chessops/fen";
import { createStore } from "jotai";
import { describe, expect, it, vi } from "vitest";
import type { BestMoves, GoMode } from "@/bindings";
import type { Tab } from "@/utils/tabs";
import { getWinChance, normalizeScore } from "@/domain/score/evaluation";
import { positionFromFen } from "@/domain/chess/position";
import { swapMove } from "@/utils/chessops";
import type { Engine, EngineSettings } from "@/utils/engines";
import {
    allEnabledAtom,
    bestMovesFamily,
    enableAllAtom,
    engineMovesFamily,
    engineProgressFamily,
    firstEngineWithLinesFamily,
    tabEngineSettingsFamily,
} from "@/state/atoms/engineAnalysis";
import { enginesAtom } from "@/state/atoms/engines";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";

vi.mock("@tauri-apps/plugin-fs", () => ({
    readTextFile: vi.fn<() => Promise<string>>(async () => {
        throw new Error("no file");
    }),
    writeTextFile: vi.fn<() => Promise<void>>(async () => undefined),
    exists: vi.fn<() => Promise<boolean>>(async () => true),
    readDir: vi.fn<() => Promise<never[]>>(async () => []),
    mkdir: vi.fn<() => Promise<void>>(async () => undefined),
}));
vi.mock("@/utils/directories", () => ({
    getEnginesDir: vi.fn<() => Promise<string>>(async () => "/engines"),
}));
// the async storage path calls these Tauri APIs, which are absent in jsdom
vi.mock("@tauri-apps/api/path", async (importOriginal) => {
    const actual = await importOriginal<typeof import("@tauri-apps/api/path")>();
    return {
        ...actual,
        resolve: vi.fn<(...p: string[]) => Promise<string>>(async (...p: string[]) =>
            p.join("/").replace(/\/+/g, "/"),
        ),
        dirname: vi.fn<(p: string) => Promise<string>>(async (p: string) =>
            p.slice(0, p.lastIndexOf("/")),
        ),
    };
});
vi.mock("@tauri-apps/plugin-log", () => ({ warn: vi.fn<() => void>() }));

const tab: Tab = {
    name: "Tab 1",
    value: "t1",
    type: "new",
    gameOrigin: { kind: "none" },
};

const engines = [
    { type: "local", id: "e1", name: "Engine 1", version: "1", path: "/x", loaded: true },
    { type: "local", id: "e2", name: "Engine 2", version: "1", path: "/x", loaded: true },
    { type: "local", id: "e3", name: "Engine 3", version: "1", path: "/x", loaded: false },
] as Engine[];

function bestMoves(cp: number, uciMoves: string[]): BestMoves {
    return { score: { value: { type: "cp", value: cp } }, uciMoves } as unknown as BestMoves;
}

// same logic as the atoms: play gameMoves from fen and compute the final fen
function finalFenFor(fen: string, gameMoves: string[]): string {
    const [pos] = positionFromFen(fen);
    if (!pos) return INITIAL_FEN;
    for (const move of gameMoves) {
        pos.play(parseUci(move)!);
    }
    return makeFen(pos.toSetup());
}

function swapMoveKey(fen: string, gameMoves: string[]): string {
    return `${swapMove(finalFenFor(fen, gameMoves))}:`;
}

function turnAfter(fen: string, gameMoves: string[]): "white" | "black" {
    const [pos] = positionFromFen(fen);
    if (!pos) return "white";
    for (const move of gameMoves) {
        pos.play(parseUci(move)!);
    }
    return pos.turn;
}

async function setup(options?: { activeTab?: string | null }) {
    const store = createStore();
    store.sub(enginesAtom, () => {});
    // wait for the async file load to settle (it returns [] here) before setting engines
    await vi.waitFor(() => expect(store.get(enginesAtom)).toEqual([]));
    store.set(tabsAtom, [tab]);
    store.set(activeTabAtom, options?.activeTab === undefined ? "t1" : options.activeTab);
    store.set(enginesAtom, engines);
    return store;
}

describe("bestMovesFamily", () => {
    it("returns an empty Map when no engine has moves", async () => {
        const store = await setup();
        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves: [] }));
        expect(result.size).toBe(0);
    });

    it("ignores an engine whose stored lines are empty", async () => {
        const store = await setup();
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([[swapMoveKey(INITIAL_FEN, []), []]]),
        );

        expect(store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves: [] })).size).toBe(0);
        expect(
            store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: [] })),
        ).toBeNull();
    });

    it("looks up moves by `${swapMove(finalFen)}:`", async () => {
        const store = await setup();
        const gameMoves = ["e2e4"];
        const key = swapMoveKey(INITIAL_FEN, gameMoves);
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([[key, [bestMoves(30, ["e7e5"]), bestMoves(20, ["d7d5"])]]]),
        );
        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves }));
        const turn = turnAfter(INITIAL_FEN, gameMoves);
        const entries = result.get(0);
        expect(entries).toHaveLength(2);
        expect(entries?.map((e) => e.pv)).toEqual([["e7e5"], ["d7d5"]]);
        expect(entries?.[0].winChance).toBeCloseTo(
            getWinChance(normalizeScore({ type: "cp", value: 30 }, turn)),
            10,
        );
        expect(entries?.[1].winChance).toBeCloseTo(
            getWinChance(normalizeScore({ type: "cp", value: 20 }, turn)),
            10,
        );
        // e2 has no moves, so there is no entry for it
        expect(result.get(1)).toBeUndefined();
    });

    it("falls back to `${fen}:${gameMoves.join(',')}` when the swapMove key is missing", async () => {
        const store = await setup();
        const gameMoves = ["e2e4"];
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([[`${INITIAL_FEN}:${gameMoves.join(",")}`, [bestMoves(50, ["e7e5"])]]]),
        );
        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves }));
        const entries = result.get(0);
        expect(entries).toHaveLength(1);
        expect(entries?.[0].pv).toEqual(["e7e5"]);
    });

    it("joins every game move into the fallback key", async () => {
        const store = await setup();
        const gameMoves = ["e2e4", "e7e5"];
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([[`${INITIAL_FEN}:e2e4,e7e5`, [bestMoves(50, ["d7d5"])]]]),
        );

        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves }));

        expect(result.get(0)?.[0].pv).toEqual(["d7d5"]);
    });

    it("drops lines whose winChance is >= 10 below the best", async () => {
        const store = await setup();
        const gameMoves: string[] = [];
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([
                [
                    swapMoveKey(INITIAL_FEN, gameMoves),
                    [bestMoves(50, ["e7e5"]), bestMoves(40, ["d7d5"]), bestMoves(-500, ["f7f5"])],
                ],
            ]),
        );
        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves }));
        // cp 50 vs cp 40 are within 10 winChance of the best; cp -500 is not
        // characterizes current behaviour: filtering uses strict `< 10`
        expect(result.get(0)?.map((e) => e.pv)).toEqual([["e7e5"], ["d7d5"]]);
    });

    it("drops a line that sits exactly ten win-chance points below the best", async () => {
        const store = await setup();
        const gameMoves: string[] = [];
        // getWinChance(-317.64…) - getWinChance(-500) is exactly 10
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([
                [
                    swapMoveKey(INITIAL_FEN, gameMoves),
                    [bestMoves(-317.6449759090313, ["e7e5"]), bestMoves(-500, ["d7d5"])],
                ],
            ]),
        );

        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves }));

        expect(result.get(0)?.map((e) => e.pv)).toEqual([["e7e5"]]);
    });

    it("indexes the result by loaded engines only", async () => {
        const store = await setup();
        const gameMoves = ["e2e4"];
        const key = swapMoveKey(INITIAL_FEN, gameMoves);
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e2" }),
            new Map([[key, [bestMoves(10, ["e7e5"])]]]),
        );
        // e3 is not loaded, so its moves are ignored
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e3" }),
            new Map([[key, [bestMoves(10, ["d7d5"])]]]),
        );
        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves }));
        expect(result.size).toBe(1);
        expect(result.get(0)).toBeUndefined();
        expect(result.get(1)).toHaveLength(1);
        expect(result.get(1)?.[0].pv).toEqual(["e7e5"]);
    });

    it("returns an empty Map when there is no active tab", async () => {
        const store = await setup({ activeTab: null });
        const result = store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4"] }));
        expect(result.size).toBe(0);
    });

    it("returns the same atom for equal but distinct gameMoves arrays", () => {
        const a = bestMovesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4"] });
        const b = bestMovesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4"] });
        const c = bestMovesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4", "d2d4"] });
        expect(a).toBe(b);
        expect(a).not.toBe(c);
    });
});

describe("engineMovesFamily", () => {
    it("is keyed by tab and engine", () => {
        const store = createStore();
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([["key", [bestMoves(10, ["e7e5"])]]]),
        );

        expect(store.get(engineMovesFamily({ tab: "t1", engine: "e1" })).size).toBe(1);
        expect(store.get(engineMovesFamily({ tab: "t2", engine: "e1" })).size).toBe(0);
        expect(store.get(engineMovesFamily({ tab: "t1", engine: "e2" })).size).toBe(0);
    });
});

describe("firstEngineWithLinesFamily", () => {
    it("returns the id of the first loaded engine that has lines", async () => {
        const store = await setup();
        const gameMoves = ["e2e4"];
        const key = swapMoveKey(INITIAL_FEN, gameMoves);
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e2" }),
            new Map([[key, [bestMoves(10, ["e7e5"])]]]),
        );
        expect(store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves }))).toBe("e2");
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([[key, [bestMoves(10, ["d7d5"])]]]),
        );
        expect(store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves }))).toBe("e1");
    });

    it("returns null when no engine has lines", async () => {
        const store = await setup();
        expect(
            store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4"] })),
        ).toBeNull();
    });

    it("ignores unloaded engines", async () => {
        const store = await setup();
        const gameMoves = ["e2e4"];
        const key = swapMoveKey(INITIAL_FEN, gameMoves);
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e3" }),
            new Map([[key, [bestMoves(10, ["e7e5"])]]]),
        );
        expect(store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves }))).toBeNull();
    });

    it("returns null when there is no active tab", async () => {
        const store = await setup({ activeTab: null });
        expect(
            store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4"] })),
        ).toBeNull();
    });

    it("joins every game move into the fallback key", async () => {
        const store = await setup();
        store.set(
            engineMovesFamily({ tab: "t1", engine: "e1" }),
            new Map([[`${INITIAL_FEN}:e2e4,e7e5`, [bestMoves(50, ["d7d5"])]]]),
        );

        expect(
            store.get(
                firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4", "e7e5"] }),
            ),
        ).toBe("e1");
    });

    it("returns the same atom for equal but distinct parameters", () => {
        const a = firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4"] });
        const b = firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: ["e2e4"] });
        const otherFen = firstEngineWithLinesFamily({
            fen: swapMove(INITIAL_FEN),
            gameMoves: ["e2e4"],
        });
        const otherMoves = firstEngineWithLinesFamily({
            fen: INITIAL_FEN,
            gameMoves: ["e2e4", "d2d4"],
        });

        expect(a).toBe(b);
        expect(a).not.toBe(otherFen);
        expect(a).not.toBe(otherMoves);
    });
});

describe("tabEngineSettingsFamily", () => {
    it("defaults to { enabled: false, settings: [], go: { t: 'Infinite' }, synced: true }", () => {
        const store = createStore();
        const value = store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "e1" }));
        expect(value).toEqual({
            enabled: false,
            settings: [],
            go: { t: "Infinite" },
            synced: true,
        });
    });

    it("uses defaultSettings/defaultGo when passed", () => {
        const store = createStore();
        const defaultSettings: EngineSettings = [{ name: "MultiPV", value: 3 }];
        const defaultGo: GoMode = { t: "Depth", c: 20 };
        // use an engineId that has not been created yet: the family caches the
        // atom by tab+engineId, so the first creation wins for the whole file
        const value = store.get(
            tabEngineSettingsFamily({
                tab: "t1",
                engineId: "e2",
                defaultSettings,
                defaultGo,
            }),
        );
        expect(value).toEqual({
            enabled: false,
            settings: defaultSettings,
            go: defaultGo,
            synced: true,
        });
    });

    it("is keyed by tab+engineId only", () => {
        const a = tabEngineSettingsFamily({ tab: "t1", engineId: "e1" });
        const b = tabEngineSettingsFamily({
            tab: "t1",
            engineId: "e1",
            defaultSettings: [{ name: "MultiPV", value: 3 }],
            defaultGo: { t: "Depth", c: 20 },
        });
        const otherTab = tabEngineSettingsFamily({ tab: "t2", engineId: "e1" });
        const otherEngine = tabEngineSettingsFamily({ tab: "t1", engineId: "e2" });
        expect(a).toBe(b);
        expect(a).not.toBe(otherTab);
        expect(a).not.toBe(otherEngine);
    });
});

describe("enableAllAtom / allEnabledAtom", () => {
    it("enables all loaded engines for the active tab", async () => {
        const store = await setup();
        store.set(enableAllAtom, true);
        expect(store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "e1" })).enabled).toBe(
            true,
        );
        expect(store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "e2" })).enabled).toBe(
            true,
        );
        // e3 is not loaded and is left alone
        expect(store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "e3" })).enabled).toBe(
            false,
        );
        expect(store.get(allEnabledAtom)).toBe(true);
    });

    it("reports false when one loaded engine is disabled", async () => {
        const store = await setup();
        store.set(enableAllAtom, true);
        const e1 = tabEngineSettingsFamily({ tab: "t1", engineId: "e1" });
        store.set(e1, { ...store.get(e1), enabled: false });
        expect(store.get(allEnabledAtom)).toBe(false);
    });

    // enableAllAtom loops over every loaded engine, so each engine's settings atom is
    // created from that engine's own defaults: its settings, [] when it has none, and
    // [] for a cloud engine. This drives the defaultSettings expression at L159.
    it("seeds each loaded engine's settings atom from that engine", async () => {
        const store = await setup();
        const localSettings: EngineSettings = [{ name: "Hash", value: 128 }];
        store.set(enginesAtom, [
            {
                type: "local",
                id: "seedL",
                name: "L",
                version: "1",
                path: "/x",
                loaded: true,
                settings: localSettings,
            },
            { type: "local", id: "seedN", name: "N", version: "1", path: "/x", loaded: true },
            { type: "chessdb", id: "seedC", name: "C", url: "u", loaded: true },
        ] as Engine[]);

        store.set(enableAllAtom, true);

        expect(
            store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "seedL" })).settings,
        ).toEqual(localSettings);
        expect(
            store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "seedN" })).settings,
        ).toEqual([]);
        expect(
            store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "seedC" })).settings,
        ).toEqual([]);
    });

    // allEnabledAtom's .every() short-circuits on the first disabled engine, but the
    // first engine's settings atom is still created from its defaults before that read.
    it("seeds the first engine's atom from a local engine that has settings", async () => {
        const store = await setup();
        const localSettings: EngineSettings = [{ name: "Hash", value: 128 }];
        store.set(enginesAtom, [
            {
                type: "local",
                id: "aeL",
                name: "L",
                version: "1",
                path: "/x",
                loaded: true,
                settings: localSettings,
            },
        ] as Engine[]);

        store.get(allEnabledAtom);

        expect(store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "aeL" })).settings).toEqual(
            localSettings,
        );
    });

    it("seeds the first engine's atom with [] when a local engine has no settings", async () => {
        const store = await setup();
        store.set(enginesAtom, [
            { type: "local", id: "aeN", name: "N", version: "1", path: "/x", loaded: true },
        ] as Engine[]);

        store.get(allEnabledAtom);

        expect(store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "aeN" })).settings).toEqual(
            [],
        );
    });
});

describe("engineProgressFamily", () => {
    it("defaults to 0", () => {
        const store = createStore();
        expect(store.get(engineProgressFamily({ tab: "t1", engine: "e1" }))).toBe(0);
    });

    it("is keyed by tab+engine", () => {
        const store = createStore();
        store.set(engineProgressFamily({ tab: "t1", engine: "e1" }), 42);
        expect(store.get(engineProgressFamily({ tab: "t1", engine: "e1" }))).toBe(42);
        expect(store.get(engineProgressFamily({ tab: "t1", engine: "e2" }))).toBe(0);
        expect(store.get(engineProgressFamily({ tab: "t2", engine: "e1" }))).toBe(0);
    });
});

describe("bestMovesFamily edge cases", () => {
    it("returns an empty Map when the engine list is not ready", async () => {
        const store = await setup();
        store.set(enginesAtom, null as never);

        expect(store.get(bestMovesFamily({ fen: INITIAL_FEN, gameMoves: [] })).size).toBe(0);
    });

    it("assumes white to move when the fen is unreadable", async () => {
        const store = await setup();
        const engineMoves = engineMovesFamily({ tab: "t1", engine: "e1" });
        store.set(engineMoves, new Map([[`garbage:`, [bestMoves(20, ["e2e4"])]]]));

        const result = store.get(bestMovesFamily({ fen: "garbage", gameMoves: [] }));

        expect(result.get(0)?.[0].winChance).toBe(
            getWinChance(normalizeScore({ type: "cp", value: 20 }, "white")),
        );
    });
});

describe("firstEngineWithLinesFamily edge cases", () => {
    it("returns null when there is no active tab", async () => {
        const store = await setup({ activeTab: null });

        expect(
            store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: [] })),
        ).toBeNull();
    });

    it("returns null when the engine list is not ready", async () => {
        const store = await setup();
        store.set(enginesAtom, null as never);

        expect(
            store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: [] })),
        ).toBeNull();
    });

    it("skips an unreadable fen and unparsable game moves", async () => {
        const store = await setup();
        const engineMoves = engineMovesFamily({ tab: "t1", engine: "e1" });
        // the fallback key used when the fen cannot be read is the initial fen
        store.set(engineMoves, new Map([[`${swapMove(INITIAL_FEN)}:`, [bestMoves(20, ["e2e4"])]]]));

        // garbage fen: the loop is skipped and the initial fen is used as key
        expect(store.get(firstEngineWithLinesFamily({ fen: "garbage", gameMoves: [] }))).toBe("e1");
        // a valid fen with an unparsable move is skipped too
        expect(
            store.get(firstEngineWithLinesFamily({ fen: INITIAL_FEN, gameMoves: ["zzzz"] })),
        ).toBe("e1");
    });
});

describe("allEnabledAtom / enableAllAtom edge cases", () => {
    it("reports false when the engine list is not ready", async () => {
        const store = await setup();
        store.set(enginesAtom, null as never);

        expect(store.get(allEnabledAtom)).toBe(false);
    });

    it("does nothing when the engine list is not ready", async () => {
        const store = await setup();
        store.set(enginesAtom, null as never);

        const e1 = tabEngineSettingsFamily({
            tab: "t1",
            engineId: "e1",
            defaultSettings: [],
            defaultGo: undefined,
        });
        store.set(e1, { ...store.get(e1), enabled: false });

        store.set(enableAllAtom, true);

        expect(store.get(enginesAtom)).toBeNull();
        // engine e1 keeps its own disabled settings
        expect(store.get(e1).enabled).toBe(false);
    });

    it("treats a local engine without settings as having no defaults", async () => {
        const store = await setup();
        store.set(enginesAtom, [
            { type: "local", id: "e9", name: "Bare", version: "", path: "/x", loaded: true },
        ] as Engine[]);

        store.set(enableAllAtom, true);

        expect(
            store.get(
                tabEngineSettingsFamily({
                    tab: "t1",
                    engineId: "e9",
                    defaultSettings: [],
                    defaultGo: undefined,
                }),
            ).enabled,
        ).toBe(true);
    });

    // both readers build the settings atom from the engine's own defaults, so
    // an engine that carries a go mode must not fall back to Infinite
    it("seeds the go mode of every reader from the engine itself", async () => {
        const store = await setup();
        const go: GoMode = { t: "Depth", c: 20 };
        store.set(enginesAtom, [
            { type: "local", id: "goA", name: "A", version: "1", path: "/x", loaded: true, go },
            { type: "local", id: "goB", name: "B", version: "1", path: "/x", loaded: true, go },
        ] as Engine[]);

        store.get(allEnabledAtom);
        store.set(enableAllAtom, true);

        expect(store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "goA" })).go).toEqual(go);
        expect(store.get(tabEngineSettingsFamily({ tab: "t1", engineId: "goB" })).go).toEqual(go);
    });
});

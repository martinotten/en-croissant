import { beforeEach, describe, expect, it, vi } from "vitest";
import type { PositionStats } from "@/application/databases/types";
import type { TreeNode } from "../treeReducer";

const mocks = vi.hoisted(() => ({
    searchPosition:
        vi.fn<(options: unknown, tab: string) => Promise<[PositionStats[], unknown[]]>>(),
}));

vi.mock("../db", () => ({ searchPosition: mocks.searchPosition }));

import { computeTreeCoverage, findBiggestGap, findNextGap, getStats } from "../repertoire";

function node({
    fen,
    halfMoves,
    san = null,
    children = [],
}: {
    fen: string;
    halfMoves: number;
    san?: string | null;
    children?: TreeNode[];
}): TreeNode {
    return {
        fen,
        move: null,
        san,
        children,
        score: null,
        depth: null,
        halfMoves,
        shapes: [],
        annotations: [],
        comment: "",
    };
}

function stats(move: string, total: number): PositionStats {
    return { move, total, white: 0, draw: 0, black: 0 };
}

function reply(position: (fen: string) => PositionStats[]) {
    mocks.searchPosition.mockImplementation(async (options) => {
        const fen = (options as { position: { fen: string } }).position.fen;
        return [position(fen), []];
    });
}

beforeEach(() => {
    mocks.searchPosition.mockReset();
});

describe("computeTreeCoverage", () => {
    it("treats a position below the game threshold as fully covered", async () => {
        reply(() => [stats("*", 3), stats("e4", 2)]);
        const root = node({ fen: "root", halfMoves: 0 });

        const { coverageMap, gamesMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "white",
            "/db",
            10,
        );

        expect(coverageMap.get("")).toBe(1);
        expect(gamesMap.get("")).toBe(5);
        expect(missingGamesMap.get("")).toBe(0);
    });

    it("scores an uncovered leaf on the user's turn as zero", async () => {
        reply(() => [stats("*", 12), stats("e4", 8)]);
        // white to move (halfMoves 0) and no children → user is out of book
        const root = node({ fen: "root", halfMoves: 0 });

        const { coverageMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "white",
            "/db",
            10,
        );

        expect(coverageMap.get("")).toBe(0);
        expect(missingGamesMap.get("")).toBe(20);
    });

    it("weights covered opponent replies by their frequency", async () => {
        const leafE5 = node({ fen: "e5", halfMoves: 2, san: "e5", children: [] });
        const leafNf6 = node({ fen: "nf6", halfMoves: 2, san: "Nf6", children: [] });
        const blackReply = node({
            fen: "after-e4",
            halfMoves: 1,
            san: "e4",
            children: [leafE5, leafNf6],
        });
        const root = node({ fen: "root", halfMoves: 0, children: [blackReply] });

        reply((fen) => {
            if (fen === "root") return [stats("e4", 30)];
            if (fen === "after-e4") return [stats("e5", 30), stats("Nf6", 30), stats("c5", 60)];
            // below the threshold: the user's move counts as fully covered
            return [stats("Nf3", 3)];
        });

        const { coverageMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "white",
            "/db",
            10,
        );

        // e5 and Nf6 are both in the tree with weight 1/4 each, c5 is missing
        expect(coverageMap.get("0")).toBeCloseTo(0.5);
        expect(missingGamesMap.get("0")).toBe(60);
        // the user node above simply copies its main line
        expect(coverageMap.get("")).toBeCloseTo(0.5);
    });

    it("penalises an uncovered opponent reply by its weight", async () => {
        const childE4 = node({ fen: "after-e4", halfMoves: 1, san: "e4", children: [] });
        const root = node({ fen: "root", halfMoves: 0, children: [childE4] });

        reply((fen) =>
            fen === "root" ? [stats("*", 10), stats("e4", 30), stats("d4", 30)] : [stats("*", 100)],
        );

        const { coverageMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "black",
            "/db",
            10,
        );

        // only e4 is in the tree, and the position after it is a user leaf at 0
        expect(coverageMap.get("")).toBe(0);
        expect(missingGamesMap.get("")).toBe(30);
        expect(coverageMap.get("0")).toBe(0);
        expect(missingGamesMap.get("0")).toBe(100);
    });

    it("falls back to full coverage when no opponent reply clears the threshold", async () => {
        const childE4 = node({ fen: "after-e4", halfMoves: 1, san: "e4", children: [] });
        const root = node({ fen: "root", halfMoves: 0, children: [childE4] });

        reply((fen) => (fen === "root" ? [stats("*", 40), stats("e4", 3)] : [stats("*", 5)]));

        const { coverageMap } = await computeTreeCoverage(root, "black", "/db", 10);

        expect(coverageMap.get("")).toBe(1);
    });

    it("scores a partial main line at the opponent node without children", async () => {
        const root = node({ fen: "root", halfMoves: 0 });

        reply(() => [stats("*", 40), stats("e4", 60)]);

        const { coverageMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "black",
            "/db",
            10,
        );

        expect(coverageMap.get("")).toBeCloseTo(0.1);
        expect(missingGamesMap.get("")).toBe(60);
    });

    it("copies the main line at a user node", async () => {
        const leaf = node({ fen: "leaf", halfMoves: 2, san: "e5" });
        const child = node({ fen: "child", halfMoves: 1, san: "e4", children: [leaf] });
        const root = node({ fen: "root", halfMoves: 0, children: [child] });

        reply((fen) => {
            if (fen === "root") return [stats("*", 12), stats("e4", 20)];
            if (fen === "child") return [stats("*", 12), stats("e5", 20)];
            return [stats("*", 3)];
        });

        const { coverageMap, gamesMap } = await computeTreeCoverage(root, "white", "/db", 10);

        // the user node delegates to its first child, the opponent node then
        // weights e5 (in tree) against nothing else
        expect(coverageMap.get("0")).toBe(1);
        expect(coverageMap.get("")).toBe(1);
        expect(coverageMap.get("0,0")).toBe(1);
        expect(gamesMap.get("0,0")).toBe(3);
    });

    it("shares coverage between transpositions of the same fen", async () => {
        const leafA = node({ fen: "leaf", halfMoves: 2, san: "e5" });
        const childA = node({ fen: "transposed", halfMoves: 1, san: "e4", children: [leafA] });
        const childB = node({ fen: "transposed", halfMoves: 1, san: "d4" });
        const root = node({ fen: "root", halfMoves: 0, children: [childA, childB] });

        reply((fen) => {
            if (fen === "root") return [stats("e4", 30), stats("d4", 30)];
            // the transposed position is too rare to matter
            return [stats("*", 4)];
        });

        const { coverageMap, gamesMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "black",
            "/db",
            10,
        );

        expect(coverageMap.get("0")).toBe(1);
        // the second transposition reuses the cached coverage
        expect(coverageMap.get("1")).toBe(1);
        expect(gamesMap.get("1")).toBe(4);
        expect(missingGamesMap.get("1")).toBe(0);
        expect(coverageMap.get("")).toBe(1);
    });

    it("starts from the given path instead of the root", async () => {
        const child = node({ fen: "child", halfMoves: 1, san: "e4" });
        const root = node({ fen: "root", halfMoves: 0, children: [child] });

        reply(() => [stats("*", 3)]);

        const { coverageMap } = await computeTreeCoverage(root, "white", "/db", 10, [0]);

        expect([...coverageMap.keys()]).toEqual(["0"]);
    });

    it("stops when the signal is aborted", async () => {
        const controller = new AbortController();
        controller.abort();
        reply(() => [stats("*", 30)]);

        await expect(
            computeTreeCoverage(
                node({ fen: "root", halfMoves: 0 }),
                "white",
                "/db",
                10,
                [],
                controller.signal,
            ),
        ).rejects.toMatchObject({ name: "AbortError" });
        // the abort happens before any database query is issued
        expect(mocks.searchPosition).not.toHaveBeenCalled();
    });

    it("returns empty stats when the database query fails", async () => {
        mocks.searchPosition.mockRejectedValue(new Error("db gone"));
        const root = node({ fen: "root", halfMoves: 0 });

        const { coverageMap, gamesMap } = await computeTreeCoverage(root, "white", "/db", 10);

        expect(gamesMap.get("")).toBe(0);
        // zero games is below the threshold, so the position counts as covered
        expect(coverageMap.get("")).toBe(1);
    });

    it("drops sub-threshold replies and tracks the biggest missing one", async () => {
        const leafE5 = node({ fen: "e5", halfMoves: 2, san: "e5", children: [] });
        const blackReply = node({
            fen: "after-e4",
            halfMoves: 1,
            san: "e4",
            children: [leafE5],
        });
        const root = node({ fen: "root", halfMoves: 0, children: [blackReply] });

        reply((fen) => {
            if (fen === "root") return [stats("*", 50), stats("e4", 50)];
            if (fen === "after-e4")
                // e5 (10) is in the tree, a6 (4) is below the threshold, and c5 (60)
                // and d5 (30) are missing replies of different sizes.
                return [stats("e5", 10), stats("a6", 4), stats("c5", 60), stats("d5", 30)];
            return [stats("Nf3", 3)];
        });

        const { coverageMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "white",
            "/db",
            10,
        );

        // Significant replies total 100 (a6 is dropped); e5 weighs 10/100 and counts
        // as covered (leafE5 is below the threshold), and the biggest missing reply
        // is c5 at 60 — not the later, smaller d5.
        expect(coverageMap.get("0")).toBeCloseTo(0.1);
        expect(missingGamesMap.get("0")).toBe(60);
    });

    it("measures nothing missing on an opponent leaf whose replies are all sub-threshold", async () => {
        const root = node({ fen: "root", halfMoves: 0 });

        reply(() => [stats("*", 50), stats("e4", 8), stats("a6", 6)]);

        const { coverageMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "black",
            "/db",
            10,
        );

        // 64 total games clears the threshold, but both replies are below it, so the
        // missing count stays 0 rather than becoming the largest reply.
        expect(coverageMap.get("")).toBeCloseTo(10 / 64);
        expect(missingGamesMap.get("")).toBe(0);
    });

    it("treats a position exactly at the game threshold as worth computing", async () => {
        const root = node({ fen: "root", halfMoves: 0 });

        // total games (10) equals minGames: `<` proceeds to the leaf logic and
        // reports the biggest reply as missing, `<=` would short-circuit to covered.
        reply(() => [stats("*", 0), stats("e4", 10)]);

        const { coverageMap, missingGamesMap } = await computeTreeCoverage(
            root,
            "black",
            "/db",
            10,
        );

        expect(coverageMap.get("")).toBe(1);
        expect(missingGamesMap.get("")).toBe(10);
    });
});

describe("findNextGap", () => {
    const coverage = new Map<string, number>([
        ["", 0.5],
        ["0", 1],
        ["1", 0.25],
    ]);
    const games = new Map<string, number>([
        ["", 100],
        ["0", 100],
        ["1", 100],
    ]);

    function tree() {
        const leafA = node({ fen: "a", halfMoves: 2, san: "Nf3" });
        const leafB = node({ fen: "b", halfMoves: 2, san: "Nc3" });
        const e4 = node({ fen: "e4", halfMoves: 1, san: "e4", children: [leafA] });
        const d4 = node({ fen: "d4", halfMoves: 1, san: "d4", children: [leafB] });
        return node({ fen: "root", halfMoves: 0, children: [e4, d4] });
    }

    it("ignores fully covered subtrees", () => {
        expect(findNextGap(tree(), [], "white", coverage, games, 10)).toEqual([1]);
    });

    it("returns the uncovered user move", () => {
        const sparse = new Map([["", 0.5]]);
        const all = new Map([
            ["", 100],
            ["0", 100],
            ["0,0", 100],
        ]);
        expect(findNextGap(tree(), [], "white", sparse, all, 10)).toEqual([0, 0]);
    });

    it("skips positions below the game threshold", () => {
        const sparse = new Map<string, number>([["", 0.5]]);
        const few = new Map<string, number>([["", 4]]);
        expect(findNextGap(tree(), [], "white", sparse, few, 10)).toBeNull();
    });

    it("reports an opponent node whose replies are missing from the tree", () => {
        const root = node({
            fen: "root",
            halfMoves: 0,
            children: [node({ fen: "x", halfMoves: 1 })],
        });
        expect(findNextGap(root, [], "white", new Map([["", 0.5]]), games, 10)).toEqual([0]);
    });

    it("does not report the start node itself", () => {
        const root = node({ fen: "root", halfMoves: 0 });
        expect(findNextGap(root, [], "white", new Map([["", 0.5]]), games, 10)).toBeNull();
    });
});

describe("findBiggestGap", () => {
    function tree() {
        const leafA = node({ fen: "a", halfMoves: 2, san: "Nf3" });
        const leafB = node({ fen: "b", halfMoves: 2, san: "Nc3" });
        const e4 = node({ fen: "e4", halfMoves: 1, san: "e4", children: [leafA] });
        const d4 = node({ fen: "d4", halfMoves: 1, san: "d4", children: [leafB] });
        return node({ fen: "root", halfMoves: 0, children: [e4, d4] });
    }

    const coverage = new Map<string, number>([
        ["", 0.5],
        ["0", 0.5],
        ["1", 0.5],
        ["0,0", 1],
        ["1,0", 1],
    ]);
    const games = new Map<string, number>([
        ["", 100],
        ["0", 100],
        ["1", 100],
        ["0,0", 100],
        ["1,0", 100],
    ]);

    it("picks the gap with the most missing games", () => {
        const missing = new Map<string, number>([
            ["0", 10],
            ["1", 40],
        ]);
        expect(findBiggestGap(tree(), "white", coverage, games, missing, 10)).toEqual([1]);
    });

    it("prefers the shortest path on ties", () => {
        const tied = new Map<string, number>([...coverage, ["0,0", 0]]);
        const missing = new Map<string, number>([
            ["0,0", 10],
            ["1", 10],
        ]);
        expect(findBiggestGap(tree(), "white", tied, games, missing, 10)).toEqual([1]);
    });

    it("returns null when nothing is uncovered", () => {
        const covered = new Map<string, number>([["", 1]]);
        expect(findBiggestGap(tree(), "white", covered, games, new Map(), 10)).toBeNull();
    });

    it("handles missing map entries", () => {
        expect(findBiggestGap(tree(), "white", new Map(), new Map(), new Map(), 10)).toBeNull();
    });
});

describe("getStats", () => {
    it("counts nodes, leaves and depth of the tree", () => {
        const leaf = node({ fen: "leaf", halfMoves: 3, san: "Nf3" });
        const mid = node({ fen: "mid", halfMoves: 2, san: "e5", children: [leaf] });
        const child = node({ fen: "child", halfMoves: 1, san: "e4", children: [mid] });
        const root = node({
            fen: "root",
            halfMoves: 0,
            children: [child, node({ fen: "x", halfMoves: 1, san: "d4" })],
        });

        const store = { root } as never;

        expect(getStats(store)).toEqual({ total: 4, leafs: 2, depth: 3 });
        // memoized per store object: the same object is returned
        const first = getStats(store);
        expect(getStats(store)).toBe(first);
    });
});

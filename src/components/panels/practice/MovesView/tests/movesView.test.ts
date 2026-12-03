import { expect, test } from "vitest";
import type { Opening } from "@/utils/db";
import type { TreeNode } from "@/utils/treeReducer";
import {
    buildPositionMoves,
    buildResponses,
    formatMoveNotation,
    gapLabel,
    getCoverageColor,
    splitRelevantRare,
} from "../movesHelpers";

function node(san: string | null, halfMoves = 0, children: TreeNode[] = []): TreeNode {
    return {
        fen: "fen",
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

function opening(move: string, total: number, white = 0, draw = 0, black = 0): Opening {
    return { move, total, white, draw, black };
}

function positionMove(overrides: Partial<ReturnType<typeof buildPositionMoves>[number]>) {
    return {
        san: "e4",
        games: 0,
        totalGames: 0,
        frequency: 0,
        white: 0,
        draw: 0,
        black: 0,
        inRepertoire: true,
        coverage: 0,
        childIndex: 0,
        ...overrides,
    };
}

test("formatMoveNotation renders white moves with a dot and black moves with dots", () => {
    expect(formatMoveNotation(1, "e4")).toBe("1. e4");
    expect(formatMoveNotation(2, "e5")).toBe("1... e5");
    expect(formatMoveNotation(3, "Nf3")).toBe("2. Nf3");
    expect(formatMoveNotation(4, "Nc6")).toBe("2... Nc6");
});

test("getCoverageColor maps coverage to its band", () => {
    expect(getCoverageColor(0)).toBe("gray");
    expect(getCoverageColor(-0.2)).toBe("gray");
    expect(getCoverageColor(0.32)).toBe("red");
    expect(getCoverageColor(0.33)).toBe("yellow");
    expect(getCoverageColor(0.66)).toBe("yellow");
    expect(getCoverageColor(0.67)).toBe("green");
    expect(getCoverageColor(1)).toBe("green");
});

test("buildPositionMoves marks repertoire children and looks up coverage", () => {
    const children = [node("e4"), node("d4")];
    const coverageMap = new Map([["0,0", 0.5]]);

    const moves = buildPositionMoves({
        rawOpenings: [opening("e4", 10, 4, 1, 5), opening("d4", 5, 2, 1, 2)],
        currentNodeChildren: children,
        position: [0],
        coverageMap,
    });

    const e4 = moves.find((m) => m.san === "e4")!;
    expect(e4.games).toBe(10);
    expect(e4.totalGames).toBe(15);
    expect(e4.frequency).toBeCloseTo(10 / 15);
    expect(e4.white).toBeCloseTo(0.4);
    expect(e4.draw).toBeCloseTo(0.1);
    expect(e4.black).toBeCloseTo(0.5);
    expect(e4.inRepertoire).toBe(true);
    expect(e4.coverage).toBe(0.5);
    expect(e4.childIndex).toBe(0);

    const d4 = moves.find((m) => m.san === "d4")!;
    expect(d4.inRepertoire).toBe(true);
    expect(d4.coverage).toBe(0);
    expect(d4.childIndex).toBe(1);
});

test("buildPositionMoves flags DB moves missing from the repertoire", () => {
    const moves = buildPositionMoves({
        rawOpenings: [opening("e4", 10, 5, 0, 5)],
        currentNodeChildren: [],
        position: [0],
        coverageMap: new Map(),
    });

    expect(moves).toHaveLength(1);
    expect(moves[0].inRepertoire).toBe(false);
    expect(moves[0].childIndex).toBe(-1);
    expect(moves[0].coverage).toBe(0);
});

test("buildPositionMoves sorts DB moves by frequency and appends tree-only children", () => {
    const children = [node("a1"), node("g1"), node("h1")];
    const moves = buildPositionMoves({
        rawOpenings: [opening("b1", 2, 1, 0, 1), opening("a1", 6, 3, 0, 3)],
        currentNodeChildren: children,
        position: [0],
        coverageMap: new Map([["0,1", 0.9]]),
    });

    // Tree-only children come last, in child order.
    expect(moves.map((m) => m.san)).toEqual(["a1", "b1", "g1", "h1"]);
    const a1 = moves.find((m) => m.san === "a1")!;
    expect(a1.childIndex).toBe(0);
    const g1 = moves.find((m) => m.san === "g1")!;
    expect(g1.inRepertoire).toBe(true);
    expect(g1.childIndex).toBe(1);
    expect(g1.coverage).toBe(0.9);
    expect(g1.games).toBe(0);
    const h1 = moves.find((m) => m.san === "h1")!;
    expect(h1.coverage).toBe(0);
});

test("buildResponses returns rows for the user turn with db stats", () => {
    const children = [node("e4", 3), node("d4", 5)];
    const positionMoves = [
        positionMove({ san: "e4", games: 7, frequency: 0.5, white: 0.4, draw: 0.1, black: 0.5 }),
    ];
    const rows = buildResponses({
        currentNodeChildren: children,
        positionMoves,
        position: [0],
        coverageMap: new Map([["0,0", 0.7]]),
        isUserTurn: true,
        hasResponses: true,
    });

    expect(rows).toHaveLength(2);
    expect(rows[0]).toEqual({
        san: "e4",
        halfMoves: 3,
        dbGames: 7,
        dbFrequency: 0.5,
        white: 0.4,
        draw: 0.1,
        black: 0.5,
        coverage: 0.7,
        childPath: [0, 0],
    });
});

test("buildResponses falls back to zero db stats and is empty off the user turn", () => {
    const children = [node("e4", 3)];
    const rows = buildResponses({
        currentNodeChildren: children,
        positionMoves: [],
        position: [0],
        coverageMap: new Map(),
        isUserTurn: true,
        hasResponses: true,
    });
    expect(rows[0].dbGames).toBe(0);
    expect(rows[0].dbFrequency).toBe(0);
    expect(rows[0].white).toBe(0);
    expect(rows[0].coverage).toBe(0);

    expect(
        buildResponses({
            currentNodeChildren: children,
            positionMoves: [],
            position: [0],
            coverageMap: new Map(),
            isUserTurn: false,
            hasResponses: true,
        }),
    ).toEqual([]);

    expect(
        buildResponses({
            currentNodeChildren: children,
            positionMoves: [],
            position: [0],
            coverageMap: new Map(),
            isUserTurn: true,
            hasResponses: false,
        }),
    ).toEqual([]);
});

test("splitRelevantRare keeps minGames boundary in the relevant bucket", () => {
    const moves = [
        positionMove({ san: "a", games: 10 }),
        positionMove({ san: "b", games: 5 }),
        positionMove({ san: "c", games: 4 }),
    ];
    const { relevant, rare } = splitRelevantRare(moves, 5, false);
    expect(relevant.map((m) => m.san)).toEqual(["a", "b"]);
    expect(rare.map((m) => m.san)).toEqual(["c"]);

    const userTurn = splitRelevantRare(moves, 5, true);
    expect(userTurn.relevant).toEqual([]);
    expect(userTurn.rare).toEqual([]);
});

test("gapLabel resolves the node and guards missing data", () => {
    const root = node(null, 0, [node("e4", 1, [node("e5", 2)])]);

    expect(gapLabel(root, null)).toBeNull();
    expect(gapLabel(root, [0])).toBe("1. e4");
    expect(gapLabel(root, [0, 0])).toBe("1... e5");
    expect(gapLabel(root, [99])).toBeNull();
});

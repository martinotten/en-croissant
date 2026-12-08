import { describe, expect, it, test } from "vitest";
import { parsePgnTokens } from "@/domain/pgn/parser";
import { getGameStats, harmonicMean, INITIAL_SCORE, mean } from "../gameStats";

const san = (value: string) => ({ type: "San" as const, value });

function tree(...moves: string[]) {
    return parsePgnTokens(moves.map(san));
}

test("should expose the neutral initial score", () => {
    expect(INITIAL_SCORE).toEqual({ value: { type: "cp", value: 15 }, wdl: null });
});

test("getGameStats returns zeros for an empty game", () => {
    expect(getGameStats(tree().root)).toEqual({
        whiteCPL: 0,
        blackCPL: 0,
        whiteAccuracy: 0,
        blackAccuracy: 0,
        whiteAnnotations: { "??": 0, "?": 0, "?!": 0, "!!": 0, "!": 0, "!?": 0 },
        blackAnnotations: { "??": 0, "?": 0, "?!": 0, "!!": 0, "!": 0, "!?": 0 },
    });
});

test("getGameStats counts annotations per colour", () => {
    const parsed = tree("e4", "e5", "Nf3");
    const white = parsed.root.children[0];
    const black = white.children[0];

    white.annotations = ["!!", "N"];
    black.annotations = ["??"];

    const stats = getGameStats(parsed.root);
    expect(stats.whiteAnnotations["!!"]).toBe(1);
    expect(stats.blackAnnotations["??"]).toBe(1);
});

test("getGameStats averages the centipawn losses of the main line", () => {
    const parsed = tree("e4", "e5");
    const white = parsed.root.children[0];
    const black = white.children[0];

    parsed.root.score = { value: { type: "cp", value: 20 }, wdl: null };
    white.score = { value: { type: "cp", value: 0 }, wdl: null };
    black.score = { value: { type: "cp", value: 100 }, wdl: null };

    const stats = getGameStats(parsed.root);
    expect(stats.whiteCPL).toBe(20);
    expect(stats.blackCPL).toBe(100);
    expect(stats.whiteAccuracy).toBeGreaterThan(0);
    expect(stats.blackAccuracy).toBeGreaterThan(0);
});

test("getGameStats counts only basic annotations", () => {
    const parsed = tree("e4", "e5", "Nf3");
    const white = parsed.root.children[0];
    white.annotations = ["!!", "N"];

    const stats = getGameStats(parsed.root);
    expect(stats.whiteAnnotations).toEqual({
        "??": 0,
        "?": 0,
        "?!": 0,
        "!!": 1,
        "!": 0,
        "!?": 0,
    });
});

describe("mean", () => {
    it("averages the numbers", () => {
        expect(mean([1, 2, 3, 4])).toBe(2.5);
        expect(mean([7])).toBe(7);
    });

    it("is NaN for an empty array", () => {
        expect(mean([])).toBeNaN();
    });
});

describe("harmonicMean", () => {
    it("averages the reciprocal of the numbers", () => {
        expect(harmonicMean([1, 2, 4])).toBeCloseTo(3 / 1.75, 10);
        expect(harmonicMean([2, 2])).toBe(2);
    });

    it("treats numbers below one as one", () => {
        expect(harmonicMean([0, 0])).toBe(1);
        expect(harmonicMean([0, 1])).toBe(1);
        expect(harmonicMean([-5, 1])).toBe(1);
    });

    it("is NaN for an empty array", () => {
        expect(harmonicMean([])).toBeNaN();
    });
});

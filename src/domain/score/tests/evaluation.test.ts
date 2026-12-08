import { expect, test } from "vitest";
import type { AnalysisMove, ScoreValue } from "@/domain/score/types";
import { getAccuracy, getAnnotation, getCPLoss, getWinChance, normalizeScore } from "../evaluation";

test("should calculate the win chance correctly", () => {
    expect(getWinChance(0)).toBe(50);
    expect(getWinChance(100)).toBeCloseTo(59.1);
    expect(getWinChance(-500)).toBeCloseTo(13.69);
});

test("should calculate the accuracy correctly", () => {
    expect(getAccuracy({ type: "cp", value: 0 }, { type: "cp", value: 0 }, "white")).toBe(100);
    expect(getAccuracy({ type: "cp", value: 0 }, { type: "cp", value: -500 }, "white")).toBeCloseTo(
        19.07,
    );
});

test("should calculate the cp loss correctly", () => {
    expect(getCPLoss({ type: "cp", value: 0 }, { type: "cp", value: 50 }, "black")).toBe(50);
    expect(getCPLoss({ type: "mate", value: -1 }, { type: "cp", value: 0 }, "black")).toBe(1000);
});

test("should annotate as ??", () => {
    expect(getAnnotation(null, null, { type: "cp", value: -500 }, "white", [])).toBe("??");
    expect(getAnnotation(null, null, { type: "cp", value: 500 }, "black", [])).toBe("??");
});

test("should annotate as ?", () => {
    expect(getAnnotation(null, null, { type: "cp", value: -200 }, "white", [])).toBe("?");
    expect(getAnnotation(null, null, { type: "cp", value: 200 }, "black", [])).toBe("?");
});

test("should annotate as ?!", () => {
    expect(getAnnotation(null, null, { type: "cp", value: -100 }, "white", [])).toBe("?!");
    expect(getAnnotation(null, null, { type: "cp", value: 100 }, "black", [])).toBe("?!");
});

test("should not annotate", () => {
    expect(getAnnotation(null, null, { type: "cp", value: -50 }, "white", [])).toBe("");
    expect(getAnnotation(null, null, { type: "cp", value: 50 }, "black", [])).toBe("");
});

const analysisMove = (cp: number, san: string): AnalysisMove => ({
    nodes: 1,
    depth: 1,
    multipv: 1,
    score: { value: { type: "cp", value: cp }, wdl: null },
    nps: 1,
    uciMoves: [],
    sanMoves: [san],
});

test("should annotate a sacrifice among the best moves as !!", () => {
    const prevMoves = [analysisMove(500, "Rxh7"), analysisMove(0, "Nf3")];

    expect(
        getAnnotation(
            { type: "cp", value: 100 },
            { type: "cp", value: 100 },
            { type: "cp", value: 500 },
            "white",
            prevMoves,
            true,
            "Rxh7",
        ),
    ).toBe("!!");
});

test("should annotate a best move that swings the game as !", () => {
    const prevMoves = [analysisMove(500, "Rxh7"), analysisMove(0, "Nf3")];

    expect(
        getAnnotation(
            { type: "cp", value: 100 },
            { type: "cp", value: 100 },
            { type: "cp", value: 500 },
            "white",
            prevMoves,
            false,
            "Rxh7",
        ),
    ).toBe("!");
});

test("should annotate a sacrifice that is not the best move as !?", () => {
    const prevMoves = [analysisMove(500, "Rxh7"), analysisMove(0, "Nf3")];

    expect(
        getAnnotation(
            { type: "cp", value: 100 },
            { type: "cp", value: 100 },
            { type: "cp", value: 100 },
            "white",
            prevMoves,
            true,
            "Qh5",
        ),
    ).toBe("!?");
});

test("should not annotate without best moves", () => {
    const prevMoves = [analysisMove(500, "Rxh7")];

    expect(
        getAnnotation(null, null, { type: "cp", value: 500 }, "white", prevMoves, true, "Rxh7"),
    ).toBe("");
});

test("normalises a zero mate to zero, not to the ceiling", () => {
    expect(normalizeScore({ type: "mate", value: 0 }, "white")).toBe(0);
});

test("normalizeScore treats a missing value as zero, like @tiptap's minMax", () => {
    // Stored scores can lack `value` (JSON.parse without runtime validation);
    // the baseline minMax(value = 0, ...) defaulted it to 0.
    expect(normalizeScore({ type: "cp" } as unknown as ScoreValue, "white")).toBe(0);
    // An explicit NaN is not a missing value and stays NaN.
    expect(normalizeScore({ type: "cp", value: Number.NaN }, "white")).toBeNaN();
});

test("the best-move gate only opens on a real swing", () => {
    const prevMoves = [analysisMove(0, "Rxh7"), analysisMove(0, "Nf3")];

    expect(
        getAnnotation(
            { type: "cp", value: 500 },
            { type: "cp", value: 500 },
            { type: "cp", value: 500 },
            "white",
            prevMoves,
            true,
            "Rxh7",
        ),
    ).toBe("!?");
});

test("a best move is only praised when it beats the fallback score", () => {
    const prevMoves = [analysisMove(100, "Rxh7"), analysisMove(-500, "Nf3")];

    expect(
        getAnnotation(
            { type: "cp", value: 100 },
            { type: "cp", value: 100 },
            { type: "cp", value: 100 },
            "white",
            prevMoves,
            false,
            "Rxh7",
        ),
    ).toBe("");
});

test("a sacrifice at the -200 boundary is not a ?!", () => {
    const prevMoves = [analysisMove(0, "a"), analysisMove(0, "b")];

    expect(
        getAnnotation(
            { type: "cp", value: -200 },
            { type: "cp", value: -200 },
            { type: "cp", value: -200 },
            "white",
            prevMoves,
            true,
            "a",
        ),
    ).toBe("");
});

test("a black best move is measured against the zero fallback", () => {
    const prevMoves = [analysisMove(-500, "Rxh7"), analysisMove(0, "Nf3")];

    expect(
        getAnnotation(
            null,
            { type: "cp", value: -500 },
            { type: "cp", value: -500 },
            "black",
            prevMoves,
            false,
            "Rxh7",
        ),
    ).toBe("!");
});

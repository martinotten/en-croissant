import { expect, test } from "vitest";
import type { AnalysisMove } from "@/domain/score/types";
import {
    formatScore,
    getAccuracy,
    getAnnotation,
    getCPLoss,
    getWinChance,
    INITIAL_SCORE,
    normalizeScore,
} from "../score";

test("should format a positive cp score correctly", () => {
    expect(formatScore({ type: "cp", value: 50 })).toBe("+0.50");
});

test("should format a negative cp score correctly", () => {
    expect(formatScore({ type: "cp", value: -50 })).toBe("-0.50");
});

test("should format a level cp score without a sign", () => {
    expect(formatScore({ type: "cp", value: 0 })).toBe("0.00");
});

test("should format a mate score correctly", () => {
    expect(formatScore({ type: "mate", value: 5 })).toBe("+M5");
    expect(formatScore({ type: "mate", value: -5 })).toBe("-M5");
});

test("should expose the neutral initial score", () => {
    expect(INITIAL_SCORE).toEqual({ value: { type: "cp", value: 15 }, wdl: null });
});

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

test("should format a dtz score without a sign", () => {
    expect(formatScore({ type: "dtz", value: 12 })).toBe("DTZ12");
    expect(formatScore({ type: "dtz", value: -12 })).toBe("DTZ12");
});

test("should format a cp score with a custom precision", () => {
    expect(formatScore({ type: "cp", value: 123 }, 0)).toBe("+1");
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

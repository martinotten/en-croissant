import { expect, test } from "vitest";
import type { ScoreValue } from "@/domain/score/types";
import { formatScore } from "../format";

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

test("should format a dtz score without a sign", () => {
    expect(formatScore({ type: "dtz", value: 12 })).toBe("DTZ12");
    expect(formatScore({ type: "dtz", value: -12 })).toBe("DTZ12");
});

test("should format a cp score with a custom precision", () => {
    expect(formatScore({ type: "cp", value: 123 }, 0)).toBe("+1");
});

test("throws ts-pattern's exhaustive() message for an unknown type", () => {
    expect(() => formatScore({ type: "future", value: 1 } as unknown as ScoreValue)).toThrow(
        'Pattern matching error: no pattern matches value "future"',
    );
    // A symbol cannot be interpolated; ts-pattern's JSON.stringify fallback
    // rendered it as "undefined" instead of throwing a TypeError.
    expect(() => formatScore({ type: Symbol("x"), value: 1 } as unknown as ScoreValue)).toThrow(
        "Pattern matching error: no pattern matches value undefined",
    );
});

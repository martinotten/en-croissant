import { expect, test } from "vitest";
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

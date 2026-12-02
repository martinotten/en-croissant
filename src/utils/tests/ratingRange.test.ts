import { describe, expect, it } from "vitest";
import { getRatingDateBounds, getRatingRangeIndices } from "../ratingRange";

const now = new Date(2024, 0, 15, 13, 45);

function localTime(year: number, month: number, day: number, hours = 0, minutes = 0, seconds = 0) {
    return new Date(year, month, day, hours, minutes, seconds).getTime();
}

describe("getRatingDateBounds", () => {
    it("prefers a custom range when no preset period is selected", () => {
        const custom = { start: 10, end: 20 };
        expect(getRatingDateBounds(null, [], custom, now)).toEqual(custom);
    });

    it("falls back to the full data range without a preset or custom range", () => {
        expect(getRatingDateBounds(null, [5, 9, 3], null, now)).toEqual({ start: 5, end: 3 });
        expect(getRatingDateBounds("all", [5, 9, 3], null, now)).toEqual({ start: 5, end: 3 });
        expect(getRatingDateBounds("unknown", [5, 9, 3], null, now)).toEqual({ start: 5, end: 3 });
    });

    it("uses an open range when no dates are known", () => {
        expect(getRatingDateBounds(null, [], null, now)).toEqual({
            start: Infinity,
            end: -Infinity,
        });
    });

    it("ends the preset window at the end of today", () => {
        expect(getRatingDateBounds("7d", [1], null, now)).toEqual({
            start: localTime(2024, 0, 8),
            end: new Date(2024, 0, 15, 23, 59, 59, 999).getTime(),
        });
    });

    it.each([
        ["30d", localTime(2023, 11, 16)],
        ["90d", localTime(2023, 9, 17)],
        ["1y", localTime(2023, 0, 15)],
    ])("subtracts the %s window from the start of today", (period, start) => {
        expect(getRatingDateBounds(period, [], null, now)).toEqual({
            start,
            end: new Date(2024, 0, 15, 23, 59, 59, 999).getTime(),
        });
    });
});

describe("getRatingRangeIndices", () => {
    const dates = [localTime(2024, 0, 1), localTime(2024, 0, 5), localTime(2024, 0, 10)];

    it("returns the inclusive index window inside the bounds", () => {
        const bounds = {
            start: localTime(2024, 0, 2),
            end: localTime(2024, 0, 9),
        };
        expect(getRatingRangeIndices(dates, bounds)).toEqual({ start: 1, end: 1 });
    });

    it("includes points exactly on the bounds", () => {
        const bounds = { start: dates[0], end: dates[2] };
        expect(getRatingRangeIndices(dates, bounds)).toEqual({ start: 0, end: 2 });
    });

    it("returns null when the window holds no points", () => {
        const bounds = {
            start: localTime(2024, 0, 11),
            end: localTime(2024, 0, 20),
        };
        expect(getRatingRangeIndices(dates, bounds)).toBeNull();
    });

    it("returns null for an empty series", () => {
        expect(getRatingRangeIndices([], { start: 0, end: 10 })).toBeNull();
    });
});

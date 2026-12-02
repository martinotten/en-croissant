import { describe, expect, it } from "vitest";
import {
    harmonicMean,
    isPrefix,
    mean,
    skipWhile,
    takeWhile,
} from "../misc";

describe("isPrefix", () => {
    it("should return true if the first array is a prefix of the second array", () => {
        expect(isPrefix([1, 2], [1, 2, 3])).toBe(true);
        expect(isPrefix([], [1, 2, 3])).toBe(true);
        expect(isPrefix([0, 0], [1, 0])).toBe(false);
        expect(isPrefix([1, 2], [1, 2])).toBe(true);
    });

    it("rejects a longer prefix and a mismatch in the middle", () => {
        expect(isPrefix([1, 2, 3], [1, 2])).toBe(false);
        expect(isPrefix([1, 9, 3], [1, 2, 3])).toBe(false);
        expect(isPrefix([], [])).toBe(true);
    });

    it("compares by identity, not by contents", () => {
        expect(isPrefix([{ a: 1 }], [{ a: 1 }])).toBe(false);
    });
});

describe("takeWhile", () => {
    it("yields the leading items that satisfy the condition", () => {
        expect([...takeWhile([1, 2, 3, 4, 1], (n) => n < 3)]).toEqual([1, 2]);
    });

    it("stops at the first failing item instead of filtering", () => {
        expect([...takeWhile([3, 1, 2], (n) => n < 3)]).toEqual([]);
    });

    it("accepts any iterable", () => {
        expect([...takeWhile(new Set([2, 4, 5, 6]), (n) => n % 2 === 0)]).toEqual([2, 4]);
        expect([...takeWhile([], () => true)]).toEqual([]);
    });
});

describe("skipWhile", () => {
    it("drops the leading items that satisfy the condition", () => {
        expect([...skipWhile([1, 2, 3, 1], (n) => n < 3)]).toEqual([3, 1]);
    });

    it("keeps everything once the condition broke, even matching items", () => {
        expect([...skipWhile([1, 5, 2, 1], (n) => n < 3)]).toEqual([5, 2, 1]);
    });

    it("yields every item when the condition never holds", () => {
        expect([...skipWhile([5, 6], (n) => n < 3)]).toEqual([5, 6]);
        expect([...skipWhile([], () => true)]).toEqual([]);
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

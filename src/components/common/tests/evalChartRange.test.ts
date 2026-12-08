import { describe, expect, it } from "vitest";
import { skipWhile, takeWhile } from "../evalChartRange";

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

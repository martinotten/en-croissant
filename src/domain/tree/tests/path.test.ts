import { describe, expect, it, test } from "vitest";
import { hasMorePriority, isPrefix } from "../path";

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

test("priority comparison", () => {
    expect(hasMorePriority([0, 0], [0])).toBe(false);
    expect(hasMorePriority([0], [0, 0])).toBe(true);
    expect(hasMorePriority([0], [1])).toBe(true);
    expect(hasMorePriority([1], [0])).toBe(false);
    expect(hasMorePriority([0, 0], [0, 1])).toBe(true);
    expect(hasMorePriority([0, 1], [0, 0])).toBe(false);
    expect(hasMorePriority([0, 1], [0, 2])).toBe(true);
    expect(hasMorePriority([0, 2], [0, 1])).toBe(false);
    // A longer position1 whose shared prefix runs to the end of position2
    // compares the next entry against undefined and therefore loses.
    expect(hasMorePriority([0, 1, 2], [0, 1])).toBe(false);
    expect(hasMorePriority([1, 2, 3], [1, 2])).toBe(false);
    // Divergence right after a shared prefix is decided by that first move.
    expect(hasMorePriority([0, 3], [0, 1, 9])).toBe(false);
    expect(hasMorePriority([0, 1], [0, 3, 9])).toBe(true);
});

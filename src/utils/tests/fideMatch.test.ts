import { describe, expect, it } from "vitest";
import { isMatchingFidePlayer } from "../fideMatch";

describe("isMatchingFidePlayer", () => {
    it("matches nothing without a player", () => {
        expect(isMatchingFidePlayer("Magnus", null)).toBe(false);
        expect(isMatchingFidePlayer("Magnus", undefined)).toBe(false);
    });

    it("matches a numeric query against the player id", () => {
        const player = { name: "Carlsen, Magnus", id: 1503014 };
        expect(isMatchingFidePlayer("1503014", player)).toBe(true);
        expect(isMatchingFidePlayer("  1503014  ", player)).toBe(true);
        expect(isMatchingFidePlayer("1503015", player)).toBe(false);
    });

    it("supports string ids and rejects players without an id", () => {
        expect(isMatchingFidePlayer("42", { id: "42" })).toBe(true);
        expect(isMatchingFidePlayer("42", { name: "Someone" })).toBe(false);
        expect(isMatchingFidePlayer("42", { id: 0 })).toBe(false);
    });

    it("compares names case-insensitively and ignores whitespace and comma spacing", () => {
        const player = { name: "Carlsen, Magnus" };
        expect(isMatchingFidePlayer("carlsen, magnus", player)).toBe(true);
        expect(isMatchingFidePlayer("  CARLSEN,MAGNUS  ", player)).toBe(true);
        expect(isMatchingFidePlayer("Carlsen,Magnus", player)).toBe(true);
        expect(isMatchingFidePlayer("Magnus Carlsen", player)).toBe(false);
    });

    it("normalizes compatibility characters before comparing", () => {
        expect(isMatchingFidePlayer("Ｍagnus", { name: "Magnus" })).toBe(true);
    });

    it("treats names with digits as names, not ids", () => {
        expect(isMatchingFidePlayer("Player 1", { name: "Player 1", id: 7 })).toBe(true);
        expect(isMatchingFidePlayer("Player 1", { name: "Player 2", id: 1 })).toBe(false);
    });

    it("does not match a name query against a nameless player", () => {
        expect(isMatchingFidePlayer("Magnus", { id: 1503014 })).toBe(false);
    });
});

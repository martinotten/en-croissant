import { parseSquare } from "chessops";
import { describe, expect, it } from "vitest";
import { decodeTCN } from "./tcn";

const square = (name: string) => parseSquare(name)!;

describe("decodeTCN", () => {
    it("decodes a quiet move", () => {
        // index = file + 8 * (rank - 1): e2 = 12 -> "m", e4 = 28 -> "C"
        expect(decodeTCN("mC")).toEqual({ from: square("e2"), to: square("e4") });
    });

    it("decodes a diagonal move", () => {
        // h2 = 15 -> "p", g4 = 30 -> "E"
        expect(decodeTCN("pE")).toEqual({ from: square("h2"), to: square("g4") });
    });

    it("decodes a straight promotion", () => {
        // "0" = e7, "~" afterwards promotes to a queen on e8
        expect(decodeTCN("0~")).toEqual({
            from: square("e7"),
            to: square("e8"),
            promotion: "queen",
        });
    });

    it("reports the destination square of a promotion", () => {
                const move = decodeTCN("0~");

        expect(move.promotion).toBe("queen");
        expect(move.to).toBe(square("e8"));
    });
});
